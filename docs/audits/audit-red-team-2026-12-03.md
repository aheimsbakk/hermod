# Red-Team Audit — Hermod v1.2.2

**Date:** 2026-12-03
**Scope:** Full source review (server, client, crypto, network, CLI), prior
audit cross-check, dependency currency, targeted `-race` test runs.
**Method:** Attacker perspectives: malicious peer (knows the code), malicious
or compromised relay, off-path network attacker, local attacker, and a blue-team
review of server hardening.

Prior open items (SUM-01, SUM-03..SUM-09 in `2026-06-07-summary.md`) are not
repeated unless their state changed. SUM-05 and SUM-07 were fixed since that
summary; SUM-09's `DeleteChannel` call is now inside the lock (`relay.go:150`).

---

## Attack properties that still hold

Confirmed by re-reading the code, not from prior audits:

- Payload never touches the relay; the server stores only encrypted blobs.
- Offline password guessing against captured relay traffic is blocked: the
  hybrid key needs ephemeral X25519 and ML-KEM secrets that are never sent.
- Online guessing is bounded in practice: the honest sender exits the relay on
  the first bundle-decrypt failure, so a wrong-code peer gets roughly one
  attempt per allocation, and its join attempts are rate-limited.
- QUIC peers are pinned by SPKI fingerprint exchanged inside the
  channel-bound AES-GCM bundle; constant-time comparison.
- `ws://` is rejected by the dialer; `MinVersion: TLS1.3` everywhere.
- UDP reflection uses a two-phase source-bound HMAC cookie; responses verified
  by source address on the client side.

---

## Findings

### MEDIUM

#### RT-01 — Receiver has no payload size bound (disk-fill DoS)

**Where:** `internal/cli/rx-receive.go` (`saveToFile`, `receivePayload`),
`pkg/transfer/transfer.go` (`HashStream`).

`io.Copy` runs unbounded. `meta.Size` is sender-supplied and only checked
after the whole stream drains (`finalizeTransfer`). A malicious peer that
completed the handshake can stream arbitrary bytes and fill the receiver's
disk. Negative or `-1` sizes (unknown-size streams) skip the byte-count check
entirely, so there is no ceiling at all for those.

**Fix (blue team):**
1. When `meta.Size >= 0`, abort the copy as soon as `bytesReceived > meta.Size`.
2. Add `rx --max-size` (default e.g. 2 GiB) that also caps unknown-size streams.
3. Validate metadata at decode: reject `size < -1`, unknown `kind`, names over
   a sane length (the metadata frame is capped at 1 MiB but the name field is
   not).

#### RT-02 — Peer-supplied endpoint candidates are unvalidated

**Where:** `internal/network/handshake.go` (`ParseCandidates`),
`internal/network/holepunch.go` (`HolePunch` probe loop).

Candidate strings from the decrypted bundle go through `net.ResolveUDPAddr`,
which performs DNS resolution of arbitrary hostnames. The probe loop then sends
one 8-byte packet per candidate every 200 ms with no candidate-count cap. A
bundle frame is 64 KiB, so it can carry roughly 3,000 endpoints — the victim
then emits ~15,000 packets/s to attacker-chosen addresses.

Abuse cases (attacker must be a joined peer): turn the victim into a UDP
packet source against a third party; probe the victim's internal network for
reachability; force the victim's resolver to query attacker-chosen names.

**Fix (blue team):**
1. Accept IP literals only (`net.ParseIP`), never hostnames — legitimate
   candidates are always IP literals (local enumeration, reflector output).
2. Deduplicate and cap candidates (e.g. 32 per family).
3. Optional flag to reject candidates outside the local network for users who
   never transfer over LAN; keep private ranges allowed by default.

#### RT-03 — CPaceInit fails randomly in about 1 of 256 sessions

**Where:** `internal/crypto/cpace.go:71,90,116`.

`randScalar` returns a `*big.Int`; `.Bytes()` drops leading zero bytes. When
the top random byte is zero (p ≈ 1/256), `ecdh.P256().NewPrivateKey` rejects
the 31-byte input: `crypto/ecdh: invalid private key` (reproduced during this
audit). The transfer dies with a misleading handshake error. Not exploitable
remotely, but it is an availability defect and it erodes user trust in the
security prompts around a failed code check.

**Fix (blue team):** use `padTo32(scalar)` at both `NewPrivateKey` call sites
(and store `s.scalar` padded); add a regression test that forces a short
scalar.

#### RT-04 — Dependency currency and no vulnerability scanning

`go list -m -u all`: `quic-go v0.59.1` is seven minor releases behind
`v0.66.0`; quic-go ships security fixes regularly. No `govulncheck` step
exists in the repo tooling (checked: not installed, not in scripts).

**Fix (blue team):** pin `govulncheck` as a repo tool (same pattern as the
staticcheck pin in `lint_test.go`), run it in the verification loop, and put
quic-go upgrades on a schedule with review of upstream release notes.

### LOW

#### RT-05 — Data race on UDP reflector key state

**Where:** `internal/server/udp-reflect.go:139,168`.

`serve` reads `r.key` and `r.keyTime` without holding `r.mu`, while
`rotateKey` writes them under the lock. Rotation is daily, so the window is
tiny, but it is a genuine Go data race: `-race` flags it in long-running
tests, and a torn read can serve a cookie from a mismatched key.

**Fix (blue team):** hold the lock in `serve`, or keep the key set in an
immutable struct swapped with `atomic.Pointer`.

#### RT-06 — No global connection cap on the signaling server

**Where:** `internal/server/channels.go`, `internal/server/server.go`.

The rate limiter bounds requests per IP prefix but not total concurrent
WebSocket connections. A distributed attacker can hold thousands of idle
connections open for the full idle timeout (default 600 s): each costs a
goroutine, a file descriptor, and read buffers. The server also never sends
WS pings, so liveness depends entirely on client behavior.

**Fix (blue team):** add `--max-connections` (semaphore checked at upgrade;
503 when exhausted) and send ping frames every ~30 s so dead peers are
reaped quickly.

#### RT-07 — Blob cap is per connection, not per channel

**Where:** `internal/server/relay.go:45`.

`blobCount` is local to each relay loop. A peer that disconnects and rejoins
resets its allowance. The blueprint's "per-channel blob count cap" is not
what the code enforces. Impact is small because joins are rate-limited and a
disconnect kills the channel peer, but the docs and the code disagree.

**Fix (blue team):** move the counter into the store (per channel and role),
or correct the blueprint text to "per connection".

#### RT-08 — Terminal escape injection through text payloads

**Where:** `internal/cli/rx-receive.go` (`receivePayload`, interactive branch).

`KindText` and `KindStream` payloads are written raw to an interactive
terminal. A malicious sender can embed ANSI/OSC sequences (window title,
mouse reports, OSC 52 clipboard on emulators that still honor it).

**Fix (blue team):** when stdout is a TTY, strip or quote C1 controls and OSC
sequences before printing; document that piping to a file or `less -R` is the
raw path.

#### RT-09 — `/tmp/hermod-<uid>` config fallback is hijackable

**Where:** `internal/config/config.go` (`Dir`).

If `UserHomeDir` fails, the config directory is predictable and world-writable
adjacent. A local attacker who pre-creates that path (including as a symlink
to another directory) controls where the YAML — which contains the server
private key PEM — is written, and can delete or pre-plant config content
(redirect `server_url`, pre-pin the attacker's server). Payloads stay
encrypted; the harm is redirection, DoS, and key exposure to the directory
owner's write path.

**Fix (blue team):** `lstat` the directory: require it to be a real directory
owned by the current uid, or fall back to `os.MkdirTemp` and warn.

#### RT-10 — Deterministic temp-file name collides between concurrent receives

**Where:** `pkg/transfer/transfer.go` (`TempPath`), `internal/cli/rx-receive.go:99-109`.

`dest + ".hermod_tmp"` is shared by all transfers with the same destination.
The "stale temp" retry removes another running receiver's live temp file.
Both writers are the same user, so impact is a self-inflicted failed transfer.

**Fix (blue team):** include the PID or a random suffix in the temp name.

---

## Blue-team priority order

| # | Finding | Effort | First concrete step |
|---|---------|--------|---------------------|
| 1 | RT-03 CPace scalar padding | Trivial | `padTo32` in `cpace.go`, regression test |
| 2 | RT-01 receiver size bounds | Small | abort at `meta.Size` overflow + `--max-size` |
| 3 | RT-02 candidate validation | Small | IP-literals-only + cap 32 in `ParseCandidates` |
| 4 | RT-04 dependency + govulncheck | Small | pin tool, review quic-go v0.60..v0.66 |
| 5 | RT-05 reflector data race | Trivial | lock in `serve` |
| 6 | RT-06 connection cap + pings | Small | semaphore + ping ticker in `handleWS` |
| 7 | RT-08 TTY escape stripping | Small | strip OSC/C1 in interactive branch |
| 8 | RT-09/RT-10 config + temp hygiene | Trivial | ownership check, temp suffix |
| 9 | RT-07 blob counter docs/code | Trivial | align store-level counter or blueprint |

## Verification state at audit time

- `go vet ./...` — clean.
- `go test -race ./internal/server ./internal/crypto ./pkg/transfer` — pass.
- `go test ./...` (full suite incl. `e2e`) — pass.
- Dependency check: `go list -m -u all` (no govulncheck available; reported as gap).
- RT-03 reproduced with a temporary probe test (removed after the run).

### Addendum — full `-race` run of the whole suite (2026-12-03)

`go test -race ./...` reported one DATA RACE in `e2e/cancel_test.go`
(`TestRxCancelCleansUpTempFile`). Not a production defect: the test
reassigned the process globals `os.Stdout`/`os.Stderr` (lines 64-65,
restored at 69-70) while the concurrently running `rx` command reads
`os.Stderr` through cobra (`ErrOrStderr`) and hermod's `printStatus`. The
detector saw the test's write against rx's read. It did not affect
shipped behavior (one process per command; the globals are never reassigned
in production).

Status: fixed the same day (test-only). The swap/restore pattern in
`e2e/cancel_test.go`, `e2e/cli-transfer_test.go`, and
`e2e/testscript-cmds_test.go` now keeps the test goroutine as the only
writer of `os.Stdout`/`os.Stderr`: the restore moved out of the tx
goroutine into `t.Cleanup` (Go tests) or `ts.Defer` (testscript), which
runs after tx/rx have been joined. `go test -race -count=3 ./e2e` and
`go test -race ./...` are clean.
