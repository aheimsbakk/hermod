# Contributing to Hermod

This guide covers development setup, build and test commands, utility
scripts, and the release workflow. User documentation lives in `README.md`.

## Prerequisites

- Go 1.25.0 or newer
- Linux, macOS, or Windows

No global tool installs are required. Lint tools (deadcode, staticcheck)
run through `go test` and are downloaded at a pinned version.

## Build

```bash
go build -o hermod ./cmd/hermod/
```

Embed the release version string at build time:

```bash
go build -ldflags "-X github.com/hermod/hermod/internal/cli.Version=$(cat VERSION)" -o hermod ./cmd/hermod/
```

## Test

```bash
# Run all tests (includes the dead-code and staticcheck lint suite)
go test ./...

# Run with coverage
go test -coverprofile=cover.out ./...
go tool cover -html=cover.out
```

`script-refs_test.go` checks that every `scripts/*.sh` path named in
`.github/workflows/release.yml`, `AGENTS.md`, and `.opencode/agents/vibe.md`
exists and is executable. It caught the stale snake_case calls that broke the
v1.2.3 tag build. If you rename a script, this test tells you which files to
update.

`shorthand-refs_test.go` fails when a Go source file cites an audit finding
label — a short uppercase code with a number. Write the reason in the comment
instead. A citation to a durable record (an audit report path in
`docs/audits/`, an issue, a changelog entry) may add context, but it never
replaces the plain statement. The allow list covers standards names (`P-256`,
`SHA-256`, `KEM-768`) and RFC 9380 test-vector labels; extend it only for names
of that kind.

All packages target at least 80% test coverage. Enforce it with
`scripts/check-coverage.sh`.

To skip the lint suite during fast iteration, set `HERMOD_SKIP_LINT=1`:

```bash
HERMOD_SKIP_LINT=1 go test ./...
```

The lint tools are pinned in `lint_test.go`
(`golang.org/x/tools/cmd/deadcode@v0.45.0`,
`honnef.co/go/tools/cmd/staticcheck@v0.8.2`). Bump both pins deliberately,
never to `latest`.

## Utility scripts

All scripts live in `scripts/` and are executable.

### build-release.sh

Cross-compiles one release binary into `dist/`.

```bash
scripts/build-release.sh linux amd64          # -> dist/hermod-linux-amd64
scripts/build-release.sh windows arm64 out/   # -> out/hermod-windows-arm64.exe
```

Arguments: `<os> <arch> [output_dir]`. Supported OS values: linux,
windows, darwin.

### bump-version.sh

Bumps the version by `patch`, `minor`, or `major` and syncs every version
reference: the `VERSION` file, `BLUEPRINT.md`, and
`internal/cli/version.go`.

```bash
scripts/bump-version.sh patch
```

### check-coverage.sh

Runs per-package coverage and fails if any required package falls below
the 80% threshold.

```bash
scripts/check-coverage.sh
```

### extract-changelog-entry.sh

Prints the `CHANGELOG.md` entry for one version as markdown, suitable for
release notes.

```bash
scripts/extract-changelog-entry.sh 1.2.0
scripts/extract-changelog-entry.sh 1.2.0 CHANGELOG.md
```

### validate-changelog.sh

Validates that `CHANGELOG.md` exists and follows the Keep a Changelog
structure.

```bash
scripts/validate-changelog.sh
```

### verify-codebase-sync.sh

Validates `CODEBASE.md` against the physical tree: every referenced path
exists, every `*_test.go` file on disk appears in the Test File Inventory,
and the version string in `CODEBASE.md` matches the `VERSION` file.

```bash
scripts/verify-codebase-sync.sh
```

## Release workflow

1. Run the tests and the verification gate:
   `go test ./... && scripts/check-coverage.sh &&
   scripts/validate-changelog.sh && scripts/verify-codebase-sync.sh`
2. Bump the version: `scripts/bump-version.sh <patch|minor|major>`.
3. Add the release entry to `CHANGELOG.md`, then validate it with
   `scripts/validate-changelog.sh`.
4. Push the version tag:
   ```bash
   git tag vX.Y.Z
   git push --follow-tags
   ```
   `.github/workflows/release.yml` triggers on `vX.Y.Z` tags. It builds
   linux/amd64, linux/arm64, windows/amd64, windows/arm64, and darwin/arm64
   and publishes a GitHub Release with the changelog entry and checksums.
   This workflow is permitted by the project ADR in `docs/memory/`, which
   overrides the CI/CD clause in `AGENTS.md`.
5. For local builds only, run `scripts/build-release.sh <os> <arch>`;
   binaries land in `dist/`.

## Commit conventions

Use Conventional Commits: `<type>(<scope>): <summary>`. Summary lines stay
under 50 characters and use the imperative mood ("add", "fix", "remove").
Documentation-sync commits use `docs(sync):` and must precede the feature
or fix commit they accompany.

## Documentation duties

- `README.md` holds user documentation only; developer guides live here.
- `BLUEPRINT.md` holds the language-agnostic architecture; `CODEBASE.md`
  maps it to physical files. Update both when architecture or file layout
  changes, then run `scripts/verify-codebase-sync.sh`.
- Update `CHANGELOG.md` under the Unreleased section for every user-facing
  change.
