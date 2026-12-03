---
topic: "Go TLS 1.3 cipher suites are not configurable (verified through Go 1.27)"
importance: high
category: warning
tags: [tls, cipher-suites, go, dead-code, fips140]
created: 2026-12-03T19:17:48Z
model: kompis/qwen3.8-flash-next-iq3_s
---

`tls.Config.CipherSuites` is dead code when `MinVersion` is TLS 1.3 (it only
applies to TLS 1.2 and below). Re-verified against Go 1.24-1.27 release notes
and the Go 1.27.4 std docs (Aug 2026): no API exists to enable, disable, or
reorder TLS 1.3 cipher suites; ordering-control proposals were declined
(golang/go#29349, #74481). The only supported lever is FIPS 140-3 mode
(`GOFIPS140`/`GODEBUG=fips140`), which negotiates only FIPS-approved suites
and silently drops `TLS_CHACHA20_POLY1305_SHA256`. Watch open proposal
golang/go#81228 ("make Config.CipherSuites apply to TLS 1.3" / TLS profiles)
before adding hermod config knobs that promise cipher-suite control. Key
exchange groups (the actually PQ-relevant knob) remain configurable via
`Config.CurvePreferences`: Go 1.26 defaults to hybrid SecP256r1MLKEM768 +
SecP384r1MLKEM1024; Go 1.27 adds opt-in MLKEM1024.
