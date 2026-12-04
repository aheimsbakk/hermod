---
topic: "Renaming scripts/ breaks CI until references are updated"
importance: high
category: warning
tags: [ci-cd, rename, scripts, github-actions, regression-test]
created: 2026-12-04T18:30:39Z
model: kompis/qwen3.8-flash-next-iq3_s
---

File renames in `scripts/` are not visible to the compiler, so CI keeps
calling the old path: the v1.2.3 tag build died on
`./scripts/build_release.sh: No such file or directory` after the
kebab-case rename in commit `6b42144`. When you rename anything under
`scripts/`, also update `.github/workflows/release.yml`, `AGENTS.md`, and
`.opencode/agents/vibe.md`. `script-refs_test.go` now asserts that every
`scripts/*.sh` reference in those files exists and is executable, so the
drift fails in `go test ./...` instead of at tag-push time.
