---
topic: "CI/CD is allowed; GitHub Actions release workflow is retained (ADR)"
importance: high
category: decision
tags: [ci-cd, github-actions, gitlab, adr]
created: 2026-12-03T18:47:46Z
model: kompis/qwen3.8-flash-next-iq3_s
---

ADR: User decision (2026-12-03) overrides the CI/CD clause in `AGENTS.md`
("No `.github` workflows"). `.github/workflows/release.yml` stays in its
original place, unchanged, as the release pipeline, and GitLab CI/CD is
also allowed in this repository. Do not delete, move, or modify the
workflow file without a new explicit instruction.
