---
topic: "No task-local finding labels in code; shorthand-refs_test.go guards it"
importance: high
category: decision
tags: [comments, audit-labels, plain-language, regression-test]
created: 2026-12-19T20:45:02Z
model: kompis/qwen3.8-flash-next-unsloth-ud-q3_k_xl
---

Audit finding codes (short uppercase labels with numbers) must not appear in Go
source, test messages, or committed docs — two audits reused the same labels for
different problems, so the citations mislead. Write the reason in the comment.
A path to a tracked report in `docs/audits/`, an issue, or a changelog entry may
add context but never replaces the plain statement.
`shorthand-refs_test.go` enforces this for Go files; extend its allow list only
for standards names and published test-vector labels. `todo.txt` is now local
only and gitignored.
