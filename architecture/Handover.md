# Handover — amrta

Snapshot 2026-12-30.

## State
- Spec v1 draft 1 done (architecture/Spec.md), Plan M0–M8 (architecture/Plan.md), TestCases T-1..T-112.
- No code yet. Remote origin = github.com/maarten-boot/amrta (empty until first push).

## Stopped at
- Spec/Plan written; awaiting user review + answers to open questions O-1..O-5.

## Next
1. User review of Spec/Plan.
2. M0: Go module, Makefile, lint, SHA-pinned CI, index engine spike (O-1).

## Read first
1. CLAUDE.md
2. architecture/Spec.md
3. architecture/Plan.md
4. architecture/Conversation-2026-12-30.md

## Gotchas
- Test file is TestCases.md.
- Shared-mode chunk params must be repo-fixed (cross-client dedup).
- LMDB in Go = CGO; decision pending (O-1).
- Confirm corrections before acting on user sentences with errors.
