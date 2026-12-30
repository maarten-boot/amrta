# Handover — amrta

Snapshot 2026-12-30.

## State
- Spec v1 draft 1 done (architecture/Spec.md), Plan M0–M8 (architecture/Plan.md), TestCases T-1..T-112.
- No code yet. Remote origin = github.com/maarten-boot/amrta (empty until first push).

## Stopped at
- Spec/Plan done; O-1 = Pebble (ADR-0001), O-5 = MIT. Ready to start M0.

## Next
1. User review of Spec/Plan.
2. M0: Go module, Makefile, lint, go-licenses, SHA-pinned CI.

## Read first
1. CLAUDE.md
2. architecture/Spec.md
3. architecture/Plan.md
4. architecture/Conversation-2026-12-30.md

## Gotchas
- Test file is TestCases.md.
- Shared-mode chunk params must be repo-fixed (cross-client dedup).
- Index = Pebble v2, no CGO. Temp files in ./tmp (git-ignored). Claude cannot push: user runs `git push`, Claude verifies with gh read-only.
- Confirm corrections before acting on user sentences with errors.
