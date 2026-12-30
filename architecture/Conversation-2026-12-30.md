# Conversation 2026-12-30

## Setup
- User gave project process rules: docs in `architecture/`, conversation log per day, Plan/Spec/TestCases, Changes.md, Handover.md + `/clear` at break points.
- Added: CI actions pinned to commit SHA (latest workable version; explain exceptions).
- Added: GUI/TUI white bg/black text, contrast ≥ 4.5:1, user-adjustable (interactive + config).
- Added: crosscheck procedure, Crosscheck-YYYY-MM-DD-nn.md files.
- Added: temp file tracking (`/tmp/amrta/`, TempFiles.md); docker image/volume tracking (DockerImages.md).
- Added: reminders for CI artifact cleanup (>14 days) and release cleanup (keep newest 2).
- Corrections confirmed: "an architecture/Plan.md"; "Pla.nmd" → Plan.md; "a frequent releases" → "frequent releases".
- Decisions: test file = `TestCases.md`; docs on `main`; Changes.md Keep-a-Changelog; temp dir `/tmp/amrta/`; project CLAUDE.md holds all rules; check cleanup at session start, after release, at crosscheck.
- Actions: `git init -b main`, created CLAUDE.md, .gitignore, architecture/* files, first commit.
- Waiting: user to describe the scenario.
