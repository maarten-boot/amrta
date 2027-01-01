# amrta — project rules for Claude

Rules override global defaults where they differ.

## Communication
- Caveman style: short, direct, no filler.
- If a user sentence has errors/uncertainties: suggest corrections, confirm before proceeding.

## Docs layout (all in `architecture/`, committed on `main`)
- `Conversation-YYYY-MM-DD.md` — running log, one file per day.
- `Spec.md` — what the system must do. Items numbered `S-x.y`.
- `Plan.md` — how/when; next steps, open questions.
- `TestCases.md` — test cases, each traced to a Spec item (`T-n → S-x.y`).
- `Changes.md` — changes between releases (Keep-a-Changelog format).
- `Handover.md` — snapshot for a fresh session after `/clear`; overwritten each time.
- `Crosscheck-YYYY-MM-DD-nn.md` — crosscheck reports; `nn` two digits, restarts at 01 daily.
- `TempFiles.md` — temp files/dirs created, purpose, status.
- `adr/NNNN-title.md` — architecture decision records (status proposed/accepted/superseded).
- `DockerImages.md` — docker images and volumes used in development.
- `Formats.md` — registry of frozen formats/goldens (S-0.7).
- `Benchmarks.md` — performance runs vs S-20.x, newest first.
- Keep Spec.md and Plan.md current. After significant changes suggest a crosscheck.
- At break points: update Handover.md, suggest `/clear`.

## Crosscheck ("do a crosscheck" / "crosscheck")
1. Inspect all code against Spec.md and Plan.md.
2. Inspect Spec.md and Plan.md against the code.
3. Verify all examples match code, Spec.md and Plan.md; add missing examples where reasonable.
4. Check TestCases.md against code and actual tests.
5. Run test suite; report pass/fail per test.
6. Save `architecture/Crosscheck-YYYY-MM-DD-nn.md`; post short summary in chat.
7. Suggest other improvements.
8. Mismatch code vs docs: propose fix, wait for user OK before changing either side.
9. Afterwards: update Plan.md with to-dos, overwrite Handover.md, tell user `/clear` is safe.
- Always crosscheck before a release.

## Release order
crosscheck → user OK on fixes → update Changes.md → tag/release → cleanup review (below).

## CI / GitHub Actions
- Pin every action/step to full commit SHA, latest workable version, with `# vX.Y.Z` comment.
- When pinning or latest version not possible: explain why.
- Go tools/modules: find latest with `go list -m <module>@latest` (Go proxy), not GitHub "latest release" (can be stale).
- Check at session start, after each release, at each crosscheck:
  - CI artifacts older than 14 days → warn, list them, give commands.
  - More than 2 releases (warn every time when >1 release/day) → propose keep newest 2.
  - Delete only after user OK per cleanup. Never delete tags unless asked.
- Commands:
  - `gh api repos/{owner}/{repo}/actions/artifacts --paginate --jq '.artifacts[] | select(.created_at < "<cutoff>") | "\(.id) \(.name) \(.created_at)"'`
  - `gh api -X DELETE repos/{owner}/{repo}/actions/artifacts/<id>`
  - `gh release list` / `gh release delete <tag>` (no `--cleanup-tag` unless asked)

## GUI / TUI
- Default white background, black text.
- Every fg/bg pair WCAG contrast ≥ 4.5:1.
- User can raise contrast interactively and via config file: presets AA 4.5, AAA 7, Max 21 (pure b/w), custom min ratio.

## Temp files
- Use `./tmp/` (project root, git-ignored) only. Never files in system `/tmp`.
- Record each in `architecture/TempFiles.md`; remove as soon as not needed; update status.
- Check `df -h .` before large runs.

## Docker
- Record images and volumes in `architecture/DockerImages.md`.
- At each release: propose which images/volumes can be removed (`docker image rm`, `docker volume rm`); delete after user OK.

## Git / GitHub
- Claude cannot push. Claude shows `git push` / write `gh` commands; user runs them.
- Claude may use `gh` read-only to verify.

## Licence
- MIT. SPDX header `// SPDX-License-Identifier: MIT` in every Go file. Flag copyleft deps before adding.

## Builds
- Max 2 parallel jobs (`make -j2`, `ninja -j2`, `cmake --build -j2`).
