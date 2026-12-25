<!--
Pull requests are squashed, so the title becomes the commit subject on `main`
and this body is what survives into the history.
Title format: <type>(<scope>): <subject>
-->

Closes #

## What this changes and why

<!-- Why, not what. If it fixes a defect, say how the defect showed itself. -->

## Where to look first

<!-- The part you are least sure of, or the one a reviewer would otherwise skim past. -->

## Verification

Tick only what you actually ran. This repository has no CI yet, so these are the gates.

- [ ] `make test-server`
- [ ] `pnpm typecheck`
- [ ] `pnpm lint`
- [ ] `pnpm test`
- [ ] Tried in a running instance (say what you did and what you saw)

## Follow-ups

<!-- Anything deliberately left out, and why it is safe to leave. Delete if none. -->
