# FlowGate development rules

## Fix shared mechanisms, not individual applications

- Fix attribution, permission handling, process grouping, launcher integration and
  artwork lookup in their shared layers. A reported application is a reproducer,
  not a special case to add to production code.
- Do not hard-code game/application names, executable names, launcher paths,
  Wine prefixes, server addresses or ports to make a reported application work.
  Do not add application-specific bypasses, automatic Allows or inherited
  parent/launcher permissions.
- Keep permissions independent for each verified executable, user and Wine
  prefix. Preserve incoming/outgoing separation and existing explicit scopes.
- Use verifiable runtime, process-generation, socket and executable evidence.
  A display name, command line, parent process or launch context alone must not
  become permission authority. Missing or ambiguous evidence must stay explicit.
- Implement runtime-specific support by documented, validated capabilities or
  supported runtime versions/builds, not by the identity of the game using them.
- Regression tests for Wine/Proton attribution changes must cover at least two
  distinct synthetic Windows applications and separate prefixes, including
  negative checks that permissions do not transfer between them. Keep actual
  application names/paths in local evidence or reproduction fixtures only.
- Report the scope actually tested. A receiver test with Remember enabled does
  not prove ordinary Allow avoids repeat prompts; API acknowledgement does not
  prove delivery; model tests do not prove native UI behavior.


## Canonical development branch

- Use local `master` for backend, frontend, performance and correctness work.
  Avoid long-lived development branches unless the user explicitly requests one.
  Keep unqualified implementations behind explicit gates with a safe fallback.
- Check shared coordination notes before overlapping work. Announce ownership
  and coordinate file changes, VM slots and CPU use. Recheck the branch tip,
  index and worktree before each small commit. Never overwrite another
  contributor's work, including untracked files.
- Use isolated worktrees or private build copies for tests, benchmarks, history
  review, reproduction and independent qualification. Record immutable commit
  IDs, build settings and binary hashes. Master may advance during a campaign.
  Leave running campaigns alone and qualify each new revision independently.
- Read [development status](docs/DEVELOPMENT.md) before changing UDP gates.

## Local commits during development

- Commit each coherent, tested change locally as it is ready. During longer
  tasks, make separate commits at reviewable milestones and before switching
  tasks or handing off completed work. Follow any instructions to keep work
  read-only, isolated or uncommitted.
- Check the working tree and index before committing. Coordinate overlapping
  files with other agents, stage only your own changes and review the exact
  diff. Preserve other agents' staged and unstaged work.
- Report commit IDs, checks run and any work still uncommitted with the reason.
  Local commits do not authorize a push, release or deployment.

## Feature deployment

- Keep build outputs, tool caches, and release archives under `build/`. Shipped
  launchers and helpers must run without access to `.workspace` or the checkout.
- Deploy verified new features using the guarded release workflow unless the user
  explicitly requests otherwise. Preserve existing firewall permissions, protection
  mode, user preferences and owned shaping state; honor any narrower path or host
  restrictions in the user's request.
