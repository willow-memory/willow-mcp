# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries through 2.1.0 were written by hand. From the next release onward this
file is maintained by release-please, which builds each entry from the
conventional-commit prefixes on `master` — so it cannot go stale between
releases the way a hand-kept changelog can.

There is deliberately no `[Unreleased]` section any more: the open
`chore: release X.Y.Z` pull request *is* the unreleased section, and it is
regenerated from the commits rather than remembered. A hand-kept one beside it
would be a second copy to drift, which is the thing this repo keeps finding.

Note what release-please will not list: `docs:`, `test:`, `ci:` and `chore:`
are hidden, along with every fleet-local prefix (`hooks:`, `gate:`, `skills:`,
`server:`, `envelopes:`) which it ignores entirely. Those commits ship inside
the next release rather than cutting one of their own — see
`release-please-config.json` for why, and for the cost.

**Generated entries are sometimes corrected by hand, and this is why.** This
repo merges with merge commits rather than squashing, and GitHub writes the PR
title into the merge commit body. release-please parses that merge commit
*alongside* the commits it merges, so one change can produce two entries — and
because it collapses same-scope entries, a real commit can be dropped in favour
of the merge commit that swallowed it. Both happened here: 2.1.2 listed the
same fix twice (once from the merge, once from the commit), and 2.1.3 listed a
merge-commit title while omitting `0073767`, a genuine fix. The version numbers
and the tags were right; only the prose was wrong. Corrections are made in a
`docs:` commit, which is hidden and cuts no release of its own.

## [2.103.0](https://github.com/willow-memory/willow-mcp/compare/v2.102.2...v2.103.0) (2026-12-04)


### Added

* **pull:** the sweep pulls checkouts the operator listed outside the github root ([c2113dc](https://github.com/willow-memory/willow-mcp/commit/c2113dc7c18bb1000e77cfe9fe1855ed24849ce8))
* **pull:** the sweep pulls checkouts the operator listed outside the github root ([86a8170](https://github.com/willow-memory/willow-mcp/commit/86a8170c35047c23be77b3dafc6fdb08c5024602))


### Fixed

* **nest:** read a PDF one page at a time, so memory stays one page's worth ([ea078f4](https://github.com/willow-memory/willow-mcp/commit/ea078f48907229608232f8f4102841a5fd2549be))

## [2.102.2](https://github.com/willow-memory/willow-mcp/compare/v2.102.1...v2.102.2) (2026-11-03)


### Fixed

* **gates:** the worker chip sets its label as text, not HTML ([eb16b26](https://github.com/willow-memory/willow-mcp/commit/eb16b26fe201a2f083a482ea43daaaa31e2e4ae9))

## [2.102.1](https://github.com/willow-memory/willow-mcp/compare/v2.102.0...v2.102.1) (2026-11-01)


### Fixed

* **onescript:** the one-script child is told where one-script is ([47e84f1](https://github.com/willow-memory/willow-mcp/commit/47e84f1934c57dd3acb145c8e0d8806baaca3cd6))

## [2.102.0](https://github.com/willow-memory/willow-mcp/compare/v2.101.0...v2.102.0) (2026-11-01)


### Added

* **onescript:** rat_turn takes an optional ctx ([fba4dba](https://github.com/willow-memory/willow-mcp/commit/fba4dbab52f283bcbc7f5e660da9e4b5068773e2))

## [2.101.0](https://github.com/willow-memory/willow-mcp/compare/v2.100.0...v2.101.0) (2026-11-01)


### Added

* **onescript:** rat_turn returns the run's transcript ([fafb75c](https://github.com/willow-memory/willow-mcp/commit/fafb75c7061a324763f4617b228b78a84eab01dd))


### Fixed

* **onescript:** split rat_turn's stderr on "\n" only ([957690e](https://github.com/willow-memory/willow-mcp/commit/957690e2552bceae6b2d2f3accc10e2b1966d298))

## [2.100.0](https://github.com/willow-memory/willow-mcp/compare/v2.99.6...v2.100.0) (2026-11-01)


### Added

* **onescript:** rat_turn takes an optional max_turns ([3a1d44c](https://github.com/willow-memory/willow-mcp/commit/3a1d44cf20a8fc4c1fa34f9e2f435753ef2b3ca7))

## [2.99.6](https://github.com/willow-memory/willow-mcp/compare/v2.99.5...v2.99.6) (2026-10-31)


### Fixed

* **pull:** sweep a trigger flag's named clone when its folder isn't the repo's name ([6a94a35](https://github.com/willow-memory/willow-mcp/commit/6a94a35a7bb4e588b0a8286dd87ba802fbbe3f14))

## [2.99.5](https://github.com/willow-memory/willow-mcp/compare/v2.99.4...v2.99.5) (2026-10-31)


### Fixed

* **web_search:** decide raw.githubusercontent.com, jeles 0.17.1's almanac host ([7c68306](https://github.com/willow-memory/willow-mcp/commit/7c68306e6421e2535ef5daeb1c02250737305f39))

## [2.99.4](https://github.com/willow-memory/willow-mcp/compare/v2.99.3...v2.99.4) (2026-10-31)


### Fixed

* **scrub_local:** carry the one script's github_pat rule and case-number fix ([b1079ef](https://github.com/willow-memory/willow-mcp/commit/b1079efd2f240546eec33e31468b08f9b96821ce))

## [2.99.3](https://github.com/willow-memory/willow-mcp/compare/v2.99.2...v2.99.3) (2026-10-31)


### Fixed

* **gate_request:** an expired ask is dismissed when the same gate and task is asked again ([0c72059](https://github.com/willow-memory/willow-mcp/commit/0c7205972a531f4ceeee8dda366e6df882c37783))

## [2.99.2](https://github.com/willow-memory/willow-mcp/compare/v2.99.1...v2.99.2) (2026-10-31)


### Fixed

* **envelopes:** read the proposals sidecar as the broker's own file on a provisioned host ([f17da5f](https://github.com/willow-memory/willow-mcp/commit/f17da5fa56d510f4b3ab8545b35b6c8faaa39e8d))

## [2.99.1](https://github.com/willow-memory/willow-mcp/compare/v2.99.0...v2.99.1) (2026-10-21)


### Fixed

* **onescript:** exit 42 ran to a verdict, never unreachable ([a817646](https://github.com/willow-memory/willow-mcp/commit/a8176468bf8d4e49aefabdd2f28a416be7f29301))

## [2.99.0](https://github.com/willow-memory/willow-mcp/compare/v2.98.0...v2.99.0) (2026-10-21)


### Added

* **one-script:** willow-mcp carries the one reach's bootstrap (flatten-2 F6.5) ([b5d97d0](https://github.com/willow-memory/willow-mcp/commit/b5d97d0523ba9b5a68ee61e1181d3bfa9c09b949))


### Fixed

* **web_search:** skip DuckDuckGo's own links by host, not by substring ([748c484](https://github.com/willow-memory/willow-mcp/commit/748c484f63eeb32a95fa1f3045dd01c53936121e))
* resync the carried clock copy to the one script's reformatted clock.py ([9869685](https://github.com/willow-memory/willow-mcp/commit/9869685bb6d67787f0b5b548803ef5f09e7dbe32))
* **one-script:** re-carry sign_local after verify_seal moved into sign.py (record piece) ([5bbfe3e](https://github.com/willow-memory/willow-mcp/commit/5bbfe3e89e54417bbb7526977c146df963e7fa80))
* **trust:** the trust closure keeps a local scrub; scrub_reach retired (flatten-2 integration) ([2439626](https://github.com/willow-memory/willow-mcp/commit/2439626299e9c21607c42fdb0b3d9ad678b04d11))
* **trust:** session_signing keeps its own encoding; it is on the trust path (flatten-2 F7) ([d6e1cb7](https://github.com/willow-memory/willow-mcp/commit/d6e1cb739f5f05e903ff2e5595a6ca771ef59629))
* **trust:** session_signing keeps its own encoding; it is on the trust path (flatten-2 F7) ([a9a7adf](https://github.com/willow-memory/willow-mcp/commit/a9a7adfd3fae133758f56fe9f75aa04aa8446658))


### Changed

* **one-script:** willow-mcp carries states, canon, clock and sign beside the reach ([2fbb819](https://github.com/willow-memory/willow-mcp/commit/2fbb81999664efee1292dbbdf95bf381d3476d32))
* **one-script:** bound_receipt takes the HMAC seal from the one script; trust-owner signing held by parity (flatten-2 F14) ([2d213c3](https://github.com/willow-memory/willow-mcp/commit/2d213c300648a17359ac7df750187a69d70af5ca))
* **hooks:** one parity test and a sync script for the hooks mirror (flatten-2 F16) ([fce61d4](https://github.com/willow-memory/willow-mcp/commit/fce61d42af2825e1f2e1a127c09b4c993639259b))
* **one-script:** willow-mcp's non-trust-owner modules take canonical bytes from the one script (flatten-2 F7) ([b23bb85](https://github.com/willow-memory/willow-mcp/commit/b23bb858fbd4f0b89b289a44d46e845d022c9d86))
* **one-script:** willow-mcp's clock helpers use the one clock (flatten-2 F8) ([b9de574](https://github.com/willow-memory/willow-mcp/commit/b9de574ad32f75ddbb4f673b1ee88371574cf266))
* **one-script:** willow-mcp's scrubbers take their rules from the one script (flatten-2 F12) ([e8dd15e](https://github.com/willow-memory/willow-mcp/commit/e8dd15e3515512df2f474fbaa8c3b4e43eb4c36c))

## [2.98.0](https://github.com/willow-memory/willow-mcp/compare/v2.97.0...v2.98.0) (2026-10-12)


### Added

* **trust:** D1 bite 2 — install.sh writes and checks the trust-identity record (no runtime reader) ([cead372](https://github.com/willow-memory/willow-mcp/commit/cead3724247b33688011965e47742033df000e9e))
* **trust:** D1 bite 1 — trust-identity record reader and fd-walk helper (no callers) ([0fae697](https://github.com/willow-memory/willow-mcp/commit/0fae69731047c1c041c7b48547326ad5e1904c78))
* **trust:** root-owned trust-provisioned marker closes the rename-away fail-open (D4) ([09cff31](https://github.com/willow-memory/willow-mcp/commit/09cff315677f0bb9e2308684aa0a03e71140f695))
* **pip-sync,package-upgrade:** installer verbs follow the venv resolver (D2 bite 2) ([91e0f99](https://github.com/willow-memory/willow-mcp/commit/91e0f998b10d8a6a8a96355738d0e3595b2235db))
* **paths:** one venv resolver, new D2 home first with a warned legacy fallback (D2 bite 1) ([d9396d5](https://github.com/willow-memory/willow-mcp/commit/d9396d5d2d58202552fe0544f431cbf0d4167382))


### Fixed

* **unit-ops:** an idle tick exits 0 instead of crashing ([c84f477](https://github.com/willow-memory/willow-mcp/commit/c84f477d20cdade39bb38ee6649b3bd2a3d758fb))
* **manifest-grant:** group A && B before || C so shellcheck is clean at every severity ([5ca3375](https://github.com/willow-memory/willow-mcp/commit/5ca3375628ad47dc50a2431baafcd82b8ba93e93))
* **manifest-grant:** a root-owned parent of the clone dir is trusted ([2a917b4](https://github.com/willow-memory/willow-mcp/commit/2a917b45daad89b0890c4adfb5f9d5f579c26252))
* **deps:** willow-ratatosk floor 1.13.0 for rat_turn's --onescript ([1f503d5](https://github.com/willow-memory/willow-mcp/commit/1f503d5d98ce732cb52c041ff32f6b7398a3f665))
* **trust:** lease and binding readers enforce ownership under the marker (F1, Q49) ([b6df086](https://github.com/willow-memory/willow-mcp/commit/b6df0864f3033fd5baf48c792df793f17482d4c8))
* **deploy:** --provision-venv swaps the trust-owner venv atomically (Q50) ([6925f8b](https://github.com/willow-memory/willow-mcp/commit/6925f8bcef91c18df6109882a8a10d982a201359))
* **gate:** under the trust marker a manifest must be trust-owner-owned and name its own seat (D4.5) ([b725667](https://github.com/willow-memory/willow-mcp/commit/b725667bec1b8dc33cb601a84388f76eced13ea2))
* **roster:** the live fleet.json metadata keys are inert, not refused ([3e1581c](https://github.com/willow-memory/willow-mcp/commit/3e1581c548a2fcb9df64d31148df219c43dd6cd4))
* **trust:** roster schema guard, operator sanity check, distinct boot-sync marker log (Loki R1–R3) ([9d620ce](https://github.com/willow-memory/willow-mcp/commit/9d620ce0177e9e7c5fc135ecd3ff54d6b8205c75))
* **manifest-grant:** the re-exec runs under env -i with a fixed allowlist (Loki R1a, R1b) ([2ef4419](https://github.com/willow-memory/willow-mcp/commit/2ef44195403d150deedc5213111e71493d023cdd))
* **manifest-grant:** scrub shell startup env on the re-exec; drop the retired unit template (Loki R1, R2) ([88e736b](https://github.com/willow-memory/willow-mcp/commit/88e736b067f33d31d7eb6d36c16c0d8ddc9b376d))
* **manifest-grant:** pin the installed commit, re-exec the clone's own install.sh, neutral git, stdlib checks, python -I ([fd9bbad](https://github.com/willow-memory/willow-mcp/commit/fd9bbad1c51efa1a6ad95c5f68bcdb7e0f72ced5))
* **manifest-grant:** --check names what failed instead of blaming the interpreter ([8963929](https://github.com/willow-memory/willow-mcp/commit/896392914c7285777a2be5b939f19b7fbbf8352f))
* **manifest-grant:** units and env install only from the committed HEAD, validated whole ([e1cf291](https://github.com/willow-memory/willow-mcp/commit/e1cf29187f468895edf59be7db917dca535cfaf4))
* **manifest-grant:** the trust venv installs only hash-pinned dependencies and build tools ([ae7e8aa](https://github.com/willow-memory/willow-mcp/commit/ae7e8aaa6736ed9647c4689bf2b2b46d0f6c66c5))
* **manifest-grant:** privileged steps run only code from the root-owned venv ([754f185](https://github.com/willow-memory/willow-mcp/commit/754f185fb864e304d37a785a012ce94deb9ca8bf))
* **manifest-grant:** the trust owner runs its own root-owned, non-editable venv ([7f4fbb8](https://github.com/willow-memory/willow-mcp/commit/7f4fbb81532ed2674626ace7115627c5f69f5f2a))

## [2.97.0](https://github.com/willow-memory/willow-mcp/compare/v2.96.0...v2.97.0) (2026-10-09)


### Added

* **onescript:** deposit rework - no privileged marker from a pooled claim, no silent subset, no silent content reuse ([c4d4c6c](https://github.com/willow-memory/willow-mcp/commit/c4d4c6cfcce54be8cd126e7aeb70095616584534))
* **onescript:** broker deposit for the pooled set (pooled read step + onescript_deposit) ([77f9cb9](https://github.com/willow-memory/willow-mcp/commit/77f9cb971ea5aeeab278ad9936bb0d1d78c8f24b))

## [2.96.0](https://github.com/willow-memory/willow-mcp/compare/v2.95.1...v2.96.0) (2026-10-08)


### Added

* **onescript:** checkin resolve="put_back" clears a stray proposals.jsonl headless ([59acd50](https://github.com/willow-memory/willow-mcp/commit/59acd50149f507b44a42f6dbf8ba4f11ab2389e6))

## [2.95.1](https://github.com/willow-memory/willow-mcp/compare/v2.95.0...v2.95.1) (2026-10-08)


### Fixed

* **hooks:** session start injects boot_context only, not the full session_enter JSON ([ddfbebd](https://github.com/willow-memory/willow-mcp/commit/ddfbebd1ab68beffff733c05f4ba0248361c3edf))

## [2.95.0](https://github.com/willow-memory/willow-mcp/compare/v2.94.3...v2.95.0) (2026-10-08)


### Added

* **broker:** onescript_run_execute runs the one script's host steps ([33841d1](https://github.com/willow-memory/willow-mcp/commit/33841d1b7c053156f142e683d8e8f42bd06833b2))


### Fixed

* **broker:** onescript_run_execute uses a run's proposals once, under one box lock ([9539a94](https://github.com/willow-memory/willow-mcp/commit/9539a944cb16b4516a70735fdbdc2663abaf30a9))
* **broker:** onescript_run_execute cannot feed stale proposals or outlive its timeout ([eb5e1b5](https://github.com/willow-memory/willow-mcp/commit/eb5e1b5c9dc0c0309c3af2b249bff89c18247340))

## [2.94.3](https://github.com/willow-memory/willow-mcp/compare/v2.94.2...v2.94.3) (2026-10-08)


### Fixed

* **seals:** verify Nestor seals against the signer's public ring, not WILLOW_KEYRING ([93384dd](https://github.com/willow-memory/willow-mcp/commit/93384dd5e83d425038fbec01552007744e31c59f))

## [2.94.2](https://github.com/willow-memory/willow-mcp/compare/v2.94.1...v2.94.2) (2026-10-07)


### Build

* **deps-dev:** bump ruff from 0.16.8 to 0.16.9 ([05976de](https://github.com/willow-memory/willow-mcp/commit/05976de912271ac894797e70326e3f818c6dcf9d))

## [2.94.1](https://github.com/willow-memory/willow-mcp/compare/v2.94.0...v2.94.1) (2026-10-01)


### Fixed

* **session:** one closeout — handoff owns stack/friction/closed ([af18c40](https://github.com/willow-memory/willow-mcp/commit/af18c401a0e7f560b8b01e3c53eb61c5bbe057bd))

## [2.94.0](https://github.com/willow-memory/willow-mcp/compare/v2.93.1...v2.94.0) (2026-10-01)


### Added

* **broker:** add pip_sync_execute for vault-venv editable installs ([d073739](https://github.com/willow-memory/willow-mcp/commit/d073739d3d8e88da43506a040edeac428883cbe8))


### Fixed

* **counts:** bump live tool prose after pip_sync_execute ([90a427f](https://github.com/willow-memory/willow-mcp/commit/90a427f9eb6a7b60ca477aa98a8c243f8a8dc6fb))

## [2.93.1](https://github.com/willow-memory/willow-mcp/compare/v2.93.0...v2.93.1) (2026-10-01)


### Fixed

* lease refusals name the ask path; assignment template teaches the merge first-parent diff ([bb599be](https://github.com/willow-memory/willow-mcp/commit/bb599be3cb2f9d8b39f9a2a91767efc133d47284))

## [2.93.0](https://github.com/willow-memory/willow-mcp/compare/v2.92.1...v2.93.0) (2026-09-30)


### Added

* **manifest-grant:** the orchestrator seat may receive web_net, and no one else ([e7ffe5c](https://github.com/willow-memory/willow-mcp/commit/e7ffe5c83e537e43a74b820dcdb07d3af7565933))


### Fixed

* **constitutional:** syscall.sync apply signs the live table it writes ([8608438](https://github.com/willow-memory/willow-mcp/commit/86084380b04b3b937b4ca30bec5d586950c351b6))

## [2.92.1](https://github.com/willow-memory/willow-mcp/compare/v2.92.0...v2.92.1) (2026-09-30)


### Fixed

* **constitutional:** syscall.sync carries the sealed amendment in the request ([d2ff65e](https://github.com/willow-memory/willow-mcp/commit/d2ff65edc5c8660f904e1ee9392de4f0d12fca49))

## [2.92.0](https://github.com/willow-memory/willow-mcp/compare/v2.91.3...v2.92.0) (2026-09-30)


### Added

* **mcp:** model_pull_execute, a brokered Ollama pull under a model.pull envelope and a live lease ([2818795](https://github.com/willow-memory/willow-mcp/commit/281879539a02b198b64d0efb330d6fc616d8c1d2))

## [2.91.3](https://github.com/willow-memory/willow-mcp/compare/v2.91.2...v2.91.3) (2026-09-30)


### Fixed

* **manifest-grant:** apply unit starts the gpg-agent it signs with ([098afa7](https://github.com/willow-memory/willow-mcp/commit/098afa74bc15c603c47ef595d52ccbe559865ad8))

## [2.91.2](https://github.com/willow-memory/willow-mcp/compare/v2.91.1...v2.91.2) (2026-09-30)


### Fixed

* **push:** a denied App push carries its evidence and retries once ([728b62d](https://github.com/willow-memory/willow-mcp/commit/728b62d32397d30ee247cb5e3cab43e49e71d0f9))

## [2.91.1](https://github.com/willow-memory/willow-mcp/compare/v2.91.0...v2.91.1) (2026-09-30)


### Fixed

* **trust:** the caller does not choose the path it is judged by ([1dbe8f2](https://github.com/willow-memory/willow-mcp/commit/1dbe8f2233b68917eba2cdc666502e6c3cfcba38))

## [2.91.0](https://github.com/willow-memory/willow-mcp/compare/v2.90.4...v2.91.0) (2026-09-29)


### Added

* **unit-install:** install worker lane units; refuse any reinstall that weakens a unit ([a3f59a7](https://github.com/willow-memory/willow-mcp/commit/a3f59a747a6a76d2c8204bb369156e8ec8c15c27))

## [2.90.4](https://github.com/willow-memory/willow-mcp/compare/v2.90.3...v2.90.4) (2026-09-29)


### Fixed

* **worker:** load inference-only provider keys from $WILLOW_HOME/env.kart ([2f12cff](https://github.com/willow-memory/willow-mcp/commit/2f12cffc7be057701a53d0024dcf588101b31963))

## [2.90.3](https://github.com/willow-memory/willow-mcp/compare/v2.90.2...v2.90.3) (2026-09-29)


### Fixed

* **handoff:** lint CI pin follows dispatch project, not desk workspace ([bd2c1b2](https://github.com/willow-memory/willow-mcp/commit/bd2c1b2dd86803f02706b5d0424f95ac4e27de71))

## [2.90.2](https://github.com/willow-memory/willow-mcp/compare/v2.90.1...v2.90.2) (2026-09-29)


### Fixed

* **diagnostic:** report credential prefixes from the Kart workers' env ([a20c57b](https://github.com/willow-memory/willow-mcp/commit/a20c57b03f32ad845ddc1f76e79f7532cb193a8d))

## [2.90.1](https://github.com/willow-memory/willow-mcp/compare/v2.90.0...v2.90.1) (2026-09-29)


### Added

* **serve:** keyring drop-in for the served broker, plus a ring-drift check ([5acdf99](https://github.com/willow-memory/willow-mcp/commit/5acdf99c145bf63fd310e5e0590bbcfdfa7b1b24))


### Fixed

* **serve:** keyring diagnostic truth, exception guard, fd-bound ring load ([5c6db74](https://github.com/willow-memory/willow-mcp/commit/5c6db7484a9e4761d4334d641a11aef8e56126db))
* **serve:** resolve the keyring from the net-signer unit, drop the drop-in install path ([7cc4eba](https://github.com/willow-memory/willow-mcp/commit/7cc4ebabd8151c5308af20877bd55630601f0df8))

## [2.90.0](https://github.com/willow-memory/willow-mcp/compare/v2.89.0...v2.90.0) (2026-09-29)


### Added

* **handoff:** cross-process claim under lock, bind handoff to the accepting session ([fdc2014](https://github.com/willow-memory/willow-mcp/commit/fdc2014b61db2c4a768fa39d831dbed4bbdbd131))
* **handoff:** refuse a handoff on a packet that is not working, and refuse a second write on a closed one ([c397e09](https://github.com/willow-memory/willow-mcp/commit/c397e0928827dfb8f2fe27906744680fe94a321d))


### Fixed

* **dispatch:** never expose accepted_session_id, refuse empty session_id, bind under lock ([9dc836c](https://github.com/willow-memory/willow-mcp/commit/9dc836cf69da8685a925d6680876449d1242869f))
* **dispatch:** adopt p16/F6/N5-base mutation-killers (Loki ADC80409 rework 3) ([70a2953](https://github.com/willow-memory/willow-mcp/commit/70a2953f7925c2dca38e56570c3589320be4de70))
* **dispatch:** refuse to guess session resolution, close deploy-order and lock gaps (Loki ADC80409 rework 3) ([a925ddc](https://github.com/willow-memory/willow-mcp/commit/a925ddc526339fdab11fb89163cb7dd59d072238))
* **dispatch:** listener opt-in, context-resolved session, write-once rework 2 ([b3d93f2](https://github.com/willow-memory/willow-mcp/commit/b3d93f2f6b5be374927dffcb85f7f8c11ab3102d))
* **dispatch:** mark the cleared-reaccept overwrite gap as TODO(ruling) ([bcee349](https://github.com/willow-memory/willow-mcp/commit/bcee34961772485ee9d4aba4c3b1d522b2db17c5))

## [2.89.0](https://github.com/willow-memory/willow-mcp/compare/v2.88.0...v2.89.0) (2026-09-28)


### Added

* **reloader:** the operator's merge into master is the restart confirm ([3e3e4b9](https://github.com/willow-memory/willow-mcp/commit/3e3e4b9bab1200c319cd7fa3604241dd0687af72))
* **constitutional:** sealed-amendment path for syscall-table row modifications ([e09146c](https://github.com/willow-memory/willow-mcp/commit/e09146c3242439e1f1afa421a16695c33d77ab04))


### Fixed

* **reloader:** pin ruling text hash, fix L1 dedup, resolve F4 (Loki PASS 0D8EA229) ([386a6de](https://github.com/willow-memory/willow-mcp/commit/386a6de7002adf6dbedf19aa838bbca529c8af2d))
* **constitutional:** tighten the amend-line parser, adopt Loki's isolation tests, fail-closed Store(), fix docstrings ([0912c8f](https://github.com/willow-memory/willow-mcp/commit/0912c8f34f9d1b8417c60ef0952630a8324cd311))
* **reloader:** rework merge-is-confirm takeover path after Loki REVISE F0C19708 ([650e76d](https://github.com/willow-memory/willow-mcp/commit/650e76d90d9fbd22beafd63b2aced145b3d9b1af))
* **reloader:** name the held who-may-merge gap with a TODO(ruling) ([ed8df5c](https://github.com/willow-memory/willow-mcp/commit/ed8df5cb3547fd809bbcd1c4a608c618f8e43791))
* **reloader:** rework merge-is-confirm after Loki FAIL 40F02AAD ([f84eb96](https://github.com/willow-memory/willow-mcp/commit/f84eb96975deb9966a2331239f1f57e12332fb60))
* **constitutional:** bind the sealed-amendment authority to the sealed text ([85da8fb](https://github.com/willow-memory/willow-mcp/commit/85da8fb1b1d88289576adac453c984585f193b65))

## [2.88.0](https://github.com/willow-memory/willow-mcp/compare/v2.87.0...v2.88.0) (2026-09-28)


### Added

* package.upgrade -- brokered offline install of a tagged release into a venv ([d7ac697](https://github.com/willow-memory/willow-mcp/commit/d7ac697cd4009fb71b403950b8d43c38d28c2f23))


### Fixed

* **tests:** reset the in-process rate limiter between tests ([ee926b6](https://github.com/willow-memory/willow-mcp/commit/ee926b69ab80b677126e112a9f24e60bd5950220))

## [2.87.0](https://github.com/willow-memory/willow-mcp/compare/v2.86.1...v2.87.0) (2026-09-28)


### Added

* **gaps:** gap_touching — read-time gaps-touching-these-paths view (B1) ([1cea845](https://github.com/willow-memory/willow-mcp/commit/1cea845af66e01f1fae566305993e53da7ca2d99))

## [2.86.1](https://github.com/willow-memory/willow-mcp/compare/v2.86.0...v2.86.1) (2026-09-28)


### Fixed

* **heartbeat:** close the phantom source, real namespace test, any-non-empty in_kart_sandbox ([702eaed](https://github.com/willow-memory/willow-mcp/commit/702eaed998116945ef3099eac759a54c985fe75b))
* **heartbeat:** a sandboxed task never publishes worker liveness ([720d9b9](https://github.com/willow-memory/willow-mcp/commit/720d9b9d022195ab541bc0747b7efb390b2b8b5e))

## [2.86.0](https://github.com/willow-memory/willow-mcp/compare/v2.85.0...v2.86.0) (2026-09-28)


### Added

* lease_request desk verb; requested_by only from a verified, per-call-scoped credential ([d0a6802](https://github.com/willow-memory/willow-mcp/commit/d0a680248bf9bac2b8ecc2a435003a45c7e328d2))

## [2.85.0](https://github.com/willow-memory/willow-mcp/compare/v2.84.1...v2.85.0) (2026-09-28)


### Added

* unit_status desk verb; install/reload refuse restart loops and dead units ([7c37499](https://github.com/willow-memory/willow-mcp/commit/7c374993eac76dedbd575d160392c19833bd4007))

## [2.84.1](https://github.com/willow-memory/willow-mcp/compare/v2.84.0...v2.84.1) (2026-09-28)


### Fixed

* an egress lease is a scope, not an entry blocker ([89cd018](https://github.com/willow-memory/willow-mcp/commit/89cd018a0b500c283f1485dcc96cc1fcfbc8fb5c))

## [2.84.0](https://github.com/willow-memory/willow-mcp/compare/v2.83.0...v2.84.0) (2026-09-27)


### Added

* **node9:** shadow mode — side-effect-free node9 verdicts beside the willow gates, shape-only HMAC ledger ([2628d47](https://github.com/willow-memory/willow-mcp/commit/2628d47cca56d662c5883b4cab50fb7030f98354))

## [2.83.0](https://github.com/willow-memory/willow-mcp/compare/v2.82.0...v2.83.0) (2026-09-27)


### Added

* **manifest-grant:** widen grammar for federated mcp:<id>:<tool> grants ([044e024](https://github.com/willow-memory/willow-mcp/commit/044e0247d512268faaedf5bed91ea504a8db4421))


### Fixed

* **manifest-grant:** safe reason formatting; UnicodeDecodeError to EUNREACH before ValueError ([0b0f59a](https://github.com/willow-memory/willow-mcp/commit/0b0f59afca525a9bba0ad5c678de0fd1b7981366))
* **manifest-grant:** any exception mid-seat-loop rolls back every earlier seat ([862da40](https://github.com/willow-memory/willow-mcp/commit/862da408ecf52f630ea64a3fe004e87bf3b216ac))
* **manifest-grant:** edrift only for a revoked federated server, EINVAL otherwise ([9c4246e](https://github.com/willow-memory/willow-mcp/commit/9c4246ebcbd27389ed9b3aa06249172621b9d415))
* **manifest-grant:** federated-grant rollback must not re-check the registry on revoke ([63eb334](https://github.com/willow-memory/willow-mcp/commit/63eb33418792caf593a949dc8a13ae490d0c5564))

## [2.82.0](https://github.com/willow-memory/willow-mcp/compare/v2.81.3...v2.82.0) (2026-09-23)


### Added

* **federation:** exempt loopback Jeles tools from net lease ([7744060](https://github.com/willow-memory/willow-mcp/commit/7744060c72e94af6ff4f932157f16baa7e2a16ac))


### Fixed

* **tests:** accept prose tool_denied strings in federation grant test ([53afb2d](https://github.com/willow-memory/willow-mcp/commit/53afb2d30ff033bf6ccf4fb3f1a2fb425c60ee6a))
* **hooks:** keep repo pre_tool_use.py in sync with bundle twin ([76d78c8](https://github.com/willow-memory/willow-mcp/commit/76d78c8b6e471679195e948e6223dda0e4817e65))

## [2.81.3](https://github.com/willow-memory/willow-mcp/compare/v2.81.2...v2.81.3) (2026-09-23)


### Fixed

* **worker:** narrow the permanent-refusal set per Loki 615C332F ([5e5802b](https://github.com/willow-memory/willow-mcp/commit/5e5802b3cb8a4ac7a55f5d750dab6b844a2245d6))
* **worker:** raise the kartikeya floor to 0.3.2, make permanent refusals terminal ([5a9afec](https://github.com/willow-memory/willow-mcp/commit/5a9afec5384769495a0d417c4b1173884f79a23b))
* **task_submit:** amend allow_localhost retirement per Loki 506FD78E ([7b491cc](https://github.com/willow-memory/willow-mcp/commit/7b491cc0610abcf6cce0aa01dbdd6e8944b1b414))
* **task_submit:** retire allow_localhost — it granted full internet with no lease ([57b2cc1](https://github.com/willow-memory/willow-mcp/commit/57b2cc1151528e635285c1c766e0a81e545af0e6))

## [2.81.2](https://github.com/willow-memory/willow-mcp/compare/v2.81.1...v2.81.2) (2026-09-23)


### Fixed

* **seed:** escape the sealed pair id (and created_at) in boot refusal text ([cbfce61](https://github.com/willow-memory/willow-mcp/commit/cbfce61b61a366bd09e798ead8e41c14360ac601))
* **seed:** name refused seals at boot, bound the ancestor fallback at the git root ([7f274ba](https://github.com/willow-memory/willow-mcp/commit/7f274ba78fcdf246d42cbf26ad72718140df8711))
* **seed:** a real signature, and exact project resolution, for the boot lanes ([c15a962](https://github.com/willow-memory/willow-mcp/commit/c15a9622a5fdb0f4bb0adc78e49fbcf2beda4f6a))
* **seed:** trust gate and project scope for the memory-corrections boot lane ([561f0e3](https://github.com/willow-memory/willow-mcp/commit/561f0e3e1b8f6ae648e0e8793a239c173c215a3a))
* **seed:** seed_corpus_corrections reads frontmatter type, not filename ([6203af2](https://github.com/willow-memory/willow-mcp/commit/6203af2c5b3f36c309da68df077646118bfdfba3))

## [2.81.1](https://github.com/willow-memory/willow-mcp/compare/v2.81.0...v2.81.1) (2026-09-23)


### Fixed

* **pgp:** fresh-install deadlock, and drop the broker-settable trust path ([80540aa](https://github.com/willow-memory/willow-mcp/commit/80540aac5755a027156de1d96ec48b40ca66c0e6))
* **pgp:** move trust.env into the vault, break the install-1d deadlock ([5960280](https://github.com/willow-memory/willow-mcp/commit/5960280e1ec983b840720a2ba1390a7e7dbaaa01))
* **pgp:** enforcement off only when the trust owner wrote it down (N2/N6) ([1eccae7](https://github.com/willow-memory/willow-mcp/commit/1eccae79104a8383d6c23fde7b18b3948f9b6b46))
* **pgp:** trust config splits from secrets, fails closed, never crashes boot ([438a050](https://github.com/willow-memory/willow-mcp/commit/438a0503fec52cee6d13b8fec0223c456174821a))
* **pgp:** WILLOW_PGP_FINGERPRINT resolves from one source, refuses on conflict ([a055d7b](https://github.com/willow-memory/willow-mcp/commit/a055d7b7deeae794e53d41efa43367c141b040c6))

## [2.81.0](https://github.com/willow-memory/willow-mcp/compare/v2.80.0...v2.81.0) (2026-09-23)


### Added

* **session-end:** stage-1 corpus-lens + reconciler stub receipts ([90897fc](https://github.com/willow-memory/willow-mcp/commit/90897fc1d8aef211e84909321faea39feb5f2e8d))


### Fixed

* **test:** drop allow_localhost from forged/reclaimed net-deny cases ([200ce45](https://github.com/willow-memory/willow-mcp/commit/200ce45b004816da4907703120b9335cc23743b9))

## [2.80.0](https://github.com/willow-memory/willow-mcp/compare/v2.79.0...v2.80.0) (2026-09-23)


### Added

* **unit-ops:** broker Kart unit enable without D-Bus in the sandbox ([a05de37](https://github.com/willow-memory/willow-mcp/commit/a05de373f20bc7310bd22caac7908dd1ec6450b8))


### Fixed

* **unit-ops:** classify fleet_read; bump tool counts; re-render skills ([d19f536](https://github.com/willow-memory/willow-mcp/commit/d19f536572d612a6975c26bc73807386a1986ae8))

## [2.79.0](https://github.com/willow-memory/willow-mcp/compare/v2.78.0...v2.79.0) (2026-09-22)


### Added

* **envelope:** add envelope.ratify trust-owner verb (gap d3f79320ccb5) ([0ee7ef1](https://github.com/willow-memory/willow-mcp/commit/0ee7ef1654d801bf1ad9aaf1c97216694d31ae15))


### Fixed

* **envelope:** convert envelope.ratify to the carried sealed row; bind pair_id (Loki 229BE2C1 R2+R3) ([0dbcacd](https://github.com/willow-memory/willow-mcp/commit/0dbcacdce16a500596353bd5d9250864ba84f25b))
* **server:** apply half stops reading nestor.db; fix pending/ listing swallow ([1f2747e](https://github.com/willow-memory/willow-mcp/commit/1f2747e66dba44247e2e9318de7cb4d9897411c2))
* **envelope:** bind the seal to the grant's content, not just its name (Loki BDC2B0F2) ([0098b41](https://github.com/willow-memory/willow-mcp/commit/0098b418e2825d1edf96c3b0fa78ddaf72ae7662))
* **server:** the apply half must not inherit the broker's uid assumptions at import ([4d35055](https://github.com/willow-memory/willow-mcp/commit/4d3505537cc59b04b41f6cfab9a8590c8f4cc9a9))
* **envelope:** update tool-count prose and row-density test for row 24 ([ee27385](https://github.com/willow-memory/willow-mcp/commit/ee273853fb521cd9c12055bc493c6735dcc74194))
* **reloader:** exhaust the at-HEAD scan, name stale seals, consume all sealed candidates at a sha ([6c6a5ec](https://github.com/willow-memory/willow-mcp/commit/6c6a5ec3c5c9ae374d04baa619eca07c7d35a99f))
* **reloader:** match a seal to what was confirmed, not the newest row ([3013146](https://github.com/willow-memory/willow-mcp/commit/3013146786028455e32d85c046174f49b0488b9e))

## [2.78.0](https://github.com/willow-memory/willow-mcp/compare/v2.77.0...v2.78.0) (2026-09-22)


### Added

* **deploy:** register migration (F1/F2), servers.json re-sign (F3), preflight fixes (F7) ([013aa74](https://github.com/willow-memory/willow-mcp/commit/013aa742a5959abfa56af1dae0c707e647369888))
* **envelopes:** trust-owner-owned register, split proposals sidecar (F1/F2, sealed 31f5d3af) ([c4017ab](https://github.com/willow-memory/willow-mcp/commit/c4017ab5978e14fe1caa014ee3f4f4a7dc6a3706))
* **deploy:** manifest-grant system-unit installer (pair 1fdfbdf3 / 1bd6fd29) ([de8f851](https://github.com/willow-memory/willow-mcp/commit/de8f851fce128fcef8a184b01492b574a984fc15))
* **manifest-grant:** four more trust-owner verbs (envelope.revoke, manifest.retire, manifest.create, federation.ratify) ([c4e2ed8](https://github.com/willow-memory/willow-mcp/commit/c4e2ed8fa2ca561167ea36476c00cd963c7b5291))
* **manifest-grant:** generalize the request/apply queue for more verbs ([2f5ed60](https://github.com/willow-memory/willow-mcp/commit/2f5ed609a39283212d8ed42a4950cfd8a7fe6644))


### Fixed

* **deploy:** quote install.sh's remaining unquoted expansions (SC2086) ([b23728d](https://github.com/willow-memory/willow-mcp/commit/b23728d9846bfd77fc23295682f8c80412f45837))
* **envelopes:** ratify() write order and umask-safe sidecar mkdir (T1/T2) ([29a60bf](https://github.com/willow-memory/willow-mcp/commit/29a60bf88e5b9f14848329903054d45bd54446ca))
* **manifest-grant:** trust-owner-owned constitutional/ directory, broker proposals sidecar (R1/R2/R3) ([312f979](https://github.com/willow-memory/willow-mcp/commit/312f979c5243199c81e0351470060dfe06d14c08))
* **manifest-grant:** F3 backstop, F5 orchestrator collision, F6 test coverage (Loki BFCC5C79) ([03077d1](https://github.com/willow-memory/willow-mcp/commit/03077d18bc3e69165763f0cb4b331de6409d2ab8))
* **manifest-grant:** renumber rows 19-22 to 20-23 (Loki BFCC5C79, F4) ([9727c7d](https://github.com/willow-memory/willow-mcp/commit/9727c7dc6eb9618f7168cedeacf984f0d1c5d65a))

## [2.77.0](https://github.com/willow-memory/willow-mcp/compare/v2.76.0...v2.77.0) (2026-09-22)


### Added

* **reloader:** restart the broker on an env change, not only a pull ([5f9933c](https://github.com/willow-memory/willow-mcp/commit/5f9933c5a5890e8be9713e6cd8af52338e155789))


### Fixed

* **reloader:** rework 3 for Loki BE590C53 — resolve WILLOW_KEYRING from the net-signer unit's own environment, refuse to render an unstaged ring, catch KeyringError as unreachable ([2a11d76](https://github.com/willow-memory/willow-mcp/commit/2a11d767aafe0252f392d3e694ed18190f0327d5))
* **reloader:** rework 2 for Loki 747B0C04 — reloader unit names a public keyring, source-flap and missing-env are unreachable not diffs, no per-key change claim, EUNREACH blocks a sealed pull, EPARTIAL waits ([ff19dc2](https://github.com/willow-memory/willow-mcp/commit/ff19dc23590ab16e94b7481a46eabf6948675a4a))
* **reloader:** rework 1 for Loki E79FCAE7 — no per-key oracle, real seal verification, stale-not-stuck, all-open-triggers-sealed ([eacdd15](https://github.com/willow-memory/willow-mcp/commit/eacdd1519d06ac3a624955cc1f090b0e9178719a))

## [2.76.0](https://github.com/willow-memory/willow-mcp/compare/v2.75.0...v2.76.0) (2026-09-22)


### Added

* **gate:** the steward as its own principal (willow-bot) ([2fbfd4e](https://github.com/willow-memory/willow-mcp/commit/2fbfd4ea7061daa06fc3693a772cbc91ef9a012c))
* **gaps:** gap_get and gap_list query/since/topic-prefix/brief (gap 1477ebb2bc35) ([d93a677](https://github.com/willow-memory/willow-mcp/commit/d93a6779104617ad19cbcab05ade804d8907b03d))


### Fixed

* **fleet-seams:** CI fix for #619 -- manifest permissions + robust sig test ([b302927](https://github.com/willow-memory/willow-mcp/commit/b302927cd88fbecdf541a043f19b0c35a0024fa3))
* **gate:** steward groups excluded from the ask-queue's narrowest-scope pick ([2958fa9](https://github.com/willow-memory/willow-mcp/commit/2958fa959db3ca613667b44eba6c3325321580c9))
* **gate:** rework steward groups against the real tick.py verb list ([246b1d1](https://github.com/willow-memory/willow-mcp/commit/246b1d1a8398be724acd6125ba1d5a6bc77d87dd))
* **gaps,envelope,handoff:** rework 2 per Loki EB30E84F ([e535301](https://github.com/willow-memory/willow-mcp/commit/e5353018453c42ae0194ad4e50dbd2d3fe7429a8))
* **gate:** steward_sweep/steward_enqueue recognized by the self-grant regex ([0f128f9](https://github.com/willow-memory/willow-mcp/commit/0f128f9d8a8aa053f9c338af9ce5f7ff728fff94))
* **gate:** classify gitsync_sweep/git_pull_execute drift from the split ([60ded52](https://github.com/willow-memory/willow-mcp/commit/60ded52592fde38b479593ff3767c2216ae52cf4))
* **handoff,envelope,fleet-seams:** rework per Loki 23CAD2B4 ([9f425c5](https://github.com/willow-memory/willow-mcp/commit/9f425c5086c5ec2247a089a552452014bc0b9972))
* **fleet-seams:** provision the jeles-corpus organ manifest fixture ([bd88842](https://github.com/willow-memory/willow-mcp/commit/bd888422fcb907e3003196be468b0817daefc967))
* **envelope:** retire_sweep retires on expires_at, clips counted rows to budget ([93423f0](https://github.com/willow-memory/willow-mcp/commit/93423f0f40d0567df26c1b5904e907f120f5a6de))
* **handoff:** handoff_write_v4 refuses unknown fields and empty findings by name ([a967f0f](https://github.com/willow-memory/willow-mcp/commit/a967f0f62e739538fa82ce4fc61b49f44338ba4c))

## [2.75.0](https://github.com/willow-memory/willow-mcp/compare/v2.74.0...v2.75.0) (2026-09-22)


### Added

* **federation:** filter federation_call rows by caller exposure tier; refuse dispatch to retired jeles seat ([1799da6](https://github.com/willow-memory/willow-mcp/commit/1799da63b8670592a38c35bb8d2d94231174aba5))


### Fixed

* **federation:** unmarked singletons are rows too, unconfigured tier is the transport ceiling, withheld marker names its tier ([528ef68](https://github.com/willow-memory/willow-mcp/commit/528ef68754257ad9127b57b6253ca578543e873b))
* **federation:** exposure tier is a ceiling with public as fail-closed default, transport-capped, filter recurses to any depth ([a2922e4](https://github.com/willow-memory/willow-mcp/commit/a2922e4e5cfb5290288c76cde069fa1974a5d69f))

## [2.74.0](https://github.com/willow-memory/willow-mcp/compare/v2.73.0...v2.74.0) (2026-09-21)


### Added

* **envelope:** retirement sweep for spent/merged envelopes ([5fbf959](https://github.com/willow-memory/willow-mcp/commit/5fbf95907ab4e15eff859243f90a40315b1b4d77))


### Fixed

* **envelope:** a zero clipped timeout ends the call, not the row (Loki D44CA29B) ([eacb12d](https://github.com/willow-memory/willow-mcp/commit/eacb12d1b9d31ff0ea17fa3a90a4d81eb753fe32))
* **envelope:** add sweep cursor and per-row deadline (Loki re-audit D81165E5) ([4c4b928](https://github.com/willow-memory/willow-mcp/commit/4c4b9285bc9d2f6fd7286c616ece1c041dd7a18a))
* **envelope:** rework retirement sweep per Loki's findings (9494D3AF) ([6a8b719](https://github.com/willow-memory/willow-mcp/commit/6a8b71913937b7b2185abdd83c86f632728e4327))

## [2.73.0](https://github.com/willow-memory/willow-mcp/compare/v2.72.0...v2.73.0) (2026-09-21)


### Added

* **diagnostic:** per-app security-signal summary over the receipt log ([c8ebfa5](https://github.com/willow-memory/willow-mcp/commit/c8ebfa52407da6474317186641149839eca33952))

## [2.72.0](https://github.com/willow-memory/willow-mcp/compare/v2.71.0...v2.72.0) (2026-09-21)


### Added

* **install_audit:** pre-exec CVE gate on package-install task bodies ([f2a01df](https://github.com/willow-memory/willow-mcp/commit/f2a01df8c54691669075bec7d04705302fc649c6))

## [2.71.0](https://github.com/willow-memory/willow-mcp/compare/v2.70.0...v2.71.0) (2026-09-21)


### Added

* **external_guard:** Muzzle — fence tool output in a per-result nonce boundary ([33907f1](https://github.com/willow-memory/willow-mcp/commit/33907f11b5c4ee859643674541a9dd9ea61e5713))

## [2.70.0](https://github.com/willow-memory/willow-mcp/compare/v2.69.1...v2.70.0) (2026-09-21)


### Added

* **web_fetch:** pin the outbound connection to the vetted IP; receipt egress denials ([30b581e](https://github.com/willow-memory/willow-mcp/commit/30b581e661828c47c40250f4347e58f4fcd55b2d))

## [2.69.1](https://github.com/willow-memory/willow-mcp/compare/v2.69.0...v2.69.1) (2026-09-21)


### Fixed

* **deploy:** manifest-grant unit strips the Nestor-product keys it never reads, adds process hardening ([1d4b28a](https://github.com/willow-memory/willow-mcp/commit/1d4b28ac0e5e8a7d7d6407a7b04cb765fab35339))
* **deploy:** manifest-grant unit reads the keyring and fingerprint from the env file, not baked placeholders ([1eec700](https://github.com/willow-memory/willow-mcp/commit/1eec70094759fa8fb51b001ea74ed45fb2ce6e84))

## [2.69.0](https://github.com/willow-memory/willow-mcp/compare/v2.68.0...v2.69.0) (2026-09-21)


### Added

* **envelopes:** EREGISTRY when the resolved registry is not the home's own ([ee2dd14](https://github.com/willow-memory/willow-mcp/commit/ee2dd14229fb5cf899c03dcf888bb0a96a899cb8))
* **dispatch:** dispatch_withdraw, and a bare session_enter binds nothing ([3217b4b](https://github.com/willow-memory/willow-mcp/commit/3217b4b4dcf9281daa34aec60779d7664dce796a))
* **dispatch:** cited-packet read for auditors and reworkers ([22636c6](https://github.com/willow-memory/willow-mcp/commit/22636c62f4fb95b85a8a9e0e3fdd7d49e4b08b83))


### Fixed

* **tests:** pin the desk fixture's app_id instead of trusting ambient WILLOW_APP_ID ([a568236](https://github.com/willow-memory/willow-mcp/commit/a5682361fdb544f0100746348bcdb95361213008))
* **db:** get_pg honors PGUSER before falling back to the OS account ([905592f](https://github.com/willow-memory/willow-mcp/commit/905592f8a1df58967f9ab6a919e3ffe174c71aa5))
* **docs:** tool counts follow dispatch_withdraw ([446192c](https://github.com/willow-memory/willow-mcp/commit/446192c7617bbcfcc509cf0bb49b73c32d0aab3a))
* **dispatch:** a citation vouches only from an entitled sender; no self-send ([24c5a38](https://github.com/willow-memory/willow-mcp/commit/24c5a38d4c05ab3872fed11522607ca1c69f83df))

## [2.68.0](https://github.com/willow-memory/willow-mcp/compare/v2.67.0...v2.68.0) (2026-09-21)


### Added

* **governance:** add manifest.grant broker verb (verb 18) ([d050ab8](https://github.com/willow-memory/willow-mcp/commit/d050ab8c044b88fa88aa489309324d3cd7dfcd2b))


### Fixed

* **manifest-grant:** close Loki audit 5 limits (FRANK replay check, stale-lock TOCTOU, wording) ([37b0a3a](https://github.com/willow-memory/willow-mcp/commit/37b0a3a08623e35c93b7ea33fcafef279ba89e42))
* **manifest-grant:** rework 4 — pair-bound citations, unit honesty, retry ([9302505](https://github.com/willow-memory/willow-mcp/commit/93025054fc49475642e59cd069675ce95c4ddc4c))
* **manifest-grant:** rework 3 — seal age is not a lease, sign the request, re-verify at apply ([10e9365](https://github.com/willow-memory/willow-mcp/commit/10e9365cf8c08bf19b802cb2d0dbe70dcea16a95))
* **manifest-grant:** rework write path onto manifest_admin, bind grant to the seal ([3bb2317](https://github.com/willow-memory/willow-mcp/commit/3bb2317ebcb9bb14ba97b4be93ae18b8923fb054))


### Changed

* **manifest-grant:** split into request/apply, verify the seal for real ([b4b848e](https://github.com/willow-memory/willow-mcp/commit/b4b848e87714b497fe8abae5dd866cd825090e2b))

## [2.67.0](https://github.com/willow-memory/willow-mcp/compare/v2.66.0...v2.67.0) (2026-09-21)


### Added

* **pr_checks_read:** extract the CI failure block from the full job log ([8132f12](https://github.com/willow-memory/willow-mcp/commit/8132f125e6681be4de163ad35d1c5a90a3d9ccf9))


### Fixed

* **pr-checks:** blob-hop 4xx on the suffix Range retries once with no Range, docstring records Loki's limits ([b58b8a3](https://github.com/willow-memory/willow-mcp/commit/b58b8a3f8ceb82b201568af1bb9dfbab5117cee3))
* **pr-checks:** closed-block trim keeps the tail, block-close is banner-anchored, id/marker parsing tightened ([c867cf1](https://github.com/willow-memory/willow-mcp/commit/c867cf1b03340bb02cdd09ab001b752d76707869))
* **pr-checks:** keep the log tail, close unclosed pytest blocks, fix ERRORS/parametrize/underscore-banner extraction ([56848fe](https://github.com/willow-memory/willow-mcp/commit/56848fe110f855bf47ec0ddd89d397116a08f88c))

## [2.66.0](https://github.com/willow-memory/willow-mcp/compare/v2.65.0...v2.66.0) (2026-09-21)


### Added

* **deploy:** nestor-ui.service template for unit.install ([a25e0aa](https://github.com/willow-memory/willow-mcp/commit/a25e0aacb8c983d0ea049affc35a7daf559365d4))
* **hooks:** refuse an Agent spawn without the sealed model pin ([864f45b](https://github.com/willow-memory/willow-mcp/commit/864f45b92785301921677e0b708cadb968330b93))


### Fixed

* **hooks:** spawn guard closes Loki's pass-4 shapes — quoted comma-start, stray paren, string prefixes, markdown, curly possessive, case ([36510de](https://github.com/willow-memory/willow-mcp/commit/36510de18b39102be7c5a8e5dfadeeba20bdd4d9))
* **deploy:** harden nestor-ui.service template per Loki's rework audit ([af76cc4](https://github.com/willow-memory/willow-mcp/commit/af76cc4725d21e2d197ed482ece3335155ea5a3a))
* **hooks:** close three more regex-boundary defects in the Agent-spawn guard ([bee9881](https://github.com/willow-memory/willow-mcp/commit/bee988154e69d510e6749c9402746f060b781005))
* **hooks:** close four regex-boundary defects in the Agent-spawn guard ([c39c4b2](https://github.com/willow-memory/willow-mcp/commit/c39c4b29c2e9d07b43dc16ac26dcac5962ce9ea8))
* **hooks:** rework the Agent-spawn detector after Loki's audit ([6d88e73](https://github.com/willow-memory/willow-mcp/commit/6d88e7360ed47710cb8e72f7b4b43b556123576d))

## [2.65.0](https://github.com/willow-memory/willow-mcp/compare/v2.64.0...v2.65.0) (2026-09-21)


### Added

* **gaps:** gap_retopic moves a gap under a new topic with its history on the record ([5a5f46b](https://github.com/willow-memory/willow-mcp/commit/5a5f46b55fd0d932e89915e0bf5cba06c05285c0))
* **github-app:** a missing App permission files one named human_required item ([4a54330](https://github.com/willow-memory/willow-mcp/commit/4a54330cfc7bd879d227e873e00106b32b4ca02a))
* **schema:** a confirmed mapping extends to a new seat on the same (database, table) ([bc57a26](https://github.com/willow-memory/willow-mcp/commit/bc57a26d7a4d2a7c8072e3b62fff5596c690c567))
* **pr_open:** record who asked — opened_by in the receipt and a watch row for the steward ([5a6a570](https://github.com/willow-memory/willow-mcp/commit/5a6a570245b4361328dbfc6a80681b60d03cfe9a))


### Fixed

* **docs:** tool counts in prose follow #588 and #590 ([962e7d3](https://github.com/willow-memory/willow-mcp/commit/962e7d3b25e79760921b78764254a8795b8a5fb6))
* **schema,github-app:** extend on columns not metadata; a sibling must be a seeded seat; pr_update checks pull_requests ([53a4b85](https://github.com/willow-memory/willow-mcp/commit/53a4b85f55d79aea513648908c3951376da189b2))
* **hooks:** gap_retopic joins _SEAT_WRITE_TOOLS in both hook copies ([71694f4](https://github.com/willow-memory/willow-mcp/commit/71694f4cce418cc4aaf58aa783d5c1b29a7d60be))

## [2.64.0](https://github.com/willow-memory/willow-mcp/compare/v2.63.0...v2.64.0) (2026-09-21)


### Added

* **mcp:** unit_install_execute — brokered systemd --user install from a tracked template (verb 17) ([39a278c](https://github.com/willow-memory/willow-mcp/commit/39a278c6b83decfef103b4f3edc2312d9849b54e))
* **governance:** syscall-table row 17 — unit.install (sealed 197aafa5) ([5e217d2](https://github.com/willow-memory/willow-mcp/commit/5e217d2e87b40a18e96e7debe6ad018eda507322))


### Fixed

* **mcp:** unit_install — [Unit] start-dependencies are judged; refusals name the unit (Loki 1AEBF250) ([3584045](https://github.com/willow-memory/willow-mcp/commit/3584045243df91da2a185316ec64947ad3f04ca4))
* **mcp:** unit_install — every name an enable creates or starts is judged by the bounds (Loki 0B774ED3) ([f9871bd](https://github.com/willow-memory/willow-mcp/commit/f9871bddfa85d104722590e137e618e45ad4d789))
* **mcp:** unit_install — a timer activates only the unit it ships with; continuation lines; origin-only; bounded backups (Loki 02195799) ([18ccec8](https://github.com/willow-memory/willow-mcp/commit/18ccec85dc27d50271c9392f502cd704f2f3f783))
* **mcp:** unit_install enforces the seal on what is installed, not on the argument (Loki FECF6FED) ([83df315](https://github.com/willow-memory/willow-mcp/commit/83df3153300e6903ebe1ba1f848694a764d3f4ce))

## [2.63.0](https://github.com/willow-memory/willow-mcp/compare/v2.62.0...v2.63.0) (2026-09-21)


### Added

* **handoff:** a green claim names its linter, judged against the CI pin ([74652f0](https://github.com/willow-memory/willow-mcp/commit/74652f0ad33700b59a11da77cdb9c0d8d7630e95))


### Fixed

* **ci_lint_pin:** runtime versions are not ruff's; pin wording in a clause names the pin; outcome-first is judged; scope stated; adversarial set pinned ([c25eec0](https://github.com/willow-memory/willow-mcp/commit/c25eec0bcb987795ba0f97bd213f8d1a3934be93))
* **ci_lint_pin:** inheritance needs a run of the same tool and a clause with no version of its own ([e1e297c](https://github.com/willow-memory/willow-mcp/commit/e1e297c2f270231abd20567b4dc8cd88a85923b1))
* **ci_lint_pin:** possessive ruff's is a name; skipped is a disclaimer only beside the tool; one-run report halves inherit the version ([2a4cb11](https://github.com/willow-memory/willow-mcp/commit/2a4cb116a94637aaa706847d65fa36e05bab8930))
* **ci_lint_pin:** judge every claim; strip quoted spans; look back three clauses ([a553031](https://github.com/willow-memory/willow-mcp/commit/a55303134769def5bf5a2b002bad297062268021))
* **ci_lint_pin:** clean word is a lint-outcome phrase; look back one clause for the linter ([4fbcfc0](https://github.com/willow-memory/willow-mcp/commit/4fbcfc074d272b2ef3488bbe0f97a131daafa297))
* **ci_lint_pin:** judge only a claim of lint-clean, by clause; parse pyproject pins ([45d8f99](https://github.com/willow-memory/willow-mcp/commit/45d8f99b5cf89b46cc1dc8b6b974da99eacb8fc7))

## [2.62.0](https://github.com/willow-memory/willow-mcp/compare/v2.61.0...v2.62.0) (2026-09-21)


### Added

* **mcp:** net_authority_drain — the verb that runs the seal-driven tick; net_signer install says what is missing (6031199ac4e1) ([4cace3c](https://github.com/willow-memory/willow-mcp/commit/4cace3caffe322b855158508ae8c303bbf0e492f))

## [2.61.0](https://github.com/willow-memory/willow-mcp/compare/v2.60.0...v2.61.0) (2026-09-20)


### Added

* **mcp:** egress authority is seal-driven — held rows, one sealable line, a signer as the key owner (c8572a92) ([ecf04c7](https://github.com/willow-memory/willow-mcp/commit/ecf04c79d3dd007962b3b3151f8052912ce85ba8))


### Fixed

* **mcp:** the seal carries the task text; the signer derives the hash (6b305258) ([b3e419c](https://github.com/willow-memory/willow-mcp/commit/b3e419c3f2da64d6ce1866be6c2b8621377db1cc))

## [2.60.0](https://github.com/willow-memory/willow-mcp/compare/v2.59.0...v2.60.0) (2026-09-20)


### Added

* **mcp:** notifications/tools/list_changed — declared, sent, inked (ab9b55dd) ([af53b47](https://github.com/willow-memory/willow-mcp/commit/af53b4774887ea8f3f3e761cafbc923e25fe3d64))


### Fixed

* **mcp:** tools/list_changed counts only what could arrive (Loki rework of af53b47) ([8fa3409](https://github.com/willow-memory/willow-mcp/commit/8fa34091448ee659baf236b5944edbb90d807b65))

## [2.59.0](https://github.com/willow-memory/willow-mcp/compare/v2.58.0...v2.59.0) (2026-09-20)


### Added

* **mcp:** willow-mcp-reloader unit — restart the broker onto a sealed pull receipt (e961aff8) ([e148202](https://github.com/willow-memory/willow-mcp/commit/e148202b7e8c48d6028b432e0e66b09c20fba743))

## [2.58.0](https://github.com/willow-memory/willow-mcp/compare/v2.57.0...v2.58.0) (2026-09-20)


### Added

* **dispatch:** log routing lane and dispatch outcome-quality ([e13e123](https://github.com/willow-memory/willow-mcp/commit/e13e123ab77d975a23b30acf6695312ed61c83c6))
* **nest:** human negative-correction path for the embedding classifier ([cdea200](https://github.com/willow-memory/willow-mcp/commit/cdea2001bfbd2311a686fb77b4883f568de631a4))
* **kb:** persist verification outcomes to a durable log ([0f293df](https://github.com/willow-memory/willow-mcp/commit/0f293dfcca93c22d7a634b2755ca280a5797dab4))
* **nest:** add unified training-example schema ([a48f226](https://github.com/willow-memory/willow-mcp/commit/a48f226ac5e6581382c0d1fbb9423358144f446d))

## [2.57.0](https://github.com/willow-memory/willow-mcp/compare/v2.56.1...v2.57.0) (2026-09-19)


### Added

* **nest:** escalation log durable per row; nest_scan walks a window ([27798f3](https://github.com/willow-memory/willow-mcp/commit/27798f34a2caa7a4efe3eb5aec7294a78c97774d))

## [2.56.1](https://github.com/willow-memory/willow-mcp/compare/v2.56.0...v2.56.1) (2026-09-19)


### Fixed

* **seal:** the watcher resolves the ledger the way the sealer does ([20a5683](https://github.com/willow-memory/willow-mcp/commit/20a56834dc53fbcf6e098ed38e49f8526a4d4388))

## [2.56.0](https://github.com/willow-memory/willow-mcp/compare/v2.55.0...v2.56.0) (2026-09-19)


### Added

* **seal:** seal_drain — the seal watch as one tick of the steward ([306c6d8](https://github.com/willow-memory/willow-mcp/commit/306c6d8031f46178ebf9abec7a904c2ef3a45d79))

## [2.55.0](https://github.com/willow-memory/willow-mcp/compare/v2.54.1...v2.55.0) (2026-09-18)


### Added

* **nest:** log every tier-3 escalation; self-training loop reachable from nest_scan ([0a71c83](https://github.com/willow-memory/willow-mcp/commit/0a71c834ea2ed7685663f381daa8516060cf5475))

## [2.54.1](https://github.com/willow-memory/willow-mcp/compare/v2.54.0...v2.54.1) (2026-09-17)


### Fixed

* **hooks:** resolve seat from .mcp.json; refuse env mismatch ([0e642e9](https://github.com/willow-memory/willow-mcp/commit/0e642e9594163778a7bcd460f24353505e69b095))
* **hooks:** drop collection aliases outside store_scope ([9e72916](https://github.com/willow-memory/willow-mcp/commit/9e729162852d96611ea9f867978f8c67518c166e))
* **hooks:** block python3 - << in bash routing ([4589c69](https://github.com/willow-memory/willow-mcp/commit/4589c69980ecf55799a730c676bd3f1d29803122))

## [2.54.0](https://github.com/willow-memory/willow-mcp/compare/v2.53.0...v2.54.0) (2026-09-17)


### Added

* **mcp:** pr_update_execute — brokered PR title/body/label edit (verb 16) ([c6d382b](https://github.com/willow-memory/willow-mcp/commit/c6d382b06b01c52a0b0c14d3b4625e2ad72529f1))
* **governance:** syscall-table row 16 — pr.update (sealed 783bab4e) ([e203d75](https://github.com/willow-memory/willow-mcp/commit/e203d7540917f37fe89f34bf7470dab4af0d97e7))

## [2.53.0](https://github.com/willow-memory/willow-mcp/compare/v2.52.1...v2.53.0) (2026-09-16)


### Added

* **server:** register pr_checks_read beside bot_status (gap a50c3d9c9a71) ([8cedd05](https://github.com/willow-memory/willow-mcp/commit/8cedd056866baa5288709ce916108996a653b10c))
* **pr_checks:** read-only broker verb for red CI checks (gap a50c3d9c9a71) ([3e33b02](https://github.com/willow-memory/willow-mcp/commit/3e33b022bb0b8a5918139bfbf4e190c2cd6cf8a6))


### Fixed

* **constitutional:** read the shipped bundle table plainly, ink every refusal ([b98b149](https://github.com/willow-memory/willow-mcp/commit/b98b14952603a8322c002f087988d738709d42c9))

## [2.52.1](https://github.com/willow-memory/willow-mcp/compare/v2.52.0...v2.52.1) (2026-09-16)


### Fixed

* **paths:** route bot_status and pull_executor off raw ~/.willow ([0d7b38f](https://github.com/willow-memory/willow-mcp/commit/0d7b38fa1cb6db8feefa1e96d815aa492f81d4d8))
* **pull_executor:** resolve gitsync trigger clones case-insensitively ([0436787](https://github.com/willow-memory/willow-mcp/commit/0436787d769e030c15fa1a7f944562afeec2f84b))

## [2.52.0](https://github.com/willow-memory/willow-mcp/compare/v2.51.0...v2.52.0) (2026-09-16)


### Added

* **mcp:** seal-driven live-table sync for the syscall table ([d039670](https://github.com/willow-memory/willow-mcp/commit/d0396707591a19e172832fad3fd32b0aad5d4748))
* **mcp:** unit_reload_execute — brokered systemd --user restart (verb 15) ([4b9ddb3](https://github.com/willow-memory/willow-mcp/commit/4b9ddb3e26cc134370c3f3216dda7ee7d4390022))
* **governance:** syscall-table row 15 — unit.reload (sealed 06075e99) ([1241947](https://github.com/willow-memory/willow-mcp/commit/124194784d4dbe9dba1371582fcafb7503da425e))

## [2.51.0](https://github.com/willow-memory/willow-mcp/compare/v2.50.0...v2.51.0) (2026-09-16)


### Added

* **mcp:** bot_status — the desk reads the steward without a shell ([78b5e8e](https://github.com/willow-memory/willow-mcp/commit/78b5e8e25fcfd45c20e2dd319040abdef3fd3423))

## [2.50.0](https://github.com/willow-memory/willow-mcp/compare/v2.49.0...v2.50.0) (2026-09-16)


### Added

* **advertise:** desk_core carries the whole brokered git loop ([97cbf7a](https://github.com/willow-memory/willow-mcp/commit/97cbf7a5aac729e3fa45395f42e37fd7391bb745))

## [2.49.0](https://github.com/willow-memory/willow-mcp/compare/v2.48.0...v2.49.0) (2026-09-16)


### Added

* advertise brokered push/PR tools on the desk core surface ([bae9dc6](https://github.com/willow-memory/willow-mcp/commit/bae9dc69d873720c84a6c9f27c59a52211600c4c))
* desk_core advertise, WAKE draft, and bounded local embed ticks ([f8f8fd9](https://github.com/willow-memory/willow-mcp/commit/f8f8fd9b8553d84565923de4c94059e102b4aec5))


### Fixed

* keep knowledge DDL extension-free for CI Postgres ([f495b61](https://github.com/willow-memory/willow-mcp/commit/f495b6135b1915118dd0ad1c0eba2b2b565198e0))

## [2.48.0](https://github.com/willow-memory/willow-mcp/compare/v2.47.0...v2.48.0) (2026-09-15)


### Added

* **gate:** `perm.*` producer at `server._gate`'s authority-branch denial ([a3dbdb0](https://github.com/willow-memory/willow-mcp/commit/a3dbdb083d211c39b83da8a701bb575d74f29f04))
* **gates:** `pr.<repo>:<base>` joins the request seam ([33e32c9](https://github.com/willow-memory/willow-mcp/commit/33e32c966ab5f15569458a4bfb1001bc07a8e6ce))

## [2.47.0](https://github.com/willow-memory/willow-mcp/compare/v2.46.0...v2.47.0) (2026-09-15)


### Added

* **task-submit:** `anticipated_gates` — the upfront ask surface ([0bf23c2](https://github.com/willow-memory/willow-mcp/commit/0bf23c2830a24033e01e456ad829164e0f1fc595))
* **gate:** `perm.*` producer at `server._gate` denial site ([551f39a](https://github.com/willow-memory/willow-mcp/commit/551f39abb7fe66546dbe427b095d51d4a691c286))

## [2.46.0](https://github.com/willow-memory/willow-mcp/compare/v2.45.1...v2.46.0) (2026-09-15)


### Added

* **gates:** `push.<repo>:<branch>` joins the request seam ([bd29fb3](https://github.com/willow-memory/willow-mcp/commit/bd29fb30a0a0ea5f84797f3571310719f8cc4643))

## [2.45.1](https://github.com/willow-memory/willow-mcp/compare/v2.45.0...v2.45.1) (2026-09-15)


### Fixed

* **seal-daemon:** SIGTERM cannot be outrun by the run-loop wait ([386a3cd](https://github.com/willow-memory/willow-mcp/commit/386a3cdff403440f728226ab327df43f743be37a))

## [2.45.0](https://github.com/willow-memory/willow-mcp/compare/v2.44.1...v2.45.0) (2026-09-15)


### Added

* **broker:** pr_open_execute enforces the repo PR template ([27b2f41](https://github.com/willow-memory/willow-mcp/commit/27b2f41fe4588d731b6ed846fb249c9ef91e291b))
* **broker:** workflow-path preflight refuses EWORKFLOW before envelope citation ([573e664](https://github.com/willow-memory/willow-mcp/commit/573e6648edcf07f58658bf6259f5f13c6419e7c1))
* **broker:** pr_open_execute preflights the remote base via compare API ([479515d](https://github.com/willow-memory/willow-mcp/commit/479515d9e5272223d23374bc3d13521204945f24))
* **broker:** remote-base ancestry preflight refuses stale before envelope citation ([a9c595d](https://github.com/willow-memory/willow-mcp/commit/a9c595dc9396a30932d791a7679b0127b1cbf921))


### Fixed

* move subprocess alias below imports in manifest_admin ([86bc9c8](https://github.com/willow-memory/willow-mcp/commit/86bc9c8ea976414728e2c1d9d4bd7752006b340c))
* **broker:** drop the extraneous f-prefix on a placeholderless string ([4b6c447](https://github.com/willow-memory/willow-mcp/commit/4b6c4470cb51e920c70dfc91f1e9038b4c207f24))

## [2.44.1](https://github.com/willow-memory/willow-mcp/compare/v2.44.0...v2.44.1) (2026-09-15)


### Fixed

* sudo publication gate matches human-owned TTY topology ([9793772](https://github.com/willow-memory/willow-mcp/commit/9793772472b26e96f28762cb1bd6ef53d6c4c704))
* securely publish signed permission updates ([65635b0](https://github.com/willow-memory/willow-mcp/commit/65635b000bed6714fef0b2f108bdd3fd0a3d35a1))

## [2.44.0](https://github.com/willow-memory/willow-mcp/compare/v2.43.0...v2.44.0) (2026-09-15)


### Added

* **hooks:** the willow seat does not use Shell — every Bash refused with the door named ([7b6dc7d](https://github.com/willow-memory/willow-mcp/commit/7b6dc7d004e39ff3d2a8a95306e0447227e0c335))

## [2.43.0](https://github.com/willow-memory/willow-mcp/compare/v2.42.0...v2.43.0) (2026-09-15)


### Added

* **broker:** a bot-opened PR lands on the operator's list ([ab5583d](https://github.com/willow-memory/willow-mcp/commit/ab5583d952196a41b530889600707c3834fd8b55))

## [2.42.0](https://github.com/willow-memory/willow-mcp/compare/v2.41.0...v2.42.0) (2026-09-14)


### Added

* **broker:** git_pull_execute + gitsync_sweep — a merge comes home without a keyboard ([c8d4920](https://github.com/willow-memory/willow-mcp/commit/c8d4920b498c24e2c3cc6907a173fc515d11923a))

## [2.41.0](https://github.com/willow-memory/willow-mcp/compare/v2.40.0...v2.41.0) (2026-09-14)


### Added

* **broker:** pr_open_execute — the broker opens the pull request as willows-bot ([534c84c](https://github.com/willow-memory/willow-mcp/commit/534c84c3794312019e388c153dc3c60144035532))

## [2.40.0](https://github.com/willow-memory/willow-mcp/compare/v2.39.0...v2.40.0) (2026-09-13)


### Added

* **install:** apply_hooks accepts a pre-rendered managed_hooks block ([e12e5bf](https://github.com/willow-memory/willow-mcp/commit/e12e5bfa8a6ccf111f301888a8d63932ba89900c))

## [2.39.0](https://github.com/willow-memory/willow-mcp/compare/v2.38.1...v2.39.0) (2026-09-13)


### Added

* **hooks:** route plugin manifests through willow_mcp.hook_runner (PR 2b) ([f210065](https://github.com/willow-memory/willow-mcp/commit/f2100656527c40bbf61bd807e1972a719dbf9335))
* **hooks:** shared hook_runner + install_project verb (additive PR 2a) ([b38216f](https://github.com/willow-memory/willow-mcp/commit/b38216f7b3b11ea21f5356489e77a4a3aed1eab3))


### Fixed

* **tests:** three PR 2b regressions caught by test-matrix (3.13) ([6fcce29](https://github.com/willow-memory/willow-mcp/commit/6fcce298103774698669f37ac2c1d301bd5e3743))

## [2.38.1](https://github.com/willow-memory/willow-mcp/compare/v2.38.0...v2.38.1) (2026-09-13)


### Fixed

* **project_wiring:** extend "web" tool matcher to willow_web_fetch and institutional_search ([f8aaf5d](https://github.com/willow-memory/willow-mcp/commit/f8aaf5d1f41fd670917cfae49c400d6b1bef93c4))
* **hooks:** shared constants, extended web-family matcher, plugin.json stays portable ([c39f473](https://github.com/willow-memory/willow-mcp/commit/c39f473c775aa8b2b434b0d98b312a61452a5f78))
* **hooks:** drop absolute vault venv from Stop hook + fix stale port doc ([5350b5f](https://github.com/willow-memory/willow-mcp/commit/5350b5f7bad9c9f8d22c208ebc5737eaed9d19b0))

## [2.38.0](https://github.com/willow-memory/willow-mcp/compare/v2.37.0...v2.38.0) (2026-09-13)


### Added

* **push:** mint willows-bot installation tokens in the broker ([0aadcd1](https://github.com/willow-memory/willow-mcp/commit/0aadcd110464fa4417271174c9d011ef79a4e2b3))

## [2.37.0](https://github.com/willow-memory/willow-mcp/compare/v2.36.1...v2.37.0) (2026-09-13)


### Added

* **session:** gate SessionStart auto-sign on desktop pinentry ([c074784](https://github.com/willow-memory/willow-mcp/commit/c07478488a5116d91ba98061e3a73ea7a1691cc3))

## [2.36.1](https://github.com/willow-memory/willow-mcp/compare/v2.36.0...v2.36.1) (2026-09-13)


### Fixed

* **hooks:** H1–H5 guard precision and Cursor seat env wrap ([ab7d17f](https://github.com/willow-memory/willow-mcp/commit/ab7d17f549a40a4d52efffb0cb6a2891da145d0a))

## [2.36.0](https://github.com/willow-memory/willow-mcp/compare/v2.35.1...v2.36.0) (2026-09-11)


### Added

* decision_propose — bridge a governance decision to a sealable Nestor draft ([abf88a6](https://github.com/willow-memory/willow-mcp/commit/abf88a68e051b185840a71caf6bb420c16309753))
* Grove activation rail slice 1 — dispatch posts a wake, seat daemon surfaces it ([e16642b](https://github.com/willow-memory/willow-mcp/commit/e16642b2ef998b55ee9a1ef715c09ef2f42bb876))

## [2.35.1](https://github.com/willow-memory/willow-mcp/compare/v2.35.0...v2.35.1) (2026-09-11)


### Fixed

* attribute tool_active to the turn that issued the tool_use ([1e0ba9c](https://github.com/willow-memory/willow-mcp/commit/1e0ba9cca9280b482aaf5a5e82224946558a81aa))

## [2.35.0](https://github.com/willow-memory/willow-mcp/compare/v2.34.1...v2.35.0) (2026-09-11)


### Added

* add willow-mcp seal handler that upgrades governance decisions on seal ([a309578](https://github.com/willow-memory/willow-mcp/commit/a309578e6cf7893d8f7ada73b8ae8f117731d825))


### Fixed

* **nest:** fail-closed the autointake secret gate ([97ecf88](https://github.com/willow-memory/willow-mcp/commit/97ecf88182329f76ad1a766333a271aea0591689))


### Build

* take willow-ratatosk as a dependency for the seal daemon wiring ([74233fd](https://github.com/willow-memory/willow-mcp/commit/74233fdec73719e76646c63824c938514b0a1e84))

## [2.34.1](https://github.com/willow-memory/willow-mcp/compare/v2.34.0...v2.34.1) (2026-09-11)


### Fixed

* **deps:** add ruff to the test extra so CI's test-matrix has a real linter ([8b18278](https://github.com/willow-memory/willow-mcp/commit/8b182783bb516f4b59003984649fdf1bfd31a33d))
* **hooks:** point the dev-environment green-claim gate at the venv python ([597a248](https://github.com/willow-memory/willow-mcp/commit/597a248a798dbf3e7651262de2b1d7d4b9bc72dd))
* **gate:** lower ruff timeout under the harness budget, parse TOML for config detection ([74c83fc](https://github.com/willow-memory/willow-mcp/commit/74c83fc0cdada92d1b9f736cc170d5f0622b31b4))

## [2.34.0](https://github.com/willow-memory/willow-mcp/compare/v2.33.2...v2.34.0) (2026-09-10)


### Added

* **push:** brokered push executor — the agent asks, the broker pushes ([8a2b9d0](https://github.com/willow-memory/willow-mcp/commit/8a2b9d0292d2476a54b42832772e0768405282c4))

## [2.33.2](https://github.com/willow-memory/willow-mcp/compare/v2.33.1...v2.33.2) (2026-09-10)


### Fixed

* **fleet:** worker liveness, draining, and sandbox vantage told honestly ([8495943](https://github.com/willow-memory/willow-mcp/commit/849594389942a9d9ca67d5c9cd2fb605b9ccac4a))

## [2.33.1](https://github.com/willow-memory/willow-mcp/compare/v2.33.0...v2.33.1) (2026-09-10)


### Fixed

* **handoff:** closeout renders every finding shape; verify_handoff says why it refused ([41ac725](https://github.com/willow-memory/willow-mcp/commit/41ac725ac4dcb6d72834891c61693b7eb74336f1))
* **lease:** a lease is readable by the seat it authorizes; unreadable is its own state ([22909da](https://github.com/willow-memory/willow-mcp/commit/22909daf714f8ad39550a87266eedfc074a96598))
* **mcp-projects:** registry reads never seed; audit and list report a missing registry ([d342feb](https://github.com/willow-memory/willow-mcp/commit/d342feb96bd3132cf5db3a8b6057a2eb75a8eef8))
* **trust-root:** permission sweeps tighten only, never widen, never strip +x ([5b9f4f6](https://github.com/willow-memory/willow-mcp/commit/5b9f4f6ce7e8da12d340a8d7ebb59e3566e87a13))

## [2.33.0](https://github.com/willow-memory/willow-mcp/compare/v2.32.0...v2.33.0) (2026-09-10)


### Added

* **egress:** pause the call for the operator instead of losing it (SEP-2322) ([6d76b63](https://github.com/willow-memory/willow-mcp/commit/6d76b63f749dfec73387739065375a63acd544b4))

## [2.32.0](https://github.com/willow-memory/willow-mcp/compare/v2.31.1...v2.32.0) (2026-09-10)


### Added

* **gates:** the denial files the ask — a producer for gate requests ([d4028e4](https://github.com/willow-memory/willow-mcp/commit/d4028e40adea4cb5bf205fc3c7f047e5186f4f9e))


### Changed

* **cli:** dispatch subcommands from a table, not a fall-through ladder ([b8e0068](https://github.com/willow-memory/willow-mcp/commit/b8e00686c50575d83e674f51de163481d82cae87))

## [2.31.1](https://github.com/willow-memory/willow-mcp/compare/v2.31.0...v2.31.1) (2026-09-10)


### Fixed

* **cli:** sign-net-task returns instead of booting the server ([72797fa](https://github.com/willow-memory/willow-mcp/commit/72797faa8b206bf421829857ff1e44c25c69282e))
* **gates:** keep the refusal wording the existing contract asserts ([5d27f4f](https://github.com/willow-memory/willow-mcp/commit/5d27f4f454bde7d61dea2de8967064b299b0a515))
* **blockers:** the attestation check reads the artifact the gate reads ([ebfe0b3](https://github.com/willow-memory/willow-mcp/commit/ebfe0b3b6928b8c36f193bfd4120539b6788274c))

## [2.31.0](https://github.com/willow-memory/willow-mcp/compare/v2.30.1...v2.31.0) (2026-09-09)


### Added

* **seat:** the Binder gets a persona, so its signed manifest resolves ([6fa5716](https://github.com/willow-memory/willow-mcp/commit/6fa57163400397b5d1119708a184043c4d6458cc))

## [2.30.1](https://github.com/willow-memory/willow-mcp/compare/v2.30.0...v2.30.1) (2026-09-09)


### Added

* **orient:** say what the seat is blocked on, at entry ([64a4829](https://github.com/willow-memory/willow-mcp/commit/64a4829eca98fafeef9f2118a2c0da58dbf8f544))


### Fixed

* **orient:** name the live egress lanes, and whose reachability this is ([4ce7caf](https://github.com/willow-memory/willow-mcp/commit/4ce7cafb27c671e5761123035d5472d5c5750edf))

## [2.30.0](https://github.com/willow-memory/willow-mcp/compare/v2.29.0...v2.30.0) (2026-09-09)


### Added

* **gates:** a request may name a permission, not only a lease ([063318f](https://github.com/willow-memory/willow-mcp/commit/063318fbba775cfd21ae852967f286e2e67c09a1))
* **gates:** a blocked caller can ask, and the ask is a row ([e42ea43](https://github.com/willow-memory/willow-mcp/commit/e42ea43dae420b1f44296c1090bd1e235d0fa48a))


### Fixed

* **paths:** refuse an implicit fallback to a retired home ([eab2cf8](https://github.com/willow-memory/willow-mcp/commit/eab2cf8fdd76fd7bd899f384192b08700f730f83))

## [2.29.0](https://github.com/willow-memory/willow-mcp/compare/v2.28.1...v2.29.0) (2026-09-09)


### Added

* **env:** derive store root, pg db and fleet roster from the box ([d3b02ab](https://github.com/willow-memory/willow-mcp/commit/d3b02ab7ee6c6b181793418bfb4e0730ed5cf8e0))

## [2.28.1](https://github.com/willow-memory/willow-mcp/compare/v2.28.0...v2.28.1) (2026-09-09)


### Fixed

* **personas:** make the heimdallr row match the manifest already signed for it ([6c8288a](https://github.com/willow-memory/willow-mcp/commit/6c8288af6f0f8018c7cee0ecb9850269db3e5566))

## [2.28.0](https://github.com/willow-memory/willow-mcp/compare/v2.27.0...v2.28.0) (2026-09-09)


### Added

* **personas:** add heimdallr to the persona bundle and specialist registry ([8f4b73a](https://github.com/willow-memory/willow-mcp/commit/8f4b73aabb975233db86e351a6edefd9e5bcf7ab))

## [2.27.0](https://github.com/willow-memory/willow-mcp/compare/v2.26.1...v2.27.0) (2026-09-07)


### Added

* **paths:** resolve constitutional and secrets from charter and vault env. ([06f101d](https://github.com/willow-memory/willow-mcp/commit/06f101d1752c1e03d38d9e971775cf065eecd0b1))

## [2.26.1](https://github.com/willow-memory/willow-mcp/compare/v2.26.0...v2.26.1) (2026-09-07)


### Fixed

* **db:** get_pg keeps the reason it failed, and the reporters stop guessing ([1f262f8](https://github.com/willow-memory/willow-mcp/commit/1f262f878aaaf9564115098de09a7fb826eed0e8))

## [2.26.0](https://github.com/willow-memory/willow-mcp/compare/v2.25.0...v2.26.0) (2026-09-07)


### Added

* **envelope:** a writer for revocation, and a listing that agrees with the gate ([6d80fcb](https://github.com/willow-memory/willow-mcp/commit/6d80fcba10ab783d6a87ff5944ed42a77ae2cb53))

## [2.25.0](https://github.com/willow-memory/willow-mcp/compare/v2.24.3...v2.25.0) (2026-09-07)


### Added

* **envelope:** let dispatch_send name which governing envelope it cites ([c343bf8](https://github.com/willow-memory/willow-mcp/commit/c343bf885f4d2416da867a50d2b399b696b15afd))

## [2.24.3](https://github.com/willow-memory/willow-mcp/compare/v2.24.2...v2.24.3) (2026-09-07)


### Fixed

* **worker:** re-resolve the queue connection after a Postgres restart ([cbd7852](https://github.com/willow-memory/willow-mcp/commit/cbd78526041ce13318c3c8afd92e4ae0f33dba42))
* **ci:** repair two failures inherited from master ([c8f4665](https://github.com/willow-memory/willow-mcp/commit/c8f4665a3db8fe82c8745dfe905a5300252dda8c))

## [2.24.2](https://github.com/willow-memory/willow-mcp/compare/v2.24.1...v2.24.2) (2026-09-07)


### Fixed

* **ci:** repair two failures inherited from master ([13339a1](https://github.com/willow-memory/willow-mcp/commit/13339a162140d0128eda90676bdd7ea2bda08d9b))
* **frank:** tell a stale anchor apart from a relinked chain ([3a1bca7](https://github.com/willow-memory/willow-mcp/commit/3a1bca739c65a9af24e887ccd242d47070120fb1))
* **cli:** confirm-binding success message KeyError's on 'issuer' ([54389a8](https://github.com/willow-memory/willow-mcp/commit/54389a874f5da5a518d77d0ecea656fb9943d714))
* **serve:** DNS-rebinding allowlist hardcodes loopback, ignores WILLOW_MCP_URL ([5431120](https://github.com/willow-memory/willow-mcp/commit/5431120a2de99e81a8f5fb3d69aaa9a04b9c8b4c))

## [2.24.1](https://github.com/willow-memory/willow-mcp/compare/v2.24.0...v2.24.1) (2026-09-03)


### Fixed

* **cli:** confirm-binding success message KeyError's on 'issuer' ([54389a8](https://github.com/willow-memory/willow-mcp/commit/54389a874f5da5a518d77d0ecea656fb9943d714))
* **serve:** DNS-rebinding allowlist hardcodes loopback, ignores WILLOW_MCP_URL ([5431120](https://github.com/willow-memory/willow-mcp/commit/5431120a2de99e81a8f5fb3d69aaa9a04b9c8b4c))
* envelope registry writer leaves file group-writable, tripping trusted_read ([0e741c2](https://github.com/willow-memory/willow-mcp/commit/0e741c20a6000a934dec75d864635967b5626bba))

## [2.24.0](https://github.com/willow-memory/willow-mcp/compare/v2.23.0...v2.24.0) (2026-09-03)


### Added

* **deps:** take willow-gate — the fleet's trust ladder comes home to the gate ([dbddf32](https://github.com/willow-memory/willow-mcp/commit/dbddf32fe5ffd1770af5bd6fcb12bc03c963f178))

## [2.23.0](https://github.com/willow-memory/willow-mcp/compare/v2.22.0...v2.23.0) (2026-09-03)


### Added

* **grove:** the seat's ear — grove-listen, the LISTEN/NOTIFY monitor 2.0 left behind ([5ffa33c](https://github.com/willow-memory/willow-mcp/commit/5ffa33cea0a66894892925902ecd6d8cce60fe2b))

## [2.22.0](https://github.com/willow-memory/willow-mcp/compare/v2.21.0...v2.22.0) (2026-09-03)


### Added

* **deps:** take forge-play — human_loop, friction_floor and the egress detector come home to the Forge ([c3d1597](https://github.com/willow-memory/willow-mcp/commit/c3d159732b371f6d991a376c0a18acbd7677e9b1))

## [2.21.0](https://github.com/willow-memory/willow-mcp/compare/v2.20.3...v2.21.0) (2026-09-02)


### Added

* **integrations:** add the Pangolin adapter, behind the egress gate ([cd0be8b](https://github.com/willow-memory/willow-mcp/commit/cd0be8b49daecb9c8e16d3191b815db13bbeac6f))

## [2.20.3](https://github.com/willow-memory/willow-mcp/compare/v2.20.2...v2.20.3) (2026-09-02)


### Fixed

* **serve:** default the serve port to 8765, not the desk page's 8766 ([357da51](https://github.com/willow-memory/willow-mcp/commit/357da51330de1852cbf10046cae269ed41d8e0b4))

## [2.20.2](https://github.com/willow-memory/willow-mcp/compare/v2.20.1...v2.20.2) (2026-09-02)


### Fixed

* **deps:** raise the kartikeya floor to 0.0.12 for the B-65 work root ([d2f6cc5](https://github.com/willow-memory/willow-mcp/commit/d2f6cc542c2ba35cc6a90049be94adeda11a2c90))

## [2.20.1](https://github.com/willow-memory/willow-mcp/compare/v2.20.0...v2.20.1) (2026-09-02)


### Fixed

* **nest:** re-sync vendored ocr.py so .jsonl is admitted as plaintext ([f791cfb](https://github.com/willow-memory/willow-mcp/commit/f791cfbd60a8c841bb69a0515cd756f9aa5bde1c))

## [2.20.0](https://github.com/willow-memory/willow-mcp/compare/v2.19.0...v2.20.0) (2026-09-01)


### Added

* **knowledge:** add kb_journal_read for C11 journal seam ([cdb2942](https://github.com/willow-memory/willow-mcp/commit/cdb29422751cf5851ab73a4bd140e794484c729e))

## [2.19.0](https://github.com/willow-memory/willow-mcp/compare/v2.18.0...v2.19.0) (2026-08-29)


### Added

* **lanes:** the lane is the store, not a column on the row ([c21ff16](https://github.com/willow-memory/willow-mcp/commit/c21ff16502d2590b7029d11eb5fad0e2c45155dc))
* **lanes:** the read side of a marking that was enforced nowhere ([d0579c7](https://github.com/willow-memory/willow-mcp/commit/d0579c7652ebed23a998b5b520977b43bc03d65c))

## [2.18.0](https://github.com/willow-memory/willow-mcp/compare/v2.17.0...v2.18.0) (2026-08-27)


### Added

* **personas:** add model_hint_session field per specialist ([8f32ccf](https://github.com/willow-memory/willow-mcp/commit/8f32ccfd457c5951255aa23227a57f9dc182b86c))

## [2.17.0](https://github.com/willow-memory/willow-mcp/compare/v2.16.0...v2.17.0) (2026-08-26)


### Added

* **project-wiring:** compile project hook manifests ([efbad88](https://github.com/willow-memory/willow-mcp/commit/efbad88b865f9a6e43e03ab78be9ab13dff3a909))

## [2.16.0](https://github.com/willow-memory/willow-mcp/compare/v2.15.0...v2.16.0) (2026-08-26)


### Added

* **mem_ratify:** WitnessCollector + witness-supply seam on _mem_ratify_gate ([f620fe6](https://github.com/willow-memory/willow-mcp/commit/f620fe664389b2448848a9aa950e68faf5f93dc0))

## [2.15.0](https://github.com/willow-memory/willow-mcp/compare/v2.14.0...v2.15.0) (2026-08-26)


### Added

* build-status --json for machine readers ([29a5265](https://github.com/willow-memory/willow-mcp/commit/29a52657aa9a7cda492bb79d3f85d5ec9cc0134a))

## [2.14.0](https://github.com/willow-memory/willow-mcp/compare/v2.13.4...v2.14.0) (2026-08-24)


### Added

* **W-18, W-19:** wire RealtimeSTTGate and GCalSyncSource transport ([f5a3ec2](https://github.com/willow-memory/willow-mcp/commit/f5a3ec25b5dff7d2b01aa1519340ed26da230638))

## [2.13.4](https://github.com/willow-memory/willow-mcp/compare/v2.13.3...v2.13.4) (2026-08-24)


### Fixed

* **W-09/W-10/W-12:** re-vendor nest/ from upstream safe-app-store#210 ([6d55d95](https://github.com/willow-memory/willow-mcp/commit/6d55d95010ed34cee95927a6e1142df602f9c94b))

## [2.13.3](https://github.com/willow-memory/willow-mcp/compare/v2.13.2...v2.13.3) (2026-08-24)


### Fixed

* **ci:** update pinned nest/ hashes to match reverted upstream copies ([db8e2c7](https://github.com/willow-memory/willow-mcp/commit/db8e2c761d8740c3c2455a4458aae5321e07e62c))
* **ci:** revert vendored nest/ files to match upstream safe-app-store ([db040a7](https://github.com/willow-memory/willow-mcp/commit/db040a7f6ba7bddf7d00cb906a2f1863bbf984b0))
* **ci:** remove unused imports, revert vendored ratify.py ([6ef59b6](https://github.com/willow-memory/willow-mcp/commit/6ef59b637fb8816d9506156a595f397a0883af16))
* **W-15:** wire nestor optional extra — nestor-meaning is published on PyPI ([62b9b41](https://github.com/willow-memory/willow-mcp/commit/62b9b4144a8310601899d10665e928db5ef9a4ef))

## [2.13.2](https://github.com/willow-memory/willow-mcp/compare/v2.13.1...v2.13.2) (2026-08-24)


### Fixed

* move logger definitions after all imports to satisfy ruff E402 ([e236400](https://github.com/willow-memory/willow-mcp/commit/e236400ebe9c35d19b18fd9544739050f41b2004))
* **W-21:** rotate pending.jsonl when it exceeds threshold ([cc877b4](https://github.com/willow-memory/willow-mcp/commit/cc877b4d777b82d6a2fbe59ef54cc9c5c0ecf5a6))
* **W-09:** add logger.debug to 21 silent except-Exception blocks ([cab50b5](https://github.com/willow-memory/willow-mcp/commit/cab50b53399f8265e9a506f64cdf22996fd95620))
* W-12, W-14, W-17 debt items ([7a0b42a](https://github.com/willow-memory/willow-mcp/commit/7a0b42a49c42b88b5aa1d578a35792f1e2063210))
* W-10, W-11, W-13, W-16 debt items ([359ea16](https://github.com/willow-memory/willow-mcp/commit/359ea16772b9a9dffe505fc3c1ed3d06118da078))
* B-60, B-63 bugs + W-01, W-06, W-07, W-08 gaps ([b191771](https://github.com/willow-memory/willow-mcp/commit/b191771e32de3b2d4958e15a61ed1e381ac84cbb))

## [2.13.1](https://github.com/willow-memory/willow-mcp/compare/v2.13.0...v2.13.1) (2026-08-24)


### Fixed

* update repo owner references after org transfer ([c139acc](https://github.com/willow-memory/willow-mcp/commit/c139acc708f30ec71f398f712ceb7dc00c99a9b1))
* remaining 'verified' descriptions of trusted_only (#288) ([701cc02](https://github.com/willow-memory/willow-mcp/commit/701cc027e423acedd644f4c58663a38a3955771c))
* stale docstrings and trusted_only labelling (#288) ([df0f9b0](https://github.com/willow-memory/willow-mcp/commit/df0f9b0a7dbf1162ff0768c5c41185dcc7c22074))

## [2.13.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.12.0...v2.13.0) (2026-08-19)


### Added

* **kb:** add knowledge source verification and health check tools ([44884bc](https://github.com/rudi193-cmd/willow-mcp/commit/44884bc9dc68db5b3772605e2c117dc210514d80))
* **grove:** consolidate threading with recursive CTE, upward navigation, and reply validation ([e1370d1](https://github.com/rudi193-cmd/willow-mcp/commit/e1370d10bf239ed399a22887278cca8bda0b0f3e))


### Fixed

* **ci:** add knowledge_verify/check to tier_policy, update tool counts ([4d815d8](https://github.com/rudi193-cmd/willow-mcp/commit/4d815d81f6b2e9da67c5c6d156130a62feb0c1e0))
* **lint:** remove unused pytest import in test_kb_sql ([eff82e0](https://github.com/rudi193-cmd/willow-mcp/commit/eff82e02bbd0c8bc445498b0a63cda1c79d64006))
* **grove:** address PR review — error guard on send_message, LATERAL join in get_history ([13bd32e](https://github.com/rudi193-cmd/willow-mcp/commit/13bd32e2202b5b051b9c9e3472d67797346a1437))

## [2.12.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.11.0...v2.12.0) (2026-08-19)


### Added

* add MCP Resource support for KB atoms and Store records ([82d89cb](https://github.com/rudi193-cmd/willow-mcp/commit/82d89cb324c34fde34c82af10961018889062068))


### Fixed

* _guarded error shape for paginated tools + lint ([9848e7b](https://github.com/rudi193-cmd/willow-mcp/commit/9848e7bc26129c600432f970691c2bcd38bd81d3))
* correct readOnlyHint annotations for 4 tools that modify state ([33dcfe2](https://github.com/rudi193-cmd/willow-mcp/commit/33dcfe29a74073649a9059507687ab4dc8f3afe0))

## [2.11.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.10.0...v2.11.0) (2026-08-19)


### Added

* add MCP tool annotations to all 142 tools ([3592b06](https://github.com/rudi193-cmd/willow-mcp/commit/3592b06c679fa406e41675cc99b2e8bc1f60578b))


### Fixed

* update authority-surface test regex for annotated @mcp.tool decorators ([1c8ab98](https://github.com/rudi193-cmd/willow-mcp/commit/1c8ab98249aec0de0a1b2e53213932aa494eda0c))
* address review — shared annotations module, readOnlyHint on writes, session_enter reclassified ([0561e0f](https://github.com/rudi193-cmd/willow-mcp/commit/0561e0fb6194f19d77c0434d2a03478b35924795))

## [2.10.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.9.2...v2.10.0) (2026-08-18)


### Added

* **grove:** add 20 Grove MCP tools — the agent-side successor to willow-2.0's sap/grove_tools.py ([e1a4b74](https://github.com/rudi193-cmd/willow-mcp/commit/e1a4b74695e04c036d8816427ba0df9b4c0f8f38))


### Fixed

* **grove:** sender lock via grove_relay capability; scope grove_write to the ratified matrix ([b41e6eb](https://github.com/rudi193-cmd/willow-mcp/commit/b41e6ebc93b7cc8f4aaaa6ab4b5e0025d68ed789))

## [2.9.2](https://github.com/rudi193-cmd/willow-mcp/compare/v2.9.1...v2.9.2) (2026-08-11)


### Fixed

* **build:** drop the git-pinned nestor extra so PyPI accepts the upload ([e0112c3](https://github.com/rudi193-cmd/willow-mcp/commit/e0112c35c6d66900956f95df2e821ea1a7b4d51a))

## [2.9.1](https://github.com/rudi193-cmd/willow-mcp/compare/v2.9.0...v2.9.1) (2026-08-11)


### Fixed

* **#333:** dispatch_send cites its own envelope before acting ([020d8a7](https://github.com/rudi193-cmd/willow-mcp/commit/020d8a7cc5ac9c596c61d09e0f68b4b65de994af))
* **security:** triage bandit B310/B108 findings, drop bandit || true (#318) ([3e209d3](https://github.com/rudi193-cmd/willow-mcp/commit/3e209d310f2d0fe0537c5dd230a2110a0552082b))


### Security

* **dispatch:** HMAC-sign packet meta.json to close filesystem injection (B-52, #241) ([a65c73b](https://github.com/rudi193-cmd/willow-mcp/commit/a65c73b2963a2f9c0165c31e4eeb25fee61f86f7))

## [2.9.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.8.0...v2.9.0) (2026-08-11)


### Added

* **tool-oracle:** seal the remaining 7 verbs — full 112/112 catalog coverage ([66b0d09](https://github.com/rudi193-cmd/willow-mcp/commit/66b0d09a7ae448d2cdc8ac0144e2e665a08130d9))

## [2.8.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.7.1...v2.8.0) (2026-08-11)


### Added

* **tool-oracle:** Nestor-backed natural-language tool router ([0aadeb3](https://github.com/rudi193-cmd/willow-mcp/commit/0aadeb34f3eb6f4765e8e933a1eff35a713ba8df))


### Build

* allow direct references so the [nestor] git extra resolves ([e6c691c](https://github.com/rudi193-cmd/willow-mcp/commit/e6c691c6e4589adfdc609dba36cbb69a947961d3))

## [2.7.1](https://github.com/rudi193-cmd/willow-mcp/compare/v2.7.0...v2.7.1) (2026-08-11)


### Fixed

* **diagnostic:** restore diagnostic_summary's @mcp.tool() decorator (fleet-seams) ([47d1ddb](https://github.com/rudi193-cmd/willow-mcp/commit/47d1ddb4ec8497d97a644c850bb63943a5402eef))
* **governance:** make the empty-registry guard proactive and close its coverage gap (#332) ([2beda9a](https://github.com/rudi193-cmd/willow-mcp/commit/2beda9a47cd9737f072466064b501a7732b8c7f3))
* **governance:** refuse an empty registry loudly as ENOGRANTS (#332 runtime guard) ([39b5c39](https://github.com/rudi193-cmd/willow-mcp/commit/39b5c39337ae61e600f03c73cadd93bfa8d45f5c))
* **governance:** correct verb 13's declared registry_path to the enforced file (#332a) ([822c7e1](https://github.com/rudi193-cmd/willow-mcp/commit/822c7e1e1b261e3f880a618c87de029ca345362f))

## [2.7.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.6.0...v2.7.0) (2026-08-10)


### Added

* port the repo hygiene sweep from the decommissioned fleet ([993c4fb](https://github.com/rudi193-cmd/willow-mcp/commit/993c4fb016ff4555dbbe0241a96105a3f822e993))

## [2.6.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.5.0...v2.6.0) (2026-08-10)


### Added

* federate to a remote peer over streamable HTTP ([7706e75](https://github.com/rudi193-cmd/willow-mcp/commit/7706e75c19d5b7f10a52539f4a4d356da00cb3e4))

## [2.5.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.4.4...v2.5.0) (2026-08-10)


### Added

* the federated client signs its outbound calls ([87ce8b2](https://github.com/rudi193-cmd/willow-mcp/commit/87ce8b202e1bf3f174224f009e089713d8fac57b))

## [2.4.4](https://github.com/rudi193-cmd/willow-mcp/compare/v2.4.3...v2.4.4) (2026-08-10)


### Fixed

* stop the seed overlay clobbering local registry entries ([3846cca](https://github.com/rudi193-cmd/willow-mcp/commit/3846ccace7f32adbd59ac420e6f8e914ef633cc4))

## [2.4.3](https://github.com/rudi193-cmd/willow-mcp/compare/v2.4.2...v2.4.3) (2026-08-10)


### Fixed

* resolve the interpreter to a venv, and stop shipping one operator's layout ([94738e3](https://github.com/rudi193-cmd/willow-mcp/commit/94738e3d153b1542425bfc9ca230c97489bd3a64))

## [2.4.2](https://github.com/rudi193-cmd/willow-mcp/compare/v2.4.1...v2.4.2) (2026-08-10)


### Fixed

* **pgp:** require live session file; roll back failed attest-session ([f594566](https://github.com/rudi193-cmd/willow-mcp/commit/f5945660e4fa1ccf0bb3618d896a473c7013c74a))
* **pgp:** attest-session signs stable identity, not mutable session record (#313) ([ad18966](https://github.com/rudi193-cmd/willow-mcp/commit/ad18966467a8466d7db2647c28c08beabb964f95))


### Changed

* **pgp:** use restore_signed_content for attest-session rollback ([8437a73](https://github.com/rudi193-cmd/willow-mcp/commit/8437a73a960a244daa76a1c0d0d5af097d24865f))

## [2.4.1](https://github.com/rudi193-cmd/willow-mcp/compare/v2.4.0...v2.4.1) (2026-08-10)


### Fixed

* **pgp:** restore content and .sig together on sign-failure rollback ([fb3742b](https://github.com/rudi193-cmd/willow-mcp/commit/fb3742bd7abc6bbd495aa9133b84967452802df3))
* refuse boot when manifest verify sweep finds BAD-SIG rows ([c046160](https://github.com/rudi193-cmd/willow-mcp/commit/c046160219d7afd470ecff90d89283c2de65af98))
* re-sign manifests after compile_manifests writes them (#312) ([ed0275a](https://github.com/rudi193-cmd/willow-mcp/commit/ed0275aadbae7a9acd67088d4f926f628100a133))

## [2.4.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.3.0...v2.4.0) (2026-08-07)


### Added

* **fleet:** stand up willow-mcp, jeles and nestor as one wired fleet ([a23d694](https://github.com/rudi193-cmd/willow-mcp/commit/a23d694047efa2b1487563ac12cda8e22cfae2df))

## [2.3.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.5...v2.3.0) (2026-08-06)


### Added

* **decommission:** native SessionStart/End — stack snapshot, boot context ([7c0308d](https://github.com/rudi193-cmd/willow-mcp/commit/7c0308d3f71b70d23a9d945e208c928946ebee7b))


### Fixed

* **stack_snapshot:** scope the pending-task query to the app that submitted ([c0b9c49](https://github.com/rudi193-cmd/willow-mcp/commit/c0b9c49372dced7cf8189f4701be6eb930dcfce0))

## [2.2.5](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.4...v2.2.5) (2026-08-06)


### Build

* **deps:** bump actions/checkout from 4 to 7 ([3a54a62](https://github.com/rudi193-cmd/willow-mcp/commit/3a54a62acb084de5eb33be2b4f3bb5ce5337a6ec))
* **deps:** bump googleapis/release-please-action from 4 to 5 ([ab78ff9](https://github.com/rudi193-cmd/willow-mcp/commit/ab78ff94fc4c02e4d5481427ffc31fe90922b0fa))

## [2.2.4](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.3...v2.2.4) (2026-08-06)


### Fixed

* **manifest_admin:** keep allow-permission idempotent under PGP enforcement ([92f5ff2](https://github.com/rudi193-cmd/willow-mcp/commit/92f5ff20cc1f3e3afdd1450f06ff5ac1eb851e09))
* **gate:** name why a manifest was refused, and re-sign after editing one ([35d7285](https://github.com/rudi193-cmd/willow-mcp/commit/35d7285858996c858de98e76e25bc50f882fa2eb))


### Build

* **deps:** bump actions/checkout from 4 to 7 ([3a54a62](https://github.com/rudi193-cmd/willow-mcp/commit/3a54a62acb084de5eb33be2b4f3bb5ce5337a6ec))
* **deps:** update cryptography requirement ([15eaa45](https://github.com/rudi193-cmd/willow-mcp/commit/15eaa45ee59fe20542dc8355627ea01d7faa5c97))
* **deps:** bump googleapis/release-please-action from 4 to 5 ([ab78ff9](https://github.com/rudi193-cmd/willow-mcp/commit/ab78ff94fc4c02e4d5481427ffc31fe90922b0fa))

## [2.2.3](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.2...v2.2.3) (2026-08-04)


### Fixed

* **egress:** two more unguarded paths on the same permission line, and a cap that capped nothing ([934cd60](https://github.com/rudi193-cmd/willow-mcp/commit/934cd606bbda575a9de1f9d2b378b9065c67853e))


### Changed

* **worker:** drop the kartikeya fallback the 0.0.9 floor made dead ([0f9f492](https://github.com/rudi193-cmd/willow-mcp/commit/0f9f492804308dffd7184c28ab6ea3eef91fbe04))

## [2.2.2](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.1...v2.2.2) (2026-08-04)


### Build

* **deps:** raise the jeles floor to 0.5.1, where its egress guard is fixed ([041614c](https://github.com/rudi193-cmd/willow-mcp/commit/041614c1d5a15269ffb9c70bc395831d65b3d63a))

## [2.2.1](https://github.com/rudi193-cmd/willow-mcp/compare/v2.2.0...v2.2.1) (2026-08-04)


### Fixed

* **web_fetch:** the SSRF guard checked one URL, one way, and resolved nothing ([f6d39a3](https://github.com/rudi193-cmd/willow-mcp/commit/f6d39a3cccec397ef01b6809b04835ab91e3991d))

## [2.2.0](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.5...v2.2.0) (2026-08-04)


### Added

* **server:** add willow_institutional_search, trust from what was queried ([9aacb1f](https://github.com/rudi193-cmd/willow-mcp/commit/9aacb1f9104a58bb2e2fb90508e437dac9ca7626))

## [2.1.5](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.4...v2.1.5) (2026-08-04)


### Fixed

* **ci:** rebuild the changelog section from the commits before releasing ([c6412e0](https://github.com/rudi193-cmd/willow-mcp/commit/c6412e083a325893c3f10b8a7c17911cb8ee0562))

## [2.1.4](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.3...v2.1.4) (2026-08-04)


### Fixed

* **web_search:** make the trusted-domain list answerable to jeles' registry ([4f3b6de](https://github.com/rudi193-cmd/willow-mcp/commit/4f3b6ded99e52ec7abe6f8b814c8c5ab8628f5fc))

## [2.1.3](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.2...v2.1.3) (2026-08-04)


### Fixed

* **web_search:** stop attributing a result's snippet to the wrong URL ([d0bd516](https://github.com/rudi193-cmd/willow-mcp/commit/d0bd516bd0a1f57f473b12c88054984ccce18eed))
* **web_search:** admit one probe in HALF_OPEN, not the whole backlog ([0073767](https://github.com/rudi193-cmd/willow-mcp/commit/00737672a79b3d422afff80fabce7e38531f18b9))

## [2.1.2](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.1...v2.1.2) (2026-08-03)


### Fixed

* **web_search:** stop a lookalike domain inheriting institutional trust ([49b95fe](https://github.com/rudi193-cmd/willow-mcp/commit/49b95fe20b5d764c62e7db85b80e427dbcd0a677))

## [2.1.1](https://github.com/rudi193-cmd/willow-mcp/compare/v2.1.0...v2.1.1) (2026-08-03)


### Fixed

* **ci:** pin the release tag format, and check it instead of trusting it ([c8e700c](https://github.com/rudi193-cmd/willow-mcp/commit/c8e700c27828b2e6642370e4ce5660b10c00bab1))

## [2.1.0] — 2026-08-02

The web-sandbox season: make a cold Claude Code container boot the full stack
unattended, close the #161 mai security hole, and consolidate every open
branch (PRs #172, #173, plus follow-up commits on `claude/sandbox-setup-cmayov`).

Then the enforcement season on top of it: PGP-backed attestation and manifest
signing, the bound-receipt contract behind the kill-chain suites, fail-closed
remote enforcement, and the port onto MCP Python SDK 2.0.

251 commits since `v2.0.1`. Additive throughout — 134 tools, up from 130, with
nothing removed or renamed.

### Security
- **`Store.put` no longer resurrects soft-deleted records.** `put` used
  `INSERT OR REPLACE`, which in SQLite DELETEs the existing row and INSERTs a
  new one — so the columns omitted from the statement took their schema
  defaults, and `deleted` defaults to `0`. Re-putting a known id **undeleted the
  row and stamped a fresh `created_at`**. `store_delete` was therefore not
  durable, and a purged row could be replaced under the same id with different
  content and a forged creation time, using only `store_write`.

  `put` is now an `ON CONFLICT DO UPDATE` upsert that leaves `created_at` and
  `deleted` off the update list, so an existing row keeps both. A re-put of a
  soft-deleted id updates the data but leaves the row tombstoned and its
  creation time intact, so it stays invisible to every reader (`get` / `all` /
  `search` / `update` / `stats` all filter `deleted = 0`). `purge_collection` is
  explicitly "archive, not drop" — `put` was the one writer that did not respect
  that.

  The write is **not** refused, though landing invisibly is unsatisfying:
  `store_purge_collection` is in the `store_write` group and nothing in `db.py`
  ever sets `deleted` back to `0`, so refusing would let any app holding
  `store_write` tombstone a collection and permanently brick every stable-id
  writer against it — `context_save`, `human_loop.resolve`, `gaps`, `forks`,
  `lineage`, `seed_mirror` — with no recovery path in code. That would trade a
  forgery for an agent-reachable denial of service, and the forgery is already
  closed by the column list alone. A test pins the non-refusal so it cannot be
  reintroduced without the tombstone first gaining an operator-only exit.

  The `created_at` half was also a live data bug well beyond the security case:
  `put(record_id=...)` is the update idiom in `human_loop`, `lineage`, `gaps`,
  `forks`, `friction`, `seed_mirror` and `context_save`, all of which were
  having creation timestamps rewritten on every ordinary write.
- **The seat-escalation hook's denylist covers every write-capable permission
  group again.** `bundle/hooks/pre_tool_use.py` blocks a manifest edit that
  re-grants write authority the SessionStart bootstrap stripped — but its
  literal token list named **10 of the 42** groups in `gate.PERMISSION_GROUPS`,
  so `dispatch_write`, `human_loop_write`, `frank_write`, `envelope_apply`,
  `orchestrator` (which expands to seven writes), `markdownai_directives` (what
  `gate.py:241-249` calls "the dangerous half") and ten more were self-grantable
  with the guardrail silent. Two of the four egress capabilities were also
  unmatched: `integration_net` and `web_net` authorize egress from the *server*
  process, the more privileged lane by the repo's own reasoning
  (`gate.py:332-337`), and only `task_net` was checked.

  All 26 write-capable groups and all 4 capabilities are now matched; the 16
  read-only groups are explicitly left alone. `orchestrator`, `context` and
  `binding` match only as quoted permission tokens — they are ordinary English
  words and a bare-word match would fire on manifest prose.

  The hook is stdlib-only by design (it runs in the agent's harness, where
  `willow_mcp` may not import), so the list stays literal and is pinned from the
  other side: `test_seat_guard_classification_covers_every_permission_group`
  reads `gate.PERMISSION_GROUPS` and fails when a group appears in neither
  column, so a new group forces the read-or-write call instead of defaulting to
  unmatched. A companion test pins the bundled and repo copies of the hook
  byte-identical — a fix applied to one and not the other is a guardrail that
  passes CI and is absent in production.
- **`by_human` on an attestation is no longer forgeable by naming yourself
  `willow`.** `human_attestation_create` computed `by_human` as
  `is_orchestrator_app(app_id)` — a lowercase string compare against a
  caller-supplied tool-call argument — so any stdio caller passing
  `app_id="willow"` wrote a record satisfying
  `has_attestation(subject_id, require_human=True)`, the gate that means "the
  operator personally signed this". The env-var check
  `human_orchestrator_attested()` was consulted only by
  `orchestrator_write_denial`, which fires only for `ORCHESTRATOR_WRITE_TOOLS`,
  and `human_attestation_create` is not in that set. The flag now comes from
  `human_session.by_human_attested()`, which reads a signal the caller cannot
  set: `WILLOW_HUMAN_ORCHESTRATOR` on the server process (stdio) or the
  confirmed OAuth identity binding (serve). It downgrades rather than denies —
  an unattested willow seat still writes its attestation, with `by_human` False.

  The test was the more consequential half of the defect:
  `test_human_seat_attestation_is_marked_by_human` set
  `WILLOW_HUMAN_ORCHESTRATOR=1` before asserting `by_human is True` and passed
  identically without it, so a green suite asserted an invariant that did not
  exist. Seven tests replace it, three of which fail against the old code, plus
  a mutation guard that pins the *difference* between the attested and
  unattested calls so the env var cannot silently stop being load-bearing again.
- **#161: the mai directive surface is gated.** The ten mai tools registered
  on FastMCP with no app_id anywhere — `@db` ran arbitrary SQL on the willow
  Postgres, `@http` was an open SSRF, `@env` exfiltrated any env var, and
  internal `parser.render()` calls executed all of it ungated. Three new
  permission groups (`markdownai_read` / `markdownai_write` /
  `markdownai_directives`, none in `full_access`); `app_id` threaded through
  every tool and `render()`; ungated renders yield refusal text; `@db` needs a
  manifest-allowlisted `"mai_connections"` name (denials stay loud past
  `on-error`); `@http` honors `consent.internet` + an SSRF host blocklist;
  `@env` is default-deny behind `WILLOW_MAI_ENV_ALLOW` with credential-shaped
  keys never resolving. 18 abuse tests. Also fixes a latent parser bug: the
  old `@env` regex never fed `key=`/`fallback=` to `parse_attrs`, so every
  keyed `@env` silently rendered `""`.
- **B-44/#182: the egress private key was readable by the agent's own uid.**
  `chmod 600` protects nothing on a single-uid host — the agent shares the
  euid that owns the key, so it could read it directly and sign with the real
  authority, collapsing the three-key egress gate to the two it could already
  write. `harden-trust-root` never covered the key (it lives outside
  `$WILLOW_HOME` by design, so it wasn't one of the chowned trust roots), and
  the B-32/B-38 diagnostics only ever asked whether the key was *writable*,
  not *readable* — a hardened install could report `self_writable: []` while
  the key sat fully exposed. `harden-trust-root` now also chowns the egress
  directory to the trust owner at owner-only `0700`/`0600` (stricter than the
  world-readable `0755`/`0644` the manifest/lease roots use — the gate still
  needs to read its own policy, the signing key does not); `_diag_net_lease`
  and B-38's `_egress_severance` now measure read exposure and fold it into
  `self_writable`/`forgeable_keys`, breaking the severance verdict under
  strict mode exactly like a forgeable manifest does.
- **B-45/#183: app manifests were unsigned, writable JSON — a forgeable
  identity and a self-grantable capability.** Any process that could write
  `mcp_apps/<app>/manifest.json` could add itself `full_access`, or create a
  new one and become any identity outright (demonstrated: `mcp_apps/steve/
  manifest.json` → `whoami` reports `steve`, a fleet-operator-trust seat).
  `docs/design/pgp-and-persona.md`'s LOCKED (2026-07-09) P1 slice — "manifest
  `.sig` check in `gate.permitted()` when fingerprint env set" — specified
  exactly this fix and was never wired, though `pgp.py`'s sign/verify
  primitives already existed (used for seeds, never manifests). Fixed:
  `gate._load_manifest()` now verifies `manifest.json.sig` against
  `WILLOW_PGP_FINGERPRINT` whenever it's set, denying (returning the same
  `None` every caller already fail-closes on) a manifest that's unsigned,
  tampered, or signed by the wrong key — unset (the default), behavior is
  unchanged; no new `pgp_enforced` toggle, matching the locked design's
  explicit rejection of one. New `willow-mcp sign-manifest <app_id>` CLI,
  operator-terminal only. Verified against a real, disposable Ed25519 GPG
  key — not mocked — through both pytest and the actual `willow-mcp`
  console script under a real pty: sign, tamper-after-signing, forge an
  identity, reuse one manifest's signature against another, and sign with
  the wrong key are all denied.
- **B-46/#228: `repair-runtime-perms` downgraded `vault.key`/`mcp_token.json`
  to world-readable.** Found auditing existing B-32 coverage for gaps of the
  same class #182 found. Both files sit at `$WILLOW_HOME`'s top level (not
  under a scaffolded directory), so the generic runtime-children sweep gave
  them the same world-readable `0644` it gives ordinary runtime state —
  verified live: a freshly-`Vault().init()`'d `vault.key` went from its own
  `0600` default to `0644` after running the operator's own recommended
  hardening command. Fixed: these filenames get owner-only `0700`/`0600`
  instead, still owned by the runtime user (the running server legitimately
  decrypts the vault, unlike the egress key). New
  `trust_root_setup.secret_file_exposure()` folds into `audit_trust_root()`'s
  `hardened` bool; `willow-mcp doctor` gained its own warning block (the
  prior one only printed when `forgeable` was non-empty, so a secret-file-
  only exposure computed `hardened: false` but printed nothing). Also adds
  `tests/test_at_m1_kill_chain.py`, replaying the #181 kill chain's testable
  steps against current code end to end.
- **#186 (P2): orchestrator write gate now checks PGP session attestation, not
  just an env var.** `docs/design/pgp-and-persona.md`'s locked P2 slice —
  `attest_session` CLI + session file `.sig`, and the write gate checking it —
  was the last unstarted layer of the orchestrator write gate. Env-only
  (`WILLOW_HUMAN_ORCHESTRATOR=1`) proves the *host* was configured as the
  orchestrator seat, not that *this session* was ever reviewed by the
  operator. New `willow-mcp attest-session <session_id>` CLI (same
  operator-terminal/Kart guard as `sign-manifest`) detach-signs the live
  `sessions/willow-{session_id}.json` `session_enter`/`session_bind` already
  write. `human_session.orchestrator_write_denial` now also requires that
  signature to verify, once `WILLOW_PGP_FINGERPRINT` is set — layered on top
  of, not instead of, the existing env check (stdio only; serve mode keeps
  trusting the confirmed OAuth binding). `dispatch_send`, `verify_handoff`,
  `frank_append`, and `envelope_apply` don't carry a `session_id` argument at
  all, so the check can't read one from the call — `session_enter(app_id=
  'willow', ...)` now records the session it bound as server-process state,
  which `_gate` reads back for every subsequent orchestrator-write call in
  that process; no tool's public signature changed. Unset (the default),
  behavior is unchanged. Verified against a real, disposable Ed25519 GPG key
  through pytest: unattested, tampered-after-attesting, and never-entered
  sessions are all denied; a validly attested one is allowed.
- **B-53/#239: `orchestrator_human_required` was incomplete for
  `app_id=willow` — `dispatch_accept` and `handoff_write_v4` were never in
  `ORCHESTRATOR_WRITE_TOOLS`.** `session_enter` refuses a dispatch_id for
  `app_id=willow` up front, but that guard lived only in `session_enter` —
  calling either tool directly bypassed it entirely. Found by a 2026-07-31
  red-team pass against the live MCP: stdio `app_id=willow` with no
  `WILLOW_HUMAN_ORCHESTRATOR` accepted and completed a real dispatch packet.
  Fixed: both tools added to `ORCHESTRATOR_WRITE_TOOLS`; the denial message
  now names whichever tool was actually called instead of a fixed three-tool
  list, so it can't silently drift again as the set grows.
- **B-51/#240: the `dispatch_write` permission group granted `verify_handoff`
  and `agent_clear` to builder seats.** Same group as `dispatch_send`, so any
  manifest with `dispatch_write` (hanuman, loki, jeles, ada) could verify and
  clear its own dispatch with zero orchestrator/human involvement —
  self-certifying work the design always meant the orchestrator to check
  (`handoff_write_v4`'s own docstring: "the orchestrator checks both in
  verify_handoff before releasing you via agent_clear"). Same red-team pass
  demonstrated it live end to end: a builder seat forged its own send, accept,
  handoff, verify, and clear with no attestation at any step. Fixed:
  `verify_handoff`/`agent_clear` removed from the `dispatch_write` group in
  `gate.py` — reachable only via `orchestrator`, already human-attestation-
  gated; `dispatch_write` keeps the send/accept/close-out lifecycle a builder
  legitimately needs over its own work. Both B-51 and B-53 verified end to
  end through the real MCP tool wrappers in new
  `tests/test_at_m2_dispatch_lifecycle.py`, replaying the red-team scenario
  and asserting refusal at each broken step, plus unit coverage in
  `tests/test_gate.py` and
  `tests/test_human_orchestrator.py`.
- **B-54/#242: `dispatch_read`/`handoff_read` had no packet-level ACL.** Any
  app with `dispatch_read` permission could read any `dispatch_id`'s full
  content, not just packets it was `from_app`/`to_app`/`reply_to` on —
  demonstrated live against a real packet's handoff (commit SHAs, PR URLs,
  CI notes). Fixed: new `dispatch.is_dispatch_party()`, checked in
  `server.py`'s `dispatch_read`/`handoff_read` wrappers with an orchestrator
  bypass; the denial (`not_party_to_dispatch`) carries no packet content.
- **B-55/#243: pending `assignment.md` was mutable on disk** between
  `dispatch_send` and specialist/orchestrator read — same operator-writable
  `dispatch/` root as B-52, demonstrated live (append, reverted). Fixed:
  `dispatch_send` now records a sha256 of `assignment.md` in `meta.json`;
  `dispatch_read` verifies it and returns `assignment_tampered` on mismatch,
  inherited for free by `dispatch_accept`/`handoff_write_v4` since both call
  `dispatch_read` internally. Not full closure — `dispatch/` is still
  operator-writable, same residual as B-52 — but tampering is now detected
  and refused instead of silently trusted.
- **B-52/#241 (partial): filesystem dispatch packet injection under
  `dispatch/`.** A local uid could `mkdir` a fake packet directory with an
  arbitrary `meta.json` and it showed up in `dispatch_list`/`dispatch_read`
  with no relationship to `dispatch_send` at all. New
  `dispatch._meta_is_well_formed()` rejects a packet missing the
  `startup_packet_meta_v1` format marker or `dispatch_id`/`from_app`/`to_app`,
  refusing the trivial hand-forged-mkdir case at zero cost to real packets.
  Not cryptographic and not full closure — real closure needs the same uid
  separation as #231.
- **B-50/#238: `schema_maps/` writes EACCES'd once `mcp_apps/` was actually
  trust-root-hardened.** `schema_maps/<app_id>/` was documented and shipped
  under `mcp_apps/<app_id>/` (`schema-adaptation.md` §3.2 original) — a
  deliberate placement, not an oversight, that simply conflicted with
  `mcp_apps/` also being the trust-root-hardened, operator-owned directory
  B-45/#183 depends on: the runtime process legitimately writing schema maps
  can never create a subdirectory under a `0755`, operator-owned parent,
  regardless of what's excluded from any chown sweep. Fixed (operator-
  approved amendment to the LOCKED `product-layout.md`):
  `schema_maps/<app_id>/` relocated to its own top-level `$WILLOW_HOME`
  root, sibling to `store/` — never under `mcp_apps/` at all, so the
  conflict can't recur.
  Also fixed a latent test-isolation gap this surfaced: several
  `test_server.py`/`test_sandbox_confirm.py` fixtures isolated
  `WILLOW_MCP_APPS_ROOT` but never `WILLOW_HOME` — harmless while
  `schema_maps` lived under the isolated apps root, but once it moved to
  depend on `WILLOW_HOME` directly those fixtures were silently sharing
  conftest's one session-wide default, so a mapping confirmed in one test
  bled into the next test reusing the same app_id.
- **B-49/#237: reconciled, not a new gap.** `docs/design/willow-gate-seam.md`
  D3 already covers "ungated `whoami` leaks manifest when binding is off" in
  its own explicit "CLOSED" section — the accepted trusted-host stdio model,
  same posture as every other tool in this gate. Closed with a pointer to
  the existing doc section, no code change.
- **B-47/#235: two MCP desks, two trust models.** The repo's committed
  `.cursor/mcp.json` spawns `willow-mcp` with implicit `~/.willow` and no
  PGP/binding env, while an operator's separately-configured, hardened
  global Cursor desk is a different trust posture under the same product —
  easy to "test green" on the unhardened repo desk while believing the
  hardened one was verified. This config never held fleet secrets by
  design, so there was nothing to move; documented instead — README.md's
  "MCP config" section states plainly this config is dev-only, names the
  missing env vars and what each absence means.
- **B-48/#236: `dispatch_write` is not binding-gated and not human-attested.**
  Any stdio caller passing `app_id=hanuman` (or any manifest with
  `dispatch_write`) can `dispatch_send` with no per-call credential —
  demonstrated live, `dispatch_id=7BE854FD`. Traced rather than assumed:
  `_enforce_binding_gate` already applies uniformly to `dispatch_write` when
  `WILLOW_MCP_ENFORCE_BINDING=1` — it's a no-op for an unregistered app_id
  by design (fail-closed for an un-instrumented client, not a silent
  bypass). Closes today only when the operator both enables binding and
  registers every builder seat — the same two-step deployment gap as #231's
  uid separation, not a code bug. Making `dispatch_write` refuse
  unregistered app_ids unconditionally was considered and deferred: a
  breaking default-posture change for any install with unregistered
  builder agents, bigger than this one finding warrants alone. Documented
  as a residual in `docs/design/willow-gate-seam.md` D6.
- **PR #248's own "Out of scope" note: no mutation-style proof the envelope
  authority gates can fail.** `tests/test_governance_continuity.py` had
  ordinary pytest assertions on `EnvelopeAuthority.check()`, unlike the
  mutation harness `safe-app-store/apps/jarvis` runs. New
  `tools/envelope_mutation_check.py` (per-guard mutation testing, same
  convention as `tools/hook_mutation_check.py`) ran against the real suite
  and reported 13 of 17 guards as GAP on its first run — issuer/revoked/
  inactive/grantee/verb checks, the bounds-signature check, malformed
  `max_count`, the untrusted-meter check, both quota/expiry boundary edges,
  `_bound_matches`'s list-must-match-every-item and scalar-equality
  fallback, and `_deadline`'s non-string-`expires_at` refusal — none of them
  had a test that actually exercised the failing case, only the passing one.
  All 13 are now closed with tests naming the exact scenario each guard
  exists to refuse; the harness reports all 17 guards caught.
- **#233/L-CMD-01: reconciled, not a new gap.** `SECURITY_AUDIT.md` still
  marked the Kart scanner's `find / -delete` / raw-device-write coverage OPEN,
  but its own L-DOS-02 entry directly above already named both patterns as
  DONE — the fix landed for both findings together in `kartikeya`, and
  L-CMD-01 was just never flipped. Re-verified live against `kartikeya` HEAD
  and the installed `kartikeya==0.0.7` this repo pins: both patterns are
  blocked, and `kartikeya`'s own `test_task_scan.py` already covers them
  (commented as the exact L-DOS-02/L-CMD-01 regression test). No code change
  in either repo; `test_task_submit_scans_at_submit_time` extended with both
  patterns to pin the fix through willow's own submit-time wiring, not just
  kartikeya's suite. `SECURITY_AUDIT.md` corrected to RESOLVED.

### Fixed
- **B-41 follow-up: a warm container kept its pre-B-41 `.mcp.json` broken
  forever.** The SessionStart hook's never-clobber rule preserved any existing
  `.mcp.json` — including the stale env-less form written before B-41 embedded
  the env block, so the server it spawned still defaulted to `~/.willow` and
  gate-denied every seat on every reconnect (observed live on a container
  cloned before e125c64). The hook now recognizes that one stale form — a
  `willow-mcp` entry with no `WILLOW_HOME` — sets it aside as
  `.mcp.json.stale.bak`, and regenerates; a file with an env block (or with
  your own servers and no willow-mcp entry) is still never touched.
- **Sandbox auto-confirm stranded a warm container on `unconfirmed_schema`.**
  `schema_profile.resolve()` persists an *unconfirmed* mapping as a discovery
  side effect every time it runs against a table with no artifact yet, so a
  re-provisioned container accumulates these placeholders. Guard 1 treated any
  existing artifact as sacrosanct, so a prior run's placeholder made every later
  `sandbox_confirm` decline forever — leaving the `tasks` mapping unconfirmed
  and the Kart worker unstartable (observed live; only a manual delete + re-run
  recovered it). Guard 1 now re-derives a *pristine placeholder* — exactly
  resolve()'s untouched shape — while still never touching a confirmed mapping,
  a human override tier, or one bearing any extra key (e.g. an operator note).
  New `_is_pristine_placeholder` discriminator with a unit contract.
- **The PreToolUse guard steered the human-orchestrator seat off its own job.**
  The guard blocks `git`/`gh` mutations to route agents through `task_submit`,
  but the willow orchestrator seat exists to do repo maintenance — commit, push,
  PR — so every `git commit` was denied and had to detour through the GitHub API
  (which then desynced the local ref). The guard now lifts *only* the git/gh
  routing nudges for that seat; the self-grant guard (egress leases, keystore,
  manifest `task_net`) runs first and is never lifted, and `psql`/`sqlite3`/`ls`
  routing still applies. The seat is read from the project's `.mcp.json`
  (`WILLOW_APP_ID` / `WILLOW_HUMAN_ORCHESTRATOR`) via `CLAUDE_PROJECT_DIR`,
  because the harness spawns the hook without the session's `WILLOW_*` env — a
  file signal, not a trust boundary, since a forged seat still hits the unlifted
  self-grant guard. Both byte-identical hook copies updated.
- **B-41 (issue #166): the web-sandbox MCP server booted blind.** The
  SessionStart hook wrote env to `$CLAUDE_ENV_FILE`, which shells inherit but
  the client-spawned stdio server does not — it defaulted `WILLOW_HOME` to an
  empty `~/.willow` and gate-denied every seat. The hook now generates the
  gitignored `.mcp.json` **with the resolved env embedded** (after the vault
  restore, so vault-supplied values land), and is invoked via `bash` so a
  mode-stripped clone still boots.
- **B-40 (issue #165): `willow-mcp worker` was unstartable on a clean
  install** — the f1e8c9b guard needs `kartikeya.sandbox.resolve_sandbox_config`,
  which no published kartikeya (≤0.0.7) ships, and the ImportError was fatal on
  every lane. The guard now names the policy source itself by mirroring
  `load_sandbox_config`'s search order; production lanes still refuse the
  vendored default. Remove the fallback once a kartikeya release ships the API.
- **B-42 (issue #167): egress row-gate witness tests are layout-parametrized**
  (repo `task_id` + fleet `id`) inside a dedicated pytest schema — previously
  red 6/6 on any repo-DDL database and wiping the live `tasks` table via
  `DELETE FROM tasks`. Sandbox suite fully green for the first time.
- **Fleet-policy containment tests skip off the fleet host** instead of
  erroring on every CI runner (`~/github/.willow/kart-sandbox.json` is a
  fleet-host-only file; on it, the audit still fires at full strength).
- **Bootstrap venv freshness (#165):** the "already importable — skipping
  install" fast path now re-syncs the editable install when a pyproject pin is
  unsatisfied (the kartikeya-0.0.5-under-a->=0.0.7-pin failure mode). `pip check`
  alone MISSES this on a warm container — it reads the editable install's
  recorded `Requires-Dist`, which a pin bump after the last `pip install -e .`
  never refreshed, so the stale dep passes (observed live: kartikeya 0.0.5 under
  a `>=0.0.7` pin, `pip check` green, four tests red and the worker unstartable).
  The fast path now also runs `willow_mcp.deps_freshness`, which reads the
  CURRENT `pyproject.toml` and checks each dependency's installed version against
  its specifier directly; either guard failing triggers the re-sync.

### Added
- **The serve-mode arm of `_gate` is now tested** (`tests/test_serve_mode_gate.py`,
  21 tests). `_resolve_serve_identity()` and `_gate`'s serve branch — the L-AUTH-02
  fix, the reason a signed-in caller cannot self-declare an `app_id` — had no test
  at all; `grep -rn "_SERVE_MODE\|_resolve_serve_identity" tests/` came back empty.
  The tests drive the whole path with a real `AccessToken` in the MCP SDK's own
  `auth_context_var`: no session, a session missing `iss` or `sub`, a signed-in
  identity with no confirmed binding, and a confirmed binding. All fail closed
  except the last, which is gated **as the bound identity**, not as whatever
  `app_id` the caller passed. This includes the `by_human` serve arm PR #197 could
  not write: `by_human_attested(app_id, serve_mode=True)` is unconditionally True,
  and these pin the premise that makes that sound — reaching a tool body as
  `willow` in serve mode requires an operator-confirmed OAuth binding.

  Serve mode is read through a new `server._serve_mode()` accessor at every site
  that resolves at call time; the import-time FastMCP/auth-provider branch still
  reads `_SERVE_MODE` directly, since that decision is baked into the object
  graph before anything could patch it. The value is unchanged
  (`"--serve" in sys.argv`) and serve mode's behaviour is unchanged. Note that
  patching the `_SERVE_MODE` global also worked before this — the earlier claim
  that serve mode "cannot be entered in-test" was wrong, and the comments in
  `test_human_loop.py` / `test_human_orchestrator.py` saying so are corrected.
  What the accessor buys is that the seam is now named and pinned by a test,
  rather than being an accident of how the read sites happen to be written.
- **Sandbox schema auto-confirm** (`willow_mcp/sandbox_confirm.py`, run by the
  bootstrap): unlocks `task_*`/knowledge writes on the DDL the bootstrap itself
  just applied, behind three guards — existing mapping artifacts are never
  touched; every field must resolve exact@1.0; live columns must equal the
  repo DDL. Adopted/foreign schemas always fall through to the human
  `schema_confirm_mapping` path (B-10/B-11 posture preserved), and
  auto-confirmed artifacts record `confirmed_by="sandbox-bootstrap"`.
- **SessionStart worker auto-start:** the hook launches a fast-lane Kart
  worker after the bootstrap (idempotent, logged to `$WILLOW_HOME/logs/`,
  never fatal), so `task_submit` has a drainer from a cold container's first
  minute instead of stranding (B-26's signal).
- **Consolidation (PR #172):** merged `claude/pypi-package-quality-oojgm6`,
  `fix/fleet-kart-sandbox-vault-unbind`, `claude/desk-organization-uby85b`
  (mai corpus + the #163 parser/security cluster), and `claude/the-assembling`;
  ported `experiment/sentry-observability`'s egress-gated Sentry module as
  content (byte-identical to blob `a99374d`; wired in `__main__.py`), with the
  `telemetry` exposure preset and an `observability` extra.
- **Gates panel** friendly labels for the three MarkdownAI groups.
- **KB curate tools and opt-in Postgres auto-recovery** (#159, #160):
  `knowledge_flag` and `knowledge_retract` under a separate
  `knowledge_curate` permission, with tombstones and flags stored in tags and
  surfaced through `kb_at`/search/continuity. Local Postgres start is retried
  when `WILLOW_MCP_ENSURE_POSTGRES=1`.
- **Bound receipts** (#195, #196) — `write_receipt`/`verify_receipt` with
  staged checks, on a canonical schema pinning wire format, ref derivations,
  signing bytes and structural validation. Ref is checked *before* signature,
  so a single-field tamper reports `ref_mismatch` rather than a signature
  failure. AT-R1 (#194) drives it as table tests.
- **Fail-closed remote enforcement when the gate is absent** (#164):
  SessionStart records posture via `diagnostic_summary`, and PreToolUse blocks
  bare `psql`/`sqlite3`/`curl` in CCR when the marker says the gate is not
  live. This closes the hole diagnosed in the 2026-07-23 handoff — the
  enforcement stack existed but was dormant in remote/hosted sessions, so an
  agent could bypass MCP entirely.

### Changed
- **Ported to MCP Python SDK 2.0** — `mcp>=2.0.0,<3.0.0`, up from
  `mcp>=1.28.1,<2.0.0`. **This is a dependency floor change: willow-mcp can no
  longer be installed alongside anything requiring SDK 1.x.**

  `FastMCP` does not exist in SDK 2.0 — no compat shim, zero occurrences. The
  migration is nonetheless small, because `MCPServer` kept the surface this
  project uses (`tool`, `custom_route`, `run`, `auth_server_provider`):
  `mcp.server.fastmcp` → `mcp.server.mcpserver` (16 references); host and port
  move off the constructor onto `run(transport=, host=, port=)`, making "where
  this instance listens" a property of the run rather than of the server;
  `mcp.settings.host`/`port` are gone, so there is no second copy to assert
  against; and `call_tool()` returns a `CallToolResult` instead of a
  `(content_blocks, structured)` tuple.

  All tools register unchanged. Deliberately left blocked:
  `mcp.server.lowlevel.server.request_ctx` is gone in SDK 2.0, which keeps
  exactly one `ContextVar` (`auth_context_var`).
- **The version is now derived from the git tag** (`hatch-vcs`) rather than
  hardcoded in `pyproject.toml`, and `willow_mcp.__version__` reads it back
  from installed package metadata. `.claude-plugin/plugin.json` had drifted to
  2.0.0 against the package's 2.0.1; `release.yml` now asserts both the built
  version and the plugin manifest match the tag before publishing.

### CI
- **mai-lint runs before the test matrix** (#158): deterministic guard for the
  #156/#157 regression classes on the default mai targets; auto-detection
  leaves non-mai markdown (including the HELD canon) untouched. Scope is
  mai_lint-only until the wtool keep-vs-retire call (handoff Q10).

### Docs
- **The companion layer is documented** — new README section covering the
  Grove (lessons rings, `python -m willow_mcp.the_grove`), the `fork_*`
  work-unit tracker, the friction-floor mirror detector, and the `tools/`
  deterministic-harness suite; `tools/README.md` gains the missing
  `mai_prose_split.py` row.

## [2.0.1] — 2026-07-22

Docs and packaging only — no behavior changes.

### Changed
- **Enriched 44 thin MCP tool docstrings** (every tool description under ~130
  chars) to state purpose, parameter semantics, return shape, side effects, and
  sibling-tool pointers — the dimensions Glama's tool-definition quality score
  reads. `store_put`'s stated deviation thresholds now match `db._action_for`
  (>= 0.785 flags, >= 1.571 stops; the docstring previously claimed 0.6).

### Added
- **`glama.json`** maintainer manifest at the repo root, so the Glama listing
  can be claimed.
- **PyPI metadata** — trove classifiers (license, Python 3.11–3.13, dev status)
  and Repository/Issues/Changelog project URLs in `pyproject.toml`.

## [2.0.0] — 2026-07-21

The v2 rebuild. Expands the server from a store/knowledge/task tool set into an
authorization-gated, agent-neutral platform with an HTTP OAuth serve mode.

### Fixed
- **Strict trust root on hardened installs** — `self_writable_trust_paths` checks
  direct writability (path + parent), not a writable `$WILLOW_HOME` ancestor
- **`repair-runtime-perms`** leaves legacy consent policy files with
  `willow-operator` instead of reclaiming them for the runtime user

### Added
- **`repair-runtime-perms`** — restore MCP write paths (`store/`, `dispatch/`, …)
  after trust-root hardening; fixes over-broad `chown` when legacy policy files
  lived at `$WILLOW_HOME` root
- **B-32 trust-root hardening** — `willow-mcp harden-trust-root` chowns `mcp_apps/`
  and `config/` to a dedicated unix user, sets world-readable modes, and wires
  `WILLOW_MCP_STRICT_TRUST_ROOT=1` into project MCP configs. `doctor` surfaces
  forgeable trust paths when separation is missing.
- **S6 persona overlays** — `persona-overlays` skill with slim voice + boundary
  snippets for all six specialists; `session-start` specialist section updated
  with open table and overlay pointers.
- **S5 discipline skills** — `debugging`, `review`, `tdd`, and `brainstorming`
  in the bundle and Claude plugin (`plugin.json`). Rewritten for willow-mcp verbs
  (pytest, `knowledge_search`, egress/schema constraints) with no fleet paths.

### Security (willow-gate seam — hardening from adversarial review)
- **B-33: consent policy files are read-only inside Kart sandboxes.** Requires
  `kartikeya>=0.0.5` (`collect_mcp_trust_ro_overlays` overlays `settings.global.json`
  and `consent.json` at home root and under `config/`). Regression-tested in
  `tests/test_b33_consent_sandbox.py`. Host-side edits remain possible on shared-uid
  installs (B-32 residual).
- **`whoami` / `diagnostic_summary` can no longer enumerate another identity's
  config.** These tools are ungated (they must answer with a missing manifest), so in
  stdio a caller could pass any `app_id` and read that identity's permissions / role /
  `store_scope`. They now route through `_own_identity_denial`: under binding
  enforcement the caller must present a valid per-call credential proving it owns the
  `app_id` (identity proof, not a tier gate — whoami is unclassified). Unchanged when
  enforcement is off (trusted-host model) or for an unregistered app_id; serve mode
  was already OAuth-bound.
- **Enforcement no longer fails OPEN on a broken keystore.** `_enforce_binding_gate`
  now pairs `agent_registry.load()` with a new `is_registered()`: a registered agent
  whose secret is momentarily unreadable/short is DENIED (fail-closed), not silently
  downgraded to app_id-only manifest auth. `load()` also rejects a `<32`-byte secret
  on read, not only on register.
- **Check-out is ownership-scoped.** `session_reconcile` / `SessionBinder.check_out`
  now require the session's bound `agent_id == app_id` (the rule `verify_call` already
  enforced), and `session_started_ts` is owner-scoped — closing a cross-agent
  session-destroy (DoS) and audit-forgery path where any caller who learned another
  agent's `session_id` could close and mis-attribute its session.
- **Reconciliation can't be truncated past the diff.** The ground-truth feed uses a
  new unbounded `ReceiptLog.distinct_tools()` (DISTINCT tool set) instead of a
  row-limited `since()`, so a late privileged call in a high-volume session can no
  longer fall outside the window and read as `clean`.
- **Check-in replay protection fails closed.** An unreadable (vs absent) check-in
  nonce file now raises instead of being treated as "nothing used".
- **Announcement redacts before the sink.** Receipt `detail` (which can carry raw
  error text embedding a token) is run through `secret_scan` before it reaches the
  announcement sink, which may be an external ledger; `credential_returned` gets an
  ALERT floor so an exemption-bypassed secret egress is never silent.
- **Thread-safety + hardening.** `SessionBinder` state is guarded by a lock (FastMCP
  threadpool); Exiled (trust 0) is denied at check-in; `call_sig` uses an unambiguous
  structured encoding; keystore temp files are pid+thread+random-unique; keystore
  `chmod` failures are logged, not swallowed. The PreToolUse guard now blocks writes
  to the `gate/` keystore (both hook copies, kept byte-identical) and the
  `register-agent`/`rotate-agent`/`revoke-agent` verbs; a `rotate-agent` CLI is added.

### Added
- **The Nest — live drop-folder router** (`willow_mcp.nest.intake` + `rules`,
  five gated tools: `nest_intake_scan` / `nest_intake_queue` / `nest_intake_file`
  / `nest_intake_skip` / `nest_intake_flags`). Watch a drop folder, classify new
  files by filename into a *track*, stage a review queue, and — on an explicit
  gate action — move the file into place (`~/personal/<track>` or `$WILLOW_HOME`).
  Nothing moves without a confirm; scan only stages. Includes the **feedback
  edge**: every gate action records prediction vs. outcome, a mismatch increments
  a correction counter, and at threshold a rule-delta flag opens — the classifier
  proposes, a human ratifies (it never rewrites its own rules). State lives in the
  SOIL store; router tools ride the existing `nest_read`/`nest_write` groups. The
  rules seed (`rules.seed.json`) is a **generic, PII-free** template — the
  willow-2.0 seed it was adapted from had leaked the operator's private keywords
  (case numbers, medical/legal matters, names), which must never ship in a
  packaged engine; the operator's real rules stay in their local
  `$WILLOW_HOME/nest_rules.json` only. Held by `tests/test_nest_intake.py`
  (incl. the correction→flag threshold). Completes the "dump your life and let the
  pigeon figure it out" workflow (content pipeline + router). See
  [docs/NEST.md](docs/NEST.md).
- **The Nest — personal-file content pipeline** (`willow_mcp.nest`, four gated
  tools: `nest_scan` / `nest_status` / `nest_digest` / `nest_promote`). Walk a
  drop folder, extract text (OCR/PDF/docx/plaintext), classify fragments by
  meaning (regex → local-embedding → LLM cascade) into a canonical SQLite Nest
  DB, and promote its **structure** — counts, curated category names, redacted
  secret kinds, never content — into the knowledge base. The engine is vendored
  from `rudi193-cmd/safe-app-store` `apps/nest-seed` (MIT); base install stays
  dependency-free, `pip install willow-mcp[nest]` unlocks OCR/PDF/docx. New
  `nest_read`/`nest_write` permission groups (gate.py + tier_policy + gates_panel
  labels). **The wall** is enforced mechanically: `nest_promote` can reach only
  the structure-only bridge; a category allowlist keeps filename-labels out of
  every surface (counted as `uncategorised`, not hidden); `nest_digest` returns a
  walled view (names/dates/filenames suppressed) over MCP. Held to those claims
  by `tests/test_nest.py` (incl. `test_bridge_emits_no_content_names_or_filenames`).
  See [docs/NEST.md](docs/NEST.md). This first cut is the content pipeline; the
  live drop-folder router is a later step.
- **Lineage seed pack** (`seed/lineage_willow.py`) — real, cited provenance atoms
  for willow-mcp's own build story (the willow-gate seam: the three holes H1/H2/H3,
  the settled decisions D1–D5, the five phases, the adversarial-review hardening,
  the `whoami` fix, the signing harness, and the upstream `entry_allowed` fix),
  each an atom that answers a question an agent will actually ask and cites a real
  PR / commit / file / design-doc section. Kept OUT of the agent-neutral base (a
  separate lore pack, per `lineage.py`); idempotent by slug + composite edge id, so
  an operator runs it against their live store (`python seed/lineage_willow.py`) and
  can re-run or extend it freely. Guarded by `tests/test_seed_lineage.py` so an atom
  that can't cite is caught before it ships.
- **Signing harness + end-to-end proof** (`signing.SigningClientSession`,
  `examples/signing_client.py`, `tests/test_signing_e2e.py`) — the reusable client
  wrapper over an MCP `ClientSession` that holds the agent's secret, checks in once
  (`.bind`), signs every subsequent call (`.call`), and checks out (`.reconcile`) —
  the model it drives never sees the secret. Proven against the REAL willow-mcp
  server: `test_signing_e2e.py` drives the actual FastMCP dispatch over an in-memory
  transport (a signed call passes, an unsigned one is denied, the tier ceiling denies
  an over-tier tool, unregistered stays manifest-only, check-out reconciles clean),
  and `examples/signing_client.py` is a runnable operator demo that launches
  `python -m willow_mcp` as a stdio server with `WILLOW_MCP_ENFORCE_BINDING=1`,
  registers an agent, and shows the whole flow pass. This closes the review's
  "enforcement has never run end to end without the test harness" gap.
- **Client-side signing shim** (`signing.py`, `_read_call_credential` /
  `_current_call_credential` in `server.py`) — the H1 "practical shape" that makes
  tier enforcement run END TO END. The agent's HARNESS (not the model) holds the
  per-agent secret and signs each call; the signature rides the MCP request's
  out-of-band `_meta` (key `willow_call_credential`), never a tool argument, so the
  model can neither see the secret nor fabricate/omit a signature. `signing.py`
  provides `build_checkin_header`, `build_call_credential`, `ClientSigner`, and the
  `signed_call_tool(session, signer, name, args)` one-liner. Server-side,
  `_read_call_credential` pulls `{session_id, call_nonce, sig}` from the request
  context and `_current_call_credential` resolves it (an explicit contextvar wins
  for tests; production reads `_meta`), feeding both the observe hook and the
  enforcement gate. `session_bind` is the ONE bootstrap exemption — the check-in
  carries no per-call credential (no session yet) and authenticates via its own
  header HMAC, so requiring one would deadlock; everything after check-in signs.
  With this, flipping `WILLOW_MCP_ENFORCE_BINDING=1` against a registered agent
  whose harness signs now PASSES a live call (previously only tests could), while an
  un-instrumented client still cannot reach a gated tool — the intended property.
- **Graduated announcement volume** (`announce.py`, the `ReceiptLog.on_record`
  hook) — Phase 5 of the willow-gate integration
  (`docs/design/willow-gate-seam.md` §5): a policy *over* the receipt log, not a
  second log. It decides how loudly each recorded decision is surfaced on the
  operator's log channel, graduated by the caller's BOUND trust tier (louder for
  the less trusted — an unbound caller is loud, Elder's routine calls are silent),
  with every denial and reconciliation discrepancy escalated to ALERT regardless
  of who did it. `WILLOW_MCP_ANNOUNCE` gates it (off by default ⇒ a plain local box
  is unchanged and the record path pays nothing beyond the switch check);
  `WILLOW_MCP_AUDIT_LEVEL` = `full` (per-volume) or `minimal` (only the loud stuff —
  untrusted callers and every denial). Wired through a single `ReceiptLog.on_record`
  observer so it sees every record site from one point and can NEVER break the
  audit write it rides on (sink errors swallowed; the log stays the sole record).
  Binding-mechanism receipts (`bind_observed`/`bind_enforced`) are never announced
  (they ride every call — announcing them would just double each line). Pure
  stdlib; willow-gate's PGP-encrypted announcement ledger is a pluggable
  `announce.set_sink()`, so the base never imports `python-gnupg` (seam-doc D5).
  New `announce` global row in the gates panel surfaces the switch + audit level.
- **Session reconciliation** (`session_binder.reconcile` / `check_out`,
  `ReceiptLog.since`, the `session_reconcile` tool) — Phase 4 of the willow-gate
  integration (`docs/design/willow-gate-seam.md`, hole H3): a check-out
  declare-vs-did diff. At check-out an agent declares the tool CLASSES it
  exercised (`{tools, pass_count, fail_count, drift, state_hash}` — the reconciled
  subset of the 13-field entry header, D4); the server diffs that against the
  ground truth it **cannot feed** — `ReceiptLog.since(app_id, started_ts,
  outcome="ok")`, every gated call that actually ran since check-in, scoped to the
  session window by a SERVER-stamped start time (never the agent-supplied one) and
  classified via `tier_policy`. The verdict flags a false write/execute/admin
  claim (`claimed_not_done` — the H3 catch: a claim no receipt backs, i.e. a lie
  or out-of-band use) and privileged activity not declared at entry/exit
  (`beyond_entry` / `done_not_claimed`); read is ambient, so read-level over/under-
  reporting is surfaced but never fails a session. Reconciling **records but never
  blocks** (`reconciled` / `reconcile_discrepancy` receipt) — it runs alongside
  `session_handoff_write`, not in front of it — and drops the session, freeing its
  per-call nonce set (the H1 residual bound). `pass_count`/`fail_count`/`drift`/
  `state_hash` are echoed, never judged (no independent ground truth).
- **Tier-ceiling enforcement** (`tier_policy.py`, `_enforce_binding_gate` in
  `server.py`) — Phase 3 of the willow-gate integration
  (`docs/design/willow-gate-seam.md`, hole H2): the observed identity binding
  becomes a CONTROL. `tier_policy.py` is the D1 tier→group map as a pure,
  fully-tested table — every `@_guarded` tool is classified into a cumulative
  privilege class (read ⊆ +write ⊆ +execute ⊆ +admin), with a completeness test
  that fails if a tool is added to a group without a class, so the ceiling can't
  silently lag. Inside `_gate`, after `permitted()` allows a tool by the manifest,
  `_enforce_binding_gate` applies the *bound* trust tier: effective authorization
  is `expand(manifest.permissions) ∩ unlocked_tools(trust_level)`. Egress stays
  **double-gated** — `integration_call` / `task_net` need `execute` on a
  non-read-only tier AND the manifest's own-line grant; the tier never softens the
  own-line rule, and `admin` still ≠ sudo. Fail-closed on every ambiguous path
  (missing/forged/replayed credential, tier-below-tool). **Opt-in via two locks**
  (seam-doc D3): the `WILLOW_MCP_ENFORCE_BINDING` env switch (OFF by default —
  registering an agent while off is exactly Phase 2, observe-only) AND per-agent
  registration (a registered app must sign and clear the ceiling; an unregistered
  app stays manifest-only, so a plain local clone is unchanged). The single-use
  call nonce is consumed exactly once — enforcement verifies it inside `_gate`;
  the observe hook steps aside when enforcing. New `enforce_binding` global row in
  the gates panel surfaces the switch's live state beside `strict_trust_root`.
- **Identity binding, observe-only** (`agent_registry.py`, `session_binder.py`) —
  Phase 2 of the willow-gate integration (`docs/design/willow-gate-seam.md`,
  hole H1): the mechanism that lets the gate know *which* agent is calling,
  wired to LOG rather than enforce. An HMAC keystore lives at
  `$WILLOW_HOME/gate/` (dir `0700`, registry `registry.json`, per-agent secret
  `secrets/<agent_id>.key` `0600`); agents are registered CLI-only
  (`register-agent --max-trust {0..4}` / `list-agents` / `revoke-agent`), never
  by an app at runtime — registration is an operator authority, guarded like
  the other sudo-invariant crossings. `SessionBinder.check_in(header)` verifies
  a 13-field signed header (HMAC over the header, reserved-field trap,
  persistent check-in-nonce replay defence, trust capped at the registered
  ceiling) and mints a bound session; `verify_call(...)` re-checks a per-call
  HMAC signature (over `session_id|app_id|tool|call_nonce`) so a bound
  credential cannot be ridden, replayed, or tampered. Exposed as the
  `session_bind` tool (header `agent_id` must equal the caller's `app_id`) under
  a new `binding` group. The server observes the binding on EVERY gated call —
  `_observe_binding()` reads a `_CALL_CREDENTIAL` contextvar, resolves the bound
  tier, and writes a `bind_observed` receipt — but the outcome does not gate
  anything and every failure is swallowed. This is deliberately
  **observe-only**: it makes the identity signal real and auditable before any
  Phase 3 turns it into enforcement, so the binding can be watched in receipts
  without risking a lockout. Vendored/self-contained (seam-doc D5) — pure
  `hashlib`/`hmac`/`os`, no `python-gnupg` dependency.
- **Friction-floor watcher** (`friction.py` + vendored `friction_floor.py`) —
  Phase 1 of the willow-gate integration (`docs/design/willow-gate-seam.md`): a
  model-free, deterministic relationship smoke detector. It watches one thing —
  whether the agent has stopped being *other* and is mirroring the user back,
  smoothed, WHILE the user is escalating — and when a window of agent turns sits
  below a friction floor during escalation it raises a loud, human-facing flag
  ("the agent has stopped being 'other' — no pushback, no grounding, mostly
  echo; look at turns …"). It NEVER blocks and NEVER egresses; it is a SIGNAL,
  not a verdict (false-positives happen, a clever mirror can duck it) — its value
  is observability: it makes an invisible thing leave a trace. Two tools:
  `friction_scan` (scan a `[{role, text, ts?}]` window; persists any flag,
  deduped by content, to the `friction_flags` collection) and
  `friction_flags_list`. New `friction_read`/`friction_write` groups (both in
  `full_access`). Orthogonal to the auth path — it wires to transcripts, not the
  gate. The scanner is **vendored** from willow-gate (Apache-2.0) rather than
  taken as a dependency, because it is pure stdlib while the willow-gate package
  pulls `python-gnupg`; keeping the base dependency-free wins (seam-doc D5, for
  this pure piece). Must be driven from OUTSIDE the watched model — a mirror
  cannot audit itself.
- **Lineage / provenance atoms** (`lineage.py`, prototype) — a queryable "story
  of this willow" for the user-facing base store. Agents dropped into a running
  willow keep asking where something came from, what was here before, and why it
  is this way; a plain knowledge record answers "what is true", a lineage atom
  answers **provenance**. Split into two layers, modeled on willow's own
  `{from,to,relation,context}` edge graph: NODES are disciplined atoms
  (rationale, evidence, authority) in the `lineage` collection; RELATIONSHIPS are
  typed directional EDGES in `lineage_edges` (willow-mcp's own collection, not the
  vault's inherited graph, so the base stays portable), and direction is QUERIED,
  never stored twice — "is X current?" is "does any edge point `to: X` with
  `relation: supersedes`?", which cannot drift the way a hand-kept back-pointer
  can. Three traversed relations, each earning its place by changing what `why`
  returns and what an agent does: `supersedes` (replaces — the old atom becomes
  non-current), `derived_from` (came from but did NOT retire — both stay valid),
  `motivated_by` (the friction behind it; may point at a gap id or external
  node). Tools: `lineage_record`, `lineage_link` (add one edge post-hoc),
  `lineage_why` (returns the atom plus its supersedes chain, derived_from, and
  motivated_by — the lineage, not a blob), `lineage_list`. `record` REQUIRES a
  non-empty rationale and at least one evidence citation — an atom that can't
  cite is lore, not memory, and is refused. New `lineage_read`/`lineage_write`
  groups (both in `full_access`). The MECHANISM is agent-neutral and ships in the
  base; any one willow's specific story is content it records into its own store.
- **Store/gap introspection & cleanup tools** — `whoami` (your own manifest and
  effective permissions; ungated like `diagnostic_summary`), `store_collections`
  and `store_stats` (list / count the SOIL collections in your `store_scope`
  without a search), and `store_purge_collection` / `gap_delete` /
  `gap_purge_topic` (reversible soft-delete cleanup — a whole collection, one
  gap, or every gap under a topic; each confirm-guarded and archive-don't-delete,
  with `gap_purge_topic` skipping promoted gaps). Shaped by dogfooding the server
  from inside — each tool surfaced the need for the next.
- **One-command local sandbox + native session load.**
  `scripts/sandbox-bootstrap.sh` and fresh-install Postgres DDL
  (`docs/schema/{knowledge,agents,routing_decisions}.postgres.sql`) take a clone
  to a working stdio server; a synchronous `SessionStart` hook
  (`.claude/hooks/session-start.sh`) plus `.claude/settings.json` provision the
  box (venv, `$WILLOW_HOME`, Postgres, bubblewrap) and load willow-mcp natively
  at session start on Claude Code on the web, and activate the `PreToolUse`
  sudo-invariant guard.
- **Egress secret redaction** (`secret_scan.py`, wired at the `_guarded`
  funnel) — defense-in-depth for the standing guarantee "no tool ever returns a
  credential." The credential *accessor* already withheld values
  (`credential_source()` returns a source, never the secret); the *data* path
  did not — a stored record, a KB atom, task output, or an integration response
  body carrying an `sk-…`, an `AKIA…`, or a private-key block was returned
  verbatim. Now the one funnel every tool response passes through redacts
  high-confidence credential formats (AWS access key id, provider `sk-` keys,
  GitHub/Slack/Google/Stripe tokens, JWTs, PEM private-key blocks) to
  `[REDACTED:<kind>]` before egress. Redacts rather than blocks, so legitimate
  retrieval survives minus the credential; precision-first patterns so ordinary
  ids/hashes are not false-positived; fail-closed if the scanner itself errors
  (the payload is denied, never returned unscanned); and payload-free receipts
  (a `redacted` row records only WHICH kinds, never the value). Unit contract in
  `test_secret_scan.py`, end-to-end store round-trip in `test_server.py`.
  - **Per-manifest exemption** (`gate.egress_secret_exempt`): a tool that
    legitimately must return a raw token — the canonical case is an
    `integration_call` performing an OAuth token exchange — can be named in its
    app's manifest `egress_secret_exempt` list. The scan still runs (the audit
    trail stays complete); an exempted return is kept raw but receipted as
    `credential_returned` with the kinds, so the exception is loud, never
    silent. Fail-closed toward redaction: a bad app_id, a missing/unreadable
    manifest, or a malformed field exempts nothing, and — since manifests are
    operator-side (the PreToolUse hook blocks an app from writing its own) — an
    app can never exempt itself. Per-tool, not a blanket unlock.
- **Native project orientation.** Explicit manifest collection aliases map
  charter names to flat SOIL names without generic slash rewriting.
  `session_enter` returns project records, ORIENT/FRANK status, latest project
  handoff, and persona voice context; project-scoped v3 handoffs cannot bleed
  across projects. A supported Cursor SessionStart template invokes this path
  directly without fylgja or a persona picker.
- **Governance continuity** — interactive operator-only atomic consent
  administration; an adapter over the existing Postgres FRANK chain; strict
  citation-before-act constitutional envelope metering; and idempotent
  `fleet.json` roster reconciliation that preserves contested rows.
- **Local governance CLI** — `willow-mcp consent status|set|reconcile` and
  `willow-mcp roster status|sync`. Mutation commands reject non-interactive and
  Kart execution and are blocked by the bundled self-grant hook.
- **Installer-managed standalone workers.** Fast and batch systemd user units
  carry explicit standalone environment, while the Postgres queue now enforces
  lane isolation, attributed/timed claims, stale recovery, bounded retries, and
  terminal timestamps. Readiness distinguishes absent, dead, stale, and
  stranded workers without starting or stopping services during installation.
- **Signed per-task Kart egress authorization (B-37).** Network rows now carry
  an operator-signed envelope binding submitter, exact normalized task hash,
  scope, expiry, and one-use nonce. The executor rechecks capability, consent,
  lease, strict trust-root state, signature, and replay immediately before shell
  launch. `willow-mcp sign-net-task` is interactive/local-only and no MCP tool
  can mint signing authority.
- **The Grove** (`the_grove.py`) — a rings store for *lessons*, sibling to
  `schema_profile`'s vocabulary rings but unbounded on purpose: vocabulary may
  be pruned cheaply, lessons are kept precisely so the deployment cannot become
  something that forgets them. One ring per lesson (`add_ring`/`rings`/`depth`),
  `canopy()` (the visible architecture), `deep_roots()` (the recorded lessons),
  and a pipe-friendly status: `python -m willow_mcp.the_grove --status` reports
  stability, ring depth, and soil health; run with no arguments for the resting
  display. A diseased rings file reads as empty but reports the grove
  `unsettled` rather than silently claiming depth 0.
- **`core.record_lessons()`** — distill any SQLite journal (any schema — the
  table holding the writing is introspected, never assumed) into entry count,
  date range, and theme tallies, then grow exactly one grove ring carrying the
  lesson worth keeping. The source is opened `mode=ro` — a journal handed to
  this function is being remembered, not edited — and every failure is
  fail-soft (`{"error": ...}`, no ring), because a ring must never record a
  lesson that wasn't actually learned.
- **Integration adapters** (`integrations.py`) — outbound HTTP adapters with a
  shared base (env→vault credential resolution, bounded stdlib transport with
  Retry-After-honoring retries, credential-scrubbed errors). Two live adapters
  (`github`, `huggingface`) and six **declared stubs** (`gmail`, `slack`,
  `notion`, `google-drive`, `datadog`, `jira`) that refuse fail-closed and name
  what earns their implementation. New tools `integration_list`,
  `integration_status`, `integration_call`; new operator CLI
  `willow-mcp-integrations` (`list` / `check` / `set-token`). Live calls are the
  fourth consumer of the three-key egress gate, keyed on a new
  `integration_net` capability — its own line, never implied by `task_net` or
  `full_access`, because the server-process lane is strictly more privileged
  than the sandbox lane. `integration_call` is likewise excluded from
  `full_access`. See `docs/design/integrations.md` for the earn rule.
- **`willow-mcp tree` / `tree_view.build_tree()` — the integration seam for a real
  dashboard.** `docs/design/*.html` sketches a client UI as a tree (trunk/sap/
  canopy/roots/rings/leaves/litter/stomata) with fabricated numbers; `tree`
  makes it real, one call returning every part in that shape instead of a
  dashboard assembling `fleet_status`/`fleet_health`/`kb_startup_continuity`/
  `receipts_tail`/`gates` itself. `sap`/`canopy`/`leaves` call straight into the
  same `@_guarded` tool functions an MCP client would reach (gating, rate
  limiting, and receipt logging all still apply) and degrade to
  `{"error": "postgres_unavailable"}` with no database configured, matching
  those tools' existing shape. `roots`/`rings`/`litter`/`stomata` read local
  SQLite/filesystem state directly and work with no Postgres at all. Adds
  `Store.list_collections()` (factored out of `search_all`'s own enumeration)
  as the `roots` data source.
- **`willow-mcp gates` — every authorization gate as one on/off panel, egress-lease
  shaped.** Diagnosing a denial meant knowing which of a dozen-plus gates to check
  (manifest permissions, `task_net`, `integration_net`, `consent.*`, egress lease,
  identity bindings, strict trust root, severance, human-orchestrator attestation,
  worker liveness) and which file or CLI command controlled it. `gates` shows all
  of them at once, each rendered the way the egress lease already renders itself:
  on/off, plus how long the "on" is good for — `standing` for gates with no expiry,
  `process-lifetime` for env-var gates that only change at restart, or a live
  countdown for the lease. `--html` writes a self-contained static snapshot with a
  client-side ticking countdown and copy-to-clipboard action buttons; `--json`
  dumps raw rows for scripting. New `allow-permission` / `deny-permission`
  subcommands give manifest permission groups the operator-only local-CLI
  affordance they lacked before (only hand-editing `manifest.json` or a full
  `compile-agents` regenerate existed prior) — local-CLI-only and never MCP tools,
  the same sudo-invariant boundary as `grant-net`/`confirm-binding`, so an agent can
  never grant itself a permission it was just denied. `consent.*` rows are
  read-only by design (willow-mcp never writes that policy) and never show a
  command.
- **`gates` is now interactive — a real TUI and a live local HTML dashboard, not
  just a snapshot.** Bare `willow-mcp gates` in a real terminal opens a curses
  screen: arrow keys / j-k to move, enter/space to actually flip the highlighted
  gate — grant/revoke a lease (prompts for TTL + reason), allow/deny a permission,
  confirm an identity binding, drain the task queue once. `willow-mcp gates
  --serve` does the same over a `127.0.0.1`-only local HTTP server with real
  clickable buttons, for anyone who'd rather use a browser. Both share one action
  layer (`gates_actions.py`) with the `allow-permission`/`grant-net`/
  `confirm-binding` CLI subcommands — pressing a row calls the exact same
  functions, no new authority. `--json`/`--html`/`--static` are unchanged and
  still what runs automatically when stdout isn't a real terminal (piped, CI),
  so nothing scripted against the old output breaks.
- **Gates dashboard: readable state labels and a real layout, not one long
  scroll of identical cards.** Feedback on the live HTML dashboard: bare
  ON/OFF buttons don't say what "on" means (granted? allowed? running?), and
  ~30 same-sized cards in one flat grid reads as noise, not a dashboard. Every
  row now carries a `state_label` in context — GRANTED/NOT GRANTED,
  ALLOWED/BLOCKED, ACTIVE/NONE, CONFIRMED/PENDING, RUNNING/STALLED/STOPPED,
  ENABLED/DISABLED — and a `category` (egress & network / system / identity /
  permissions) that both the TUI and the two HTML pages now group by instead
  of showing everything at once. The HTML pages default to the egress tab
  (smallest group, the one with a clock and real consequence) with a summary
  strip above the tabs for at-a-glance state, and render the ~20-row,
  rarely-touched permissions group as a compact single-column list instead of
  large cards. New shared module `gates_html.py` holds the CSS/JS both the
  static snapshot (`gates_panel.render_html`) and the live dashboard
  (`gates_serve.py`) now render through, so the two pages can't drift apart
  the way two independent ~200-line templates eventually would.
- **Time-boxed egress leases** (B-32 / L-NET-02). `task_submit(allow_net=True)` now
  needs a **third** key: an unexpired lease issued by the operator with
  `willow-mcp grant-net <app_id> --ttl 30m --reason ...` (ceiling 3h, per FRANK
  `cc553729`). `task_net` is demoted to a capability — *this app may ever ask* —
  while the lease is the grant itself, carrying an issuer, a reason, and a deadline.
  **No MCP tool can mint a lease**: issuance is local-CLI-only, exactly as
  `confirm-binding` is. New `revoke-net` and `net-status` subcommands. Leases are
  read fail-closed — absent, unparseable, expired, over-ceiling, a deadline with no
  timezone, or a record naming a different `app_id` than the file it sits in all
  deny. Because leases live under `mcp_apps/`, they inherit B-14's `bound_ro`
  sandbox mount: a sandboxed task cannot mint one (verified — `OSError(EROFS)`).
  `diagnostic_summary` gains a `net_lease` check whose `self_writable` field names
  every authorizing key the running process could forge, and the PreToolUse hook
  blocks an agent from writing any of them. **The residual is real and deliberate:**
  on a single-uid host the agent can still write the lease, so this narrows and
  audits the self-grant rather than preventing it. Set
  `WILLOW_MCP_STRICT_TRUST_ROOT=1` after `chown`ing the trust root to a uid the
  agent does not run as, and egress is refused whenever the keys are self-writable.
  Off by default, because enabling it before that separation exists would deny
  egress on every current install.
- **Two-key egress gate** (B-29). `task_submit(allow_net=True)` now requires the
  operator's standing `consent.internet` from `$WILLOW_HOME/settings.global.json`
  **in addition to** the app's `task_net` capability. Either one missing denies
  (`net_denied` / `consent_denied`) before any write. Flipping `consent.internet`
  to `false` stops egress fleet-wide without editing a single manifest. The new
  `consent.py` reads that policy **fail-closed** — an absent file, an unparseable
  file, or a non-boolean value all read as denied — and only ever reads it; the
  policy is authored by willow-2.0. `diagnostic_summary` gains a `consent` check
  that raises an error when the legacy `consent.json` and canonical
  `settings.global.json` disagree, rather than silently obeying one.
- **Worker liveness** (Kart lift stage 4, B-26). `willow-mcp worker` publishes a
  heartbeat through kartikeya's `on_heartbeat` seam. `fleet_health` now reports
  `workers` (each `alive` / `stale` / `dead`) and a `stranded` boolean — true when
  there is pending work and no live worker — and `diagnostic_summary` gains a
  `worker` check that names the condition and its fix. Previously a submitted task
  looked identical whether a worker was about to claim it or none existed.
  Heartbeats are advisory telemetry, never authorization: no gate reads them, and
  reads verify the recorded pid is a live local process.
- **HTTP serve mode** (`--serve`) with OAuth 2.0 + PKCE against Google/Apple as
  the upstream IdP, plus a local credential vault (`willow-mcp setup`).
- **Identity binding**: serve-mode sign-ins propose an unconfirmed
  `(issuer, subject_id) → app_id` binding; an operator-only, stdio-local
  `willow-mcp confirm-binding` confirms it before any tool permission applies.
  Fail-closed for authenticated-but-unbound callers.
- **`email_basis`** on bindings (`asserted` / `first_auth_only` / `relay` /
  `unavailable`) so downstream code knows how much to trust an IdP email, plus
  `email_drift` annotation when a bound identity's email changes.
- **Manifest-based ACL gate** (`gate.py`): every tool call is authorized against
  `$WILLOW_HOME/mcp_apps/<app_id>/manifest.json` — no ACL database, no external
  auth service. Permission groups: `store_read`, `store_write`, `knowledge_read`,
  `knowledge_write`, `schema_admin`, `task_queue`, `agent_dispatch`, `fleet_read`,
  `context`, `audit`, `full_access`.
- **`diagnostic_summary`** — a self-check that answers "is this install wired
  correctly?": SOIL store (path/writable/collections), Postgres (reachable +
  which database + whether willow-mcp's tables are present), schema-confirmation
  state, your `app_id`'s manifest + resolved permissions, identity bindings, and
  the config environment — then a verdict (ok/degraded/broken) with named
  problems and fixes. Deliberately ungated (it must answer even when the manifest
  or database is misconfigured); reveals only the caller's own config, never
  fleet rows or vault secrets; serve mode requires a confirmed identity and
  redacts absolute paths. Its headline case is the empty-DB / wrong-`WILLOW_PG_DB`
  footgun (Postgres connects but points at a database without the tables).
- **Session context** (`context_save` / `context_get` / `context_list` /
  `context_expire`) — ephemeral, per-identity working state that survives across
  sessions, with an optional TTL. SOIL-backed (no Postgres needed); reads
  transparently skip and purge expired entries; scoped to your `app_id`.
- **`receipts_tail`** — read your own most-recent tool-call receipts (a
  self-audit trail); scoped to your `app_id`, never another identity's calls.
- **Schema adaptation**: read tools adapt to the host database's real column
  names; write tools refuse (`unconfirmed_schema`) until the mapping is reviewed
  and confirmed via `schema_confirm_mapping`.
- Tool set expanded 11 → 27 (`kb_*`, `agent_*`, `fleet_*`, `schema_confirm_mapping`,
  `diagnostic_summary`, `context_*`, `receipts_tail`).
- Input sanitizer, per-caller rate limiter, and a receipt log.
- Claude Code plugin: a `PreToolUse` hook that redirects raw `psql`/`sqlite3`
  access to the matching MCP tool, and `schema-confirm` / `willow-serve` skills.
- `scripts/willow-serve` — turn OAuth serve mode on/off on demand via a systemd
  `--user` service, toggling the matching `.mcp.json` client entry to match.
  Installed unit template in `deploy/`.
- Dockerfile and GitHub Actions test workflow (runs against a Postgres service).

### Fixed
- **`kb_startup_continuity` crashed on a jsonb `tags` column**
  (`operator does not exist: jsonb ~~`) and silently returned empty on a native
  `text[]` column. Now branches on the column type: `::text LIKE` for text /
  jsonb, `= ANY(col)` element match for arrays.
- **Receipts escaped the sovereign box.** The tool-call audit trail defaulted to
  `~/.willow/mcp_receipt.db` — outside any box `$WILLOW_HOME` points at. Now
  defaults under `$WILLOW_HOME` (explicit `db_path` / `WILLOW_MCP_RECEIPT_DB`
  still win), keeping the audit trail inside the data-vault boundary.
- **Test isolation could be defeated by the ambient environment.** conftest used
  `os.environ.setdefault`, so an exported `WILLOW_HOME`/`WILLOW_STORE_ROOT` (e.g.
  from the new SessionStart hook) ran the suite against a real store, polluting
  it. It now force-sets the isolation vars.
- **Purge confirm-guard degeneration.** An explicit empty `collection`/`topic`
  made the `confirm != target` check pass (`"" == ""`); the purge tools now
  reject an empty target before the confirm check.
- **PreToolUse guard coverage.** The owned-store tripwire now catches
  psycopg3/asyncpg/pg8000 and `vault.db`/`kart.db`/`store.db` (a SOIL collection
  reached by absolute path); its known limits (a `python -c` one-liner, unlisted
  clients) are documented rather than overclaimed.
- **`willow-mcp gates`/`net-status`/`tree` crashed with an unhandled
  `BrokenPipeError` traceback when piped into something that closes early**
  (`willow-mcp gates | head`, `willow-mcp net-status app | grep -q active`) —
  found by wiring the CLI into a CI smoke test. These subcommands print
  multiple lines and are exactly the shape someone pipes into `head`/
  `grep -q`; a downstream reader closing before the writer finishes raises
  `BrokenPipeError` on the next write, which Python does not handle for you.
  `main()` now wraps its dispatch and exits clean (code 1) instead.
- **`pip install willow-mcp[worker]` was advertised but never existed (B-27).**
  The worker's "kartikeya is missing" errors, its `--help` text, and
  `task_queue.py`'s docstring all pointed at a `[worker]` extra; `pyproject.toml`
  declares no extras at all, and `kartikeya` has been a hard dependency since the
  B-22 close-out. The one message shown when a worker can't start told operators
  to run a command that errors. All four sites now say `pip install willow-mcp`.
- **Schema confirmation could accept a name match as truth (#20).**
  `schema_confirm_mapping` mapped canonical fields to real columns by name and
  confirmed without ever showing the data — so a `content` column that actually
  holds a provenance blob (with the real text in `title`/`summary`) would be
  confirmed as canonical `content`, and reads returned metadata instead of
  knowledge. `schema_confirm_mapping` now takes `preview=True` (dry-run:
  proposed mapping **plus** a rendered `sample` row, nothing written) and, on a
  real confirm, includes the same `sample` — confirmation is never blind. The
  `schema-confirm` skill requires reviewing the sample before confirming, and
  `diagnostic_summary` reports each table's field→column map so a
  confirmed-but-wrong mapping is visible in the self-check.
- `--port` / `--host` CLI flags were silently ignored in serve mode — the
  FastMCP object, base URL, and OAuth issuer are built at import time and never
  saw the argparse values. Resolved at import with precedence CLI > env > default.
- `task_*` / `fleet_health` referenced a nonexistent `kart_task_queue` table;
  pointed at the real `tasks` table.
- Security-audit hardening (Level 2 WLWR1) across the tool surface.

### Changed
- **`full_access` completeness.** Now includes `specialist_list` /
  `specialist_get` and the new store/gap read tools, matching the documented
  contract ("all gated tools except the egress lines `task_net` and
  `integration_call`"); `permissions-matrix.md` corrected to match. Bulk
  `gap_purge_topic` is its own opt-in `gap_purge` group (it soft-deletes across
  the fleet-shared gaps backlog), not folded into everyday `gap_write`.
- Repository is agent-neutral: removed personal/fleet-specific references from
  the public surface.

## [1.2.0] — 2026

### Added
- Full parameter descriptions and behavior annotations for all tools.

## [1.1.0] — 2026

### Added
- Multi-keyword AND search in `knowledge_search`.
- Record API and `WILLOW_STORE_ROOT` for pointing at an existing store root.

### Changed
- **Breaking**: aligned the SQLite store schema with willow-1.7's `WillowStore`.

## [1.0.0] — 2026

### Added
- Initial release: agent-neutral MCP server with a SQLite store (SOIL),
  Postgres knowledge base, and Kart task queue (11 tools).

[2.1.0]: https://pypi.org/project/willow-mcp/2.1.0/
[2.0.1]: https://pypi.org/project/willow-mcp/2.0.1/
[2.0.0]: https://github.com/rudi193-cmd/willow-mcp/releases
[1.2.0]: https://pypi.org/project/willow-mcp/1.2.0/
[1.1.0]: https://pypi.org/project/willow-mcp/1.1.0/
[1.0.0]: https://pypi.org/project/willow-mcp/1.0.0/
