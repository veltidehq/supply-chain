# AGENTS.md

Rules for every coding agent working in this repository. `project-context.md` holds the universal
ethos; `_bmad/custom/story-lifecycle.md` holds the story lifecycle; `docs/agent-readiness.md` holds
the decisions (D1-D14) and the CI design.

Portfolio is the tracker (MCP server `portfolio`; use the project slug `armoury` until the tracker has `supply-chain`; then also remove `project` from `flow.json`): it owns story status, approvals,
deferred work and decisions. Read `_bmad/custom/portfolio-tracker.md` before you change one of them.
Never edit `sprint-status.yaml` or `deferred-work.md` by hand.

## Layout

```
Cargo.toml                 Cargo workspace (resolver 3, edition 2024)
proto/agent/v1/            agent <-> control-plane protocol (agent.proto)
agent-proto/               prost types generated from proto/ (build.rs, protox; no protoc)
control-plane/             `supply-chain` binary: web app + REST API on one origin, port 8080
  src/{postgres,blob,health,instance,preferences}/  capabilities: database, migrate and
                           maintain, S3 and content-addressed objects, readyz and storage health,
                           air-gap mode, user preferences
  src/evidence/            hash-chained evidence ledger and its verification (Story 2.1); verify/:
                           the chain, every checkpoint and the newest one outside the database;
                           checkpoint/: the signed checkpoint job, its statement, the copy under
                           `ledger/checkpoints/` in the object store and `supply-chain ledger` (Story 4.11); trail/: the
                           one read of the ledger, for the fleet, one subject and one entry (Story 5.5)
  src/inventory/           registry and package feed connections, the provider APIs, discovery and the River
                           enumeration job that records artifacts (Story 2.2); sbom/: the Syft SBOM
                           job, its stored SBOM, package index and ledger entry (Story 2.3), and the published
                           package of a feed version in its own SBOM (sbom/published.rs, DW-100);
                           reenumerate.rs: the periodic re-enumeration; enumerate/removal.rs: digests
                           no longer present (Story 2.5); connector.rs: the connector collection (registry,
                           npm, PyPI, Maven, Cargo, Go) that enumeration and the SBOM job use; packages/: the
                           feeds, archive checksum and safe unpack (Story 2.6), measured digests (Story 2.7);
                           registry/media.rs: OCI artifacts by manifest media type (Story 2.8);
                           software/: `/api/v1/artifacts` list, detail, packages and audit trail, Check
                           again and the connection retry (Story 2.11); licenses.rs: the licences of each package (Story 7.1); deployment.rs: the digest match of
                           running rows, Deployed first, copies and locations at query time (Story 3.5); filesystem/:
                           `POST /api/v1/filesystems`, an uploaded archive read by Syft and Grant and stored as software (Story 7.2)
  grype/                   the patch of the Grype that the image builds from source (Story 4.15)
  src/feeds/               the Grype DB in `<feeds-dir>/grype/<version>/`, recorded once per version; the
                           current DB (Story 2.4); listing.rs, update.rs, schedule.rs: the listing on a
                           schedule (connected mode), the archive SHA-256, `grype db import`, activation by
                           rename, the current and previous versions kept, a failure reported (Story 4.1);
                           bundle/: `supply-chain bundle scope`, `create` and `verify`, the offline feed bundle
                           (manifest, scope manifest, the five sources, the signed tar; Story 4.5);
                           bundle/import/: `POST /api/v1/feed-bundles`, the trusted keys, the not-newer
                           rule and the one-transaction activation of a bundle (Story 4.6);
                           search.rs: `grype db search`, the records of an ID that no finding has (Story 6.2);
                           github.rs: the CVE of each GitHub record, read one time for each DB (Story 6.8)
  src/scan/                the scan job: Grype's one fixed call on a stored SBOM, typed findings with
                           their aliases, `scan.completed` (Story 2.4); on a new DB, resolved findings and
                           `scan.reevaluated` (Story 4.2); grype/cvss.rs: each finding's CVSS from the Grype
                           record (Story 4.3)
  src/license/             the license job beside the scan (Story 7.1): grant.rs: Grant's one fixed call; reading.rs: its run and
                           a direct reading; declared.rs: its licences on each package of the SBOM; declared/expression.rs:
                           the declared expressions that Grant splits; store.rs: the evaluation of each source,
                           `license.evaluated`, the missing ones; image.rs: the image itself, with the credentials only in the
                           environment; source.rs, api.rs: `/api/v1/license-source`, the fleet's source (Story 7.2); policy/:
                           `/api/v1/license-policy`, its versions, and the normal form of an SPDX ID or expression
                           (normal.rs), what each version changed (history.rs); judge.rs: the licences of one package by a policy; findings.rs: the findings of
                           one result; apply.rs: the job that judges all stored licences again, without Grant (Story 7.3)
  src/enrichment/          KEV and EPSS (Story 4.3): kev.rs and epss.rs fetch and validate each document,
                           update.rs and store.rs activate it as a snapshot with its ledger entry,
                           schedule.rs: the interval (connected mode); issues join it on any alias at read time;
                           cve.rs, osv.rs: the CVE List v5 (baseline, then daily deltas) and OSV (fleet-scoped
                           or full mirror) as versioned records, records.rs: their snapshots and upserts (Story 4.4)
  src/reeval/              re-evaluation (Stories 4.2, 4.15): a tokio loop follows the current DB; each new DB
                           gives one scan job for each stored SBOM, a run and `reeval.fleet_evaluated`
                           (store.rs); delta.rs (`grype db diff`) has no caller until Story 4.15 T8
  src/posture/             `GET /api/v1/posture`, read-only: fleet counts by state, coverage gaps,
                           provenance and the freshness rule (Story 2.9); trend.rs: the 30-day open-issue
                           trend from history; issues/: `GET /api/v1/findings`, the finding groups with
                           fleet-wide counts, keyset pages and the issue sentence (Story 2.10); runtime.rs:
                           runtime coverage (clusters by connection, running digests by match), the
                           `not_reporting` and `unmatched` gaps and their caveats (Story 3.6); licenses.rs: license
                           coverage and its gap, only in the posture answer (Story 7.1); issues/given.rs: the
                           finding groups of given keys, for a blast-radius answer (Story 6.2)
  src/graph/               the AGE graph as a projection (Story 6.1): tables.rs: what it must hold, from the
                           relational tables; write.rs, apply.rs: the follower that applies `graph.changes`
                           (filled by triggers) and the rebuild; compare.rs: the check on a schedule;
                           health.rs: the health warning and the caveat; `supply-chain graph rebuild|check`
  src/triage/              review decisions, insert-only, each with its ledger entry, and which one applies to
                           an issue (Story 5.3); record.rs: the write under the chain lock; places.rs: all places
                           or one piece of software, the status at each place and `mixed` (Story 5.8);
                           vex/: `GET /api/v1/vex`, the decisions of the fleet or of one piece of software as
                           OpenVEX or CycloneDX, checked against `tests/fixtures/vex/` (Story 5.6);
                           vendor/: `/api/v1/vex-documents`, a vendor's OpenVEX or CycloneDX document, its match on
                           exact identifiers (purl.rs, matching.rs) and the current claims about a finding, which
                           never set a status (Story 5.7)
  src/blastradius/         `/api/v1/blast-radius-queries`, a long operation (Story 6.2): question.rs: the parser and the
                           version match; aliases.rs: the IDs of a vulnerability; paths.rs: the Cypher reads, with typed
                           `agtype` parameters; read.rs: the work in one snapshot; found.rs, answer.rs: the answer, its
                           pages and caveats; operations.rs: the last 32 answers, in memory for 10 minutes; found/order.rs:
                           the order of the software that a reader asks for (Story 6.3); question/node.rs: the four exact
                           forms of a node of the map; question/vulnerability-ids.json: sample IDs, also for the test of ⌘K
                           (Story 6.10); select.rs, found/selected.rs: the rows of one node; neighbours.rs:
                           `GET /api/v1/graph/neighbours`, the packages without a finding and the copies by name (Story 6.6);
                           latency.rs: the times of the last 24 hours' questions and their stages, for the health (Story 6.7)
  src/exports/             `/api/v1/exports` (Story 6.5): a CSV, JSON or PDF of a whole view, stored with its insert-only
                           record and ledger entry; view.rs: the request and the screen's own read in one snapshot; csv.rs,
                           json.rs: the file forms; report.rs, answer.typ: the Exposure report; words.rs: the plain words,
                           as `web/src/lib/messages/`; words/answer.rs: the question and the answer; store.rs: the record, the list
  src/print/               printed reports: the Typst run, the fonts, the shared look `report.typ` and its typed blocks
                           (Story 6.5; evidence packs reuse it, Epic 9)
  src/tools/               runs pinned CLIs (Syft, Grype, Grant, cosign, Typst) with a cleared environment, a timeout,
                           stderr capture and a run folder; memory.rs: the free memory of the container (Story 6.8)
  src/signing/             cosign `sign-blob` with a key and offline `verify-blob`, with a strict check of
                           the Sigstore bundle file (Story 4.5; checkpoints 4.11, packs 9.4); key.rs: the
                           mounted signing key, imported once at start, and the trusted public keys (Story 4.11)
  src/agentgw/             agent gateway (Story 3.1): clusters and `/api/v1/clusters`, single-use enrollment
                           tokens, the built-in agent CA sealed by the keyring, and the mTLS agent port
                           (`rustls`, port 8443) where agents enrol and renew with protobuf bodies;
                           report/: the gRPC report stream on the same port, running.rs: each cluster's
                           running containers, heartbeats and `/api/v1/clusters/{id}/containers` (Story 3.2);
                           listener/: the port's connection and stream limits and its drain at shutdown,
                           report/streams.rs: the newest stream per cluster, report/: the snapshot bound,
                           store.rs: each cluster's connection state from its last heartbeat (Story 3.3);
                           poll.rs: the HTTPS long-poll fallback in sessions, listener/certificate.rs: the
                           operator's server chain from a TLS Secret, the transport of each heartbeat (Story 3.4)
  src/keyring/             envelope encryption of stored credentials and the agent CA key under the master key
  src/auth/                sign-in, OIDC, sessions, RBAC and the auth middleware; generated/operations.json
                           is gen:api output
  migrations/              forward-only sqlx migrations (`supply-chain migrate`, Helm hook Job); the
                           `evidence` schema: ledger, `enable_history`, month partitions; `inventory`,
                           `feeds` (with the GitHub IDs, Story 6.8), `scan` (with `scan.backlog()`, the pipeline backlog, Story 2.5),
                           `agentgw` (clusters, token hashes, the CA, running containers, heartbeats and
                           their transport), `reeval` (runs and their selection; with
                           `inventory.sbom_match_keys`, `scan.resolved_findings` and the
                           `scan.evaluations` view, Story 4.2), `enrichment` (KEV and EPSS snapshots;
                           with `scan.findings.cvss`, Story 4.3; CVE List and OSV records, Story 4.4),
                           `license` (evaluations and the licences per package, Story 7.1; one for each source, the
                           fleet's source and `license.current_sources`, the one rule of the result that counts, Story 7.2; the policy's
                           versions and `license.findings`, Story 7.3),
                           `exports` (the insert-only record of each export, Story 6.5),
                           `graph` (the outbox and the state of the AGE graph `supply_chain`, whose labels only
                           a migration can add, Story 6.1)
  src/commands.rs          `supply-chain bundle`, `supply-chain ledger` and `supply-chain graph`, with the settings and the signing key that
                           `main.rs` loads the same way
  src/main.rs              wiring only
  src/httpapi/             router mount; cursor.rs: the opaque list cursor; upload.rs: a body streamed to a file; server/generated/ is gen:api output (never edit)
agent/                     `supply-chain-agent` binary: read-only cluster watcher; src/identity/: its own key,
                           enrolment, the identity Secret and renewal at half the lifetime (Story 3.1);
                           src/watch/: reflectors on pods and their owners, a new pod list for each stream
                           (relist.rs); src/report/: the mTLS gRPC stream of snapshots, deltas and heartbeats
                           with a jittered reconnect (Stories 3.2, 3.3); poll.rs: the HTTPS long-poll fallback,
                           transport.rs: `auto`, `grpc` or `long-poll`, channel.rs: the proxy's CONNECT tunnel;
                           identity/settings.rs: transport, proxy and CA bundle settings (Story 3.4);
                           tests/locked_down/: the binary against a fake Kubernetes API, agent port and proxy
api/openapi.yaml           the REST contract (source of truth)
web/                       SvelteKit SPA (adapter-static, SSR off), Tailwind v4, shadcn-svelte
  src/lib/api/             TS types generated by gen:api (never edit)
  src/lib/components/ui/   shadcn-svelte primitives only
  src/lib/{auth,command,design,messages,theme}/  session and sign-in calls, palette, brand-layer
                           components (design/ExploitedText.svelte, design/TechnicalDetails.svelte: the
                           Actively exploited marker and the technical-details block, Story 4.3;
                           design/GroupMarker.svelte: the marker of a finding group, Story 6.9;
                           design/LicenceMarker.svelte: a package's licence, Story 7.1), the message
                           catalogue and its copy guard, tokens and fonts
  src/lib/posture/         the posture call, its words and the gap rows that Home and Software share
  src/lib/issues/          the findings call that Home and the Findings badge share, and its words; the review
                           panel and the Review decisions (VEX) block of Findings and Software (Stories 5.4, 5.6);
                           what vendors say about a finding (Story 5.7); the scope of a decision and the places
                           with their own (ReviewScope, OwnDecisions, places.ts, Story 5.8)
  src/lib/exposure/        the Exposure question (URL grammar, the form of a typed text), its one query with the poll, the
                           answer in words, and the summary of a finding on Home and Findings (Story 6.3); map.ts: the
                           model of the map, answer-map.ts and software-map.ts make it, map-rows.ts reads the
                           roll-ups, map-state.svelte.ts holds both for the page, map-layout.ts places the nodes, with the zoom and the arrow keys (Story 6.4);
                           table-rows.svelte.ts: the findings and packages under the software of a Table, list-pages.svelte.ts: the pages of
                           one list (Story 6.8); centre.ts: the forms of a node and what a step names, place-map.ts, neighbours.ts, near.svelte.ts: what no answer holds, drawing.ts: the
                           map with its selection and "Came from here", moves.svelte.ts: the moves, the trail and Back,
                           selection.svelte.ts: the rows of the page and the selected one (Story 6.6)
  src/lib/software/        the Software calls, query keys and the words of its rows and detail (licences.ts, Story 7.1)
  src/lib/clusters/        the agent install block, its one-liner and the rules it shows (agent-rbac.json and
                           agent-install.json, which the chart test compares with the rendered chart)
  src/lib/exports/         the export calls, the Export row of Exposure, Findings and Software, and an export in words
                           (Story 6.5)
  src/lib/trail/           the audit trail calls, URL filters, words and rows that Reports, Software and the
                           History tab of Findings share (Story 5.5)
  src/routes/              each surface owns its components, loaders and tests
  e2e/                     Playwright specs (durability, airgap, object-store, agent: destructive, ci:e2e only)
  README.md                frontend guide: banned patterns and the guards that enforce them
charts/supply-chain/            umbrella chart (settings, migration Job, maintenance CronJob, egress policy,
                           object store ingress policy, master key Secret); subcharts control-plane, agent,
                           postgres-age, seaweedfs; ci/ holds render-test values
perf/minute-29/            `mise run perf:minute-29` (NFR1, Story 2.12): the seeded registry and the committed
                           record of each install-to-posture run; never part of check, ci or e2e
perf/scale-anchor/         `mise run perf:scale-anchor` (NFR1, NFR3, Story 2.13): the fleet registry, the
                           in-cluster driver, its arithmetic and the committed record; reused by later load tests
perf/reeval/               `mise run perf:reeval` (NFR5, Story 4.8): pinned Grype DBs A/B/C, the feed gate, the
                           bundle maker, the re-evaluation driver, its arithmetic and the record; perf/namespace.sh:
                           the namespace lifecycle that the scale tasks source
perf/blast-radius/         `mise run perf:blast-radius` (NFR2, Story 6.7): the running inventory and the questions by SQL, the
                           in-cluster driver, its gates and the record; it evaluates with perf/scale-anchor/ and can ask a
                           kept fleet again
okteto.yaml                Okteto build, deploy, dev container and e2e test container
.pi/extensions/           Pi extensions that .pi-recipe loads: readiness-enforce.ts (path rules)
                           and bmad-flow/ (`/bmad-loop`, the story stage loop)
mise.toml, mise-tasks/     pinned tools and every task (gate steps, CI tiers, dev loop)
.github/workflows/         ci.yml, build.yml (mise tasks only); cluster and e2e run only on develop (SD-23)
```

## Locality of Behaviour (ARCH25)

- Organise by capability, never by technical layer: no `models/`, `services/`, `repositories/`.
- No `utils/`, `helpers/` or `common/`. A shared thing earns a named home by capability, and only
  at its third use.
- At most three layers: entrypoint (handler) -> coordinator (capability) -> implementation.
- `main.rs` is the only place that constructs and wires dependencies. Pass dependencies
  explicitly; no globals or singletons (`static mut`, `OnceLock`, `LazyLock`, `lazy_static`).
- No `unwrap`/`expect` outside tests and startup (clippy denies them); use `?`. No `unsafe`
  (forbidden). `anyhow` only in `main.rs`; one `thiserror` enum per capability. Generated code
  is exempt: the generated server crate is outside the workspace lints and may `unwrap`.
- Each file opens with a one-line purpose comment; keep files under 300 lines, split at 500+.
  The readiness extension and CI warn above 300 lines; `check/lob` fails above 500 (SD-20).
  Split at a natural boundary, not at a line count: a module folder (`rbac/mod.rs`, `rbac/policy.rs`),
  inline Rust tests to `<module>/tests.rs`, test files by behaviour group, large case tables to golden
  fixtures. Never `part2`, `misc` or `more`; shared test setup gets a named file at its third use.
- Contracts at the top, where a file has data shapes: protobuf messages and enums before services
  in `.proto`, Rust structs/enums and TS types or Svelte props before the code that uses them. A
  shape that crosses a process boundary comes from `api/openapi.yaml` or `proto/`; never copy it.
- Traits only at the third use or a real second implementation.
- Tests live next to the code (`#[cfg(test)]`, `*.test.ts`); cross-module Rust tests in `tests/`.
  The control plane builds two test programs, not one for each file: declare a new `control-plane/tests/<name>.rs`
  as `mod <name>;` in `tests/standalone.rs` (no database) or `tests/database.rs`, and use `crate::blackbox`.
  Cargo ignores a file that neither root declares (`check/rust-tests.test.mjs` fails).
- Generated code is never edited by hand: change `api/openapi.yaml` or `proto/`, then run
  `mise run gen:api` (or rebuild for proto). `gen:api` writes `httpapi/server/generated/`,
  `auth/generated/operations.json` and `web/src/lib/api/`.
- Pin everything exactly: mise tools, `=x.y.z` Cargo requirements, exact npm versions, images
  by `@sha256` digest, actions by commit SHA. Commit the lockfiles.

## Development loop (PROC3)

Keep `mise run dev` running during every development step. It runs `okteto up`: Okteto builds
the images, deploys the chart into your namespace and runs the control plane with `cargo watch`
on `localhost:8080`. It also rebuilds `web/build` on each web change, and the container serves the
synced build. After a new migration, run `mise run dev:migrate` (an `okteto deploy` that runs the
chart migration hook). Verify each change against that deployment and with `mise run check`. Reviews
and tests use it too (`_bmad/custom/story-lifecycle.md` "Dev environment").
If the loop is unhealthy, fix it before writing code.

- `mise run check` is the handoff gate: the fast product checks and `api`. `mise run check:fast`
  needs no cluster. CI runs the cluster tests, CodeQL and e2e, and `ci-gate` needs all of them
  (SD-21). Run `mise run check:<step>` yourself when you change that area (for example
  `check:test-db`, `check:test-tasks`).
- `mise run check:test-db <name> ...` runs only the database tests that contain a name. Run the related ones here;
  CI runs all of them. Run all here only after a change to `control-plane/migrations/` or `control-plane/tests/blackbox/`.
- `Store::create` copies one migrated database (`tests/blackbox/template.rs`), and all copies share two logins. A test
  that changes a login or tests `migrate` uses `Database::create`.
- `mise run clean` keeps only the latest build: Cargo never deletes an old build unit, and `target`
  filled the disk in Epic 1. Run it after a gate run when you change dependencies or features.
- Tests are ordinary code, written with the code. No story contract, locked test or evidence file.
- `mise run e2e` runs the Playwright smoke test against `localhost:8080`.

## Explicit context (D3)

- Every `okteto` call passes `--context "$VELTIDE_OKTETO_CONTEXT"`. Commands without that flag
  (`namespace`, `context show`, `kubeconfig`, `registrytoken`) run with
  `OKTETO_CONTEXT="$VELTIDE_OKTETO_CONTEXT"`. The subcommand comes first.
- Every `kubectl` call passes `--context "$VELTIDE_KUBE_CONTEXT"` and an explicit `--namespace`.
- Never rely on the current Okteto or kube context: your kubeconfig also holds other clusters.
  `okteto up` and `okteto namespace` may change the current context; the tasks are unaffected.
- `helm` runs only local commands (`lint`, `template`, `package`); deployments go through Okteto.
- Never delete or destroy a namespace you did not create. In `SUPPLY_CHAIN_NAMESPACE`, delete only a
  Pod you created, by name. `okteto namespace create` always passes `--use=false`.
- No local container runtime, cluster or database: images build on Okteto, the test database is
  a Pod in your namespace.

## Story rules of this product

These add to the shared `_bmad/custom/story-lifecycle.md`, which each sync from the Veltide root replaces.

- The project gate is `mise run check`. CI is the job `ci-gate`: it needs `fast`, `cluster`, `codeql` and `e2e`.
  Before you close a story, check that `cluster` and `e2e` have the result `success`, not `skipped`, on `develop`.
- Build, ATDD, Code Review, the TEA test review and the close stage exercise the changed flows in the
  `mise run dev` deployment (API calls, the UI, `mise run e2e`), and record what they saw in the spec. First confirm that
  the deployment serves your patch. If `localhost:8080/readyz` does not answer 200, stop and report it.
- The close stage runs `mise run e2e` on the final patch before the push. A high-risk story also runs
  `mise run check:codeql` and fixes each result. After the close, run `mise run clean`.
- High risk also covers tamper evidence. Known stories: 1.3, 1.4, 2.1, 3.1 and 4.11 (`.pi/extensions/bmad-flow/flow.json`).
- A push to `main` publishes the images, so `main` moves only to a commit with a green `ci-gate`.
- `_bmad-output/implementation-artifacts/deferred-work.md` is read-only history. Its open entries are in Portfolio with
  their `DW-<n>` number.
- This repository is public. `_bmad-output/` holds the plans and stays private: never copy text from it that describes
  an attack or a customer. Commit IDs in specs before 2026-12-26 are in `Infantry-Cloud/Armoury`.

## Version control

Use jj, never git. Agents run `jj new` and `jj describe`. An agent pushes `develop` one time at the
close of each story and not during a story (forward moves only, no force or deletes; see
`_bmad/custom/jj-vcs.md` "Pushing"). `main` moves only at the end of an epic, and only the user
moves or pushes it. Push with `jj push --bookmark <name>`: jj has no hooks, so this alias (README "Init")
runs the fast checks first. There is no `CLAUDE.md`; this file is the agent context.

`_bmad/custom/`, `project-context.md` and the Pi extensions are shared by every Veltide product. Change them in the Veltide
root (`platform/shared/`), never here. Never run `bmad-customisations/sync.sh` on this repository.
