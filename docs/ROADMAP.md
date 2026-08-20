# Phased Implementation Plan

Sequencing rule: **the provenance/scoring core is built once, first.** Every later module is a
connector plus a renderer on top of it. Anything that would require retrofitting provenance
later is pulled forward.

---

## Phase 0 — Foundation ✅ (this commit)
Monorepo, FastAPI skeleton, config/profiles, async SQLAlchemy models, Argon2 + JWT auth with
refresh rotation, workspace/case CRUD with RBAC, connector interface + registry, graph
projection endpoint, React SPA with layout + case page + React Flow graph, local profile
running on SQLite with no external services.

## Phase 1 — Correlation engine (the actual product) ✅
1. Normalisers per entity type + the `(case_id, type, value_normalized)` dedupe path.
2. Pivot rule table + `PivotPlanner`; budget and depth enforcement.
3. `RunOrchestrator`: task fan-out, idempotent `run_tasks`, crash-resume, cancellation.
4. First six real connectors — crt.sh, DNS (DNS-over-HTTPS), RDAP domain, RDAP IP/ASN,
   username enumeration, email derivation. Raw WHOIS was dropped in favour of RDAP: WHOIS is
   a port-43 text protocol and cannot be reached through the `ctx.http`-only egress layer
   (ARCHITECTURE §7), whereas RDAP is the IANA-endorsed, keyless, HTTP/JSON-native
   replacement carrying the same registry data.
5. Ingest transaction: entities + edges + observations + raw payloads atomically.
6. Scoring service with corroboration by distinct `upstream_family`, rationale payloads.
7. WebSocket graph deltas; run progress panel.
**Exit:** MVP acceptance criteria 1–3 pass — verified against live connectors: a depth-2 run
seeded from `example.com` produced 23 entities (zero duplicates) with every relationship
observation traceable to a stored raw payload (criterion 2), and a run forced back to
`RUNNING` to simulate a crash was picked up by `resume_interrupted_runs` and completed with
an unchanged graph (criterion 3).

## Phase 2 — Case workspace & delivery 🟡 (delivery slice done; desktop shell not started)
Node inspector with observation trail ✅; notes/tags ✅ (edge inspector, click-to-toggle
attach/detach); confirm/reject edges feeding scoring ✅; entity-type graph filters ✅
(click a type badge to hide/show); exports — GraphML, JSON, CSV, Maltego CSV ✅; report
generator (HTML built, PDF via WeasyPrint) with a numbered source appendix ✅; credential
vault UI + the four key-gated connectors (shodan, virustotal, hunter, hibp) switched on ✅.

**Not done, and why:**
- **Tauri desktop shell + signed builds** — not started. Blocked in *this* environment:
  no Rust toolchain is installed (noted as far back as [D-6] in ARCHITECTURE.md), and
  installing one is a system-level change outside a code session's scope. Unblocked on
  any machine with Rust + the Tauri CLI available.
- **Saved views, alternate graph layouts** — not started; only the existing dagre layout
  and the new type-filter/confidence-filter combination exist. Scoped out as UI polish
  that doesn't gate any MVP acceptance criterion, in favour of finishing the criterion-
  gated work (exports, report, credential vault) first.
- **PDF rendering** is architecturally complete (real WeasyPrint call, not stubbed) but
  returns a clean 503 on a host missing WeasyPrint's native Pango/GObject libraries —
  true of this dev machine. `?format=html` always works and carries the same citations.

**Exit:** acceptance criteria 4–6 verified — RBAC 404s (criterion 4, from Phase 0);
GraphML validated as well-formed and HTML report cites every entity/relationship via a
numbered appendix (criterion 5, PDF itself untested end-to-end here for the reason
above); graph endpoint p95 = 130ms at 5 000 nodes / 7 000 edges against a target of
400ms (criterion 6). Desktop builds have not shipped.

## Phase 3 — Infrastructure & attack surface 🟡 (engine done; CT streaming & SSO deferred)
Shodan/Censys/Netlas connectors ✅ (Censys IP-only — see below); certificate fingerprint
pivots ✅ (crt.sh certificates are now their own graph node, pivoting hostnames that share
one); infrastructure change monitoring ✅ (an in-process scheduler fires due monitors on
the existing `RunOrchestrator` and diffs finished runs against the provenance log — no
new tracking mechanism, no external scheduler); HIBP/leak correlation ✅ (breach *and*
paste search, both non-fatal to each other); TOTP MFA ✅ (enroll → confirm → gated login,
replay-guarded, HKDF+Fernet-encrypted secret, independent of the credential-vault key
derivation on purpose).

**Scoped down or not done, and why:**
- **JARM fingerprinting** — not implemented, and not merely deferred: it needs a raw TLS
  handshake, which this codebase's connectors structurally cannot do (`ConnectorContext`
  only exposes an HTTP client, by design — see ARCHITECTURE §7). Certificate-*content*
  fingerprinting (crt.sh, above) delivers the adjacent real value without that gap.
- **CT log streaming** — scoped down to the point-in-time crt.sh certificate pivot above.
  True streaming means a persistent external ingestion service independent of any single
  case/run — a new subsystem on the scale of the run orchestrator itself, not a connector
  tweak, and deserves its own design pass rather than being bolted on here.
- **Censys domain search** — `EntityType.DOMAIN` is not in `censys.py`'s `accepts` yet.
  Censys's only domain-pivot path is a `POST` search endpoint; `HttpClient` is
  deliberately GET-only (`get_json`/`get_text`), and widening it is an egress-runtime
  decision, not a connector-level one. `netlas.py` covers domains via a GET-only API in
  the meantime.
- **SSO groundwork** — not started. Real value here needs a live IdP to build and test
  against, the same problem the four key-gated connectors already accepted for Phase 2;
  unlike those, "groundwork" has no fixed acceptance shape to build toward without one.
- **Censys, Netlas, and the crt.sh certificate-pivot logic are connector-shape-correct
  but, for Censys/Netlas, unverified against a live account** — no real API credentials
  exist in this environment. The crt.sh certificate pivot *was* verified live (74
  certificate nodes, 111 `issued_for` edges on a real `example.com` scan).

## Phase 4 — Media & visual intelligence · ~4 weeks
EXIF/C2PA extraction; multi-engine reverse image search; perceptual hashing and near-duplicate
clustering; manipulation *indicators* (ELA, PRNU, compression history) — reported as signals,
never verdicts; MLLM-assisted geolocation as clearly-labelled unverified leads; batch
image/video pipeline. Requires a media worker with `exiftool`/`ffmpeg`, deployed separately
from the API.

## Phase 5 — Social & narrative intelligence · ~4 weeks
Telegram (MTProto, user-supplied session) and Bluesky (AT Protocol) collection; activity
timelines; linked-account heuristics; coordination detection (temporal co-posting, content
similarity clustering); narrative evolution tracking. Other platforms only via their official
APIs with user-supplied credentials — see ARCHITECTURE §8.

## Phase 6 — Collaboration & scale · ~3 weeks
Real-time multi-analyst editing (CRDT on notes, presence on the canvas); case versioning and
diff; full chain-of-custody attestation and export; Temporal migration for long-running
monitoring workflows; read-model projection into Neo4j if and only if measurements justify it.

## Phase 7 — Advanced modules
Crypto/on-chain intelligence; public records / people search (jurisdiction-gated); OPSEC
self-check; dark web monitoring (separate deployment component, after legal review); AI
assistant proposing next steps from graph state — proposals only, always executed through the
same audited connector runtime as a human action.

---

## Cross-cutting, from Phase 1 onward
Golden-file tests per connector against recorded fixtures (never live network in CI);
property-based tests on normalisers; load test on a 100 k-node case each phase; threat model
review each phase; every connector ships with its `legal_class` and rate-limit policy or it
does not merge.
