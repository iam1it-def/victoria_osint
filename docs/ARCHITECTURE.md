# OSINT Victoria — System Architecture

> Status: v0.1 (design of record for the MVP). Decisions marked **[D-n]** are binding
> until explicitly revisited; each carries its justification and the rejected alternatives.

## 1. Product shape in one paragraph

OSINT Victoria is a **case-centric correlation engine**. An analyst opens a case, drops in one or
more *selectors* (email, phone, username, domain, IP, wallet, image, name), and the platform
fans out across pluggable public-data connectors, normalises everything into **entities** and
**relationships**, scores each relationship, and renders the result as a live graph that the
analyst can prune, annotate, and export. Every node and edge is traceable to the raw HTTP
response that produced it. Nothing in the system is allowed to assert a fact without provenance.

## 2. Non-negotiable principles (these drive the architecture)

| Principle | Architectural consequence |
|---|---|
| Provenance for everything | No entity/edge is written without an `observation` row referencing a stored raw payload. The graph is a *projection*, never the source of truth. |
| Modularity of sources | Connectors are plugins behind one interface, discovered at runtime, individually enable/disable-able per workspace and per case. |
| OPSEC | No connector may make a network call except through the egress layer (proxy/Tor/rotating identity). Credentials never leave the server; in local mode they never leave the machine. |
| Offline capable | Zero hard dependency on any cloud service. Default local profile: SQLite + in-process worker + filesystem blob store. |
| Auditable | Append-only audit log + chain-of-custody hash chain on evidence. |
| Correlation is automatic, judgement is human | The engine proposes; it marks confidence and lets the analyst confirm/reject. Rejections are stored and fed back into scoring. |

## 3. Decisions of record

### [D-1] Monorepo, single repo, pnpm workspaces + a Python package

**Chosen.** One repo containing `apps/api` (Python), `apps/web` (React), `apps/desktop`
(Tauri shell), `packages/*` (shared TS types, generated API client).

*Why:* the API contract changes daily during MVP; a split repo means every change is a
two-PR dance plus version pinning. The OpenAPI schema is generated from FastAPI and codegen'd
into `packages/api-client`, so a backend breaking change fails the frontend typecheck in the
same CI run — that feedback loop is the single biggest velocity lever at this stage.
*Cost accepted:* CI must be path-filtered so a CSS change doesn't run pytest.
*Revisit when:* connectors become a third-party ecosystem — those live in their own repos
against a published SDK, not in the monolith.

### [D-2] Backend: Python 3.12+ / FastAPI

**Chosen** over NestJS and Go. The entire OSINT/forensics/ML ecosystem is Python
(`dnspython`, `python-whois`, `exiftool` bindings, `Pillow`, `phonenumbers`, `networkx`,
`sherlock`-style username enumeration, every image/geolocation model). Rewriting that surface
in Go buys throughput we do not need — this workload is **I/O-bound fan-out**, which
`asyncio` handles fine — and costs the library ecosystem, which is the whole product.
Go stays a candidate for one thing only: a standalone high-fanout scanner sidecar, if and when
passive DNS/CT ingestion outgrows Python. That's a later, isolated service, not a rewrite.

### [D-3] Graph storage: PostgreSQL as source of truth, in-memory NetworkX for analytics, **no Neo4j in MVP**

This is the decision most likely to be second-guessed, so the reasoning in full:

- The **write path** needs transactions across users, cases, entities, edges, observations,
  and audit rows. Postgres gives that in one transaction; a Postgres+Neo4j split introduces
  dual-write consistency problems on day one.
- Investigation graphs are **small**: a large case is 10⁴–10⁵ nodes. That fits in memory.
  Neo4j earns its keep at 10⁸+ edges with deep traversals — we are three orders of magnitude away.
- Our hot queries are 1–3 hop neighbourhoods and connected components, which are cheap as
  recursive CTEs, and heavier analytics (centrality, community detection, path ranking) run
  in NetworkX over a case subgraph loaded on demand and cached in Redis.
- Operationally, one datastore in the MVP is worth a great deal, and local/offline mode
  cannot ship a JVM.

**Abstraction hedge:** all graph reads go through `services/graph/GraphStore` (protocol).
The Postgres implementation is `PostgresGraphStore`. If a customer case genuinely needs
variable-length path queries at scale, we add `Neo4jGraphStore` behind the same protocol and
project into it asynchronously — the read model becomes eventually consistent, which is
acceptable *for analytics* but never for the write path.

### [D-4] Entity–Attribute model, not a table per selector type

Selector types multiply forever (add Mastodon handle, IMEI, ASN, ENS name…). A table per
type means a migration per type. Instead: one `entities` table with `type` + normalised
`value` + JSONB `attributes`, and a unique index on `(case_id, type, value_normalized)` that
makes deduplication a database-level guarantee rather than application logic.

### [D-5] Task queue: ARQ (Redis) in server mode, in-process fallback in local mode

Celery is heavyweight and its async story is poor; our tasks are `async def` HTTP fan-out.
Temporal is the right answer for long-lived, human-in-the-loop, multi-day monitoring
workflows and is the **planned** engine for the monitoring module (Phase 4) — but its
operational weight (server + UI + workers) is disqualifying for a v1 that must also run
offline on a journalist's laptop. `TaskRunner` is a protocol with `ArqTaskRunner` and
`InlineTaskRunner` implementations, selected by deployment profile.

### [D-6] Desktop: Tauri, not Electron

Tauri ships ~10 MB vs ~120 MB, uses the OS webview, and gives a deny-by-default IPC
allowlist and CSP — for a tool handling investigation material on a journalist's machine, the
smaller attack surface and the absence of a bundled Chromium to patch is decisive. Electron's
advantages (uniform rendering engine, node APIs) are worth little to us: our desktop shell
is a thin frame around the same SPA plus a sidecar process.
*Cost accepted:* Rust toolchain in CI, and WebView2/WebKitGTK rendering differences to test.
**Note:** Rust is not installed on this machine — `apps/desktop` is scaffolded in Phase 2, not now.

### [D-7] Local mode = same binary, different profile

Not a separate codebase. `DEPLOYMENT_PROFILE=local` swaps SQLite/aiosqlite for Postgres,
`InlineTaskRunner` for ARQ, filesystem for S3, and a single implicit local user for the
auth layer. Every such swap is a factory function in `core/providers.py`, so the divergence
between modes is one readable file rather than scattered `if` statements.

## 4. Module map

```
                         ┌──────────────────────────────────────────┐
                         │  Clients                                 │
                         │  ┌──────────┐   ┌─────────────────────┐  │
                         │  │ Web SPA  │   │ Tauri desktop shell │  │
                         │  │ (React)  │   │  (same SPA bundle)  │  │
                         │  └────┬─────┘   └──────────┬──────────┘  │
                         └───────┼────────────────────┼─────────────┘
                                 │ REST + WebSocket   │ (local: 127.0.0.1 sidecar)
                         ┌───────▼────────────────────▼─────────────┐
                         │  API layer (FastAPI)                     │
                         │  auth · cases · entities · graph ·       │
                         │  search · connectors · reports · ws      │
                         └───────┬──────────────────────────────────┘
        ┌────────────────────────┼─────────────────────────┬────────────────────┐
        │                        │                         │                    │
┌───────▼────────┐   ┌───────────▼───────────┐   ┌─────────▼────────┐  ┌────────▼────────┐
│ Correlation    │   │ Connector runtime     │   │ Graph service    │  │ Report / export │
│ engine         │   │ registry · scheduler  │   │ projection       │  │ PDF·HTML·MD·    │
│ pivot planner  │◄──┤ rate limit · retry    ├──►│ scoring · dedupe │  │ GraphML·Maltego │
│ (BFS over      │   │ egress/proxy · cache  │   │ NetworkX analytics│ │                 │
│  pivot rules)  │   └───────────┬───────────┘   └─────────┬────────┘  └────────┬────────┘
└───────┬────────┘               │                         │                    │
        │              ┌─────────▼─────────┐               │                    │
        │              │ Connector plugins │               │                    │
        │              │ ─────────────────  │              │                    │
        │              │ infra: crt.sh, DNS,│              │                    │
        │              │  WHOIS, Shodan,    │              │                    │
        │              │  Censys, VT        │              │                    │
        │              │ ident: HIBP, Hunter│              │                    │
        │              │ social: username   │              │                    │
        │              │  enum, Telegram,   │              │                    │
        │              │  Bluesky           │              │                    │
        │              │ media: reverse img,│              │                    │
        │              │  EXIF, geoloc AI   │              │                    │
        │              │ chain: on-chain    │              │                    │
        │              └─────────┬─────────┘               │                    │
        │                        │ (all egress via proxy layer)                 │
┌───────▼────────────────────────▼──────────────────────────▼────────────────────▼──────┐
│ Task runner (ARQ / inline)  ·  Provenance store  ·  Audit log  ·  Secrets (per-user)  │
└───────────────────────────────────┬───────────────────────────────────────────────────┘
                                    │
        ┌───────────────────────────┼────────────────────────────┐
        │                           │                            │
┌───────▼────────┐        ┌─────────▼─────────┐        ┌─────────▼──────────┐
│ PostgreSQL     │        │ Redis             │        │ Blob store         │
│ (or SQLite in  │        │ queue · cache ·   │        │ raw payloads,      │
│  local mode)   │        │ rate-limit tokens │        │ images, evidence   │
│ entities/edges │        │ (omitted locally) │        │ (S3 or filesystem) │
│ observations   │        └───────────────────┘        └────────────────────┘
│ cases/audit    │
└────────────────┘
```

## 5. The data flow that matters: one correlation run

```
1. POST /v1/cases/{id}/investigate  { selector: "alice@example.com", depth: 2 }
        │
2. Correlation engine creates a Run, seeds a frontier with the root entity,
   and writes an `investigation_runs` row (status=queued).
        │
3. For each frontier entity, the PivotPlanner consults the pivot rule table:
        email  → [hibp, hunter, gravatar, username_derivation, domain_from_email]
        domain → [crtsh, dns, whois, shodan]
        …and filters by (a) connectors enabled for this case,
                        (b) credentials actually present,
                        (c) per-connector budget for this run.
        │
4. Each (connector, entity) pair becomes a task. The connector runtime:
        acquires a rate-limit token → resolves egress identity (proxy) →
        checks the response cache → performs the fetch →
        stores the RAW payload in the blob store (hash-addressed) →
        returns a ConnectorResult of typed Findings.
        │  ← every Finding carries: source_id, fetched_at, raw_ref, confidence, rationale
        │
5. The Ingest step, in ONE transaction per result:
        upsert entities (dedupe on normalised value)
        upsert relationships
        insert `observations` rows binding (entity|edge) → source → raw_ref
        emit graph deltas onto the WebSocket channel for the case
        │
6. New entities are scored; those above the frontier threshold and within depth
   are pushed back onto the frontier (step 3). Loop until depth or budget exhausted.
        │
7. Run completes → graph snapshot version bumped → analytics (centrality,
   communities, suspicious-bridge detection) computed in NetworkX and cached.
```

**Backpressure & budgets.** Every run carries a budget (max tasks, max wall-clock, max
external requests per connector). Fan-out from a popular selector can explode
combinatorially; the budget, not the depth parameter alone, is what makes this safe.

## 6. Confidence scoring

A relationship's confidence is not a single number a connector invents. It is:

```
score = clamp01( Σ over corroborating observations of  w_source · w_method · decay(age) )
        adjusted by analyst verdict (confirmed → 1.0, rejected → 0.0, pinned)
```

- `w_source` — per-connector reliability, configurable, defaulting to a curated table
  (CT logs: 0.95 — cryptographic evidence; username-match-on-a-website: 0.35 — homonyms are rampant).
- `w_method` — how the edge was derived: `exact_match` > `normalized_match` > `heuristic` > `ml_inference`.
- Corroboration is **sub-additive** (two sources are better than one, but not twice as good)
  and *independent sources only* — two connectors re-serving the same upstream leak dump must
  not corroborate each other, so each source declares an `upstream_family` and only
  distinct families corroborate. This is the single most important anti-false-positive control.
- Every score ships with a human-readable `rationale` list. The UI must never show a number
  without being able to explain it on click.

## 7. Security & OPSEC design

- **AuthN**: short-lived JWT access tokens (15 min) + rotating refresh tokens with reuse
  detection, stored hashed. Argon2id for passwords. TOTP MFA in Phase 3.
- **AuthZ**: workspace-scoped RBAC — `owner` > `admin` > `analyst` > `viewer`. Enforced in a
  dependency (`require_case_role`), never ad hoc in handlers.
- **Third-party credentials**: encrypted with AES-GCM via envelope encryption; the data key is
  derived per workspace. Never returned by any API — only `{configured: true, last_used_at}`.
- **Egress isolation**: connectors receive an `HttpClient` from the runtime; direct `httpx`
  import in a connector fails a lint rule. This is what makes global proxy/Tor routing,
  per-source identity rotation, and request auditing possible at all.
- **SSRF**: all user-supplied URLs (image fetch, domain probing) go through an allow/deny
  resolver that rejects private ranges, link-local, and metadata endpoints post-DNS-resolution.
- **Tenant isolation**: every query is case- or workspace-scoped at the repository layer.
- **Evidence integrity**: SHA-256 of every raw payload; evidence records form a hash chain
  (`prev_hash`) per case so tampering is detectable — the chain-of-custody requirement.
- **Legal posture**: connectors are tagged `passive | active | tos_sensitive`, and
  `tos_sensitive` sources are opt-in per workspace with the operator acknowledging
  responsibility. The platform collects public data; it does not authenticate to third-party
  services as the target, does not bypass access controls, and does not scrape behind logins.

## 8. Realism notes (stated plainly)

Three requested capabilities have a large gap between the ask and what is honestly deliverable:

1. **AI visual geolocation** — plausible for coarse region-level inference with an
   MLLM prompted over visual cues, and genuinely useful as a *lead*. It is not evidence.
   It ships with a mandatory "unverified inference" badge and never contributes to
   relationship confidence above `heuristic` weight.
2. **Deepfake detection** — current detectors generalise poorly to unseen generators.
   Ship deterministic, explainable signals first (EXIF/C2PA provenance, ELA, PRNU,
   compression-history inconsistency, duplicate-frame analysis) and report *indicators*,
   never a verdict.
3. **Dark web / leak monitoring** — legally and operationally the heaviest module. MVP scope
   is limited to reputable leak-index APIs the user supplies keys for (HIBP, Dehashed-style).
   Onion crawling is Phase 5, behind a separate deployment component and a legal review.

Similarly, social platform coverage is bounded by reality: Telegram and Bluesky have usable
public APIs; X/Meta/LinkedIn do not, and their ToS forbid scraping. The design supports them
via **user-supplied credentials for their official APIs** where such APIs exist, plus manual
evidence import — not covert scraping.
