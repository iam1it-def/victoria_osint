# MVP Definition — OSINT Victoria v0.1

## The one-sentence test

> An analyst creates a case, enters a domain or an email, and within a minute is looking at a
> populated, scored, explainable graph they can annotate and export as a sourced PDF.

If a feature is not on the critical path of that sentence, it is not in the MVP.

## In scope

### Core
- **Auth**: register / login / refresh / logout, Argon2id, JWT + rotating refresh tokens.
- **Workspaces & cases**: create, list, open, archive. Workspace-scoped RBAC (owner/admin/analyst/viewer).
- **Entity–relationship store** with normalisation + deduplication and full provenance.
- **Correlation engine**: seeded BFS over pivot rules, depth ≤ 3, budget-bounded, resumable.
- **Live graph**: WebSocket deltas streaming into the SPA while the run executes.
- **Confidence scoring** with an inspectable rationale panel ("why does this edge exist?").

### Connectors (deliberately few — the *runtime* is the deliverable, not connector count)
Six, chosen because they need no API key and exercise every path in the runtime:

| Connector | Input | Produces | Why this one |
|---|---|---|---|
| `crtsh` | domain | subdomains, certs | High-value, cryptographic provenance, no key |
| `dns` | domain/subdomain | A/AAAA/MX/NS/TXT, IPs | The canonical pivot domain→IP |
| `whois` | domain | registrar, dates, org, emails | domain→email/org pivot |
| `rdap_ip` | IP | ASN, netblock, org | IP→org pivot, structured JSON |
| `username_enum` | username | profile URLs across sites | Exercises high-fanout + weak-confidence path |
| `email_derive` | email | username, domain (deterministic) | Zero-network pivot; proves the planner |

Plus **key-gated stubs** implemented behind the same interface and enabled the moment a key is
supplied: `shodan`, `virustotal`, `hunter`, `hibp`. The credential vault ships in the MVP; the
connectors are thin.

### Case workspace UI
- Graph canvas (React Flow): typed node styling, edge thickness by confidence, layout, filters
  by entity type / min-confidence / source.
- Node inspector: attributes, every observation with its source and timestamp, raw payload link.
- Notes and tags; confirm/reject an edge (feeds scoring).
- Run panel: live progress, per-connector status, errors surfaced rather than swallowed.

### Export
GraphML, JSON (native), CSV (nodes+edges), and a Markdown → HTML → PDF report with a full
source appendix. Maltego CSV mapping included; native `.mtgx` in Phase 3.

### Ops
Local profile (SQLite + inline runner + filesystem blobs) working with `make dev` and no
external services. Docker Compose for the server profile.

## Explicitly out of scope for v0.1

Tauri desktop shell (Phase 2 — the SPA is built desktop-ready), image/media intelligence,
AI geolocation, deepfake indicators, dark web monitoring, on-chain intelligence, people
search, OPSEC checker, AI assistant, real-time collaborative cursors, monitoring/alerting,
SSO/SAML, mobile.

**Why so tight:** the parts of this product that are hard are provenance, deduplication,
scoring, and safe fan-out. Every deferred module is a *connector plus a renderer* once that
core is right. Building three modules shallowly before the core is right would mean rebuilding
all three.

## Acceptance criteria for calling v0.1 done

1. `git clone && make dev` yields a working app on a laptop with no Postgres, no Redis, no keys.
2. Seeding `example.com` at depth 2 produces ≥ 20 entities with zero duplicates and every edge
   traceable to a stored raw payload.
3. Killing the worker mid-run and restarting resumes the run without duplicate entities.
4. A `viewer` cannot mutate a case; a non-member gets 404 (not 403 — no case existence leak).
5. Exported PDF cites every claim; exported GraphML opens in Gephi.
6. p95 for the graph endpoint on a 5 000-node case < 400 ms.
