# OSINT Victoria

A case-centric correlation platform for OSINT practitioners, investigative journalists,
threat-intel analysts and corporate security teams. Drop in a selector — email, domain,
username, IP, phone, wallet — and get back a scored relationship graph in which **every
node and edge traces back to the raw response that produced it**.

> **Status:** the correlation engine, case-workspace delivery, infrastructure monitoring,
> MFA and the desktop shell are built and tested. True CT-log
> streaming and SSO are not started. See [PLAN.md](PLAN.md) for the current snapshot —
> what's shipped, what's deferred and why — and [docs/ROADMAP.md](docs/ROADMAP.md) for
> the original phased design this snapshot tracks against.

## Screenshots

| | |
|---|---|
| ![No login required](docs/screenshots/01-cases.png) | ![Case list](docs/screenshots/07-cases-list.png) |
| No login screen in the local profile — straight into the workspace | Cases workspace |
| ![Correlation graph](docs/screenshots/02-graph.png) | ![Entity inspector](docs/screenshots/03-inspector.png) |
| A username sweep resolved to 15 linked profiles across platforms | Entity inspector — confidence, provenance, notes, tags |
| ![Connector credentials](docs/screenshots/05-credentials.png) | ![Security panel](docs/screenshots/04-security-toggle.png) |
| Per-workspace connector credential vault | MFA + the local auth kill switch for testing |
| ![Monitors](docs/screenshots/06-monitors.png) | |
| Scheduled re-scans with diffing | |

## Documents

| Document | Contents |
|---|---|
| [PLAN.md](PLAN.md) | Current status: what's shipped, verified, and deferred — updated as work lands |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, decisions of record with justifications, data flow, security model |
| [docs/MVP.md](docs/MVP.md) | What v0.1 must contain, what it deliberately excludes, acceptance criteria |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Every table and why the schema is shaped this way |
| [docs/ROADMAP.md](docs/ROADMAP.md) | The original phased plan through media, social, collaboration and advanced modules |

## Quick start

Requires Python 3.11+, Node 20+, and [`uv`](https://docs.astral.sh/uv/). No database
server, no Redis, no API keys.

```bash
make setup     # backend venv + npm workspaces
make test      # 172 backend tests
make dev       # API on :8000, web on :5173
```

The local profile creates a SQLite database and a filesystem blob store under
`~/.victoria` on first launch, and attributes requests to an implicit local analyst —
so the desktop/offline experience needs no login and no cloud.

### Desktop app

Prefer a native install over `make dev`? See [apps/desktop/README.md](apps/desktop/README.md)
for build-it-yourself instructions and end-user download/install steps. Tagged pushes to
`desktop-v*` build signed-free installers for macOS (Apple Silicon + Intel), Windows and
Linux via `.github/workflows/desktop-release.yml` and publish them as a GitHub Release.

For the server profile, copy `.env.example` to `.env`, set `VICTORIA_PROFILE=server`,
`VICTORIA_SECRET_KEY` and `VICTORIA_DATABASE_URL`, then run Alembic migrations.

## Layout

```
Victoria/
├── apps/
│   ├── api/                        FastAPI backend
│   │   ├── app/
│   │   │   ├── core/               config (deployment profiles), security primitives
│   │   │   ├── db/                 engine, cross-dialect types, bootstrap
│   │   │   ├── models/             SQLAlchemy 2.0 models
│   │   │   ├── schemas/            Pydantic API contracts
│   │   │   ├── api/v1/routes/      auth, cases, connectors, runs, annotations,
│   │   │   │                       exports, credentials, monitors, ws
│   │   │   ├── connectors/         connector interface, registry, built-ins
│   │   │   │   ├── base.py         ← the extension point of the whole platform
│   │   │   │   └── builtin/        21 connectors — see PLAN.md for the full list
│   │   │   └── services/           normalize, scoring, graph, ingest, egress,
│   │   │                           correlation (pivot planner + run orchestrator),
│   │   │                           credentials, mfa, monitoring, ws_hub, report,
│   │   │                           media_forensics, system_settings (auth kill switch)
│   │   └── tests/                  see PLAN.md for the current count
│   ├── web/                        React + TypeScript + Vite SPA
│   │   └── src/
│   │       ├── components/         GraphCanvas, EntityNode, NodeInspector,
│   │       │                       CredentialsModal, MonitorsModal, SecurityModal
│   │       ├── pages/              CasesPage, CasePage, LoginPage
│   │       └── lib/                api client, types, Zustand stores
│   └── desktop/                    Tauri shell — builds real macOS/Windows/Linux
│                                    installers; see apps/desktop/README.md
├── packages/                       reserved for a generated API client / shared TS
│                                    types once codegen from OpenAPI lands ([D-1])
└── docs/
```

## Design decisions worth knowing before reading the code

Full reasoning in [ARCHITECTURE.md](docs/ARCHITECTURE.md); the short version:

- **Monorepo.** The API contract changes daily; codegen from OpenAPI means a breaking
  backend change fails the frontend typecheck in the same CI run.
- **Python/FastAPI over Go or Node.** The OSINT, forensics and imaging ecosystem is
  Python, and this workload is I/O-bound fan-out, which `asyncio` handles fine.
- **PostgreSQL, not Neo4j.** Investigation graphs are 10⁴–10⁵ nodes — three orders of
  magnitude below where a graph database earns its operational cost. All graph reads go
  through a `GraphStore` protocol so that decision stays reversible.
- **Tauri over Electron.** ~10 MB vs ~120 MB, OS webview, deny-by-default IPC. For a tool
  handling investigation material, not shipping a Chromium to patch is the point.
- **One entity table, not one per selector type.** New selector types arrive forever;
  a `UNIQUE (case_id, type, value_normalized)` index makes deduplication a database
  guarantee rather than application logic.
- **Connectors only ever see an HTTP client.** `ConnectorContext` exposes no raw socket,
  no TLS handshake, no POST-capable method even — every request flows through one shared
  egress layer that enforces rate limiting, SSRF filtering and secret redaction in one
  place. The cost is real (WHOIS and JARM fingerprinting are structurally out of reach;
  see PLAN.md), and it is paid deliberately: a connector cannot leak a credential or
  bypass the egress policy by construction, not by convention.

## What is actually implemented right now

The full, itemised list — what shipped, how it was verified, and what's still open — is
[PLAN.md](PLAN.md). In brief: authentication (Argon2id, JWT + refresh rotation, TOTP MFA,
plus a runtime-toggleable **auth kill switch** for local testing — see "Testing without
login" below), workspace RBAC, the entity/provenance data model, twenty-one OSINT
connectors — a Sherlock-derived username check spanning 30+ platforms, an offline
libphonenumber-based phone analyzer, IP geolocation, MAC vendor lookup, Wayback Machine
history, paste-dump search, BTC/ETH wallet activity, AbuseIPDB reputation, and offline
image/file EXIF+hash+C2PA-marker forensics — behind a credential-aware pivot planner and a
crash-resumable run orchestrator, confidence scoring
with independence-aware corroboration, case delivery (notes, tags, edge verdicts, five
export formats, a sourced report), infrastructure monitoring with scheduled re-scans and
diffs, and a live-updating SPA workspace.

## Testing without login

A real deployment always requires auth — but for exercising the app itself (not the login
flow), superusers can flip a runtime switch at `PUT /v1/system/auth` (or the toggle in the
web UI's Security panel) that makes every request resolve to a fixed test identity instead
of checking a bearer token, no restart required. Gated so an anonymous caller can never trip
it on a real deployment: only a superuser (server profile) or anyone in the single-user
`local` profile can flip it. A red **AUTH DISABLED — TESTING ONLY** banner stays visible in
the app shell the entire time it's off. See PLAN.md and `app/services/system_settings.py`.

## Honest limitations

Stated up front rather than discovered later — see ARCHITECTURE §8 and PLAN.md:

- **AI geolocation** yields region-level *leads*, not evidence, and is badged as such.
- **Deepfake detection** reports explainable *indicators* (EXIF/C2PA, ELA, PRNU,
  compression history). Current detectors do not generalise to unseen generators, so the
  platform will not render a verdict.
- **Platform coverage** is bounded by what public APIs exist. Telegram and Bluesky are
  workable; X/Meta/LinkedIn are supported only via their official APIs with user-supplied
  credentials, plus manual evidence import. No scraping behind logins, no ToS-breaking
  access.
- **JARM/raw-TLS fingerprinting and WHOIS** are structurally unreachable by design — see
  the connector egress note above — and are not planned as connector features.
- **Dark web monitoring** is Phase 5, behind a separate deployment component and legal
  review. The MVP handles leak data only through reputable index APIs the user keys in.

## License

[PolyForm Noncommercial License 1.0.0](LICENSE) — free to use, modify and redistribute for
personal, research, nonprofit and other noncommercial purposes; commercial use requires a
separate license from the copyright holder.

## Legal and ethical use

This platform collects publicly available information. It does not authenticate as a
target, bypass access controls, or scrape behind logins. Connectors are classified
`passive`, `active` or `tos_sensitive`, and the latter are opt-in per workspace. Users are
responsible for compliance with applicable law (GDPR and equivalents included) and with
each source's terms.
