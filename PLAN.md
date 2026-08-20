# Plan & status

A snapshot, not a design document — the phase structure and its reasoning live in
[docs/ROADMAP.md](docs/ROADMAP.md); this file tracks what's actually landed against that
plan, how it was verified, and what's next. Update it as work ships rather than letting
`README.md` accumulate status prose.

Verification key: **tested** = covered by the automated suite (172 backend tests as of the
latest section below, run via `cd apps/api && uv run pytest`); **live-verified** =
additionally exercised by hand against a
running server (and, where noted, a real browser) in this environment, not just unit
tests against stubs.

---

## Phase 0 — Foundation ✅

Monorepo, FastAPI skeleton, deployment profiles, async SQLAlchemy models, Argon2id + JWT
auth with refresh-token rotation and reuse detection, workspace RBAC (404-not-403 for
non-members), connector interface + registry, graph projection endpoint, the React SPA
shell. Local profile: SQLite + filesystem blobs + implicit local user, zero external
services. **Tested, live-verified.**

## Phase 1 — Correlation engine ✅

- `PivotPlanner` + pivot rule table, workspace-credential-aware (a key-gated connector is
  only planned once a key is actually configured for that workspace).
- `RunOrchestrator`: depth-layered BFS fan-out, per-connector and total-task budgets,
  cooperative cancellation, crash-resume (a run left `RUNNING` by a dead process is
  picked back up on next boot with no duplicate work — the frontier is re-derived from
  `Entity.discovered_at_depth`, not from in-memory state).
- Ingest transaction: entities/relationships/observations/raw payloads written
  atomically; confidence rescored from the full observation history on every write.
- Egress layer: per-source rate limiting, retry with backoff, SSRF guarding, redirect
  following, and redaction of credential-bearing query-string parameters from every
  persisted raw-payload record and error message (not just headers).
- Six keyless connectors: crt.sh, DNS-over-HTTPS, RDAP (domain), RDAP (IP/ASN), username
  enumeration, email decomposition.
- WebSocket graph deltas + a live run-progress panel (polling fallback on socket error).

**Tested, live-verified** — including two bugs caught and fixed by live testing rather
than unit tests alone: a redirect-following gap in the egress client (RDAP's bootstrap
redirector was silently failing), and a frontier-advance bug where crash-resumed tasks
lost previously-discovered entities.

**MVP acceptance criteria 1–3** (docs/MVP.md): verified. `make dev` runs with zero
external services; a depth-2 run against `example.com` produced 23 entities with zero
duplicates and every relationship observation traceable to a stored raw payload; a run
forced back to `RUNNING` to simulate a crash was picked up by `resume_interrupted_runs`
and completed with an unchanged graph.

## Phase 2 — Case workspace & delivery 🟡

**Shipped:**
- Notes and tags, entity- or relationship-anchored.
- Confirm/reject verdicts on edges, feeding directly back into confidence scoring via the
  same `rescore_relationship` path the ingest pipeline uses.
- Click-to-toggle entity-type graph filters (client-side, against the already-fetched
  graph — no round trip per toggle).
- Five export formats: JSON, GraphML (validated well-formed), CSV (zip), Maltego CSV
  (best-effort column scheme, unverified against the actual Maltego application), and an
  HTML/PDF report with a numbered source-citation appendix.
- Credential vault: HKDF+Fernet-encrypted API keys, one derived key per purpose
  (independent of the MFA secret's own derivation).
- Four key-gated connectors switched on: Shodan, VirusTotal, Hunter.io, HIBP.

**Tested, live-verified**, including a real bug: the pivot planner never received the
workspace's configured credentials, so every key-gated connector was silently excluded
from every run regardless of whether a key existed — confirmed fixed live against the
real HIBP API. Also fixed live: the edge/node inspector held a stale click-time snapshot
instead of live query data, so confirming a verdict updated the backend but never
visibly changed the UI.

**Not done, and why:**
- **PDF rendering** is architecturally real (calls WeasyPrint, not stubbed) but returns a
  clean `503` on this host, which lacks the native Pango/GObject libraries WeasyPrint
  needs. `?format=html` always works and carries the same citations. Unblocked on any
  host with those libraries installed.
- **Saved views, alternate graph layouts** — not started. Scoped out as UI polish that
  doesn't gate any MVP acceptance criterion.

**Tauri desktop shell — now shipped, tracked separately from the rest of Phase 2:** a real
Rust toolchain became available after this phase was first written, and the shell now
builds and runs — see "Desktop shell" below. `docs/ROADMAP.md` and `docs/ARCHITECTURE.md`
still describe the original blocked state as design-time context for *why* Tauri was
chosen over Electron; that reasoning still holds even though the toolchain blocker is
gone.

**MVP acceptance criteria 4–6**: verified. RBAC 404s (criterion 4, from Phase 0); GraphML
well-formed and the HTML report cites every entity/relationship via a numbered appendix
(criterion 5 — PDF itself untested end-to-end on this host for the reason above); graph
endpoint p95 = 130 ms at 5 000 nodes / 7 000 edges against a 400 ms target (criterion 6).

## Phase 3 — Infrastructure & attack surface 🟡

**Shipped:**
- Censys (IP only — see below) and Netlas (IP + domain) connectors.
- Certificate-sharing pivots: crt.sh now emits the certificate itself as a graph node —
  two hostnames covered by the same certificate both link to it, a strong
  common-infrastructure signal that was previously invisible in the graph.
- HIBP extended to paste search, not just breach search, independently resilient to
  either endpoint failing.
- Infrastructure change monitoring: an in-process `asyncio` scheduler (no external
  cron/beat/Redis) fires due monitors through the same `RunOrchestrator` a manual
  Investigate uses, then diffs each finished run against the provenance log — "new since
  last check" is derived from `Observation.run_id` + `first_seen_at`, not a separate
  change-tracking table.
- TOTP MFA: enroll → confirm → gated login → disable, replay-guarded (the same 30-second
  code cannot be spent twice), secret encrypted with its own HKDF-derived key.

**Tested, live-verified**: MFA's full enroll→confirm→enabled→disable cycle exercised in
a real browser with a real computed TOTP code; a monitor created via the real API fired
on the real 30-second scheduler poll and produced a correct diff; the certificate pivot
verified against real crt.sh data (74 certificate nodes, 111 `issued_for` edges on
`example.com`).

**Not done, and why:**
- **JARM fingerprinting** — not implemented, not merely deferred. It needs a raw TLS
  handshake, which this codebase's connectors structurally cannot do (`ConnectorContext`
  exposes only an HTTP client, by design — see ARCHITECTURE §7 and the README's connector
  egress note). Certificate-*content* pivots (above) deliver adjacent value without that
  architectural gap.
- **True CT log streaming** — scoped down to the point-in-time crt.sh pivot above.
  Streaming means a persistent external ingestion service independent of any single
  case/run — a subsystem on the scale of the run orchestrator itself, and deserves its
  own design pass rather than being bolted on.
- **Censys domain search** — `EntityType.DOMAIN` is not in `censys.py`'s `accepts` yet.
  Censys's only domain-pivot path is a `POST` search endpoint; `HttpClient` is
  deliberately GET-only. Widening it is an egress-runtime decision, not a connector one.
- **SSO groundwork** — not started. Needs a live IdP to build and test against, same
  problem the key-gated connectors already accepted for Phase 2 — but unlike those,
  "groundwork" has no fixed acceptance shape to build toward without one.
- **Censys and Netlas are connector-shape-correct but unverified against a live
  account** — no real API credentials exist in this environment. Stated plainly in each
  connector's own module docstring, not just here.

## Connector expansion — username & phone ✅

- `username_enum` rewritten to load its site list from `connectors/builtin/data/
  sherlock_sites.json` — a curated, accuracy-over-breadth subset (34 platforms, prioritising
  ones with a confidently-known GET-only existence check) derived from the check patterns
  the Sherlock project (github.com/sherlock-project/sherlock) popularised: status-code sites
  (a 404 from the egress layer is a miss), JSON-field/list-shape sites (github, gitlab,
  hackernews, npm, MediaWiki's user-lookup API), and error-body sites (Steam, which always
  answers 200 and encodes "no such account" as a fixed string in the page).
- New `phone_lookup` connector: fully offline via `phonenumbers` (the Python port of
  Google's libphonenumber, the same library real phone-OSINT tooling like PhoneInfoga uses
  for its first pass) — validity, number type, region, carrier range and timezone from the
  number's own structure, no HTTP request at all. Fills in a normalization TODO that was
  already sitting in `services/normalize.py::_norm_phone`.

**Tested**: 138 backend tests (up from 127), all against a fake `HttpClient` per the existing
convention — none of the new sites have been hand-verified against the live services (the
same caveat Phase 3's Censys/Netlas entries already carry). Sites judged too unreliable to
verify by inspection (Instagram, X/Twitter, TikTok, Facebook, VK, Telegram, Twitch — SPA
rendering, aggressive bot-blocking, or an API that requires auth) were deliberately left out
rather than guessed at.

## Connector expansion — infra/threat/blockchain, image forensics, and an auth kill switch ✅

- Seven more connectors: `wayback` (historical URL captures via the CDX API, keyless),
  `ip_geolocation` (approximate geo/ISP/ASN for an IP via ip-api.com, keyless),
  `pastebin_dump` (independent paste-index search via psbdmp, alongside HIBP's own paste
  coverage), `mac_vendor` (OUI-prefix vendor lookup via macvendors.com, keyless),
  `btc_wallet` (on-chain BTC address activity, keyless), `etherscan` (on-chain ETH address
  activity, key-gated), `abuseipdb` (IP reputation/abuse reports, key-gated) — bringing the
  total to 21 registered connectors.
- `image_forensics` (new): offline EXIF/hash/C2PA-marker extraction for image and file
  evidence — `services/media_forensics.py` does the actual parsing (camera make/model, GPS
  DMS→decimal conversion emitting a `LOCATION` entity, timestamps, MD5/SHA1/SHA256, a
  byte-level JUMBF/C2PA marker presence check), the connector bridges it into the runtime.
  **Honest integration gap**: `ConnectorContext` gained an optional `blob_reader` field so
  this connector can read raw bytes for an entity whose value is a blob storage URI, and
  the orchestrator now wires it to `default_blob_store.get` — but no ingest path in this
  codebase yet *creates* `IMAGE`/`FILE` entities from an upload (that's Phase 4, not
  started). So today this is real, tested code with nothing yet available for the pivot
  planner to hand it in an actual run — the same "real but not fully connected" shape as
  the PDF-rendering gap above. Deepfake/AI-generation detection (ELA, PRNU) is explicitly
  out of scope here, per the README's existing "Honest limitations" framing.
- **Auth kill switch**: a DB-persisted (`system_settings` table), runtime-toggleable flag
  (`GET/PUT /v1/system/auth`) that, when off, makes `get_current_user` resolve every
  request — token or not, any profile — to a fixed test superuser, so the app itself can be
  exercised without a login flow. Gated: only a superuser (server profile) or anyone in the
  single-user `local` profile can flip it, so an anonymous caller can never disable auth on
  a real multi-tenant deployment. A red "AUTH DISABLED — TESTING ONLY" banner shows in the
  app shell whenever it's off. Currently **on** by default; flip it via the Security panel
  or the API when testing.

**Tested**: 172 backend tests (up from 138), ruff clean on all touched files. The
`image_forensics` tests build synthetic JPEGs with `piexif` (a new dev-only dependency) so
GPS/camera/timestamp extraction is verified without a binary fixture in the repo.

New `EntityType.MAC_ADDRESS` was added alongside `mac_vendor` above (string enum, no
migration needed) with its own normalizer in `services/normalize.py`. Deliberately not
added in this pass: reverse image search and WHOIS-style connectors (no free, GET-only,
ToS-clean API exists for either — WHOIS is structurally out of reach per the egress note
above); MAC address geolocation (no reliable free API found).

## Desktop shell ✅

Tauri frame around the `apps/web` bundle plus a PyInstaller-frozen `victoria-api` sidecar
(FastAPI in the `local` profile, spawned on an OS-assigned loopback port). Builds real,
installable bundles — verified locally on macOS (arm64): `victoria-api` sidecar built,
`tauri build` produced `Victoria.app` / a `.dmg`, the app was launched, and the sidecar was
confirmed bound to `127.0.0.1` on an ephemeral port with the webview loading against it.
Windows and Linux legs of `.github/workflows/desktop-release.yml` use the same config and
spec but are unverified on real hardware — expect first-run CI debugging, especially
PyInstaller's per-OS import quirks.

**Not done, and why:** code signing/notarization — needs a paid Apple Developer ID and a
Windows Authenticode certificate this project doesn't have; builds are unsigned, and
`apps/desktop/README.md` documents the Gatekeeper/SmartScreen bypass this implies for
end users. One known rough edge: the sidecar has occasionally been observed to survive a
full app quit via the OS app-switcher rather than only the main-window-close path: low
severity (stateless, loopback-only, exits on reboot) but not yet root-caused.

---

## Next up

In rough priority order:

1. **An image/file upload + ingest path** — the single thing standing between
   `image_forensics` and actually running in a case. Needs an upload endpoint that writes
   to the blob store and creates an `IMAGE`/`FILE` entity with the resulting `storage_uri`
   as its value; the connector and its `blob_reader` wiring are already in place waiting
   for it.
2. **SSO groundwork** — needs a live IdP to build and test against, same problem the
   key-gated connectors already accepted for Phase 2.
3. **Saved views / alternate graph layouts** — cheap, deferred UI polish from Phase 2,
   worth picking up opportunistically.
4. **PDF rendering on this host** — a one-line environment fix (`brew install pango` or
   equivalent), not a code change, whenever someone wants PDF export to actually render
   here rather than degrade to HTML.

Standing backlog, not urgent: Censys domain search (needs an egress-layer POST
capability), a Maltego-format verification pass against the real application, and live
credential verification for Censys/Netlas/Shodan/VirusTotal/Hunter.io/HIBP against real
accounts.
