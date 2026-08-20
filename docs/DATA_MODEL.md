# Data Model

PostgreSQL is the source of truth (SQLite in local mode — the schema is written to the
common subset: no PG-only types except `JSONB`/`UUID`, which are mapped per-dialect).

## Overview

```
workspaces ──< workspace_members >── users
     │
     ├──< cases ──┬──< entities ──< entity_aliases
     │            ├──< relationships (entity ↔ entity)
     │            ├──< observations ──> sources          ← provenance spine
     │            ├──< raw_payloads (hash-addressed)
     │            ├──< notes / tags / evidence(hash chain)
     │            └──< investigation_runs ──< run_tasks
     │
     ├──< credentials (encrypted, per workspace)
     └──< audit_log
```

## Tables

### `users`
| column | type | notes |
|---|---|---|
| id | UUID PK | |
| email | citext UNIQUE | |
| password_hash | text | Argon2id |
| display_name | text | |
| is_active, is_superuser | bool | |
| mfa_secret | text NULL | encrypted, Phase 3 |
| created_at, updated_at | timestamptz | |

### `refresh_tokens`
`id, user_id FK, token_hash (sha256, unique), family_id, expires_at, revoked_at, replaced_by,
user_agent, ip`. **Family + `replaced_by`** implement reuse detection: presenting a rotated
token revokes the whole family. Never store the token itself.

### `workspaces` / `workspace_members`
`workspaces(id, name, slug UNIQUE, settings JSONB, created_by, created_at)`
`workspace_members(workspace_id, user_id, role ENUM(owner,admin,analyst,viewer), added_at)` — PK is the pair.

### `cases`
`id, workspace_id FK, title, description, status ENUM(open,archived,closed), priority,
enabled_connectors TEXT[] NULL (NULL = workspace default), created_by, created_at, updated_at,
graph_version BIGINT` — `graph_version` increments on every mutation so clients can
cheaply detect staleness and request a delta rather than a full graph.

### `entities` — the [D-4] EAV core
| column | type | notes |
|---|---|---|
| id | UUID PK | |
| case_id | UUID FK | every entity belongs to exactly one case (isolation by construction) |
| type | ENUM | email, phone, username, domain, subdomain, ip, url, person, organization, wallet, image, file, social_profile, certificate, asn, location |
| value | text | as observed |
| value_normalized | text | lowercased/canonicalised per type — E.164 for phones, punycode+lowercase for domains, gmail dot/plus folding for email |
| attributes | JSONB | type-specific bag |
| confidence | real | rolled-up node confidence |
| first_seen_at, last_seen_at | timestamptz | |
| is_seed | bool | analyst-provided root |
| **UNIQUE (case_id, type, value_normalized)** | | dedupe as a DB guarantee, not app logic |

Indexes: `(case_id, type)`, GIN on `attributes`, trigram on `value_normalized` for search.

`entity_aliases(entity_id, alias_value, alias_type, source_id)` — merged duplicates keep their
old identifiers so old permalinks and reports keep resolving.

### `relationships`
`id, case_id, source_entity_id, target_entity_id, type ENUM(resolves_to, registered_by,
same_owner_as, mentions, member_of, linked_account, hosted_on, issued_for, transacted_with,
appears_in, derived_from, …), directed bool, confidence real, method ENUM(exact_match,
normalized_match, heuristic, ml_inference, analyst_assertion), verdict ENUM(unset, confirmed,
rejected), rationale JSONB, first_seen_at, last_seen_at`
UNIQUE `(case_id, source_entity_id, target_entity_id, type)`; indexes on both endpoints.

`rationale` is an array of `{source_id, weight, reason}` — the payload behind the UI's
"why does this edge exist?" panel.

### `sources` (connector registry, seeded from code)
`id (slug PK), name, category, upstream_family, reliability real, requires_key bool,
legal_class ENUM(passive, active, tos_sensitive), enabled_by_default bool, docs_url`.
`upstream_family` is what prevents two resellers of the same leak dump from corroborating
each other (§6 of ARCHITECTURE).

### `observations` — the provenance spine
`id, case_id, source_id FK, subject_type ENUM(entity, relationship), subject_id,
raw_payload_id FK NULL, observed_at, fetched_at, run_id FK NULL, method, confidence,
excerpt text` — nothing enters the graph without one.

### `raw_payloads`
`id, case_id, sha256 UNIQUE-per-case, content_type, size_bytes, storage_uri, request_meta JSONB
(url, method, headers-minus-secrets, egress identity), created_at, expires_at`.
Hash-addressed → identical responses stored once.

### `investigation_runs` / `run_tasks`
`investigation_runs(id, case_id, seed_entity_id, depth, status ENUM(queued,running,completed,
failed,cancelled), budget JSONB, stats JSONB, started_at, finished_at, error)`
`run_tasks(id, run_id, connector_id, entity_id, status, attempt, started_at, finished_at,
error, result_summary JSONB)` — UNIQUE `(run_id, connector_id, entity_id)` gives idempotent
resume after a crash (acceptance criterion #3).

### Collaboration
`notes(id, case_id, author_id, body md, entity_id NULL, relationship_id NULL, created_at, updated_at)`
`tags(id, case_id, name, color)` + `entity_tags(entity_id, tag_id)`
`evidence(id, case_id, title, raw_payload_id, sha256, prev_hash, added_by, added_at, notes)` —
`prev_hash` chains records per case; the chain head is what an analyst attests to in court.

### `credentials`
`id, workspace_id, source_id, ciphertext bytea, nonce bytea, key_version int, created_by,
last_used_at, last_status`. Never decrypted outside the connector runtime; never serialised
to any API response.

### `audit_log`
`id, workspace_id, case_id NULL, actor_id NULL, action, subject_type, subject_id, meta JSONB,
ip, user_agent, created_at`. Append-only (revoke UPDATE/DELETE at the DB role level).

## Why not a graph database for this schema — see [D-3]

The read path that matters is "everything in one case", which is a handful of indexed
scans on `case_id`. Multi-hop traversal is a recursive CTE:

```sql
WITH RECURSIVE nbr(id, depth) AS (
    SELECT :root::uuid, 0
  UNION
    SELECT CASE WHEN r.source_entity_id = n.id THEN r.target_entity_id
                ELSE r.source_entity_id END, n.depth + 1
    FROM nbr n
    JOIN relationships r
      ON (r.source_entity_id = n.id OR r.target_entity_id = n.id)
     AND r.case_id = :case_id AND r.confidence >= :min_conf
    WHERE n.depth < :max_depth
)
SELECT DISTINCT id FROM nbr;
```
