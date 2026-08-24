/**
 * API contract types.
 *
 * Hand-written for the MVP. From Phase 1 these are generated from the backend's OpenAPI
 * schema into `packages/api-client`, so a breaking backend change fails the frontend
 * typecheck in the same CI run ([D-1]).
 */

export type EntityType =
  | "email"
  | "phone"
  | "username"
  | "domain"
  | "subdomain"
  | "ip"
  | "url"
  | "person"
  | "organization"
  | "wallet"
  | "social_profile"
  | "certificate"
  | "asn"
  | "location"
  | "image"
  | "file";

export type CaseStatus = "open" | "archived" | "closed";
export type Verdict = "unset" | "confirmed" | "rejected";

/** Mirrors `RelationshipType` in `app/models/enums.py` — kept in sync by hand until
 * codegen from OpenAPI lands ([D-1]). */
export const RELATIONSHIP_TYPES = [
  "related_to",
  "resolves_to",
  "registered_by",
  "same_owner_as",
  "linked_account",
  "hosted_on",
  "issued_for",
  "member_of",
  "mentions",
  "transacted_with",
  "appears_in",
  "derived_from",
] as const;
export type RelationshipTypeValue = (typeof RELATIONSHIP_TYPES)[number];

export interface User {
  id: string;
  email: string;
  display_name: string;
  is_active: boolean;
  created_at: string;
  mfa_enabled: boolean;
}

export interface MfaEnrollment {
  secret: string;
  provisioning_uri: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_at: string;
}

export interface Case {
  id: string;
  workspace_id: string;
  title: string;
  description: string;
  status: CaseStatus;
  priority: number;
  graph_version: number;
  created_at: string;
  updated_at: string;
}

export interface CaseStats {
  entity_count: number;
  relationship_count: number;
  run_count: number;
  entities_by_type: Record<string, number>;
}

export interface GraphNode {
  id: string;
  type: EntityType;
  value: string;
  label: string;
  confidence: number;
  is_seed: boolean;
  depth: number;
  degree: number;
  attributes: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  confidence: number;
  method: string;
  verdict: Verdict;
  directed: boolean;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  version: number;
  /** The server clipped the result — the UI must say so rather than imply completeness. */
  truncated: boolean;
}

export interface Observation {
  id: string;
  source_id: string;
  method: string;
  confidence: number;
  excerpt: string;
  observed_at: string | null;
  fetched_at: string;
  raw_payload_id: string | null;
}

export interface EntityDetail {
  entity: GraphNode;
  observations: Observation[];
  rationale: Array<Record<string, unknown>>;
}

export type RunStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type TaskStatus = "pending" | "running" | "succeeded" | "failed" | "skipped";

export interface Run {
  id: string;
  case_id: string;
  seed_entity_id: string | null;
  status: RunStatus;
  depth: number;
  budget: Record<string, unknown>;
  stats: Record<string, number>;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
}

export interface RunTask {
  id: string;
  run_id: string;
  connector_id: string;
  entity_id: string;
  depth: number;
  status: TaskStatus;
  attempt: number;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  result_summary: Record<string, unknown>;
}

/** Messages pushed over `GET /ws/cases/{case_id}`. */
export type CaseEvent =
  | { type: "task_update"; run_id: string; task: { connector_id: string; entity_id: string; status: TaskStatus } }
  | { type: "run_update"; run_id: string; status: RunStatus; stats: Record<string, number> }
  | { type: "graph_delta"; case_id: string; graph_version: number }
  | {
      type: "monitor_diff";
      monitor_id: string;
      run_id: string;
      new_entities: number;
      new_relationships: number;
    };

export interface Note {
  id: string;
  case_id: string;
  author_id: string;
  body: string;
  entity_id: string | null;
  relationship_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface Tag {
  id: string;
  case_id: string;
  name: string;
  color: string;
}

export interface Credential {
  source_id: string;
  configured: boolean;
  created_at: string | null;
  last_used_at: string | null;
  last_status: string | null;
}

export interface Connector {
  id: string;
  name: string;
  category: string;
  accepts: EntityType[];
  reliability: number;
  requires_key: boolean;
  legal_class: "passive" | "active" | "tos_sensitive";
  enabled_by_default: boolean;
  description: string;
  docs_url: string | null;
  key_configured: boolean;
}

export interface Monitor {
  id: string;
  case_id: string;
  entity_id: string;
  connectors: string[] | null;
  depth: number;
  interval_seconds: number;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  created_at: string;
}

export interface MonitorDiff {
  new_entities: Array<{ id: string; type: EntityType; value: string }>;
  new_relationships: Array<{ id: string; type: string; source: string; target: string }>;
}

export interface MonitorRun {
  id: string;
  monitor_id: string;
  run_id: string;
  created_at: string;
  diff_computed_at: string | null;
  diff: MonitorDiff;
}
