/**
 * Node inspector — the platform's transparency promise, made concrete.
 *
 * Every entity here is accompanied by the observations that produced it: which source,
 * when it was fetched, by what method, and a link to the stored raw payload. If this
 * panel cannot explain a node, the node should not be on the canvas.
 *
 * Also renders the edge (relationship) inspector when a relationship is selected instead
 * of a node, and hosts the notes/tags UI shared by both.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import type { GraphEdge, GraphNode, Verdict } from "../lib/types";
import { entityColor } from "./GraphCanvas";

interface Props {
  caseId: string;
  node: GraphNode | null;
  edge: GraphEdge | null;
  onClose: () => void;
}

/** Delete-entity controls shared by the node inspector: two distinct blast radii, because
 * "delete this" is ambiguous the moment the node has neighbours. */
function DeleteEntitySection({
  caseId,
  node,
  onClose,
}: {
  caseId: string;
  node: GraphNode;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);

  const deleteEntity = useMutation({
    mutationFn: (cascade: boolean) => api.cases.deleteEntity(caseId, node.id, cascade),
    onSuccess: () => {
      setError(null);
      void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
      onClose();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not remove this entity.");
    },
  });

  return (
    <Section title="Remove from graph">
      <div className="flex flex-col gap-2">
        <button
          type="button"
          onClick={() => {
            if (window.confirm(`Remove "${node.value}"? Its own connections go with it — every other entity stays on the graph.`)) {
              deleteEntity.mutate(false);
            }
          }}
          disabled={deleteEntity.isPending}
          className="rounded border border-rose-800 px-3 py-1.5 text-left text-xs text-rose-400 hover:bg-rose-900/20 disabled:opacity-40"
        >
          Remove this node
          <span className="block text-[10px] text-slate-500">
            Deletes it and its edges. Everything it was connected to stays.
          </span>
        </button>
        <button
          type="button"
          onClick={() => {
            if (
              window.confirm(
                `Remove "${node.value}" and every branch that exists only because of it? Any entity still reachable another way is kept.`,
              )
            ) {
              deleteEntity.mutate(true);
            }
          }}
          disabled={deleteEntity.isPending}
          className="rounded border border-rose-800 px-3 py-1.5 text-left text-xs text-rose-400 hover:bg-rose-900/20 disabled:opacity-40"
        >
          Remove node + orphaned branch
          <span className="block text-[10px] text-slate-500">
            Also deletes anything discovered only through this node.
          </span>
        </button>
        {error && <p className="text-[11px] text-rose-400">{error}</p>}
      </div>
    </Section>
  );
}

export function NodeInspector({ caseId, node, edge, onClose }: Props) {
  if (edge) {
    return <EdgeInspectorPanel caseId={caseId} edge={edge} onClose={onClose} />;
  }
  if (node) {
    return <NodeInspectorPanel caseId={caseId} node={node} onClose={onClose} />;
  }
  return (
    <aside className="w-80 shrink-0 border-l border-surface-border bg-surface p-4 text-sm text-slate-500">
      Select a node or relationship to inspect it.
    </aside>
  );
}

function NodeInspectorPanel({
  caseId,
  node,
  onClose,
}: {
  caseId: string;
  node: GraphNode;
  onClose: () => void;
}) {
  const { data, isLoading, error } = useQuery({
    queryKey: ["entity", caseId, node.id],
    queryFn: () => api.cases.entityDetail(caseId, node.id),
  });

  const color = entityColor(node.type);

  return (
    <aside className="flex w-80 shrink-0 flex-col overflow-y-auto border-l border-surface-border bg-surface">
      <header className="sticky top-0 border-b border-surface-border bg-surface p-4">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <span
              className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
              style={{ backgroundColor: `${color}22`, color }}
            >
              {node.type}
            </span>
            <h2 className="mt-2 break-all text-sm font-medium text-slate-100">{node.value}</h2>
          </div>
          <button
            onClick={onClose}
            className="shrink-0 rounded px-2 py-1 text-xs text-slate-400 hover:bg-surface-raised"
            aria-label="Close inspector"
          >
            ✕
          </button>
        </div>
        <dl className="mt-3 grid grid-cols-2 gap-2 text-xs">
          <Stat label="Confidence" value={`${Math.round(node.confidence * 100)}%`} />
          <Stat label="Connections" value={String(node.degree)} />
          <Stat label="Depth" value={String(node.depth)} />
          <Stat label="Origin" value={node.is_seed ? "Analyst seed" : "Discovered"} />
        </dl>
      </header>

      <Section title="Attributes">
        {Object.keys(node.attributes).length === 0 ? (
          <Empty>No attributes recorded.</Empty>
        ) : (
          <dl className="space-y-1 text-xs">
            {Object.entries(node.attributes).map(([key, value]) => (
              <div key={key} className="flex gap-2">
                <dt className="w-28 shrink-0 text-slate-500">{key}</dt>
                <dd className="min-w-0 break-all text-slate-300">{String(value)}</dd>
              </div>
            ))}
          </dl>
        )}
      </Section>

      <Section title="Tags">
        <TagsEditor caseId={caseId} entityId={node.id} />
      </Section>

      <Section title="Provenance">
        {isLoading && <Empty>Loading sources…</Empty>}
        {error && <Empty>Could not load provenance.</Empty>}
        {data && data.observations.length === 0 && (
          // A seed has no upstream source — that is itself the provenance, and saying so
          // is better than showing an unexplained empty list.
          <Empty>
            {node.is_seed
              ? "Entered directly by an analyst; no external source."
              : "No observations recorded."}
          </Empty>
        )}
        <ul className="space-y-2">
          {data?.observations.map((obs) => (
            <li key={obs.id} className="rounded border border-surface-border bg-surface-raised p-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">{obs.source_id}</span>
                <span className="text-slate-500">{Math.round(obs.confidence * 100)}%</span>
              </div>
              <p className="mt-1 text-[11px] text-slate-400">{obs.excerpt || obs.method}</p>
              <div className="mt-1 flex items-center justify-between text-[10px] text-slate-500">
                <time dateTime={obs.fetched_at}>{new Date(obs.fetched_at).toLocaleString()}</time>
                {obs.raw_payload_id && <span title="Raw payload stored">raw ✓</span>}
              </div>
            </li>
          ))}
        </ul>
      </Section>

      {data && data.rationale.length > 0 && (
        <Section title="Why this confidence">
          <ul className="space-y-1 text-[11px] text-slate-400">
            {data.rationale.map((entry, index) => (
              <li key={index} className="rounded bg-surface-raised p-2">
                <span className="text-slate-300">{String(entry.family ?? entry.reason ?? "")}</span>
                {entry.score !== undefined && (
                  <span className="ml-2 text-slate-500">{String(entry.score)}</span>
                )}
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section title="Notes">
        <NotesEditor caseId={caseId} entityId={node.id} />
      </Section>

      <DeleteEntitySection caseId={caseId} node={node} onClose={onClose} />
    </aside>
  );
}

const VERDICT_LABEL: Record<Verdict, string> = {
  unset: "Unset",
  confirmed: "Confirmed",
  rejected: "Rejected",
};

function EdgeInspectorPanel({
  caseId,
  edge,
  onClose,
}: {
  caseId: string;
  edge: GraphEdge;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [verdictError, setVerdictError] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const setVerdict = useMutation({
    mutationFn: (verdict: Verdict) => api.verdicts.set(edge.id, verdict),
    onSuccess: () => {
      setVerdictError(null);
      // The verdict endpoint returns the updated edge directly, but the graph query is the
      // single source of truth this canvas reads from, so refetch it — same pattern as the
      // WebSocket graph_delta handler in CasePage.
      void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
    },
    onError: (error: unknown) => {
      setVerdictError(error instanceof ApiError ? error.message : "Could not update the verdict.");
    },
  });

  const deleteEdge = useMutation({
    mutationFn: () => api.relationships.remove(edge.id),
    onSuccess: () => {
      setDeleteError(null);
      void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
      onClose();
    },
    onError: (error: unknown) => {
      setDeleteError(
        error instanceof ApiError ? error.message : "Could not remove this relationship.",
      );
    },
  });

  return (
    <aside className="flex w-80 shrink-0 flex-col overflow-y-auto border-l border-surface-border bg-surface">
      <header className="sticky top-0 border-b border-surface-border bg-surface p-4">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <span className="rounded bg-slate-700/40 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-slate-300">
              relationship
            </span>
            <h2 className="mt-2 break-all text-sm font-medium text-slate-100">
              {edge.type.replace(/_/g, " ")}
            </h2>
          </div>
          <button
            onClick={onClose}
            className="shrink-0 rounded px-2 py-1 text-xs text-slate-400 hover:bg-surface-raised"
            aria-label="Close inspector"
          >
            ✕
          </button>
        </div>
        <dl className="mt-3 grid grid-cols-2 gap-2 text-xs">
          <Stat label="Confidence" value={`${Math.round(edge.confidence * 100)}%`} />
          <Stat label="Method" value={edge.method} />
          <Stat label="Directed" value={edge.directed ? "Yes" : "No"} />
          <Stat label="Verdict" value={VERDICT_LABEL[edge.verdict]} />
        </dl>
      </header>

      <Section title="Verdict">
        <div className="flex gap-2">
          {(["unset", "confirmed", "rejected"] as Verdict[]).map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => setVerdict.mutate(v)}
              disabled={setVerdict.isPending}
              className={`rounded border px-2 py-1 text-xs disabled:opacity-40 ${
                edge.verdict === v
                  ? v === "confirmed"
                    ? "border-emerald-600 bg-emerald-600/15 text-emerald-300"
                    : v === "rejected"
                      ? "border-rose-800 bg-rose-900/20 text-rose-400"
                      : "border-sky-600 bg-sky-600/15 text-sky-300"
                  : "border-surface-border text-slate-400 hover:bg-surface-raised"
              }`}
            >
              {VERDICT_LABEL[v]}
            </button>
          ))}
        </div>
        {verdictError && <p className="mt-2 text-[11px] text-rose-400">{verdictError}</p>}
      </Section>

      <Section title="Endpoints">
        <dl className="space-y-1 text-xs">
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-slate-500">Source</dt>
            <dd className="min-w-0 break-all text-slate-300">{edge.source}</dd>
          </div>
          <div className="flex gap-2">
            <dt className="w-16 shrink-0 text-slate-500">Target</dt>
            <dd className="min-w-0 break-all text-slate-300">{edge.target}</dd>
          </div>
        </dl>
      </Section>

      <Section title="Notes">
        <NotesEditor caseId={caseId} relationshipId={edge.id} />
      </Section>

      <Section title="Remove from graph">
        <button
          type="button"
          onClick={() => {
            if (window.confirm("Remove this relationship? Both entities it connects are kept.")) {
              deleteEdge.mutate();
            }
          }}
          disabled={deleteEdge.isPending}
          className="w-full rounded border border-rose-800 px-3 py-1.5 text-left text-xs text-rose-400 hover:bg-rose-900/20 disabled:opacity-40"
        >
          Delete relationship
          <span className="block text-[10px] text-slate-500">
            Cuts this connection only. Neither entity is removed.
          </span>
        </button>
        {deleteError && <p className="mt-2 text-[11px] text-rose-400">{deleteError}</p>}
      </Section>
    </aside>
  );
}

/** Notes UI, shared by the node and edge inspectors. */
function NotesEditor({
  caseId,
  entityId,
  relationshipId,
}: {
  caseId: string;
  entityId?: string;
  relationshipId?: string;
}) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | null>(null);
  const queryKey = ["notes", caseId, entityId ?? null, relationshipId ?? null];

  const notesQuery = useQuery({
    queryKey,
    queryFn: () => api.notes.list(caseId, { entityId, relationshipId }),
  });

  const createNote = useMutation({
    mutationFn: (body: string) => api.notes.create(caseId, body, { entityId, relationshipId }),
    onSuccess: () => {
      setDraft("");
      setError(null);
      void queryClient.invalidateQueries({ queryKey });
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not save the note.");
    },
  });

  const deleteNote = useMutation({
    mutationFn: (noteId: string) => api.notes.remove(noteId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey }),
  });

  return (
    <div className="space-y-2">
      <form
        className="flex flex-col gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const value = draft.trim();
          if (value) createNote.mutate(value);
        }}
      >
        <textarea
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="Add a note…"
          rows={2}
          className="w-full resize-none rounded border border-surface-border bg-surface-raised px-2 py-1.5 text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={createNote.isPending || draft.trim() === ""}
          className="self-end rounded bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          {createNote.isPending ? "Saving…" : "Add note"}
        </button>
      </form>
      {error && <p className="text-[11px] text-rose-400">{error}</p>}

      {notesQuery.isLoading && <Empty>Loading notes…</Empty>}
      {notesQuery.error && <Empty>Could not load notes.</Empty>}
      {notesQuery.data && notesQuery.data.length === 0 && <Empty>No notes yet.</Empty>}
      <ul className="space-y-2">
        {notesQuery.data?.map((note) => (
          <li key={note.id} className="rounded border border-surface-border bg-surface-raised p-2">
            <p className="whitespace-pre-wrap break-words text-xs text-slate-200">{note.body}</p>
            <div className="mt-1 flex items-center justify-between text-[10px] text-slate-500">
              <time dateTime={note.created_at}>{new Date(note.created_at).toLocaleString()}</time>
              <button
                type="button"
                onClick={() => deleteNote.mutate(note.id)}
                disabled={deleteNote.isPending}
                className="text-rose-400 hover:text-rose-300 disabled:opacity-40"
              >
                Delete
              </button>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Tag chips for an entity.
 *
 * Known limitation: there is no backend endpoint that returns "which tags does this entity
 * have" — GraphNode/NodeOut carries no tags list. Attachment state shown here is tracked
 * client-side only (in the TanStack Query cache, seeded empty per entity and updated by this
 * component's own attach/detach calls this session), not derived from the server. Reloading
 * the page or switching away and back loses it. This is an honest first cut, not a bug.
 */
function TagsEditor({ caseId, entityId }: { caseId: string; entityId: string }) {
  const queryClient = useQueryClient();
  const [newTagName, setNewTagName] = useState("");

  const caseTagsQuery = useQuery({
    queryKey: ["tags", caseId],
    queryFn: () => api.tags.list(caseId),
  });

  const entityTagIdsQuery = useQuery({
    queryKey: ["entity-tags", entityId],
    // Seeded empty: no backend endpoint returns per-entity tag attachment. See doc comment
    // above — this cache entry is updated only by this component's own attach/detach calls.
    queryFn: () => [] as string[],
    staleTime: Infinity,
  });
  const attachedIds = new Set(entityTagIdsQuery.data ?? []);

  const createTag = useMutation({
    mutationFn: (name: string) => api.tags.create(caseId, name),
    onSuccess: () => {
      setNewTagName("");
      void queryClient.invalidateQueries({ queryKey: ["tags", caseId] });
    },
  });

  const attach = useMutation({
    mutationFn: (tagId: string) => api.tags.attach(entityId, tagId),
    onSuccess: (_data, tagId) => {
      queryClient.setQueryData<string[]>(["entity-tags", entityId], (old) =>
        old ? [...old, tagId] : [tagId],
      );
    },
  });

  const detach = useMutation({
    mutationFn: (tagId: string) => api.tags.detach(entityId, tagId),
    onSuccess: (_data, tagId) => {
      queryClient.setQueryData<string[]>(["entity-tags", entityId], (old) =>
        old ? old.filter((id) => id !== tagId) : [],
      );
    },
  });

  return (
    <div className="space-y-2">
      {caseTagsQuery.isLoading && <Empty>Loading tags…</Empty>}
      {caseTagsQuery.data && caseTagsQuery.data.length === 0 && (
        <Empty>No tags in this case yet.</Empty>
      )}
      <div className="flex flex-wrap gap-1.5">
        {caseTagsQuery.data?.map((tag) => {
          const active = attachedIds.has(tag.id);
          return (
            <button
              key={tag.id}
              type="button"
              onClick={() => (active ? detach.mutate(tag.id) : attach.mutate(tag.id))}
              disabled={attach.isPending || detach.isPending}
              title={active ? "Click to remove from this entity" : "Click to attach to this entity"}
              className="rounded-full px-2 py-0.5 text-[10px] font-medium transition disabled:opacity-40"
              style={
                active
                  ? { backgroundColor: `${tag.color}33`, color: tag.color, boxShadow: `inset 0 0 0 1px ${tag.color}` }
                  : { backgroundColor: "transparent", color: "#64748b", boxShadow: "inset 0 0 0 1px #334155" }
              }
            >
              {tag.name}
            </button>
          );
        })}
      </div>
      <form
        className="flex gap-1.5"
        onSubmit={(event) => {
          event.preventDefault();
          const value = newTagName.trim();
          if (value) createTag.mutate(value);
        }}
      >
        <input
          value={newTagName}
          onChange={(event) => setNewTagName(event.target.value)}
          placeholder="New tag name"
          className="min-w-0 flex-1 rounded border border-surface-border bg-surface-raised px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={createTag.isPending || newTagName.trim() === ""}
          className="rounded border border-sky-600 px-2 py-1 text-xs text-sky-400 hover:bg-sky-600/10 disabled:opacity-40"
        >
          New
        </button>
      </form>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-b border-surface-border p-4">
      <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
        {title}
      </h3>
      {children}
    </section>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className="text-slate-200">{value}</dd>
    </div>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="text-xs text-slate-500">{children}</p>;
}
