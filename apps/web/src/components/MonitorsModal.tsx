/**
 * Infrastructure change monitoring panel.
 *
 * Minimal, self-built modal (same pattern as CredentialsModal) for creating/managing
 * scheduled re-scans ("monitors") on entities in this case, and inspecting each monitor's
 * run history and diffs. Live diff arrival is pushed over the case WebSocket as a
 * `monitor_diff` event (see CasePage's socket handler, which invalidates the
 * `["monitor-runs", monitorId]` query this panel reads) — this component itself only does
 * the fetch-on-demand REST side.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import type { GraphNode, Monitor } from "../lib/types";

interface Props {
  caseId: string;
  nodes: GraphNode[];
  initialEntityId: string | null;
  onClose: () => void;
}

const INTERVAL_PRESETS: Array<{ label: string; seconds: number }> = [
  { label: "Every hour", seconds: 3600 },
  { label: "Every 6 hours", seconds: 6 * 3600 },
  { label: "Every 24 hours", seconds: 24 * 3600 },
  { label: "Every 7 days", seconds: 7 * 24 * 3600 },
];

function formatInterval(seconds: number): string {
  if (seconds % (24 * 3600) === 0) {
    const days = seconds / (24 * 3600);
    return `every ${days}d`;
  }
  if (seconds % 3600 === 0) {
    const hours = seconds / 3600;
    return `every ${hours}h`;
  }
  return `every ${Math.round(seconds / 60)}m`;
}

function formatTime(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function MonitorsModal({ caseId, nodes, initialEntityId, onClose }: Props) {
  const queryClient = useQueryClient();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const monitorsQuery = useQuery({
    queryKey: ["monitors", caseId],
    queryFn: () => api.monitors.list(caseId),
  });

  const invalidateMonitors = () => queryClient.invalidateQueries({ queryKey: ["monitors", caseId] });

  const nodeLabel = (entityId: string) => {
    const node = nodes.find((n) => n.id === entityId);
    return node ? `${node.value} (${node.type})` : entityId;
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={onClose}
    >
      <div
        className="max-h-[85vh] w-full max-w-xl overflow-y-auto rounded border border-surface-border bg-surface shadow-xl"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 flex items-center justify-between border-b border-surface-border bg-surface px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-100">Monitors</h2>
          <button
            onClick={onClose}
            className="rounded px-2 py-1 text-xs text-slate-400 hover:bg-surface-raised"
            aria-label="Close"
          >
            ✕
          </button>
        </header>

        <div className="border-b border-surface-border p-4">
          <CreateMonitorForm
            caseId={caseId}
            nodes={nodes}
            initialEntityId={initialEntityId}
            onCreated={invalidateMonitors}
          />
        </div>

        <div className="divide-y divide-surface-border">
          {monitorsQuery.isLoading && (
            <p className="p-4 text-xs text-slate-500">Loading monitors…</p>
          )}
          {monitorsQuery.error && (
            <p className="p-4 text-xs text-rose-400">Could not load monitors.</p>
          )}
          {monitorsQuery.data && monitorsQuery.data.length === 0 && (
            <p className="p-4 text-xs text-slate-500">No monitors configured for this case yet.</p>
          )}
          {monitorsQuery.data?.map((monitor) => (
            <MonitorRow
              key={monitor.id}
              monitor={monitor}
              entityLabel={nodeLabel(monitor.entity_id)}
              expanded={expandedId === monitor.id}
              onToggleExpand={() =>
                setExpandedId((current) => (current === monitor.id ? null : monitor.id))
              }
              onChanged={invalidateMonitors}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

function CreateMonitorForm({
  caseId,
  nodes,
  initialEntityId,
  onCreated,
}: {
  caseId: string;
  nodes: GraphNode[];
  initialEntityId: string | null;
  onCreated: () => void;
}) {
  const [entityId, setEntityId] = useState(initialEntityId ?? nodes[0]?.id ?? "");
  const [intervalSeconds, setIntervalSeconds] = useState(INTERVAL_PRESETS[0]!.seconds);
  const [depth, setDepth] = useState(1);
  const [error, setError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () => api.monitors.create(caseId, { entityId, intervalSeconds, depth }),
    onSuccess: () => {
      setError(null);
      onCreated();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not create the monitor.");
    },
  });

  if (nodes.length === 0) {
    return <p className="text-xs text-slate-500">Add entities to the graph before creating a monitor.</p>;
  }

  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        if (entityId) create.mutate();
      }}
    >
      <label className="flex flex-col text-xs text-slate-400">
        Entity
        <select
          value={entityId}
          onChange={(event) => setEntityId(event.target.value)}
          className="mt-1 min-w-[200px] rounded border border-surface-border bg-surface-raised px-2 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          {nodes.map((node) => (
            <option key={node.id} value={node.id}>
              {node.value} ({node.type})
            </option>
          ))}
        </select>
      </label>

      <label className="flex flex-col text-xs text-slate-400">
        Interval
        <select
          value={intervalSeconds}
          onChange={(event) => setIntervalSeconds(Number(event.target.value))}
          className="mt-1 rounded border border-surface-border bg-surface-raised px-2 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          {INTERVAL_PRESETS.map((preset) => (
            <option key={preset.seconds} value={preset.seconds}>
              {preset.label}
            </option>
          ))}
        </select>
      </label>

      <label className="flex flex-col text-xs text-slate-400">
        Depth
        <select
          value={depth}
          onChange={(event) => setDepth(Number(event.target.value))}
          className="mt-1 rounded border border-surface-border bg-surface-raised px-2 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          {[1, 2, 3].map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </select>
      </label>

      <button
        type="submit"
        disabled={create.isPending || !entityId}
        className="rounded bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
      >
        {create.isPending ? "Creating…" : "Create monitor"}
      </button>

      {error && <p className="w-full text-[11px] text-rose-400">{error}</p>}
    </form>
  );
}

function MonitorRow({
  monitor,
  entityLabel,
  expanded,
  onToggleExpand,
  onChanged,
}: {
  monitor: Monitor;
  entityLabel: string;
  expanded: boolean;
  onToggleExpand: () => void;
  onChanged: () => void;
}) {
  const [error, setError] = useState<string | null>(null);

  const toggleEnabled = useMutation({
    mutationFn: () => api.monitors.update(monitor.id, { enabled: !monitor.enabled }),
    onSuccess: () => {
      setError(null);
      onChanged();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not update the monitor.");
    },
  });

  const remove = useMutation({
    mutationFn: () => api.monitors.remove(monitor.id),
    onSuccess: () => {
      setError(null);
      onChanged();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not delete the monitor.");
    },
  });

  return (
    <div className="p-4">
      <div className="flex items-center justify-between gap-2">
        <button
          type="button"
          onClick={onToggleExpand}
          className="min-w-0 flex-1 text-left"
        >
          <p className="truncate text-sm text-slate-100">{entityLabel}</p>
          <p className="text-[11px] text-slate-500">
            {formatInterval(monitor.interval_seconds)} · depth {monitor.depth} · last run{" "}
            {formatTime(monitor.last_run_at)} · next run {formatTime(monitor.next_run_at)}
          </p>
        </button>
        <span
          className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-medium ${
            monitor.enabled ? "bg-emerald-600/15 text-emerald-400" : "bg-slate-700/40 text-slate-400"
          }`}
        >
          {monitor.enabled ? "Enabled" : "Disabled"}
        </span>
      </div>

      <div className="mt-2 flex gap-2">
        <button
          type="button"
          onClick={() => toggleEnabled.mutate()}
          disabled={toggleEnabled.isPending}
          className="rounded border border-surface-border px-2 py-1 text-xs text-slate-300 hover:bg-surface-raised disabled:opacity-40"
        >
          {monitor.enabled ? "Disable" : "Enable"}
        </button>
        <button
          type="button"
          onClick={onToggleExpand}
          className="rounded border border-surface-border px-2 py-1 text-xs text-slate-300 hover:bg-surface-raised"
        >
          {expanded ? "Hide runs" : "View runs"}
        </button>
        <button
          type="button"
          onClick={() => remove.mutate()}
          disabled={remove.isPending}
          className="ml-auto rounded border border-rose-800 px-2 py-1 text-xs text-rose-400 hover:bg-rose-900/30 disabled:opacity-40"
        >
          {remove.isPending ? "Deleting…" : "Delete"}
        </button>
      </div>

      {error && <p className="mt-1 text-[11px] text-rose-400">{error}</p>}

      {expanded && <MonitorRuns monitorId={monitor.id} />}
    </div>
  );
}

function MonitorRuns({ monitorId }: { monitorId: string }) {
  const runsQuery = useQuery({
    queryKey: ["monitor-runs", monitorId],
    queryFn: () => api.monitors.runs(monitorId),
  });

  return (
    <div className="mt-3 rounded border border-surface-border bg-surface-raised p-2">
      {runsQuery.isLoading && <p className="text-[11px] text-slate-500">Loading run history…</p>}
      {runsQuery.error && <p className="text-[11px] text-rose-400">Could not load run history.</p>}
      {runsQuery.data && runsQuery.data.length === 0 && (
        <p className="text-[11px] text-slate-500">No firings yet.</p>
      )}
      <ul className="space-y-1.5">
        {runsQuery.data?.map((run) => (
          <li key={run.id} className="flex items-center justify-between text-[11px]">
            <time dateTime={run.created_at} className="text-slate-400">
              {new Date(run.created_at).toLocaleString()}
            </time>
            {run.diff_computed_at === null ? (
              <span className="text-slate-500">pending</span>
            ) : (
              <span className="text-slate-300">
                <span className="text-emerald-400">+{run.diff.new_entities.length}</span> entities ·{" "}
                <span className="text-emerald-400">+{run.diff.new_relationships.length}</span>{" "}
                relationships
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
