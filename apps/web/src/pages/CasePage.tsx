/** Case workspace: seed input, live graph, filters, node inspector. */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { CaseStatusMenu } from "../components/CaseStatusMenu";
import { CredentialsModal } from "../components/CredentialsModal";
import { GraphCanvas, entityColor } from "../components/GraphCanvas";
import { LinkEntitiesModal } from "../components/LinkEntitiesModal";
import { MonitorsModal } from "../components/MonitorsModal";
import { NodeInspector } from "../components/NodeInspector";
import { ApiError, api, caseEventsUrl } from "../lib/api";
import { useGraphView } from "../lib/store";
import type { CaseEvent, Graph, GraphEdge, GraphNode, RunStatus } from "../lib/types";
import type { Connection } from "@xyflow/react";

type ExportFormat = "json" | "graphml" | "csv" | "maltego" | "report-html" | "report-pdf";

const EXPORT_OPTIONS: Array<{ format: ExportFormat; label: string }> = [
  { format: "json", label: "JSON" },
  { format: "graphml", label: "GraphML" },
  { format: "csv", label: "CSV (zip)" },
  { format: "maltego", label: "Maltego CSV" },
  { format: "report-html", label: "Report (HTML)" },
  { format: "report-pdf", label: "Report (PDF)" },
];

interface RunProgress {
  runId: string;
  status: RunStatus;
  succeeded: number;
  failed: number;
  skipped: number;
  lastConnector: string | null;
}

const TERMINAL_RUN_STATUSES: RunStatus[] = ["completed", "failed", "cancelled"];

export function CasePage() {
  const { caseId = "" } = useParams();
  const queryClient = useQueryClient();
  const { selectedNodeId, minConfidence, hiddenTypes, select, setMinConfidence, toggleType, reset } =
    useGraphView();
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [selector, setSelector] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [runProgress, setRunProgress] = useState<RunProgress | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<ExportFormat | null>(null);
  const [credentialsOpen, setCredentialsOpen] = useState(false);
  const [monitorsOpen, setMonitorsOpen] = useState(false);
  const [pendingLink, setPendingLink] = useState<{ source: GraphNode; target: GraphNode } | null>(
    null,
  );
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  // View state is per-case: carrying a selection or filter across cases would show the
  // analyst a filtered graph they never asked for.
  useEffect(() => {
    reset();
    setSelectedNode(null);
    setSelectedEdge(null);
    setRunProgress(null);
  }, [caseId, reset]);

  useEffect(() => {
    if (!exportMenuOpen) return undefined;
    const handleClickOutside = (event: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(event.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [exportMenuOpen]);

  // Live progress: a WebSocket per case, with a short-interval poll of GET /runs/{id} as
  // the fallback whenever the socket errors or drops — the run's real state always lives
  // server-side, so a dead socket must never leave the panel stuck.
  useEffect(() => {
    if (!caseId) return undefined;

    let pollTimer: ReturnType<typeof setInterval> | null = null;
    const stopPolling = () => {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = null;
    };
    const startPolling = () => {
      if (pollTimer) return;
      pollTimer = setInterval(() => {
        setRunProgress((current) => {
          if (!current || TERMINAL_RUN_STATUSES.includes(current.status)) {
            stopPolling();
            return current;
          }
          void api.runs.get(current.runId).then((run) => {
            setRunProgress((prev) =>
              prev && prev.runId === run.id
                ? {
                    ...prev,
                    status: run.status,
                    succeeded: run.stats.tasks_succeeded ?? prev.succeeded,
                    failed: run.stats.tasks_failed ?? prev.failed,
                    skipped: run.stats.tasks_skipped ?? prev.skipped,
                  }
                : prev,
            );
            if (TERMINAL_RUN_STATUSES.includes(run.status)) {
              stopPolling();
              void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
              void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
            }
          });
          return current;
        });
      }, 1500);
    };

    const socket = new WebSocket(caseEventsUrl(caseId));

    socket.onmessage = (event) => {
      let message: CaseEvent;
      try {
        message = JSON.parse(event.data as string) as CaseEvent;
      } catch {
        return;
      }

      if (message.type === "task_update") {
        setRunProgress((current) => {
          if (!current || current.runId !== message.run_id) return current;
          return {
            ...current,
            succeeded: current.succeeded + (message.task.status === "succeeded" ? 1 : 0),
            failed: current.failed + (message.task.status === "failed" ? 1 : 0),
            skipped: current.skipped + (message.task.status === "skipped" ? 1 : 0),
            lastConnector: message.task.connector_id,
          };
        });
      } else if (message.type === "run_update") {
        setRunProgress((current) =>
          current && current.runId === message.run_id
            ? {
                ...current,
                status: message.status,
                succeeded: message.stats.tasks_succeeded ?? current.succeeded,
                failed: message.stats.tasks_failed ?? current.failed,
                skipped: message.stats.tasks_skipped ?? current.skipped,
              }
            : current,
        );
        if (TERMINAL_RUN_STATUSES.includes(message.status)) {
          void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
          void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
        }
      } else if (message.type === "graph_delta") {
        void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
        void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
      } else if (message.type === "monitor_diff") {
        // Live diff arrival: refetch that monitor's run history (and the monitor list, for
        // last_run_at/next_run_at) so the Monitors panel shows it without a manual refresh
        // while it's open. No dedicated indicator elsewhere — same REST-is-source-of-truth,
        // WebSocket-is-just-a-nudge pattern as graph_delta above.
        void queryClient.invalidateQueries({ queryKey: ["monitor-runs", message.monitor_id] });
        void queryClient.invalidateQueries({ queryKey: ["monitors", caseId] });
      }
    };

    // A dead socket must not strand the panel: fall back to polling the authoritative
    // run endpoint instead of leaving progress frozen.
    socket.onerror = () => startPolling();
    socket.onclose = () => startPolling();

    return () => {
      stopPolling();
      socket.onerror = null;
      socket.onclose = null;
      socket.close();
    };
  }, [caseId, queryClient]);

  const caseQuery = useQuery({ queryKey: ["case", caseId], queryFn: () => api.cases.get(caseId) });
  const statsQuery = useQuery({
    queryKey: ["case-stats", caseId],
    queryFn: () => api.cases.stats(caseId),
  });
  const graphQuery = useQuery({
    queryKey: ["graph", caseId, minConfidence],
    queryFn: () => api.cases.graph(caseId, minConfidence),
  });

  const addEntity = useMutation({
    mutationFn: (value: string) => api.cases.addEntity(caseId, value),
    onSuccess: () => {
      setSelector("");
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
    },
    onError: (error: unknown) => {
      setFormError(
        error instanceof ApiError
          ? error.message
          : "Could not add that selector. Check the format and try again.",
      );
    },
  });

  const investigate = useMutation({
    mutationFn: (value: string) => api.runs.investigate(caseId, value),
    onSuccess: (run) => {
      setSelector("");
      setFormError(null);
      setRunProgress({
        runId: run.id,
        status: run.status,
        succeeded: 0,
        failed: 0,
        skipped: 0,
        lastConnector: null,
      });
      void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
    },
    onError: (error: unknown) => {
      setFormError(
        error instanceof ApiError
          ? error.message
          : "Could not start an investigation for that selector.",
      );
    },
  });

  const cancelRun = useMutation({
    mutationFn: (runId: string) => api.runs.cancel(runId),
    onSuccess: (run) => {
      setRunProgress((current) => (current && current.runId === run.id ? { ...current, status: run.status } : current));
    },
  });

  const runActive = runProgress !== null && !TERMINAL_RUN_STATUSES.includes(runProgress.status);

  // `selectedNode`/`selectedEdge` are set once, at click time, so the id survives a
  // selection across renders — but the object itself must not be trusted after that: a
  // verdict change, a live investigate run's graph_delta, or any other graph refetch
  // updates `graphQuery.data` without touching these snapshots, which would otherwise
  // leave the inspector showing stale confidence/verdict even though the click that
  // changed it succeeded. Re-resolve by id against the latest fetched graph on every
  // render; fall back to the snapshot only in the brief window before that graph has
  // loaded at all.
  const liveSelectedNode =
    selectedNode && graphQuery.data
      ? (graphQuery.data.nodes.find((n) => n.id === selectedNode.id) ?? selectedNode)
      : selectedNode;
  const liveSelectedEdge =
    selectedEdge && graphQuery.data
      ? (graphQuery.data.edges.find((e) => e.id === selectedEdge.id) ?? selectedEdge)
      : selectedEdge;

  // Entity-type filtering is client-side against the already-fetched graph rather than a
  // fresh server round trip per toggle: the case's full graph is already in cache, so
  // this is instant and doesn't need a `types` query param. An edge whose endpoint got
  // filtered out is dropped too — a dangling edge pointing at a hidden node would render
  // as a phantom line to nowhere (same rule the backend's own graph projection applies).
  const visibleNodes = graphQuery.data?.nodes.filter((n) => !hiddenTypes.has(n.type)) ?? [];
  const visibleNodeIds = new Set(visibleNodes.map((n) => n.id));
  const visibleGraph: Graph | undefined = graphQuery.data && {
    ...graphQuery.data,
    nodes: visibleNodes,
    edges: graphQuery.data.edges.filter(
      (e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target),
    ),
  };

  const handleSelect = (node: GraphNode | null) => {
    setSelectedNode(node);
    if (node) setSelectedEdge(null);
    select(node?.id ?? null);
  };

  const handleSelectEdge = (edge: GraphEdge | null) => {
    setSelectedEdge(edge);
    if (edge) setSelectedNode(null);
  };

  // Manual linking: an analyst drags from one node's handle to another on the canvas.
  // React Flow just reports the two node ids — the type/confirmation step lives in the modal.
  const handleConnect = (connection: Connection) => {
    if (!connection.source || !connection.target || connection.source === connection.target) return;
    const sourceNode = graphQuery.data?.nodes.find((n) => n.id === connection.source);
    const targetNode = graphQuery.data?.nodes.find((n) => n.id === connection.target);
    if (sourceNode && targetNode) setPendingLink({ source: sourceNode, target: targetNode });
  };

  const handleExport = async (format: ExportFormat) => {
    setExportMenuOpen(false);
    setExportingFormat(format);
    setExportError(null);
    try {
      await api.exports.download(caseId, format);
    } catch (error) {
      setExportError(
        error instanceof ApiError
          ? error.message
          : "Could not generate that export. Try again.",
      );
    } finally {
      setExportingFormat(null);
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="border-b border-surface-border px-6 py-4">
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold text-slate-100">
                {caseQuery.data?.title ?? "Loading case…"}
              </h1>
              {caseQuery.data && <CaseStatusMenu caseId={caseId} status={caseQuery.data.status} />}
            </div>
            {caseQuery.data?.description && (
              <p className="mt-0.5 text-xs text-slate-500">{caseQuery.data.description}</p>
            )}
          </div>
          {statsQuery.data && (
            <div className="flex gap-4 text-xs text-slate-400">
              <span>{statsQuery.data.entity_count} entities</span>
              <span>{statsQuery.data.relationship_count} relationships</span>
              <span>{statsQuery.data.run_count} runs</span>
            </div>
          )}
        </div>

        <form
          className="mt-4 flex flex-wrap items-center gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            // Enter/submit runs the actual search — this is the action analysts expect
            // when they type a selector and hit Enter. Plain "Add" (no connectors, no
            // relationship cards) is a deliberate secondary action, not the default.
            const value = selector.trim();
            if (value && !runActive) investigate.mutate(value);
          }}
        >
          <input
            value={selector}
            onChange={(event) => setSelector(event.target.value)}
            placeholder="Search a selector — email, domain, username, IP, phone, wallet…"
            className="min-w-[320px] flex-1 rounded border border-surface-border bg-surface-raised px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            // The server infers the type from the value's shape; no type picker needed.
            aria-label="Selector"
          />
          <button
            type="submit"
            disabled={investigate.isPending || runActive || selector.trim() === ""}
            title="Runs the correlation engine against this selector using every enabled connector and draws the resulting relationship cards."
            className="rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {investigate.isPending ? "Starting…" : "Search"}
          </button>
          <button
            type="button"
            onClick={() => {
              const value = selector.trim();
              if (value) addEntity.mutate(value);
            }}
            disabled={addEntity.isPending || selector.trim() === ""}
            title="Adds this selector to the graph as a bare node without running any connectors."
            className="rounded border border-surface-border px-4 py-2 text-sm font-medium text-slate-300 hover:bg-surface-raised disabled:opacity-40"
          >
            {addEntity.isPending ? "Adding…" : "Add only"}
          </button>

          <div className="relative" ref={exportMenuRef}>
            <button
              type="button"
              onClick={() => setExportMenuOpen((open) => !open)}
              disabled={exportingFormat !== null}
              className="rounded border border-surface-border px-4 py-2 text-sm font-medium text-slate-300 hover:bg-surface-raised disabled:opacity-40"
            >
              {exportingFormat ? "Exporting…" : "Export ▾"}
            </button>
            {exportMenuOpen && (
              <div className="absolute left-0 z-10 mt-1 w-44 rounded border border-surface-border bg-surface-raised py-1 shadow-lg">
                {EXPORT_OPTIONS.map((option) => (
                  <button
                    key={option.format}
                    type="button"
                    onClick={() => void handleExport(option.format)}
                    className="block w-full px-3 py-1.5 text-left text-xs text-slate-300 hover:bg-surface"
                  >
                    {option.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setCredentialsOpen(true)}
            className="rounded border border-surface-border px-4 py-2 text-sm font-medium text-slate-300 hover:bg-surface-raised"
          >
            Credentials
          </button>

          <button
            type="button"
            onClick={() => setMonitorsOpen(true)}
            className="rounded border border-surface-border px-4 py-2 text-sm font-medium text-slate-300 hover:bg-surface-raised"
          >
            Monitors
          </button>

          <label className="ml-auto flex items-center gap-2 text-xs text-slate-400">
            Min confidence
            <input
              type="range"
              min={0}
              max={100}
              value={minConfidence * 100}
              onChange={(event) => setMinConfidence(Number(event.target.value) / 100)}
              className="w-32"
            />
            <span className="w-8 tabular-nums">{Math.round(minConfidence * 100)}%</span>
          </label>
        </form>

        {formError && <p className="mt-2 text-xs text-rose-400">{formError}</p>}
        {exportError && <p className="mt-2 text-xs text-rose-400">{exportError}</p>}

        {runProgress && (
          <div className="mt-2 flex flex-wrap items-center gap-3 rounded border border-surface-border bg-surface-raised px-3 py-2 text-xs text-slate-300">
            <span className="font-medium capitalize text-slate-100">
              {runActive ? "Investigating…" : `Run ${runProgress.status}`}
            </span>
            <span className="text-emerald-400">{runProgress.succeeded} succeeded</span>
            <span className="text-rose-400">{runProgress.failed} failed</span>
            <span className="text-slate-500">{runProgress.skipped} skipped</span>
            {runProgress.lastConnector && (
              <span className="text-slate-500">last: {runProgress.lastConnector}</span>
            )}
            {runActive ? (
              <button
                type="button"
                onClick={() => cancelRun.mutate(runProgress.runId)}
                disabled={cancelRun.isPending}
                className="ml-auto rounded border border-rose-800 px-2 py-0.5 text-rose-400 hover:bg-rose-900/30 disabled:opacity-40"
              >
                Cancel
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setRunProgress(null)}
                className="ml-auto text-slate-500 hover:text-slate-300"
              >
                Dismiss
              </button>
            )}
          </div>
        )}

        {graphQuery.data?.truncated && (
          // Never let a clipped graph masquerade as the whole picture.
          <p className="mt-2 text-xs text-amber-400">
            Showing a partial graph — the result exceeded the display limit. Raise the
            confidence filter or narrow by entity type.
          </p>
        )}

        {statsQuery.data && Object.keys(statsQuery.data.entities_by_type).length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {Object.entries(statsQuery.data.entities_by_type).map(([type, count]) => {
              const hidden = hiddenTypes.has(type as GraphNode["type"]);
              return (
                <button
                  key={type}
                  type="button"
                  onClick={() => toggleType(type as GraphNode["type"])}
                  title={hidden ? `Show ${type} nodes` : `Hide ${type} nodes`}
                  className="rounded-full px-2 py-0.5 text-[10px] font-medium transition-opacity"
                  style={{
                    backgroundColor: `${entityColor(type)}22`,
                    color: entityColor(type),
                    opacity: hidden ? 0.35 : 1,
                    textDecoration: hidden ? "line-through" : "none",
                  }}
                >
                  {type} · {count}
                </button>
              );
            })}
          </div>
        )}
      </header>

      <div className="flex min-h-0 flex-1">
        <div className="min-w-0 flex-1">
          {graphQuery.isLoading && (
            <div className="flex h-full items-center justify-center text-sm text-slate-500">
              Loading graph…
            </div>
          )}
          {graphQuery.error && (
            <div className="flex h-full items-center justify-center text-sm text-rose-400">
              Could not load the graph.
            </div>
          )}
          {visibleGraph && (
            <GraphCanvas
              graph={visibleGraph}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={liveSelectedEdge?.id ?? null}
              onSelect={handleSelect}
              onSelectEdge={handleSelectEdge}
              onConnect={handleConnect}
            />
          )}
        </div>
        <NodeInspector
          caseId={caseId}
          node={liveSelectedNode}
          edge={liveSelectedEdge}
          onClose={() => {
            handleSelect(null);
            handleSelectEdge(null);
          }}
        />
      </div>

      {credentialsOpen && caseQuery.data && (
        <CredentialsModal
          workspaceId={caseQuery.data.workspace_id}
          onClose={() => setCredentialsOpen(false)}
        />
      )}

      {monitorsOpen && (
        <MonitorsModal
          caseId={caseId}
          nodes={graphQuery.data?.nodes ?? []}
          initialEntityId={selectedNodeId}
          onClose={() => setMonitorsOpen(false)}
        />
      )}

      {pendingLink && (
        <LinkEntitiesModal
          caseId={caseId}
          source={pendingLink.source}
          target={pendingLink.target}
          onClose={() => setPendingLink(null)}
        />
      )}
    </div>
  );
}
