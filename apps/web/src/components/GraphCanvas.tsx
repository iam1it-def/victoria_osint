/**
 * Relationship graph canvas (React Flow).
 *
 * Why React Flow over Cytoscape/sigma for the MVP: our graphs are in the 10²–10⁴ node
 * range and the interaction model matters more than raw rendering throughput — custom
 * React nodes, inspectors, and inline controls are native here. sigma.js (WebGL) is the
 * upgrade path if a case ever exceeds ~10k visible nodes; the layout/adapter split below
 * is what keeps that swap contained.
 *
 * Visual encoding is deliberate and consistent:
 *   colour     → entity type      (same hue everywhere in the app)
 *   ring       → seed node        (what the analyst asserted vs. what we found)
 *   edge width → confidence       (thin lines are weak claims, and must look weak)
 *   dashes     → unconfirmed edge (below the "corroborated" threshold)
 */

import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Connection,
  type Edge,
  type EdgeMouseHandler,
  type Node,
  type NodeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import dagre from "dagre";
import { useMemo } from "react";
import type { Graph, GraphEdge, GraphNode } from "../lib/types";
import { EntityNode, type EntityNodeData } from "./EntityNode";

const nodeTypes = { entity: EntityNode };

const NODE_WIDTH = 190;
const NODE_HEIGHT = 56;
/** Below this, an edge is drawn dashed: it is a lead, not a corroborated finding. */
const CORROBORATED_THRESHOLD = 0.7;

interface Props {
  graph: Graph;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelect: (node: GraphNode | null) => void;
  onSelectEdge: (edge: GraphEdge | null) => void;
  /** Fired when an analyst drags a connection between two nodes by hand — the caller
   * decides the relationship type and actually creates it. */
  onConnect?: (connection: Connection) => void;
}

interface EdgeData extends Record<string, unknown> {
  edge: GraphEdge;
}

/**
 * Dagre layered layout.
 *
 * Investigations read outward from a seed, so a layered layout communicates provenance
 * depth better than a force simulation, and — unlike force — it is deterministic: the same
 * case renders identically for every analyst, which matters when people screenshot a graph
 * into a report and discuss it.
 */
function layout(graph: Graph): { nodes: Node[]; edges: Edge[] } {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: "LR", nodesep: 40, ranksep: 110, marginx: 40, marginy: 40 });

  for (const node of graph.nodes) {
    g.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  }
  for (const edge of graph.edges) {
    // Dagre throws on an edge referencing an unknown node; server-side filtering can clip
    // one endpoint, so guard rather than trust.
    if (g.hasNode(edge.source) && g.hasNode(edge.target)) {
      g.setEdge(edge.source, edge.target);
    }
  }
  dagre.layout(g);

  const nodes: Node[] = graph.nodes.map((node) => {
    const positioned = g.node(node.id);
    return {
      id: node.id,
      type: "entity",
      position: {
        x: (positioned?.x ?? 0) - NODE_WIDTH / 2,
        y: (positioned?.y ?? 0) - NODE_HEIGHT / 2,
      },
      data: { entity: node } satisfies EntityNodeData,
    };
  });

  const edges: Edge[] = graph.edges.map((edge) => {
    const weak = edge.confidence < CORROBORATED_THRESHOLD;
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.type.replace(/_/g, " "),
      animated: false,
      data: { edge } satisfies EdgeData,
      style: {
        // 1px at zero confidence up to 4px at certainty — weak claims must look weak.
        strokeWidth: 1 + edge.confidence * 3,
        stroke:
          edge.verdict === "confirmed"
            ? "#38bdf8"
            : edge.verdict === "rejected"
              ? "#475569"
              : "#64748b",
        strokeDasharray: weak ? "4 3" : undefined,
        opacity: edge.verdict === "rejected" ? 0.35 : 1,
      },
      labelStyle: { fill: "#94a3b8", fontSize: 10 },
      labelBgStyle: { fill: "#0b0f17", fillOpacity: 0.85 },
    };
  });

  return { nodes, edges };
}

export function GraphCanvas({
  graph,
  selectedNodeId,
  selectedEdgeId,
  onSelect,
  onSelectEdge,
  onConnect,
}: Props) {
  // Layout is O(V+E) and runs on every graph change; memoising on the payload identity
  // keeps panning and selection from re-running it.
  const { nodes, edges } = useMemo(() => layout(graph), [graph]);

  const styledNodes = useMemo(
    () => nodes.map((n) => ({ ...n, selected: n.id === selectedNodeId })),
    [nodes, selectedNodeId],
  );

  const styledEdges = useMemo(
    () =>
      edges.map((e) => ({
        ...e,
        selected: e.id === selectedEdgeId,
        style: {
          ...e.style,
          stroke: e.id === selectedEdgeId ? "#f0f9ff" : e.style?.stroke,
        },
      })),
    [edges, selectedEdgeId],
  );

  const handleNodeClick: NodeMouseHandler = (_event, node) => {
    onSelect((node.data as EntityNodeData).entity);
    onSelectEdge(null);
  };

  const handleEdgeClick: EdgeMouseHandler = (_event, edge) => {
    onSelectEdge((edge.data as EdgeData).edge);
    onSelect(null);
  };

  const handlePaneClick = () => {
    onSelect(null);
    onSelectEdge(null);
  };

  if (graph.nodes.length === 0) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 text-slate-500">
        <p className="text-sm">No entities in this case yet.</p>
        <p className="text-xs">Add a selector — an email, domain, username or IP — to begin.</p>
      </div>
    );
  }

  return (
    <ReactFlow
      nodes={styledNodes}
      edges={styledEdges}
      nodeTypes={nodeTypes}
      onNodeClick={handleNodeClick}
      onEdgeClick={handleEdgeClick}
      onPaneClick={handlePaneClick}
      onConnect={onConnect}
      fitView
      minZoom={0.1}
      maxZoom={2}
      proOptions={{ hideAttribution: false }}
    >
      <Background color="#1f2937" gap={24} />
      <Controls className="!bg-surface-raised !border-surface-border" />
      <MiniMap
        pannable
        zoomable
        className="!bg-surface-raised"
        nodeColor={(n) => entityColor((n.data as EntityNodeData).entity.type)}
      />
    </ReactFlow>
  );
}

/** Single source of truth for entity colour, shared with chips and filters. */
export function entityColor(type: string): string {
  const palette: Record<string, string> = {
    email: "#38bdf8",
    domain: "#a78bfa",
    subdomain: "#8b5cf6",
    ip: "#34d399",
    username: "#fbbf24",
    phone: "#fb923c",
    person: "#f472b6",
    organization: "#f87171",
    wallet: "#2dd4bf",
  };
  return palette[type] ?? "#94a3b8";
}
