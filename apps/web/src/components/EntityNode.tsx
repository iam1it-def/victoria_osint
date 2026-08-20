/** Custom graph node. Every visual property encodes a fact about the entity. */

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { entityColor } from "./GraphCanvas";
import type { GraphNode } from "../lib/types";

export interface EntityNodeData extends Record<string, unknown> {
  entity: GraphNode;
}

export function EntityNode({ data, selected }: NodeProps) {
  const { entity } = data as EntityNodeData;
  const color = entityColor(entity.type);

  return (
    <div
      className={`min-w-[170px] rounded-md border bg-surface-raised px-3 py-2 shadow-lg transition
        ${selected ? "ring-2 ring-sky-400" : ""}`}
      style={{ borderColor: color, borderLeftWidth: 4 }}
      // Screen-reader and hover text: the value is often truncated visually.
      title={`${entity.type}: ${entity.value}`}
    >
      <Handle type="target" position={Position.Left} className="!bg-slate-600" />
      <div className="flex items-center gap-2">
        <span
          className="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide"
          style={{ backgroundColor: `${color}22`, color }}
        >
          {entity.type}
        </span>
        {entity.is_seed && (
          // Distinguishing analyst-asserted roots from machine-discovered nodes is
          // essential: a seed is an input, not a finding.
          <span className="shrink-0 text-[10px] font-medium text-sky-300" title="Analyst-provided seed">
            SEED
          </span>
        )}
      </div>
      <div className="mt-1 max-w-[220px] truncate text-sm text-slate-100">{entity.label}</div>
      <div className="mt-1 flex items-center gap-2 text-[10px] text-slate-400">
        <ConfidenceBar value={entity.confidence} />
        <span>{Math.round(entity.confidence * 100)}%</span>
        {entity.degree > 0 && <span title="Connections">· {entity.degree}</span>}
      </div>
      <Handle type="source" position={Position.Right} className="!bg-slate-600" />
    </div>
  );
}

function ConfidenceBar({ value }: { value: number }) {
  // Red → amber → green. Colour alone never carries the meaning; the numeric percentage
  // sits beside it, which also keeps this readable for colour-blind analysts.
  const hue = Math.round(value * 120);
  return (
    <span className="h-1 w-12 overflow-hidden rounded bg-slate-700">
      <span
        className="block h-full rounded"
        style={{ width: `${Math.max(value, 0.02) * 100}%`, backgroundColor: `hsl(${hue} 70% 50%)` }}
      />
    </span>
  );
}
