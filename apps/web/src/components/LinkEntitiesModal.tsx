/**
 * Confirms a hand-drawn edge from the graph canvas (drag from one node's handle to
 * another) — the analyst picks what kind of relationship it is before it's created.
 */

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import { RELATIONSHIP_TYPES } from "../lib/types";
import type { GraphNode } from "../lib/types";

interface Props {
  caseId: string;
  source: GraphNode;
  target: GraphNode;
  onClose: () => void;
}

export function LinkEntitiesModal({ caseId, source, target, onClose }: Props) {
  const queryClient = useQueryClient();
  const [type, setType] = useState<string>("related_to");

  const createLink = useMutation({
    mutationFn: () =>
      api.cases.createRelationship(caseId, {
        sourceEntityId: source.id,
        targetEntityId: target.id,
        type,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["case-stats", caseId] });
      onClose();
    },
  });

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div className="w-full max-w-sm rounded border border-surface-border bg-surface p-4">
        <h2 className="text-sm font-semibold text-slate-100">Link entities</h2>
        <p className="mt-1 break-all text-xs text-slate-400">
          <span className="text-slate-200">{source.value}</span> →{" "}
          <span className="text-slate-200">{target.value}</span>
        </p>

        <label className="mt-4 block text-xs text-slate-400">
          Relationship type
          <select
            value={type}
            onChange={(event) => setType(event.target.value)}
            className="mt-1 w-full rounded border border-surface-border bg-surface-raised px-2 py-1.5 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
          >
            {RELATIONSHIP_TYPES.map((value) => (
              <option key={value} value={value}>
                {value.replace(/_/g, " ")}
              </option>
            ))}
          </select>
        </label>

        <p className="mt-2 text-[11px] text-slate-500">
          Recorded as an analyst assertion — full confidence, no upstream source, same as a
          manually-added entity.
        </p>

        {createLink.isError && (
          <p className="mt-2 text-[11px] text-rose-400">
            {createLink.error instanceof ApiError
              ? createLink.error.message
              : "Could not create that link."}
          </p>
        )}

        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-surface-border px-3 py-1.5 text-xs text-slate-300 hover:bg-surface-raised"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => createLink.mutate()}
            disabled={createLink.isPending}
            className="rounded bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {createLink.isPending ? "Linking…" : "Create link"}
          </button>
        </div>
      </div>
    </div>
  );
}
