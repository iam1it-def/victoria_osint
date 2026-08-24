/**
 * Case status control — a click-to-open badge, not a hidden gesture. Changing status was
 * previously only reachable via a raw PATCH call with no UI at all; this is the fix.
 */

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import type { CaseStatus } from "../lib/types";

const STATUS_META: Record<CaseStatus, { label: string; color: string; hint: string }> = {
  open: { label: "Open", color: "#38bdf8", hint: "Active investigation" },
  closed: { label: "Closed", color: "#94a3b8", hint: "Finished — kept for reference" },
  archived: { label: "Archived", color: "#64748b", hint: "Put aside, out of the way" },
};

const STATUS_ORDER: CaseStatus[] = ["open", "closed", "archived"];

interface Props {
  caseId: string;
  status: CaseStatus;
  /** Compact renders as a small pill for list rows; the full form is used in the case header. */
  size?: "compact" | "full";
}

export function CaseStatusMenu({ caseId, status, size = "full" }: Props) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return undefined;
    const handleClickOutside = (event: MouseEvent) => {
      if (ref.current && !ref.current.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [open]);

  const setStatus = useMutation({
    mutationFn: (next: CaseStatus) => api.cases.setStatus(caseId, next),
    onSuccess: () => {
      setOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["case", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
    },
  });

  const meta = STATUS_META[status];
  const pad = size === "compact" ? "px-2 py-0.5 text-[10px]" : "px-2.5 py-1 text-xs";

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={(event) => {
          event.preventDefault(); // list rows sit inside a <Link>; a click must not navigate
          event.stopPropagation();
          setOpen((v) => !v);
        }}
        title="Change case status"
        className={`rounded-full font-medium uppercase tracking-wide transition hover:opacity-80 ${pad}`}
        style={{ backgroundColor: `${meta.color}22`, color: meta.color }}
      >
        {meta.label} ▾
      </button>
      {open && (
        <div
          onClick={(event) => event.stopPropagation()}
          className="absolute left-0 z-20 mt-1 w-56 rounded border border-surface-border bg-surface-raised py-1 shadow-lg"
        >
          {STATUS_ORDER.map((value) => {
            const option = STATUS_META[value];
            return (
              <button
                key={value}
                type="button"
                onClick={() => setStatus.mutate(value)}
                disabled={setStatus.isPending || value === status}
                className={`flex w-full flex-col items-start px-3 py-1.5 text-left text-xs hover:bg-surface disabled:cursor-default disabled:opacity-50 ${
                  value === status ? "bg-surface" : ""
                }`}
              >
                <span style={{ color: option.color }} className="font-medium">
                  {option.label}
                  {value === status ? " (current)" : ""}
                </span>
                <span className="text-[10px] text-slate-500">{option.hint}</span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
