/** Case list and creation. */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { CaseStatusMenu } from "../components/CaseStatusMenu";
import { api } from "../lib/api";

export function CasesPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");

  const casesQuery = useQuery({ queryKey: ["cases"], queryFn: api.cases.list });

  const createCase = useMutation({
    mutationFn: (value: string) => api.cases.create(value),
    onSuccess: (created) => {
      setTitle("");
      void queryClient.invalidateQueries({ queryKey: ["cases"] });
      // Straight into the new case — the next action is always "start investigating".
      navigate(`/cases/${created.id}`);
    },
  });

  const deleteCase = useMutation({
    mutationFn: (id: string) => api.cases.remove(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["cases"] }),
  });

  return (
    <div className="mx-auto max-w-4xl px-6 py-8">
      <h1 className="text-xl font-semibold text-slate-100">Cases</h1>
      <p className="mt-1 text-sm text-slate-500">
        Every investigation lives in a case: its graph, evidence, notes and audit trail.
      </p>

      <form
        className="mt-6 flex gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const value = title.trim();
          if (value) createCase.mutate(value);
        }}
      >
        <input
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          placeholder="New case title"
          className="flex-1 rounded border border-surface-border bg-surface-raised px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
          aria-label="New case title"
        />
        <button
          type="submit"
          disabled={createCase.isPending || title.trim() === ""}
          className="rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          Create case
        </button>
      </form>

      <div className="mt-8 space-y-2">
        {casesQuery.isLoading && <p className="text-sm text-slate-500">Loading…</p>}
        {casesQuery.data?.length === 0 && (
          <p className="text-sm text-slate-500">No cases yet. Create one above to begin.</p>
        )}
        {casesQuery.data?.map((item) => (
          <div
            key={item.id}
            className="group flex items-center gap-2 rounded border border-surface-border bg-surface-raised px-4 py-3 transition hover:border-sky-600"
          >
            <Link to={`/cases/${item.id}`} className="min-w-0 flex-1">
              <div className="flex items-baseline justify-between gap-4">
                <span className="font-medium text-slate-100">{item.title}</span>
                <span className="text-xs text-slate-500">
                  {new Date(item.updated_at).toLocaleDateString()}
                </span>
              </div>
              <div className="mt-1 text-xs text-slate-500">priority {item.priority}</div>
            </Link>
            <CaseStatusMenu caseId={item.id} status={item.status} size="compact" />
            <button
              type="button"
              onClick={() => {
                if (
                  window.confirm(
                    `Permanently delete "${item.title}"? This removes its entire graph, evidence and history. This cannot be undone.`,
                  )
                ) {
                  deleteCase.mutate(item.id);
                }
              }}
              disabled={deleteCase.isPending && deleteCase.variables === item.id}
              title="Delete case"
              aria-label={`Delete case "${item.title}"`}
              className="shrink-0 rounded px-2 py-1 text-xs text-slate-500 opacity-0 transition hover:bg-rose-900/30 hover:text-rose-400 group-hover:opacity-100 disabled:opacity-40"
            >
              {deleteCase.isPending && deleteCase.variables === item.id ? "…" : "Delete"}
            </button>
          </div>
        ))}
        {deleteCase.isError && (
          <p className="text-xs text-rose-400">Could not delete that case. Try again.</p>
        )}
      </div>
    </div>
  );
}
