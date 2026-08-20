/**
 * Credential management modal.
 *
 * Minimal, self-built modal (no dialog library exists in this app yet) for configuring API
 * keys on the four key-gated connectors (shodan, virustotal, hunter, hibp). Keyless
 * connectors never show up here — only entries with `requires_key: true`.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, api } from "../lib/api";

interface Props {
  workspaceId: string;
  onClose: () => void;
}

export function CredentialsModal({ workspaceId, onClose }: Props) {
  const connectorsQuery = useQuery({ queryKey: ["connectors"], queryFn: () => api.connectors.list() });
  const keyGated = connectorsQuery.data?.filter((c) => c.requires_key) ?? [];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={onClose}
    >
      <div
        className="max-h-[80vh] w-full max-w-lg overflow-y-auto rounded border border-surface-border bg-surface shadow-xl"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 flex items-center justify-between border-b border-surface-border bg-surface px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-100">Connector credentials</h2>
          <button
            onClick={onClose}
            className="rounded px-2 py-1 text-xs text-slate-400 hover:bg-surface-raised"
            aria-label="Close"
          >
            ✕
          </button>
        </header>

        <div className="divide-y divide-surface-border">
          {connectorsQuery.isLoading && (
            <p className="p-4 text-xs text-slate-500">Loading connectors…</p>
          )}
          {connectorsQuery.error && (
            <p className="p-4 text-xs text-rose-400">Could not load connectors.</p>
          )}
          {connectorsQuery.data && keyGated.length === 0 && (
            <p className="p-4 text-xs text-slate-500">No connectors require an API key.</p>
          )}
          {keyGated.map((connector) => (
            <CredentialRow
              key={connector.id}
              workspaceId={workspaceId}
              sourceId={connector.id}
              name={connector.name}
              configured={connector.key_configured}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

function CredentialRow({
  workspaceId,
  sourceId,
  name,
  configured,
}: {
  workspaceId: string;
  sourceId: string;
  name: string;
  configured: boolean;
}) {
  const queryClient = useQueryClient();
  const [apiKey, setApiKey] = useState("");
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const invalidateConnectors = () => queryClient.invalidateQueries({ queryKey: ["connectors"] });

  const setCredential = useMutation({
    mutationFn: (key: string) => api.credentials.set(workspaceId, sourceId, key),
    onSuccess: () => {
      setApiKey("");
      setEditing(false);
      setError(null);
      void invalidateConnectors();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not save the key.");
    },
  });

  const removeCredential = useMutation({
    mutationFn: () => api.credentials.remove(workspaceId, sourceId),
    onSuccess: () => {
      setError(null);
      void invalidateConnectors();
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not remove the key.");
    },
  });

  return (
    <div className="p-4">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="text-sm text-slate-100">{name}</p>
          <p className="text-[11px] text-slate-500">{sourceId}</p>
        </div>
        <span
          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            configured ? "bg-emerald-600/15 text-emerald-400" : "bg-slate-700/40 text-slate-400"
          }`}
        >
          {configured ? "Configured" : "Not configured"}
        </span>
      </div>

      {!editing ? (
        <div className="mt-2 flex gap-2">
          <button
            type="button"
            onClick={() => setEditing(true)}
            className="rounded border border-sky-600 px-2 py-1 text-xs text-sky-400 hover:bg-sky-600/10"
          >
            {configured ? "Replace key" : "Add key"}
          </button>
          {configured && (
            <button
              type="button"
              onClick={() => removeCredential.mutate()}
              disabled={removeCredential.isPending}
              className="rounded border border-rose-800 px-2 py-1 text-xs text-rose-400 hover:bg-rose-900/30 disabled:opacity-40"
            >
              {removeCredential.isPending ? "Removing…" : "Remove"}
            </button>
          )}
        </div>
      ) : (
        <form
          className="mt-2 flex gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const value = apiKey.trim();
            if (value) setCredential.mutate(value);
          }}
        >
          <input
            type="password"
            value={apiKey}
            onChange={(event) => setApiKey(event.target.value)}
            placeholder="API key"
            autoComplete="off"
            className="min-w-0 flex-1 rounded border border-surface-border bg-surface-raised px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={setCredential.isPending || apiKey.trim() === ""}
            className="rounded bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
          >
            {setCredential.isPending ? "Saving…" : "Save"}
          </button>
          <button
            type="button"
            onClick={() => {
              setEditing(false);
              setApiKey("");
            }}
            className="rounded px-2 py-1 text-xs text-slate-500 hover:text-slate-300"
          >
            Cancel
          </button>
        </form>
      )}

      {error && <p className="mt-1 text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}
