/**
 * MFA (TOTP) management modal.
 *
 * Minimal, self-built modal (same pattern as CredentialsModal — no dialog library exists in
 * this app). No QR-rendering library exists in this project either, and this app avoids
 * adding new dependencies unless clearly warranted; a single enrollment screen doesn't
 * justify one, so the provisioning URI and raw secret are shown as text for manual entry
 * into any authenticator app — a legitimate fallback UX real security tools use.
 */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ApiError, api } from "../lib/api";
import { useAuth } from "../lib/store";
import type { User } from "../lib/types";

interface Props {
  onClose: () => void;
}

export function SecurityModal({ onClose }: Props) {
  const user = useAuth((state) => state.user);
  const setUser = useAuth((state) => state.setUser);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={onClose}
    >
      <div
        className="max-h-[80vh] w-full max-w-md overflow-y-auto rounded border border-surface-border bg-surface shadow-xl"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="sticky top-0 flex items-center justify-between border-b border-surface-border bg-surface px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-100">Two-factor authentication</h2>
          <button
            onClick={onClose}
            className="rounded px-2 py-1 text-xs text-slate-400 hover:bg-surface-raised"
            aria-label="Close"
          >
            ✕
          </button>
        </header>

        <div className="p-4">
          {!user ? (
            <p className="text-xs text-slate-500">Loading account…</p>
          ) : user.mfa_enabled ? (
            <DisableFlow onDisabled={(updated) => setUser(updated)} />
          ) : (
            <EnrollFlow onEnrolled={(updated) => setUser(updated)} />
          )}
        </div>

        <div className="border-t border-surface-border p-4">
          <AuthKillSwitch />
        </div>
      </div>
    </div>
  );
}

/**
 * Dev/QA-only toggle for `deps.get_current_user`'s auth bypass (see PLAN.md). Lets someone
 * testing the app skip login entirely without redeploying — every request is then attributed
 * to a fixed superuser test account. Gated server-side (superuser-or-local-profile); this
 * control simply reflects and flips that server state.
 */
function AuthKillSwitch() {
  const queryClient = useQueryClient();
  const [error, setError] = useState<string | null>(null);

  const policy = useQuery({
    queryKey: ["system", "auth-policy"],
    queryFn: () => api.system.authPolicy(),
  });

  const toggle = useMutation({
    mutationFn: (enabled: boolean) => api.system.setAuthPolicy(enabled),
    onSuccess: (data) => {
      setError(null);
      queryClient.setQueryData(["system", "auth-policy"], data);
    },
    onError: (err: unknown) => {
      setError(
        err instanceof ApiError
          ? err.message
          : "Could not change the auth policy — requires superuser.",
      );
    },
  });

  const authEnabled = policy.data?.auth_enabled ?? true;

  return (
    <div>
      <p className="text-[10px] uppercase tracking-wide text-slate-500">Testing only</p>
      <div className="mt-2 flex items-center justify-between gap-3">
        <div>
          <p className="text-xs text-slate-300">Require login to use the app</p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            Turn off to exercise the app without a login flow — every request is attributed to a
            fixed test account instead. Never leave this off outside a test environment.
          </p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={authEnabled}
          disabled={policy.isLoading || toggle.isPending}
          onClick={() => toggle.mutate(!authEnabled)}
          className={`relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-40 ${
            authEnabled ? "bg-emerald-600" : "bg-rose-600"
          }`}
        >
          <span
            className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-transform ${
              authEnabled ? "translate-x-0.5" : "translate-x-4"
            }`}
          />
        </button>
      </div>
      {error && <p className="mt-2 text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}

function EnrollFlow({ onEnrolled }: { onEnrolled: (user: User) => void }) {
  const [step, setStep] = useState<"start" | "confirm">("start");
  const [secret, setSecret] = useState<string | null>(null);
  const [provisioningUri, setProvisioningUri] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  const enroll = useMutation({
    mutationFn: () => api.auth.mfa.enroll(),
    onSuccess: (data) => {
      setSecret(data.secret);
      setProvisioningUri(data.provisioning_uri);
      setStep("confirm");
      setError(null);
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Could not start enrollment.");
    },
  });

  const confirm = useMutation({
    mutationFn: (value: string) => api.auth.mfa.confirm(value),
    onSuccess: (updated) => {
      setError(null);
      onEnrolled(updated);
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Invalid or expired code.");
    },
  });

  if (step === "start") {
    return (
      <div>
        <p className="text-xs text-slate-400">
          Two-factor authentication is currently <span className="text-slate-200">disabled</span>{" "}
          on your account. Enrolling requires an authenticator app (Google Authenticator, Authy,
          1Password, etc.).
        </p>
        <button
          type="button"
          onClick={() => enroll.mutate()}
          disabled={enroll.isPending}
          className="mt-4 rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          {enroll.isPending ? "Starting…" : "Enroll"}
        </button>
        {error && <p className="mt-2 text-[11px] text-rose-400">{error}</p>}
      </div>
    );
  }

  return (
    <div>
      <p className="text-xs text-slate-400">
        Add this account to your authenticator app, then enter the 6-digit code it generates to
        confirm.
      </p>

      <div className="mt-3 rounded border border-surface-border bg-surface-raised p-3">
        <p className="text-[10px] uppercase tracking-wide text-slate-500">Secret (manual entry)</p>
        <p className="mt-1 break-all font-mono text-xs text-slate-200">{secret}</p>
        <p className="mt-3 text-[10px] uppercase tracking-wide text-slate-500">
          Provisioning URI
        </p>
        <p className="mt-1 break-all font-mono text-[11px] text-slate-400">{provisioningUri}</p>
      </div>

      <form
        className="mt-3 flex gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const value = code.trim();
          if (value) confirm.mutate(value);
        }}
      >
        <input
          type="text"
          inputMode="numeric"
          pattern="[0-9]{6}"
          maxLength={6}
          autoComplete="one-time-code"
          value={code}
          onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
          placeholder="123456"
          className="min-w-0 flex-1 rounded border border-surface-border bg-surface px-2 py-1.5 text-sm tracking-widest text-slate-100 placeholder:tracking-normal placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={confirm.isPending || code.trim().length !== 6}
          className="rounded bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          {confirm.isPending ? "Confirming…" : "Confirm"}
        </button>
      </form>
      {error && <p className="mt-2 text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}

function DisableFlow({ onDisabled }: { onDisabled: (user: User) => void }) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);

  const disable = useMutation({
    mutationFn: (value: string) => api.auth.mfa.disable(value),
    onSuccess: (updated) => {
      setError(null);
      onDisabled(updated);
    },
    onError: (err: unknown) => {
      setError(err instanceof ApiError ? err.message : "Invalid code — could not disable.");
    },
  });

  return (
    <div>
      <p className="text-xs text-slate-400">
        Two-factor authentication is currently{" "}
        <span className="text-emerald-400">enabled</span> on your account. Disabling it requires
        proving current possession of your authenticator — enter a fresh 6-digit code.
      </p>
      <form
        className="mt-3 flex gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const value = code.trim();
          if (value) disable.mutate(value);
        }}
      >
        <input
          type="text"
          inputMode="numeric"
          pattern="[0-9]{6}"
          maxLength={6}
          autoComplete="one-time-code"
          value={code}
          onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
          placeholder="123456"
          className="min-w-0 flex-1 rounded border border-surface-border bg-surface px-2 py-1.5 text-sm tracking-widest text-slate-100 placeholder:tracking-normal placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={disable.isPending || code.trim().length !== 6}
          className="rounded border border-rose-800 px-3 py-1.5 text-xs font-medium text-rose-400 hover:bg-rose-900/30 disabled:opacity-40"
        >
          {disable.isPending ? "Disabling…" : "Disable"}
        </button>
      </form>
      {error && <p className="mt-2 text-[11px] text-rose-400">{error}</p>}
    </div>
  );
}
