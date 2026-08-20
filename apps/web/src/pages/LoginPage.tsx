/** Login / registration. Not reachable in the local profile, which has no login step. */

import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAuth } from "../lib/store";

export function LoginPage() {
  const login = useAuth((state) => state.login);
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const mfaInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (mfaRequired) mfaInputRef.current?.focus();
  }, [mfaRequired]);

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "register" && !mfaRequired) {
        await api.auth.register(email, password, displayName || email.split("@")[0]!);
      }
      await login(email, password, mfaRequired ? mfaCode : undefined);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Authentication failed";
      if (message.toLowerCase().includes("mfa")) {
        // Distinct from a generic credential error: reveal the second-factor input instead
        // of a hard failure. A wrong code re-enters this branch too, so the analyst can
        // just retry in place.
        setMfaRequired(true);
        setError(mfaCode ? "Invalid code. Try again." : null);
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-surface px-4">
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-sm rounded-lg border border-surface-border bg-surface-raised p-6"
      >
        <h1 className="text-lg font-semibold text-slate-100">OSINT Victoria</h1>
        <p className="mt-1 text-xs text-slate-500">
          {mode === "login" ? "Sign in to your workspace." : "Create an account."}
        </p>

        <label className="mt-5 block text-xs text-slate-400">
          Email
          <input
            type="email"
            required
            disabled={mfaRequired}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="email"
            className="mt-1 w-full rounded border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none disabled:opacity-50"
          />
        </label>

        {mode === "register" && !mfaRequired && (
          <label className="mt-3 block text-xs text-slate-400">
            Display name
            <input
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
              className="mt-1 w-full rounded border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </label>
        )}

        <label className="mt-3 block text-xs text-slate-400">
          Password
          <input
            type="password"
            required
            disabled={mfaRequired}
            // Matches the server policy: length over composition rules.
            minLength={mode === "register" ? 12 : undefined}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete={mode === "login" ? "current-password" : "new-password"}
            className="mt-1 w-full rounded border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none disabled:opacity-50"
          />
          {mode === "register" && (
            <span className="mt-1 block text-[10px] text-slate-600">
              At least 12 characters. A passphrase is stronger than a short complex password.
            </span>
          )}
        </label>

        {mfaRequired && (
          <label className="mt-3 block text-xs text-slate-400">
            6-digit code
            <input
              ref={mfaInputRef}
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              required
              value={mfaCode}
              onChange={(event) => setMfaCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
              placeholder="123456"
              className="mt-1 w-full rounded border border-surface-border bg-surface px-3 py-2 text-sm tracking-widest text-slate-100 placeholder:tracking-normal placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
            <span className="mt-1 block text-[10px] text-slate-600">
              Enter the code from your authenticator app.
            </span>
          </label>
        )}

        {error && <p className="mt-3 text-xs text-rose-400">{error}</p>}

        <button
          type="submit"
          disabled={busy}
          className="mt-5 w-full rounded bg-sky-600 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40"
        >
          {busy ? "Working…" : mfaRequired ? "Verify" : mode === "login" ? "Sign in" : "Create account"}
        </button>

        {!mfaRequired && (
          <button
            type="button"
            onClick={() => setMode(mode === "login" ? "register" : "login")}
            className="mt-3 w-full text-center text-xs text-slate-500 hover:text-slate-300"
          >
            {mode === "login" ? "Need an account? Register" : "Already have an account? Sign in"}
          </button>
        )}
        {mfaRequired && (
          <button
            type="button"
            onClick={() => {
              setMfaRequired(false);
              setMfaCode("");
              setError(null);
            }}
            className="mt-3 w-full text-center text-xs text-slate-500 hover:text-slate-300"
          >
            Back
          </button>
        )}
      </form>
    </div>
  );
}
