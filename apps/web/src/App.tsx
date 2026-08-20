/** Application shell and routing. */

import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  BrowserRouter,
  Link,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { SecurityModal } from "./components/SecurityModal";
import { api } from "./lib/api";
import { useAuth } from "./lib/store";
import { CasePage } from "./pages/CasePage";
import { CasesPage } from "./pages/CasesPage";
import { LoginPage } from "./pages/LoginPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Investigation data is append-mostly and runs push updates over WebSocket
      // (Phase 1), so aggressive background refetching would just add noise and egress.
      staleTime: 30_000,
      refetchOnWindowFocus: false,
      retry: (failureCount, error) =>
        // Never retry auth/permission failures — the client handles refresh itself.
        !(error instanceof Error && /^(401|403|404)/.test(error.message)) && failureCount < 2,
    },
  },
});

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthGate>
          <AppShell>
            <Routes>
              <Route path="/" element={<Navigate to="/cases" replace />} />
              <Route path="/cases" element={<CasesPage />} />
              <Route path="/cases/:caseId" element={<CasePage />} />
              <Route path="*" element={<NotFound />} />
            </Routes>
          </AppShell>
        </AuthGate>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

/**
 * Restores the session on first paint. In the local/offline profile `/auth/me` succeeds
 * without a token (the loopback API attributes requests to the implicit desktop user),
 * so the login screen never appears there.
 */
function AuthGate({ children }: { children: React.ReactNode }) {
  const { status, restore } = useAuth();

  useEffect(() => {
    if (status === "unknown") void restore();
  }, [status, restore]);

  if (status === "unknown") {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-500">
        Starting OSINT Victoria…
      </div>
    );
  }
  if (status === "anonymous") return <LoginPage />;
  return <>{children}</>;
}

function AppShell({ children }: { children: React.ReactNode }) {
  const user = useAuth((state) => state.user);
  const logout = useAuth((state) => state.logout);
  const { pathname } = useLocation();
  const [securityOpen, setSecurityOpen] = useState(false);

  return (
    <div className="flex h-screen flex-col bg-surface text-slate-200">
      <AuthDisabledBanner />
      <div className="flex min-h-0 flex-1">
      <nav className="flex w-56 shrink-0 flex-col border-r border-surface-border bg-surface-raised">
        <div className="border-b border-surface-border px-4 py-4">
          <span className="text-sm font-semibold text-slate-100">OSINT Victoria</span>
          <span className="mt-0.5 block text-[10px] uppercase tracking-wider text-slate-600">
            v0.1
          </span>
        </div>
        <div className="flex-1 p-2">
          <NavLink to="/cases" active={pathname.startsWith("/cases")}>
            Cases
          </NavLink>
        </div>
        <div className="border-t border-surface-border p-3 text-xs">
          <p className="truncate text-slate-400" title={user?.email}>
            {user?.display_name ?? "Analyst"}
          </p>
          <div className="mt-2 flex items-center gap-3">
            <button
              onClick={() => setSecurityOpen(true)}
              className="text-slate-500 hover:text-slate-300"
            >
              Security
            </button>
            <button
              onClick={() => void logout()}
              className="text-slate-500 hover:text-slate-300"
            >
              Sign out
            </button>
          </div>
        </div>
      </nav>
      <main className="min-w-0 flex-1 overflow-hidden">{children}</main>
      {securityOpen && <SecurityModal onClose={() => setSecurityOpen(false)} />}
      </div>
    </div>
  );
}

/**
 * Visible whenever the auth kill switch (Security → "Require login") is off, so nobody
 * mistakes a test environment for a secured one just because the UI otherwise looks normal.
 */
function AuthDisabledBanner() {
  const policy = useQuery({
    queryKey: ["system", "auth-policy"],
    queryFn: () => api.system.authPolicy(),
    // Another tab/user could flip this; a stale banner would be worse than a cheap poll.
    refetchInterval: 15_000,
  });

  if (policy.data?.auth_enabled ?? true) return null;

  return (
    <div className="shrink-0 bg-rose-700 px-4 py-1 text-center text-[11px] font-semibold tracking-wide text-white">
      AUTH DISABLED — TESTING ONLY. Every request is being attributed to a fixed test
      account. Turn this off in Security before using real data.
    </div>
  );
}

function NavLink({
  to,
  active,
  children,
}: {
  to: string;
  active: boolean;
  children: React.ReactNode;
}) {
  return (
    <Link
      to={to}
      className={`block rounded px-3 py-2 text-sm transition ${
        active ? "bg-sky-600/15 text-sky-300" : "text-slate-400 hover:bg-surface hover:text-slate-200"
      }`}
    >
      {children}
    </Link>
  );
}

function NotFound() {
  return (
    <div className="flex h-full items-center justify-center text-sm text-slate-500">
      Page not found.
    </div>
  );
}
