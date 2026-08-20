/**
 * Client state (Zustand).
 *
 * Deliberately small: everything that comes from the server lives in TanStack Query,
 * which owns caching and invalidation. Zustand holds only what the server does not know —
 * the auth session and per-case view state (selection, filters).
 */

import { create } from "zustand";
import { api, clearTokens } from "./api";
import type { EntityType, User } from "./types";

interface AuthState {
  user: User | null;
  status: "unknown" | "authenticated" | "anonymous";
  login: (email: string, password: string, mfaCode?: string) => Promise<void>;
  logout: () => Promise<void>;
  restore: () => Promise<void>;
  setUser: (user: User) => void;
}

export const useAuth = create<AuthState>((set) => ({
  user: null,
  status: "unknown",

  async login(email, password, mfaCode) {
    await api.auth.login(email, password, mfaCode);
    set({ user: await api.auth.me(), status: "authenticated" });
  },

  async logout() {
    await api.auth.logout();
    set({ user: null, status: "anonymous" });
  },

  /**
   * Called once at startup. Two paths reach "authenticated": a stored refresh token that
   * still rotates, or the local profile, where the loopback API attributes unauthenticated
   * requests to the implicit desktop user and `/auth/me` simply succeeds.
   */
  async restore() {
    try {
      await api.auth.restoreSession();
      set({ user: await api.auth.me(), status: "authenticated" });
    } catch {
      clearTokens();
      set({ user: null, status: "anonymous" });
    }
  },

  // Lets components that mutate the user server-side (e.g. MFA enroll/confirm/disable,
  // which return the updated UserOut) sync the session's cached user without a full re-fetch.
  setUser(user) {
    set({ user });
  },
}));

interface GraphViewState {
  selectedNodeId: string | null;
  minConfidence: number;
  hiddenTypes: Set<EntityType>;
  select: (id: string | null) => void;
  setMinConfidence: (value: number) => void;
  toggleType: (type: EntityType) => void;
  reset: () => void;
}

export const useGraphView = create<GraphViewState>((set) => ({
  selectedNodeId: null,
  minConfidence: 0,
  hiddenTypes: new Set(),

  select: (id) => set({ selectedNodeId: id }),
  setMinConfidence: (value) => set({ minConfidence: value }),

  toggleType: (type) =>
    set((state) => {
      // Copy rather than mutate: Zustand compares by reference to decide re-renders.
      const next = new Set(state.hiddenTypes);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return { hiddenTypes: next };
    }),

  // View state is per-case; switching cases must not carry a stale selection across.
  reset: () => set({ selectedNodeId: null, minConfidence: 0, hiddenTypes: new Set() }),
}));
