import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { Shield, Lock, KeyRound, UserPlus, LogIn, X, AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react';
import { useToast } from '../components/Toast';

export type SocRole = 'viewer' | 'analyst' | 'admin';

export interface SocUserPublic {
  id: string;
  username: string;
  displayName: string;
  role: SocRole;
  createdAt: string;
  lastLoginAt: string | null;
  isEnvAdmin?: boolean;
}

export interface SocAuthStatus {
  initialized: boolean;
  envAdminConfigured: boolean;
  protectionEnabled: boolean;
  usersCount: number;
  authenticated: boolean;
  user: SocUserPublic | null;
}

interface SocAuthContextValue {
  status: SocAuthStatus;
  loading: boolean;
  user: SocUserPublic | null;
  isAuthenticated: boolean;
  openAuthModal: (preferredMode?: 'login' | 'bootstrap') => void;
  closeAuthModal: () => void;
  refreshStatus: () => Promise<SocAuthStatus | null>;
  logout: () => Promise<void>;
  authFetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
}

const DEFAULT_STATUS: SocAuthStatus = {
  initialized: false,
  envAdminConfigured: false,
  protectionEnabled: false,
  usersCount: 0,
  authenticated: false,
  user: null,
};

const SocAuthContext = createContext<SocAuthContextValue | null>(null);

export function SocAuthProvider({ children }: { children: React.ReactNode }) {
  const { showToast } = useToast();
  // Security rule: Bearer token is stored strictly in React/JS memory — NEVER localStorage or sessionStorage.
  const tokenRef = useRef<string | null>(null);
  const [status, setStatus] = useState<SocAuthStatus>(DEFAULT_STATUS);
  const [loading, setLoading] = useState(true);

  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<'login' | 'bootstrap'>('login');

  // Form fields
  const [username, setUsername] = useState('admin');
  const [displayName, setDisplayName] = useState('SOC Administrator');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const buildAuthHeaders = useCallback((existing?: HeadersInit): Headers => {
    const headers = new Headers(existing || {});
    if (tokenRef.current) {
      headers.set('Authorization', `Bearer ${tokenRef.current}`);
    }
    return headers;
  }, []);

  const refreshStatus = useCallback(async (): Promise<SocAuthStatus | null> => {
    try {
      const resp = await fetch('/api/soc/auth/status', {
        headers: buildAuthHeaders(),
      });
      if (!resp.ok) return null;
      const data = (await resp.json()) as SocAuthStatus;
      setStatus(data);
      if (!data.authenticated && tokenRef.current) {
        tokenRef.current = null;
      }
      return data;
    } catch {
      return null;
    } finally {
      setLoading(false);
    }
  }, [buildAuthHeaders]);

  useEffect(() => {
    refreshStatus();
  }, [refreshStatus]);

  const openAuthModal = useCallback(
    (preferredMode?: 'login' | 'bootstrap') => {
      setFormError(null);
      setPassword('');
      setConfirmPassword('');
      if (preferredMode) {
        setModalMode(preferredMode);
      } else {
        setModalMode(status.initialized ? 'login' : 'bootstrap');
      }
      if (!status.initialized && !status.envAdminConfigured) {
        setUsername('admin');
        setDisplayName('SOC Administrator');
      }
      setModalOpen(true);
    },
    [status.initialized, status.envAdminConfigured]
  );

  const closeAuthModal = useCallback(() => {
    setModalOpen(false);
    setFormError(null);
    setPassword('');
    setConfirmPassword('');
  }, []);

  const authFetch = useCallback(
    async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const headers = buildAuthHeaders(init?.headers);
      const resp = await fetch(input, { ...init, headers });
      if (resp.status === 401) {
        // Clone so caller can still read body
        try {
          const clone = resp.clone();
          const body = await clone.json();
          if (body?.authRequired) {
            setModalMode('login');
            setModalOpen(true);
          }
        } catch {
          // ignore parse error
        }
      }
      return resp;
    },
    [buildAuthHeaders]
  );

  const logout = useCallback(async () => {
    try {
      await fetch('/api/soc/auth/logout', {
        method: 'POST',
        headers: buildAuthHeaders(),
      });
    } catch {
      // ignore network error
    } finally {
      tokenRef.current = null;
      await refreshStatus();
      showToast('Signed out of SOC session.', 'info');
    }
  }, [buildAuthHeaders, refreshStatus, showToast]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (modalMode === 'bootstrap') {
      if (password.length < 8) {
        setFormError('Admin password must be at least 8 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setFormError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = modalMode === 'bootstrap' ? '/api/soc/auth/bootstrap' : '/api/soc/auth/login';
      const payload =
        modalMode === 'bootstrap'
          ? { username: username.trim(), displayName: displayName.trim(), password }
          : { username: username.trim(), password };

      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFormError(data?.error || 'Authentication failed.');
        return;
      }

      tokenRef.current = typeof data.token === 'string' ? data.token : null;
      if (data.status) {
        setStatus(data.status);
      } else {
        await refreshStatus();
      }
      setModalOpen(false);
      setPassword('');
      setConfirmPassword('');
      showToast(
        modalMode === 'bootstrap'
          ? `Admin account '${data.user?.username}' claimed. SOC RBAC protection is now active.`
          : `Signed in as ${data.user?.displayName || data.user?.username} (${data.user?.role}).`,
        'success'
      );
    } catch (err: any) {
      setFormError(err?.message || 'Unable to reach authentication server.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <SocAuthContext.Provider
      value={{
        status,
        loading,
        user: status.user,
        isAuthenticated: status.authenticated,
        openAuthModal,
        closeAuthModal,
        refreshStatus,
        logout,
        authFetch,
      }}
    >
      {children}

      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-xs p-4"
          role="dialog"
          aria-modal="true"
          aria-label={modalMode === 'bootstrap' ? 'Claim First SOC Administrator Account' : 'SOC Sign In'}
        >
          <div className="w-full max-w-md rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-4 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-950/70">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-500">
                  {modalMode === 'bootstrap' ? <UserPlus size={16} /> : <Lock size={16} />}
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                    {modalMode === 'bootstrap' ? 'Claim First SOC Admin Account' : 'SOC Operator Sign In'}
                  </h3>
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    {modalMode === 'bootstrap'
                      ? 'One-time setup to enable role-based protection & audit trails'
                      : 'Session token is held strictly in memory for this browser tab'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={closeAuthModal}
                className="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 transition-colors"
                aria-label="Close modal"
              >
                <X size={16} />
              </button>
            </div>

            <form onSubmit={handleSubmit} className="p-5 space-y-4">
              {modalMode === 'bootstrap' && (
                <div className="rounded-xl bg-amber-500/10 border border-amber-500/25 px-3.5 py-2.5 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2">
                  <Shield size={14} className="shrink-0 mt-0.5" />
                  <span>
                    Once claimed, sensitive SIEM administration (webhooks, retention, ingest auth, user management) will require signing in with an Admin token.
                  </span>
                </div>
              )}

              {status.envAdminConfigured && modalMode === 'login' && (
                <div className="rounded-xl bg-sky-500/10 border border-sky-500/25 px-3.5 py-2.5 text-xs text-sky-700 dark:text-sky-300 flex items-start gap-2">
                  <KeyRound size={14} className="shrink-0 mt-0.5" />
                  <span>
                    Environment administrator override is active. Sign in as <code className="font-mono font-semibold">admin</code> using your configured <code className="font-mono">SOC_ADMIN_PASSWORD</code>.
                  </span>
                </div>
              )}

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Username</label>
                <input
                  type="text"
                  required
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="admin"
                  className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs font-mono text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                />
              </div>

              {modalMode === 'bootstrap' && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Display Name</label>
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="SOC Administrator"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                  />
                </div>
              )}

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Password {modalMode === 'bootstrap' ? '(min 8 characters)' : ''}
                </label>
                <input
                  type="password"
                  required
                  autoComplete={modalMode === 'bootstrap' ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                />
              </div>

              {modalMode === 'bootstrap' && (
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-zinc-700 dark:text-zinc-300">Confirm Password</label>
                  <input
                    type="password"
                    required
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3 py-2 rounded-xl bg-zinc-50 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-700 text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                  />
                </div>
              )}

              {formError && (
                <div className="rounded-xl bg-red-500/10 border border-red-500/30 px-3 py-2 text-xs text-red-600 dark:text-red-400 flex items-center gap-2">
                  <AlertTriangle size={14} className="shrink-0" />
                  <span>{formError}</span>
                </div>
              )}

              <div className="flex items-center justify-between pt-2">
                {!status.initialized && !status.envAdminConfigured ? (
                  <span className="text-[11px] text-zinc-500 flex items-center gap-1">
                    <CheckCircle2 size={12} className="text-emerald-500" />
                    Stored with salted scrypt hash
                  </span>
                ) : (
                  <span className="text-[11px] text-zinc-500">Memory-only Bearer session</span>
                )}
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={closeAuthModal}
                    className="px-3.5 py-2 rounded-xl border border-zinc-200 dark:border-zinc-700 text-xs font-medium text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors"
                  >
                    {submitting ? <Loader2 size={13} className="animate-spin" /> : <LogIn size={13} />}
                    {modalMode === 'bootstrap' ? 'Claim Admin' : 'Sign In'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </SocAuthContext.Provider>
  );
}

export function useSocAuth() {
  const ctx = useContext(SocAuthContext);
  if (!ctx) {
    throw new Error('useSocAuth must be used inside SocAuthProvider');
  }
  return ctx;
}
