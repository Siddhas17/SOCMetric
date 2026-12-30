import React, { useState, useEffect, useCallback } from 'react';
import { useAuth } from '../contexts/AuthContext';
import { authService } from '../services/authService';
import { User, SocRole } from '../types/auth';
import { AlertsManager } from '../components/AlertsManager';
import { IncidentsManager } from '../components/IncidentsManager';
import {
  Shield,
  LogOut,
  UserCheck,
  Users,
  Terminal,
  RefreshCw,
  AlertCircle,
  ToggleLeft,
  ToggleRight,
  Clock,
  Key,
  Bell,
  ShieldAlert,
} from 'lucide-react';

export const Dashboard: React.FC = () => {
  const { user, logout, hasRole, refreshUser } = useAuth();
  const [activeTab, setActiveTab] = useState<'alerts' | 'incidents' | 'users' | 'matrix'>('alerts');
  const [usersList, setUsersList] = useState<User[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [apiLog, setApiLog] = useState<{
    endpoint: string;
    status: number | string;
    data: unknown;
    timestamp: string;
  } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const handleApiAction = useCallback((endpoint: string, status: number | string, data: unknown) => {
    setApiLog({
      endpoint,
      status,
      data,
      timestamp: new Date().toLocaleTimeString(),
    });
  }, []);

  const fetchUsers = useCallback(async () => {
    if (!hasRole('ADMIN') && !hasRole('SOC_MANAGER')) return;
    setLoadingUsers(true);
    setActionError(null);
    try {
      const data = await authService.getUsers();
      setUsersList(data);
      handleApiAction('GET /api/v1/users', 200, data);
    } catch (err: unknown) {
      setActionError('Failed to fetch user directory or insufficient permissions.');
      handleApiAction('GET /api/v1/users', '403 / Error', err);
    } finally {
      setLoadingUsers(false);
    }
  }, [hasRole, handleApiAction]);

  useEffect(() => {
    if (hasRole('ADMIN') || hasRole('SOC_MANAGER')) {
      fetchUsers();
    }
  }, [hasRole, fetchUsers]);

  const handleTestMe = async () => {
    try {
      const me = await authService.getMe();
      handleApiAction('GET /api/v1/auth/me', 200, me);
    } catch (err: unknown) {
      handleApiAction('GET /api/v1/auth/me', 'Error', err);
    }
  };

  const handleToggleStatus = async (targetUser: User) => {
    if (targetUser.id === user?.id) {
      setActionError('Safety Rule: Administrative self-deactivation is prohibited.');
      return;
    }
    setActionError(null);
    try {
      const updated = await authService.updateUserStatus(targetUser.id, !targetUser.is_active);
      setUsersList((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      handleApiAction(`PATCH /api/v1/users/${targetUser.id}/status`, 200, updated);
      await refreshUser();
    } catch (err: unknown) {
      setActionError('Failed to update operator status.');
      handleApiAction(`PATCH /api/v1/users/${targetUser.id}/status`, 'Error', err);
    }
  };

  const getRoleBadge = (role: SocRole) => {
    switch (role) {
      case 'ADMIN':
        return (
          <span
            key={role}
            className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-rose-950/60 text-soc-rose border border-rose-800/60"
          >
            ADMIN
          </span>
        );
      case 'SOC_MANAGER':
        return (
          <span
            key={role}
            className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-amber-950/60 text-soc-amber border border-amber-800/60"
          >
            SOC_MANAGER
          </span>
        );
      case 'SECURITY_ANALYST':
        return (
          <span
            key={role}
            className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-cyan-950/60 text-soc-cyan border border-cyan-800/60"
          >
            SECURITY_ANALYST
          </span>
        );
      case 'VIEWER':
        return (
          <span
            key={role}
            className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-semibold bg-emerald-950/60 text-soc-emerald border border-emerald-800/60"
          >
            VIEWER
          </span>
        );
    }
  };

  return (
    <div className="min-h-screen bg-soc-dark text-soc-text flex flex-col font-sans">
      {/* Top Navigation */}
      <nav className="border-b border-soc-border/80 bg-soc-panel/70 backdrop-blur-md sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          {/* Brand */}
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-xl bg-soc-dark border border-soc-cyan/40 text-soc-cyan">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <span className="font-bold tracking-tight text-soc-text text-sm uppercase">
                SOC Ops Sentinel
              </span>
              <span className="hidden sm:inline-block ml-2 text-[10px] font-mono text-soc-muted bg-soc-dark px-2 py-0.5 rounded border border-soc-border">
                PHASE 3 &bull; ALERTS & INCIDENTS LIVE
              </span>
            </div>
          </div>

          {/* User Info & Controls */}
          <div className="flex items-center space-x-4">
            <div className="hidden md:flex flex-col text-right">
              <span className="text-xs font-semibold text-soc-text">
                {user?.full_name || user?.username}
              </span>
              <span className="text-[11px] font-mono text-soc-muted">@{user?.username}</span>
            </div>

            <div className="flex items-center space-x-1.5">
              {user?.roles?.map((r) => getRoleBadge(r))}
            </div>

            <button
              onClick={() => logout()}
              title="Terminate Security Session"
              className="p-2 rounded-xl text-soc-muted hover:text-soc-rose hover:bg-soc-rose/10 transition-colors border border-soc-border"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </nav>

      {/* Main Workspace */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
        {/* Status Banner */}
        <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl relative overflow-hidden">
          <div className="absolute top-0 right-0 p-4 opacity-5 pointer-events-none">
            <Shield className="w-48 h-48 text-soc-cyan" />
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div className="flex items-center space-x-2 mb-1">
                <span className="inline-block w-2.5 h-2.5 rounded-full bg-soc-emerald animate-pulse" />
                <h1 className="text-xl font-bold text-soc-text">
                  Operational Security Session Verified
                </h1>
              </div>
              <p className="text-xs text-soc-muted font-mono">
                Authenticated Operator: <span className="text-soc-cyan">{user?.email}</span> &bull; Clearance:{' '}
                {user?.roles?.join(', ')}
              </p>
            </div>

            <div className="flex items-center space-x-2">
              <button
                onClick={handleTestMe}
                className="px-3.5 py-2 bg-soc-dark hover:bg-slate-800 text-soc-cyan border border-soc-cyan/30 rounded-xl text-xs font-mono font-medium transition-colors flex items-center space-x-2"
              >
                <Key className="w-3.5 h-3.5" />
                <span>Verify /auth/me</span>
              </button>
            </div>
          </div>

          {/* Quick Metrics */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-6 pt-6 border-t border-soc-border/60">
            <div className="bg-soc-dark/70 rounded-xl p-4 border border-soc-border/50">
              <span className="text-[11px] font-mono text-soc-muted uppercase tracking-wider block mb-1">
                Clearance Roles
              </span>
              <div className="flex flex-wrap gap-1 mt-1">
                {user?.roles?.map((r) => getRoleBadge(r))}
              </div>
            </div>

            <div className="bg-soc-dark/70 rounded-xl p-4 border border-soc-border/50">
              <span className="text-[11px] font-mono text-soc-muted uppercase tracking-wider block mb-1">
                Account Status
              </span>
              <div className="flex items-center space-x-2 mt-1">
                <span className="w-2 h-2 rounded-full bg-soc-emerald" />
                <span className="text-xs font-mono font-semibold text-soc-emerald">
                  {user?.is_active ? 'ACTIVE & AUTHORIZED' : 'INACTIVE'}
                </span>
              </div>
            </div>

            <div className="bg-soc-dark/70 rounded-xl p-4 border border-soc-border/50">
              <span className="text-[11px] font-mono text-soc-muted uppercase tracking-wider block mb-1">
                Last Activity
              </span>
              <div className="flex items-center space-x-1.5 text-xs font-mono text-slate-300 mt-1">
                <Clock className="w-3.5 h-3.5 text-soc-muted" />
                <span>{user?.last_login_at ? new Date(user.last_login_at).toLocaleString() : 'Active Session'}</span>
              </div>
            </div>

            <div className="bg-soc-dark/70 rounded-xl p-4 border border-soc-border/50">
              <span className="text-[11px] font-mono text-soc-muted uppercase tracking-wider block mb-1">
                Architecture Engine
              </span>
              <div className="text-xs font-mono text-slate-300 mt-1">
                Rust Axum + PostgreSQL 16
              </div>
            </div>
          </div>
        </div>

        {/* Action Error Banner */}
        {actionError && (
          <div className="p-3 bg-rose-950/40 border border-rose-800/60 text-soc-rose text-xs rounded-xl flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            <span>{actionError}</span>
          </div>
        )}

        {/* Tab Switcher */}
        <div className="flex flex-wrap gap-2 border-b border-soc-border/80 pb-2">
          <button
            onClick={() => setActiveTab('alerts')}
            className={`inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-bold font-mono transition-all ${
              activeTab === 'alerts'
                ? 'bg-soc-panel border border-soc-cyan/60 text-soc-cyan shadow-lg shadow-soc-cyan/5'
                : 'bg-soc-dark/60 text-soc-muted hover:text-soc-text hover:bg-slate-800/60 border border-transparent'
            }`}
          >
            <Bell className="w-4 h-4" />
            <span>Alerts Queue</span>
          </button>

          <button
            onClick={() => setActiveTab('incidents')}
            className={`inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-bold font-mono transition-all ${
              activeTab === 'incidents'
                ? 'bg-soc-panel border border-soc-cyan/60 text-soc-cyan shadow-lg shadow-soc-cyan/5'
                : 'bg-soc-dark/60 text-soc-muted hover:text-soc-text hover:bg-slate-800/60 border border-transparent'
            }`}
          >
            <ShieldAlert className="w-4 h-4" />
            <span>Incidents Workspace</span>
          </button>

          {(hasRole('ADMIN') || hasRole('SOC_MANAGER')) && (
            <button
              onClick={() => setActiveTab('users')}
              className={`inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-bold font-mono transition-all ${
                activeTab === 'users'
                  ? 'bg-soc-panel border border-soc-cyan/60 text-soc-cyan shadow-lg shadow-soc-cyan/5'
                  : 'bg-soc-dark/60 text-soc-muted hover:text-soc-text hover:bg-slate-800/60 border border-transparent'
              }`}
            >
              <Users className="w-4 h-4" />
              <span>Operator Directory</span>
            </button>
          )}

          <button
            onClick={() => setActiveTab('matrix')}
            className={`inline-flex items-center space-x-2 px-4 py-2.5 rounded-xl text-xs font-bold font-mono transition-all ${
              activeTab === 'matrix'
                ? 'bg-soc-panel border border-soc-cyan/60 text-soc-cyan shadow-lg shadow-soc-cyan/5'
                : 'bg-soc-dark/60 text-soc-muted hover:text-soc-text hover:bg-slate-800/60 border border-transparent'
            }`}
          >
            <UserCheck className="w-4 h-4" />
            <span>RBAC Matrix</span>
          </button>
        </div>

        {/* Tab Content */}
        {activeTab === 'alerts' && <AlertsManager onApiAction={handleApiAction} />}

        {activeTab === 'incidents' && <IncidentsManager onApiAction={handleApiAction} />}

        {activeTab === 'users' && (hasRole('ADMIN') || hasRole('SOC_MANAGER')) && (
          <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-2">
                <Users className="w-5 h-5 text-soc-cyan" />
                <h2 className="text-sm font-bold tracking-wide uppercase text-soc-text">
                  Registered SOC Personnel Directory
                </h2>
              </div>
              <div className="flex items-center space-x-3">
                <span className="text-xs font-mono text-soc-muted">
                  {usersList.length} Active Accounts
                </span>
                <button
                  onClick={fetchUsers}
                  disabled={loadingUsers}
                  className="inline-flex items-center space-x-1 px-2.5 py-1 rounded bg-soc-dark border border-soc-border text-soc-muted hover:text-soc-text text-xs font-mono transition-colors"
                >
                  <RefreshCw className={`w-3 h-3 ${loadingUsers ? 'animate-spin' : ''}`} />
                  <span>Refresh</span>
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-soc-border text-soc-muted uppercase">
                    <th className="py-3 px-4">Operator</th>
                    <th className="py-3 px-4">Email</th>
                    <th className="py-3 px-4">Assigned Roles</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4">Last Login</th>
                    {hasRole('ADMIN') && <th className="py-3 px-4 text-right">Actions</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border/40">
                  {usersList.map((u) => (
                    <tr key={u.id} className="hover:bg-soc-dark/40 transition-colors">
                      <td className="py-3.5 px-4 font-semibold text-soc-text">
                        <div>{u.full_name || u.username}</div>
                        <div className="text-[10px] text-soc-muted">@{u.username}</div>
                      </td>
                      <td className="py-3.5 px-4 text-slate-300">{u.email}</td>
                      <td className="py-3.5 px-4">
                        <div className="flex flex-wrap gap-1">
                          {u.roles.map((r) => getRoleBadge(r))}
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <span
                          className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-semibold ${
                            u.is_active
                              ? 'bg-emerald-950/60 text-soc-emerald border border-emerald-800/60'
                              : 'bg-rose-950/60 text-soc-rose border border-rose-800/60'
                          }`}
                        >
                          {u.is_active ? 'Active' : 'Deactivated'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-soc-muted">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                      </td>
                      {hasRole('ADMIN') && (
                        <td className="py-3.5 px-4 text-right">
                          {u.id === user?.id ? (
                            <span className="text-[10px] text-soc-muted italic">Current User</span>
                          ) : (
                            <button
                              onClick={() => handleToggleStatus(u)}
                              title={u.is_active ? 'Deactivate Operator' : 'Activate Operator'}
                              className="text-xs font-mono inline-flex items-center space-x-1 px-2.5 py-1 rounded bg-soc-dark hover:bg-slate-800 border border-soc-border transition-colors"
                            >
                              {u.is_active ? (
                                <>
                                  <ToggleRight className="w-4 h-4 text-soc-emerald" />
                                  <span className="text-soc-muted hover:text-soc-text">Deactivate</span>
                                </>
                              ) : (
                                <>
                                  <ToggleLeft className="w-4 h-4 text-soc-rose" />
                                  <span className="text-soc-muted hover:text-soc-text">Activate</span>
                                </>
                              )}
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'matrix' && (
          <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center space-x-2">
                <UserCheck className="w-5 h-5 text-soc-cyan" />
                <h2 className="text-sm font-bold tracking-wide uppercase text-soc-text">
                  Enforced RBAC Privilege Matrix
                </h2>
              </div>
              <span className="text-xs font-mono text-soc-muted">Server-Side Guarded</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
              <div
                className={`p-4 rounded-xl border ${
                  hasRole('ADMIN')
                    ? 'bg-rose-950/20 border-soc-rose/50 ring-1 ring-soc-rose/30'
                    : 'bg-soc-dark/50 border-soc-border/60 opacity-60'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="font-bold text-soc-rose">ADMIN</span>
                  {hasRole('ADMIN') && (
                    <span className="text-[10px] text-soc-rose bg-rose-950 px-2 py-0.5 rounded border border-rose-800">
                      YOUR ROLE
                    </span>
                  )}
                </div>
                <ul className="space-y-1.5 text-slate-400">
                  <li>&bull; Full system administration</li>
                  <li>&bull; Create & close incidents</li>
                  <li>&bull; Assign any analyst/operator</li>
                  <li>&bull; Access all platform modules</li>
                </ul>
              </div>

              <div
                className={`p-4 rounded-xl border ${
                  hasRole('SOC_MANAGER')
                    ? 'bg-amber-950/20 border-soc-amber/50 ring-1 ring-soc-amber/30'
                    : 'bg-soc-dark/50 border-soc-border/60 opacity-60'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="font-bold text-soc-amber">SOC_MANAGER</span>
                  {hasRole('SOC_MANAGER') && (
                    <span className="text-[10px] text-soc-amber bg-amber-950 px-2 py-0.5 rounded border border-amber-800">
                      YOUR ROLE
                    </span>
                  )}
                </div>
                <ul className="space-y-1.5 text-slate-400">
                  <li>&bull; Incident monitoring & SLA</li>
                  <li>&bull; Approve incident closures</li>
                  <li>&bull; Assign incidents to team</li>
                  <li>&bull; Strategic review & history</li>
                </ul>
              </div>

              <div
                className={`p-4 rounded-xl border ${
                  hasRole('SECURITY_ANALYST')
                    ? 'bg-cyan-950/20 border-soc-cyan/50 ring-1 ring-soc-cyan/30'
                    : 'bg-soc-dark/50 border-soc-border/60 opacity-60'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="font-bold text-soc-cyan">SECURITY_ANALYST</span>
                  {hasRole('SECURITY_ANALYST') && (
                    <span className="text-[10px] text-soc-cyan bg-cyan-950 px-2 py-0.5 rounded border border-cyan-800">
                      YOUR ROLE
                    </span>
                  )}
                </div>
                <ul className="space-y-1.5 text-slate-400">
                  <li>&bull; Ingest & triage alerts</li>
                  <li>&bull; Add investigation notes</li>
                  <li>&bull; Contain & resolve incidents</li>
                  <li>&bull; Self-assign active cases</li>
                </ul>
              </div>

              <div
                className={`p-4 rounded-xl border ${
                  hasRole('VIEWER')
                    ? 'bg-emerald-950/20 border-soc-emerald/50 ring-1 ring-soc-emerald/30'
                    : 'bg-soc-dark/50 border-soc-border/60 opacity-60'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <span className="font-bold text-soc-emerald">VIEWER</span>
                  {hasRole('VIEWER') && (
                    <span className="text-[10px] text-soc-emerald bg-emerald-950 px-2 py-0.5 rounded border border-emerald-800">
                      YOUR ROLE
                    </span>
                  )}
                </div>
                <ul className="space-y-1.5 text-slate-400">
                  <li>&bull; Read-only dashboard access</li>
                  <li>&bull; Read alerts & incidents</li>
                  <li>&bull; Read-only investigation history</li>
                  <li>&bull; No mutations permitted</li>
                </ul>
              </div>
            </div>
          </div>
        )}

        {/* Live API Response Inspector */}
        <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center space-x-2">
              <Terminal className="w-5 h-5 text-soc-cyan" />
              <h2 className="text-sm font-bold tracking-wide uppercase text-soc-text">
                Live Backend Telemetry Inspector
              </h2>
            </div>
            {apiLog && (
              <span className="text-[11px] font-mono text-soc-cyan bg-cyan-950/60 px-2.5 py-0.5 rounded border border-cyan-800/60">
                {apiLog.endpoint} [{apiLog.status}] &bull; {apiLog.timestamp}
              </span>
            )}
          </div>

          <div className="bg-soc-dark rounded-xl p-4 border border-soc-border font-mono text-xs overflow-x-auto max-h-64">
            {apiLog ? (
              <pre className="text-slate-300 leading-relaxed">
                {JSON.stringify(apiLog.data, null, 2)}
              </pre>
            ) : (
              <div className="text-soc-muted italic">
                Interact with alerts or incidents above to inspect live Axum API responses.
              </div>
            )}
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-soc-border/80 bg-soc-panel/50 py-4 text-center text-xs font-mono text-soc-muted">
        SOC Performance Assessment & Analytics Platform &bull; Rust Axum Engine &bull; PostgreSQL 16.6 &bull; Phase 3 Alert & Incident Engine Active
      </footer>
    </div>
  );
};

export default Dashboard;
