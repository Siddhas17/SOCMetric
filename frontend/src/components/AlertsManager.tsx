import React, { useState, useEffect, useCallback } from 'react';
import { alertService } from '../services/alertService';
import { Alert, AlertSeverity, AlertStatus, CreateAlertPayload } from '../types/alert';
import { useAuth } from '../contexts/AuthContext';
import {
  Bell,
  Plus,
  RefreshCw,
  Search,
  UserPlus,
  Play,
} from 'lucide-react';

interface AlertsManagerProps {
  onApiAction?: (endpoint: string, status: number | string, data: unknown) => void;
}

export const AlertsManager: React.FC<AlertsManagerProps> = ({ onApiAction }) => {
  const { user, hasRole } = useAuth();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(false);
  const [total, setTotal] = useState(0);
  const [page] = useState(1);
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [searchTerm, setSearchTerm] = useState('');
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  // New alert form state
  const [newAlert, setNewAlert] = useState<CreateAlertPayload>({
    title: '',
    description: '',
    source: '',
    source_type: 'SIEM',
    severity: 'MEDIUM',
    category: 'SECURITY_ALERT',
    confidence_score: 0.85,
  });

  const canMutate = !hasRole('VIEWER') || hasRole('SECURITY_ANALYST');

  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    setActionError(null);
    try {
      const data = await alertService.getAlerts({
        severity: (severityFilter as AlertSeverity) || undefined,
        status: (statusFilter as AlertStatus) || undefined,
        source: searchTerm || undefined,
        page,
        per_page: 15,
      });
      setAlerts(data.items);
      setTotal(data.total);
      if (onApiAction) {
        onApiAction('GET /api/v1/alerts', 200, data);
      }
    } catch (err: unknown) {
      setActionError('Failed to fetch alerts.');
      if (onApiAction) {
        onApiAction('GET /api/v1/alerts', 'Error', err);
      }
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, searchTerm, page, onApiAction]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  const handleAcknowledge = async (id: string) => {
    setActionError(null);
    try {
      const updated = await alertService.acknowledgeAlert(id);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (onApiAction) onApiAction(`POST /api/v1/alerts/${id}/acknowledge`, 200, updated);
    } catch (err: unknown) {
      setActionError('Failed to acknowledge alert.');
      if (onApiAction) onApiAction(`POST /api/v1/alerts/${id}/acknowledge`, 'Error', err);
    }
  };

  const handleStatusChange = async (id: string, nextStatus: AlertStatus) => {
    setActionError(null);
    try {
      const updated = await alertService.updateStatus(id, nextStatus);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (onApiAction) onApiAction(`PATCH /api/v1/alerts/${id}/status`, 200, updated);
    } catch (err: unknown) {
      setActionError('Failed to transition alert status (invalid state transition).');
      if (onApiAction) onApiAction(`PATCH /api/v1/alerts/${id}/status`, 'Error / 409', err);
    }
  };

  const handleAssignToMe = async (id: string) => {
    if (!user) return;
    setActionError(null);
    try {
      const updated = await alertService.assignAlert(id, user.id);
      setAlerts((prev) => prev.map((a) => (a.id === id ? updated : a)));
      if (onApiAction) onApiAction(`PATCH /api/v1/alerts/${id}/assign`, 200, updated);
    } catch (err: unknown) {
      setActionError('Failed to assign alert.');
      if (onApiAction) onApiAction(`PATCH /api/v1/alerts/${id}/assign`, 'Error', err);
    }
  };

  const handleCreateAlert = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    try {
      const created = await alertService.createAlert(newAlert);
      setShowCreateModal(false);
      setNewAlert({
        title: '',
        description: '',
        source: '',
        source_type: 'SIEM',
        severity: 'MEDIUM',
        category: 'SECURITY_ALERT',
        confidence_score: 0.85,
      });
      fetchAlerts();
      if (onApiAction) onApiAction('POST /api/v1/alerts', 201, created);
    } catch (err: unknown) {
      setActionError('Failed to create alert.');
      if (onApiAction) onApiAction('POST /api/v1/alerts', 'Error', err);
    }
  };

  const getSeverityBadge = (sev: AlertSeverity) => {
    switch (sev) {
      case 'CRITICAL':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950/70 text-soc-rose border border-rose-800/60">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950/70 text-soc-amber border border-amber-800/60">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-yellow-950/70 text-yellow-400 border border-yellow-800/60">MEDIUM</span>;
      case 'LOW':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-blue-950/70 text-blue-400 border border-blue-800/60">LOW</span>;
      default:
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-700">INFO</span>;
    }
  };

  const getStatusBadge = (st: AlertStatus) => {
    switch (st) {
      case 'NEW':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950/70 text-soc-cyan border border-cyan-800/60">NEW</span>;
      case 'ACKNOWLEDGED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-950/70 text-blue-300 border border-blue-800/60">ACKNOWLEDGED</span>;
      case 'IN_PROGRESS':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950/70 text-purple-300 border border-purple-800/60">IN_PROGRESS</span>;
      case 'RESOLVED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950/70 text-soc-emerald border border-emerald-800/60">RESOLVED</span>;
      case 'CLOSED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-500 border border-slate-800">CLOSED</span>;
    }
  };

  return (
    <div className="space-y-6">
      {/* Action Header & Filters */}
      <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-xl bg-soc-dark border border-soc-cyan/40 text-soc-cyan">
              <Bell className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-soc-text tracking-wide uppercase">
                Active Security Alerts Queue
              </h2>
              <p className="text-xs text-soc-muted">
                Real-time security telemetry ingestion & alert lifecycle management
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <button
              onClick={fetchAlerts}
              disabled={loading}
              className="inline-flex items-center space-x-2 px-3 py-1.5 rounded-xl text-xs font-mono bg-soc-dark border border-soc-border text-soc-muted hover:text-soc-text hover:bg-slate-800 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>

            {canMutate && (
              <button
                onClick={() => setShowCreateModal(true)}
                className="inline-flex items-center space-x-2 px-4 py-1.5 rounded-xl text-xs font-bold bg-soc-cyan text-soc-dark hover:bg-cyan-400 transition-all shadow-md shadow-soc-cyan/10"
              >
                <Plus className="w-4 h-4" />
                <span>Create Alert</span>
              </button>
            )}
          </div>
        </div>

        {/* Filters */}
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 pt-4 border-t border-soc-border/60">
          <div className="relative">
            <Search className="w-4 h-4 text-soc-muted absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search source or title..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-soc-dark border border-soc-border rounded-xl pl-9 pr-3 py-1.5 text-xs text-soc-text placeholder:text-soc-muted focus:border-soc-cyan focus:outline-none font-mono"
            />
          </div>

          <div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-1.5 text-xs text-soc-text focus:border-soc-cyan focus:outline-none font-mono"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFORMATIONAL">Informational</option>
            </select>
          </div>

          <div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-1.5 text-xs text-soc-text focus:border-soc-cyan focus:outline-none font-mono"
            >
              <option value="">All Statuses</option>
              <option value="NEW">New</option>
              <option value="ACKNOWLEDGED">Acknowledged</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="RESOLVED">Resolved</option>
              <option value="CLOSED">Closed</option>
            </select>
          </div>

          <div className="text-right flex items-center justify-end text-xs font-mono text-soc-muted">
            Total Alerts: <span className="ml-1.5 text-soc-cyan font-bold">{total}</span>
          </div>
        </div>
      </div>

      {actionError && (
        <div className="p-3 bg-rose-950/40 border border-rose-800/60 text-soc-rose text-xs rounded-xl flex items-center justify-between">
          <span>{actionError}</span>
          <button onClick={() => setActionError(null)} className="text-soc-muted hover:text-soc-rose">
            &times;
          </button>
        </div>
      )}

      {/* Alerts Table */}
      <div className="bg-soc-panel border border-soc-border/80 rounded-2xl shadow-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-soc-border bg-soc-dark/50 text-[11px] font-mono uppercase text-soc-muted tracking-wider">
                <th className="py-3 px-4">Identifier / Title</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Source</th>
                <th className="py-3 px-4">Detected At</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/40 font-mono">
              {loading && alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-soc-muted">
                    <RefreshCw className="w-6 h-6 animate-spin mx-auto mb-2 text-soc-cyan" />
                    Loading alerts from PostgreSQL engine...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-soc-muted">
                    No alerts match the current filter criteria.
                  </td>
                </tr>
              ) : (
                alerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3.5 px-4 font-sans">
                      <div className="font-mono text-[11px] text-soc-cyan font-bold">
                        {alert.alert_identifier}
                      </div>
                      <div className="font-semibold text-soc-text text-xs line-clamp-1">
                        {alert.title}
                      </div>
                      {alert.description && (
                        <div className="text-[11px] text-soc-muted line-clamp-1">
                          {alert.description}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      {getSeverityBadge(alert.severity)}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      {getStatusBadge(alert.status)}
                    </td>
                    <td className="py-3.5 px-4 text-soc-muted whitespace-nowrap">
                      <span className="text-soc-text font-semibold">{alert.source}</span>
                      <span className="block text-[10px] text-soc-muted">[{alert.source_type}]</span>
                    </td>
                    <td className="py-3.5 px-4 text-soc-muted whitespace-nowrap text-[11px]">
                      {new Date(alert.detection_timestamp).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end space-x-1.5">
                        {/* Assign to me */}
                        {canMutate && alert.assigned_analyst_id !== user?.id && (
                          <button
                            onClick={() => handleAssignToMe(alert.id)}
                            title="Assign to myself"
                            className="p-1.5 rounded bg-soc-dark hover:bg-slate-800 border border-soc-border text-soc-muted hover:text-soc-cyan transition-colors"
                          >
                            <UserPlus className="w-3.5 h-3.5" />
                          </button>
                        )}

                        {/* Lifecycle buttons */}
                        {canMutate && alert.status === 'NEW' && (
                          <button
                            onClick={() => handleAcknowledge(alert.id)}
                            className="px-2 py-1 rounded bg-blue-950/80 hover:bg-blue-900 border border-blue-800 text-blue-300 text-[10px] font-bold"
                          >
                            Acknowledge
                          </button>
                        )}

                        {canMutate && alert.status === 'ACKNOWLEDGED' && (
                          <button
                            onClick={() => handleStatusChange(alert.id, 'IN_PROGRESS')}
                            className="px-2 py-1 rounded bg-purple-950/80 hover:bg-purple-900 border border-purple-800 text-purple-300 text-[10px] font-bold inline-flex items-center space-x-1"
                          >
                            <Play className="w-2.5 h-2.5" />
                            <span>Investigate</span>
                          </button>
                        )}

                        {canMutate && (alert.status === 'ACKNOWLEDGED' || alert.status === 'IN_PROGRESS') && (
                          <button
                            onClick={() => handleStatusChange(alert.id, 'RESOLVED')}
                            className="px-2 py-1 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-800 text-soc-emerald text-[10px] font-bold"
                          >
                            Resolve
                          </button>
                        )}

                        {canMutate && alert.status !== 'CLOSED' && (
                          <button
                            onClick={() => handleStatusChange(alert.id, 'CLOSED')}
                            className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-400 text-[10px] font-bold"
                          >
                            Close
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create Alert Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="bg-soc-panel border border-soc-border rounded-2xl p-6 max-w-lg w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-soc-border">
              <h3 className="text-sm font-bold uppercase tracking-wider text-soc-text">
                Create Operational Security Alert
              </h3>
              <button
                onClick={() => setShowCreateModal(false)}
                className="text-soc-muted hover:text-soc-text"
              >
                &times;
              </button>
            </div>

            <form onSubmit={handleCreateAlert} className="space-y-4 text-xs font-mono">
              <div>
                <label className="block text-soc-muted mb-1">Title *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Cobalt Strike Beaconing Activity Detected"
                  value={newAlert.title}
                  onChange={(e) => setNewAlert({ ...newAlert, title: e.target.value })}
                  className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-soc-muted mb-1">Source *</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Palo Alto NGFW"
                    value={newAlert.source}
                    onChange={(e) => setNewAlert({ ...newAlert, source: e.target.value })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-soc-muted mb-1">Source Type</label>
                  <select
                    value={newAlert.source_type}
                    onChange={(e) => setNewAlert({ ...newAlert, source_type: e.target.value })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  >
                    <option value="SIEM">SIEM</option>
                    <option value="EDR">EDR</option>
                    <option value="NDR">NDR</option>
                    <option value="FIREWALL">FIREWALL</option>
                    <option value="CLOUD">CLOUD</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-soc-muted mb-1">Severity</label>
                  <select
                    value={newAlert.severity}
                    onChange={(e) => setNewAlert({ ...newAlert, severity: e.target.value as AlertSeverity })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  >
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                    <option value="INFORMATIONAL">Informational</option>
                  </select>
                </div>

                <div>
                  <label className="block text-soc-muted mb-1">Category</label>
                  <input
                    type="text"
                    placeholder="e.g. LATERAL_MOVEMENT"
                    value={newAlert.category}
                    onChange={(e) => setNewAlert({ ...newAlert, category: e.target.value })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-soc-muted mb-1">Description</label>
                <textarea
                  rows={3}
                  placeholder="Additional context or raw detection details..."
                  value={newAlert.description}
                  onChange={(e) => setNewAlert({ ...newAlert, description: e.target.value })}
                  className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none font-sans text-xs"
                />
              </div>

              <div className="flex justify-end space-x-3 pt-3 border-t border-soc-border">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-4 py-2 rounded-xl bg-soc-dark hover:bg-slate-800 text-soc-muted text-xs font-mono"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-soc-cyan text-soc-dark hover:bg-cyan-400 font-bold text-xs font-mono"
                >
                  Create Alert
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
