import React, { useState, useEffect, useCallback } from 'react';
import { incidentService } from '../services/incidentService';
import {
  Incident,
  IncidentDetail,
  IncidentSeverity,
  IncidentPriority,
  IncidentStatus,
  CreateIncidentPayload,
} from '../types/incident';
import { useAuth } from '../contexts/AuthContext';
import {
  CheckCircle2,
  Link,
  MessageSquare,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  X,
  Play,
  CheckCheck,
} from 'lucide-react';

interface IncidentsManagerProps {
  onApiAction?: (endpoint: string, status: number | string, data: unknown) => void;
}

export const IncidentsManager: React.FC<IncidentsManagerProps> = ({ onApiAction }) => {
  const { hasRole } = useAuth();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(false);
  const [total, setTotal] = useState(0);
  const [page] = useState(1);
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [selectedIncident, setSelectedIncident] = useState<IncidentDetail | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  // New incident form state
  const [newIncident, setNewIncident] = useState<CreateIncidentPayload>({
    title: '',
    description: '',
    severity: 'MEDIUM',
    priority: 'P3',
  });

  // Note addition state
  const [noteContent, setNoteContent] = useState('');
  const [noteType, setNoteType] = useState('INVESTIGATION');

  // Alert association state
  const [linkAlertId, setLinkAlertId] = useState('');

  // Resolution modal state
  const [showResolveModal, setShowResolveModal] = useState(false);
  const [resolutionSummary, setResolutionSummary] = useState('');
  const [rootCause, setRootCause] = useState('');

  const canMutate = !hasRole('VIEWER') || hasRole('SECURITY_ANALYST');
  const isManagerOrAdmin = hasRole('SOC_MANAGER') || hasRole('ADMIN');

  const fetchIncidents = useCallback(async () => {
    setLoading(true);
    setActionError(null);
    try {
      const data = await incidentService.getIncidents({
        severity: (severityFilter as IncidentSeverity) || undefined,
        status: (statusFilter as IncidentStatus) || undefined,
        page,
        per_page: 15,
      });
      setIncidents(data.items);
      setTotal(data.total);
      if (onApiAction) onApiAction('GET /api/v1/incidents', 200, data);
    } catch (err: unknown) {
      setActionError('Failed to fetch incidents.');
      if (onApiAction) onApiAction('GET /api/v1/incidents', 'Error', err);
    } finally {
      setLoading(false);
    }
  }, [severityFilter, statusFilter, page, onApiAction]);

  useEffect(() => {
    fetchIncidents();
  }, [fetchIncidents]);

  const loadIncidentDetail = async (id: string) => {
    setActionError(null);
    try {
      const detail = await incidentService.getIncidentById(id);
      setSelectedIncident(detail);
      if (onApiAction) onApiAction(`GET /api/v1/incidents/${id}`, 200, detail);
    } catch (err: unknown) {
      setActionError('Failed to load incident detail.');
      if (onApiAction) onApiAction(`GET /api/v1/incidents/${id}`, 'Error', err);
    }
  };

  const handleStatusChange = async (nextStatus: IncidentStatus) => {
    if (!selectedIncident) return;
    setActionError(null);
    try {
      const updated = await incidentService.updateStatus(selectedIncident.incident.id, nextStatus);
      setSelectedIncident({ ...selectedIncident, incident: updated });
      fetchIncidents();
      if (onApiAction) {
        onApiAction(`PATCH /api/v1/incidents/${selectedIncident.incident.id}/status`, 200, updated);
      }
    } catch (err: unknown) {
      setActionError('Failed to transition incident status (invalid transition).');
      if (onApiAction) {
        onApiAction(`PATCH /api/v1/incidents/${selectedIncident.incident.id}/status`, 'Error / 409', err);
      }
    }
  };

  const handleResolve = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident) return;
    setActionError(null);
    try {
      const updated = await incidentService.resolveIncident(
        selectedIncident.incident.id,
        resolutionSummary,
        rootCause || undefined
      );
      setShowResolveModal(false);
      setResolutionSummary('');
      setRootCause('');
      setSelectedIncident({ ...selectedIncident, incident: updated });
      fetchIncidents();
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/resolve`, 200, updated);
      }
    } catch (err: unknown) {
      setActionError('Failed to resolve incident.');
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/resolve`, 'Error', err);
      }
    }
  };

  const handleClose = async () => {
    if (!selectedIncident) return;
    setActionError(null);
    try {
      const updated = await incidentService.closeIncident(
        selectedIncident.incident.id,
        'Approved incident closure by SOC Manager'
      );
      setSelectedIncident({ ...selectedIncident, incident: updated });
      fetchIncidents();
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/close`, 200, updated);
      }
    } catch (err: unknown) {
      setActionError('Failed to close incident (requires SOC_MANAGER/ADMIN).');
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/close`, 'Error / 403', err);
      }
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !noteContent.trim()) return;
    setActionError(null);
    try {
      const note = await incidentService.addNote(
        selectedIncident.incident.id,
        noteContent,
        noteType
      );
      setSelectedIncident({
        ...selectedIncident,
        notes: [note, ...selectedIncident.notes],
      });
      setNoteContent('');
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/notes`, 201, note);
      }
    } catch (err: unknown) {
      setActionError('Failed to add investigation note.');
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/notes`, 'Error', err);
      }
    }
  };

  const handleLinkAlert = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !linkAlertId.trim()) return;
    setActionError(null);
    try {
      await incidentService.associateAlerts(selectedIncident.incident.id, [linkAlertId.trim()]);
      setLinkAlertId('');
      loadIncidentDetail(selectedIncident.incident.id);
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/alerts`, 200, { success: true });
      }
    } catch (err: unknown) {
      setActionError('Failed to associate alert (check valid UUID and existence).');
      if (onApiAction) {
        onApiAction(`POST /api/v1/incidents/${selectedIncident.incident.id}/alerts`, 'Error', err);
      }
    }
  };

  const handleUnlinkAlert = async (alertId: string) => {
    if (!selectedIncident) return;
    setActionError(null);
    try {
      await incidentService.removeAlertAssociation(selectedIncident.incident.id, alertId);
      setSelectedIncident({
        ...selectedIncident,
        associated_alerts: selectedIncident.associated_alerts.filter((a) => a.id !== alertId),
      });
      if (onApiAction) {
        onApiAction(`DELETE /api/v1/incidents/${selectedIncident.incident.id}/alerts/${alertId}`, 200, { success: true });
      }
    } catch (err: unknown) {
      setActionError('Failed to dissociate alert.');
      if (onApiAction) {
        onApiAction(`DELETE /api/v1/incidents/${selectedIncident.incident.id}/alerts/${alertId}`, 'Error', err);
      }
    }
  };

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionError(null);
    try {
      const created = await incidentService.createIncident(newIncident);
      setShowCreateModal(false);
      setNewIncident({
        title: '',
        description: '',
        severity: 'MEDIUM',
        priority: 'P3',
      });
      fetchIncidents();
      loadIncidentDetail(created.id);
      if (onApiAction) onApiAction('POST /api/v1/incidents', 201, created);
    } catch (err: unknown) {
      setActionError('Failed to create incident.');
      if (onApiAction) onApiAction('POST /api/v1/incidents', 'Error', err);
    }
  };

  const getStatusBadge = (st: IncidentStatus) => {
    switch (st) {
      case 'OPEN':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950/70 text-soc-cyan border border-cyan-800/60 font-bold">OPEN</span>;
      case 'INVESTIGATING':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950/70 text-purple-300 border border-purple-800/60 font-bold">INVESTIGATING</span>;
      case 'CONTAINED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-yellow-950/70 text-yellow-300 border border-yellow-800/60 font-bold">CONTAINED</span>;
      case 'RESOLVED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-950/70 text-soc-emerald border border-emerald-800/60 font-bold">RESOLVED</span>;
      case 'CLOSED':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-500 border border-slate-800 font-bold">CLOSED</span>;
    }
  };

  const getSeverityBadge = (sev: IncidentSeverity) => {
    switch (sev) {
      case 'CRITICAL':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-rose-950/70 text-soc-rose border border-rose-800/60">CRITICAL</span>;
      case 'HIGH':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950/70 text-soc-amber border border-amber-800/60">HIGH</span>;
      case 'MEDIUM':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-yellow-950/70 text-yellow-400 border border-yellow-800/60">MEDIUM</span>;
      case 'LOW':
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-blue-950/70 text-blue-400 border border-blue-800/60">LOW</span>;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="bg-soc-panel border border-soc-border/80 rounded-2xl p-6 shadow-xl">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-xl bg-soc-dark border border-soc-cyan/40 text-soc-cyan">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-soc-text tracking-wide uppercase">
                Active Incident Response Workspace
              </h2>
              <p className="text-xs text-soc-muted">
                Multi-alert correlation, triage notes, containment & lifecycle tracking
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <button
              onClick={fetchIncidents}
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
                <span>Create Incident</span>
              </button>
            )}
          </div>
        </div>

        {/* Filters */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-4 border-t border-soc-border/60">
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
            </select>
          </div>

          <div>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-1.5 text-xs text-soc-text focus:border-soc-cyan focus:outline-none font-mono"
            >
              <option value="">All Statuses</option>
              <option value="OPEN">Open</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="CONTAINED">Contained</option>
              <option value="RESOLVED">Resolved</option>
              <option value="CLOSED">Closed</option>
            </select>
          </div>

          <div className="text-right flex items-center justify-end text-xs font-mono text-soc-muted">
            Total Incidents: <span className="ml-1.5 text-soc-cyan font-bold">{total}</span>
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

      {/* Main Grid: Incidents List & Incident Detail */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Incidents Table / List */}
        <div className={`bg-soc-panel border border-soc-border/80 rounded-2xl shadow-xl overflow-hidden ${selectedIncident ? 'lg:col-span-1' : 'lg:col-span-3'}`}>
          <div className="p-4 border-b border-soc-border bg-soc-dark/40 flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-soc-text font-mono">
              Incident Directory
            </span>
            <span className="text-[11px] font-mono text-soc-muted">{incidents.length} items</span>
          </div>

          <div className="divide-y divide-soc-border/40 max-h-[600px] overflow-y-auto">
            {loading && incidents.length === 0 ? (
              <div className="p-8 text-center text-soc-muted text-xs font-mono">
                <RefreshCw className="w-5 h-5 animate-spin mx-auto mb-2 text-soc-cyan" />
                Loading incidents...
              </div>
            ) : incidents.length === 0 ? (
              <div className="p-8 text-center text-soc-muted text-xs font-mono">
                No incidents match the active filters.
              </div>
            ) : (
              incidents.map((inc) => (
                <div
                  key={inc.id}
                  onClick={() => loadIncidentDetail(inc.id)}
                  className={`p-4 cursor-pointer hover:bg-slate-800/40 transition-colors ${
                    selectedIncident?.incident.id === inc.id ? 'bg-slate-800/70 border-l-4 border-soc-cyan' : ''
                  }`}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="font-mono text-xs font-bold text-soc-cyan">
                      {inc.incident_identifier}
                    </span>
                    <div className="flex items-center space-x-1">
                      {getSeverityBadge(inc.severity)}
                      {getStatusBadge(inc.status)}
                    </div>
                  </div>
                  <h4 className="text-xs font-semibold text-soc-text line-clamp-1 mb-1">
                    {inc.title}
                  </h4>
                  <div className="flex items-center justify-between text-[10px] font-mono text-soc-muted">
                    <span>Priority: {inc.priority}</span>
                    <span>{new Date(inc.created_at).toLocaleDateString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Selected Incident Detail Pane */}
        {selectedIncident && (
          <div className="lg:col-span-2 bg-soc-panel border border-soc-border/80 rounded-2xl shadow-xl p-6 space-y-6">
            {/* Header */}
            <div className="flex items-start justify-between pb-4 border-b border-soc-border">
              <div>
                <div className="flex items-center space-x-2 mb-1">
                  <span className="font-mono text-xs font-bold text-soc-cyan">
                    {selectedIncident.incident.incident_identifier}
                  </span>
                  {getSeverityBadge(selectedIncident.incident.severity)}
                  {getStatusBadge(selectedIncident.incident.status)}
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-soc-muted border border-slate-800">
                    Priority: {selectedIncident.incident.priority}
                  </span>
                </div>
                <h3 className="text-base font-bold text-soc-text">
                  {selectedIncident.incident.title}
                </h3>
                {selectedIncident.incident.description && (
                  <p className="text-xs text-soc-muted mt-1 font-sans">
                    {selectedIncident.incident.description}
                  </p>
                )}
              </div>

              <button
                onClick={() => setSelectedIncident(null)}
                className="text-soc-muted hover:text-soc-text p-1"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Lifecycle Transition Buttons */}
            {canMutate && (
              <div className="bg-soc-dark/60 border border-soc-border/60 rounded-xl p-4 flex flex-wrap items-center justify-between gap-3">
                <span className="text-xs font-mono text-soc-muted">Workflow Actions:</span>
                <div className="flex items-center space-x-2">
                  {selectedIncident.incident.status === 'OPEN' && (
                    <button
                      onClick={() => handleStatusChange('INVESTIGATING')}
                      className="px-3 py-1 rounded-lg bg-purple-950 border border-purple-800 text-purple-300 text-xs font-bold font-mono inline-flex items-center space-x-1.5"
                    >
                      <Play className="w-3 h-3" />
                      <span>Investigate</span>
                    </button>
                  )}

                  {selectedIncident.incident.status === 'INVESTIGATING' && (
                    <button
                      onClick={() => handleStatusChange('CONTAINED')}
                      className="px-3 py-1 rounded-lg bg-yellow-950 border border-yellow-800 text-yellow-300 text-xs font-bold font-mono inline-flex items-center space-x-1.5"
                    >
                      <ShieldAlert className="w-3 h-3" />
                      <span>Mark Contained</span>
                    </button>
                  )}

                  {(selectedIncident.incident.status === 'INVESTIGATING' || selectedIncident.incident.status === 'CONTAINED') && (
                    <button
                      onClick={() => setShowResolveModal(true)}
                      className="px-3 py-1 rounded-lg bg-emerald-950 border border-emerald-800 text-soc-emerald text-xs font-bold font-mono inline-flex items-center space-x-1.5"
                    >
                      <CheckCircle2 className="w-3 h-3" />
                      <span>Resolve Incident</span>
                    </button>
                  )}

                  {isManagerOrAdmin && selectedIncident.incident.status === 'RESOLVED' && (
                    <button
                      onClick={handleClose}
                      className="px-3 py-1 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 text-xs font-bold font-mono inline-flex items-center space-x-1.5 hover:bg-slate-800"
                    >
                      <CheckCheck className="w-3 h-3" />
                      <span>Close Incident</span>
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Associated Alerts Section */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold uppercase tracking-wider text-soc-text font-mono flex items-center space-x-2">
                  <Link className="w-3.5 h-3.5 text-soc-cyan" />
                  <span>Associated Telemetry Alerts ({selectedIncident.associated_alerts.length})</span>
                </h4>
              </div>

              {canMutate && (
                <form onSubmit={handleLinkAlert} className="flex gap-2">
                  <input
                    type="text"
                    placeholder="Paste Alert UUID to correlate with this incident..."
                    value={linkAlertId}
                    onChange={(e) => setLinkAlertId(e.target.value)}
                    className="flex-1 bg-soc-dark border border-soc-border rounded-xl px-3 py-1.5 text-xs font-mono text-soc-text placeholder:text-soc-muted focus:border-soc-cyan focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="px-3 py-1.5 rounded-xl bg-soc-dark hover:bg-slate-800 border border-soc-border text-soc-cyan text-xs font-mono font-bold"
                  >
                    Link Alert
                  </button>
                </form>
              )}

              <div className="space-y-2 max-h-48 overflow-y-auto">
                {selectedIncident.associated_alerts.length === 0 ? (
                  <p className="text-xs font-mono text-soc-muted italic">No alerts linked to this incident yet.</p>
                ) : (
                  selectedIncident.associated_alerts.map((alert) => (
                    <div
                      key={alert.id}
                      className="bg-soc-dark/80 border border-soc-border/60 rounded-xl p-3 flex items-center justify-between"
                    >
                      <div>
                        <div className="flex items-center space-x-2">
                          <span className="font-mono text-[11px] text-soc-cyan font-bold">{alert.alert_identifier}</span>
                          <span className="text-[10px] font-mono text-soc-muted">[{alert.source}]</span>
                        </div>
                        <p className="text-xs text-soc-text line-clamp-1 font-semibold">{alert.title}</p>
                      </div>

                      {canMutate && (
                        <button
                          onClick={() => handleUnlinkAlert(alert.id)}
                          title="Dissociate alert"
                          className="p-1 text-soc-muted hover:text-soc-rose transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Investigation Notes Thread */}
            <div className="space-y-3 pt-3 border-t border-soc-border">
              <h4 className="text-xs font-bold uppercase tracking-wider text-soc-text font-mono flex items-center space-x-2">
                <MessageSquare className="w-3.5 h-3.5 text-soc-cyan" />
                <span>Investigation & Forensics Notes ({selectedIncident.notes.length})</span>
              </h4>

              {canMutate && (
                <form onSubmit={handleAddNote} className="space-y-2">
                  <div className="flex gap-2">
                    <select
                      value={noteType}
                      onChange={(e) => setNoteType(e.target.value)}
                      className="bg-soc-dark border border-soc-border rounded-xl px-2.5 py-1.5 text-xs font-mono text-soc-text focus:border-soc-cyan focus:outline-none"
                    >
                      <option value="INVESTIGATION">Investigation</option>
                      <option value="TRIAGE">Triage</option>
                      <option value="CONTAINMENT">Containment</option>
                      <option value="REMEDIATION">Remediation</option>
                      <option value="GENERAL">General</option>
                    </select>

                    <input
                      type="text"
                      required
                      placeholder="Add an investigation finding or action note..."
                      value={noteContent}
                      onChange={(e) => setNoteContent(e.target.value)}
                      className="flex-1 bg-soc-dark border border-soc-border rounded-xl px-3 py-1.5 text-xs text-soc-text focus:border-soc-cyan focus:outline-none"
                    />

                    <button
                      type="submit"
                      className="px-4 py-1.5 rounded-xl bg-soc-cyan text-soc-dark font-bold text-xs font-mono hover:bg-cyan-400"
                    >
                      Post Note
                    </button>
                  </div>
                </form>
              )}

              <div className="space-y-2.5 max-h-56 overflow-y-auto">
                {selectedIncident.notes.length === 0 ? (
                  <p className="text-xs font-mono text-soc-muted italic">No investigation notes posted yet.</p>
                ) : (
                  selectedIncident.notes.map((note) => (
                    <div key={note.id} className="bg-soc-dark/60 border border-soc-border/60 rounded-xl p-3 space-y-1">
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="px-2 py-0.5 rounded bg-soc-panel border border-soc-border text-soc-cyan font-bold">
                          {note.note_type}
                        </span>
                        <span className="text-soc-muted">{new Date(note.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-xs text-soc-text font-sans leading-relaxed">{note.content}</p>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Create Incident Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="bg-soc-panel border border-soc-border rounded-2xl p-6 max-w-lg w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-soc-border">
              <h3 className="text-sm font-bold uppercase tracking-wider text-soc-text font-mono">
                Initialize Security Incident Case
              </h3>
              <button onClick={() => setShowCreateModal(false)} className="text-soc-muted hover:text-soc-text">
                &times;
              </button>
            </div>

            <form onSubmit={handleCreateIncident} className="space-y-4 text-xs font-mono">
              <div>
                <label className="block text-soc-muted mb-1">Title *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Distributed Credential Stuffing & Account Takeover"
                  value={newIncident.title}
                  onChange={(e) => setNewIncident({ ...newIncident, title: e.target.value })}
                  className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-soc-muted mb-1">Severity</label>
                  <select
                    value={newIncident.severity}
                    onChange={(e) => setNewIncident({ ...newIncident, severity: e.target.value as IncidentSeverity })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  >
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>

                <div>
                  <label className="block text-soc-muted mb-1">Priority</label>
                  <select
                    value={newIncident.priority}
                    onChange={(e) => setNewIncident({ ...newIncident, priority: e.target.value as IncidentPriority })}
                    className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                  >
                    <option value="P1">P1 - Critical Outage / Breach</option>
                    <option value="P2">P2 - Major Threat</option>
                    <option value="P3">P3 - Standard Incident</option>
                    <option value="P4">P4 - Low Risk</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-soc-muted mb-1">Description</label>
                <textarea
                  rows={3}
                  placeholder="Provide executive description and scope of the incident..."
                  value={newIncident.description}
                  onChange={(e) => setNewIncident({ ...newIncident, description: e.target.value })}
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
                  Create Incident
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Resolve Incident Modal */}
      {showResolveModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="bg-soc-panel border border-soc-border rounded-2xl p-6 max-w-lg w-full shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-soc-border">
              <h3 className="text-sm font-bold uppercase tracking-wider text-soc-text font-mono">
                Resolve Incident & Record RCA
              </h3>
              <button onClick={() => setShowResolveModal(false)} className="text-soc-muted hover:text-soc-text">
                &times;
              </button>
            </div>

            <form onSubmit={handleResolve} className="space-y-4 text-xs font-mono">
              <div>
                <label className="block text-soc-muted mb-1">Resolution Summary *</label>
                <textarea
                  rows={3}
                  required
                  placeholder="Describe how the threat was remediated..."
                  value={resolutionSummary}
                  onChange={(e) => setResolutionSummary(e.target.value)}
                  className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none font-sans text-xs"
                />
              </div>

              <div>
                <label className="block text-soc-muted mb-1">Root Cause Analysis (Optional)</label>
                <input
                  type="text"
                  placeholder="e.g. Exploited CVE-2024-XXXX on unpatched DMZ web server"
                  value={rootCause}
                  onChange={(e) => setRootCause(e.target.value)}
                  className="w-full bg-soc-dark border border-soc-border rounded-xl px-3 py-2 text-soc-text focus:border-soc-cyan focus:outline-none"
                />
              </div>

              <div className="flex justify-end space-x-3 pt-3 border-t border-soc-border">
                <button
                  type="button"
                  onClick={() => setShowResolveModal(false)}
                  className="px-4 py-2 rounded-xl bg-soc-dark hover:bg-slate-800 text-soc-muted text-xs font-mono"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-soc-emerald text-soc-dark hover:bg-emerald-400 font-bold text-xs font-mono"
                >
                  Confirm Resolution
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
