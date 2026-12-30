import { Alert } from './alert';

export type IncidentSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type IncidentPriority = 'P1' | 'P2' | 'P3' | 'P4';
export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED' | 'CLOSED';
export type IncidentNoteType = 'INVESTIGATION' | 'TRIAGE' | 'CONTAINMENT' | 'REMEDIATION' | 'GENERAL';

export interface Incident {
  id: string;
  incident_identifier: string;
  title: string;
  description?: string;
  severity: IncidentSeverity;
  priority: IncidentPriority;
  status: IncidentStatus;
  assigned_analyst_id?: string;
  sla_policy_id?: string;
  detection_timestamp: string;
  acknowledgement_timestamp?: string;
  containment_timestamp?: string;
  resolution_timestamp?: string;
  closure_timestamp?: string;
  sla_compliance_status: string;
  root_cause?: string;
  resolution_notes?: string;
  resolution_summary?: string;
  is_simulated: boolean;
  metadata: Record<string, unknown>;
  created_by_user_id?: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentNote {
  id: string;
  incident_id: string;
  user_id?: string;
  note_type: string;
  content: string;
  created_at: string;
}

export interface IncidentTimelineEntry {
  id: string;
  incident_id: string;
  transition_type: string;
  previous_status?: string;
  new_status: string;
  performed_by_user_id?: string;
  notes?: string;
  created_at: string;
}

export interface IncidentDetail {
  incident: Incident;
  associated_alerts: Alert[];
  notes: IncidentNote[];
  timeline: IncidentTimelineEntry[];
}

export interface CreateIncidentPayload {
  title: string;
  description?: string;
  severity?: IncidentSeverity;
  priority?: IncidentPriority;
  assigned_analyst_id?: string;
  alert_ids?: string[];
  metadata?: Record<string, unknown>;
}
