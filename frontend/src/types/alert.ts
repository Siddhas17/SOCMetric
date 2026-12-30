export type AlertSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type AlertStatus = 'NEW' | 'ACKNOWLEDGED' | 'IN_PROGRESS' | 'RESOLVED' | 'CLOSED';

export interface Alert {
  id: string;
  alert_identifier: string;
  title: string;
  description?: string;
  source: string;
  source_type: string;
  detection_timestamp: string;
  severity: AlertSeverity;
  category: string;
  assigned_analyst_id?: string;
  status: AlertStatus;
  confidence_score: number;
  related_incident_id?: string;
  classification?: string;
  is_simulated: boolean;
  metadata: Record<string, unknown>;
  created_by_user_id?: string;
  acknowledgement_timestamp?: string;
  resolution_timestamp?: string;
  closure_timestamp?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateAlertPayload {
  title: string;
  description?: string;
  source: string;
  source_type?: string;
  severity?: AlertSeverity;
  category?: string;
  confidence_score?: number;
  assigned_analyst_id?: string;
  metadata?: Record<string, unknown>;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}
