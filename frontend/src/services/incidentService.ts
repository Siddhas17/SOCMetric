import api from './api';
import {
  Incident,
  IncidentDetail,
  IncidentNote,
  CreateIncidentPayload,
  IncidentSeverity,
  IncidentPriority,
  IncidentStatus,
} from '../types/incident';
import { PaginatedResponse } from '../types/alert';

export const incidentService = {
  getIncidents: async (params?: {
    severity?: IncidentSeverity;
    priority?: IncidentPriority;
    status?: IncidentStatus;
    page?: number;
    per_page?: number;
  }): Promise<PaginatedResponse<Incident>> => {
    const res = await api.get<PaginatedResponse<Incident>>('/incidents', { params });
    return res.data;
  },

  getIncidentById: async (id: string): Promise<IncidentDetail> => {
    const res = await api.get<IncidentDetail>(`/incidents/${id}`);
    return res.data;
  },

  createIncident: async (payload: CreateIncidentPayload): Promise<Incident> => {
    const res = await api.post<Incident>('/incidents', payload);
    return res.data;
  },

  updateStatus: async (id: string, status: IncidentStatus, notes?: string): Promise<Incident> => {
    const res = await api.patch<Incident>(`/incidents/${id}/status`, { status, notes });
    return res.data;
  },

  assignIncident: async (id: string, analyst_id: string | null): Promise<Incident> => {
    const res = await api.patch<Incident>(`/incidents/${id}/assign`, { analyst_id });
    return res.data;
  },

  associateAlerts: async (id: string, alert_ids: string[]): Promise<{ associated_count: number }> => {
    const res = await api.post<{ associated_count: number }>(`/incidents/${id}/alerts`, { alert_ids });
    return res.data;
  },

  removeAlertAssociation: async (id: string, alert_id: string): Promise<void> => {
    await api.delete(`/incidents/${id}/alerts/${alert_id}`);
  },

  addNote: async (id: string, content: string, note_type?: string): Promise<IncidentNote> => {
    const res = await api.post<IncidentNote>(`/incidents/${id}/notes`, { content, note_type });
    return res.data;
  },

  resolveIncident: async (id: string, resolution_summary: string, root_cause?: string): Promise<Incident> => {
    const res = await api.post<Incident>(`/incidents/${id}/resolve`, { resolution_summary, root_cause });
    return res.data;
  },

  closeIncident: async (id: string, notes?: string): Promise<Incident> => {
    const res = await api.post<Incident>(`/incidents/${id}/close`, { notes });
    return res.data;
  },
};
