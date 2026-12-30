import api from './api';
import { Alert, CreateAlertPayload, PaginatedResponse, AlertSeverity, AlertStatus } from '../types/alert';

export const alertService = {
  getAlerts: async (params?: {
    severity?: AlertSeverity;
    status?: AlertStatus;
    source?: string;
    page?: number;
    per_page?: number;
  }): Promise<PaginatedResponse<Alert>> => {
    const res = await api.get<PaginatedResponse<Alert>>('/alerts', { params });
    return res.data;
  },

  getAlertById: async (id: string): Promise<Alert> => {
    const res = await api.get<Alert>(`/alerts/${id}`);
    return res.data;
  },

  createAlert: async (payload: CreateAlertPayload): Promise<Alert> => {
    const res = await api.post<Alert>('/alerts', payload);
    return res.data;
  },

  updateStatus: async (id: string, status: AlertStatus, reason?: string): Promise<Alert> => {
    const res = await api.patch<Alert>(`/alerts/${id}/status`, { status, reason });
    return res.data;
  },

  assignAlert: async (id: string, analyst_id: string | null): Promise<Alert> => {
    const res = await api.patch<Alert>(`/alerts/${id}/assign`, { analyst_id });
    return res.data;
  },

  acknowledgeAlert: async (id: string): Promise<Alert> => {
    const res = await api.post<Alert>(`/alerts/${id}/acknowledge`);
    return res.data;
  },

  resolveAlert: async (id: string): Promise<Alert> => {
    const res = await api.post<Alert>(`/alerts/${id}/resolve`);
    return res.data;
  },

  closeAlert: async (id: string): Promise<Alert> => {
    const res = await api.post<Alert>(`/alerts/${id}/close`);
    return res.data;
  },
};
