import api from './api';
import {
  AuthResponse,
  ChangePasswordRequest,
  LoginRequest,
  RegisterRequest,
  SetupStatusResponse,
  SocRole,
  User,
} from '../types/auth';

export const authService = {
  async getSetupStatus(): Promise<SetupStatusResponse> {
    const response = await api.get<SetupStatusResponse>('/auth/setup-status');
    return response.data;
  },

  async login(credentials: LoginRequest): Promise<AuthResponse> {
    const response = await api.post<AuthResponse>('/auth/login', credentials);
    return response.data;
  },

  async logout(): Promise<void> {
    try {
      await api.post('/auth/logout');
    } finally {
      localStorage.removeItem('soc_auth_token');
      localStorage.removeItem('soc_auth_user');
    }
  },

  async changePassword(data: ChangePasswordRequest): Promise<{ success: boolean; message: string }> {
    const response = await api.post<{ success: boolean; message: string }>('/auth/change-password', data);
    return response.data;
  },

  async getMe(): Promise<User> {
    const response = await api.get<User>('/auth/me');
    return response.data;
  },

  async getUsers(): Promise<User[]> {
    const response = await api.get<User[]>('/users');
    return response.data;
  },

  async updateUserStatus(userId: string, isActive: boolean): Promise<User> {
    const response = await api.patch<User>(`/users/${userId}/status`, {
      is_active: isActive,
    });
    return response.data;
  },

  async updateUserRoles(userId: string, roles: SocRole[]): Promise<User> {
    const response = await api.put<User>(`/users/${userId}/roles`, {
      roles,
    });
    return response.data;
  },

  async registerUser(data: RegisterRequest): Promise<User> {
    const response = await api.post<User>('/auth/register', data);
    return response.data;
  },
};
