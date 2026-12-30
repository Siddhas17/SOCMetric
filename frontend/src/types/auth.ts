export type SocRole = 'ADMIN' | 'SOC_MANAGER' | 'SECURITY_ANALYST' | 'VIEWER';

export interface User {
  id: string;
  username: string;
  email: string;
  full_name: string | null;
  is_active: boolean;
  roles: SocRole[];
  must_change_password?: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface AuthResponse {
  token: string;
  token_type: string;
  expires_at?: number;
  expires_in?: number;
  must_change_password?: boolean;
  user: User;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface RegisterRequest {
  username: string;
  email: string;
  password: string;
  full_name?: string;
  roles?: SocRole[];
}

export interface UpdateStatusRequest {
  is_active: boolean;
}

export interface UpdateRolesRequest {
  roles: SocRole[];
}

export interface SetupStatusResponse {
  setup_required: boolean;
  message: string;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
  confirm_password: string;
}

export interface ApiErrorResponse {
  error: {
    code: string;
    message: string;
    timestamp: string;
  };
}
