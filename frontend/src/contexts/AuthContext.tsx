import React, {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  ReactNode,
} from 'react';
import { AuthResponse, User, SocRole, LoginRequest } from '../types/auth';
import { authService } from '../services/authService';

interface AuthContextType {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (credentials: LoginRequest) => Promise<AuthResponse>;
  logout: () => Promise<void>;
  clearLocalSession: () => void;
  hasRole: (role: SocRole) => boolean;
  hasAnyRole: (roles: SocRole[]) => boolean;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const TOKEN_KEY = 'soc_auth_token';
const USER_KEY = 'soc_auth_user';

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [user, setUser] = useState<User | null>(() => {
    const savedUser = localStorage.getItem(USER_KEY);
    if (savedUser) {
      try {
        return JSON.parse(savedUser) as User;
      } catch {
        return null;
      }
    }
    return null;
  });
  const [isLoading, setIsLoading] = useState<boolean>(true);

  const clearLocalSession = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setToken(null);
    setUser(null);
  }, []);

  // Validate session on load
  const verifySession = useCallback(async () => {
    const savedToken = localStorage.getItem(TOKEN_KEY);
    if (!savedToken) {
      setIsLoading(false);
      return;
    }

    try {
      const currentUser = await authService.getMe();
      setUser(currentUser);
      localStorage.setItem(USER_KEY, JSON.stringify(currentUser));
    } catch {
      clearLocalSession();
    } finally {
      setIsLoading(false);
    }
  }, [clearLocalSession]);

  useEffect(() => {
    verifySession();

    const handleUnauthorized = () => {
      clearLocalSession();
    };

    const handlePasswordChangeRequired = () => {
      setUser((prev) => {
        if (prev) {
          const updated = { ...prev, must_change_password: true };
          localStorage.setItem(USER_KEY, JSON.stringify(updated));
          return updated;
        }
        const raw = localStorage.getItem(USER_KEY);
        if (!raw) return prev;
        try {
          const parsed = JSON.parse(raw) as User;
          const updated = { ...parsed, must_change_password: true };
          localStorage.setItem(USER_KEY, JSON.stringify(updated));
          return updated;
        } catch {
          return prev;
        }
      });
    };

    window.addEventListener('soc:unauthorized', handleUnauthorized);
    window.addEventListener('soc:password_change_required', handlePasswordChangeRequired);
    return () => {
      window.removeEventListener('soc:unauthorized', handleUnauthorized);
      window.removeEventListener('soc:password_change_required', handlePasswordChangeRequired);
    };
  }, [verifySession, clearLocalSession]);

  const login = async (credentials: LoginRequest): Promise<AuthResponse> => {
    setIsLoading(true);
    try {
      const response = await authService.login(credentials);
      const syncedUser: User = {
        ...response.user,
        must_change_password: Boolean(
          response.must_change_password || response.user.must_change_password
        ),
      };
      localStorage.setItem(TOKEN_KEY, response.token);
      localStorage.setItem(USER_KEY, JSON.stringify(syncedUser));
      setToken(response.token);
      setUser(syncedUser);
      return {
        ...response,
        user: syncedUser,
      };
    } finally {
      setIsLoading(false);
    }
  };

  const logout = async () => {
    setIsLoading(true);
    try {
      await authService.logout();
    } finally {
      clearLocalSession();
      setIsLoading(false);
    }
  };

  const hasRole = (role: SocRole): boolean => {
    return user?.roles.includes(role) ?? false;
  };

  const hasAnyRole = (roles: SocRole[]): boolean => {
    if (!user) return false;
    return roles.some((role) => user.roles.includes(role));
  };

  const refreshUser = async () => {
    if (!token) return;
    try {
      const currentUser = await authService.getMe();
      setUser(currentUser);
      localStorage.setItem(USER_KEY, JSON.stringify(currentUser));
    } catch {
      // Session may have expired
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!token && !!user,
        isLoading,
        login,
        logout,
        clearLocalSession,
        hasRole,
        hasAnyRole,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
