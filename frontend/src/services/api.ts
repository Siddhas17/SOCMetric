import axios from 'axios';

const api = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '/api/v1',
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('soc_auth_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      // Clear token if expired or invalid
      localStorage.removeItem('soc_auth_token');
      localStorage.removeItem('soc_auth_user');
      // Dispatch custom event for auth listeners
      window.dispatchEvent(new CustomEvent('soc:unauthorized'));
    } else if (
      error.response?.status === 403 &&
      error.response?.data?.error?.code === 'PASSWORD_CHANGE_REQUIRED'
    ) {
      const storedUser = localStorage.getItem('soc_auth_user');
      if (storedUser) {
        try {
          const parsed = JSON.parse(storedUser);
          parsed.must_change_password = true;
          localStorage.setItem('soc_auth_user', JSON.stringify(parsed));
        } catch {
          // ignore malformed localStorage state
        }
      }
      window.dispatchEvent(new CustomEvent('soc:password_change_required'));
    }
    return Promise.reject(error);
  }
);

export default api;
