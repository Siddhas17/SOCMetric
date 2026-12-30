import React from 'react';
import { Navigate, useLocation, Outlet } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { SocRole } from '../types/auth';
import { ShieldAlert, ShieldCheck } from 'lucide-react';

interface ProtectedRouteProps {
  allowedRoles?: SocRole[];
  allowMustChangePassword?: boolean;
  children?: React.ReactNode;
}

export const ProtectedRoute: React.FC<ProtectedRouteProps> = ({
  allowedRoles,
  allowMustChangePassword = false,
  children,
}) => {
  const { isAuthenticated, isLoading, user, hasAnyRole } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="min-h-screen bg-soc-dark flex flex-col items-center justify-center p-4">
        <div className="relative flex items-center justify-center">
          <div className="w-16 h-16 border-4 border-soc-cyan/20 border-t-soc-cyan rounded-full animate-spin"></div>
          <ShieldCheck className="w-6 h-6 text-soc-cyan absolute" />
        </div>
        <p className="mt-4 text-soc-muted text-sm tracking-wider uppercase font-mono">
          Verifying Security Clearance...
        </p>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (user?.must_change_password && !allowMustChangePassword) {
    return <Navigate to="/change-password" state={{ from: location }} replace />;
  }

  if (!user?.must_change_password && allowMustChangePassword) {
    return <Navigate to="/" replace />;
  }

  if (allowedRoles && allowedRoles.length > 0 && !hasAnyRole(allowedRoles)) {
    return (
      <div className="min-h-screen bg-soc-dark flex items-center justify-center p-4">
        <div className="max-w-md w-full bg-soc-panel border border-soc-rose/40 rounded-xl p-8 text-center shadow-2xl">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-soc-rose/10 text-soc-rose mb-4 border border-soc-rose/30">
            <ShieldAlert className="w-8 h-8" />
          </div>
          <h2 className="text-xl font-bold text-soc-text tracking-wide mb-2">
            Access Denied (403 Forbidden)
          </h2>
          <p className="text-soc-muted text-sm mb-6 leading-relaxed">
            Your current assigned roles do not meet the security clearance required to access this resource.
          </p>
          <div className="bg-soc-dark/80 rounded-lg p-4 mb-6 border border-soc-border text-left font-mono text-xs space-y-2">
            <div>
              <span className="text-soc-muted">Required Clearance: </span>
              <span className="text-soc-cyan font-semibold">{allowedRoles.join(' | ')}</span>
            </div>
            <div>
              <span className="text-soc-muted">Your Roles: </span>
              <span className="text-soc-rose font-semibold">
                {user?.roles?.length ? user.roles.join(', ') : 'None'}
              </span>
            </div>
          </div>
          <button
            onClick={() => window.history.back()}
            className="w-full py-2.5 px-4 bg-soc-border hover:bg-slate-700 text-soc-text rounded-lg text-sm font-medium transition-colors"
          >
            Return to Previous Screen
          </button>
        </div>
      </div>
    );
  }

  return children ? <>{children}</> : <Outlet />;
};

export default ProtectedRoute;
