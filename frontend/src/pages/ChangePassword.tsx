import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import {
  Shield,
  Lock,
  Eye,
  EyeOff,
  AlertTriangle,
  Loader2,
  KeyRound,
  LogOut,
  CheckCircle2,
  Circle,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { authService } from '../services/authService';

const getPasswordChecks = (password: string) => {
  const utf8Bytes = new TextEncoder().encode(password).length;
  return {
    minLength: password.length >= 12,
    maxBytes: utf8Bytes <= 128,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasDigit: /[0-9]/.test(password),
    hasSpecial: /[^A-Za-z0-9]/.test(password),
  };
};

export const ChangePassword: React.FC = () => {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const { user, logout, clearLocalSession } = useAuth();
  const navigate = useNavigate();

  const checks = getPasswordChecks(newPassword);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (!currentPassword) {
      setErrorMessage('Enter your current temporary passphrase.');
      return;
    }

    if (newPassword !== confirmNewPassword) {
      setErrorMessage('New passphrase and confirmation do not match.');
      return;
    }

    if (newPassword === currentPassword) {
      setErrorMessage('New passphrase must differ from your current passphrase.');
      return;
    }

    if (!checks.minLength || !checks.maxBytes) {
      setErrorMessage('Passphrase must be at least 12 characters and at most 128 UTF-8 bytes.');
      return;
    }

    if (!checks.hasUpper || !checks.hasLower || !checks.hasDigit || !checks.hasSpecial) {
      setErrorMessage(
        'Passphrase must include uppercase, lowercase, numeric digit, and special symbol characters.'
      );
      return;
    }

    setIsSubmitting(true);
    try {
      await authService.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmNewPassword,
      });

      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');

      // Backend rotates token_version and revokes the current token inside the same transaction.
      // Clear local session state immediately and require a fresh login with the new credentials.
      clearLocalSession();
      navigate('/login', {
        replace: true,
        state: { passwordRotated: true },
      });
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const msg = err.response?.data?.error?.message;
        setErrorMessage(msg || 'Credential rotation failed. Verify your current passphrase and policy rules.');
      } else {
        setErrorMessage('An unexpected error occurred while rotating credentials.');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleSignOut = async () => {
    setIsSubmitting(true);
    try {
      await logout();
    } finally {
      setIsSubmitting(false);
      navigate('/login', { replace: true });
    }
  };

  const requirements = [
    { label: 'At least 12 characters (max 128 UTF-8 bytes)', met: checks.minLength && checks.maxBytes },
    { label: 'Uppercase letter (A-Z)', met: checks.hasUpper },
    { label: 'Lowercase letter (a-z)', met: checks.hasLower },
    { label: 'Numeric digit (0-9)', met: checks.hasDigit },
    { label: 'Special character (symbol)', met: checks.hasSpecial },
  ];

  return (
    <div className="min-h-screen bg-soc-dark flex flex-col justify-center items-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-30 pointer-events-none" />
      <div className="absolute -top-40 -left-40 w-96 h-96 bg-soc-amber/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-soc-cyan/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md relative z-10">
        <div className="text-center mb-6">
          <div className="inline-flex items-center justify-center p-3 rounded-2xl bg-soc-panel border border-soc-amber/40 shadow-lg mb-4">
            <Shield className="w-10 h-10 text-soc-amber" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-soc-text uppercase">
            Mandatory Credential Rotation
          </h1>
          <p className="text-xs text-soc-muted font-mono mt-1">
            Operator: <span className="text-soc-cyan">{user?.username || 'authenticated-user'}</span>
          </p>
        </div>

        <div className="bg-soc-panel/90 backdrop-blur-md border border-soc-border/80 rounded-2xl p-8 shadow-2xl">
          <div className="mb-5 p-3.5 bg-soc-amber/10 border border-soc-amber/30 rounded-xl text-xs text-soc-amber leading-relaxed">
            <strong>Security Enforcement Active:</strong> Protected SOC dashboards and APIs remain blocked until you rotate your passphrase. Rotating invalidates your temporary session and requires a fresh sign-in.
          </div>

          {errorMessage && (
            <div className="mb-5 p-3.5 bg-soc-rose/10 border border-soc-rose/40 rounded-xl flex items-start space-x-3 text-soc-rose text-sm">
              <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              <div className="flex-1 text-xs leading-relaxed">{errorMessage}</div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-soc-muted uppercase tracking-wider mb-1.5">
                Current Temporary Passphrase
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-soc-muted">
                  <KeyRound className="w-4 h-4" />
                </div>
                <input
                  type={showCurrentPassword ? 'text' : 'password'}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                  placeholder="Enter current passphrase"
                  required
                  className="w-full pl-10 pr-11 py-2.5 bg-soc-dark border border-soc-border rounded-xl text-sm text-soc-text placeholder-slate-500 focus:outline-none focus:border-soc-cyan focus:ring-1 focus:ring-soc-cyan"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrentPassword(!showCurrentPassword)}
                  className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-soc-muted hover:text-soc-text transition-colors"
                  aria-label={showCurrentPassword ? 'Hide current passphrase' : 'Show current passphrase'}
                >
                  {showCurrentPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-soc-muted uppercase tracking-wider mb-1.5">
                New Passphrase
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-soc-muted">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  type={showNewPassword ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="Minimum 12 characters"
                  required
                  className="w-full pl-10 pr-11 py-2.5 bg-soc-dark border border-soc-border rounded-xl text-sm text-soc-text placeholder-slate-500 focus:outline-none focus:border-soc-cyan focus:ring-1 focus:ring-soc-cyan"
                />
                <button
                  type="button"
                  onClick={() => setShowNewPassword(!showNewPassword)}
                  className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-soc-muted hover:text-soc-text transition-colors"
                  aria-label={showNewPassword ? 'Hide new passphrase' : 'Show new passphrase'}
                >
                  {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-soc-muted uppercase tracking-wider mb-1.5">
                Confirm New Passphrase
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-soc-muted">
                  <Lock className="w-4 h-4" />
                </div>
                <input
                  type="password"
                  value={confirmNewPassword}
                  onChange={(e) => setConfirmNewPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="Re-enter new passphrase"
                  required
                  className="w-full pl-10 pr-4 py-2.5 bg-soc-dark border border-soc-border rounded-xl text-sm text-soc-text placeholder-slate-500 focus:outline-none focus:border-soc-cyan focus:ring-1 focus:ring-soc-cyan"
                />
              </div>
            </div>

            <div className="bg-soc-dark/70 border border-soc-border/60 rounded-xl p-3 space-y-1.5">
              {requirements.map((req) => (
                <div key={req.label} className="flex items-center space-x-2 text-xs">
                  {req.met ? (
                    <CheckCircle2 className="w-3.5 h-3.5 text-soc-emerald flex-shrink-0" />
                  ) : (
                    <Circle className="w-3.5 h-3.5 text-soc-muted flex-shrink-0" />
                  )}
                  <span className={req.met ? 'text-soc-emerald' : 'text-soc-muted'}>
                    {req.label}
                  </span>
                </div>
              ))}
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="w-full py-3 px-4 bg-soc-cyan hover:bg-cyan-400 text-slate-950 font-bold rounded-xl text-sm tracking-wide transition-all shadow-lg flex items-center justify-center space-x-2 disabled:opacity-50"
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>ROTATING CREDENTIALS...</span>
                </>
              ) : (
                <span>ROTATE PASSPHRASE &amp; SIGN IN</span>
              )}
            </button>
          </form>

          <button
            type="button"
            onClick={handleSignOut}
            disabled={isSubmitting}
            className="w-full mt-4 py-2 px-4 border border-soc-border hover:bg-soc-dark text-soc-muted hover:text-soc-text rounded-xl text-xs font-medium transition-colors flex items-center justify-center space-x-2"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </div>
    </div>
  );
};

export default ChangePassword;
