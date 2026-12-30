import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import { authService } from '../services/authService';
import {
  Shield,
  Lock,
  User as UserIcon,
  Eye,
  EyeOff,
  AlertTriangle,
  Loader2,
  KeyRound,
  ShieldAlert,
  CheckCircle,
  Terminal,
  RefreshCw,
} from 'lucide-react';
import axios from 'axios';

interface LoginLocationState {
  from?: { pathname: string };
  passwordRotated?: boolean;
}

export const Login: React.FC = () => {
  const location = useLocation();
  const locationState = location.state as LoginLocationState | null;

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(
    locationState?.passwordRotated
      ? 'Credentials rotated and prior session invalidated. Sign in with your new passphrase.'
      : null
  );
  const [isSubmitting, setIsSubmitting] = useState(false);

  const [setupRequired, setSetupRequired] = useState<boolean>(false);
  const [setupStatusMessage, setSetupStatusMessage] = useState<string>('');
  const [checkingSetup, setCheckingSetup] = useState<boolean>(true);
  const [allowLoginFallback, setAllowLoginFallback] = useState<boolean>(false);

  const { login } = useAuth();
  const navigate = useNavigate();

  const rawFrom = locationState?.from?.pathname;
  const from = rawFrom && rawFrom !== '/change-password' ? rawFrom : '/';

  const probeSetupStatus = useCallback(async () => {
    setCheckingSetup(true);
    try {
      const res = await authService.getSetupStatus();
      setSetupRequired(res.setup_required);
      setSetupStatusMessage(res.message);
      if (!res.setup_required) {
        setAllowLoginFallback(false);
      }
    } catch {
      // Keep login accessible if status probe fails transiently
      setSetupRequired(false);
    } finally {
      setCheckingSetup(false);
    }
  }, []);

  useEffect(() => {
    probeSetupStatus();
  }, [probeSetupStatus]);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setSuccessMessage(null);

    const trimmedUsername = username.trim();
    if (!trimmedUsername || !password) {
      setErrorMessage('Please enter both your identifier and passphrase.');
      return;
    }

    setIsSubmitting(true);
    try {
      const authRes = await login({ username: trimmedUsername, password });
      setPassword('');
      if (authRes.must_change_password || authRes.user.must_change_password) {
        navigate('/change-password', { replace: true, state: { from } });
      } else {
        navigate(from, { replace: true });
      }
    } catch (err: unknown) {
      if (axios.isAxiosError(err)) {
        const status = err.response?.status;
        const msg = err.response?.data?.error?.message;

        if (status === 401) {
          setErrorMessage(msg || 'Invalid operator credentials or inactive account.');
        } else if (status === 403) {
          setErrorMessage(msg || 'Clearance denied. Account may be locked or inactive.');
        } else if (err.code === 'ERR_NETWORK') {
          setErrorMessage(
            'Unable to reach the backend authentication cluster. Verify network connectivity.'
          );
        } else {
          setErrorMessage(msg || 'Authentication failed. Please check your credentials.');
        }
      } else {
        setErrorMessage('An unexpected error occurred during security clearance verification.');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const showSetupInstructions = setupRequired && !allowLoginFallback;

  return (
    <div className="min-h-screen bg-soc-dark flex flex-col justify-center items-center p-4 relative overflow-hidden">
      {/* Background Cyber Grid Accent */}
      <div className="absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-30 pointer-events-none" />

      {/* Cyber Glowing Ambient */}
      <div className="absolute -top-40 -left-40 w-96 h-96 bg-soc-cyan/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-cyan-700/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md relative z-10">
        {/* Header / Brand */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center p-3 rounded-2xl bg-soc-panel border border-soc-cyan/30 shadow-lg shadow-cyan-950/40 mb-4">
            <Shield className="w-10 h-10 text-soc-cyan" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-soc-text uppercase">
            SOC Ops Sentinel
          </h1>
          <p className="text-xs text-soc-muted tracking-widest uppercase font-mono mt-1">
            Performance Assessment &amp; Analytics Platform
          </p>
        </div>

        {/* First-Time CLI Onboarding Notice */}
        {setupRequired && (
          <div className="mb-4 p-3 bg-amber-950/40 border border-amber-800/60 rounded-xl flex items-center justify-between text-xs text-soc-amber font-mono">
            <span className="flex items-center space-x-1.5">
              <ShieldAlert className="w-4 h-4 flex-shrink-0" />
              <span>CLI Administrator Initialization Required</span>
            </span>
            <button
              type="button"
              onClick={probeSetupStatus}
              disabled={checkingSetup}
              className="text-soc-cyan underline hover:text-white disabled:opacity-50"
            >
              Re-check
            </button>
          </div>
        )}

        {/* Main Card */}
        <div className="bg-soc-panel/90 backdrop-blur-md border border-soc-border/80 rounded-2xl p-8 shadow-2xl">
          <div className="mb-6 flex items-center justify-between border-b border-soc-border/60 pb-4">
            <div>
              <h2 className="text-lg font-semibold text-soc-text">
                {showSetupInstructions ? 'Out-of-Band Initialization' : 'Security Clearance Login'}
              </h2>
              <p className="text-xs text-soc-muted">
                {showSetupInstructions
                  ? 'Browser onboarding is retired; run setup CLI on the host'
                  : 'Sign in with your assigned SOC credentials'}
              </p>
            </div>
            <div className="flex items-center space-x-1.5 text-xs text-soc-emerald bg-emerald-950/40 border border-emerald-800/40 px-2.5 py-1 rounded-full font-mono">
              <span className="w-2 h-2 rounded-full bg-soc-emerald animate-pulse" />
              <span>{checkingSetup ? 'PROBING...' : 'ONLINE'}</span>
            </div>
          </div>

          {/* Success Banner */}
          {successMessage && (
            <div className="mb-6 p-3.5 bg-soc-emerald/10 border border-soc-emerald/40 rounded-xl flex items-start space-x-3 text-soc-emerald text-sm">
              <CheckCircle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              <div className="flex-1 text-xs leading-relaxed">{successMessage}</div>
            </div>
          )}

          {/* Error Banner */}
          {errorMessage && (
            <div className="mb-6 p-3.5 bg-soc-rose/10 border border-soc-rose/40 rounded-xl flex items-start space-x-3 text-soc-rose text-sm">
              <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              <div className="flex-1 text-xs leading-relaxed">{errorMessage}</div>
            </div>
          )}

          {showSetupInstructions ? (
            <div className="space-y-4">
              <div className="p-3.5 bg-amber-950/30 border border-amber-700/40 rounded-xl text-xs text-soc-amber leading-relaxed space-y-2">
                <p>
                  <strong>Initialization Pending:</strong>{' '}
                  {setupStatusMessage ||
                    'Primary administrator provisioning must be completed using the host setup CLI before browser authentication opens.'}
                </p>
                <p className="text-soc-muted">
                  Run the interactive provisioning binary with{' '}
                  <code className="text-soc-cyan font-mono">SETUP_DATABASE_URL</code> set to the dedicated{' '}
                  <code className="text-soc-cyan font-mono">soc_setup</code> role:
                </p>
              </div>

              <div className="bg-soc-dark border border-soc-border rounded-xl p-3 font-mono text-xs text-soc-cyan flex items-start space-x-2.5">
                <Terminal className="w-4 h-4 mt-0.5 flex-shrink-0 text-soc-emerald" />
                <code className="break-all select-all">
                  cargo run --bin setup_admin
                </code>
              </div>

              <button
                type="button"
                onClick={probeSetupStatus}
                disabled={checkingSetup}
                className="w-full py-2.5 px-4 bg-soc-cyan hover:bg-cyan-400 text-slate-950 font-bold rounded-xl text-sm tracking-wide transition-all shadow-lg flex items-center justify-center space-x-2 disabled:opacity-50"
              >
                <RefreshCw className={`w-4 h-4 ${checkingSetup ? 'animate-spin' : ''}`} />
                <span>{checkingSetup ? 'CHECKING STATUS...' : 'RE-CHECK INITIALIZATION STATUS'}</span>
              </button>

              <button
                type="button"
                onClick={() => setAllowLoginFallback(true)}
                className="w-full text-center text-xs text-soc-muted hover:text-soc-text py-1"
              >
                Show Standard Sign-In Form
              </button>
            </div>
          ) : (
            /* Standard Login Form */
            <form onSubmit={handleLoginSubmit} className="space-y-5">
              <div>
                <label className="block text-xs font-medium text-soc-muted uppercase tracking-wider mb-2">
                  Operator Identifier (Username or Email)
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-soc-muted">
                    <UserIcon className="w-4 h-4" />
                  </div>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="operator_callsign or email"
                    autoComplete="username"
                    required
                    className="w-full pl-10 pr-4 py-2.5 bg-soc-dark border border-soc-border rounded-xl text-sm text-soc-text placeholder-slate-500 focus:outline-none focus:border-soc-cyan focus:ring-1 focus:ring-soc-cyan transition-all"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-soc-muted uppercase tracking-wider mb-2">
                  Access Passphrase
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-soc-muted">
                    <Lock className="w-4 h-4" />
                  </div>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    autoComplete="current-password"
                    required
                    className="w-full pl-10 pr-11 py-2.5 bg-soc-dark border border-soc-border rounded-xl text-sm text-soc-text placeholder-slate-500 focus:outline-none focus:border-soc-cyan focus:ring-1 focus:ring-soc-cyan transition-all"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute inset-y-0 right-0 pr-3.5 flex items-center text-soc-muted hover:text-soc-text transition-colors"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-3 px-4 bg-gradient-to-r from-cyan-600 to-cyan-500 hover:from-cyan-500 hover:to-cyan-400 text-slate-950 font-bold rounded-xl text-sm tracking-wide transition-all shadow-lg shadow-cyan-950/50 flex items-center justify-center space-x-2 disabled:opacity-50 disabled:cursor-not-allowed mt-2"
              >
                {isSubmitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin text-slate-950" />
                    <span>VERIFYING CLEARANCE...</span>
                  </>
                ) : (
                  <>
                    <KeyRound className="w-4 h-4" />
                    <span>AUTHENTICATE &amp; ENTER SOC</span>
                  </>
                )}
              </button>

              {setupRequired && allowLoginFallback && (
                <button
                  type="button"
                  onClick={() => setAllowLoginFallback(false)}
                  className="w-full text-center text-xs text-soc-muted hover:text-soc-text py-1"
                >
                  Back to CLI Setup Instructions
                </button>
              )}
            </form>
          )}
        </div>

        {/* Security Compliance Audit Notice */}
        <p className="text-center text-[11px] text-soc-muted font-mono mt-6 leading-relaxed">
          CONFIDENTIAL SYSTEM &bull; AUTHORIZED SOC PERSONNEL ONLY
          <br />
          All authentication attempts, IP addresses, and sessions are permanently logged in the immutable audit trail.
        </p>
      </div>
    </div>
  );
};

export default Login;
