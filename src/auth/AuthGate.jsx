import { useCallback, useEffect, useState } from 'react';
import { LockKeyhole, ShieldCheck, RefreshCw, Wifi, Activity } from 'lucide-react';
import { AuthContext } from './AuthContext.jsx';
import { apiBase, getSessionToken, setSessionToken } from '../lib/api.js';

export default function AuthGate({ children }) {
  const [mode, setMode] = useState('checking');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('admin');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [identity, setIdentity] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const refreshStatus = useCallback(async () => {
    setMode('checking');
    setError('');
    try {
      const response = await fetch(`${apiBase()}/api/auth/status`, {
        headers: getSessionToken() ? { Authorization: `Bearer ${getSessionToken()}` } : {},
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) throw new Error(`Backend returned HTTP ${response.status}`);
      const status = await response.json();
      if (status.broken) {
        setSessionToken('');
        setIdentity(null);
        setMode('recovery');
        setError('The saved local auth file is unreadable. Restore a valid backup or remove the file manually on the host before signing in again.');
      } else if (!status.configured) {
        setIdentity(null);
        setMode('setup');
      } else if (status.authenticated) {
        setIdentity(status.identity || null);
        setMode('ready');
      } else {
        setSessionToken('');
        setIdentity(null);
        setMode('login');
      }
    } catch (err) {
      setMode('unavailable');
      setError(err.message || 'The local backend could not be reached.');
    }
  }, []);

  useEffect(() => {
    refreshStatus();
    const onExpired = () => { setMode('login'); setPassword(''); setIdentity(null); setNotice('Your session expired. Please sign in again.'); };
    window.addEventListener('wifi-analyzer:auth-expired', onExpired);
    return () => window.removeEventListener('wifi-analyzer:auth-expired', onExpired);
  }, [refreshStatus]);

  const submit = async (event) => {
    event.preventDefault();
    setBusy(true); setError(''); setNotice('');
    try {
      const endpoint = mode === 'setup' ? '/api/auth/setup' : '/api/auth/login';
      const response = await fetch(`${apiBase()}${endpoint}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          password,
          ...(mode === 'login' && mfaCode.trim() ? { code: mfaCode.trim() } : {}),
        }),
        signal: AbortSignal.timeout(10000),
      });
      const payload = await response.json();
      if (!response.ok) {
        if (payload.mfa_required) setMfaRequired(true);
        throw new Error(payload.error || `Authentication failed (${response.status})`);
      }
      setSessionToken(payload.token);
      setIdentity(payload.status?.identity || null);
      setPassword(''); setMfaCode(''); setMfaRequired(false); setMode('ready');
      if (endpoint.endsWith('/setup')) setNotice('Local account password configured.');
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally { setBusy(false); }
  };

  const logout = useCallback(async () => {
    const token = getSessionToken();
    try {
      await fetch(`${apiBase()}/api/auth/logout`, {
        method: 'POST', headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: AbortSignal.timeout(4000),
      });
    } catch { /* Clear the browser token even when the server is unavailable. */ }
    setSessionToken(''); setIdentity(null); setMode('login'); setNotice('You have been logged out.');
  }, []);

  if (mode === 'ready') {
    return <AuthContext.Provider value={{ logout, identity }}>{children}</AuthContext.Provider>;
  }

  return (
    <div className="wa-auth-shell">
      <div className="wa-auth-grid">
        <aside className="wa-auth-story">
          <div className="wa-auth-brand">
            <span className="wa-auth-brand-mark">
              <svg width="25" height="25" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M3 8.5a14 14 0 0 1 18 0M6.4 11.8a8.8 8.8 0 0 1 11.2 0"/><path d="M2.8 17h4.1l2-4 3.1 7 2.5-5h6.7"/>
              </svg>
            </span>
            <span><strong>WiFi Analyzer <em>Pro</em></strong><small>SIGNAL PULSE</small></span>
          </div>
          <div className="wa-auth-story-copy">
            <span className="wa-auth-kicker"><span/> PRIVATE NETWORK INTELLIGENCE</span>
            <h1>See your network<br/><span>in a new light.</span></h1>
            <p>One secure workspace for wireless visibility, RF diagnostics and network operations. Built to keep your data on your own infrastructure.</p>
            <div className="wa-auth-capabilities">
              <div><span className="wa-auth-capability-icon"><Activity size={15}/></span><span><strong>Live RF intelligence</strong><small>Signal, spectrum and device visibility</small></span><span className="wa-auth-capability-index">01</span></div>
              <div><span className="wa-auth-capability-icon violet"><ShieldCheck size={15}/></span><span><strong>Private by design</strong><small>Local-first data and protected sessions</small></span><span className="wa-auth-capability-index">02</span></div>
              <div><span className="wa-auth-capability-icon mint"><Wifi size={15}/></span><span><strong>Operational control</strong><small>Sites, team roles and monitoring</small></span><span className="wa-auth-capability-index">03</span></div>
            </div>
          </div>
          <div className="wa-auth-visual" aria-hidden="true">
            <div className="wa-auth-orbit orbit-one"/><div className="wa-auth-orbit orbit-two"/><div className="wa-auth-orbit orbit-three"/>
            <div className="wa-auth-orbit-core"><Wifi size={28}/><span/></div>
            <div className="wa-auth-visual-node node-a"/><div className="wa-auth-visual-node node-b"/><div className="wa-auth-visual-node node-c"/>
            <div className="wa-auth-visual-label">SIGNAL FIELD <span>ENCRYPTED</span></div>
          </div>
          <div className="wa-auth-story-footer"><span>NETCORE TECHNOLOGIES</span><span>LOCAL-FIRST · OPERATOR CONTROLLED</span></div>
        </aside>
        <section className="wa-auth-panel">
          <div className="wa-auth-panel-top">
            <span className="wa-auth-panel-tag"><LockKeyhole size={13}/> SECURE WORKSPACE ACCESS</span>
            <span className="wa-auth-environment"><span/> PRIVATE DEPLOYMENT</span>
          </div>
          <div className="wa-auth-form-wrap">
            <div className="wa-auth-welcome">
              <div className="wa-auth-welcome-mark">{mode === "setup" ? <ShieldCheck size={19}/> : <LockKeyhole size={19}/>}</div>
              <div className="wa-auth-form-eyebrow">{mode === "checking" ? "INITIALISING SESSION" : mode === "setup" ? "FIRST-TIME CONFIGURATION" : mode === "recovery" ? "ACCOUNT RECOVERY" : mode === "unavailable" ? "SERVICE CONNECTION" : "AUTHENTICATED WORKSPACE"}</div>
              <h2>{mode === "checking" ? "Preparing your workspace" : mode === "setup" ? "Create your account password" : mode === "recovery" ? "Recovery required" : mode === "unavailable" ? "Service unavailable" : "Welcome back"}</h2>
              <p>{mode === "setup" ? "Set a strong local password to secure this analyzer instance. Your credentials stay on the host." : mode === "login" ? "Sign in to continue to your network operations workspace." : mode === "checking" ? "Verifying your local analyzer and session…" : mode === "recovery" ? "The saved local credential file could not be read. Restore a valid backup on the host before signing in." : "Start the WiFi Analyzer backend to unlock this workspace."}</p>
            </div>
            {mode === "checking" ? <div className="wa-auth-loading"><span className="wa-auth-spinner"/><span>Checking local authentication service</span></div> : null}
            {mode === "recovery" ? <div className="wa-auth-action-card"><p>No new account can be created from this screen. The service has failed closed to protect the existing account.</p><button className="wa-auth-submit" type="button" onClick={refreshStatus}><RefreshCw size={15}/> Retry account status</button></div> : null}
            {mode === "unavailable" ? <div className="wa-auth-action-card"><p>Start the local service with the command below, then retry your connection.</p><code>python wifi_analyzer_backend/server.py</code><button className="wa-auth-submit" type="button" onClick={refreshStatus}><RefreshCw size={15}/> Retry connection</button></div> : null}
            {mode === "setup" || mode === "login" ? <>
              <form onSubmit={submit} className="wa-auth-form">
                <label htmlFor="wifi-auth-username">Username</label>
                <input id="wifi-auth-username" className="wa-auth-input" autoComplete="username" required minLength={3} maxLength={64} value={username} onChange={event => setUsername(event.target.value)} placeholder="Your workspace username"/>
                <div className="wa-auth-label-row"><label htmlFor="wifi-auth-password">{mode === "setup" ? "Create password" : "Password"}</label>{mode === "setup" ? <span>12+ characters</span> : null}</div>
                <input id="wifi-auth-password" className="wa-auth-input" autoComplete={mode === "setup" ? "new-password" : "current-password"} type="password" minLength={mode === "setup" ? 12 : undefined} required value={password} onChange={event => setPassword(event.target.value)} placeholder={mode === "setup" ? "Choose a strong password" : "Enter your password"}/>
                {mode === "login" && mfaRequired ? <>
                  <label htmlFor="wifi-auth-mfa-code">Authenticator code or unused recovery code</label>
                  <input id="wifi-auth-mfa-code" className="wa-auth-input" autoComplete="one-time-code" required maxLength={24} value={mfaCode} onChange={event => setMfaCode(event.target.value)} placeholder="123456 or recovery code"/>
                </> : null}
                <button className="wa-auth-submit" type="submit" disabled={busy}>{busy ? <><span className="wa-auth-spinner small"/> Verifying credentials…</> : <>{mode === "setup" ? "Create password and continue" : "Sign in to workspace"} <span>→</span></>}</button>
              </form>
              <div className="wa-auth-form-security"><ShieldCheck size={14}/><span>Protected by local authentication{mfaRequired ? " · multi-factor verification enabled" : ""}</span></div>
            </> : null}
            {error ? <p className="wa-auth-message error" role="alert">{error}</p> : null}
            {notice ? <p className="wa-auth-message success" role="status">{notice}</p> : null}
          </div>
          <div className="wa-auth-panel-footer"><span>© NetCore Technologies</span><span>Sessions expire automatically</span></div>
        </section>
      </div>
      <div className="wa-auth-footer"><span>WIFI ANALYZER PRO</span><span>Use a VPN or authenticated reverse proxy for remote access.</span><span>Secure local session</span></div>
    </div>
  );
}
