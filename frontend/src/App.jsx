import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, ArrowDownToLine, ArrowLeft, ArrowRight, ArrowUpRight,
  BadgeCheck, BarChart3, Bell, Check, ChevronDown, ChevronRight,
  CircleAlert, CircleHelp, ClipboardList, Clock3, Fingerprint,
  Globe, LayoutDashboard, LockKeyhole, LogIn, LogOut, Mail,
  Menu, ScanSearch, Search, Shield, ShieldAlert, ShieldCheck,
  Sparkles, User, UserPlus, X, Zap
} from "lucide-react";

const API = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");

async function api(path, options = {}, token = null) {
  const headers = { ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers };
  if (token) headers.Authorization = `Bearer ${token}`;
  let response;
  try {
    response = await fetch(`${API}${path}`, { ...options, headers });
  } catch {
    throw new Error("Cannot reach the PhishGuard API. Check that the backend is running.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail;
    const error = new Error(typeof detail === "string" ? detail : `Request failed (${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function scoreLabel(score) {
  if (typeof score !== "number") return "Unavailable";
  return `${(score * 100).toFixed(1)}%`;
}

function decisionClass(value) {
  const v = String(value || "").toLowerCase();
  if (v === "deliver") return "deliver";
  if (v === "quarantine") return "quarantine";
  return "review";
}

function DecisionPill({ value }) {
  return <span className={`decision-pill ${decisionClass(value)}`}><span />{value || "Unknown"}</span>;
}

function Metric({ label, value, note, icon: Icon }) {
  return (
    <div className="metric-card">
      <div className="metric-top"><span>{label}</span><span className="metric-icon"><Icon size={17} /></span></div>
      <div className="metric-value">{value}</div>
      <div className="metric-note">{note}</div>
    </div>
  );
}

function EmptyState({ icon: Icon = ClipboardList, title, description }) {
  return <div className="empty-state"><div className="empty-icon"><Icon size={22} /></div><h3>{title}</h3><p>{description}</p></div>;
}

function App() {
  const [token, setToken] = useState(() => localStorage.getItem("phishguard_token"));
  const [user, setUser] = useState(null);
  const [page, setPage] = useState("overview");
  const [mobileNav, setMobileNav] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [authOpen, setAuthOpen] = useState(false);
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");
  const [notice, setNotice] = useState("");
  const [health, setHealth] = useState("checking");
  const [modelStatus, setModelStatus] = useState(null);
  const [emailSubject, setEmailSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [emailResult, setEmailResult] = useState(null);
  const [emailBusy, setEmailBusy] = useState(false);
  const [urlInput, setUrlInput] = useState("");
  const [urlResult, setUrlResult] = useState(null);
  const [urlBusy, setUrlBusy] = useState(false);
  const [history, setHistory] = useState([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [audit, setAudit] = useState([]);
  const [auditBusy, setAuditBusy] = useState(false);
  const [overrideTarget, setOverrideTarget] = useState(null);
  const [overrideDecision, setOverrideDecision] = useState("Review");
  const [overrideReason, setOverrideReason] = useState("");
  const [overrideBusy, setOverrideBusy] = useState(false);
  const [searchText, setSearchText] = useState("");
  const modalRef = useRef(null);
  const activeModal = authOpen ? "auth" : overrideTarget ? "override" : null;

  useEffect(() => {
    if (!activeModal) return;

    const previouslyFocused = document.activeElement;
    const modal = modalRef.current;

    const getFocusable = () => modal?.querySelectorAll(
      'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), [href], [tabindex]:not([tabindex="-1"])'
    ) || [];

    const focusable = getFocusable();
    (focusable[0] || modal)?.focus();

    function handleModalKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        if (activeModal === "auth") setAuthOpen(false);
        if (activeModal === "override") setOverrideTarget(null);
        return;
      }

      if (event.key !== "Tab") return;

      const elements = getFocusable();
      if (!elements.length) {
        event.preventDefault();
        modal?.focus();
        return;
      }

      const first = elements[0];
      const last = elements[elements.length - 1];

      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", handleModalKeyDown);

    return () => {
      document.removeEventListener("keydown", handleModalKeyDown);
      if (previouslyFocused?.isConnected) previouslyFocused.focus();
    };
  }, [activeModal]);

  useEffect(() => {
    api("/api/health").then(() => setHealth("online")).catch(() => setHealth("offline"));
    api("/api/models").then(setModelStatus).catch(() => setModelStatus(null));
  }, []);

  useEffect(() => {
    if (!token) {
      setUser(null);
      return;
    }
    api("/api/auth/me", {}, token)
      .then(setUser)
      .catch(err => {
        if (err.status === 401) {
          localStorage.removeItem("phishguard_token");
          setToken(null);
          setUser(null);
        } else {
          setNotice(`Could not verify your saved session. ${err.message} Your token has been kept. Reload when the API is available.`);
        }
      });
  }, [token]);

  useEffect(() => {
    if (!token || !user || !["history", "overview"].includes(page)) return;
    setHistoryBusy(true);
    api("/api/investigations", {}, token)
      .then(data => setHistory(data.items || []))
      .catch(err => setNotice(err.message))
      .finally(() => setHistoryBusy(false));
  }, [token, user, page]);

  useEffect(() => {
    if (!token || !user?.is_admin || page !== "admin") return;
    setAuditBusy(true);
    api("/api/admin/audit", {}, token)
      .then(data => setAudit(data.items || []))
      .catch(err => setNotice(err.message))
      .finally(() => setAuditBusy(false));
  }, [token, user, page]);

  const filteredHistory = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return history;
    return history.filter(item =>
      String(item.id).includes(q) ||
      String(item.email_fingerprint).toLowerCase().includes(q) ||
      String(item.model_recommendation).toLowerCase().includes(q)
    );
  }, [history, searchText]);

  const go = (next) => {
    setPage(next);
    setMobileNav(false);
    setNotice("");
  };

  const logout = () => {
    localStorage.removeItem("phishguard_token");
    setToken(null);
    setUser(null);
    setHistory([]);
    setAudit([]);
    setPage("overview");
    setNotice("You have been signed out.");
  };

  async function submitAuth(event) {
    event.preventDefault();
    setAuthError("");
    setAuthBusy(true);
    try {
      if (authMode === "register") {
        await api("/api/auth/register", {
          method: "POST",
          body: JSON.stringify({ email: authEmail, password: authPassword })
        });
      }
      const result = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: authEmail, password: authPassword })
      });
      localStorage.setItem("phishguard_token", result.access_token);
      setToken(result.access_token);
      setUser(result.user);
      setAuthOpen(false);
      setAuthPassword("");
      setNotice(authMode === "register" ? "Your account is ready." : "Welcome back.");
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthBusy(false);
    }
  }

  async function runEmailAnalysis(event) {
    event.preventDefault();
    if (!emailSubject.trim() && !emailBody.trim()) return;
    setEmailBusy(true);
    setEmailResult(null);
    setNotice("");
    try {
      if (token && user) {
        const result = await api("/api/email/investigations", {
          method: "POST",
          body: JSON.stringify({ subject: emailSubject, body: emailBody })
        }, token);
        setEmailResult(result.analysis);
        setHistory(old => [result.investigation, ...old.filter(x => x.id !== result.investigation.id)]);
        setNotice("Analysis complete. Investigation metadata saved to your account.");
      } else {
        const result = await api("/api/email/analyze", {
          method: "POST",
          body: JSON.stringify({ subject: emailSubject, body: emailBody })
        });
        setEmailResult(result);
      }
    } catch (err) {
      setNotice(err.message);
    } finally {
      setEmailBusy(false);
    }
  }

  async function runUrlAnalysis(event) {
    event.preventDefault();
    if (!urlInput.trim()) return;
    setUrlBusy(true);
    setUrlResult(null);
    setNotice("");
    try {
      const result = await api("/api/urls/analyze", {
        method: "POST",
        body: JSON.stringify({ url: urlInput.trim() })
      });
      setUrlResult(result);
    } catch (err) {
      setNotice(err.message);
    } finally {
      setUrlBusy(false);
    }
  }

  async function submitOverride(event) {
    event.preventDefault();
    if (!overrideTarget || overrideReason.trim().length < 5) return;
    setOverrideBusy(true);
    try {
      await api(`/api/investigations/${overrideTarget.id}/override`, {
        method: "POST",
        body: JSON.stringify({ decision: overrideDecision, reason: overrideReason.trim() })
      }, token);
      setOverrideTarget(null);
      setOverrideReason("");
      setNotice("Human decision recorded as a new audit event.");
      const data = await api("/api/investigations", {}, token);
      setHistory(data.items || []);
    } catch (err) {
      setNotice(err.message);
    } finally {
      setOverrideBusy(false);
    }
  }

  const navGroups = [
    { label: "WORKSPACE", items: [
      { id: "overview", label: "Overview", icon: LayoutDashboard },
      { id: "email", label: "Email scanner", icon: Mail },
      { id: "url", label: "URL scanner", icon: Globe },
      { id: "history", label: "Investigations", icon: ClipboardList }
    ]},
    ...(user?.is_admin ? [{ label: "MANAGEMENT", items: [{ id: "admin", label: "Audit log", icon: ShieldCheck }] }] : [])
  ];

  return (
    <div className="app-shell">
      {mobileNav && <button className="mobile-scrim" onClick={() => setMobileNav(false)} aria-label="Close navigation" />}
      <aside className={`sidebar ${mobileNav ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><Shield size={21} strokeWidth={2.3} /></div>
          <div><strong>phishguard<span>.</span></strong><small>SECURITY INTELLIGENCE</small></div>
          <button className="icon-button mobile-close" aria-label="Close navigation" onClick={() => setMobileNav(false)}><X size={18} /></button>
        </div>

        <div className="workspace-switch">
          <div className="workspace-avatar">P</div>
          <div className="workspace-copy"><strong>Personal workspace</strong><small>{user ? "Signed-in account" : "Public access"}</small></div>
          <ChevronDown size={15} />
        </div>

        {navGroups.map(group => (
          <div className="nav-group" key={group.label}>
            <div className="nav-label">{group.label}</div>
            {group.items.map(item => {
              const Icon = item.icon;
              return <button key={item.id} className={`nav-item ${page === item.id ? "active" : ""}`} onClick={() => go(item.id)}>
                <Icon size={18} /><span>{item.label}</span>
                {item.id === "history" && user && <span className="nav-count">{history.length}</span>}
              </button>;
            })}
          </div>
        ))}

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className={`status-dot ${health}`} />
            <div><strong>API status</strong><small>{health === "online" ? "All systems operational" : health === "offline" ? "Connection unavailable" : "Checking connection…"}</small></div>
          </div>
          <div className="sidebar-help"><CircleHelp size={17} /><span>Research-based threat analysis</span></div>
          <div className="profile-row">
            <div className="profile-avatar">{user?.email?.[0]?.toUpperCase() || <User size={17} />}</div>
            <div className="profile-copy"><strong>{user?.email || "Guest access"}</strong><small>{user?.is_admin ? "Administrator" : user ? "Member" : "Not signed in"}</small></div>
            {user ? <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={logout}><LogOut size={17} /></button> : <button className="icon-button" aria-label="Sign in" title="Sign in" onClick={() => setAuthOpen(true)}><LogIn size={17} /></button>}
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-button mobile-menu" aria-label="Open navigation" onClick={() => setMobileNav(true)}><Menu size={20} /></button>
            <div className="breadcrumb">PhishGuard <ChevronRight size={14} /> <strong>{navGroups.flatMap(g => g.items).find(x => x.id === page)?.label || "Overview"}</strong></div>
          </div>
          <div className="topbar-actions">
            <span className={`connection-chip ${health}`}><span className="status-dot" />{health === "online" ? "API connected" : health === "offline" ? "API offline" : "Connecting"}</span>
            {user ? <button className="user-chip" onClick={logout}><span className="profile-avatar small">{user.email[0].toUpperCase()}</span><span>{user.email}</span><LogOut size={15} /></button> : <button className="button button-dark button-small" onClick={() => { setAuthMode("login"); setAuthOpen(true); }}><LogIn size={15} /> Sign in</button>}
          </div>
        </header>

        <div className="page-content">
          {notice && <div className="notice" role="status" aria-live="polite"><span>{notice}</span><button type="button" aria-label="Dismiss notification" onClick={() => setNotice("")}><X size={16} /></button></div>}

          {page === "overview" && (
            <>
              <div className="page-heading">
                <div><div className="eyebrow"><Sparkles size={14} /> SECURITY WORKSPACE</div><h1>Security overview</h1><p>Analyze suspicious emails and URLs with research-backed machine learning.</p></div>
                <button className="button button-primary" onClick={() => go("email")}><ScanSearch size={16} /> New analysis</button>
              </div>
              <div className="welcome-banner">
                <div className="welcome-content"><div className="welcome-tag"><span className="pulse-dot" /> THREAT ANALYSIS PLATFORM</div><h2>See the signals.<br /><span>Understand the risk.</span></h2><p>PhishGuard combines text and URL signals to help assess suspicious messages, with human review kept in the loop.</p><button className="button button-white" onClick={() => go("email")}>Analyze an email <ArrowRight size={16} /></button></div>
                <div className="banner-art"><div className="orbit orbit-one" /><div className="orbit orbit-two" /><div className="shield-illustration"><ShieldCheck size={74} strokeWidth={1.25} /></div><div className="float-card float-card-top"><span className="float-check"><Check size={13} /></span><span><b>Signal analysis</b><small>Multi-feature assessment</small></span></div><div className="float-card float-card-bottom"><Activity size={17} /><span><b>Human in the loop</b><small>Auditable decisions</small></span></div></div>
              </div>
              <div className="section-heading"><div><h2>Workspace at a glance</h2><p>Your recent activity and model availability.</p></div></div>
              <div className="metrics-grid">
                <Metric label="Saved investigations" value={user ? history.length : "—"} note={user ? "Your private history" : "Sign in to save analyses"} icon={ClipboardList} />
                <Metric label="Email model" value={modelStatus?.email_model?.available ? "Ready" : "—"} note={modelStatus?.email_model?.available ? "Fusion model available" : "Model status unavailable"} icon={Mail} />
                <Metric label="URL model" value={modelStatus?.url_model?.available ? "Ready" : "—"} note={modelStatus?.url_model?.available ? "Domain model available" : "Model status unavailable"} icon={Globe} />
                <Metric label="Account access" value={user ? (user.is_admin ? "Admin" : "Active") : "Guest"} note={user ? user.email : "Public scanning enabled"} icon={LockKeyhole} />
              </div>
              <div className="section-heading"><div><h2>Analysis tools</h2><p>Choose what you'd like to inspect.</p></div></div>
              <div className="tool-grid">
                <button className="tool-card" onClick={() => go("email")}><div className="tool-icon blue"><Mail size={21} /></div><div><h3>Email threat analysis</h3><p>Evaluate message text and embedded URL signals using the fusion model.</p><span>Open email scanner <ArrowUpRight size={14} /></span></div><ChevronRight className="tool-chevron" size={18} /></button>
                <button className="tool-card" onClick={() => go("url")}><div className="tool-icon mint"><Globe size={21} /></div><div><h3>URL inspection</h3><p>Inspect URL structure and registered-domain model signals.</p><span>Open URL scanner <ArrowUpRight size={14} /></span></div><ChevronRight className="tool-chevron" size={18} /></button>
              </div>
              <div className="disclaimer"><CircleAlert size={17} /><p><strong>Research model, not a mail gateway.</strong> Scores are uncalibrated model outputs. PhishGuard does not visit websites, follow redirects, block messages, or guarantee detection.</p></div>
            </>
          )}

          {page === "email" && (
            <>
              <div className="page-heading"><div><div className="eyebrow"><Mail size={14} /> MESSAGE INSPECTION</div><h1>Email threat analysis</h1><p>Assess message content and URL-derived signals with the email fusion model.</p></div><span className="page-tag"><span className="status-dot online" /> Model-powered</span></div>
              <div className="scanner-layout">
                <form className="panel scanner-panel" onSubmit={runEmailAnalysis}>
                  <div className="panel-heading"><div className="panel-icon blue"><Mail size={19} /></div><div><h2>Message details</h2><p>Paste the suspicious email content below.</p></div></div>
                  <label className="field-label" htmlFor="email-subject">Email subject <span>OPTIONAL</span></label>
                  <input id="email-subject" className="text-input" maxLength={500} placeholder="e.g. Urgent: Verify your account" value={emailSubject} onChange={e => setEmailSubject(e.target.value)} />
                  <div className="label-row"><label className="field-label" htmlFor="email-body">Email body</label><span className="char-count">{emailBody.length.toLocaleString()} / 100,000</span></div>
                  <textarea id="email-body" className="text-area email-textarea" maxLength={100000} placeholder="Paste the email message here. You can include links as they appear in the message…" value={emailBody} onChange={e => setEmailBody(e.target.value)} />
                  <div className="privacy-note"><LockKeyhole size={15} /><span>Email content is processed for analysis. Only a fingerprint and analysis metadata are saved when signed in.</span></div>
                  <button className="button button-primary button-wide" type="submit" disabled={emailBusy || (!emailSubject.trim() && !emailBody.trim())}>{emailBusy ? <><span className="spinner" /> Analyzing…</> : <><ScanSearch size={17} /> {user ? "Analyze & save investigation" : "Analyze email"}</>}</button>
                  {!user && <p className="signin-hint">Guest analysis is not saved. <button type="button" onClick={() => setAuthOpen(true)}>Sign in</button> to build your private investigation history.</p>}
                </form>
                <div className="result-column">
                  {emailResult ? <EmailResult result={emailResult} /> : <div className="panel result-placeholder"><div className="placeholder-art"><div className="placeholder-ring"><Shield size={38} /></div><span className="placeholder-spark spark-a">✳</span><span className="placeholder-spark spark-b">✦</span></div><h3>Analysis results will appear here</h3><p>Submit an email to view its model score, recommendation, and extracted URL signals.</p><div className="result-steps"><div><span>01</span> Text feature extraction</div><div><span>02</span> URL signal analysis</div><div><span>03</span> Fusion model assessment</div></div></div>}
                </div>
              </div>
            </>
          )}

          {page === "url" && (
            <>
              <div className="page-heading"><div><div className="eyebrow"><Globe size={14} /> LINK INSPECTION</div><h1>URL scanner</h1><p>Inspect URL structure and registered-domain risk signals.</p></div><span className="page-tag"><span className="status-dot online" /> Model-powered</span></div>
              <div className="url-layout">
                <form className="panel url-form" onSubmit={runUrlAnalysis}>
                  <div className="panel-heading"><div className="panel-icon mint"><Globe size={19} /></div><div><h2>Inspect a URL</h2><p>Enter the complete link you want to assess.</p></div></div>
                  <label className="field-label" htmlFor="url-input">Website URL</label>
                  <div className="url-input-wrap"><Globe size={17} /><input id="url-input" className="text-input" placeholder="https://example.com/login" value={urlInput} onChange={e => setUrlInput(e.target.value)} /></div>
                  <div className="privacy-note"><LockKeyhole size={15} /><span>Inspection is structural. The website is not visited and redirects are not followed.</span></div>
                  <button className="button button-primary" type="submit" disabled={urlBusy || !urlInput.trim()}>{urlBusy ? <><span className="spinner" /> Inspecting…</> : <><ScanSearch size={17} /> Inspect URL</>}</button>
                </form>
                {urlResult ? <UrlResult result={urlResult} /> : <div className="panel result-placeholder url-placeholder"><div className="placeholder-art"><div className="placeholder-ring mint-ring"><Globe size={37} /></div></div><h3>URL inspection results</h3><p>Submit a URL to see its structural features, domain signals, and model recommendation.</p></div>}
              </div>
              <div className="disclaimer"><CircleAlert size={17} /><p><strong>Inspection limitation.</strong> PhishGuard does not fetch page content, execute scripts, inspect downloads, or follow redirects. A low-risk result does not guarantee that a website is safe.</p></div>
            </>
          )}

          {page === "history" && (
            <>
              <div className="page-heading"><div><div className="eyebrow"><ClipboardList size={14} /> PRIVATE WORKSPACE</div><h1>Investigations</h1><p>Review your saved email analysis metadata and decision history.</p></div><button className="button button-primary" onClick={() => go("email")}><ScanSearch size={16} /> New analysis</button></div>
              {!user ? <div className="panel"><EmptyState icon={LockKeyhole} title="Sign in to view your investigations" description="Your saved investigations are private to your account. Public guest scans are not saved." /><div className="empty-action"><button className="button button-primary" onClick={() => setAuthOpen(true)}>Sign in or create account</button></div></div> :
                <div className="panel history-panel">
                  <div className="table-toolbar"><div><h2>Saved investigations</h2><p>{history.length} record{history.length === 1 ? "" : "s"} in your workspace</p></div><div className="search-box"><Search size={16} /><input aria-label="Search investigations by ID, fingerprint, or decision" placeholder="Search ID, fingerprint, decision…" value={searchText} onChange={e => setSearchText(e.target.value)} /></div></div>
                  {historyBusy ? <div className="loading-line" role="status" aria-live="polite"><span className="spinner" /> Loading your investigations…</div> :
                    filteredHistory.length ? <div className="table-wrap"><table><thead><tr><th>INVESTIGATION</th><th>MODEL SCORE</th><th>MODEL DECISION</th><th>HUMAN REVIEW</th><th>URL SIGNALS</th><th>CREATED</th><th></th></tr></thead><tbody>
                      {filteredHistory.map(item => <tr key={item.id}><td><strong>#{item.id}</strong><small className="fingerprint">{String(item.email_fingerprint).slice(0, 12)}…</small></td><td className="score-cell">{scoreLabel(item.model_score)}</td><td><DecisionPill value={item.model_recommendation} /></td><td>{(() => { const latestHumanEvent = [...(item.events || [])].filter(event => event.event_type === "Human override").sort((a, b) => Number(b.id) - Number(a.id))[0]; return latestHumanEvent ? <div className="human-review-cell"><DecisionPill value={latestHumanEvent.final_decision} /><small className="reason-preview" title={latestHumanEvent.override_reason || ""}>{latestHumanEvent.override_reason || "No reason supplied"}</small></div> : <span className="not-reviewed">Not reviewed</span>; })()}</td><td><span className="signal-count">{item.url_count} URLs</span><span className="signal-sub">{item.ip_url_count} IP · {item.shortener_count} short</span></td><td className="date-cell">{new Date(item.created_at).toLocaleString()}</td><td><button className="button button-outline button-tiny" onClick={() => { setOverrideTarget(item); setOverrideDecision("Review"); setOverrideReason(""); }}>Review</button></td></tr>)}
                    </tbody></table></div> : <EmptyState title="No investigations found" description={searchText ? "Try another search term." : "Run an authenticated email analysis to save your first investigation."} />}
                  <div className="history-footnote"><LockKeyhole size={14} /> Only metadata and a SHA-256 fingerprint are retained. Original email content is not stored.</div>
                </div>}
            </>
          )}

          {page === "admin" && (
            <>
              <div className="page-heading"><div><div className="eyebrow"><ShieldCheck size={14} /> ADMINISTRATION</div><h1>Audit log</h1><p>Review model analysis and human override events across the application.</p></div><span className="page-tag">Administrator only</span></div>
              {!user?.is_admin ? <div className="panel"><EmptyState icon={LockKeyhole} title="Administrator access required" description="This audit view is available only to authenticated administrator accounts." /></div> :
                <div className="panel history-panel"><div className="table-toolbar"><div><h2>Decision events</h2><p>Latest {audit.length} events · API returns up to 500 records</p></div><button className="button button-outline button-small" disabled={auditBusy} onClick={() => { setAuditBusy(true); api("/api/admin/audit", {}, token).then(d => setAudit(d.items || [])).catch(e => setNotice(e.message)).finally(() => setAuditBusy(false)); }}>{auditBusy ? <><span className="spinner" /> Refreshing…</> : <><Activity size={15} /> Refresh</>}</button></div>
                  {auditBusy ? <div className="loading-line" role="status" aria-live="polite"><span className="spinner" /> Loading audit events…</div> : audit.length ? <div className="table-wrap"><table><thead><tr><th>EVENT</th><th>TYPE</th><th>MODEL</th><th>FINAL DECISION</th><th>ACTOR</th><th>TIME</th></tr></thead><tbody>{audit.map(event => <tr key={event.id}><td><strong>#{event.id}</strong><small className="fingerprint">Investigation {event.investigation_id ?? "—"}</small></td><td><span className={`event-type ${event.event_type === "Human override" ? "human" : ""}`}>{event.event_type}</span></td><td><span className="score-cell">{scoreLabel(event.model_score)}</span><small className="signal-sub">{event.model_recommendation}</small></td><td><DecisionPill value={event.final_decision} />{event.override_reason && <small className="reason-preview">{event.override_reason}</small>}</td><td>{event.actor_user_id ?? "Historical / system"}</td><td className="date-cell">{new Date(event.occurred_at).toLocaleString()}</td></tr>)}</tbody></table></div> : <EmptyState title="No audit events yet" description="Decision events will appear here as investigations are analyzed and reviewed." />}
                </div>}
            </>
          )}
        </div>
        <footer className="app-footer"><span>© 2026 PhishGuard</span><span><span className="footer-dot" /> Research prototype · Model-assisted decisions</span></footer>
      </main>

      {authOpen && <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) setAuthOpen(false); }}><div ref={modalRef} className="modal auth-modal" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title" aria-describedby="auth-modal-description" tabIndex={-1}><button type="button" className="modal-close" aria-label="Close sign-in dialog" onClick={() => setAuthOpen(false)}><X size={19} /></button><div className="modal-brand"><div className="brand-mark"><Shield size={20} /></div></div><div className="eyebrow centered">SECURE WORKSPACE ACCESS</div><h2 id="auth-modal-title">{authMode === "login" ? "Welcome back" : "Create your account"}</h2><p id="auth-modal-description" className="modal-subtitle">{authMode === "login" ? "Sign in to access your private investigations." : "Create an account to save and review your analyses."}</p>
        <form onSubmit={submitAuth}><label className="field-label" htmlFor="auth-email">Email address</label><input id="auth-email" className="text-input" type="email" required autoComplete="email" placeholder="you@example.com" value={authEmail} onChange={e => setAuthEmail(e.target.value)} /><label className="field-label auth-password-label" htmlFor="auth-password">Password</label><input id="auth-password" className="text-input" type="password" required minLength={authMode === "register" ? 12 : 1} maxLength={128} autoComplete={authMode === "login" ? "current-password" : "new-password"} placeholder={authMode === "register" ? "At least 12 characters" : "Enter your password"} value={authPassword} onChange={e => setAuthPassword(e.target.value)} />{authError && <div className="form-error"><CircleAlert size={15} />{authError}</div>}<button className="button button-primary button-wide auth-submit" disabled={authBusy}>{authBusy ? <><span className="spinner" /> Please wait…</> : authMode === "login" ? "Sign in" : "Create account"}</button></form>
        <div className="auth-switch">{authMode === "login" ? "New to PhishGuard?" : "Already have an account?"} <button onClick={() => { setAuthMode(authMode === "login" ? "register" : "login"); setAuthError(""); }}>{authMode === "login" ? "Create an account" : "Sign in"}</button></div><div className="auth-security"><LockKeyhole size={14} /> Passwords are securely hashed by the backend.</div></div></div>}

      {overrideTarget && <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) setOverrideTarget(null); }}><div ref={modalRef} className="modal override-modal" role="dialog" aria-modal="true" aria-labelledby="override-modal-title" aria-describedby="override-modal-description" tabIndex={-1}><button type="button" className="modal-close" aria-label="Close human review dialog" onClick={() => setOverrideTarget(null)}><X size={19} /></button><div className="modal-icon"><ShieldAlert size={22} /></div><div className="eyebrow">HUMAN REVIEW</div><h2 id="override-modal-title">Record a decision</h2><p id="override-modal-description" className="modal-subtitle">Investigation #{overrideTarget.id} · Original model recommendation: <strong>{overrideTarget.model_recommendation}</strong></p><form onSubmit={submitOverride}><label className="field-label">Final decision</label><div className="decision-options" role="group" aria-label="Choose the final decision">{["Deliver", "Review", "Quarantine"].map(d => <button type="button" key={d} aria-pressed={overrideDecision === d} className={`decision-option ${overrideDecision === d ? "selected" : ""}`} onClick={() => setOverrideDecision(d)}><DecisionPill value={d} />{overrideDecision === d && <Check size={16} />}</button>)}</div><label className="field-label reason-label" htmlFor="override-reason">Reason for this decision</label><textarea id="override-reason" className="text-area reason-area" minLength={5} maxLength={2000} required placeholder="Explain the evidence or context behind your decision…" value={overrideReason} onChange={e => setOverrideReason(e.target.value)} /><div className="modal-note"><LockKeyhole size={14} /> This creates a new audit event. The original model result remains unchanged.</div><div className="modal-actions"><button type="button" className="button button-outline" onClick={() => setOverrideTarget(null)}>Cancel</button><button type="submit" className="button button-primary" disabled={overrideBusy || overrideReason.trim().length < 5}>{overrideBusy ? "Saving…" : "Record decision"}</button></div></form></div></div>}
    </div>
  );
}

function EmailResult({ result }) {
  const signals = result.url_signals || {};
  return <div className="panel analysis-result">
    <div className="result-header"><div><div className="eyebrow">ANALYSIS COMPLETE</div><h2>Threat assessment</h2></div><BadgeCheck size={22} className="result-badge" /></div>
    <div className="score-display"><div className="score-number">{scoreLabel(result.model_score)}</div><div><DecisionPill value={result.recommendation} /><small>Uncalibrated model score</small></div></div>
    <div className="score-track"><span style={{ width: `${Math.max(0, Math.min(100, (result.model_score || 0) * 100))}%` }} /></div>
    <div className="result-subheading">MODEL SIGNALS</div>
    <div className="signal-grid"><div><span>Text model score</span><strong>{scoreLabel(result.text_model_score)}</strong></div><div><span>URLs detected</span><strong>{signals.url_count ?? 0}</strong></div><div><span>IP-host URLs</span><strong>{signals.ip_url_count ?? 0}</strong></div><div><span>Shortener URLs</span><strong>{signals.shortener_count ?? 0}</strong></div><div><span>@ symbol detected</span><strong>{signals.has_at_symbol ? "Yes" : "No"}</strong></div><div><span>Max domain score</span><strong>{scoreLabel(signals.max_domain_probability)}</strong></div></div>
    <div className="result-explanation"><Sparkles size={16} /><p>The model's positive class represents spam, phishing, and fraud. The recommendation is based on the configured model thresholds; it is not a calibrated real-world probability.</p></div>
    {result.thresholds && <div className="threshold-note">Deliver below {scoreLabel(result.thresholds.deliver_below)} · Quarantine at or above {scoreLabel(result.thresholds.quarantine_at_or_above)}{result.thresholds.fallback ? " · Fallback mode" : ""}</div>}
  </div>;
}

function UrlResult({ result }) {
  const featureEntries = Object.entries(result.features || {});
  return <div className="panel analysis-result url-result">
    <div className="result-header"><div><div className="eyebrow">INSPECTION COMPLETE</div><h2>URL assessment</h2></div><BadgeCheck size={22} className="result-badge" /></div>
    <div className="score-display"><div className="score-number">{scoreLabel(result.domain_score)}</div><div><DecisionPill value={result.recommendation} /><small>{result.score_type || "Domain model score"}</small></div></div>
    <div className="domain-card"><span>HOSTNAME</span><strong>{result.hostname || "Unavailable"}</strong><small>Registered domain: {result.registered_domain || "Unavailable"}</small></div>
    <div className="result-subheading">STRUCTURAL FEATURES</div>
    <div className="signal-grid">{featureEntries.slice(0, 12).map(([key, value]) => <div key={key}><span>{key.replaceAll("_", " ")}</span><strong>{typeof value === "number" ? Number(value).toFixed(3).replace(/\.?0+$/, "") : String(value)}</strong></div>)}</div>
    <div className="result-explanation"><CircleAlert size={16} /><p>This inspection evaluates URL structure and registered-domain model signals. Website visited: <strong>No</strong>. Redirects followed: <strong>No</strong>.</p></div>
  </div>;
}

export default App;
