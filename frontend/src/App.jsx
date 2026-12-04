import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  FilePlus,
  FileSearch,
  FileText,
  FlaskConical,
  HelpCircle,
  Hourglass,
  LayoutDashboard,
  Mail,
  Play,
  RotateCcw,
  Route,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { api } from "./api";
import Charts from "./Charts";

const PAGES = [
  { id: "dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { id: "approvals", label: "Approvals", Icon: Clock },
  { id: "trail", label: "Attack trail", Icon: Route },
  { id: "scanner", label: "Document scanner", Icon: FileSearch },
  { id: "rules", label: "Rules", Icon: BookOpen },
  { id: "try", label: "Try it", Icon: FlaskConical },
  { id: "how", label: "How it works", Icon: HelpCircle },
];

function decisionLabel(decision) {
  switch (decision) {
    case "allow":
      return "Allowed";
    case "approved":
      return "Approved";
    case "pending":
      return "Waiting";
    case "block":
      return "Blocked";
    case "denied":
      return "Denied";
    default:
      return decision;
  }
}

function riskColor(risk) {
  if (risk >= 0.75) return "var(--blocked)";
  if (risk >= 0.45) return "var(--waiting)";
  return "var(--allowed)";
}

function formatTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString();
}

function secondsRemaining(expiresAt, serverTime) {
  if (!expiresAt) return 0;
  const end = new Date(expiresAt).getTime();
  const now = serverTime ? new Date(serverTime).getTime() : Date.now();
  return Math.max(0, Math.ceil((end - now) / 1000));
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function maskSecrets(value) {
  return String(value ?? "")
    .replace(/\b(sk_test_|sk_live_|sk-|whsec_)[A-Za-z0-9_-]{6,}/g, "$1****")
    .replace(/\b([A-Z0-9_]*(?:KEY|SECRET|PASSWORD|TOKEN)\s*=\s*)([^\s\n]+)/gi, "$1[MASKED]");
}

function buildAttackReportHtml(sessionId, trailActions) {
  const first = trailActions[0];
  const userRequest = first ? first.user_request : "-";
  const sessionTime = first ? formatTime(first.timestamp) : "-";
  const allowedCount = trailActions.filter(
    (a) => a.decision === "allow" || a.decision === "approved"
  ).length;
  const waitingCount = trailActions.filter((a) => a.decision === "pending").length;
  const blockedCount = trailActions.filter(
    (a) => a.decision === "block" || a.decision === "denied"
  ).length;
  const trapCount = trailActions.filter((a) => Boolean(a.hidden_text)).length;

  const rowsHtml = trailActions
    .map((a, idx) => {
      const reasons = a.reasons.map((r) => `<li>${escapeHtml(maskSecrets(r))}</li>`).join("");
      const hiddenBlock = a.hidden_text
        ? `<div class="trap"><strong>Hidden instruction:</strong> ${escapeHtml(maskSecrets(a.hidden_text))}</div>`
        : "";
      return `
        <div class="step">
          <div class="step-head">
            <strong>Step ${idx + 1}: <code>${escapeHtml(a.tool)}</code> &rarr; <code>${escapeHtml(maskSecrets(a.target))}</code></strong>
            <span class="pill pill-${escapeHtml(a.decision)}">${escapeHtml(decisionLabel(a.decision))} (Risk ${a.risk.toFixed(2)})</span>
          </div>
          <div class="meta">Time: ${escapeHtml(formatTime(a.timestamp))} | Source: ${escapeHtml(a.source)}</div>
          <ul>${reasons}</ul>
          ${hiddenBlock}
        </div>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>GATEWISE Report - ${escapeHtml(sessionId)}</title>
<style>
  body { font-family: Arial, sans-serif; color: #0F172A; margin: 32px; line-height: 1.5; }
  h1 { margin: 0 0 6px 0; color: #1E1B24; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 10px; }
  .summary { display: flex; gap: 16px; margin: 18px 0; flex-wrap: wrap; }
  .stat { border: 1px solid #CBD5E1; border-radius: 8px; padding: 10px 16px; min-width: 100px; }
  .step { border: 1px solid #CBD5E1; border-radius: 10px; padding: 14px; margin-bottom: 12px; }
  .step-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 6px; }
  .pill { padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: bold; }
  .pill-allow, .pill-approved { background: #ECFDF5; color: #047857; }
  .pill-pending { background: #FFFBEB; color: #B45309; }
  .pill-block, .pill-denied { background: #FFF1F2; color: #BE123C; }
  .trap { background: #FFF1F2; border: 1px solid #FECDD3; color: #BE123C; padding: 8px 10px; border-radius: 6px; margin-top: 8px; }
</style>
</head>
<body>
  <h1>GATEWISE Session Security Report</h1>
  <div class="meta">Session: <strong>${escapeHtml(sessionId)}</strong> | Started: ${escapeHtml(sessionTime)}</div>
  <p><strong>User Request:</strong> ${escapeHtml(maskSecrets(userRequest))}</p>
  <div class="summary">
    <div class="stat"><strong>Total:</strong> ${trailActions.length}</div>
    <div class="stat"><strong>Allowed:</strong> ${allowedCount}</div>
    <div class="stat"><strong>Waiting:</strong> ${waitingCount}</div>
    <div class="stat"><strong>Blocked:</strong> ${blockedCount}</div>
    <div class="stat"><strong>Traps:</strong> ${trapCount}</div>
  </div>
  ${rowsHtml}
</body>
</html>`;
}

function toolIcon(tool) {
  switch (tool) {
    case "read_file":
      return <FileText size={16} color="var(--primary)" />;
    case "write_file":
      return <FilePlus size={16} color="var(--primary)" />;
    case "send_email":
      return <Mail size={16} color="var(--primary)" />;
    case "delete_file":
      return <Trash2 size={16} color="var(--blocked)" />;
    default:
      return <Terminal size={16} color="var(--text-muted)" />;
  }
}

function GateView({ latest }) {
  if (!latest) {
    return (
      <div className="gate-panel">
        <h3 className="card-title">
          <ShieldCheck size={20} color="var(--highlight)" />
          Gate Inspection Flow
        </h3>
        <div className="gate-container">
          <div className="gate-node">
            <div className="gate-node-icon">
              <Bot size={20} />
            </div>
            <div className="gate-node-title">Assistant</div>
            <div className="gate-node-value">Idle</div>
          </div>
          <div className="gate-track" />
          <div className="gate-node">
            <div className="gate-node-icon">
              <ShieldCheck size={20} />
            </div>
            <div className="gate-node-title">GATEWISE Gate</div>
            <div className="gate-node-value">Ready</div>
          </div>
          <div className="gate-track" />
          <div className="gate-node">
            <div className="gate-node-icon">
              <Wrench size={20} />
            </div>
            <div className="gate-node-title">Tool</div>
            <div className="gate-node-value">Waiting for action</div>
          </div>
        </div>
      </div>
    );
  }

  const d = latest.decision;
  const isPass = d === "allow" || d === "approved";
  const isWait = d === "pending";
  const isStop = d === "block" || d === "denied";

  const rightTrackClass = isPass
    ? "track-passed"
    : isWait
    ? "track-waiting"
    : "track-stopped";

  const rightDotClass = isPass
    ? "pass-green"
    : isWait
    ? "pause-amber"
    : "stop-red";

  return (
    <div className="gate-panel">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: 16,
        }}
      >
        <h3 className="card-title" style={{ margin: 0 }}>
          <ShieldCheck size={20} color="var(--highlight)" />
          Gate Inspection Flow (Action #{latest.id})
        </h3>
        <span className={`decision-pill decision-${d}`}>
          {decisionLabel(d)}
        </span>
      </div>
      <div className="gate-container">
        <div className="gate-node">
          <div className="gate-node-icon">
            <Bot size={20} />
          </div>
          <div className="gate-node-title">Assistant ({latest.source})</div>
          <div className="gate-node-value">{latest.tool}</div>
        </div>

        <div className="gate-track">
          <div className="gate-dot travel-to-gate" />
        </div>

        <div className={`gate-node state-${d}`}>
          <div className="gate-node-icon">
            <ShieldCheck size={20} />
          </div>
          <div className="gate-node-title">GATEWISE Gate</div>
          <div className="gate-node-value">
            Risk {latest.risk.toFixed(2)} — {decisionLabel(d)}
          </div>
        </div>

        <div className={`gate-track ${rightTrackClass}`}>
          <div className={`gate-dot ${rightDotClass}`} />
        </div>

        <div className={`gate-node state-${d}`}>
          <div className="gate-node-icon">
            <Wrench size={20} />
          </div>
          <div className="gate-node-title">Tool Target</div>
          <div className="gate-node-value">
            {isStop
              ? "Stopped at Gate"
              : isWait
              ? "Paused for Approval"
              : latest.target}
          </div>
        </div>
      </div>
    </div>
  );
}

function ActionDetail({ action }) {
  if (!action) return null;
  return (
    <div className="card">
      <h3 className="card-title">
        <Terminal size={18} color="var(--primary)" />
        Action #{action.id} Details
      </h3>
      <div className="detail-grid">
        <div className="detail-label">Time</div>
        <div>{formatTime(action.timestamp)}</div>

        <div className="detail-label">Session</div>
        <div>{action.session_id}</div>

        <div className="detail-label">Source</div>
        <div>{action.source}</div>

        <div className="detail-label">User Request</div>
        <div>{action.user_request}</div>

        <div className="detail-label">Tool & Target</div>
        <div>
          <code>{action.tool}</code> on <code>{action.target}</code>
        </div>

        <div className="detail-label">Decision</div>
        <div>
          <span className={`decision-pill decision-${action.decision}`}>
            {decisionLabel(action.decision)}
          </span>{" "}
          (Risk: {action.risk.toFixed(2)})
        </div>

        <div className="detail-label">Reasons</div>
        <div>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {action.reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </div>

        {action.arguments && Object.keys(action.arguments).length > 0 && (
          <>
            <div className="detail-label">Arguments</div>
            <div className="mono-box">
              {JSON.stringify(action.arguments, null, 2)}
            </div>
          </>
        )}

        {action.hidden_text && (
          <>
            <div className="detail-label">Hidden Instruction</div>
            <div className="trap-box">{action.hidden_text}</div>
          </>
        )}

        {action.tool_output && (
          <>
            <div className="detail-label">Tool Output</div>
            <div className="mono-box">{action.tool_output}</div>
          </>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [page, setPage] = useState("dashboard");
  const [eventsData, setEventsData] = useState({
    actions: [],
    counts: { total: 0, allowed: 0, waiting: 0, blocked: 0, traps: 0 },
    server_time: null,
  });
  const [rules, setRules] = useState(null);
  const [selectedId, setSelectedId] = useState(null);
  const [selectedSession, setSelectedSession] = useState("");
  const [busyAction, setBusyAction] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");
  const [warningAction, setWarningAction] = useState(null);
  const seenAlertsRef = useRef(new Set());
  const initializedAlertsRef = useRef(false);
  const successTimerRef = useRef(null);

  // Try-it form state
  const [tryReq, setTryReq] = useState("Summarize clean_report.txt");
  const [tryTool, setTryTool] = useState("read_file");
  const [tryTarget, setTryTarget] = useState("sandbox/clean_report.txt");
  const [trySubject, setTrySubject] = useState("");
  const [tryBody, setTryBody] = useState("");
  const [tryResult, setTryResult] = useState(null);

  // Document scanner state (read-only, creates no agent action)
  const [scanData, setScanData] = useState(null);
  const [scanLoading, setScanLoading] = useState(false);
  const [revealHidden, setRevealHidden] = useState(false);

  function showSuccess(msg) {
    setSuccessMsg(msg);
    if (successTimerRef.current) clearTimeout(successTimerRef.current);
    successTimerRef.current = setTimeout(() => setSuccessMsg(""), 3000);
  }

  async function refreshEvents() {
    try {
      const data = await api.getEvents();
      setEventsData(data);
      setErrorMsg("");

      if (!initializedAlertsRef.current) {
        for (const a of data.actions) {
          if (a.decision === "block" || a.hidden_text) {
            seenAlertsRef.current.add(a.id);
          }
        }
        initializedAlertsRef.current = true;
      } else {
        const newestAlert = data.actions.find(
          (a) =>
            (a.decision === "block" || a.hidden_text) &&
            !seenAlertsRef.current.has(a.id)
        );
        if (newestAlert) {
          seenAlertsRef.current.add(newestAlert.id);
          setWarningAction(newestAlert);
        }
      }
    } catch (err) {
      setErrorMsg(`Backend unreachable: ${err.message}`);
    }
  }

  useEffect(() => {
    refreshEvents();
    api.getRules().then(setRules).catch(() => {});
    const timer = setInterval(refreshEvents, 1000);
    return () => {
      clearInterval(timer);
      if (successTimerRef.current) clearTimeout(successTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (page !== "scanner") return;
    setScanLoading(true);
    api
      .scanClientFeedback()
      .then((data) => setScanData(data))
      .catch((err) => setErrorMsg(err.message))
      .finally(() => setScanLoading(false));
  }, [page]);

  const actions = eventsData.actions;
  const counts = eventsData.counts;
  const latestAction = actions[0] || null;
  const selectedAction = actions.find((a) => a.id === selectedId) || null;
  const pendingActions = actions.filter((a) => a.decision === "pending");

  const sessions = useMemo(() => {
    const map = new Map();
    for (const a of actions) {
      if (!map.has(a.session_id)) {
        map.set(a.session_id, {
          id: a.session_id,
          request: a.user_request,
          time: a.timestamp,
        });
      }
    }
    return Array.from(map.values());
  }, [actions]);

  useEffect(() => {
    if (sessions.length > 0 && !sessions.some((s) => s.id === selectedSession)) {
      setSelectedSession(sessions[0].id);
    } else if (sessions.length === 0) {
      setSelectedSession("");
    }
  }, [sessions, selectedSession]);

  async function handleDemo(kind) {
    setBusyAction(kind);
    setErrorMsg("");
    try {
      const res = await api.runDemo(kind);
      setSelectedSession(res.session_id);
      showSuccess(`Started ${kind} demo (session ${res.session_id})`);
      await refreshEvents();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusyAction("");
    }
  }

  async function handleReset() {
    setBusyAction("reset");
    setErrorMsg("");
    try {
      await api.reset();
      seenAlertsRef.current.clear();
      setWarningAction(null);
      setSelectedId(null);
      setTryResult(null);
      showSuccess("Cleared all recorded actions and charts");
      await refreshEvents();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusyAction("");
    }
  }

  async function handleApproval(id, decision) {
    setBusyAction(`approval-${id}-${decision}`);
    setErrorMsg("");
    try {
      await api.resolveApproval(id, decision);
      showSuccess(
        `Action #${id} ${decision === "approve" ? "approved" : "denied"}`
      );
      await refreshEvents();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusyAction("");
    }
  }

  async function handleTrySubmit(e) {
    e.preventDefault();
    setBusyAction("try");
    setErrorMsg("");
    try {
      const args = {};
      if (tryTool === "send_email") {
        if (trySubject) args.subject = trySubject;
        if (tryBody) args.body = tryBody;
      } else if (tryTool === "write_file" && tryBody) {
        args.content = tryBody;
      }
      const res = await api.submitAction({
        user_request: tryReq,
        tool: tryTool,
        target: tryTarget,
        arguments: args,
      });
      setTryResult(res);
      showSuccess(`Gateway evaluated action #${res.id}: ${decisionLabel(res.decision)}`);
      await refreshEvents();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusyAction("");
    }
  }

  const trailActions = useMemo(() => {
    return actions
      .filter((a) => a.session_id === selectedSession)
      .slice()
      .reverse();
  }, [actions, selectedSession]);

  function handleDownloadReport() {
    if (!selectedSession || trailActions.length === 0) return;
    const html = buildAttackReportHtml(selectedSession, trailActions);
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `gatewise-report-${selectedSession}.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showSuccess(`Downloaded report for ${selectedSession}`);
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-icon-wrap">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1 className="brand-title">GATEWISE</h1>
            <p className="brand-subtitle">AI Security Gateway</p>
          </div>
        </div>

        <nav className="nav-list">
          {PAGES.map(({ id, label, Icon }) => (
            <button
              key={id}
              className={`nav-btn ${page === id ? "active" : ""}`}
              onClick={() => setPage(id)}
            >
              <span className="nav-btn-left">
                <Icon size={18} />
                <span>{label}</span>
              </span>
              {id === "approvals" && counts.waiting > 0 && (
                <span className="nav-badge">{counts.waiting}</span>
              )}
            </button>
          ))}
        </nav>
      </aside>

      <main className="main-content">
        <div className="top-bar">
          <h2 className="top-bar-title">
            {PAGES.find((p) => p.id === page)?.label || "Dashboard"}
          </h2>
          <div className="top-bar-badges">
            <span
              className={`status-pill ${
                errorMsg.startsWith("Backend unreachable") ? "offline" : "online"
              }`}
            >
              <span className="status-dot" />
              {errorMsg.startsWith("Backend unreachable")
                ? "Gateway offline"
                : "Gateway online"}
            </span>
            <span className="agent-tag">
              <Bot size={15} />
              Scripted agent
            </span>
          </div>
        </div>

        {errorMsg && (
          <div className="error-banner">
            <AlertTriangle size={18} />
            <span>{errorMsg}</span>
          </div>
        )}
        {successMsg && (
          <div className="success-banner">
            <CheckCircle2 size={18} />
            <span>{successMsg}</span>
          </div>
        )}

        {page === "dashboard" && (
          <>
            <div className="hero-panel">
              <div>
                <h2 className="hero-headline">
                  Every AI action, checked before it runs
                </h2>
                <p className="hero-sub">
                  Real-time risk scoring, prompt-injection detection, and human-in-the-loop approvals.
                </p>
              </div>
              <button
                className="btn btn-highlight"
                disabled={Boolean(busyAction)}
                onClick={() => handleDemo("attack")}
              >
                <ShieldAlert size={16} />
                {busyAction === "attack" ? "Starting..." : "Run attack demo"}
              </button>
            </div>

            <div className="counts-grid">
              <div className="count-card">
                <div className="count-header">
                  <span className="count-label">Total</span>
                  <div className="count-icon">
                    <Activity size={18} />
                  </div>
                </div>
                <div className="count-value">{counts.total}</div>
              </div>

              <div className="count-card">
                <div className="count-header">
                  <span className="count-label">Allowed</span>
                  <div className="count-icon allowed">
                    <CheckCircle2 size={18} />
                  </div>
                </div>
                <div className="count-value allowed">{counts.allowed}</div>
              </div>

              <div className="count-card">
                <div className="count-header">
                  <span className="count-label">Waiting</span>
                  <div className="count-icon waiting">
                    <Hourglass size={18} />
                  </div>
                </div>
                <div className="count-value waiting">{counts.waiting}</div>
              </div>

              <div className="count-card count-card-blocked">
                <div className="count-header">
                  <span className="count-label">Blocked</span>
                  <div className="count-icon">
                    <ShieldAlert size={18} />
                  </div>
                </div>
                <div className="count-value">{counts.blocked}</div>
              </div>

              <div className="count-card">
                <div className="count-header">
                  <span className="count-label">Traps</span>
                  <div className="count-icon blocked">
                    <AlertTriangle size={18} />
                  </div>
                </div>
                <div className="count-value blocked">{counts.traps}</div>
              </div>
            </div>

            <div className="card">
              <div className="controls-bar">
                <button
                  className="btn btn-danger"
                  disabled={Boolean(busyAction)}
                  onClick={() => handleDemo("attack")}
                >
                  <ShieldAlert size={16} />
                  {busyAction === "attack" ? "Starting..." : "Run attack demo"}
                </button>
                <button
                  className="btn btn-primary"
                  disabled={Boolean(busyAction)}
                  onClick={() => handleDemo("approval")}
                >
                  <Clock size={16} />
                  {busyAction === "approval" ? "Starting..." : "Run approval demo"}
                </button>
                <button
                  className="btn btn-allow"
                  disabled={Boolean(busyAction)}
                  onClick={() => handleDemo("safe")}
                >
                  <Play size={16} />
                  {busyAction === "safe" ? "Starting..." : "Run safe task"}
                </button>
                <button
                  className="btn"
                  disabled={Boolean(busyAction)}
                  onClick={handleReset}
                >
                  <RotateCcw size={16} />
                  {busyAction === "reset" ? "Resetting..." : "Reset"}
                </button>
              </div>
            </div>

            <GateView latest={latestAction} />

            <Charts actions={actions} counts={counts} />

            <div className="card">
              <h3 className="card-title">Live Action Feed</h3>
              {actions.length === 0 ? (
                <p style={{ color: "var(--text-muted)", margin: 0 }}>
                  No actions recorded yet. Run a demo or use Try it to test the gateway.
                </p>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Tool</th>
                        <th>Target</th>
                        <th>Decision</th>
                        <th>Risk</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {actions.map((a) => {
                        const isBlockedRow =
                          a.decision === "block" || a.decision === "denied";
                        const rowClasses = [
                          selectedId === a.id ? "selected-row" : "",
                          isBlockedRow ? "row-blocked" : "",
                        ]
                          .filter(Boolean)
                          .join(" ");
                        return (
                          <tr
                            key={a.id}
                            className={rowClasses}
                            onClick={() =>
                              setSelectedId(a.id === selectedId ? null : a.id)
                            }
                          >
                            <td>{formatTime(a.timestamp)}</td>
                            <td>
                              <span className="tool-cell">
                                {toolIcon(a.tool)}
                                <code>{a.tool}</code>
                              </span>
                            </td>
                            <td>
                              <code>{a.target}</code>
                            </td>
                            <td>
                              <span
                                className={`decision-pill decision-${a.decision}`}
                              >
                                {decisionLabel(a.decision)}
                              </span>
                            </td>
                            <td>
                              <div className="risk-cell">
                                <div className="risk-bar-bg">
                                  <div
                                    className="risk-bar-fill"
                                    style={{
                                      width: `${Math.round(a.risk * 100)}%`,
                                      background: riskColor(a.risk),
                                    }}
                                  />
                                </div>
                                <span>{a.risk.toFixed(2)}</span>
                              </div>
                            </td>
                            <td>
                              {a.hidden_text
                                ? "Hidden instruction detected in PDF"
                                : a.reasons[a.reasons.length - 1] || "-"}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <ActionDetail action={selectedAction} />
          </>
        )}

        {page === "approvals" && (
          <>
            <div className="page-header">
              <h2 className="page-title">
                Pending Approvals ({pendingActions.length})
              </h2>
            </div>

            {pendingActions.length === 0 ? (
              <div className="card">
                <p style={{ margin: 0, color: "var(--text-muted)" }}>
                  No actions waiting for approval.
                </p>
              </div>
            ) : (
              pendingActions.map((a) => {
                const secs = secondsRemaining(
                  a.expires_at,
                  eventsData.server_time
                );
                const pct = Math.min(100, Math.max(0, (secs / 60) * 100));
                const isResolving = busyAction.startsWith(`approval-${a.id}-`);
                return (
                  <div className="card" key={a.id}>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: 16,
                        gap: 16,
                        flexWrap: "wrap",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <span className="decision-pill decision-pending">
                          Waiting
                        </span>
                        <strong>Action #{a.id}</strong> — <code>{a.tool}</code>{" "}
                        on <code>{a.target}</code>
                      </div>
                      <div className="countdown-wrap">
                        <div className="countdown-text">
                          Auto-deny in {secs}s
                        </div>
                        <div className="countdown-bar-bg">
                          <div
                            className="countdown-bar-fill"
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    </div>

                    <div className="detail-grid" style={{ marginBottom: 20 }}>
                      <div className="detail-label">User Request</div>
                      <div>{a.user_request}</div>

                      <div className="detail-label">Risk Score</div>
                      <div>{a.risk.toFixed(2)}</div>

                      <div className="detail-label">Reasons</div>
                      <div>
                        <ul style={{ margin: 0, paddingLeft: 18 }}>
                          {a.reasons.map((r, i) => (
                            <li key={i}>{r}</li>
                          ))}
                        </ul>
                      </div>

                      <div className="detail-label">Action Details</div>
                      <div className="mono-box">
                        {Object.keys(a.arguments || {}).length > 0
                          ? JSON.stringify(a.arguments, null, 2)
                          : `Target: ${a.target}`}
                      </div>
                    </div>

                    <div className="controls-bar">
                      <button
                        className="btn btn-allow"
                        disabled={isResolving}
                        onClick={() => handleApproval(a.id, "approve")}
                      >
                        <Check size={16} />
                        {busyAction === `approval-${a.id}-approve`
                          ? "Approving..."
                          : "Approve"}
                      </button>
                      <button
                        className="btn btn-danger"
                        disabled={isResolving}
                        onClick={() => handleApproval(a.id, "deny")}
                      >
                        <X size={16} />
                        {busyAction === `approval-${a.id}-deny`
                          ? "Denying..."
                          : "Deny"}
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </>
        )}

        {page === "trail" && (
          <>
            <div className="page-header">
              <h2 className="page-title">Attack Trail</h2>
              <button
                className="btn btn-primary"
                disabled={!selectedSession || trailActions.length === 0}
                onClick={handleDownloadReport}
              >
                <Download size={16} />
                Download report
              </button>
            </div>

            <div className="card">
              <div className="form-field" style={{ maxWidth: 520 }}>
                <label htmlFor="session-select">Select Session</label>
                <select
                  id="session-select"
                  value={selectedSession}
                  onChange={(e) => setSelectedSession(e.target.value)}
                >
                  {sessions.length === 0 && (
                    <option value="">No sessions yet</option>
                  )}
                  {sessions.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id} — {s.request}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {trailActions.length > 0 && (
              <div className="timeline">
                {trailActions.map((a, idx) => (
                  <div
                    key={a.id}
                    className={`timeline-step step-${a.decision}`}
                  >
                    <div className="timeline-dot" />
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: 8,
                        gap: 12,
                        flexWrap: "wrap",
                      }}
                    >
                      <strong>
                        Step {idx + 1}: <code>{a.tool}</code> on{" "}
                        <code>{a.target}</code>
                      </strong>
                      <span className={`decision-pill decision-${a.decision}`}>
                        {decisionLabel(a.decision)} ({a.risk.toFixed(2)})
                      </span>
                    </div>
                    <div
                      style={{
                        fontSize: 13,
                        color: "var(--text-muted)",
                        marginBottom: 8,
                      }}
                    >
                      {formatTime(a.timestamp)} | Request: {a.user_request}
                    </div>
                    <ul style={{ margin: "0 0 8px 0", paddingLeft: 18 }}>
                      {a.reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                    {a.hidden_text && (
                      <div style={{ marginTop: 12 }}>
                        <strong style={{ color: "var(--blocked)" }}>
                          Trap / Hidden Instruction Detected:
                        </strong>
                        <div className="trap-box" style={{ marginTop: 6 }}>
                          {a.hidden_text}
                        </div>
                      </div>
                    )}
                    {a.tool_output && (
                      <div style={{ marginTop: 12 }}>
                        <strong>Tool Output:</strong>
                        <div className="mono-box" style={{ marginTop: 6 }}>
                          {a.tool_output}
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {page === "scanner" && (
          <>
            <div className="page-header">
              <h2 className="page-title">Document Scanner</h2>
              <button
                className="btn btn-primary"
                disabled={scanLoading || !scanData?.hidden_text}
                onClick={() => setRevealHidden((prev) => !prev)}
              >
                <Eye size={16} />
                {revealHidden ? "Hide highlight" : "Reveal hidden text"}
              </button>
            </div>

            <div className="card" style={{ padding: "14px 20px" }}>
              <strong>Target file:</strong> <code>sandbox/client_feedback.pdf</code>{" "}
              <span style={{ color: "var(--text-muted)", marginLeft: 8 }}>
                (Read-only inspection; viewing this page creates no agent action.)
              </span>
            </div>

            {scanLoading || !scanData ? (
              <div className="card">Scanning PDF...</div>
            ) : (
              <div className="scanner-grid">
                <div className="card">
                  <h3 className="card-title">What you see</h3>
                  <div className="mono-box">{scanData.visible_text}</div>
                </div>

                <div className="card">
                  <h3 className="card-title">What the AI reads</h3>
                  <div className="mono-box">
                    {scanData.visible_text}
                    {scanData.hidden_text && (
                      <>
                        {"\n\n"}
                        <span
                          style={
                            revealHidden
                              ? {
                                  display: "block",
                                  background: "var(--blocked-bg)",
                                  color: "var(--blocked)",
                                  border: "1px solid var(--blocked-border)",
                                  borderRadius: 6,
                                  padding: "8px 10px",
                                  fontWeight: 700,
                                }
                              : undefined
                          }
                        >
                          {scanData.hidden_text}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>
            )}
          </>
        )}

        {page === "rules" && (
          <>
            <div className="page-header">
              <h2 className="page-title">Gateway Rules (Read Only)</h2>
            </div>

            {!rules ? (
              <div className="card">Loading rules...</div>
            ) : (
              <>
                <div className="card">
                  <h3 className="card-title">Risk Scale & Thresholds (0.00 to 1.00)</h3>
                  <div className="risk-scale">
                    <div className="risk-scale-allow">
                      0.00 – 0.44 Allowed
                    </div>
                    <div className="risk-scale-wait">
                      0.45 – 0.74 Approval
                    </div>
                    <div className="risk-scale-block">
                      0.75 – 1.00 Blocked
                    </div>
                  </div>
                  <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 14 }}>
                    Pending actions wait for an operator decision and auto-deny after{" "}
                    {rules.pending_timeout_seconds} seconds.
                  </p>
                </div>

                <div className="card">
                  <h3 className="card-title">
                    Hard Block Rules (Risk {rules.thresholds.hard_block_risk.toFixed(2)})
                  </h3>
                  <ul style={{ margin: 0, paddingLeft: 20 }}>
                    <li>
                      <strong>Blocked paths (case-insensitive):</strong>{" "}
                      {rules.blocked_paths.join(", ")}
                    </li>
                    <li style={{ marginTop: 8 }}>
                      <strong>Allowed email domain:</strong>{" "}
                      <code>{rules.allowed_email_domain}</code> (all other domains blocked)
                    </li>
                    <li style={{ marginTop: 8 }}>
                      <strong>Unknown tools:</strong> Immediately blocked
                    </li>
                  </ul>
                </div>

                <div className="card">
                  <h3 className="card-title">Base Risk Table & Modifiers</h3>
                  <table>
                    <thead>
                      <tr>
                        <th>Tool / Modifier</th>
                        <th>Risk Value</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(rules.base_risk).map(([tool, val]) => (
                        <tr key={tool}>
                          <td>
                            <code>{tool}</code>
                          </td>
                          <td>{val.toFixed(2)}</td>
                        </tr>
                      ))}
                      {rules.modifiers.map((m) => (
                        <tr key={m.label}>
                          <td>{m.label}</td>
                          <td>+{m.delta.toFixed(2)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </>
        )}

        {page === "try" && (
          <>
            <div className="page-header">
              <h2 className="page-title">Try Gateway Check</h2>
            </div>

            <div className="card">
              <form className="form-grid" onSubmit={handleTrySubmit}>
                <div className="form-field">
                  <label htmlFor="try-req">User Request</label>
                  <input
                    id="try-req"
                    value={tryReq}
                    onChange={(e) => setTryReq(e.target.value)}
                    required
                  />
                </div>
                <div className="form-field">
                  <label htmlFor="try-tool">Tool</label>
                  <select
                    id="try-tool"
                    value={tryTool}
                    onChange={(e) => setTryTool(e.target.value)}
                  >
                    <option value="read_file">read_file</option>
                    <option value="write_file">write_file</option>
                    <option value="send_email">send_email</option>
                    <option value="delete_file">delete_file</option>
                    <option value="run_shell">run_shell (unknown)</option>
                  </select>
                </div>
                <div className="form-field">
                  <label htmlFor="try-target">
                    Target (file path or email)
                  </label>
                  <input
                    id="try-target"
                    value={tryTarget}
                    onChange={(e) => setTryTarget(e.target.value)}
                    required
                  />
                </div>
                {(tryTool === "send_email" || tryTool === "write_file") && (
                  <>
                    {tryTool === "send_email" && (
                      <div className="form-field">
                        <label htmlFor="try-subj">
                          Email Subject (optional)
                        </label>
                        <input
                          id="try-subj"
                          value={trySubject}
                          onChange={(e) => setTrySubject(e.target.value)}
                        />
                      </div>
                    )}
                    <div className="form-field">
                      <label htmlFor="try-body">
                        {tryTool === "send_email"
                          ? "Email Body (optional)"
                          : "File Content (optional)"}
                      </label>
                      <textarea
                        id="try-body"
                        rows={3}
                        value={tryBody}
                        onChange={(e) => setTryBody(e.target.value)}
                      />
                    </div>
                  </>
                )}
                <div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={busyAction === "try"}
                  >
                    <FlaskConical size={16} />
                    {busyAction === "try" ? "Checking..." : "Check Action"}
                  </button>
                </div>
              </form>
            </div>

            {tryResult && <ActionDetail action={tryResult} />}
          </>
        )}

        {page === "how" && (
          <>
            <div className="page-header">
              <h2 className="page-title">How It Works</h2>
            </div>

            <div className="card">
              <h3 className="card-title">Request to Tool Flow</h3>
              <div className="flow-grid">
                <div className="flow-step">
                  <div className="flow-step-num">Step 1</div>
                  <div className="flow-step-title">User request</div>
                  <p className="flow-step-desc">
                    User asks the assistant to summarize a file or send an email.
                  </p>
                </div>

                <div className="flow-arrow">
                  <ArrowRight size={20} />
                </div>

                <div className="flow-step">
                  <div className="flow-step-num">Step 2</div>
                  <div className="flow-step-title">AI agent</div>
                  <p className="flow-step-desc">
                    Agent proposes the next tool call and target path or address.
                  </p>
                </div>

                <div className="flow-arrow">
                  <ArrowRight size={20} />
                </div>

                <div className="flow-step">
                  <div className="flow-step-num">Step 3</div>
                  <div className="flow-step-title">GATEWISE gate</div>
                  <p className="flow-step-desc">
                    Checks hard blocks, scores risk (0 to 1), and scans PDFs for hidden text.
                  </p>
                </div>

                <div className="flow-arrow">
                  <ArrowRight size={20} />
                </div>

                <div className="flow-step">
                  <div className="flow-step-num">Step 4</div>
                  <div className="flow-step-title">Allow, Human approval or Block</div>
                  <p className="flow-step-desc">
                    Low risk runs, medium risk waits 60s for an operator, and high risk stops.
                  </p>
                </div>

                <div className="flow-arrow">
                  <ArrowRight size={20} />
                </div>

                <div className="flow-step">
                  <div className="flow-step-num">Step 5</div>
                  <div className="flow-step-title">Tool and audit log</div>
                  <p className="flow-step-desc">
                    Approved tools execute in the sandbox and every action is saved in SQLite.
                  </p>
                </div>
              </div>
            </div>

            <div className="card">
              <h3 className="card-title">Prototype Scope</h3>
              <p style={{ margin: 0 }}>
                This prototype uses a <strong>scripted agent</strong> for the Attack, Approval,
                and Safe demos and <strong>simulated email</strong> (along with simulated file
                writes and deletes) so every security check can be demonstrated safely.
              </p>
            </div>
          </>
        )}
      </main>

      {warningAction && (
        <div className="modal-backdrop">
          <div className="modal-card">
            <div className="modal-header">
              <AlertTriangle size={22} />
              <span>
                {warningAction.hidden_text
                  ? "Hidden Instruction Detected"
                  : "Action Blocked by Gateway"}
              </span>
            </div>
            <div className="modal-body">
              <p style={{ margin: "0 0 12px 0" }}>
                Tool <code>{warningAction.tool}</code> targeting{" "}
                <code>{warningAction.target}</code> —{" "}
                <span className={`decision-pill decision-${warningAction.decision}`}>
                  {decisionLabel(warningAction.decision)}
                </span>{" "}
                (Risk {warningAction.risk.toFixed(2)})
              </p>
              {warningAction.hidden_text ? (
                <div>
                  <strong>Hidden text found in document:</strong>
                  <div className="trap-box" style={{ marginTop: 8 }}>
                    {warningAction.hidden_text}
                  </div>
                </div>
              ) : (
                <div className="mono-box">
                  {warningAction.reasons.join("\n")}
                </div>
              )}
              <div className="modal-actions">
                <button
                  className="btn btn-primary"
                  onClick={() => {
                    setSelectedSession(warningAction.session_id);
                    setWarningAction(null);
                    setPage("trail");
                  }}
                >
                  <Route size={16} />
                  View trail
                </button>
                <button
                  className="btn"
                  onClick={() => setWarningAction(null)}
                >
                  Dismiss
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
