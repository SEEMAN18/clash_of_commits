import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const COLORS = {
  allowed: "var(--allowed)",
  waiting: "var(--waiting)",
  blocked: "var(--blocked)",
};

function decisionCategory(decision) {
  if (decision === "allow" || decision === "approved") return "allowed";
  if (decision === "pending") return "waiting";
  return "blocked";
}

function decisionColor(decision) {
  return COLORS[decisionCategory(decision)];
}

function formatTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString();
}

function RiskTimelineTooltip({ active, payload }) {
  if (!active || !payload || !payload.length) return null;
  const item = payload[0].payload;
  return (
    <div className="chart-tooltip">
      <div style={{ fontWeight: 700, marginBottom: 4 }}>
        Action #{item.id} — {item.time}
      </div>
      <div>
        <strong>Tool:</strong> <code>{item.tool}</code>
      </div>
      <div>
        <strong>Target:</strong> <code>{item.target}</code>
      </div>
      <div>
        <strong>Risk:</strong> {item.risk.toFixed(2)}
      </div>
      <div style={{ marginTop: 4, color: "var(--text-muted)" }}>
        <strong>Reason:</strong> {item.reason}
      </div>
    </div>
  );
}

export default function Charts({ actions, counts }) {
  const hasData = actions.length > 0;

  const timelineData = actions
    .slice()
    .reverse()
    .map((a) => ({
      id: a.id,
      label: `#${a.id}`,
      time: formatTime(a.timestamp),
      tool: a.tool,
      target: a.target,
      risk: a.risk,
      decision: a.decision,
      reason: a.hidden_text
        ? "Hidden instruction detected in PDF"
        : a.reasons[a.reasons.length - 1] || "-",
    }));

  const donutData = [
    { name: "Allowed", value: counts.allowed, color: COLORS.allowed },
    { name: "Waiting", value: counts.waiting, color: COLORS.waiting },
    { name: "Blocked", value: counts.blocked, color: COLORS.blocked },
  ].filter((d) => d.value > 0);

  const toolMap = new Map();
  for (const a of actions) {
    if (!toolMap.has(a.tool)) {
      toolMap.set(a.tool, { tool: a.tool, allowed: 0, waiting: 0, blocked: 0 });
    }
    const entry = toolMap.get(a.tool);
    entry[decisionCategory(a.decision)] += 1;
  }
  const toolData = Array.from(toolMap.values());

  return (
    <div className="charts-grid">
      {/* 1. Risk score timeline */}
      <div className="chart-card">
        <h3 className="card-title">Risk Score Timeline</h3>
        {!hasData ? (
          <div className="chart-empty">Run a demo to see data</div>
        ) : (
          <div style={{ width: "100%", height: 260 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={timelineData} margin={{ top: 14, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="label" tick={{ fontSize: 12, fill: "var(--text-muted)" }} />
                <YAxis domain={[0, 1]} ticks={[0, 0.25, 0.45, 0.75, 1]} tick={{ fontSize: 12, fill: "var(--text-muted)" }} />
                <Tooltip content={<RiskTimelineTooltip />} cursor={{ fill: "var(--raised)" }} />
                <ReferenceLine
                  y={0.45}
                  stroke="var(--waiting)"
                  strokeDasharray="4 4"
                  label={{ value: "Approval 0.45", position: "insideTopRight", fill: "var(--waiting)", fontSize: 11 }}
                />
                <ReferenceLine
                  y={0.75}
                  stroke="var(--blocked)"
                  strokeDasharray="4 4"
                  label={{ value: "Block 0.75", position: "insideTopRight", fill: "var(--blocked)", fontSize: 11 }}
                />
                <Bar dataKey="risk" radius={[6, 6, 0, 0]} isAnimationActive={false}>
                  {timelineData.map((entry) => (
                    <Cell key={entry.id} fill={decisionColor(entry.decision)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* 2. Decision donut */}
      <div className="chart-card">
        <h3 className="card-title">Decisions</h3>
        {!hasData ? (
          <div className="chart-empty">Run a demo to see data</div>
        ) : (
          <div className="donut-wrap">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="46%"
                  innerRadius={56}
                  outerRadius={84}
                  paddingAngle={3}
                  isAnimationActive={false}
                >
                  {donutData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "var(--raised)",
                    borderColor: "var(--border)",
                    borderRadius: 10,
                    color: "var(--text)",
                  }}
                />
                <Legend verticalAlign="bottom" height={28} iconType="circle" wrapperStyle={{ color: "var(--text-muted)" }} />
              </PieChart>
            </ResponsiveContainer>
            <div className="donut-center" style={{ paddingBottom: 24 }}>
              <span className="donut-total">{counts.total}</span>
              <span className="donut-label">Total</span>
            </div>
          </div>
        )}
      </div>

      {/* 3. Actions by tool */}
      <div className="chart-card">
        <h3 className="card-title">Actions by Tool</h3>
        {!hasData ? (
          <div className="chart-empty">Run a demo to see data</div>
        ) : (
          <div style={{ width: "100%", height: 260 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toolData} margin={{ top: 14, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="tool" tick={{ fontSize: 12, fill: "var(--text-muted)" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12, fill: "var(--text-muted)" }} />
                <Tooltip
                  cursor={{ fill: "var(--raised)" }}
                  contentStyle={{
                    backgroundColor: "var(--raised)",
                    borderColor: "var(--border)",
                    borderRadius: 10,
                    color: "var(--text)",
                  }}
                />
                <Legend verticalAlign="bottom" height={28} iconType="circle" wrapperStyle={{ color: "var(--text-muted)" }} />
                <Bar dataKey="allowed" name="Allowed" stackId="a" fill={COLORS.allowed} isAnimationActive={false} />
                <Bar dataKey="waiting" name="Waiting" stackId="a" fill={COLORS.waiting} isAnimationActive={false} />
                <Bar dataKey="blocked" name="Blocked" stackId="a" fill={COLORS.blocked} radius={[6, 6, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
}
