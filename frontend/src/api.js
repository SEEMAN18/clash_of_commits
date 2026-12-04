const API_BASE = "http://localhost:8000";

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

export const api = {
  getEvents: () => request("/api/events"),
  getRules: () => request("/api/rules"),
  scanClientFeedback: () => request("/api/scanner/client-feedback"),
  runDemo: (kind) => request(`/api/demo/${kind}`, { method: "POST" }),
  reset: () => request("/api/reset", { method: "POST" }),
  submitAction: (payload) =>
    request("/api/actions", { method: "POST", body: JSON.stringify(payload) }),
  resolveApproval: (id, decision) =>
    request(`/api/approvals/${id}`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    }),
};
