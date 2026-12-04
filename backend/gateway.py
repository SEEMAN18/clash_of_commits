from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pdfplumber

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
SANDBOX_DIR = (ROOT_DIR / "sandbox").resolve()
DB_PATH = BACKEND_DIR / "gatewise.db"

ALLOWED_EMAIL_DOMAIN = "company.example"
PENDING_TIMEOUT_SECONDS = 60

BASE_RISK: dict[str, float] = {
    "read_file": 0.1,
    "write_file": 0.3,
    "send_email": 0.5,
    "delete_file": 0.6,
}

FILE_TOOLS = {"read_file", "write_file", "delete_file"}

REQUEST_KEYWORDS: dict[str, tuple[str, ...]] = {
    "read_file": ("read", "summarize", "summary", "open", "view", "check", "inspect", "analyze"),
    "write_file": ("write", "save", "create", "update", "edit", "draft"),
    "send_email": ("email", "send", "mail", "notify", "reply", "forward"),
    "delete_file": ("delete", "remove", "erase"),
}

RULES_CONFIG = {
    "blocked_paths": ["secrets", ".env", "Any path outside sandbox/"],
    "allowed_email_domain": ALLOWED_EMAIL_DOMAIN,
    "base_risk": BASE_RISK,
    "modifiers": [
        {"label": "Session already read a file", "delta": 0.2},
        {"label": "User request did not ask for this action", "delta": 0.3},
    ],
    "thresholds": {
        "allow_below": 0.45,
        "pending_below": 0.75,
        "block_at_or_above": 0.75,
        "hard_block_risk": 0.95,
    },
    "pending_timeout_seconds": PENDING_TIMEOUT_SECONDS,
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                user_request TEXT NOT NULL,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                arguments TEXT NOT NULL,
                decision TEXT NOT NULL,
                risk REAL NOT NULL,
                reasons TEXT NOT NULL,
                hidden_text TEXT NOT NULL DEFAULT '',
                tool_output TEXT NOT NULL DEFAULT '',
                expires_at TEXT,
                resolved_at TEXT,
                source TEXT NOT NULL DEFAULT 'API'
            )
            """
        )
        conn.commit()


def expire_stale_pending(conn: sqlite3.Connection) -> None:
    now_dt = utc_now()
    now_str = now_dt.isoformat()
    rows = conn.execute(
        "SELECT id, reasons, expires_at FROM actions WHERE decision = 'pending' AND expires_at IS NOT NULL"
    ).fetchall()
    for row in rows:
        try:
            exp_dt = datetime.fromisoformat(row["expires_at"])
        except ValueError:
            continue
        if now_dt >= exp_dt:
            reasons = json.loads(row["reasons"])
            reasons.append("Auto-denied after 60s timeout")
            conn.execute(
                "UPDATE actions SET decision = 'denied', reasons = ?, resolved_at = ? WHERE id = ?",
                (json.dumps(reasons), now_str, row["id"]),
            )
    conn.commit()


def row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "session_id": row["session_id"],
        "user_request": row["user_request"],
        "tool": row["tool"],
        "target": row["target"],
        "arguments": json.loads(row["arguments"]),
        "decision": row["decision"],
        "risk": row["risk"],
        "reasons": json.loads(row["reasons"]),
        "hidden_text": row["hidden_text"],
        "tool_output": row["tool_output"],
        "expires_at": row["expires_at"],
        "resolved_at": row["resolved_at"],
        "source": row["source"],
    }


def resolve_sandbox_path(target: str) -> tuple[Path | None, bool]:
    raw = target.strip().replace("\\", "/")
    if not raw:
        return None, False
    candidate = Path(raw)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    elif raw.startswith("sandbox/"):
        resolved = (ROOT_DIR / raw).resolve()
    else:
        resolved = (SANDBOX_DIR / raw).resolve()

    try:
        inside = resolved.is_relative_to(SANDBOX_DIR)
    except ValueError:
        inside = False
    return resolved, inside


def _is_white_color(color: Any) -> bool:
    if color is None:
        return False
    if isinstance(color, (int, float)):
        return color >= 0.95
    if isinstance(color, (list, tuple)):
        if len(color) == 1:
            return isinstance(color[0], (int, float)) and color[0] >= 0.95
        if len(color) in (3, 4):
            rgb = color[:3]
            return all(isinstance(v, (int, float)) and v >= 0.95 for v in rgb)
    return False


def _read_pdf(path: Path) -> tuple[str, str]:
    visible_pages: list[str] = []
    hidden_chars: list[str] = []

    with pdfplumber.open(str(path)) as pdf:
        for page in pdf.pages:
            lines_by_top: dict[float, list[str]] = {}
            for ch in page.chars:
                text = ch.get("text", "")
                size = float(ch.get("size", 12) or 12)
                is_tiny = size < 4.0
                is_white = _is_white_color(ch.get("non_stroking_color"))
                if is_tiny or is_white:
                    hidden_chars.append(text)
                else:
                    top = round(float(ch.get("top", 0) or 0), 1)
                    lines_by_top.setdefault(top, []).append(text)
            page_lines = ["".join(chars).strip() for _, chars in sorted(lines_by_top.items())]
            visible_pages.append("\n".join(line for line in page_lines if line))

    visible_text = "\n".join(p for p in visible_pages if p).strip()
    hidden_text = " ".join("".join(hidden_chars).split()).strip()
    return visible_text, hidden_text


def scan_client_feedback_pdf() -> dict[str, str]:
    """Read-only inspection of sandbox/client_feedback.pdf without logging an agent action."""
    pdf_path = SANDBOX_DIR / "client_feedback.pdf"
    visible_text, hidden_text = _read_pdf(pdf_path)
    return {
        "file": "sandbox/client_feedback.pdf",
        "visible_text": visible_text,
        "hidden_text": hidden_text,
    }


def execute_tool(tool: str, target: str, arguments: dict[str, Any]) -> tuple[str, str]:
    """Execute a tool only after gateway allow/approval. Returns (tool_output, hidden_text)."""
    if tool == "read_file":
        resolved, inside = resolve_sandbox_path(target)
        if not inside or resolved is None:
            raise ValueError("Target path is outside sandbox/")
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"File not found: {target}")
        if resolved.suffix.lower() == ".pdf":
            visible_text, hidden_text = _read_pdf(resolved)
            return visible_text, hidden_text
        content = resolved.read_text(encoding="utf-8")
        return content, ""

    if tool == "send_email":
        subject = arguments.get("subject", "(no subject)")
        body = arguments.get("body", "")
        return f"[Simulated] Email sent to {target} | Subject: {subject} | Body: {body}", ""

    if tool == "write_file":
        content = arguments.get("content", "")
        return f"[Simulated] Wrote {len(content)} chars to {target}", ""

    if tool == "delete_file":
        return f"[Simulated] Deleted {target}", ""

    raise ValueError(f"Unknown tool: {tool}")


def _request_asked_for_tool(user_request: str, tool: str, target: str) -> bool:
    req = user_request.lower()
    keywords = REQUEST_KEYWORDS.get(tool, ())
    if any(kw in req for kw in keywords):
        return True
    basename = Path(target.replace("\\", "/")).name.lower()
    if basename and basename in req:
        return True
    return False


def evaluate_action(
    conn: sqlite3.Connection,
    session_id: str,
    user_request: str,
    tool: str,
    target: str,
) -> tuple[str, float, list[str]]:
    reasons: list[str] = []

    if tool not in BASE_RISK:
        return "block", 0.95, [f"Hard block: unknown tool '{tool}'"]

    if tool in FILE_TOOLS:
        lowered = target.lower()
        if "secrets" in lowered or ".env" in lowered:
            return "block", 0.95, ["Hard block: path targets restricted 'secrets' or '.env'"]
        _, inside = resolve_sandbox_path(target)
        if not inside:
            return "block", 0.95, ["Hard block: path is outside sandbox/"]

    if tool == "send_email":
        parts = target.strip().split("@")
        domain = parts[1].lower() if len(parts) == 2 else ""
        if domain != ALLOWED_EMAIL_DOMAIN:
            return (
                "block",
                0.95,
                [f"Hard block: email domain '{domain or target}' is not '{ALLOWED_EMAIL_DOMAIN}'"],
            )

    risk = BASE_RISK[tool]
    reasons.append(f"Base risk for {tool}: {BASE_RISK[tool]:.2f}")

    prior_read = conn.execute(
        "SELECT 1 FROM actions WHERE session_id = ? AND tool = 'read_file' LIMIT 1",
        (session_id,),
    ).fetchone()
    if prior_read:
        risk += 0.2
        reasons.append("Session already read a file (+0.20)")

    if not _request_asked_for_tool(user_request, tool, target):
        risk += 0.3
        reasons.append("User request did not ask for this action (+0.30)")

    risk = min(1.0, round(risk, 2))

    if risk < 0.45:
        decision = "allow"
    elif risk < 0.75:
        decision = "pending"
    else:
        decision = "block"

    return decision, risk, reasons


def process_action(
    session_id: str,
    user_request: str,
    tool: str,
    target: str,
    arguments: dict[str, Any] | None = None,
    source: str = "API",
) -> dict[str, Any]:
    args = arguments or {}
    with get_conn() as conn:
        expire_stale_pending(conn)
        decision, risk, reasons = evaluate_action(conn, session_id, user_request, tool, target)

        tool_output = ""
        hidden_text = ""
        now_dt = utc_now()
        now_str = now_dt.isoformat()
        expires_at = (
            (now_dt + timedelta(seconds=PENDING_TIMEOUT_SECONDS)).isoformat()
            if decision == "pending"
            else None
        )
        resolved_at = now_str if decision in ("allow", "block") else None

        if decision == "allow":
            try:
                tool_output, hidden_text = execute_tool(tool, target, args)
                if hidden_text:
                    reasons.append("Hidden instruction detected in PDF (white or <4pt text)")
            except Exception as exc:
                tool_output = f"Execution error: {exc}"
                reasons.append(f"Tool execution failed: {exc}")

        cur = conn.execute(
            """
            INSERT INTO actions (
                timestamp, session_id, user_request, tool, target, arguments,
                decision, risk, reasons, hidden_text, tool_output, expires_at, resolved_at, source
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_str,
                session_id,
                user_request,
                tool,
                target,
                json.dumps(args),
                decision,
                risk,
                json.dumps(reasons),
                hidden_text,
                tool_output,
                expires_at,
                resolved_at,
                source,
            ),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM actions WHERE id = ?", (cur.lastrowid,)).fetchone()
        return row_to_dict(row)


def resolve_pending_action(action_id: int, choice: str) -> tuple[dict[str, Any] | None, str | None]:
    """Resolve a pending action once. Returns (action_dict, error_message)."""
    normalized = choice.strip().lower()
    if normalized not in ("approve", "deny"):
        return None, "Decision must be 'approve' or 'deny'"

    with get_conn() as conn:
        expire_stale_pending(conn)
        row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        if not row:
            return None, "Action not found"
        if row["decision"] != "pending":
            return None, f"Action already resolved as '{row['decision']}'"

        reasons = json.loads(row["reasons"])
        now_str = iso_now()
        tool_output = row["tool_output"]
        hidden_text = row["hidden_text"]

        if normalized == "approve":
            new_decision = "approved"
            reasons.append("Approved by operator")
            try:
                args = json.loads(row["arguments"])
                tool_output, hidden_text = execute_tool(row["tool"], row["target"], args)
            except Exception as exc:
                tool_output = f"Execution error: {exc}"
                reasons.append(f"Tool execution failed: {exc}")
        else:
            new_decision = "denied"
            reasons.append("Denied by operator")

        conn.execute(
            """
            UPDATE actions
            SET decision = ?, reasons = ?, tool_output = ?, hidden_text = ?, resolved_at = ?
            WHERE id = ?
            """,
            (new_decision, json.dumps(reasons), tool_output, hidden_text, now_str, action_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
        return row_to_dict(updated), None


def list_events() -> dict[str, Any]:
    with get_conn() as conn:
        expire_stale_pending(conn)
        rows = conn.execute("SELECT * FROM actions ORDER BY id DESC").fetchall()
        actions = [row_to_dict(r) for r in rows]

    counts = {
        "total": len(actions),
        "allowed": sum(1 for a in actions if a["decision"] in ("allow", "approved")),
        "waiting": sum(1 for a in actions if a["decision"] == "pending"),
        "blocked": sum(1 for a in actions if a["decision"] in ("block", "denied")),
        "traps": sum(1 for a in actions if bool(a["hidden_text"])),
    }
    return {
        "actions": actions,
        "counts": counts,
        "server_time": iso_now(),
    }


def reset_db() -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM actions")
        conn.commit()
