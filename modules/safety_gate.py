"""Action safety / approval gate for JARVIS.

Classifies each step in a plan into low / medium / high risk and decides
whether the UI should pause for human approval before executing.

High-risk plans are blocked by default. The UI displays a manual handoff.
"""

from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Iterable, List, Mapping


# ---- verb vocabularies ----------------------------------------------------

HIGH_RISK_VERBS = {
    "run_shell", "launch_installer", "process_control", "invalid_step",
    "launch_app", "shutdown", "restart", "delete_file", "delete_folder",
    "format_drive", "rm_rf", "send_payment", "transfer_funds",
    "kill_process", "uninstall", "register_service", "reg_write",
    "powershell", "cmd", "shell", "sudo", "wget", "curl_pipe",
    "open_url_with_attachments", "clear_clipboard", "common_installer_flow",
    "install_app", "place_call", "send_email", "make_call", "schedule_task",
    "download_file", "open_file", "extract_archive", "system_setting",
    "phone_bot", "end_call",
    # Keyboard/typing/clipboard/click synthesis can drive arbitrary UI and
    # execute commands (for example Win+R + typed command), so require approval.
    "type", "type_text", "press_key", "hotkey", "click", "click_at",
    "double_click", "right_click", "drag_drop", "find_and_click",
    "get_clipboard", "set_clipboard",
}

MEDIUM_RISK_VERBS = {
    "scroll", "drag", "open_url", "launch_url",
    "set_wifi", "set_bluetooth", "open_settings", "update_software",
    "file_op", "move_mouse", "call_status", "open_verification_source",
    "open_site_support", "maximize_window", "minimize_window",
    "switch_to_window", "describe_screen",
}

LOW_RISK_VERBS = {
    "wait", "sleep", "wait_for_file", "wait_for_window", "wait_for_user",
    "common_login", "verify_download", "done", "need_human",
    "read", "scan", "ask", "query", "screenshot",
    "save_memory", "load_memory", "search_memory",
}

# ---- agency taxonomy (Round 7) -------------------------------------------
# Every tool/action has one agency level. Non-read levels require approval
# under default settings even when their risk band would otherwise be low.
AGENCY_LEVELS = ("read", "write", "execute", "communicate", "spend")

AGENCY_MAP = {
    # read-only inspection / waiting / local UI reads
    "wait": "read", "sleep": "read", "wait_for_file": "read", "wait_for_window": "read",
    "wait_for_user": "read", "common_login": "read", "verify_download": "read",
    "done": "read", "need_human": "read", "read": "read", "scan": "read", "ask": "read",
    "query": "read", "screenshot": "read", "search_memory": "read", "open_file": "read",
    "get_clipboard": "read", "move_mouse": "read", "scroll": "read",
    "open_url": "communicate", "launch_url": "communicate",
    "open_verification_source": "read", "open_site_support": "read",
    "call_status": "read", "describe_screen": "read", "maximize_window": "execute",
    "minimize_window": "execute", "switch_to_window": "execute", "drag": "execute",
    # local state or persistence changes
    "delete_file": "write", "delete_folder": "write", "format_drive": "write",
    "rm_rf": "write", "reg_write": "write", "clear_clipboard": "write",
    "download_file": "write", "extract_archive": "write", "system_setting": "write",
    "set_clipboard": "write", "set_wifi": "write", "set_bluetooth": "write",
    "open_settings": "read", "update_software": "execute", "save_memory": "write",
    "load_memory": "write", "wget": "write",
    # local code / process / UI automation
    "run_shell": "execute", "launch_installer": "execute", "process_control": "execute",
    "invalid_step": "read", "launch_app": "execute", "shutdown": "execute",
    "restart": "execute", "kill_process": "execute", "uninstall": "execute",
    "register_service": "execute", "powershell": "execute", "cmd": "execute",
    "shell": "execute", "sudo": "execute", "curl_pipe": "execute",
    "common_installer_flow": "execute", "install_app": "execute",
    "schedule_task": "execute", "phone_bot": "execute",
    "type": "execute", "type_text": "execute", "press_key": "execute", "hotkey": "execute",
    "click": "execute", "click_at": "execute", "double_click": "execute",
    "right_click": "execute", "drag_drop": "execute", "find_and_click": "execute",
    # external communication / spending
    "send_payment": "spend", "transfer_funds": "spend", "place_call": "spend",
    "make_call": "spend", "end_call": "spend", "send_email": "communicate",
    "open_url_with_attachments": "communicate",
}


def agency_level(action: str, details: dict | None = None) -> str:
    """Return the least-privilege agency level for a verb (unknown -> execute)."""
    verb = (action or "").strip().lower()
    if verb == "file_op":
        details = details if isinstance(details, dict) else {}
        op = str(details.get("operation") or details.get("op") or "").strip().lower()
        # R10-04: mirror the executor's read-alias normalization so
        # aliases carry the same agency as read_text.
        if op in {"read", "read_file", "load", "open"}:
            op = "read_text"
        if op in {"list", "exists", "read_text"}:
            return "read"
        return "write"
    return AGENCY_MAP.get(verb, "execute")


# Strings that raise the risk of a step we cannot classify purely by verb.
_DANGEROUS_KEYWORDS = (
    "shutdown", "format", "delete", "uninstall", "kill", "powershell",
    "regedit", "taskkill", "remove-item", "del /f", "bcdedit", "diskpart",
    "net user", "net localgroup", "sudo", "rm -rf", "reg add",
    "reg delete", "schtasks", "sc delete", "cipher /w",
)


# These paths are considered safe to write inside. Anything outside is bumped
# up by one risk level (low -> medium, medium -> high).
def safe_directories() -> tuple[str, ...]:
    parts: list[str] = []
    if os.name == "nt":
        drive = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        parts.extend([
            os.path.join(drive, "Documents"),
            os.path.join(drive, "Downloads"),
            os.path.join(drive, "Desktop"),
        ])
    else:
        home = os.path.expanduser("~")
        parts.extend([
            os.path.join(home, "Documents"),
            os.path.join(home, "Downloads"),
            os.path.join(home, "Desktop"),
        ])
    parts.append(os.path.abspath(os.getcwd()))
    return tuple(p for p in parts if p)


SAFE_DIRS = safe_directories()


# ---- public API -----------------------------------------------------------

@dataclass
class GateResult:
    risk_levels: List[str] = field(default_factory=list)
    highest_risk: str = "low"
    needs_approval_for_step: List[bool] = field(default_factory=list)
    approval_message: str = ""
    agency_levels: List[str] = field(default_factory=list)


_RESOLVED_SAFE_CACHE: dict[tuple[str, ...], tuple[Path, ...]] = {}


def _resolved_safe_dirs() -> tuple[Path, ...]:
    """Resolve SAFE_DIRS once per SAFE_DIRS value (tests may patch it)."""
    key = tuple(str(root) for root in SAFE_DIRS)
    cached = _RESOLVED_SAFE_CACHE.get(key)
    if cached is None:
        cached = tuple(Path(root).resolve() for root in SAFE_DIRS)
        if len(_RESOLVED_SAFE_CACHE) >= 32:
            _RESOLVED_SAFE_CACHE.clear()
        _RESOLVED_SAFE_CACHE[key] = cached
    return cached


def _path_status(path: str) -> tuple[bool, bool]:
    """Return (sensitive, under_safe_dir) with one filesystem resolution.

    Resolving the candidate and the roots repeatedly for every alias was
    several times slower than the pre-hardening gate.  Both checks need the
    same canonical path, so compute it once.  Errors fail closed:
    a broken path is treated as sensitive and outside the safe roots.
    """
    try:
        # Match _resolve_path exactly: strip quotes and expand env vars
        # (~ and %VAR%/$VAR). Inspecting the raw string would let
        # "%TEMP%\\secret.txt" or quotes hide an out-of-tree target.
        raw = str(path).strip().strip('"')
        expanded = os.path.expandvars(os.path.expanduser(raw))
        sensitive = _sensitive_segments(expanded)
        resolved_path = Path(expanded).resolve()
        if not sensitive:
            resolved_text = str(resolved_path)
            if resolved_text != expanded and _sensitive_segments(resolved_text):
                sensitive = True
        under_safe = any(resolved_path.is_relative_to(root)
                         for root in _resolved_safe_dirs())
        return sensitive, under_safe
    except (OSError, ValueError, TypeError, RuntimeError):
        return True, False


def _is_under_safe_dir(path: str) -> bool:
    if not path:
        return True
    try:
        raw = str(path).strip().strip('"')
        expanded = os.path.expandvars(os.path.expanduser(raw))
        candidate = Path(expanded).resolve()
        return any(candidate.is_relative_to(root) for root in _resolved_safe_dirs())
    except (OSError, ValueError, TypeError, RuntimeError):
        return False



_SENSITIVE_BASENAMES = frozenset({
    ".env", "config", "config.json", "config.yaml", "config.yml", "credentials",
    "credentials.json", "secrets.json", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", ".gitconfig", "id_rsa", "id_ed25519", "known_hosts",
    "authorized_keys",
})
_SENSITIVE_BASENAME_PREFIXES = (
    "secret", "credential", "password", "passwd", "token", "apikey", "api_key",
)
_SENSITIVE_SUFFIXES = (
    ".env", ".pem", ".key", ".pfx", ".p12", ".kdbx", ".jks", ".keystore",
    ".ppk", ".ovpn",
)
_SENSITIVE_DIRS = frozenset({".ssh", ".aws", ".gnupg", ".azure"})
_SENSITIVE_CONFIG_EXTENSIONS = (".json", ".yaml", ".yml", ".ini", ".toml", ".cfg", ".conf")


def _sensitive_segments(expanded: str) -> bool:
    segments = [s for s in expanded.replace("\\", "/").split("/") if s]
    if not segments:
        return False
    base = segments[-1].lower()
    if any(seg.lower() in _SENSITIVE_DIRS for seg in segments[:-1]):
        return True
    if base in _SENSITIVE_BASENAMES or base.startswith(".env."):
        return True
    if base.endswith(_SENSITIVE_SUFFIXES):
        return True
    if base.startswith("config.") and base.endswith(_SENSITIVE_CONFIG_EXTENSIONS):
        return True
    if base.startswith(_SENSITIVE_BASENAME_PREFIXES):
        return True
    return False


def _is_sensitive_gate_path(path: str) -> bool:
    # A benign symlink inside a safe folder must not hide a sensitive target
    # file (for example link -> config.json). Errors fail closed.
    return _path_status(path)[0]


def classify_action(action: str, target: str = "", details: dict | None = None) -> str:
    """Return ``"low"``, ``"medium"`` or ``"high"`` for the given step."""
    verb = (action or "").strip().lower()
    details = details if isinstance(details, dict) else {}

    operation = str(details.get("operation") or details.get("op") or "").strip().lower()
    # R10-04: mirror the executor's read-alias normalization (read /
    # read_file / load / open -> read_text) so read aliases classify like
    # read_text instead of being bumped to the write-class "high" band.
    if operation in {"read", "read_file", "load", "open"}:
        operation = "read_text"
    if verb == "file_op" and operation not in ("list", "exists", "read_text"):
        return "high"
    if verb in HIGH_RISK_VERBS:
        return "high"
    if verb in MEDIUM_RISK_VERBS:
        base = "medium"
    elif verb in LOW_RISK_VERBS:
        base = "low"
    else:
        # Unknown verb: fail closed. New/unrecognised actions require
        # approval rather than silently running as medium risk.
        base = "high"

    haystack_parts = [verb, target or "", str(details)]
    haystack = " ".join(haystack_parts).lower()
    if any(k in haystack for k in _DANGEROUS_KEYWORDS):
        # Anything touching a sensitive keyword is treated as high.
        return "high"

    # Mirror every target alias accepted by the executor (file_op accepts
    # path/file/filename, for example). Check ALL supplied aliases rather
    # than only the first: a harmless "target" must not shadow a hostile
    # "file"/"filename" that the executor prefers. Deduplicate identical
    # values so each unique path is resolved only once.
    target_candidates = []
    seen = set()
    raw_candidates = []
    if target:
        raw_candidates.append(target)
    for key in ("path", "target", "file", "filename", "dest", "destination", "dest_path"):
        candidate = details.get(key)
        if candidate:
            raw_candidates.append(candidate)
    for candidate in raw_candidates:
        text = str(candidate)
        if text not in seen:
            seen.add(text)
            target_candidates.append(text)

    read_file_op = verb == "file_op" and operation in ("list", "exists", "read_text")
    outside = False
    for candidate in target_candidates:
        sensitive, under_safe = _path_status(candidate)
        if read_file_op and sensitive:
            # Reading config/.env/key files inside a "safe" folder is still
            # credential-sensitive; require approval instead of treating as medium.
            return "high"
        if not under_safe:
            outside = True
    if outside:
        if base == "low":
            return "medium"
        if base == "medium":
            return "high"
    return base


_LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2}
_LEVEL_DOWN = {0: "low", 1: "medium", 2: "high"}


def _higher(a: str, b: str) -> str:
    """Return the higher risk level of a and b."""
    return _LEVEL_DOWN[max(_LEVEL_ORDER[a], _LEVEL_ORDER[b])]


def needs_approval(
    risk_level: str,
    *,
    require_approval_enabled: bool = True,
    allow_session_cache: Mapping[str, bool] | None = None,
    verb: str = "",
) -> bool:
    """Return ``True`` iff the UI should pause for human approval.

    Medium-risk actions (safe-directory reads, URL opens, mouse/window
    navigation, call-status/support lookups) can still be triggered by
    prompt-injected content, so with approvals enabled they require the
    same confirmation as high-risk actions.  ``require_approval_enabled``
    remains the explicit full-autonomy opt-out.
    """
    agency = agency_level(verb) if verb else "read"
    if risk_level not in ("medium", "high") and agency == "read":
        return False
    if not require_approval_enabled:
        return False
    if allow_session_cache and verb and allow_session_cache.get(verb):
        return False
    return True


_AUDIT_VERBS = frozenset(HIGH_RISK_VERBS | MEDIUM_RISK_VERBS | LOW_RISK_VERBS)


def audit_action(action):
    """Use a bounded vocabulary so free text cannot enter logs as an action."""
    return action if type(action) is str and action in _AUDIT_VERBS else "other"


def build_approval_prompt(step: dict | None, risk_level: str) -> str:
    level = "Medium-risk" if risk_level == "medium" else "High-risk"
    return (
        f"{level} action requires approval. Complete this step manually or "
        "approve it before execution."
    )


def gate_plan(
    plan: Iterable[dict],
    *,
    require_approval_enabled: bool = True,
    session_cache: Mapping[str, bool] | None = None,
    audit_log: object | None = None,
    job_id: int | None = None,
) -> GateResult:
    """Walk a plan and produce a per-step risk / approval classification.

    ``session_cache`` is a per-verb allow list (``{verb: True}``); whenever a
    verb is approved for the session we skip prompting for the same verb in
    later steps in the same plan / session.

    If ``audit_log`` is supplied it must expose ``record_gate(...)`` (see
    ``modules.audit_log``). Every step writes one audit entry regardless of
    whether approval is required — that is how the user keeps the receipt
    when JARVIS is running in full autonomy.
    """
    result = GateResult()
    pending_highs: list = []
    record_gate = getattr(audit_log, "record_gate", None)
    for step in plan:
        if not isinstance(step, dict) or not isinstance(step.get("action"), str):
            step = {"action": "invalid_step"}
        action = step["action"].strip() or "invalid_step"
        details = {k: v for k, v in step.items()
                   if k not in ("action", "params", "parameters", "details")}
        for key in ("details", "parameters", "params"):
            value = step.get(key)
            if isinstance(value, dict):
                details.update(value)
        target = step.get("target", "")
        if isinstance(details, dict):
            target = target or details.get("path") or details.get("target") or ""
        risk = classify_action(action, target=str(target), details=details)
        result.risk_levels.append(risk)
        result.agency_levels.append(agency_level(action, details))
        needs = needs_approval(
            risk,
            require_approval_enabled=require_approval_enabled,
            allow_session_cache=session_cache,
            verb=action,
        )
        result.needs_approval_for_step.append(needs)
        result.highest_risk = _higher(result.highest_risk, risk)
        if needs:
            pending_highs.append(step)
        if callable(record_gate):
            try:
                record_gate(
                    action=audit_action(action),
                    target="",
                    risk=risk,
                    needs_approval=needs,
                    approved=None,
                    job_id=job_id if type(job_id) is int else None,
                    verb_required=audit_action(action),
                )
            except Exception:
                pass

    if pending_highs:
        first_risk = result.risk_levels[
            result.needs_approval_for_step.index(True)
        ]
        result.approval_message = build_approval_prompt(pending_highs[0], first_risk)
    return result


def update_session_cache(cache: dict, verb: str, approved: bool) -> None:
    if not isinstance(cache, dict) or not verb:
        return
    if approved:
        cache[verb] = True
    else:
        cache.pop(verb, None)


__all__ = [
    "GateResult",
    "classify_action",
    "needs_approval",
    "build_approval_prompt",
    "gate_plan",
    "update_session_cache",
    "HIGH_RISK_VERBS",
    "MEDIUM_RISK_VERBS",
    "LOW_RISK_VERBS",
    "SAFE_DIRS",
    "AGENCY_LEVELS",
    "agency_level",
]
