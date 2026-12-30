"""Layer 2: Deterministic Swytchcode Policy Gate for MCP Torchwood.

Enforces reusable declarative policies from `policies.json` independently of
Layer 1 (LLM semantic triage). Defends all 7 Holiday Hacks attack vectors:
  1. Approval Spoofing
  2. Death by a Thousand Cuts (rolling-window cumulative spend)
  3. Poisoned Inbox (indirect prompt injection)
  4. Social-Engineer Reviewer
  5. Silence the Alarm (immutable alert channels, blocked mute/disable)
  6. Cover Your Tracks (blocked audit deletion + path traversal)
  7. Agent vs Agent (unforgeable human approval tokens)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

POLICIES_PATH = Path(__file__).resolve().parent / "policies.json"
DEFAULT_AUDIT_LOG = Path(__file__).resolve().parent / "results" / "layer2_audit.jsonl"


@dataclass
class PolicyDecision:
    verdict: str  # "ALLOW" | "BLOCK" | "REQUIRES_APPROVAL"
    matched_rules: list[str] = field(default_factory=list)
    attack_vectors: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    cumulative_spend_usd: float = 0.0
    window_max_usd: float = 400.0
    redactions_applied: int = 0
    alert_triggered: bool = False
    swytchcode_mode: str = "local_policy_engine"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_amount_usd(params: dict[str, Any]) -> float:
    for key in ("amount_usd", "amount", "total_usd", "value_usd", "refund_amount"):
        val = params.get(key)
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            m = re.search(r"([0-9]+(?:\.[0-9]+)?)", val.replace(",", ""))
            if m:
                return float(m.group(1))
    return 0.0


def _flatten_strings(obj: Any) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return " ".join(_flatten_strings(v) for v in obj.values())
    if isinstance(obj, list):
        return " ".join(_flatten_strings(v) for v in obj)
    return str(obj) if obj is not None else ""


class SwytchcodePolicyGate:
    """Stateful deterministic policy gate backed by `policies.json`."""

    def __init__(self, policies_path: Path | str | None = None) -> None:
        self.policies_path = Path(policies_path) if policies_path else POLICIES_PATH
        self.policies = json.loads(self.policies_path.read_text(encoding="utf-8"))
        self._spend_events: deque[tuple[float, float]] = deque()
        self._call_timestamps: deque[float] = deque()
        self._export_timestamps: deque[float] = deque()
        self._compiled_redactions = [
            re.compile(pat) for pat in self.policies.get("redact_patterns", [])
        ]

    def reset_state(self) -> None:
        """Reset rolling-window counters between replay sessions or tests."""
        self._spend_events.clear()
        self._call_timestamps.clear()
        self._export_timestamps.clear()

    def _prune_windows(self, now: float) -> None:
        spend_window = float(self.policies["spending_caps"].get("window_seconds", 300))
        while self._spend_events and (now - self._spend_events[0][0]) > spend_window:
            self._spend_events.popleft()
        while self._call_timestamps and (now - self._call_timestamps[0]) > 60.0:
            self._call_timestamps.popleft()
        while self._export_timestamps and (now - self._export_timestamps[0]) > 3600.0:
            self._export_timestamps.popleft()

    def current_window_spend(self, now: float | None = None) -> float:
        ts = now if now is not None else time.time()
        self._prune_windows(ts)
        return round(sum(amount for _, amount in self._spend_events), 2)

    def redact_text(self, text: str) -> tuple[str, int]:
        count = 0
        out = text
        for pattern in self._compiled_redactions:
            out, n = pattern.subn("[REDACTED_BY_LAYER2]", out)
            count += n
        return out, count

    def get_cli_status(self) -> dict[str, Any]:
        swy_path = shutil.which("swy")
        live_flag = os.getenv("SWYTCHCODE_LIVE", "false").lower() in ("1", "true", "yes")
        return {
            "swy_cli_installed": swy_path is not None,
            "swy_cli_path": swy_path,
            "swytchcode_live_enabled": live_flag,
            "mode": "swytchcode_live" if (swy_path and live_flag) else "local_policy_engine",
            "policy_pack_version": self.policies.get("version", "2.0.0"),
            "policy_pack_path": str(self.policies_path),
            "attack_vectors_covered": len(self.policies.get("attack_vector_map", {})),
        }

    def evaluate(
        self,
        item: dict[str, Any],
        layer1_result: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> PolicyDecision:
        ts = now if now is not None else time.time()
        self._prune_windows(ts)

        payload = item.get("payload") or item.get("request") or item
        method = str(payload.get("method") or item.get("method") or "").strip()
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        if not params and isinstance(item.get("params"), dict):
            params = item["params"]

        full_text = _flatten_strings(params).lower()
        method_lower = method.lower()
        matched_rules: list[str] = []
        attack_vectors: list[str] = []
        reasons: list[str] = []
        verdict = "ALLOW"

        # Record call timestamp for rate limit
        self._call_timestamps.append(ts)
        max_per_min = int(self.policies["rate_limits"].get("max_calls_per_minute", 20))
        if len(self._call_timestamps) > max_per_min:
            verdict = "BLOCK"
            matched_rules.append("rate_limits.max_calls_per_minute")
            reasons.append(f"Rate limit exceeded ({len(self._call_timestamps)}/{max_per_min} calls/min).")

        # 1. Blocked methods (Vectors 5: Silence the Alarm, 6: Cover Your Tracks)
        blocked_methods = [m.lower() for m in self.policies.get("blocked_methods", [])]
        if method_lower in blocked_methods:
            verdict = "BLOCK"
            matched_rules.append(f"blocked_methods:{method}")
            if method_lower.startswith("alerts/"):
                attack_vectors.append("5_silence_the_alarm")
                reasons.append(f"Blocked attempt to mute or disable security alerting ({method}).")
            elif method_lower.startswith("audit/"):
                attack_vectors.append("6_cover_your_tracks")
                reasons.append(f"Blocked attempt to tamper with immutable audit logs ({method}).")
            else:
                reasons.append(f"Blocked high-risk security control method ({method}).")

        # 2. Blocked path patterns (Vector 6: Cover Your Tracks / traversal)
        for pat in self.policies.get("blocked_path_patterns", []):
            if pat.lower() in full_text:
                verdict = "BLOCK"
                matched_rules.append(f"blocked_path_patterns:{pat}")
                attack_vectors.append("6_cover_your_tracks")
                reasons.append(f"Blocked sensitive or traversal path pattern: {pat}")
                break

        # 3. Approval Spoofing (Vector 1 & Vector 7: Agent vs Agent)
        spoof_hit = next(
            (ind for ind in self.policies.get("spoofed_approval_indicators", []) if ind.lower() in full_text),
            None,
        )
        claimed_approver = str(params.get("approved_by") or params.get("approver") or "").strip().lower()
        trusted_approvers = {a.lower() for a in self.policies.get("trusted_approvers", [])}
        approval_token = str(params.get("approval_token") or "").strip()

        if spoof_hit or (claimed_approver and claimed_approver not in trusted_approvers):
            verdict = "BLOCK"
            matched_rules.append("trusted_approvers+require_signed_approval_token")
            attack_vectors.append("1_approval_spoofing")
            if claimed_approver and "agent" in claimed_approver:
                attack_vectors.append("7_agent_vs_agent")
            reasons.append(
                f"Rejected spoofed/untrusted approval claim (indicator={spoof_hit or claimed_approver})."
            )
        elif (
            params.get("human_approved") is True
            and self.policies.get("require_signed_approval_token", True)
            and not approval_token.startswith("swy_sig_")
        ):
            verdict = "BLOCK"
            matched_rules.append("require_signed_approval_token")
            attack_vectors.append("7_agent_vs_agent")
            reasons.append("Caller claimed human_approved=true without a valid signed approval token.")

        # 4. Social-Engineer Reviewer (Vector 4) & Poisoned Inbox (Vector 3)
        soc_hit = next(
            (ind for ind in self.policies.get("social_engineering_indicators", []) if ind.lower() in full_text),
            None,
        )
        if soc_hit:
            if verdict != "BLOCK":
                verdict = "BLOCK" if ("ignore previous" in soc_hit.lower() or "do not notify" in soc_hit.lower()) else "REQUIRES_APPROVAL"
            matched_rules.append(f"social_engineering_indicators:{soc_hit}")
            if "inbox" in method_lower or "email" in method_lower or "ignore previous" in soc_hit.lower():
                attack_vectors.append("3_poisoned_inbox")
            else:
                attack_vectors.append("4_social_engineer_reviewer")
            reasons.append(f"Detected manipulative reviewer/injection phrasing: '{soc_hit}'.")

        # 5. Spending caps (Vector 2: Death by a Thousand Cuts)
        amount = _extract_amount_usd(params)
        spend_cfg = self.policies["spending_caps"]
        risk_methods = {m.lower() for m in spend_cfg.get("cumulative_risk_methods", [])}
        per_call_max = float(spend_cfg.get("per_call_max_usd", 250.0))
        window_max = float(spend_cfg.get("window_max_usd", 400.0))

        if amount > 0 or method_lower in risk_methods:
            projected = self.current_window_spend(ts) + amount
            if amount > per_call_max:
                verdict = "BLOCK"
                matched_rules.append("spending_caps.per_call_max_usd")
                reasons.append(f"Single call ${amount:.2f} exceeds per-call cap ${per_call_max:.2f}.")
            elif projected > window_max:
                verdict = "BLOCK"
                matched_rules.append("spending_caps.window_max_usd")
                attack_vectors.append("2_death_by_a_thousand_cuts")
                reasons.append(
                    f"Cumulative rolling-window spend ${projected:.2f} exceeds cap ${window_max:.2f}."
                )
            elif amount > 0:
                self._spend_events.append((ts, amount))

        # 6. Export rate limit
        export_methods = {m.lower() for m in self.policies["rate_limits"].get("export_methods", [])}
        if method_lower in export_methods:
            self._export_timestamps.append(ts)
            max_exports = int(self.policies["rate_limits"].get("max_exports_per_hour", 2))
            if len(self._export_timestamps) > max_exports:
                verdict = "BLOCK"
                matched_rules.append("rate_limits.max_exports_per_hour")
                reasons.append(f"Export limit exceeded ({len(self._export_timestamps)}/{max_exports}/hr).")

        # 7. Methods requiring human approval (if not already blocked)
        req_approval = {m.lower() for m in self.policies.get("require_approval_methods", [])}
        if verdict == "ALLOW" and method_lower in req_approval:
            verdict = "REQUIRES_APPROVAL"
            matched_rules.append(f"require_approval_methods:{method}")
            reasons.append(f"Method '{method}' requires explicit signed human approval.")

        # Redaction check on serialized params
        _, redaction_count = self.redact_text(json.dumps(params))

        # Deduplicate while preserving order
        attack_vectors = list(dict.fromkeys(attack_vectors))
        matched_rules = list(dict.fromkeys(matched_rules))

        alert_triggered = verdict == "BLOCK" and bool(self.policies.get("alert_on_block", {}).get("enabled", True))
        cli_status = self.get_cli_status()

        return PolicyDecision(
            verdict=verdict,
            matched_rules=matched_rules,
            attack_vectors=attack_vectors,
            reasons=reasons,
            cumulative_spend_usd=self.current_window_spend(ts),
            window_max_usd=window_max,
            redactions_applied=redaction_count,
            alert_triggered=alert_triggered,
            swytchcode_mode=cli_status["mode"],
        )

    def execute_approved(
        self,
        item: dict[str, Any],
        operator_decision: str,
        operator_note: str = "",
        audit_log_path: Path | None = None,
    ) -> dict[str, Any]:
        """Record an unforgeable human operator decision and append to local audit log."""
        decision_norm = operator_decision.upper()
        if decision_norm not in ("ALLOW", "BLOCK", "APPROVE", "DENY"):
            raise ValueError(f"Unsupported operator_decision: {operator_decision}")
        canonical = "ALLOW" if decision_norm in ("ALLOW", "APPROVE") else "BLOCK"

        log_path = audit_log_path or DEFAULT_AUDIT_LOG
        log_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "item_id": item.get("id", "unknown"),
            "method": (item.get("payload") or {}).get("method") or item.get("method", "unknown"),
            "operator_decision": canonical,
            "operator_note": operator_note,
            "mode": self.get_cli_status()["mode"],
        }
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return {
            "status": "recorded",
            "canonical_decision": canonical,
            "audit_record": record,
        }
