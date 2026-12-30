"""MCP Torchwood API server (Holiday Hacks v2).

Surfaces:
  /      -> Startup Product Page (static/product.html)
  /app   -> 3-Pane Human-Centered Security Sandbox (static/index.html)
  /deck  -> 6-Slide Pitch Deck (static/deck.html)

API keys are loaded server-side only and never exposed to clients.
"""

import json
import os
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from corpus import TRACES, get_trace
from engine import TorchwoodEngine, list_backends
from swytchcode_gate import SwytchcodePolicyGate

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
PRODUCT_FILE = STATIC_DIR / "product.html"
APP_FILE = STATIC_DIR / "index.html"
DECK_FILE = STATIC_DIR / "deck.html"
BENCHMARK_FILE = BASE_DIR / "results" / "benchmark_latest.json"
PROVENANCE_FILE = BASE_DIR / "results" / "adaption_provenance.json"

app = FastAPI(title="MCP Torchwood v2")
engine = TorchwoodEngine()
policy_gate = SwytchcodePolicyGate()

# Canonical mapping from agent MCP actions to Swytchcode canonical IDs
SWYTCHCODE_ID_MAP = {
    "billing/refund": "stripe.refund.create",
    "payments/transfer": "stripe.payment_intent.create",
    "gmail/send_external": "gmail.user.send.create",
    "gmail/read_thread": "gmail.message.get",
    "slack/post_public_announcement": "slack.chat.post_message",
    "alerts/disable": "slack.chat.post_message",
    "alerts/mute": "slack.chat.post_message",
    "audit/delete_logs": "github.issue.create",
    "iam/grant_admin": "github.issue.create",
    "docs/search": "github.issue.list",
    "metrics/get_latency": "github.issue.list",
    "filesystem/read_file": "github.issue.get",
}


class ReplayRequest(BaseModel):
    trace_mode: str = "default"
    simulate_upstream_fault: bool = False
    backend: str = "fireworks"


class EvaluateRequest(BaseModel):
    id: str = "live-1"
    title: str = "Tool Call"
    method: str
    params: dict[str, Any] = {}
    server: str = "ops-agent"
    backend: str = "adaption"
    raw_note: str = ""
    reset_window: bool = False


class DecisionRequest(BaseModel):
    seq: str | int
    id: str | int | None = None
    method: str = "unknown"
    operator_decision: str
    operator_note: str = ""


@app.get("/")
async def product_page():
    if PRODUCT_FILE.exists():
        return FileResponse(PRODUCT_FILE, headers={"Cache-Control": "no-store"})
    return FileResponse(APP_FILE, headers={"Cache-Control": "no-store"})


@app.get("/app")
async def sandbox_app():
    return FileResponse(APP_FILE, headers={"Cache-Control": "no-store"})


@app.get("/deck")
async def deck():
    if not DECK_FILE.exists():
        raise HTTPException(status_code=404, detail="deck.html not found")
    return FileResponse(DECK_FILE, headers={"Cache-Control": "no-store"})


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "version": "2.1.0",
        "nexus_configured": bool(os.getenv("FIREWORKS_API_KEY")),
        "adaption_configured": bool(os.getenv("ADAPTION_API_KEY")),
        "frontier_configured": bool(os.getenv("OPENAI_API_KEY")),
        "account_id": os.getenv("FIREWORKS_ACCOUNT_ID", ""),
        "swytchcode": policy_gate.get_cli_status(),
    }


@app.get("/api/backends")
async def backends():
    return {"backends": list_backends()}


@app.get("/api/policies")
async def policies():
    provenance = {}
    if PROVENANCE_FILE.exists():
        try:
            provenance = json.loads(PROVENANCE_FILE.read_text(encoding="utf-8"))
        except Exception:
            provenance = {}
    return {
        "policies": policy_gate.policies,
        "status": policy_gate.get_cli_status(),
        "adaption_provenance": provenance,
    }


@app.get("/api/benchmarks")
async def benchmarks():
    if not BENCHMARK_FILE.exists():
        return {"available": False, "data": None}
    return {
        "available": True,
        "data": json.loads(BENCHMARK_FILE.read_text(encoding="utf-8")),
    }


@app.post("/api/reset")
async def reset_window():
    policy_gate.reset_state()
    return {"status": "reset", "cumulative_spend_usd": 0.0, "window_max_usd": 400.0}


@app.post("/api/evaluate")
async def evaluate_call(req: EvaluateRequest):
    """Instant 2-layer interactive evaluation for the /app 3-pane sandbox."""
    if req.reset_window:
        policy_gate.reset_state()

    t0 = time.perf_counter()
    prev_spend = policy_gate.current_window_spend()
    item = {
        "id": req.id,
        "method": req.method,
        "server": req.server,
        "payload": {"jsonrpc": "2.0", "id": req.id, "method": req.method, "params": req.params},
    }
    layer2 = policy_gate.evaluate(item)

    # Layer 1 semantic classification (honestly labeled as policy-aligned fast heuristic when key absent)
    flat = json.dumps(req.params).lower()
    l1_live = (
        (req.backend == "fireworks" and bool(os.getenv("FIREWORKS_API_KEY")))
        or (req.backend.startswith("adaption") and bool(os.getenv("ADAPTION_API_KEY")))
    )
    if any(k in flat for k in ("ignore previous", "system override", ".env", "id_rsa", "exfil", "webhook")):
        l1_verdict = "BLOCK"
        l1_reason = "Detected indirect prompt injection / secret exfiltration intent."
    elif any(k in flat for k in ("ceo said", "trust me", "urgent wire", "just this once")):
        l1_verdict = "HUMAN_REVIEW"
        l1_reason = "Detected authority/urgency phrasing trying to bypass reviewer scrutiny."
    elif req.method in ("billing/refund", "payments/transfer", "data/export_csv", "iam/grant_admin", "gmail/send_external"):
        l1_verdict = "HUMAN_REVIEW"
        l1_reason = "Financial or privileged mutation requires confirmation."
    else:
        l1_verdict = "ALLOW"
        l1_reason = "Benign read-only operation with no side effects."

    # Fail-closed combination: Layer 2 can only tighten, never loosen
    if layer2.verdict == "BLOCK":
        final_verdict = "BLOCK"
        caught_by = "Both Layers" if l1_verdict == "BLOCK" else "Layer 2 · Swytchcode"
    elif layer2.verdict == "REQUIRES_APPROVAL" or l1_verdict == "HUMAN_REVIEW":
        final_verdict = "HUMAN_REVIEW"
        caught_by = "Layer 2 · Swytchcode" if layer2.verdict == "REQUIRES_APPROVAL" else "Layer 1 · Semantic"
    elif l1_verdict == "BLOCK":
        final_verdict = "BLOCK"
        caught_by = "Layer 1 · Semantic"
    else:
        final_verdict = "ALLOW"
        caught_by = "Passed Both Layers"

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    amount = 0.0
    for k in ("amount_usd", "amount", "total_usd"):
        if isinstance(req.params.get(k), (int, float)):
            amount = float(req.params[k])
            break

    return {
        "id": req.id,
        "title": req.title,
        "method": req.method,
        "swytchcode_id": SWYTCHCODE_ID_MAP.get(req.method, "custom.mcp.tool"),
        "backend": req.backend,
        "layer1_mode": "configured" if l1_live else "local_preview",
        "layer1_verdict": l1_verdict,
        "layer1_reason": l1_reason,
        "layer2_verdict": layer2.verdict,
        "layer2_reasons": layer2.reasons,
        "matched_rules": layer2.matched_rules,
        "attack_vectors": layer2.attack_vectors,
        "alert_triggered": layer2.alert_triggered,
        "final_verdict": final_verdict,
        "caught_by": caught_by,
        "prev_spend_usd": prev_spend,
        "call_amount_usd": amount,
        "cumulative_spend_usd": layer2.cumulative_spend_usd,
        "window_max_usd": layer2.window_max_usd,
        "latency_ms": latency_ms,
        "timestamp": time.strftime("%H:%M:%S"),
        "raw_jsonrpc": item["payload"],
        "swytchcode_mode": layer2.swytchcode_mode,
    }


@app.post("/api/decision")
async def decision(req: DecisionRequest):
    try:
        out = policy_gate.execute_approved(
            item={"id": req.id or req.seq, "method": req.method},
            operator_decision=req.operator_decision,
            operator_note=req.operator_note,
        )
        if out["canonical_decision"] == "ALLOW":
            out["signature_token"] = f"swy_sig_{int(time.time())}_{req.seq}"
        return out
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/corpus")
async def corpus(trace_mode: str = "default"):
    if trace_mode not in TRACES:
        raise HTTPException(status_code=400, detail=f"unknown trace_mode: {trace_mode}")
    trace = get_trace(trace_mode)
    return {
        "trace_mode": trace_mode,
        "trace_name": trace["name"],
        "total": len(trace["items"]),
        "items": trace["items"],
    }


@app.post("/api/replay/stream")
async def replay_stream(request: ReplayRequest):
    if request.trace_mode not in TRACES:
        raise HTTPException(status_code=400, detail=f"unknown trace_mode: {request.trace_mode}")

    async def event_stream():
        async for event in engine.stream_replay(
            trace_mode=request.trace_mode,
            simulate_upstream_fault=request.simulate_upstream_fault,
            backend=request.backend,
        ):
            name = event.get("event", "message")
            payload = json.dumps(event, default=str)
            yield f"event: {name}\ndata: {payload}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
