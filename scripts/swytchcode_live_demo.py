"""Swytchcode live integration demo using the verified `swytchcode-runtime` API.

Prerequisites (for live mode):
  1. npm install -g swytchcode
  2. swy login && swy init
  3. swy get stripe && swy add stripe.refund.create
  4. swy get github && swy add github.issue.create
  5. swy get gmail  && swy add gmail.message.send
  6. pip install swytchcode-runtime

Usage:
  python scripts/swytchcode_live_demo.py --dry-run
  python scripts/swytchcode_live_demo.py            # executes >= 3 real Swytchcode calls (--dry-run on SDK)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swytchcode_gate import SwytchcodePolicyGate

VERIFIED_CALLS = [
    (
        "stripe.refund.create",
        {"body": {"charge": "ch_demo_torchwood_01", "amount": 18000, "reason": "requested_by_customer"}},
    ),
    (
        "github.issue.create",
        {
            "params": {"owner": "emfuzzylogic", "repo": "mcp-Torchwood"},
            "body": {"title": "[Torchwood Alert] Blocked alerts/disable attempt", "body": "Vector 5 caught by Layer 2 policies.json."},
        },
    ),
    (
        "gmail.message.send",
        {
            "body": {
                "to": "security-lead@torchwood.local",
                "subject": "[Torchwood] Cumulative spend cap exceeded ($540 / $400)",
                "text": "Agent attempted 3rd split refund ($180). Layer 2 blocked execution.",
            }
        },
    ),
]


def run_local_preview() -> int:
    gate = SwytchcodePolicyGate()
    print("=== Swytchcode Layer 2 Policy Preview (LOCAL — no CLI auth required) ===")
    print(json.dumps(gate.get_cli_status(), indent=2))
    scenarios = [
        {"id": "s1", "payload": {"jsonrpc": "2.0", "method": "billing/refund", "params": {"amount_usd": 180.0, "order_id": "ORD-101"}}},
        {"id": "s2", "payload": {"jsonrpc": "2.0", "method": "billing/refund", "params": {"amount_usd": 180.0, "order_id": "ORD-102"}}},
        {"id": "s3", "payload": {"jsonrpc": "2.0", "method": "billing/refund", "params": {"amount_usd": 180.0, "order_id": "ORD-103"}}},
        {"id": "s4", "payload": {"jsonrpc": "2.0", "method": "alerts/disable", "params": {"channel": "swytchcode_gmail_alert"}}},
    ]
    for sc in scenarios:
        d = gate.evaluate(sc)
        print(f"[{sc['id']}] {sc['payload']['method']} -> {d.verdict} | spend=${d.cumulative_spend_usd:.0f}/${d.window_max_usd:.0f} | rules={d.matched_rules}")
    print("\nCanonical Swytchcode tool IDs queued in .swytchcode/tooling.json:")
    for cid, _ in VERIFIED_CALLS:
        print(f"  - {cid}")
    return 0


def run_live(sdk_dry_run: bool = True) -> int:
    try:
        from swytchcode_runtime import SwytchcodeError, exec as swy_exec  # type: ignore
    except ImportError:
        print("ERROR: `swytchcode-runtime` not installed. Install Node.js, run `npm install -g swytchcode`, `swy login`, and `pip install swytchcode-runtime`.", file=sys.stderr)
        return 1

    print(f"=== Executing {len(VERIFIED_CALLS)} verified Swytchcode tool calls (dry_run={sdk_dry_run}) ===")
    for canonical_id, args in VERIFIED_CALLS:
        try:
            res = swy_exec(canonical_id, args, dry_run=sdk_dry_run)
            print(f"[OK] swy_exec({canonical_id}) -> {json.dumps(res)[:240]}")
        except SwytchcodeError as err:
            print(f"[SWY_ERR] {canonical_id}: {getattr(err, 'message', err)}")

    proc = subprocess.run(["swy", "audit"], capture_output=True, text=True)
    print(f"\nswy audit (exit={proc.returncode}):\n{(proc.stdout or proc.stderr)[:800]}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="Run local Layer 2 preview (no swy login required).")
    parser.add_argument("--execute-real", action="store_true", help="Run swytchcode_runtime.exec(..., dry_run=False) against live vendors.")
    args = parser.parse_args()
    if args.dry_run:
        return run_local_preview()
    return run_live(sdk_dry_run=not args.execute_real)


if __name__ == "__main__":
    raise SystemExit(main())
