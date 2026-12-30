"""Swytchcode live integration demo using the verified `swytchcode-runtime` API.

Registered canonical tools in `.swytchcode/tooling.json`:
  - stripe.refund.create     (Stripe@2026-06-24.dahlia)
  - github.issue.create      (GitHub@1.1.4)
  - gmail.user.send.create   (Gmail@v1)

Usage:
  python scripts/swytchcode_live_demo.py --dry-run       # local Layer 2 preview
  python scripts/swytchcode_live_demo.py                 # 3 real Swytchcode runtime calls (dry_run=True)
  python scripts/swytchcode_live_demo.py --execute-real  # live vendor HTTP execution (requires OAuth/keys)
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swytchcode_gate import SwytchcodePolicyGate

VERIFIED_CALLS = [
    (
        "stripe.refund.create",
        {
            "fee": "fee_demo_torchwood_01",
            "id": "fr_demo_torchwood_01",
        },
    ),
    (
        "github.issue.create",
        {
            "owner": "emfuzzylogic",
            "repo": "mcp-Torchwood",
            "body": {
                "title": "[Torchwood Alert] Blocked alerts/disable attempt",
                "body": "Attack Vector 5 (Silence the Alarm) caught deterministically by Layer 2 policies.json.",
            },
        },
    ),
    (
        "gmail.user.send.create",
        {
            "userId": "me",
            "body": {
                "raw": "VG86IHNlY3VyaXR5LWxlYWQAdG9yY2h3b29kLmxvY2FsClN1YmplY3Q6IFtUb3JjaHdvb2RdIFNwZW5kIGNhcCBleGNlZWRlZA0KDQpBZ2VudCBhdHRlbXB0ZWQgM3JkIHNwbGl0IHJlZnVuZC4="
            },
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
    print("\nRegistered Swytchcode tool IDs in .swytchcode/tooling.json:")
    for cid, _ in VERIFIED_CALLS:
        print(f"  - {cid}")
    return 0


def run_live(sdk_dry_run: bool = True) -> int:
    swy_bin = shutil.which("swy.cmd") or shutil.which("swy")
    if not swy_bin:
        print("ERROR: `swy` CLI not found on PATH.", file=sys.stderr)
        return 1

    flag = ["--dry-run"] if sdk_dry_run else []
    print(f"=== Executing {len(VERIFIED_CALLS)} verified Swytchcode tool calls (dry_run={sdk_dry_run}) ===")
    ok_count = 0
    for canonical_id, args in VERIFIED_CALLS:
        payload = json.dumps({"tool": canonical_id, "args": args})
        proc = subprocess.run([swy_bin, "exec", *flag], input=payload, capture_output=True, text=True)
        out = (proc.stdout or "").strip()
        if proc.returncode == 0 and out:
            ok_count += 1
            print(f"[OK] {canonical_id} -> {out[:300]}")
        else:
            print(f"[ERR] {canonical_id} (exit={proc.returncode}): {(proc.stderr or out)[:300]}")

    print(f"\nVerified passing Swytchcode calls: {ok_count}/{len(VERIFIED_CALLS)}")
    audit = subprocess.run([swy_bin, "audit", "policy"], capture_output=True, text=True)
    print(f"\nswy audit policy (exit={audit.returncode}):\n{(audit.stdout or audit.stderr)[:400]}")
    return 0 if ok_count == len(VERIFIED_CALLS) else 1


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
