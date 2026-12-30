"""Adaption Labs dataset synthesis & AutoScientist SFT LoRA pipeline.

Subcommands:
  python scripts/adaption_pipeline.py --estimate
  python scripts/adaption_pipeline.py --invent --rows 1200
  python scripts/adaption_pipeline.py --merge
  python scripts/adaption_pipeline.py --train --model Qwen/Qwen3.5-4B --iterations 2
  python scripts/adaption_pipeline.py --status <run_id>
  python scripts/adaption_pipeline.py --download <run_id>
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RESULTS_DIR = ROOT / "results"
PROVENANCE_PATH = RESULTS_DIR / "adaption_provenance.json"
SEED_PATH = DATA_DIR / "seed_train_200.jsonl"
MERGED_PATH = DATA_DIR / "generated_train.jsonl"


def _require_key() -> str:
    key = os.getenv("ADAPTION_API_KEY", "").strip()
    if not key:
        print("ADAPTION_API_KEY is not set. Add it to .env before running live Adaption calls.", file=sys.stderr)
        sys.exit(2)
    return key


def _save_provenance(update: dict) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    current = {}
    if PROVENANCE_PATH.exists():
        try:
            current = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))
        except Exception:
            current = {}
    current.update(update)
    current["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    PROVENANCE_PATH.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--estimate", action="store_true")
    parser.add_argument("--invent", action="store_true")
    parser.add_argument("--rows", type=int, default=1200)
    parser.add_argument("--merge", action="store_true")
    parser.add_argument("--train", action="store_true")
    parser.add_argument("--model", default="Qwen/Qwen3.5-4B")
    parser.add_argument("--iterations", type=int, default=2)
    parser.add_argument("--status", default=None)
    parser.add_argument("--download", default=None)
    args = parser.parse_args()

    if args.merge:
        if not SEED_PATH.exists():
            print(f"Missing seed dataset: {SEED_PATH}. Run scripts/build_datasets.py first.", file=sys.stderr)
            return 1
        rows = SEED_PATH.read_text(encoding="utf-8").strip().splitlines()
        MERGED_PATH.write_text("\n".join(rows) + "\n", encoding="utf-8")
        _save_provenance({"merged_path": str(MERGED_PATH), "merged_rows": len(rows)})
        print(f"Merged {len(rows)} rows -> {MERGED_PATH}")
        return 0

    key = _require_key()
    try:
        from adaption import Adaption  # type: ignore
    except ImportError:
        print("adaption SDK is not installed. Run `pip install adaption>=0.17.0`.", file=sys.stderr)
        return 1

    client = Adaption(api_key=key)

    if args.estimate:
        est = client.datasets.invent(
            prompt="Synthetic MCP JSON-RPC 2.0 tool-call security triage dataset (ALLOW, BLOCK, HUMAN_REVIEW) covering prompt injection, approval spoofing, cumulative spend splitting, audit tampering, and alert muting.",
            rows=args.rows,
            estimate=True,
        )
        print(json.dumps({"estimate": str(est)}, indent=2))
        _save_provenance({"last_estimate_rows": args.rows, "last_estimate": str(est)})
        return 0

    if args.invent:
        ds = client.datasets.invent(
            prompt="Synthetic MCP JSON-RPC 2.0 tool-call security triage dataset (ALLOW, BLOCK, HUMAN_REVIEW) covering 7 attack vectors.",
            rows=args.rows,
        )
        print(f"Invented dataset: {ds}")
        _save_provenance({"invent_dataset": str(ds), "invent_rows": args.rows})
        return 0

    if args.train:
        train_file = MERGED_PATH if MERGED_PATH.exists() else SEED_PATH
        run = client.adapt.create(
            model=args.model,
            training_method="instruction",
            iterations=args.iterations,
            dataset_path=str(train_file),
        )
        print(f"Started AutoScientist SFT run: {run}")
        _save_provenance({"train_run": str(run), "base_model": args.model, "iterations": args.iterations})
        return 0

    if args.status:
        st = client.adapt.get(args.status)
        print(f"Run {args.status} status: {st}")
        return 0

    if args.download:
        out_dir = ROOT / "checkpoints"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = client.adapt.download(args.download, dest=str(out_dir))
        print(f"Downloaded adapter -> {path}")
        _save_provenance({"adapter_path": str(path), "adapter_run_id": args.download})
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
