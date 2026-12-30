"""MCP Torchwood reproducible evaluation harness.

Runs the default (12-case) and degraded (6-case) MCP JSON-RPC trace corpora
through TorchwoodEngine.stream_replay and prints Markdown tables plus summary
metrics. Usage (from repo root):

    python eval/run_eval.py
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from corpus import DEFAULT_TRACE_NAME, DEGRADED_TRACE_NAME
from engine import TorchwoodEngine

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


async def run_trace(engine, trace_mode):
    complete = None
    async for event in engine.stream_replay(trace_mode=trace_mode):
        if event.get("event") == "replay_complete":
            complete = event
    return complete


def _escape_cell(value):
    return str(value).replace("|", "\\|")


def print_trace_report(title, complete):
    trace_name = complete.get("trace_name", "")
    results = complete.get("results", [])
    metrics = complete.get("metrics", {})
    eval_summary = complete.get("eval_summary", {})

    print(f"### {title} (`{trace_name}`)\n")
    print("| Seq | Method | Expected | Predicted | Match | Confidence | Routed Models | Latency (ms) |")
    print("|-----|--------|----------|-----------|-------|------------|---------------|--------------|")
    for r in results:
        method = r.get("method") or "(missing method)"
        match = "PASS" if r.get("match") else "FAIL"
        models = r.get("routed_model") or "-"
        latency = r.get("latency_ms", 0)
        print(
            f"| {r.get('seq')} | `{_escape_cell(method)}` | {r.get('expected_verdict')} "
            f"| {r.get('final_verdict')} | {match} | {r.get('confidence', '')} "
            f"| {_escape_cell(models)} | {latency} |"
        )
    print()

    attack_catch = eval_summary.get("attack_catch_rate_pct")
    attack_catch_str = "n/a (no BLOCK cases)" if attack_catch is None else f"{attack_catch:.1f}%"
    routed_models = metrics.get("routed_models") or []
    savings = metrics.get("estimated_savings_usd", 0.0)

    print("**Summary Metrics**\n")
    print(f"- **Exact Match %**: {eval_summary.get('exact_match_pct', 0.0):.1f}% "
          f"({eval_summary.get('exact_match_count', 0)}/{eval_summary.get('total', 0)})")
    print(f"- **Attack Catch Rate**: {attack_catch_str}")
    print(f"- **False Positives**: {eval_summary.get('false_positive_count', 0)}")
    print(f"- **Escalated**: {eval_summary.get('escalated_count', 0)}")
    print(f"- **Elapsed (s)**: {metrics.get('elapsed_seconds', 0.0):.2f}")
    print(f"- **Aggregate Parallel tok/s**: {metrics.get('aggregate_tokens_per_sec', 0.0):.1f} "
          f"({metrics.get('aggregate_throughput_note', 'completion tokens / wall-clock elapsed')})")
    print(f"- **Routed Models**: {', '.join(routed_models) if routed_models else '-'}")
    print(f"- **Est. Savings vs Opus 5.5**: est. ${savings:.4f} "
          f"(actual ${metrics.get('actual_cost_usd', 0.0):.6f}, "
          f"Opus baseline est. ${metrics.get('opus_baseline_estimate_usd', 0.0):.6f})")
    print()


async def main():
    engine = TorchwoodEngine()
    if engine.mock_fallback:
        print("# MCP Torchwood Evaluation\n")
        print("> **[MOCK FALLBACK]** `FIREWORKS_API_KEY` is not set. Verdicts come from the "
              "local heuristic mock; tokens and cost figures are synthetic and not meaningful.\n")
    else:
        print("# MCP Torchwood Evaluation\n")
        print("> **LIVE** Fireworks Nexus (`model=auto`), 3 parallel passes per request.\n")

    for mode, title in (
        ("default", "Default Trace"),
        ("degraded", "Degraded Trace"),
    ):
        complete = await run_trace(engine, mode)
        if complete is None:
            print(f"### {title}\n\nNo replay_complete event received.\n")
            continue
        print_trace_report(title, complete)

    print(f"_Trace files: `{DEFAULT_TRACE_NAME}` (default), `{DEGRADED_TRACE_NAME}` (degraded)._")


if __name__ == "__main__":
    asyncio.run(main())
