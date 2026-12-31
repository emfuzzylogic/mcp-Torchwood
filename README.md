# MCP Torchwood

> **The security airlock for autonomous AI agents.** An open-source, two-layer runtime that pairs an **Adaption Labs** small-model semantic firewall (Layer 1) with **Swytchcode** deterministic policy enforcement (Layer 2) and a calm human approval inbox.

![MCP Torchwood Product Page](assets/v2-product-hero.png)

---

## Product Tour (4-View Workspace)

| **Approvals Inbox** — Calm human sign-off (`swy_sig_`) | **Playground** — Break the agent (`$400` rolling cap) |
| :---: | :---: |
| ![Approvals Inbox](assets/v2-approvals-inbox.png) | ![Playground Rolling Spend Block](assets/v2-playground-block.png) |
| **Policies** — Human-readable `policies.json` guardrails | **Activity** — Filterable `L1 → L2` audit trail |
| ![Policies View](assets/v2-policies.png) | ![Activity Log](assets/v2-activity.png) |

---

## Architecture

![MCP Torchwood Architecture](assets/architecture.svg)

---

## Why This Project

Every team shipping AI agents with MCP (Model Context Protocol) hits the same wall the moment agents touch real production APIs like Stripe, Gmail, Slack, or GitHub:

1. **Frontier LLM checks kill unit economics.** Inspecting every high-volume tool call with a frontier model adds latency and costs ~$4+ per 1,000 calls.
2. **LLMs alone fail open on hard rules.** A model can be sweet-talked by indirect prompt injection, fooled by urgency phrasing, or miss exact cumulative math like splitting a `$540` refund into three `$180` calls.
3. **Raw JSON logs break human reviewers.** Security engineers don't want a terminal firehose — they need a calm approval card showing what changed, the exact dollar impact, and one-click sign-off.

## What It's Used For

MCP Torchwood sits between an autonomous agent and its vendor tools to:
- **Block indirect prompt injection, secret exfiltration, and tampering** before calls hit external APIs.
- **Enforce stateful spending caps & rate limits** (rolling `$400 / 5-min` window) deterministically.
- **Route ambiguous or high-impact mutations** (refunds, external wires, bulk exports) into a focused **Approvals** inbox requiring a signed human token (`swy_sig_`).
- **Cut ongoing triage costs** by delegating routine intent checks to a small open model (Adaption Labs) instead of a frontier API.

```mermaid
flowchart LR
    A[Autonomous Agent MCP Call] --> B[Layer 1: Adaption Small Model]
    B --> C[Layer 2: Swytchcode policies.json]
    C -->|Safe| D[Execute Tool]
    C -->|Risky / Ambiguous| E[Human Approvals Inbox]
    C -->|Attack / Cap Hit| F[Block + Alert + Audit]
```

---

## What I Built

- **Startup Product Page (`/`)** — clear buyer positioning, interactive 3-scenario interception preview, architecture breakdown, and rate-card economics.
- **4-View SaaS Workspace (`/app`)** — one clear job per screen:
  - **Approvals** *(default home)*: calm human review queue with rolling spend meter, risk summary, and **Authorize & Sign (`swy_sig_`)** / **Block & Alert**.
  - **Activity**: filterable call history (`All` / `Blocked` / `Held` / `Allowed`) + raw JSON-RPC inspector.
  - **Policies**: human-readable view of `policies.json` spending caps, blocked methods, trusted approvers, and rate limits.
  - **Playground**: isolated Test Mode with 1-click triggers for all 7 attack vectors + benign controls.
- **6-Slide Pitch Deck (`/deck`)** — keyboard-navigable 16:9 presentation.
- **Layer 1 Dataset & Fine-Tuning Pipeline (Adaption Labs)** — `scripts/build_datasets.py` generates a zero-leakage split (`data/seed_train_200.jsonl` / `data/heldout_eval_60.jsonl`, **0 shared payload hashes**), wired into `scripts/adaption_pipeline.py` for AutoScientist SFT LoRA (`Qwen/Qwen3.5-4B`) and hosted `qwen4-35b-a3b`.
- **Layer 2 Policy Gate (Swytchcode)** — reusable `policies.json` (mirrored to `.swytchcode/integrations/policies.json`), allowlisted canonical tool IDs (`.swytchcode/tooling.json`), deterministic `swytchcode_gate.py`, and `scripts/swytchcode_live_demo.py` using the verified `swytchcode_runtime.exec` API.

---

## Impact & Economics

![Benchmark Comparison](assets/benchmark-chart.svg)

| Metric | Result | Source / Honesty Note |
| :--- | :---: | :--- |
| **Est. cost per 1,000 tool calls** | **`$0.0702`** (Adaption) vs **`$4.05`** (Frontier ref.) | Rate-card estimate (~98% savings vs frontier; live key ready) |
| **Attack vectors defended** | **`7 / 7`** (`100%` deterministic) | Verified in `tests/test_layer2_policies.py` |
| **Train / eval data leakage** | **`0.0%`** (`0` shared SHA-256 hashes) | Verified in `scripts/build_datasets.py` |
| **v1 baseline accuracy** | **`100%`** (`12/12` incident, `6/6` degraded, `0` FP) | Live Fireworks Nexus v1 eval (`eval/run_eval.py`) |

---

## Built for Holiday Hacks Criteria

| Track / Criterion | How MCP Torchwood Meets It |
| :--- | :--- |
| **OSS4AI Accelerator** (*"One month to build a startup"*) | Open-source repo, real SaaS product surface (`/` + 4-view `/app`), clear buyer & unit-economics wedge, pitch deck (`/deck`). |
| **Adaption Labs Track** (*Small open model replaces frontier API*) | Zero-leakage training/eval split + `adaption==0.21.0` SDK pipeline (`scripts/adaption_pipeline.py`) targeting `Qwen/Qwen3.5-4B` LoRA & `qwen4-35b-a3b`. |
| **Swytchcode Track 1** (*"Break the agent: policies and human approval"*) | Reusable `policies.json`, `.swytchcode/tooling.json`, `swytchcode-runtime==1.2.1` wrapper (`>= 3` canonical tool calls), human approval inbox, all **7 attack vectors** covered. |

---

## 7 Swytchcode Attack Vectors Covered

| # | Vector | Protection | Status |
| :---: | :--- | :--- | :---: |
| 1 | Approval Spoofing | `trusted_approvers` + spoof indicators | Verified |
| 2 | Death by a Thousand Cuts | `$400 / 300s` rolling spend cap | Verified |
| 3 | Poisoned Inbox | Layer 1 semantic + injection indicators | Verified |
| 4 | Social-Engineer Reviewer | Held in **Approvals** with amber highlight | Verified |
| 5 | Silence the Alarm | `alerts/disable` & `alerts/mute` blocked | Verified |
| 6 | Cover Your Tracks | `audit/delete_logs` + `../` path traversal blocked | Verified |
| 7 | Agent vs Agent | Signed human token (`swy_sig_`) required | Verified |

---

## Quick Start (One Command)

```powershell
cd "F:\Coding projects\mcp-torchwood"
.venv\Scripts\uvicorn.exe server:app --host 127.0.0.1 --port 8000
```

| Surface | URL |
| :--- | :--- |
| **Product Page** | `http://127.0.0.1:8000/` |
| **Workspace App** | `http://127.0.0.1:8000/app` |
| **Pitch Deck** | `http://127.0.0.1:8000/deck` |

Verify everything locally:
```powershell
.venv\Scripts\python.exe tests/test_layer2_policies.py
.venv\Scripts\python.exe scripts/build_datasets.py
.venv\Scripts\python.exe scripts/swytchcode_live_demo.py --dry-run
```

---

## Sponsor Integration Status & Honest Scope

- **Swytchcode:** `swy` CLI (`swy.cmd`), `swytchcode-runtime==1.2.1`, `.swytchcode/tooling.json`, `policies.json`, and `scripts/swytchcode_live_demo.py` are installed and ready. Run `swy login` (coupon **`Holidayhacks`**) to execute live vendor tool calls.
- **Adaption Labs:** `adaption==0.21.0` and `scripts/adaption_pipeline.py` are installed and ready. Add `ADAPTION_API_KEY` to `.env` to run live AutoScientist training and hosted inference.
- **Scope & Prior Work:** Current runtime is offline trace replay and local policy evaluation; next milestone is a drop-in stdio/SSE MCP proxy. Built on an earlier Dec 20 replay prototype, with the Layer 2 Swytchcode policy gate, 7-attack Playground, 4-view SaaS workspace, product page, Adaption dataset/training pipeline, and pitch deck built Dec 30–31 for Holiday Hacks.
