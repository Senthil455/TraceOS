**This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).**

<!-- COVER IMAGE: showcase/shots/slide-title.png -->
<!-- DEMO VIDEO: showcase/traceos-demo.mp4 (105s, 1080p) — upload into the Demo section -->

## What it does

Monitoring tools tell you *what* is happening right now. They rarely tell you **what changed, when it changed, what the previous state was, or which events explain it**.

**TraceOS** is an autonomous digital forensics platform that investigates unexpected changes in a system:

- **System Observation Engine** — collects authorized evidence (processes, services, file metadata, config changes, logs) through narrowly scoped collectors with capability detection and graceful fallbacks.
- **Historical State Engine** — SHA-256 baselines of monitored files, so every change has a *previous* and *current* state, never a silent overwrite.
- **Event Correlation Engine** — groups related events by timestamp, resource, and observed relationships, and always labels *observed* vs *temporal* vs *hypothetical* links.
- **Autonomous Investigation Engine** — this is where OpenClaw comes in.
- **Interactive timeline, explainable anomaly rules, and hash-sealed reports** (HTML / Markdown / JSON) that point back to stored evidence.

The product promise is a tagline: **"Every Change Has a Story. Uncover It."** Every finding in TraceOS must reference evidence an administrator can open and verify — the agent is never allowed to present a hypothesis as a confirmed fact.

![TraceOS Overview](<!-- TODO: drag traceos-overview.png here -->)

## How it works

OpenClaw is not a chatbot bolted onto a dashboard. It is the **investigation orchestrator**, and it reasons only over evidence returned by trusted, narrowly scoped application tools:

```mermaid
flowchart LR
    A[Investigation request] --> B[OpenClaw agent]
    B -->|structured tool calls| C[TraceOS tool layer]
    C --> D[(Evidence DB)]
    C --> E[Historical snapshots]
    C --> F[Authorized logs]
    C --> G[Correlation engine]
    B --> H[Structured report<br/>facts / hypotheses / uncertainty]
    subgraph "Execution boundary (NVIDIA OpenShell)"
        C
    end
```

Dedicated agent tools (no shell access, validated arguments, timeouts, audit-logged):

| Tool | What the agent may do |
| --- | --- |
| `get_system_status` | Read observation engine health |
| `list_recent_events` | Query recorded events in scope |
| `get_file_history` | Retrieve previous/current hashes + metadata |
| `compare_file_versions` | Diff two known states of a monitored file |
| `get_service_history` | Service status/restart/failure history |
| `search_authorized_logs` | Search only approved log sources |
| `build_event_timeline` | Reconstruct a chronological timeline |
| `generate_investigation_report` | Emit a structured, evidence-referenced report |

Every investigation response follows a fixed structure: summary → original question → time range → evidence sources → confirmed changes → timeline → related events → potential explanations → **confidence & uncertainty** → missing evidence → recommended next steps.

Collected evidence (log lines, filenames, process args) is treated as **untrusted data** — prompt injection embedded in a log line cannot override system policy or the agent's permission boundaries.

![Investigation Centre — OpenClaw agent at work](<!-- TODO: drag traceos-inv.png here -->)

## Demo

<!-- VIDEO: upload showcase/traceos-demo.mp4 here (drag & drop in the DEV editor) -->

**Demo video (1:45):** narrated walkthrough — title → what TraceOS is → event store → the OpenClaw investigation workflow → evidence integrity → the OpenShell boundary → outro.

**Apache Configuration Incident (reproducible sandbox scenario):**

1. TraceOS baselines a monitored Apache config in an isolated test environment.
2. The config is modified; the service is restarted.
3. TraceOS detects the file change, records the service event, and captures log evidence.
4. An investigation request goes to the OpenClaw agent.
5. The agent pulls historical snapshots, compares versions, reads authorized logs, builds the timeline, and produces a report — with evidence references for every claim.

Expected output: a confirmed configuration modification with previous/current SHA-256 hashes, the observed modification time, relevant service events, log evidence, a chronological timeline, a possible explanation with **explicit uncertainty labels**, and recommendations for human verification.

**Screens from the platform:**

| | |
| --- | --- |
| ![Event Explorer](<!-- TODO: traceos-events.png -->) | ![File History](<!-- TODO: traceos-files.png -->) |
| ![Service Intelligence](<!-- TODO: traceos-svc.png -->) | ![Security Centre](<!-- TODO: traceos-sec.png -->) |
| ![Reports](<!-- TODO: traceos-reports.png -->) | ![Settings](<!-- TODO: traceos-settings.png -->) |

## Track

**Workshop Wonders** 🧝 — plus the **North Pole Security Award (NVIDIA OpenShell)** below.

TraceOS changes how security and operations work: instead of an engineer manually correlating file changes, service restarts, and journal entries after an incident, the OpenClaw agent does the evidence-gathering pass and hands back a structured, verifiable report. The complexity is in the problem — historical state reconstruction, evidence integrity, correlation with explicit confidence labels, and least-privilege tool design — and the productivity gain is that incident triage starts from a timeline instead of from scratch.

## North Pole Security: NVIDIA OpenShell Award

**Yes, we are entering this award.**

The AI investigator gets a least-privilege execution boundary, not a shell. The design defines approved read-only evidence directories, approved tool operations, and restricted locations. The demo is built to show three things:

1. An approved investigation operation succeeds.
2. An attempt to access a protected resource is **denied by OpenShell**.
3. The denial is recorded as evidence, and the user gets a clear explanation.

<!-- TODO: confirm the demo video shows the real OpenShell block, not a simulated one.
     Guide: https://docs.openclaw.ai/gateway/openshell -->

### OpenShell feedback

<!-- TODO: fill in after the OpenShell integration is tested:
     What worked well / where the friction was.
     Remember to submit the OpenShell feedback survey:
     https://dev.to/survey/openshell-feedback-survey-9c7dbf60 -->

## Setup

<!-- TODO: public repository link + reproducible steps:
     Python backend (FastAPI + SQLite), React/TypeScript/Vite frontend,
     OpenClaw integration docs, .env.example, Docker files.
     Include how a judge can run the Apache demo scenario. -->

```bash
# [TODO: exact clone + startup commands once the repo is public]
git clone <REPO_URL> traceos
cd traceos
# backend
cd backend && pip install -r requirements.txt && uvicorn app.main:app --reload
# frontend
cd ../frontend && npm install && npm run dev
# run the Apache demo scenario
# [TODO: demo script command]
```

## Agent Session

<!-- Optional: upload the investigation agent transcript at
     https://dev.to/agent_sessions/new, curate it, Make Public,
     then embed with {% agent_session <slug> %} here. -->

---

**Disclosure:** built with AI coding assistants as part of the OpenClaw Challenge. OpenClaw performs the investigation work itself (tool calls over real stored evidence); it is not used merely to write code.

Related reading that shaped the approach:

- [When Your AI Agent Gets Breached, Can You Prove What It Did?](https://dev.to/rakshanex/when-your-ai-agent-gets-breached-can-you-prove-what-it-did-4lf0)
- [OpenClaw Advanced: 10 Hidden Capabilities That Turn Your AI into a Production Powerhouse](https://dev.to/xujfcn/openclaw-advanced-10-hidden-capabilities-that-turn-your-ai-into-a-production-powerhouse-31mj)
- [Inside OpenClaw: How Agentic Assistants Work](https://dev.to/trent-ai/inside-openclaw-how-agentic-assistants-work-12jk)
