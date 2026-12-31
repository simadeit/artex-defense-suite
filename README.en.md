처음 오셨다면 먼저 [프로젝트 현황](docs/PROJECT_STATUS.md)을 읽어 주세요. 현재 상태, 약점, 계획, 운영 방식을 한곳에 정리했습니다.  
New here? Start with [Project Status](docs/PROJECT_STATUS.md) for the project's current state, weaknesses, plans, and how it is run.

<div align="center">

<img src="docs/assets/hero-banner.svg" alt="ARTEX Defense Suite — LeakLedger · ARTEX Shield" width="100%"/>

[![CI](https://img.shields.io/github/actions/workflow/status/simadeit/artex-defense-suite/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/simadeit/artex-defense-suite/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/simadeit/artex-defense-suite?style=flat-square&label=Release&color=0ea5e9)](https://github.com/simadeit/artex-defense-suite/releases/latest) ![Rust](https://img.shields.io/badge/Rust-Zero--Dep-f97316?style=flat-square&logo=rust&logoColor=white) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white) [![License](https://img.shields.io/badge/License-Apache--2.0-22c55e?style=flat-square)](LICENSE) ![Local](https://img.shields.io/badge/100%25%20Local-127.0.0.1-6366f1?style=flat-square) ![HITL](https://img.shields.io/badge/HITL-Enforced-ef4444?style=flat-square)

**Attacks are being automated with AI. Defense should be automatable with AI too, for companies and individuals alike.**

English · [한국어](README.md)

[Architecture](#architecture) · [How the engine works](#how-the-engine-works) · [Repository layout](#repository-layout) · [Key features](#key-features) · [Quick start](#quick-start) · [Screenshots](#screenshots) · [Roadmap](#current-scope-and-roadmap) · [Contributing](#contributing)

</div>

> [!NOTE]
> **Principle:** "Fight AI with AI" — Open-source the defense engine and general behavioral rules while keeping organization-specific thresholds, decoy paths, and internal allowlists strictly private.
>
> **Status:** Public Release `v0.6.0` (Apache License 2.0 — `simadeit/artex-defense-suite`; 100% local & offline-first execution, zero outbound telemetry).

---

## At a glance

| | LeakLedger (유출장부) | ARTEX Shield |
|---|---|---|
| **Who it is for** | Individuals · small businesses | Enterprises · security teams · developers |
| **What it does** | Records a suspected breach on your own device and helps you follow the official response steps | Detects and correlates intrusion behavior in server, cloud, and web logs, and estimates the scale of damage |
| **Main parts** | On-device ledger, automatic PII masking, official `S1-S3` response guides, micro-business Q&A checklist, local web UI | 24 general-behavior Sigma rules, deception correlation `CORR-R16`, 6-stage damage estimation, read-only forensic triage, Layer-1 deception, ECS/Wazuh export |
| **How it runs** | Local web UI `127.0.0.1:8765` | Local dashboard `127.0.0.1:8770`, deception server `127.0.0.1:8780` |
| **Implementation** | Python (`leakledger/`) · Rust (`rust/leakledger-rs`) | Python (`artex-shield/`) · Rust detection CLI (`rust/artex-log-matcher`) |
| **External dependencies** | Python: stdlib only · Rust: zero external crates | Python: stdlib + Bash (optional: PyYAML) · Rust: zero external crates |

---

## Architecture

### Recommended placement: analyze outside the service servers

ARTEX Shield is an **offline analysis tool that reads log files**. We therefore recommend running it in a **separate analysis environment that receives a one-way copy of the logs**, rather than installing the engine on the WAS, cloud, or Kubernetes servers that actually serve traffic.

```mermaid
flowchart LR
    subgraph SRC["Where raw logs are produced"]
        WAS["WAS · web server<br/>access logs"]
        CLD["Cloud audit logs<br/>CloudTrail · Azure · GCP"]
        K8S["Kubernetes Audit<br/>registry audit"]
    end

    subgraph ANA["Separate security analysis environment (recommended)"]
        NORM["normalize<br/>normalize + mask sensitive values"]
        MATCH["artex-log-matcher<br/>(or Python detector)"]
        CORR["CORR-R16 deception correlation<br/>+ 6-stage damage estimation"]
        OUT["ECS/Wazuh JSONL<br/>(local file)"]
        DASH["Local dashboard<br/>127.0.0.1:8770"]
        HUMAN{{"Human approval<br/>HITL gate"}}
    end

    subgraph DMZ["DMZ · perimeter (lab-validated stage)"]
        DEC["Layer-1 deception sensor<br/>127.0.0.1:8780"]
    end

    WAS -- "one-way log copy" --> NORM
    CLD -- "one-way log copy" --> NORM
    K8S -- "one-way log copy" --> NORM
    NORM --> MATCH --> CORR
    DEC -. "deception JSONL" .-> CORR
    CORR --> OUT
    CORR --> DASH
    DASH --> HUMAN
    OUT -. "read by the organization's collector" .-> SIEM["Wazuh · Elastic<br/>(run by the organization)"]
```

> LeakLedger runs completely standalone on an individual or small-business PC (`127.0.0.1:8765`, zero external transfer), separate from the flow above.

**Why we recommend not putting it on the service servers**

- **Tamper resistance after compromise:** if a service server is compromised, a detection engine and alert records stored on that same server are within reach of the attacker. Copying logs out in one direction keeps analysis results and evidence separate from the compromised server.
- **Performance isolation:** moving log parsing, rule matching, and aggregation to another environment keeps them from competing with request handling for CPU and disk.
- **One-way principle:** the analysis tools send no commands back to the source servers and send no results outside. ECS/Wazuh output is written only to local files; collection is done by agents the organization runs (Filebeat, Wazuh agent, etc.) reading those files.

> [!IMPORTANT]
> The diagram is a **recommended placement concept**. The execution environment validated in this repository is the local sandbox lab, and the deception HTTP server is implemented **for local sandbox and lab use only (loopback binding)**. Placing deception on production servers and extending to Layers 2 and 3 require separate legal review and approval. `[외부 변호사 최종 확인 필요]`

### Public vs. private separation

- **Public:** Detection & estimation engines, general behavioral Sigma rules, guardrail templates, Layer-1 deception sensor, triage collector, LeakLedger app.
- **Private (never commit):** Production thresholds (copy from `config/thresholds.example.yaml`), real decoy paths (copy from `config/deception.example.yaml`), internal asset/exception lists, real logs.

---

## How the engine works

### Internal pipeline

```mermaid
flowchart TD
    A["Raw logs<br/>CloudTrail·Azure·GCP / K8s Audit·registry / web Combined"] --> B["normalize<br/>detect format · assign event_type"]
    B --> C{"Mask sensitive values<br/>token · password · api_key · secret · auth → [REDACTED]"}
    C --> D["Normalized JSONL<br/>event_type · approved · timestamp · actor · target · src_ip · host · source_format"]
    D --> E["Rule matching<br/>24 general Sigma rules (R01-R15 · R17-R25)"]
    F["Layer-1 deception sensor<br/>decoy path access (R16 reserved slot)"] --> G
    E --> G{"Deception correlation<br/>R16 ↔ R03 / R06 / R21 → CORR-R16"}
    G --> H["Alerts<br/>requires_hitl: true enforced on high/critical alerts"]
    H --> I["6-stage damage estimation<br/>T+1h / T+24h / T+72h · fines left blank"]
    H --> J["ECS/Wazuh JSONL export"]
    K["Read-only forensic triage<br/>collect_triage.sh · SHA-256 manifest · chain of custody"] -.-> L
    I --> L["Local dashboard 127.0.0.1:8770"]
    L --> M{{"A human reviews and decides<br/>destructive response requires HITL approval"}}
```

### Stage by stage

| Stage | Component | What happens |
|---|---|---|
| 1. Normalize | `artex-shield/engine/normalize.py` (`artex-shield normalize`) | Converts CloudTrail, Azure, and GCP audit logs, Kubernetes Audit and registry audit records, and Nginx/Apache Combined logs into the common JSONL the detectors read. With the default `auto`, the format is detected from file content. |
| 2. Mask and judge approval | Same adapter | Sensitive values in paths, query strings, and request parameters are replaced with `[REDACTED]`. `approved` defaults to `"false"` and becomes `"true"` only when the user passes an `--approved-actor` / `--approved-src-ip` allowlist and the value matches. An `approved` field inside the raw log is not trusted. |
| 3. Match rules | `engine/detector.py` · `rust/artex-log-matcher` | Evaluates events against 24 general-behavior Sigma rules. Parity tests check that the Rust implementation reaches the same decisions as the Python reference. |
| 4. Correlate deception | `deception/` + correlation logic | `R16` is the reserved Layer-1 deception slot. When a deception hit (`R16`) and `R03`, `R06`, or `R21` fire for the same source, they are grouped as `CORR-R16` and the severity is raised to `high`/`critical`. |
| 5. Estimate damage | `engine/damage_estimator.py` | Aggregates the earliest compromise time, compromised accounts, and affected assets and tables, labels the evidence level (technically confirmed from logs (not a legal determination) / estimated / unconfirmed), and produces `T+1h / T+24h / T+72h` reports. Regulatory fines and damages are never calculated and stay blank. |
| 6. Collect evidence | `forensics/collect_triage.sh` | Collects initial evidence from Linux servers read-only and writes a SHA-256 manifest and a chain-of-custody JSON. It does not stop services or delete files. |
| 7. Output and review | `integrations/ecs_export.py` · `dashboard/server.py` | Writes alerts as ECS/Wazuh-compatible JSONL and shows detection, correlation, and damage estimation on one local dashboard. Destructive responses require human approval. |

<details>
<summary><b>Normalization adapter input formats</b></summary>

| Input (`--format`) | Raw log | Main `event_type` values produced |
|---|---|---|
| `cloudtrail` | AWS CloudTrail JSON (`Records`, array, or JSONL), Azure Activity Log / GCP Audit Log records | `cloud_remote_command`, `cloud_remote_command_fanout` (R22), `cloud_api` (R09, R12) |
| `k8s-audit` | Kubernetes Audit JSON (`EventList`, `Event`, JSONL), private registry audit records (JSONL) | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite` (R23) |
| `web-access` | Nginx/Apache Combined Log Format (Common Log Format accepted) | `sqli_response_spike`, `uri_enumeration_burst` (R25), `web_access` (R03, R06) |
| `auto` (default) | Detects the format from file content | |

- Fan-out target count, bulk pull count, SQLi response spike ratio, and URI enumeration count/window defaults are public example starting values (`[가정]`) and can be changed with options such as `--fanout-min-targets`. Keep real organization thresholds in private configuration.
- An adapter for AD/Windows security logs (R24) and richer multi-event time correlation are future work.
- Synthetic raw log samples (fully fictional, RFC 5737 IPs): `artex-shield/tests/fixtures/raw_logs/`

</details>

---

## Repository layout

```text
artex-defense-suite/
├── README.md · README.en.md        # Korean · English guides
├── LICENSE · NOTICE                # Apache-2.0 and attribution / operating boundary notices
├── SECURITY.md                     # Allowed use, vulnerability reporting, sensitive data and log retention
├── pyproject.toml                  # Python package definition (v0.3.0, zero runtime dependencies)
│
├── leakledger/                     # 📒 LeakLedger — Python reference implementation
│   ├── cli.py                      #   add · list · check · export · guide · smallbiz · serve
│   ├── db.py                       #   on-device SQLite ledger
│   ├── masking.py                  #   phone · email · resident ID · card number masking
│   ├── guides.py                   #   S1 · S2 · S3 official response guides
│   ├── smallbiz_qa.py              #   micro-business Q&A checklist (separate module)
│   ├── web.py                      #   local web UI (127.0.0.1:8765)
│   └── tests/test_leakledger.py
│
├── artex-shield/                   # 🛡️ ARTEX Shield — Python reference implementation
│   ├── engine/
│   │   ├── normalize.py            #   raw log → normalized JSONL adapter
│   │   ├── detector.py             #   Sigma rule detection · deception correlation
│   │   ├── damage_estimator.py     #   6-stage damage estimation
│   │   └── yaml_loader.py          #   rule and config YAML loader
│   ├── rules/sigma/                #   general behavior rules R01-R25 (R16 is a reserved .md)
│   ├── deception/                  #   Layer-1 deception sensor · loopback HTTP server
│   ├── forensics/collect_triage.sh #   read-only Linux triage collection
│   ├── dashboard/server.py         #   local dashboard (127.0.0.1:8770)
│   ├── integrations/               #   ECS/Wazuh JSONL export + integration guide
│   ├── guardrails/                 #   4 preventive guardrail templates
│   ├── config/                     #   thresholds · deception example configs
│   ├── lab/                        #   E2E demo · local sandbox lab
│   └── tests/                      #   tests + synthetic log fixtures
│
├── artex_shield/                   # artex-shield CLI entry point (python3 -m artex_shield)
│   └── cli.py                      #   detect · estimate · deception · lab · dashboard · export-ecs · normalize
│
├── rust/
│   ├── artex-log-matcher/          # ⚡ detection · correlation · ECS output, Rust single binary (zero crates)
│   │   └── src/                    #   main · matcher · ecs · json · yaml
│   └── leakledger-rs/              # ⚡ LeakLedger Rust single binary (zero crates)
│       └── src/                    #   main · storage · masking · guides · smallbiz · web · ui.html
│
├── deploy/                         # Dockerfile · docker-compose.lab.yml (written statically, build not verified)
├── tests/                          # Rust parity · normalization · new rules · legal-fix checks
├── tools/security_static_check.py  # static check for outbound calls and hardcoded secrets
└── .github/                        # CI (Linux full + 3-OS Rust) · Draft Release · issue/PR templates
```

---

## Key features

### 📒 LeakLedger

- **On-device ledger:** the Python version stores a local SQLite database; the Rust version stores a local JSON file (atomic replace via a temp file and `rename`, Unix mode `0600`).
- **Automatic masking:** phone numbers, email addresses, resident registration numbers, and card numbers in memos are masked automatically.
- **Official response guides `S1-S3`:** from checking whether a breach notice is genuine, to locking accounts and strengthening passwords and 2FA, to checking for identity theft, centered on official agency links.
- **Micro-business Q&A checklist:** outputs only an estimated affected-count band and a first-30-minute checklist.
- **Local web UI:** three summary cards and four tabs (ledger / S1-S3 guides / micro-business Q&A / export), security headers (CSP, `nosniff`, `X-Frame-Options: DENY`), and enforced `127.0.0.1` binding.

### 🛡️ ARTEX Shield

- **24 general-behavior detection rules** and **deception correlation `CORR-R16`**
- **6-stage damage estimation** (`T+1h / T+24h / T+72h`, fines left blank)
- **Layer-1 defensive deception:** decoy path detection, alerting, and JSONL logging only
- **Read-only Linux forensic triage kit**
- **4 preventive guardrail templates** (`guardrails/`)
- **Isolated E2E lab demo** and a **local sandbox lab that needs no Docker**

<a id="detection-rules"></a>

<details>
<summary><b>Summary of the 24 general detection rules by category (R01-R15, R17-R25, R16 reserved)</b></summary>

`artex-shield/rules/sigma/` contains 24 general-behavior Sigma YAML rules (`R16` is the reserved Layer-1 deception slot and only has an `.md` note). The table lists the **general detection target** taken from each rule file; organization-specific thresholds and exception lists are not included.

| Category | Rule | Detects (summary) |
|---|---|---|
| Recon · scanning | `R03` | Automated path discovery with bursts of error responses from one source |
| | `R04` | Automated reconnaissance commands chaining account, privilege, network, and system lookups |
| | `R06` | Automated scanner or fuzzer User-Agent (supporting signal) |
| | `R21` | Automated agent pattern probing multiple subnets and service ports in parallel |
| Execution · web compromise | `R01` | Burst of child commands executed from a shell in a short time |
| | `R17` | Web server or web app runtime spawning a child shell or downloader |
| | `R19` | SSH `authorized_keys`, cron, or systemd modification; new executable script written to the webroot |
| | `R25` | Automated SQLi response size spike, high-speed URI enumeration |
| Credentials · authentication | `R02` | Repeated failed logons and password spraying |
| | `R07` | Attempts to dump credential memory or credential stores |
| | `R18` | Runtime secret file read followed by bulk DB queries |
| Lateral movement · relay | `R08` | One host fanning out to remote admin ports on many internal servers |
| | `R20` | Unauthorized internal proxy or port forwarding, egress relay via a peer server |
| Cloud · containers | `R09` | Asset enumeration through bursts of cloud read-only API calls |
| | `R12` | Rapid creation of cloud IAM users, access keys, or identity providers |
| | `R22` | Abuse of cloud control-plane remote command execution |
| | `R23` | Unauthenticated or unauthorized Kubelet API execution, registry bulk pull or production tag overwrite |
| Privilege · trust | `R13` | Privilege escalation such as privileged group additions or admin policy assignment |
| | `R15` | Partner or MSP accounts accessing multiple tenants, cross-account trust policy changes |
| | `R24` | AD CS template abuse, privileged role activation bypassing approval, security tool exclusions added |
| Exfiltration · staging | `R10` | Large archive created in a temporary directory (exfiltration staging) |
| | `R11` | Abnormally large outbound transfer from the server segment |
| Supporting signals | `R05` | DNS query to an external LLM API domain from a non-approved server (correlation input) |
| | `R14` | Artifact strings of automation tools cited in public reports (supporting hunt, never block alone) |
| Deception (reserved) | `R16` | Layer-1 deception hit — real decoy paths are managed only in each organization's private config |

- All rules are `status: experimental`. New rules `R22-R25` should run in shadow mode for at least two weeks before promotion, and any destructive response requires HITL approval.
- `R22-R25` exclude events that the normalization step marks as approved work (`approved: "true"`).

</details>

<a id="rust-single-binaries"></a>

### ⚡ Zero-dependency pure Rust single binaries

The two core engines were ported using **only the Rust standard library**. Both crates have an empty `[dependencies]` section in `Cargo.toml`, and the Python implementations remain the reference.

| | `artex-log-matcher` | `leakledger-rs` |
|---|---|---|
| Role | Matching 24 Sigma rules, `CORR-R16` correlation, enforcing `requires_hitl`, ECS/Wazuh JSONL output | LeakLedger CLI + local web UI |
| Version | `0.3.0` | `0.3.0` |
| Binary size (Linux build) | 719,824 bytes (about 0.72 MB) | about 0.69 MB |
| Unit tests | `cargo test --offline`: 12 passed | `cargo test --offline`: 20 passed |
| Parity checks | `pytest tests/test_rust_matcher.py` | `pytest tests/test_rust_leakledger.py` |
| Cross-platform | Linux · macOS · Windows CI matrix | Linux · macOS · Windows CI matrix |

<details>
<summary><b>artex-log-matcher measured benchmark (2026-12-24, 10,008 synthetic events)</b></summary>

Measured on 10,008 synthetic events (the 18 E2E demo events repeated), 6,677 alerts per run.

| Item | Python `detector.py` | Rust `artex-log-matcher` |
|---|---|---|
| Detection only, best of 20 repeats | 3,970.8 ms (about 50,400 events/sec) | 495.6 ms (about 403,900 events/sec) |
| Single process run (file read, parse, detect, JSON/ECS write) | 417-431 ms | 137-154 ms |
| Peak memory (RSS) | about 37 MB | about 37 MB |
| Distribution size | Needs a Python 3.11+ runtime | Single binary, 719,824 bytes (about 0.72 MB; 616,880 bytes stripped) |

Results vary by run on a shared machine (Rust 20 repeats: 495.6-626.4 ms). Detection itself is about 6-8x faster. Memory showed no difference at this scale.

Parity: on the 18 E2E demo events, an extended synthetic event set covering every branch of the 24 rules, and 10,008 repeated events, all alerts, rule IDs, `requires_hitl`, and ECS JSONL matched Python exactly.

</details>

---

## Quick start

**Requirements:** Python 3.11+ (Python versions) · a Rust toolchain (to build the Rust versions from source) · Bash (forensic script)

```bash
git clone https://github.com/simadeit/artex-defense-suite.git
cd artex-defense-suite
```

### LeakLedger (Python)

```bash
# Record an incident (phone, email, resident ID, and card numbers in the memo are masked)
python3 -m leakledger.cli --db /tmp/my_ledger.db add --org "Example Shop" --items "email,phone" --memo "seen in notice"

# Read the S1-S3 official response guides
python3 -m leakledger.cli guide S3

# Run the local web UI (zero external calls, 127.0.0.1 only)
python3 -m leakledger.cli --db /tmp/my_ledger.db serve --port 8765
# → http://127.0.0.1:8765

# Separate module: micro-business Q&A checklist (affected-count band + first-30-minute checklist only)
python3 -m leakledger.cli smallbiz --band 100_to_1000 --scope part_of_files --logs no
```

### LeakLedger (Rust single binary, no Python needed)

```bash
cd rust/leakledger-rs
cargo build --release --offline          # output: target/release/leakledger-rs
B=./target/release/leakledger-rs
$B --data ~/ledger.json add --org "Example Shop" --items "email,phone"
$B --data ~/ledger.json list
$B --data ~/ledger.json check --id 1 --key pw_change
$B --data ~/ledger.json export --format csv
$B guide S3
$B smallbiz --band over_10000 --scope db_or_admin
$B --data ~/ledger.json serve            # http://127.0.0.1:8765 (loopback only)
cd ../..
```

### ARTEX Shield: normalize raw logs, then detect

```bash
# 1) Raw logs → normalized JSONL (CloudTrail · K8s Audit/registry · web Combined)
python3 -m artex_shield normalize \
  --input artex-shield/tests/fixtures/raw_logs/cloudtrail_synthetic.json \
          artex-shield/tests/fixtures/raw_logs/k8s_audit_registry_synthetic.jsonl \
          artex-shield/tests/fixtures/raw_logs/web_access_combined_synthetic.log \
  --out normalized.jsonl

# 2-a) Detect and correlate with Python, plus ECS/Wazuh JSONL
python3 -m artex_shield detect --logs normalized.jsonl --ecs

# 2-b) Or detect with the Rust single binary
cd rust/artex-log-matcher && cargo build --release --offline && cd ../..
rust/artex-log-matcher/target/release/artex-log-matcher match --rules artex-shield/rules/sigma \
  --events normalized.jsonl --out alerts.json --ecs-out alerts.ecs.jsonl
```

### ARTEX Shield: Real-Time Stream Watch & Live SSE Dashboard (v0.3.0)

```bash
# 1) Real-time stdin watch (presets: jsonl | railway | falco | auditd)
cat samples/falco_events.jsonl | python3 -m artex_shield watch --preset falco --dry-run

# 2) Local HTTP ingest server + live SSE dashboard (127.0.0.1 loopback only)
python3 -m artex_shield serve --host 127.0.0.1 --port 8790 --preset falco --dry-run
# → Browser: http://127.0.0.1:8790/ (SSE: /events · Health: /health · Metrics: /metrics · Ingest: POST /ingest)

# 3) [Opt-in] Masked webhook delivery (OFF by default — sends 8 allowlisted fields only)
python3 -m artex_shield serve --preset railway --webhook-url https://hooks.example.invalid/services/XXX
# Note: --mask-pii is ON by default (IPv4 /24, secret/PII redaction). Raw log lines and cmdlines are never sent.

# 4) Rust single-binary streaming core (zero external crates, std-only)
./rust/artex-log-matcher/target/release/artex-log-matcher stream --rules artex-shield/rules/sigma --stdin
```

- **Live SSE Dashboard (`127.0.0.1` only):** Single top status strip (`● LIVE` / `RECONNECTING` / `BATCH`, `EPS`, dropped count, last event time), 1000ms batched DOM flush with a 200-row cap, scroll `AUTO-PAUSE` + manual pause/resume, and a bottom meta bar showing Webhook Opt-in status and HITL notice with zero external CDNs or fonts.
- **HITL Enforced:** Real-time mode is strictly for detection, alerting, and local evidence logging (no automatic blocking or retaliation). All response actions and legal notifications require human and legal review.
- **Trademark Notice:** Falco™ is a trademark of the Cloud Native Computing Foundation (CNCF). ARTEX Shield's `--preset falco` parser is an independent, non-affiliated clean-room implementation.

### ARTEX Shield: labs, forensics, dashboard

```bash
# Isolated end-to-end verification demo (4 virtual servers, 8 synthetic attack scenarios)
python3 artex-shield/lab/run_e2e_demo.py

# Local sandbox lab (no Docker, one command)
python3 -m artex_shield lab
# Result: artex-shield/lab/sandbox_output/sandbox_report.json

# Read-only Linux triage collection (dry run)
bash artex-shield/forensics/collect_triage.sh --dry-run

# 6-stage damage estimation
python3 -m artex_shield estimate --logs events.jsonl

# Local dashboard (127.0.0.1 only)
python3 -m artex_shield dashboard --port 8770 --report artex-shield/lab/sandbox_output/sandbox_report.json
# → http://127.0.0.1:8770

# Layer-1 deception local server (127.0.0.1 only)
python3 -m artex_shield deception --port 8780
```

In one run, the local sandbox lab (1) starts the deception HTTP server in a separate process on a temporary loopback port, (2) sends synthetic attack traffic (web scan, suspected SQLi, decoy paths) over real HTTP, (3) detects and correlates the deception JSONL, access log, and synthetic server logs (R16 with R03/R06/R21), (4) runs the 6-stage damage estimation, (5) runs `collect_triage.sh --test-root` and verifies SHA-256, and (6) exports ECS/Wazuh-compatible JSONL.

### ARTEX Shield: Optional AI Triage (local LLM, offline by default)

AI Triage is offline by default. When you enable it, `--provider ollama` can use the OpenAI-compatible servers of LM Studio (default port 1234), llama.cpp (8080), and Ollama (11434) over loopback (127.0.0.1). AI never changes deterministic alert severity or takes automatic action.

```bash
python3 -m artex_shield triage --alerts alerts.jsonl --provider ollama \
  --endpoint http://127.0.0.1:1234/v1/chat/completions --model "MODEL_ID" --timeout 120 --no-think
```

- If the server rejects `json_object` with HTTP 400, the client retries with `json_schema`, and if that also returns HTTP 400, retries without a response format (at most 3 attempts). If all attempts fail, it uses the offline deterministic summary.
- Disabling the model's thinking/reasoning mode is recommended for speed. `--no-think` (off by default) adds a `/no_think` hint to the system prompt of each request. **This is a best-effort option that works only with models that honor the hint.** In testing, `--no-think` did not disable reasoning for the Qwen model on LM Studio. Turn thinking off in the server or model settings; in LM Studio, use the thinking toggle in the model settings.
- Latency depends on the model and hardware. The CLI default timeout is 15 seconds; increase `--timeout` for slower models.
  - **[측정값, 1회, 합성 경보 25건]** 24GB M-series Mac, Qwen 35B-A3B IQ3_XXS on LM Studio, thinking OFF: p50 about 5.9s, p95 about 6.8s. Safety invariants held in 25/25 cases. 0 JSON parsing failures (single run on 25 synthetic alerts).
  - **[측정값, 1회]** Same environment with thinking ON: p50 latency about 48 seconds per synthetic alert (partial run of 22 of 25 alerts).

<details>
<summary><b>Installable CLI · Docker · static security check</b></summary>

```bash
pip install .                      # optional; build needs setuptools (not a runtime dependency)
python3 -m leakledger serve        # LeakLedger UI, 127.0.0.1 only
python3 -m artex_shield --help
docker compose -f deploy/docker-compose.lab.yml up --build   # user environment; host ports bound to 127.0.0.1
python3 tools/security_static_check.py
```

The Docker setup uses a non-root user, a read-only rootfs, and publishes host ports only on 127.0.0.1. Only the in-container binding uses the `ARTEX_ALLOW_CONTAINER_BIND=1` exception. Docker manifests were written statically and not built (Docker unavailable in the build environment).

</details>

<a id="prebuilt-binaries"></a>

<details>
<summary><b>Prebuilt single binaries and integrity check</b></summary>

`.github/workflows/release.yml` builds single-binary archives on Linux, macOS, and Windows runners and attaches them to a Draft Release. Each archive contains the executable plus `LICENSE` and `NOTICE`.

| OS | `artex-log-matcher` | `leakledger-rs` |
|---|---|---|
| Linux x86_64 | `artex-log-matcher-linux-x86_64.tar.gz` | `leakledger-rs-linux-x86_64.tar.gz` |
| macOS arm64 | `artex-log-matcher-macos-arm64.tar.gz` | `leakledger-rs-macos-arm64.tar.gz` |
| Windows x86_64 | `artex-log-matcher-windows-x86_64.zip` | `leakledger-rs-windows-x86_64.zip` |

Put `SHA256SUMS.txt` (SHA-256 of the six archives) in the same folder and verify:

```bash
# Linux
sha256sum -c SHA256SUMS.txt
tar -xzf leakledger-rs-linux-x86_64.tar.gz
./leakledger-rs-linux-x86_64/leakledger-rs --version

# macOS
shasum -a 256 -c SHA256SUMS.txt
tar -xzf leakledger-rs-macos-arm64.tar.gz
./leakledger-rs-macos-arm64/leakledger-rs --version
```

```powershell
# Windows PowerShell: each line should print OK when it matches SHA256SUMS.txt
Get-Content SHA256SUMS.txt | ForEach-Object {
  $hash, $name = $_ -split '\s+', 2
  $actual = (Get-FileHash $name.Trim() -Algorithm SHA256).Hash.ToLower()
  "{0}: {1}" -f $name.Trim(), $(if ($actual -eq $hash) { "OK" } else { "FAILED" })
}
Expand-Archive .\leakledger-rs-windows-x86_64.zip
.\leakledger-rs-windows-x86_64\leakledger-rs.exe --version
```

Note: official public releases are available at [GitHub Releases](https://github.com/simadeit/artex-defense-suite/releases/latest) with `SHA256SUMS.txt` integrity checksums.

</details>

<a id="tests-and-verification"></a>

<details>
<summary><b>Tests and verification</b></summary>

```bash
python3 -m pytest                                   # all Python tests + Rust parity
(cd rust/artex-log-matcher && cargo test --offline)
(cd rust/leakledger-rs && cargo test --offline)
python3 tools/security_static_check.py
```

| Check | Result (re-run locally on 2026-12-24 at commit `1043dac`) |
|---|---|
| `pytest` (leakledger · artex-shield · tests) | 74 passed |
| `cargo test` `artex-log-matcher` | 12 passed |
| `cargo test` `leakledger-rs` | 20 passed |
| Local sandbox lab | `SANDBOX LAB RESULT: PASS` |
| Static security check | `SECURITY STATIC CHECK: PASS` (0 external resource loads) |

</details>

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center" valign="top"><img src="docs/assets/01-leakledger-tab1.png" alt="LeakLedger — incident list and registration"/><br/><sub>LeakLedger · registration, list, and action checklist</sub></td>
    <td width="50%" align="center" valign="top"><img src="docs/assets/05-artex-shield-dashboard.png" alt="ARTEX Shield local dashboard"/><br/><sub>ARTEX Shield · local dashboard (verification checks, alerts, HITL flags, 6-stage damage estimation)</sub></td>
  </tr>
</table>

<details>
<summary>More LeakLedger tabs (guides · checklist · export)</summary>

<table>
  <tr>
    <td width="33%" align="center" valign="top"><img src="docs/assets/02-leakledger-tab2.png" alt="LeakLedger — S1-S3 official response guides"/><br/><sub>LeakLedger · S1-S3 official response guides</sub></td>
    <td width="33%" align="center" valign="top"><img src="docs/assets/03-leakledger-tab3.png" alt="LeakLedger — micro-business Q&amp;A checklist"/><br/><sub>LeakLedger · micro-business Q&amp;A checklist</sub></td>
    <td width="33%" align="center" valign="top"><img src="docs/assets/04-leakledger-tab4.png" alt="LeakLedger — export"/><br/><sub>LeakLedger · export</sub></td>
  </tr>
</table>

</details>

> All screens were captured with synthetic data. The image files must be placed in `docs/assets/` in the repository to display. The UI is currently in Korean.

---

## Current scope and roadmap

| Phase | Item | Status |
|---|---|---|
| **v0.2.0 (Phase 1)** | LeakLedger: on-device ledger, masking, S1-S3 guides, micro-business Q&A, local web UI | ✅ Implemented |
| | ARTEX Shield: 24 general rules + R16 deception slot, correlation, 6-stage damage estimation, triage, Layer-1 deception, dashboard | ✅ Implemented |
| | Raw log normalization adapter (CloudTrail·Azure·GCP / K8s Audit·registry / web Combined) | ✅ Implemented |
| | Two Rust single binaries, 3-OS CI, Public Release + SHA-256 checksums | ✅ Implemented (Public Release) |
| | Apache License 2.0 public release and repository publication (`v0.5.0`) | ✅ Completed (`simadeit/artex-defense-suite`) |
| **v0.3.0 (Phase 2)** | ARTEX Shield real-time defense: Rust zero-dependency real-time streaming core, Falco/auditd/Railway parsers, `watch`/`serve` CLI, opt-in masked webhook, live SSE dashboard | ✅ Implemented (third-party UI/UX QA and red-team verification passed) |
| **Later (after Phase 2)** | Normalization adapter for AD/Windows security logs (R24) | 🗓️ Future work |
| | Richer multi-event time correlation | 🗓️ Future work |
| | O8 · S4: 30-minute read-only security check for small businesses | 🗓️ Next after the pilot (planned) |
| | Host-side collection integration (auditd/FIM, etc.) and real-environment SIEM validation | 🗓️ Under review — only the ECS/Wazuh local file format is validated today |
| | Deception on production servers, Layers 2 and 3 | 🗓️ After separate legal review and approval |

> The roadmap is a plan, not a commitment to dates or delivery.

---

## Contributing

I am not a security expert, so there is a limit to how far I can raise the quality alone. Careful reviews from security professionals are welcome, and so is help from people who did not specialize in security.

You can (1) review security detection rules, (2) help with Rust/Python development, or (3) try the 60-second audit and share feedback. See [CONTRIBUTING.md](CONTRIBUTING.md) for first steps and contribution rules, and [AGENTS.md](AGENTS.md) if you use AI coding agents. Do not post real logs, personal information, or credentials in public issues.

---

## Security, legal, and operating boundary notices

### Safety & legal boundaries

- **General legal notice:** This software is distributed under the Apache License 2.0 (AS-IS). Statutory reporting and notification deadline checklists are technical reference tools only. This document and these tools are general notices for informational purposes and are not individual legal advice; each organization is encouraged to run its own legal and security review before applying them.
- Neither `smallbiz_qa.py` nor `damage_estimator.py` calculates regulatory fines or monetary damages. Outputs are not legal advice.
- Layer-1 deception strictly performs detection, alerting, and 4KB-truncated metadata-only JSONL logging (no hack-back, no tarpit, no interactive command emulation).
- **Limits of results:** Results are estimates, may contain parsing errors and false positives/negatives, are not official evidence for litigation, dispute mediation, or regulatory reporting, and are not legal or loss-adjusting advice. This tool does not determine statutory reporting obligations. If translations differ, the English `LICENSE` controls.
- **Deception logs:** In Layer-1 deception logs and the deception server access log, the source IP (`src_ip`) is anonymized by default as a salted SHA-256 short hash (`anon:<16hex>`) using a per-process ephemeral salt. Recording the raw IP is allowed only when the operator explicitly opts in (`deception --record-raw-src-ip` or `ARTEX_DECEPTION_RECORD_RAW_SRC_IP=1`). Raw request bodies are not stored; only the length (capped at 4KB) and SHA-256 hash metadata are recorded, and sensitive query parameters are masked. See `SECURITY.md` for log retention/destruction (Personal Information Protection Act Art. 21) and the legal basis for disclosure to investigative authorities or KISA.

### Open source operating boundary notice

- This repository distributes open source code that users run locally or in their own environment. The project distributor does not collect or receive users' logs, IP addresses, or personal information, and the tools do not send data externally.
- Compliance with personal information processing, log retention periods, and reporting or disclosure obligations toward investigative authorities or KISA in real operations is the responsibility of the final operator (the party that installs and runs the tools). These tools are not legal advice and do not automatically determine statutory reporting obligations. Each organization is encouraged to run its own legal review before applying them.

---

## License

This project is distributed under the [Apache License 2.0](LICENSE).

See [NOTICE](NOTICE) for attribution, references, and the operating boundary.

> Full phased roadmap document: [ROADMAP.en.md](./ROADMAP.en.md) | [ROADMAP.md](./ROADMAP.md)
