# ARTEX Open Source Defense Suite MVP (LeakLedger & ARTEX-Shield)

> **Principle:** "Fight AI with AI" — Open-source the defense engine and general behavioral rules while keeping organization-specific thresholds, decoy paths, and internal allowlists strictly private.
> **Status:** Local Productization MVP (Apache-2.0 Draft — `[External Legal Counsel Review Required]`; kept local until legal and owner approval gates are cleared).

## 1. Suite Overview

| Product | Audience | Capabilities | Runtime Dependencies |
|---|---|---|---|
| **LeakLedger (`leakledger/`)** | Individuals & Micro-Businesses | On-device SQLite breach response ledger, automatic PII masking, local Web UI (`127.0.0.1:8765`), built-in `S1-S3` official response guides, separated micro-business Q&A checklist (`smallbiz_qa.py`) | Python 3 stdlib only (zero external deps) |
| **ARTEX-Shield (`artex-shield/`)** | Enterprise Security Teams | 24 general-behavior Sigma YAML rules (`R01-R15`, `R17-R25`, `R16` deception slot reserved), detection & correlation engine with mandatory HITL flags, 6-stage damage estimator (`T+1h/24h/72h`), read-only Linux triage script, Layer-1 deception sensor, 4 preventive guardrail templates, isolated E2E lab demo | Python 3 stdlib + Bash (optional: PyYAML) |

## 2. Quick Start

```bash
# Run LeakLedger local Web UI (100% on-device, zero external calls)
python3 -m leakledger.cli --db /tmp/my_ledger.db serve --port 8765

# Run ARTEX-Shield isolated E2E verification demo (8 synthetic scenarios)
python3 artex-shield/lab/run_e2e_demo.py

# Dry-run non-destructive Linux forensic triage collection
bash artex-shield/forensics/collect_triage.sh --dry-run
```

## 3. Public vs. Private Separation
- **Public:** Detection & estimation engines, general behavioral Sigma rules, guardrail templates, Layer-1 deception sensor, triage collector, LeakLedger app.
- **Private (never commit):** Production thresholds (copy from `config/thresholds.example.yaml`), real decoy paths (copy from `config/deception.example.yaml`), internal asset/exception lists, real logs.

## 4. Safety & Legal Boundaries
- All legal reporting checklists and license drafts carry `[외부 변호사 최종 확인 필요]` (external legal counsel review required).
- Neither `smallbiz_qa.py` nor `damage_estimator.py` calculates regulatory fines or monetary damages. Outputs are not legal advice.
- Layer-1 deception strictly performs detection, alerting, and 4KB-truncated metadata-only JSONL logging (no hack-back, no tarpit, no interactive command emulation).
- **Limits of results:** Results are estimates, may contain parsing errors and false positives/negatives, are not official evidence for litigation, dispute mediation, or regulatory reporting, and are not legal or loss-adjusting advice. This tool does not determine statutory reporting obligations. If translations differ, the English `LICENSE` controls.
- **Deception logs:** In Layer-1 deception logs and the deception server access log, the source IP (`src_ip`) is anonymized by default as a salted SHA-256 short hash (`anon:<16hex>`) using a per-process ephemeral salt. Recording the raw IP is allowed only when the operator explicitly opts in (`deception --record-raw-src-ip` or `ARTEX_DECEPTION_RECORD_RAW_SRC_IP=1`). Raw request bodies are not stored; only the length (capped at 4KB) and SHA-256 hash metadata are recorded, and sensitive query parameters are masked. See `SECURITY.md` for log retention/destruction (Personal Information Protection Act Art. 21) and the legal basis for disclosure to investigative authorities or KISA. `[외부 변호사 최종 확인 필요]`

## 5. Phase 2: Packaging, CLI, Local Web UI, Sandbox Lab

```bash
pip install .                      # optional; build needs setuptools (not a runtime dependency)
python3 -m leakledger serve        # LeakLedger UI, 127.0.0.1 only
python3 -m artex_shield lab        # one-command local sandbox lab (no Docker required)
python3 -m artex_shield detect --logs events.jsonl --ecs
python3 -m artex_shield estimate --logs events.jsonl
python3 -m artex_shield deception --port 8780
python3 -m artex_shield dashboard --port 8770
docker compose -f deploy/docker-compose.lab.yml up --build   # user environment; host ports bound to 127.0.0.1
python3 tools/security_static_check.py
```
The LeakLedger UI adds summary cards, four tabs (ledger, S1-S3 guides, micro-business Q&A, export), security headers, and loopback-only binding. Docker manifests were written statically and not built (Docker unavailable in the build environment).


## 6. Rust High-Speed Log & Rule Matching CLI (`artex-log-matcher`)

A single-binary port using only the Rust standard library (zero external crates) with the same decisions as Python `detector.py` / `ecs_export.py` (24 Sigma rules, R16 with R03/R06/R21 correlation to `CORR-R16`, `requires_hitl: true` enforced on high/critical alerts) and the same ECS/Wazuh JSONL output. The Python core remains the reference implementation.

```bash
cd rust/artex-log-matcher
cargo build --release --offline
cargo test --offline
./target/release/artex-log-matcher match --rules ../../artex-shield/rules/sigma \
  --events events.jsonl --out alerts.json --ecs-out alerts.ecs.jsonl
./target/release/artex-log-matcher bench --rules ../../artex-shield/rules/sigma --events events.jsonl --repeat 20
pytest tests/test_rust_matcher.py   # Python vs Rust parity
```

Measured on 10,008 synthetic events (2026-12-24): detection-only throughput about 50,400 events/sec (Python) vs about 403,900 events/sec (Rust, best of 3; range about 320,000-404,000). Single process run including file I/O: 417-431 ms (Python) vs 137-154 ms (Rust). Peak RSS about 37 MB for both. Release binary 719,824 bytes (about 0.72 MB). Results vary by run on a shared machine.


## 7. LeakLedger Rust Single Binary (`leakledger-rs`)

LeakLedger for individuals and small businesses is also provided as a single executable that needs no Python runtime, built with the Rust standard library only (zero external crates). The Python `leakledger` remains the reference implementation.

```bash
cd rust/leakledger-rs
cargo build --release --offline          # output: target/release/leakledger-rs (about 0.69 MB)
cargo test --offline
./target/release/leakledger-rs --data ~/ledger.json add --org "Example Shop" --items "email,phone"
./target/release/leakledger-rs --data ~/ledger.json serve   # http://127.0.0.1:8765 (loopback only)
pytest tests/test_rust_leakledger.py     # CLI/web checks and Python parity
```

- Storage: local JSON ledger with atomic write (temp file then `rename`) and Unix mode `0600`.
- Same masking rules, S1-S3 official-link guides, and micro-business Q&A boundaries as Python: only an estimated affected-count band and a first-30-minute checklist are produced; damage amounts, fines, and statutory reporting obligations are never computed.
- Local web UI: loopback-only binding (non-loopback hosts are rejected), non-loopback `Host` headers rejected, CSP / `nosniff` / `X-Frame-Options: DENY`, no external CDN, scripts, or fonts, stored data rendered via `textContent` only. Not legal advice.


## 8. Prebuilt Single Binaries and Integrity Check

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

Note: releases are currently drafts in a private repository, so only users with repository access can download them. Any public release is subject to separate review and approval.

## 9. 24 General Detection Rules (`R01-R15`, `R17-R25`, `R16` reserved)

`artex-shield/rules/sigma/` contains 24 general-behavior Sigma YAML rules (`R16` is the reserved Layer-1 deception slot and only has an `.md` note). Four rules agreed by the blue and red teams were added on 2026-12-24.

| Rule | Detects | Normalized `event_type` |
|---|---|---|
| `R22` | Abuse of cloud control-plane remote command execution (AWS SSM `SendCommand`, Azure Run Command, GCP OS Config, etc.) | `cloud_remote_command`, `cloud_remote_command_fanout` |
| `R23` | Unauthenticated or unauthorized Kubelet API pod execution, private registry bulk pull or production tag overwrite | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite` |
| `R24` | AD CS template abuse (ESC1 family), privileged role activation bypassing PIM or approval, Defender/EDR exclusion added | `adcs_certificate_request_anomaly`, `privileged_role_activation_anomaly`, `security_exclusion_added` |
| `R25` | Automated SQLi response size spike, high-speed URI enumeration | `sqli_response_spike`, `uri_enumeration_burst` |

- `R22-R25` use the same schema as the existing rules (a single `detection.selection` plus `condition: selection`) and take events whose raw cloud, Kubernetes, identity, or web logs were mapped to the normalized `event_type` values above.
- Events that the normalization step marks as approved work (`approved: "true"`) are excluded. Organization-specific thresholds and exception lists (approved principals, response-size ratios, URI counts) are not placed in the public rules; each organization manages them in private configuration or normalization.
- All new rules are `status: experimental`, should run in shadow mode for at least two weeks before promotion, and any destructive response requires HITL approval.
- Synthetic test events: `artex-shield/tests/fixtures/r22_r25_synthetic_events.jsonl`. Verification: `pytest tests/test_rules_r22_r25.py` (includes Python/Rust parity).

## 10. Raw Log Normalization Adapter (`normalize`)

`artex-shield/engine/normalize.py` converts raw logs into the normalized JSONL schema that `detector.py` and the Rust `artex-log-matcher` read directly (`event_type`, `approved`, `timestamp`, `actor`, `target`, `src_ip`, `host`, `source_format`). It uses only the Python 3.11+ standard library, with no external dependencies and no network calls.

| Input (`--format`) | Raw log | Main `event_type` values produced |
|---|---|---|
| `cloudtrail` | AWS CloudTrail JSON (`Records`, array, or JSONL), Azure Activity Log / GCP Audit Log records | `cloud_remote_command`, `cloud_remote_command_fanout` (R22), `cloud_api` (R09, R12) |
| `k8s-audit` | Kubernetes Audit JSON (`EventList`, `Event`, JSONL), private registry audit records (JSONL) | `kubelet_unauth_exec`, `registry_bulk_pull`, `registry_tag_overwrite` (R23) |
| `web-access` | Nginx/Apache Combined Log Format (Common Log Format accepted) | `sqli_response_spike`, `uri_enumeration_burst` (R25), `web_access` (R03, R06) |
| `auto` (default) | Detects the format from file content | |

```bash
python3 -m artex_shield normalize --input cloudtrail.json --out normalized.jsonl
python3 -m artex_shield normalize --input k8s_audit.jsonl web.log --out normalized.jsonl \
  --approved-actor "arn:aws:iam::111122223333:user/patch-automation" --approved-src-ip 192.0.2.10
python3 -m artex_shield detect --logs normalized.jsonl --ecs
rust/artex-log-matcher/target/release/artex-log-matcher match --rules artex-shield/rules/sigma \
  --events normalized.jsonl --out alerts.json
```

- **Approval default:** `approved` defaults to `"false"` and becomes `"true"` only when the user passes an `--approved-actor` / `--approved-src-ip` allowlist and the value matches. An `approved` field inside the raw log is not trusted.
- **Masking:** sensitive values such as `token`, `password`, `api_key`, `secret`, and `auth` in paths, query strings, and request parameters are replaced with `[REDACTED]`.
- **Aggregation defaults:** fan-out target count, bulk pull count, SQLi response spike ratio, and URI enumeration count/window defaults are public example starting values (`[가정]`) and can be changed with options such as `--fanout-min-targets`. Keep real organization thresholds in private configuration.
- **Scope:** an adapter for AD/Windows security logs (R24) and richer multi-event time correlation are future work.
- Synthetic raw log samples (fully fictional, RFC 5737 IPs): `artex-shield/tests/fixtures/raw_logs/`. Verification: `pytest tests/test_normalize_adapter.py` (includes Python/Rust parity on normalized output).

## 11. Open Source Operating Boundary Notice

- This repository distributes open source code that users run locally or in their own environment. The project distributor does not collect or receive users' logs, IP addresses, or personal information, and the tools do not send data externally.
- Compliance with personal information processing, log retention periods, and reporting or disclosure obligations toward investigative authorities or KISA in real operations is the responsibility of the final operator (the party that installs and runs the tools). These tools are not legal advice and do not automatically determine statutory reporting obligations. `[외부 변호사 최종 확인 필요]`

## 12. Project Roadmap

See [ROADMAP.en.md](./ROADMAP.en.md) for the phased roadmap (Phase 1 `v0.2.0` complete, Phase 2 `v0.3.0` host sensors/correlation/isolated red-team lab, Phase 3 production SIEM/SOAR integration).
