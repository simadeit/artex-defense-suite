# ARTEX Defense Suite Project Roadmap

> **Mission:** As attacks become automated with AI, defense should also be automatable with AI and open tools—for both organizations and individuals.
> **Current Status:** `v0.2.0-rc.2` (Private RC verified · Preparing for public release and `v0.2.0`)

---

## Deployment Architecture Principles

- **Isolated Analysis Outside WAS:** Detection, normalization, and damage-estimation engines (`artex-log-matcher`, `artex-shield`) run on a **separate security analysis / SIEM node**, never co-located on the application WAS server.
- **Multi-Layer Telemetry:** Never rely solely on application logs; combine OS kernel (`eBPF`/`auditd`), file integrity monitoring (FIM), and network/cloud control-plane logs streamed one-way to tamper-resistant storage.
- **HITL & Defensive Boundary:** Every destructive containment action requires 100% human-in-the-loop (HITL) approval. Strictly defensive (detection, triage, evidence collection only; no hack-back or unauthorized scanning).

---

## Phase 1 — `v0.2.0` Pilot (Implemented & Verified, ~98%)

Phase 1 delivers the **core zero-dependency detection/normalization/triage engine** and the **on-device personal & small-business breach ledger**.

- [x] **LeakLedger (`leakledger-rs`)**
  - On-device breach response ledger + 5-step action checklist (zero external network calls)
  - Automatic PII masking for phone numbers, emails, and sensitive notes
  - Official response guides (`S1` data breach, `S2` smishing, `S3` identity theft)
  - Logless small-business Q&A scope estimator (clearly marked as reference estimate; no automated fine or legal reporting-duty claims)
  - Local web GUI (`http://127.0.0.1:8765`, 4 tabs) and JSON/CSV export
- [x] **ARTEX Shield Engine (`artex-log-matcher`)**
  - 24 general Sigma detection rules (`R01–R15`, `R17–R25`, `R16` reserved; general patterns only, organization-specific thresholds kept private)
  - Zero-crate pure-Rust single binaries (`artex-log-matcher`, `leakledger-rs`) with 100% parity against the Python engine
  - 3 raw-log normalization adapters (`normalize` CLI: AWS CloudTrail/Azure/GCP, Kubernetes/Registry audit, Nginx/Apache Combined web access logs)
  - Layer-1 defensive deception (HTTP 404, 4 KB cap, 0 ms delay, default ephemeral-salted IP anonymization `anon:<16hex>`) + `CORR-R16` correlation
  - 6-stage damage estimator + forensic triage collector (`collect_triage.sh`, SHA-256 & Chain of Custody)
  - Read-only local dashboard (`http://127.0.0.1:8770`) and Docker-free loopback sandbox lab (`run_sandbox_lab.py`)
- [x] **Cross-Platform CI & Release Pipeline**
  - 3-OS CI (`ubuntu-latest`, `macos-latest`, `windows-latest`; 74 `pytest` + 32 `cargo test` + static security check)
  - 3-OS single-binary Draft Release (`v0.2.0-rc.2`, 6 archives + verified `SHA256SUMS.txt`)
  - Official Apache-2.0 license, Korean/English docs, and distributor non-collection / operator responsibility notices

---

## Phase 2 — `v0.3.0` Host Sensors, Correlation & Community Collaboration (Next)

Phase 2 adds the **host-side telemetry adapters**, an **isolated red-team evaluation lab**, and **second-priority AI security tools (`O8`, `S4`)**. Contributions are especially welcome here.

- [ ] **Host Telemetry Adapters (`R17–R20` real-time ingestion):** Normalize `Falco`, `auditd`, and `Wazuh` kernel process (`execve`) and web-shell FIM events into ARTEX JSONL.
- [ ] **`R24` (AD / Windows Security Event) Normalizer:** Convert Windows Event Log / AD CS / Entra ID PIM logs for `R24`.
- [ ] **Time-Window Correlation Engine:** Multi-event correlation in both Python and Rust (`R22` multi-VM fan-out, `R25` high-speed URI enumeration, etc.).
- [ ] **Isolated Red-Team Evaluation Lab (Docker Compose):** Air-gapped container network with intentionally vulnerable target apps + mixed benign/attack traffic to score Recall, False Positives, and MTTD.
- [ ] **GitHub Keyless Signing (`Sigstore` / `cosign` / Artifact Attestations):** Enable provenance signing upon public release without long-lived keys.
- [ ] **Next-Priority Backlog (`O8` · `S4`):** 30-minute read-only security check kit for small businesses (`O8`) and follow-up response skill (`S4`).

---

## Phase 3 — `v0.4.0+` Production Ecosystem Integration

- [ ] **SIEM / SOAR Presets:** Ready-to-use Wazuh/Elastic/OpenSearch dashboards and HITL approval workflows (Slack/ticketing).
- [ ] **Immutable / Read-Only Hardening Templates:** Reference `read-only` / `noexec` container and WAS deployment guides to prevent web-shell drops at the root.
- [ ] **Community Rules & Adapters:** Additional general detection rules and log adapters across cloud and SaaS stacks.

---

## Contributing

Security experts, developers, product planners, testers, and technical writers are all welcome. Phase 2 items will open as community issues and PRs once the repository transitions to public.

> Korean roadmap: [ROADMAP.md](./ROADMAP.md)
