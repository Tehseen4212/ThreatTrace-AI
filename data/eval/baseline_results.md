# ThreatTrace AI — MITRE ATT&CK Mapping Baseline Benchmark

> **Baseline Evaluation for scripts/cti/map_mitre_techniques.py**
> Evaluated on manually annotated, verified multi-vendor CTI benchmark dataset.

## 1. Executive Summary & Core Metrics

| Metric | Value | Percentage | Notes |
| :--- | :---: | :---: | :--- |
| **Precision** | `0.8333` | **83.3%** | Exact Technique-ID agreement |
| **Recall** | `0.2740` | **27.4%** | Coverage across all annotated techniques |
| **F1 Score** | `0.4124` | **41.2%** | Harmonic mean |
| **True Positives (TP)** | `20` | - | Correctly identified technique IDs |
| **False Positives (FP)** | `4` | - | Techniques mapped without ground truth support |
| **False Negatives (FN)** | `53` | - | Supported techniques missed by mapper |

---

## 2. Mention Type Breakdown: Explicit vs Behavioural Gap

This breakdown evaluates the regex/dictionary mapper's performance on explicitly named tools/techniques versus purely behavioural descriptions:

| Mention Category | Ground Truth Count | Detected (TP) | Missed (FN) | Recall Rate |
| :--- | :---: | :---: | :---: | :---: |
| **Explicitly Named** *(Direct keyword/tool/ID)* | `29` | `17` | `12` | **58.6%** |
| **Behaviourally Described** *(TTP in prose)* | `44` | `3` | `41` | **6.8%** |

> **Key Insight / Phase 2 Justification**: The keyword/regex baseline achieves **58.6% recall** on explicitly named techniques, but drops to **6.8% recall** on behavioural descriptions (a performance gap of **51.8%**). This empirically demonstrates why semantic embedding / LLM reasoning (Phase 2) is essential.

---

## 3. False Positive Analysis (Tuning Opportunities)

Total False Positives: `4`

| Report ID | Technique ID | Technique Name | Matched System Evidence |
| :--- | :--- | :--- | :--- |
| `EVAL-003` | `T1204` | User Execution | *"Upon user execution, the payload executed Rundll32 to load a secondary Rust p..."* |
| `EVAL-005` | `T1110.004` | Credential Stuffing | *"Volt Typhoon actors compromised critical infrastructure organizations by util..."* |
| `EVAL-007` | `T1564.003` | Hidden Window | *"Upon interaction, embedded batch scripts executed PowerShell with hidden wind..."* |
| `EVAL-008` | `T1556.009` | Conditional Access Policies | *"The actors leveraged cloud administrative privileges to disable security agen..."* |

---

## 4. Per-Report Breakdown

| Report ID | Title / Source | TP | FP | FN | Precision | Recall | F1 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `EVAL-001` | CISA AA23-347A: Russian Foreign Intel... | 1 | 0 | 5 | 1.00 | 0.17 | 0.29 |
| `EVAL-002` | Mandiant: Threat Actor UNC3886 Deep-D... | 0 | 0 | 3 | 0.00 | 0.00 | 0.00 |
| `EVAL-003` | Unit 42: ALPHV / BlackCat Ransomware ... | 3 | 1 | 4 | 0.75 | 0.43 | 0.55 |
| `EVAL-004` | ESET Research: Gamaredon Group Target... | 0 | 0 | 7 | 0.00 | 0.00 | 0.00 |
| `EVAL-005` | CISA AA24-038A: PRC State-Sponsored A... | 2 | 1 | 4 | 0.67 | 0.33 | 0.44 |
| `EVAL-006` | Microsoft Threat Intelligence: Midnig... | 0 | 0 | 3 | 0.00 | 0.00 | 0.00 |
| `EVAL-007` | Red Canary: QakBot Infection Vector a... | 4 | 1 | 1 | 0.80 | 0.80 | 0.80 |
| `EVAL-008` | SentinelLabs: Scattered Spider Identi... | 0 | 1 | 3 | 0.00 | 0.00 | 0.00 |
| `EVAL-009` | Symantec: Cicada (APT10) Large-Scale ... | 1 | 0 | 3 | 1.00 | 0.25 | 0.40 |
| `EVAL-010` | The DFIR Report: From Bumblebee to Qu... | 3 | 0 | 2 | 1.00 | 0.60 | 0.75 |
| `EVAL-011` | CISA AA22-040A: Iranian Government-Sp... | 2 | 0 | 4 | 1.00 | 0.33 | 0.50 |
| `EVAL-012` | Mandiant: APT42 Spear-Phishing Target... | 0 | 0 | 5 | 0.00 | 0.00 | 0.00 |
| `EVAL-013` | Trend Micro: Earth Lusca Cyber Espion... | 1 | 0 | 4 | 1.00 | 0.20 | 0.33 |
| `EVAL-014` | Unit 42: CL0P Ransomware Zero-Day Mas... | 1 | 0 | 3 | 1.00 | 0.25 | 0.40 |
| `EVAL-015` | ESET Research: OilRig (APT34) Deployi... | 2 | 0 | 2 | 1.00 | 0.50 | 0.67 |
