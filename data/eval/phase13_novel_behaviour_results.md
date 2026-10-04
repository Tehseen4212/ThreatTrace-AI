# Phase 13 — Novel / Unknown Behaviour Detection & Similarity Retrieval Evaluation

> **Evaluation Date:** 2026-10-04  
> **Model:** `all-mpnet-base-v2` (SentenceTransformer) + MITRE ATT&CK Enterprise v14  
> **Calibrated Semantic Threshold:** `0.76`  
> **Evaluation Run Duration:** `69.58 seconds`

---

## 1. Executive Summary & Evaluation Metrics

| Metric | Measured Value | Description |
|:---|:---:|:---|
| **Total CTI Reports Evaluated** | **21** | Real-world published advisories (Mandiant, CISA, Unit 42, Microsoft, Talos) |
| **Total Evidence Chunks Processed** | **42** | Extracted and normalized sliding-window text spans |
| **Known Mapped Behaviours (Baseline)** | **62** | Confidently mapped to canonical MITRE ATT&CK (≥ 76% confidence) |
| **Potentially Novel Behaviours Flagged** | **19** | Unmapped or weakly mapped attacker actions under investigation |
| **Defensive Mitigations Filtered** | **0** | Guardrail rejections (best practices, patching advice, footnotes) |
| **Average Novelty Score** | **48.5%** | Mean distance from closest canonical MITRE technique |
| **Average Top Technique Similarity** | **43.4%** | Mean semantic similarity of retrieved closest techniques |
| **Average Historical Report Similarity** | **49.6%** | Mean cross-report correlation similarity score |
| **Average Threat Actor Similarity** | **46.6%** | Mean tradecraft overlap with known MITRE actor profiles |
| **Average Malware / Tool Similarity** | **46.1%** | Mean functional similarity with MITRE software catalog |

---

## 2. Similarity Retrieval Performance by Entity Type

```
Technique Similarity (Cosine):   ████████████████████ 43.4%
Historical Report Similarity:    ████████████ 49.6%
Threat Actor Nexus:              ████████████ 46.6%
Malware Tool Similarity:         ██████████ 46.1%
```

---

## 3. Real CTI Report Breakdown

| Report ID | Source / Vendor | Title | Known Mapped TTPs | Novel Findings |
|:---|:---|:---|:---:|:---:|
| `RPT-001` | FireEye/Mandiant | APT28: At the Center of the Storm... | 0 | 0 |
| `RPT-002` | ESET | En Route with Sednit - Part 1: Approaching the Target... | 0 | 0 |
| `RPT-003` | FireEye/Mandiant | HAMMERTOSS: Stealthy Tactics Define a Russian Cyber Thr... | 0 | 0 |
| `RPT-004` | Mandiant | Assembling the Russian Nesting Doll: UNC2452 Merged int... | 0 | 0 |
| `RPT-005` | FBI/CISA/Treasury | AppleJeus: Analysis of North Korea's Cryptocurrency Mal... | 0 | 0 |
| `RPT-006` | ESET | APT Activity Report Q4 2022 - Q1 2023... | 0 | 0 |
| `RPT-007` | Mandiant | APT41: A Dual Espionage and Cyber Crime Operation... | 0 | 0 |
| `RPT-008` | Mandiant | APT41 Has Arisen From the DUST... | 0 | 0 |
| `RPT-009` | Mandiant | FIN7 Evolution and the Phishing LNK... | 0 | 0 |
| `RPT-010` | Mandiant | Behind the CARBANAK Backdoor... | 0 | 0 |
| `RPT-011` | Threattrace Ai Attribution Test Report Multi Actor | Threattrace Ai Attribution Test Report Multi Actor... | 9 | 19 |
| `CORR-SOLARWINDS-MANDIANT` | Mandiant | Mandiant: Highly Sophisticated Actor UNC2452 Compromise... | 7 | 0 |
| `CORR-SOLARWINDS-CISA` | CISA / FBI / NSA | CISA AA20-352A: Advanced Persistent Threat Compromise o... | 6 | 0 |
| `CORR-SOLARWINDS-MICROSOFT` | Microsoft MSTIC | Microsoft Security: Deep Dive into Solorigate Second-St... | 5 | 0 |
| `CORR-VOLTTYPHOON-CISA` | CISA / NSA / FBI | CISA AA24-038A: PRC State-Sponsored Actors (Volt Typhoo... | 6 | 0 |
| `CORR-VOLTTYPHOON-MICROSOFT` | Microsoft | Microsoft Threat Intelligence: Volt Typhoon Targets US ... | 5 | 0 |
| `CORR-MUDDYWATER-CISA` | CISA / FBI / US Cyber Command | CISA AA22-040A: Iranian Government-Sponsored Actors Mud... | 6 | 0 |
| `CORR-BLACKCAT-UNIT42` | Palo Alto Networks Unit 42 | Unit 42: ALPHV / BlackCat Ransomware In-Depth Technical... | 7 | 0 |
| `CORR-GAMAREDON-ESET` | ESET | ESET: Gamaredon Group Targeting Ukrainian Government En... | 7 | 0 |
| `CORR-GENERIC-COMMODITY-A` | ACME SOC | Generic Phishing Incident Report 2024-A... | 2 | 0 |
| `CORR-GENERIC-COMMODITY-B` | Global Bank SOC | Generic Phishing Incident Report 2024-B... | 2 | 0 |

---

## 4. Examples of Detected Novel Behaviour & Multi-Entity Retrieval

### Finding 1: `NOV-BA9E7BE4`
- **Observed Attacker Behaviour:** *"APT28 and Lazarus Group remain alternative hypotheses but have substantially weaker correlation with the available evidence."*
- **Novelty Score:** `69.3%` • **Evidence Confidence:** `80.0%`
- **Closest MITRE ATT&CK Match:** `T1069.003: Cloud Groups` (Similarity: `18.5%` — Status: `Below Calibrated Threshold`)
- **Top Retrieved Closest Intelligence:**
  - **[TECHNIQUE] Cloud Groups** (`18.5%` Match): Shares operational objective with Discovery and behavioral traits with 'Cloud Groups' (Semantic similarity: 18.5%).
  - **[TECHNIQUE] Permission Groups Discovery** (`17.0%` Match): Shares operational objective with Discovery and behavioral traits with 'Permission Groups Discovery' (Semantic similarity: 17.0%).
  - **[TECHNIQUE] Downgrade Attack** (`16.5%` Match): Shares operational objective with Defense Impairment and behavioral traits with 'Downgrade Attack' (Semantic similarity: 16.5%).
  - **[TECHNIQUE] Additional Local or Domain Groups** (`16.5%` Match): Shares operational objective with Persistence and behavioral traits with 'Additional Local or Domain Groups' (Semantic similarity: 16.5%).

### Finding 2: `NOV-2921438D`
- **Observed Attacker Behaviour:** *"The strongest behavioural and contextual match is assessed to be APT29 (Cozy Bear). APT28 and Lazarus Group remain alternative hypotheses but have substantially weaker correlation with the available evidence."*
- **Novelty Score:** `65.6%` • **Evidence Confidence:** `80.0%`
- **Closest MITRE ATT&CK Match:** `T1069: Permission Groups Discovery` (Similarity: `22.8%` — Status: `Below Calibrated Threshold`)
- **Top Retrieved Closest Intelligence:**
  - **[TECHNIQUE] Permission Groups Discovery** (`22.8%` Match): Shares operational objective with Discovery and behavioral traits with 'Permission Groups Discovery' (Semantic similarity: 22.8%).
  - **[TECHNIQUE] Search Threat Vendor Data** (`22.0%` Match): Shares operational objective with Reconnaissance and behavioral traits with 'Search Threat Vendor Data' (Semantic similarity: 22.0%).
  - **[TECHNIQUE] Identify Business Tempo** (`21.8%` Match): Shares operational objective with Reconnaissance and behavioral traits with 'Identify Business Tempo' (Semantic similarity: 21.8%).
  - **[TECHNIQUE] Identify Roles** (`21.4%` Match): Shares operational objective with Reconnaissance and behavioral traits with 'Identify Roles' (Semantic similarity: 21.4%).

### Finding 3: `NOV-F71C3801`
- **Observed Attacker Behaviour:** *"Historical CTI correlation also indicates that the infrastructure and campaign characteristics are more consistent with APT29 than with the alternative candidates considered."*
- **Novelty Score:** `58.8%` • **Evidence Confidence:** `90.0%`
- **Closest MITRE ATT&CK Match:** `T1681: Search Threat Vendor Data` (Similarity: `38.1%` — Status: `Below Calibrated Threshold`)
- **Top Retrieved Closest Intelligence:**
  - **[TECHNIQUE] Search Threat Vendor Data** (`38.1%` Match): Shares operational objective with Reconnaissance and behavioral traits with 'Search Threat Vendor Data' (Semantic similarity: 38.1%).
  - **[TECHNIQUE] Compromise Infrastructure** (`31.0%` Match): Shares operational objective with Resource Development and behavioral traits with 'Compromise Infrastructure' (Semantic similarity: 31.0%).
  - **[TECHNIQUE] Threat Intel Vendors** (`30.4%` Match): Shares operational objective with Reconnaissance and behavioral traits with 'Threat Intel Vendors' (Semantic similarity: 30.4%).
  - **[TECHNIQUE] Acquire Infrastructure** (`30.1%` Match): Shares operational objective with Resource Development and behavioral traits with 'Acquire Infrastructure' (Semantic similarity: 30.1%).


---

## 5. Scientific Positioning & Epistemic Limitations

1. **Human-in-the-Loop Triage, Not Automated Zero-Day Claims:**
   - ThreatTrace AI detects *unmapped or anomalous attacker tradecraft* that deviates from canonical MITRE ATT&CK.
   - The system **never automatically labels findings as "CONFIRMED ZERO-DAY"**. True zero-day validation requires independent reverse engineering, binary analysis, and sandbox execution outside the scope of CTI text mapping.
2. **False Positive Guardrails:**
   - Defensive mitigation text (e.g. *"administrators should patch systems and enable MFA"*), figure captions, and citations are systematically filtered out by `score_evidence_context`.
3. **Multi-Entity Grounding:**
   - Every similarity score is accompanied by the verbatim evidence excerpt, source vendor, and a grounded explanation of why the tradecraft is similar.
