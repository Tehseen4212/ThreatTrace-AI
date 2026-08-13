# Week 1 Dataset Summary

## 1. Purpose

This document summarizes the Week 1 dataset availability review for ThreatTrace AI. The review covers MITRE ATT&CK structured data, the initial CTI source registry, available public threat reporting, the initial threat-actor shortlist, dataset limitations, and recommended next steps.

## 2. Dataset Availability Findings

The MITRE ATT&CK Enterprise STIX dataset was processed locally using the project preprocessing pipeline.

The Week 1 MITRE dataset contains:

| Dataset component | Count |
|---|---:|
| Active threat groups | 176 |
| Techniques | 697 |
| Software objects | 825 |
| Actor-technique relationship rows | 4,628 |
| Actor-software relationship rows | 1,149 |

Actor-level availability was evaluated using unique technique and software relationships.

### Actor data sufficiency

| Sufficiency tier | Actors |
|---|---:|
| High Data | 42 |
| Sufficient Data | 22 |
| Low Data | 93 |
| Insufficient Data | 19 |
| **Total** | **176** |

The actor analysis identified 64 qualified candidates and produced 8 automated recommendations based on technique/software availability.

The automated composite score is a **data-availability measure only**. It does not represent actor importance, severity, capability, or real-world threat level.

## 3. Initial Threat Actor Shortlist

Seven actors were selected for the initial Week 1 candidate set using:

1. MITRE ATT&CK structured-data availability;
2. public threat-report availability;
3. coverage of targeting, malware/software and attack behaviour;
4. suitability for NLP-based threat-information extraction; and
5. suitability for later MITRE ATT&CK mapping.

| Actor | MITRE techniques | MITRE software | Total relationships | Data tier | Selection reason |
|---|---:|---:|---:|---|---|
| APT28 | 93 | 29 | 122 | High Data | Strong MITRE coverage and multiple public reports covering targeting, phishing, malware and attack behaviour. |
| APT29 | 66 | 49 | 115 | High Data | Strong software and technique coverage with reporting on phishing, supply-chain compromise, credential abuse, C2 and other behaviours. |
| Lazarus Group | 93 | 26 | 119 | High Data | Strong structured coverage and public reporting on malware, targeting, campaigns, cryptocurrency activity and attack techniques. |
| APT41 | 82 | 32 | 114 | High Data | Strong MITRE coverage and detailed reporting on espionage/cybercrime activity, malware, exploitation, persistence, C2 and data exfiltration. |
| FIN7 | 67 | 19 | 86 | High Data | Strong structured coverage and detailed reporting on phishing, execution, persistence, malware, post-exploitation and targeting. |
| Kimsuky | 130 | 19 | 149 | High Data | Highest structured MITRE relationship coverage in the analyzed dataset, supported by authoritative reporting on targeting, spearphishing, credential harvesting and intelligence collection. |
| Mustang Panda | 85 | 23 | 108 | High Data | Strong MITRE coverage and public reporting describing campaigns, targeting, malware and attack behaviour. |

## 4. Public Threat Report Review

### APT28

Two verified reports are registered in the initial source registry:

- *APT28: At the Center of the Storm* — FireEye/Mandiant.
- *En Route with Sednit - Part 1: Approaching the Target* — ESET.

The reports provide evidence concerning APT28 targeting, phishing, malware, attack methods and activity. They provide suitable material for threat-information extraction and later ATT&CK mapping.

**Assessment:** Strong public-report coverage.

### APT29

Two verified reports are registered:

- *HAMMERTOSS: Stealthy Tactics Define a Russian Cyber Threat Group* — FireEye/Mandiant.
- *Assembling the Russian Nesting Doll: UNC2452 Merged into APT29* — Mandiant.

The reports cover malware, command-and-control behaviour, phishing, credential abuse, supply-chain compromise, cloud activity, OPSEC and other attack behaviours.

**Assessment:** Strong public-report coverage.

### Lazarus Group

Two verified reports are registered:

- *AppleJeus: Analysis of North Korea's Cryptocurrency Malware* — FBI/CISA/Treasury.
- *APT Activity Report Q4 2022 - Q1 2023* — ESET.

The reports provide evidence on malware, targeting, campaigns, cryptocurrency-related activity, social engineering, attack behaviour and indicators.

**Assessment:** Strong public-report coverage.

### APT41

Two verified reports are registered:

- *APT41: A Dual Espionage and Cyber Crime Operation* — Mandiant.
- *APT41 Has Arisen From the DUST* — Mandiant.

The reports cover espionage and cybercrime activity, targeting, malware, exploitation, persistence, command-and-control and data exfiltration.

**Assessment:** Strong public-report coverage.

### FIN7

Two verified reports are registered:

- *FIN7 Evolution and the Phishing LNK* — Mandiant.
- *Behind the CARBANAK Backdoor* — Mandiant.

The reports cover phishing, execution, persistence, malware, post-exploitation, command-and-control and targeting. The CARBANAK reporting also demonstrates the need for careful attribution when linking activity to threat actors.

**Assessment:** Strong public-report coverage with attribution caveats.

### Kimsuky

The initial source registry did not yet contain a dedicated Kimsuky report. During Week 1 review, authoritative public reporting was identified.

A joint CISA/FBI/Cyber National Mission Force advisory, *North Korean Advanced Persistent Threat Focus: Kimsuky*, documents Kimsuky tactics, techniques and procedures, targeting and intelligence-collection activity. The advisory specifically describes social engineering, spearphishing, watering-hole attacks, targeting of individuals and organizations, and information-exfiltration behaviour.

Additional ESET APT reporting also documents Kimsuky activity, including abuse of Microsoft Management Console files and cloud services.

**Assessment:** Strong public evidence identified; source-registry enrichment is required before downstream ingestion.

### Mustang Panda

The initial source registry did not yet contain a dedicated Mustang Panda report. During Week 1 review, authoritative ESET reporting was identified.

ESET's *APT Activity Report Q4 2022–Q1 2023* includes Mustang Panda activity and describes the group's use of new backdoors. ESET's detailed research on the Hodur campaign provides evidence concerning targeting, victims, sectors, geographic scope, malware and TTP-based attribution.

A later ESET update revised the attribution of MQsTTang activity from Mustang Panda to CeranaKeeper. This demonstrates that threat-actor attribution can change as new evidence becomes available.

**Assessment:** Strong public evidence identified; source-registry enrichment and attribution validation are required before downstream ingestion.

## 5. Initial CTI Source Registry Review

The initial source registry is maintained in:

`data/sources.csv`

The registry currently includes:

- MITRE ATT&CK Enterprise — verified and available; primary structured CTI source.
- CISA Known Exploited Vulnerabilities — verified and available; vulnerability enrichment.
- AlienVault OTX — verified and available; IOC enrichment.
- Public Threat Reports / APTNotes — planned; campaign, malware, target and behaviour evidence.
- MalwareBazaar — optional; malware metadata and hash enrichment.

The registry currently contains 10 registered threat reports covering five actors:

- APT28 — 2 reports
- APT29 — 2 reports
- Lazarus Group — 2 reports
- APT41 — 2 reports
- FIN7 — 2 reports

Additional authoritative public sources were identified for Kimsuky and Mustang Panda during the Week 1 review. These should be added to the source registry during the next enrichment step.

## 6. Dataset Limitations

### Uneven MITRE actor coverage

MITRE coverage is not uniform across all 176 actors. 93 actors are classified as Low Data and 19 as Insufficient Data. Therefore, equally detailed analysis may not be possible for every actor.

### Uneven public-report coverage

The initial registry contains detailed reports for five shortlisted actors. Kimsuky and Mustang Panda have suitable public evidence identified during review, but those sources have not yet been registered in `data/sources.csv`.

### Actor ranking limitation

The automated composite score is calculated from unique technique and software relationships. It measures structured-data availability and should not be interpreted as a measure of actor importance, severity or capability.

### Actor aliases and normalization

Different CTI sources may use different names or aliases for the same actor. Actor-name normalization and alias resolution will therefore be required before combining information across sources.

### Attribution uncertainty

Threat-actor attribution can change as new evidence becomes available. The Mustang Panda/CeranaKeeper distinction demonstrates the need to preserve source provenance and attribution confidence during later processing.

### Raw dataset reproducibility

The raw MITRE Enterprise STIX dataset is stored locally under `data/raw/mitre/` and excluded from Git tracking because of its size. Reproducing the preprocessing pipeline therefore requires obtaining the corresponding raw MITRE dataset separately.

### Source registry maturity

The initial registry is still under development. Some sources are marked Planned or Optional, and additional validation and normalization of source metadata will be required before full downstream ingestion.

## 7. Recommended Next Steps

1. Add the verified Kimsuky and Mustang Panda public sources to `data/sources.csv`.
2. Preserve the seven-actor shortlist as the initial Week 1 candidate set.
3. Validate actor names, aliases and identifiers across MITRE and public reports.
4. Preserve source provenance and attribution confidence during normalization.
5. Continue public-report collection and normalization.
6. Begin structured threat-information extraction from the selected reports.
7. Map extracted behaviours to MITRE ATT&CK techniques and validate the mappings.
8. Reassess actor coverage after enrichment before expanding the dataset.