# CISA KEV and AlienVault OTX Source Verification

## 1. Purpose

This document verifies the CISA Known Exploited Vulnerabilities (KEV) catalog and AlienVault Open Threat Exchange (OTX) as potential future threat-intelligence data sources for ThreatTrace AI.

The goal is to identify available data formats, useful fields, access requirements, and limitations before implementation.

---

## 2. CISA Known Exploited Vulnerabilities (KEV)

### 2.1 Source

Provider: Cybersecurity and Infrastructure Security Agency (CISA)

Official source:
https://www.cisa.gov/known-exploited-vulnerabilities-catalog

CISA KEV is a continuously maintained catalog of vulnerabilities that are known to have been exploited by threat actors.

### 2.2 Available data format

The KEV catalog is available in structured machine-readable formats, including CSV and JSON feeds.

This makes the source suitable for future automated ingestion into ThreatTrace AI.

### 2.3 Useful fields

The following fields are useful for future integration:

| Field | Purpose |
|---|---|
| cveID | Unique CVE identifier |
| vendorProject | Affected vendor or project |
| product | Affected product |
| vulnerabilityName | Name/type of vulnerability |
| dateAdded | Date the vulnerability was added to KEV |
| shortDescription | Description of the vulnerability |
| requiredAction | Recommended remediation action |
| dueDate | CISA remediation deadline |
| knownRansomwareCampaignUse | Indicates known ransomware campaign use |

The CVE ID can be used as the primary correlation key with other vulnerability and threat-intelligence datasets.

### 2.4 Access requirements

The public KEV catalog can be accessed without an API key.

Future ingestion can use the published CSV or JSON feed and periodically refresh the local dataset.

### 2.5 Limitations

- KEV is specifically focused on vulnerabilities known to be exploited.
- It should not be treated as a complete replacement for a general vulnerability database.
- KEV information should be refreshed periodically because the catalog is continuously updated.
- Vendor/product information may require normalization before correlation with other datasets.

### 2.6 Future integration value

CISA KEV can be used by ThreatTrace AI to:

- Identify vulnerabilities with confirmed exploitation.
- Prioritize vulnerabilities during threat analysis.
- Correlate CVEs with threat actors and techniques.
- Enrich vulnerability-related threat intelligence.
- Support future vulnerability-risk scoring.

---

## 3. AlienVault Open Threat Exchange (OTX)

### 3.1 Source

Provider: AlienVault

Official source:
https://otx.alienvault.com/

OTX is a public threat-intelligence platform containing community-contributed threat information.

### 3.2 Public threat-intelligence availability

OTX provides threat-intelligence information through public pulses and indicator-related data.

Pulses provide threat context and can contain multiple indicators of compromise (IOCs).

### 3.3 Useful OTX information

The following information is useful for future ThreatTrace AI integration:

| Information | Purpose |
|---|---|
| Pulse ID | Unique identifier for a threat pulse |
| Pulse name | Human-readable threat description |
| Pulse description | Threat context |
| Adversary | Associated threat actor/adversary when available |
| TLP | Traffic Light Protocol classification |
| IP addresses | Network IOC enrichment |
| Domains | Domain IOC enrichment |
| Hostnames | Host/subdomain IOC enrichment |
| URLs/URIs | Malicious or suspicious resource enrichment |
| File hashes | Malware/file IOC enrichment |
| CVEs | Vulnerability correlation |
| Other IOC types | Additional threat-intelligence enrichment |

### 3.4 Access requirements

OTX can be accessed through its public web platform.

For automated API integration, an OTX account and API key are required for authenticated API access.

The API key must be stored securely and should not be committed to the Git repository.

ThreatTrace AI already has an `OTX_API_KEY` placeholder in `.env.example`, so the actual key should be supplied through environment configuration when integration is implemented.

### 3.5 Limitations

- OTX contains community-contributed intelligence.
- Pulse quality and coverage may vary between contributors.
- Different pulses may contain overlapping or duplicated indicators.
- IOC data may require normalization and deduplication.
- Authenticated API access requires an OTX API key.
- API rate limits or service availability should be considered during future automated ingestion.

### 3.6 Future integration value

OTX can be used by ThreatTrace AI to:

- Enrich threat actors with external intelligence.
- Correlate IP addresses, domains, URLs and file hashes.
- Retrieve threat pulses related to indicators.
- Correlate CVEs with threat activity.
- Add external threat context to future actor and IOC analysis.

---

## 4. Source Comparison

| Source | Primary Data | Access | Main Future Use |
|---|---|---|---|
| CISA KEV | Known exploited vulnerabilities | Public CSV/JSON | Vulnerability exploitation prioritization |
| AlienVault OTX | Pulses and IOCs | Public platform + authenticated API | Threat and IOC enrichment |

---

## 5. Verification Result

Both sources are suitable candidates for future ThreatTrace AI integration.

### CISA KEV

Verified as a structured vulnerability-intelligence source containing CVE identifiers, affected vendors/products, vulnerability descriptions, remediation information, dates, and exploitation-related information.

### AlienVault OTX

Verified as a threat-intelligence source providing pulses and IOC information including IP addresses, domains, URLs, file hashes and CVE-related information.

Neither source needs to be fully integrated during this verification task. The purpose of this task is source verification and registry documentation for future implementation.

---

## 6. Recommended Future Integration

1. Add a CISA KEV ingestion step using the public structured feed.
2. Store normalized CVE records locally.
3. Add OTX API integration using `OTX_API_KEY`.
4. Normalize OTX indicators into a common IOC representation.
5. Deduplicate indicators from multiple pulses.
6. Correlate CISA CVEs and OTX intelligence with the existing MITRE ATT&CK data.
7. Keep API credentials outside the repository.