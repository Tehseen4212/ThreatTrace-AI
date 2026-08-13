# Issue #7: CISA KEV and AlienVault OTX Source Verification

## 1. CISA Known Exploited Vulnerabilities (KEV)

### Source
- Organization: Cybersecurity and Infrastructure Security Agency (CISA)
- Source name: Known Exploited Vulnerabilities (KEV) Catalog
- Official URL: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Source type: Structured Vulnerability Data
- Availability: Publicly available
- Formats: CSV, JSON, JSON Schema

### Useful fields
The CISA KEV catalog provides useful vulnerability-enrichment fields including:

- CVE ID
- Vendor / Project
- Product
- Vulnerability Name
- Vulnerability Description
- CWE
- Known Ransomware Campaign Use
- Date Added
- Due Date
- Required Action
- Notes

These fields can support vulnerability identification, risk context,
prioritization, remediation tracking, and future threat-intelligence
enrichment.

### Access requirements and limitations
- The KEV catalog is publicly available for browsing and download.
- No API key is required for the public catalog data.
- Catalog contents can change as CISA adds or updates vulnerabilities.
- The KEV catalog focuses on vulnerabilities known to have been exploited
  in the wild and should not be treated as a complete vulnerability database.

## 2. AlienVault Open Threat Exchange (OTX)

### Source
- Organization: AlienVault
- Source name: AlienVault Open Threat Exchange (OTX)
- Official URL: https://otx.alienvault.com/
- Source type: CTI Feed
- Availability: Public threat-intelligence platform
- Access: Web interface and API

### Useful information
OTX can provide threat-intelligence information such as:

- Threat pulses
- Indicators of Compromise (IOCs)
- IP addresses
- Domains
- URLs
- File hashes
- Malware-related indicators
- Pulse metadata and related threat information

These data can support future IOC enrichment, threat-pulse analysis,
campaign investigation, and correlation with other CTI sources.

### Access requirements and limitations
- Public OTX content is available through the OTX platform.
- API-based integration requires an OTX API key.
- OTX data is community-contributed and may vary in quality,
  completeness, and reliability.
- IOC data should be validated and correlated with other trusted sources
  before being used for high-confidence conclusions.
- API usage and available data may be subject to OTX service policies
  and limits.

## 3. Verification Result

| Source | Availability | Format / Access | Useful for Integration | Status |
|---|---|---|---|---|
| CISA KEV | Public | CSV, JSON, JSON Schema | CVE and vulnerability enrichment | Verified |
| AlienVault OTX | Public | Web / API | Pulses and IOC enrichment | Verified |

## 4. Integration Notes

CISA KEV is suitable for vulnerability-focused enrichment, especially
for identifying vulnerabilities that have known exploitation activity.

AlienVault OTX is suitable for IOC and threat-pulse enrichment.

For future ThreatTrace AI integration, both sources should be treated as
complementary sources rather than replacements for the project's primary
CTI datasets.