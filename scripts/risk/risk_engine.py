"""
ThreatTrace AI - Multi-Dimensional Vulnerability & Operational Risk Engine
Combines CISA KEV active exploitation flags, FIRST EPSS probabilities, and target
asset criticality into an objective Risk Score ($0-100$).

Strict Architectural Constraint:
Per the product data model, Mapping Confidence, Exploitation Likelihood,
Target Impact, and Overall Risk Score are strictly decoupled and stored as separate metrics.
"""

import re
from typing import Dict, Any, List, Optional, Tuple, Set

from scripts.risk.vuln_connector import get_vuln_connector

# CVE extraction pattern
CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Asset/Sector Criticality Multipliers
CRITICALITY_LEVELS = {
    "LOW": {
        "multiplier": 1.0,
        "impact_score": 0.20,
        "label": "Low / Development / Non-Sensitive",
        "description": "Internal test environments, isolated staging instances."
    },
    "MEDIUM": {
        "multiplier": 2.0,
        "impact_score": 0.50,
        "label": "Medium / Corporate Workstations",
        "description": "Standard enterprise workstations, non-critical IT services."
    },
    "HIGH": {
        "multiplier": 3.5,
        "impact_score": 0.80,
        "label": "High / Production Services & Core DBs",
        "description": "Production database clusters, customer portal, Active Directory DC."
    },
    "CRITICAL": {
        "multiplier": 5.0,
        "impact_score": 1.00,
        "label": "Critical / OT / Healthcare / Financial",
        "description": "Critical infrastructure, industrial control systems (ICS/SCADA), hospital care systems."
    }
}


class VulnerabilityRiskEngine:
    """
    Evaluates objective exploitation risk across CVEs extracted from CTI documents.
    """

    def __init__(self):
        self.connector = get_vuln_connector()

    def extract_cves_from_text(self, text: str) -> List[str]:
        """Extract unique normalized CVE IDs from text."""
        if not text:
            return []
        matches = CVE_REGEX.findall(text)
        # Normalize uppercase and deduplicate preserving order
        cves = []
        seen = set()
        for m in matches:
            cve_upper = m.upper()
            if cve_upper not in seen:
                seen.add(cve_upper)
                cves.append(cve_upper)
        return cves

    def assess_report_risk(
        self,
        report_data: Dict[str, Any],
        asset_criticality: str = "HIGH"
    ) -> Dict[str, Any]:
        """
        Compute multi-dimensional risk assessment for a report.
        
        Decoupled Metrics:
        - mapping_confidence: Model extraction certainty (0.0 - 1.0)
        - exploitation_likelihood: Derived from EPSS & KEV status (0.0 - 1.0)
        - asset_impact: Target environment criticality (0.0 - 1.0)
        - composite_risk_score: Combined risk index (0 - 100)
        - risk_level: CRITICAL | HIGH | MEDIUM | LOW | NOMINAL
        """
        criticality_key = (asset_criticality or "HIGH").upper()
        crit_meta = CRITICALITY_LEVELS.get(criticality_key, CRITICALITY_LEVELS["HIGH"])
        impact_factor = crit_meta["impact_score"]

        # Gather CVEs from explicit fields or scan raw text
        cves_found = set()
        report = report_data.get("report", report_data)

        # Check explicit CVE list if already normalized
        if "cves" in report and isinstance(report["cves"], list):
            for c in report["cves"]:
                if isinstance(c, str):
                    cves_found.add(c.upper())
                elif isinstance(c, dict) and "cve_id" in c:
                    cves_found.add(c["cve_id"].upper())

        # Scan report_text or content
        text = report.get("report_text") or report.get("raw_text") or ""
        extracted = self.extract_cves_from_text(text)
        cves_found.update(extracted)

        # Also check evidence snippets in mapped techniques
        for tech in report.get("attack_techniques", []):
            evidence = tech.get("evidence", "")
            if evidence:
                cves_found.update(self.extract_cves_from_text(evidence))

        sorted_cves = sorted(list(cves_found))

        # Lookup risk intelligence for each CVE
        assessed_cves = []
        max_epss = 0.0
        has_kev = False
        has_ransomware = False

        for cve in sorted_cves:
            ctx = self.connector.get_cve_context(cve)
            epss_val = ctx["epss_score"]
            is_kev_val = ctx["is_kev"]
            is_rw = ctx["ransomware_use"]

            max_epss = max(max_epss, epss_val)
            if is_kev_val:
                has_kev = True
            if is_rw:
                has_ransomware = True

            # Calculate single CVE exploitation likelihood
            # Base EPSS + 0.30 boost if actively weaponized in CISA KEV + 0.15 boost if ransomware
            base_likelihood = epss_val
            if is_kev_val:
                base_likelihood = min(1.0, base_likelihood + 0.25)
            if is_rw:
                base_likelihood = min(1.0, base_likelihood + 0.15)

            cve_risk_score = round((base_likelihood * 0.65 + impact_factor * 0.35) * 100, 1)

            cve_level = (
                "CRITICAL" if cve_risk_score >= 80 or (is_kev_val and impact_factor >= 0.8)
                else "HIGH" if cve_risk_score >= 60 or is_kev_val
                else "MEDIUM" if cve_risk_score >= 35
                else "LOW"
            )

            assessed_cves.append({
                **ctx,
                "cve_likelihood": round(base_likelihood, 4),
                "cve_risk_score": cve_risk_score,
                "cve_risk_level": cve_level
            })

        # Calculate Overall Report Risk
        if not assessed_cves:
            # Nominal risk when no known CVEs are cited
            avg_tech_conf = 0.85
            techs = report.get("attack_techniques", [])
            if techs:
                avg_tech_conf = sum(float(t.get("confidence", 0.85)) for t in techs) / len(techs)

            return {
                "cve_count": 0,
                "cves": [],
                "has_kev_vulnerabilities": False,
                "has_ransomware_exploits": False,
                "max_epss_score": 0.0,
                "mapping_confidence": round(avg_tech_conf, 4),
                "exploitation_likelihood": 0.10,
                "asset_criticality": criticality_key,
                "asset_impact_score": impact_factor,
                "composite_risk_score": round(15.0 * impact_factor, 1),
                "risk_level": "NOMINAL",
                "risk_badge_color": "#059669",  # Green
                "summary": "No specific CVE identifiers detected in report; baseline operational exposure.",
                "triage_priority": "LOW_PRIORITY"
            }

        # Overall likelihood is driven by the highest-risk weaponized CVE
        overall_likelihood = max_epss
        if has_kev:
            overall_likelihood = min(1.0, overall_likelihood + 0.25)
        if has_ransomware:
            overall_likelihood = min(1.0, overall_likelihood + 0.15)
        overall_likelihood = round(min(1.0, max(0.05, overall_likelihood)), 4)

        # Composite Risk Formula: 60% Exploitation Likelihood + 40% Target Asset Impact
        composite_risk = round((overall_likelihood * 0.60 + impact_factor * 0.40) * 100, 1)

        # Determine categorical level
        if composite_risk >= 80 or (has_kev and impact_factor >= 0.8):
            risk_level = "CRITICAL"
            badge_color = "#dc2626"  # Red
            priority = "URGENT_MITIGATION_REQUIRED"
        elif composite_risk >= 60 or has_kev:
            risk_level = "HIGH"
            badge_color = "#ea580c"  # Orange
            priority = "EXPEDITED_PATCHING"
        elif composite_risk >= 35:
            risk_level = "MEDIUM"
            badge_color = "#d97706"  # Amber
            priority = "ROUTINE_SECURITY_REVIEW"
        else:
            risk_level = "LOW"
            badge_color = "#059669"  # Emerald Green
            priority = "INFORMATIONAL"

        # Calculate average technique mapping confidence for decoupling comparison
        techs = report.get("attack_techniques", [])
        avg_tech_conf = 0.85
        if techs:
            avg_tech_conf = sum(float(t.get("confidence", 0.85)) for t in techs) / len(techs)

        summary_text = (
            f"Detected {len(assessed_cves)} CVEs ({'including CISA KEV actively exploited' if has_kev else 'unlisted in KEV'}). "
            f"Exploitation likelihood is {round(overall_likelihood * 100)}% (Peak EPSS: {round(max_epss * 100, 1)}%) "
            f"under {crit_meta['label']} asset posture."
        )

        return {
            "cve_count": len(assessed_cves),
            "cves": assessed_cves,
            "has_kev_vulnerabilities": has_kev,
            "has_ransomware_exploits": has_ransomware,
            "max_epss_score": round(max_epss, 4),
            "mapping_confidence": round(avg_tech_conf, 4),
            "exploitation_likelihood": overall_likelihood,
            "asset_criticality": criticality_key,
            "asset_impact_score": impact_factor,
            "composite_risk_score": composite_risk,
            "risk_level": risk_level,
            "risk_badge_color": badge_color,
            "summary": summary_text,
            "triage_priority": priority
        }


# Global Singleton Accessor
_RISK_ENGINE_INSTANCE: Optional[VulnerabilityRiskEngine] = None

def get_risk_engine() -> VulnerabilityRiskEngine:
    global _RISK_ENGINE_INSTANCE
    if _RISK_ENGINE_INSTANCE is None:
        _RISK_ENGINE_INSTANCE = VulnerabilityRiskEngine()
    return _RISK_ENGINE_INSTANCE
