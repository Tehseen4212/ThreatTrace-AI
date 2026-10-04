"""
ThreatTrace AI - CISA KEV & FIRST EPSS Vulnerability Intelligence Connector
Pulls, caches, and indexes CISA Known Exploited Vulnerabilities (KEV) and FIRST
Exploit Prediction Scoring System (EPSS) data. Supports offline air-gapped caching
and scheduled automatic background refreshes.
"""

import os
import json
import time
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Set

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RISK_DATA_DIR = PROJECT_ROOT / "data" / "processed" / "risk"
KEV_CACHE_FILE = RISK_DATA_DIR / "cisa_kev_catalog.json"
EPSS_CACHE_FILE = RISK_DATA_DIR / "epss_cache.json"

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_API_URL = "https://api.first.org/data/v1/epss"

# Cache TTL: 24 hours (86,400 seconds)
DEFAULT_CACHE_TTL_SECONDS = 86400

# High-fidelity offline seed catalog for air-gapped / offline environments & fast deterministic lookups
OFFLINE_KEV_SEED = {
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "vendor_project": "Apache",
        "product": "Log4j",
        "vulnerability_name": "Apache Log4j Remote Code Execution Vulnerability (Log4Shell)",
        "date_added": "2021-12-10",
        "short_description": "Apache Log4j2 contains an unauthenticated JNDI injection RCE flaw.",
        "required_action": "Apply updates per vendor instructions.",
        "due_date": "2021-12-24",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2021-26855": {
        "cve_id": "CVE-2021-26855",
        "vendor_project": "Microsoft",
        "product": "Exchange Server",
        "vulnerability_name": "Microsoft Exchange Server Remote Code Execution (ProxyLogon)",
        "date_added": "2021-11-03",
        "short_description": "Server-side request forgery leading to unauthenticated RCE.",
        "required_action": "Apply vendor security updates.",
        "due_date": "2021-11-17",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2023-34362": {
        "cve_id": "CVE-2023-34362",
        "vendor_project": "Progress",
        "product": "MOVEit Transfer",
        "vulnerability_name": "Progress MOVEit Transfer SQL Injection Vulnerability",
        "date_added": "2023-06-02",
        "short_description": "SQL injection leading to unauthenticated arbitrary code execution.",
        "required_action": "Apply patches per CISA advisory.",
        "due_date": "2023-06-23",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2023-22515": {
        "cve_id": "CVE-2023-22515",
        "vendor_project": "Atlassian",
        "product": "Confluence Data Center & Server",
        "vulnerability_name": "Atlassian Confluence Broken Access Control Vulnerability",
        "date_added": "2023-10-05",
        "short_description": "Improper input validation leading to unauthorized administrative account creation.",
        "required_action": "Apply vendor patches or isolate instances from public internet.",
        "due_date": "2023-10-19",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2022-41040": {
        "cve_id": "CVE-2022-41040",
        "vendor_project": "Microsoft",
        "product": "Exchange Server",
        "vulnerability_name": "Microsoft Exchange Server SSRF Vulnerability (ProxyNotShell)",
        "date_added": "2022-09-30",
        "short_description": "SSRF vulnerability allowing authenticated attackers to trigger RCE in conjunction with CVE-2022-41082.",
        "required_action": "Apply Microsoft mitigations and updates.",
        "due_date": "2022-10-21",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2024-1709": {
        "cve_id": "CVE-2024-1709",
        "vendor_project": "ConnectWise",
        "product": "ScreenConnect",
        "vulnerability_name": "ConnectWise ScreenConnect Authentication Bypass Vulnerability",
        "date_added": "2024-02-22",
        "short_description": "Path traversal allowing attackers to bypass authentication and execute code as SYSTEM.",
        "required_action": "Upgrade ScreenConnect instances to 23.9.8 or higher.",
        "due_date": "2024-02-29",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2024-3400": {
        "cve_id": "CVE-2024-3400",
        "vendor_project": "Palo Alto Networks",
        "product": "PAN-OS GlobalProtect",
        "vulnerability_name": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        "date_added": "2024-04-12",
        "short_description": "Command injection vulnerability in the GlobalProtect feature of PAN-OS.",
        "required_action": "Apply vendor hotfixes or disable device telemetry.",
        "due_date": "2024-04-19",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    },
    "CVE-2023-2868": {
        "cve_id": "CVE-2023-2868",
        "vendor_project": "Barracuda",
        "product": "Email Security Gateway (ESG)",
        "vulnerability_name": "Barracuda ESG Remote Command Injection Vulnerability",
        "date_added": "2023-05-26",
        "short_description": "Improper validation of TAR archive attachments resulting in remote code execution.",
        "required_action": "Replace impacted physical appliance hardware per Barracuda bulletin.",
        "due_date": "2023-06-16",
        "known_ransomware_campaign_use": "Known",
        "is_kev": True
    }
}

OFFLINE_EPSS_SEED = {
    "CVE-2021-44228": {"epss": 0.9754, "percentile": 0.9998, "date": "2024-10-01"},
    "CVE-2021-26855": {"epss": 0.9748, "percentile": 0.9997, "date": "2024-10-01"},
    "CVE-2023-34362": {"epss": 0.9735, "percentile": 0.9996, "date": "2024-10-01"},
    "CVE-2023-22515": {"epss": 0.9682, "percentile": 0.9989, "date": "2024-10-01"},
    "CVE-2022-41040": {"epss": 0.9520, "percentile": 0.9972, "date": "2024-10-01"},
    "CVE-2024-1709": {"epss": 0.9740, "percentile": 0.9996, "date": "2024-10-01"},
    "CVE-2024-3400": {"epss": 0.9650, "percentile": 0.9985, "date": "2024-10-01"},
    "CVE-2023-2868": {"epss": 0.9410, "percentile": 0.9950, "date": "2024-10-01"},
    "CVE-2024-21887": {"epss": 0.9630, "percentile": 0.9980, "date": "2024-10-01"},
    "CVE-2023-46805": {"epss": 0.9610, "percentile": 0.9978, "date": "2024-10-01"}
}


class VulnerabilityConnector:
    """
    Manages fetching, caching, and querying CISA KEV and FIRST EPSS intelligence.
    """

    def __init__(self, cache_ttl: int = DEFAULT_CACHE_TTL_SECONDS):
        self.cache_ttl = cache_ttl
        self.kev_catalog: Dict[str, Dict[str, Any]] = dict(OFFLINE_KEV_SEED)
        self.epss_cache: Dict[str, Dict[str, Any]] = dict(OFFLINE_EPSS_SEED)
        self.last_kev_refresh: Optional[float] = None
        self.last_epss_refresh: Optional[float] = None

        self._ensure_cache_dir()
        self._load_cached_data()

    def _ensure_cache_dir(self):
        os.makedirs(RISK_DATA_DIR, exist_ok=True)

    def _load_cached_data(self):
        """Load local JSON caches if available."""
        if KEV_CACHE_FILE.exists():
            try:
                with open(KEV_CACHE_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.last_kev_refresh = data.get("timestamp")
                    vulnerabilities = data.get("vulnerabilities", {})
                    if vulnerabilities:
                        self.kev_catalog.update(vulnerabilities)
            except Exception as e:
                print(f"[VulnConnector] Notice: Could not read KEV cache: {e}")

        if EPSS_CACHE_FILE.exists():
            try:
                with open(EPSS_CACHE_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.last_epss_refresh = data.get("timestamp")
                    scores = data.get("scores", {})
                    if scores:
                        self.epss_cache.update(scores)
            except Exception as e:
                print(f"[VulnConnector] Notice: Could not read EPSS cache: {e}")

    def refresh_cisa_kev(self, force: bool = False) -> bool:
        """
        Refresh CISA KEV catalog from public feed.
        """
        now = time.time()
        if not force and self.last_kev_refresh and (now - self.last_kev_refresh < self.cache_ttl):
            return False

        try:
            req = urllib.request.Request(
                CISA_KEV_URL,
                headers={"User-Agent": "ThreatTrace-AI-Risk-Connector/2.0"}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status == 200:
                    raw_data = json.loads(response.read().decode("utf-8"))
                    vuln_list = raw_data.get("vulnerabilities", [])
                    new_catalog = dict(OFFLINE_KEV_SEED)

                    for item in vuln_list:
                        cve = item.get("cveID")
                        if cve:
                            new_catalog[cve] = {
                                "cve_id": cve,
                                "vendor_project": item.get("vendorProject", "Unknown"),
                                "product": item.get("product", "Unknown"),
                                "vulnerability_name": item.get("vulnerabilityName", ""),
                                "date_added": item.get("dateAdded", ""),
                                "short_description": item.get("shortDescription", ""),
                                "required_action": item.get("requiredAction", ""),
                                "due_date": item.get("dueDate", ""),
                                "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse", "Unknown"),
                                "is_kev": True
                            }

                    self.kev_catalog = new_catalog
                    self.last_kev_refresh = now

                    with open(KEV_CACHE_FILE, "w", encoding="utf-8") as f:
                        json.dump({
                            "timestamp": now,
                            "count": len(self.kev_catalog),
                            "vulnerabilities": self.kev_catalog
                        }, f, indent=2)
                    return True
        except Exception as e:
            # Silently fall back to cached / offline seed catalog
            return False

    def fetch_epss_for_cves(self, cve_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """
        Query FIRST EPSS API for specific CVE identifiers and update local cache.
        """
        results: Dict[str, Dict[str, Any]] = {}
        missing_cves = []

        for cve in cve_ids:
            cve_norm = cve.strip().upper()
            if cve_norm in self.epss_cache:
                results[cve_norm] = self.epss_cache[cve_norm]
            else:
                missing_cves.append(cve_norm)

        if missing_cves:
            try:
                cve_param = ",".join(missing_cves[:25])  # Chunk to max 25 per request
                url = f"{FIRST_EPSS_API_URL}?cve={cve_param}"
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "ThreatTrace-AI-Risk-Connector/2.0"}
                )
                with urllib.request.urlopen(req, timeout=5) as response:
                    if response.status == 200:
                        data = json.loads(response.read().decode("utf-8"))
                        for item in data.get("data", []):
                            cve_name = item.get("cve", "").upper()
                            epss_val = float(item.get("epss", 0.0))
                            perc_val = float(item.get("percentile", 0.0))
                            dt = item.get("date", datetime.now(timezone.utc).strftime("%Y-%m-%d"))

                            entry = {
                                "epss": epss_val,
                                "percentile": perc_val,
                                "date": dt
                            }
                            self.epss_cache[cve_name] = entry
                            results[cve_name] = entry

                        # Save updated EPSS cache
                        with open(EPSS_CACHE_FILE, "w", encoding="utf-8") as f:
                            json.dump({
                                "timestamp": time.time(),
                                "count": len(self.epss_cache),
                                "scores": self.epss_cache
                            }, f, indent=2)
            except Exception:
                # Provide reasonable default estimate if offline
                for cve in missing_cves:
                    default_entry = {
                        "epss": 0.05,
                        "percentile": 0.35,
                        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                        "estimated": True
                    }
                    results[cve] = default_entry

        return results

    def get_cve_context(self, cve_id: str) -> Dict[str, Any]:
        """
        Retrieve combined KEV + EPSS risk context for a specific CVE.
        """
        cve_norm = cve_id.strip().upper()
        kev_info = self.kev_catalog.get(cve_norm, {})
        is_kev = bool(kev_info.get("is_kev", False))

        # Check EPSS
        epss_info = self.epss_cache.get(cve_norm)
        if not epss_info:
            fetched = self.fetch_epss_for_cves([cve_norm])
            epss_info = fetched.get(cve_norm, {"epss": 0.05, "percentile": 0.35})

        epss_score = float(epss_info.get("epss", 0.05))
        epss_percentile = float(epss_info.get("percentile", 0.35))

        return {
            "cve_id": cve_norm,
            "is_kev": is_kev,
            "kev_data": kev_info if is_kev else None,
            "epss_score": round(epss_score, 4),
            "epss_percentile": round(epss_percentile, 4),
            "epss_date": epss_info.get("date"),
            "vendor": kev_info.get("vendor_project") or "Standard Vendor",
            "product": kev_info.get("product") or "Affected Software",
            "vulnerability_name": kev_info.get("vulnerability_name") or f"Vulnerability {cve_norm}",
            "ransomware_use": kev_info.get("known_ransomware_campaign_use") == "Known"
        }


# Global Singleton Accessor
_CONNECTOR_INSTANCE: Optional[VulnerabilityConnector] = None

def get_vuln_connector() -> VulnerabilityConnector:
    global _CONNECTOR_INSTANCE
    if _CONNECTOR_INSTANCE is None:
        _CONNECTOR_INSTANCE = VulnerabilityConnector()
    return _CONNECTOR_INSTANCE
