"""
ThreatTrace AI - Sigma Detection Rule Generator
Generates valid Sigma detection rule templates (YAML) for mapped ATT&CK techniques with
high-fidelity log detection skeletons, log sources, ATT&CK tags, and explanatory notices.
"""

import uuid
import yaml
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from .mitre_stix_db import get_technique_stix_metadata

# Curated detection templates for major log-detectable ATT&CK techniques
CURATED_SIGMA_TEMPLATES = {
    "T1059.001": {
        "title": "Suspicious PowerShell Command Line Execution",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_img": {
                "Image|endswith": ["\\powershell.exe", "\\pwsh.exe"]
            },
            "selection_cli": {
                "CommandLine|contains": [
                    "-enc",
                    "-EncodedCommand",
                    "DownloadString",
                    "DownloadFile",
                    "Invoke-WebRequest",
                    "IEX",
                    "Invoke-Expression",
                    "-ExecutionPolicy Bypass",
                    "-WindowStyle Hidden",
                    "-NoProfile -NonInteractive"
                ]
            },
            "condition": "selection_img and selection_cli"
        },
        "falsepositives": [
            "Legitimate enterprise administrative automation scripts",
            "Software deployment tools (e.g., SCCM, Chocolatey, Intune)"
        ]
    },
    "T1059.003": {
        "title": "Suspicious Windows Command Shell Invocation",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_img": {
                "Image|endswith": "\\cmd.exe"
            },
            "selection_cli": {
                "CommandLine|contains": [
                    "/c powershell",
                    "/c certutil",
                    "/c bitsadmin",
                    "/c vssadmin",
                    "/c whoami",
                    "/c net user",
                    "/c net group",
                    "/c ping -n 1 127.0.0.1",
                    "& whoami &",
                    "&& echo "
                ]
            },
            "condition": "selection_img and selection_cli"
        },
        "falsepositives": [
            "Legacy administrative batch scripts",
            "Third-party software installer wrappers"
        ]
    },
    "T1021.001": {
        "title": "Remote Desktop Protocol (RDP) Lateral Execution",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_mstsc": {
                "Image|endswith": "\\mstsc.exe",
                "CommandLine|contains": ["/v:", "/admin"]
            },
            "selection_rdpclip": {
                "Image|endswith": "\\rdpclip.exe"
            },
            "condition": "selection_mstsc or selection_rdpclip"
        },
        "falsepositives": [
            "Authorized system administrator remote management sessions"
        ]
    },
    "T1003.001": {
        "title": "LSASS Memory Dumping via Comsvcs / Procdump",
        "level": "critical",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_comsvcs": {
                "Image|endswith": "\\rundll32.exe",
                "CommandLine|contains|all": ["comsvcs.dll", "MiniDump"]
            },
            "selection_procdump": {
                "CommandLine|contains|all": ["procdump", "lsass"]
            },
            "selection_sqldumper": {
                "Image|endswith": "\\sqldumper.exe",
                "CommandLine|contains": ["0x01100", "0x01200"]
            },
            "condition": "selection_comsvcs or selection_procdump or selection_sqldumper"
        },
        "falsepositives": [
            "Rare crash reporting or diagnostic tooling under testing"
        ]
    },
    "T1003": {
        "title": "OS Credential Dumping Utilities Invocation",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_tools": {
                "Image|endswith": [
                    "\\mimikatz.exe",
                    "\\secretsdump.exe",
                    "\\gsecdump.exe",
                    "\\pwdump.exe"
                ]
            },
            "selection_reg_dump": {
                "Image|endswith": "\\reg.exe",
                "CommandLine|contains|all": ["save", "hklm\\sam", "hklm\\system"]
            },
            "condition": "selection_tools or selection_reg_dump"
        },
        "falsepositives": [
            "Authorized penetration testing or red team operations"
        ]
    },
    "T1053.005": {
        "title": "Suspicious Scheduled Task Creation via Schtasks",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_schtasks": {
                "Image|endswith": "\\schtasks.exe",
                "CommandLine|contains": ["/create", "/change", "/run"]
            },
            "selection_susp_paths": {
                "CommandLine|contains": [
                    "\\Users\\Public\\",
                    "\\AppData\\Local\\Temp\\",
                    "\\ProgramData\\",
                    "powershell",
                    "cmd.exe",
                    "rundll32",
                    "mshta"
                ]
            },
            "condition": "selection_schtasks and selection_susp_paths"
        },
        "falsepositives": [
            "Legitimate software updaters (e.g., Google Update, Adobe Updater)"
        ]
    },
    "T1569.002": {
        "title": "Suspicious Windows Service Creation via SC.EXE",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_sc": {
                "Image|endswith": "\\sc.exe",
                "CommandLine|contains|all": ["create", "binpath="]
            },
            "selection_susp": {
                "CommandLine|contains": [
                    "\\Temp\\",
                    "\\Users\\Public\\",
                    "cmd.exe /c",
                    "powershell.exe"
                ]
            },
            "condition": "selection_sc and selection_susp"
        },
        "falsepositives": [
            "Legitimate software installation routines executed with administrator privileges"
        ]
    },
    "T1070.004": {
        "title": "Volume Shadow Copy Deletion and Anti-Recovery Commands",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_vss": {
                "CommandLine|contains|all": ["vssadmin", "delete", "shadows"]
            },
            "selection_wmic": {
                "CommandLine|contains|all": ["wmic", "shadowcopy", "delete"]
            },
            "selection_wbadmin": {
                "CommandLine|contains|all": ["wbadmin", "delete", "catalog"]
            },
            "selection_bcdedit": {
                "CommandLine|contains|all": ["bcdedit", "recoveryenabled", "no"]
            },
            "condition": "selection_vss or selection_wmic or selection_wbadmin or selection_bcdedit"
        },
        "falsepositives": [
            "Rare backup software maintenance routines"
        ]
    },
    "T1082": {
        "title": "System Information Discovery Utilities Invocation",
        "level": "low",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection": {
                "Image|endswith": [
                    "\\systeminfo.exe",
                    "\\hostname.exe",
                    "\\nltest.exe",
                    "\\whoami.exe"
                ]
            },
            "condition": "selection"
        },
        "falsepositives": [
            "IT administrator troubleshooting and inventory scripts"
        ]
    },
    "T1016": {
        "title": "System Network Configuration Discovery Invocation",
        "level": "low",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection": {
                "Image|endswith": [
                    "\\ipconfig.exe",
                    "\\netstat.exe",
                    "\\route.exe",
                    "\\arp.exe",
                    "\\nbtstat.exe"
                ]
            },
            "condition": "selection"
        },
        "falsepositives": [
            "Network troubleshooting or automated monitoring agents"
        ]
    },
    "T1047": {
        "title": "Suspicious WMI Process Execution (WMIC)",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_wmic": {
                "Image|endswith": "\\wmic.exe",
                "CommandLine|contains|all": ["process", "call", "create"]
            },
            "condition": "selection_wmic"
        },
        "falsepositives": [
            "Enterprise asset management and orchestration tooling"
        ]
    },
    "T1562.001": {
        "title": "Security Tool Tampering and Defender Modification",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_mp": {
                "CommandLine|contains": [
                    "Set-MpPreference -DisableRealtimeMonitoring $true",
                    "Set-MpPreference -DisableIOAVProtection $true",
                    "Set-MpPreference -DisableBehaviorMonitoring $true",
                    "Set-MpPreference -ExclusionPath"
                ]
            },
            "selection_net_stop": {
                "CommandLine|contains": [
                    "net stop windefend",
                    "net stop sense",
                    "sc stop windefend"
                ]
            },
            "condition": "selection_mp or selection_net_stop"
        },
        "falsepositives": [
            "Developer machines with explicit administrative security exemptions"
        ]
    },
    "T1105": {
        "title": "Ingress Tool Download via LOLBINs",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_certutil": {
                "Image|endswith": "\\certutil.exe",
                "CommandLine|contains|all": ["-urlcache", "-split", "-f"]
            },
            "selection_bitsadmin": {
                "Image|endswith": "\\bitsadmin.exe",
                "CommandLine|contains|all": ["/transfer", "http"]
            },
            "selection_curl": {
                "Image|endswith": ["\\curl.exe", "\\wget.exe"],
                "CommandLine|contains": ["http://", "https://", "-o ", "--output"]
            },
            "condition": "selection_certutil or selection_bitsadmin or selection_curl"
        },
        "falsepositives": [
            "Automated build or software deployment pipelines"
        ]
    },
    "T1218.011": {
        "title": "Suspicious Rundll32 Execution with Inline Script / URL",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_rundll": {
                "Image|endswith": "\\rundll32.exe"
            },
            "selection_susp": {
                "CommandLine|contains": [
                    "javascript:",
                    "vbscript:",
                    "url.dll,FileProtocolHandler",
                    "http://",
                    "https://",
                    ".tmp,",
                    ".dat,"
                ]
            },
            "condition": "selection_rundll and selection_susp"
        },
        "falsepositives": [
            "Rare legacy third-party application installers"
        ]
    },
    "T1218.005": {
        "title": "Suspicious Mshta Execution",
        "level": "high",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_mshta": {
                "Image|endswith": "\\mshta.exe"
            },
            "selection_args": {
                "CommandLine|contains": [
                    "http://",
                    "https://",
                    "javascript:",
                    "vbscript:",
                    "about:",
                    ".hta"
                ]
            },
            "condition": "selection_mshta and selection_args"
        },
        "falsepositives": [
            "Rare legacy enterprise HR or ERP web forms"
        ]
    }
}


def _generate_generic_template(
    technique_id: str,
    technique_name: str,
    tactic_name: str,
    evidence: str = ""
) -> Dict[str, Any]:
    """Fallback generator for any MITRE technique without a specialized curated template."""
    clean_id = technique_id.strip().upper()
    
    return {
        "title": f"Detection Starter Template - {clean_id} {technique_name}",
        "level": "medium",
        "logsource": {
            "category": "process_creation",
            "product": "windows"
        },
        "detection": {
            "selection_generic": {
                "CommandLine|contains": [
                    technique_name.lower(),
                    clean_id.lower()
                ]
            },
            "condition": "selection_generic"
        },
        "falsepositives": [
            "Standard business application workflows",
            "System administration utilities"
        ]
    }


def generate_sigma_rule_for_technique(
    technique_id: str,
    technique_name: Optional[str] = None,
    tactic: Optional[str] = None,
    evidence: Optional[str] = None,
    source_url: Optional[str] = None,
    rule_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Generate a complete, specification-compliant Sigma rule dictionary for a given technique.
    """
    clean_id = technique_id.strip().upper()
    mitre_meta = get_technique_stix_metadata(clean_id) or {}
    
    tech_name = technique_name or mitre_meta.get("name") or clean_id
    tactic_val = tactic or (mitre_meta.get("tactics", [None])[0] if mitre_meta.get("tactics") else "execution")
    tactic_slug = tactic_val.lower().replace(" ", "-").replace("_", "-")

    # Match curated template or build generic skeleton
    if clean_id in CURATED_SIGMA_TEMPLATES:
        template = CURATED_SIGMA_TEMPLATES[clean_id]
    else:
        template = _generate_generic_template(clean_id, tech_name, tactic_val, evidence or "")

    now_date = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    gen_uuid = rule_id or str(uuid.uuid5(uuid.NAMESPACE_DNS, f"sigma.threattrace.ai.{clean_id}"))

    references = [
        f"https://attack.mitre.org/techniques/{clean_id.replace('.', '/')}/"
    ]
    if source_url:
        references.append(source_url)

    tags = [
        f"attack.{tactic_slug}",
        f"attack.{clean_id.lower()}"
    ]

    # Required explicit description statement
    evidence_snippet = f"\n  Observed Report Evidence: {evidence[:200]}..." if evidence else ""
    description_text = (
        f"Basic detection template generated by ThreatTrace AI for technique {clean_id} ({tech_name}) based on CTI report evidence.{evidence_snippet}\n"
        f"NOTE: This is a starter template requiring analyst review and environment-specific tuning. It is not production-ready as-is."
    )

    sigma_dict = {
        "title": template.get("title", f"Detection for {clean_id} - {tech_name}"),
        "id": gen_uuid,
        "status": "experimental",
        "description": description_text,
        "references": references,
        "author": "ThreatTrace AI Detection Engineering",
        "date": now_date,
        "modified": now_date,
        "tags": tags,
        "logsource": template.get("logsource", {"category": "process_creation", "product": "windows"}),
        "detection": template.get("detection", {"selection": {"CommandLine|contains": clean_id.lower()}, "condition": "selection"}),
        "falsepositives": template.get("falsepositives", ["Legitimate administrative operations"]),
        "level": template.get("level", "medium")
    }

    yaml_str = yaml.dump(
        sigma_dict,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False
    )

    return {
        "technique_id": clean_id,
        "technique_name": tech_name,
        "title": sigma_dict["title"],
        "filename": f"sigma_{clean_id.lower().replace('.', '_')}.yml",
        "level": sigma_dict["level"],
        "logsource": sigma_dict["logsource"],
        "rule_dict": sigma_dict,
        "yaml": yaml_str
    }


def generate_sigma_rules_for_report(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate Sigma detection rule templates for all mapped techniques in a report.
    Returns structured list of rules and combined multi-document YAML.
    """
    raw_techniques = report_data.get("attack_techniques", [])
    source_url = report_data.get("source_url")
    
    rules: List[Dict[str, Any]] = []
    seen_ids = set()

    for item in raw_techniques:
        tech_id = item.get("technique_id")
        if not tech_id:
            continue

        clean_id = tech_id.strip().upper()
        if clean_id in seen_ids:
            continue
        seen_ids.add(clean_id)

        rule_res = generate_sigma_rule_for_technique(
            technique_id=clean_id,
            technique_name=item.get("technique_name"),
            tactic=item.get("tactic"),
            evidence=item.get("evidence"),
            source_url=source_url
        )
        rules.append(rule_res)

    combined_yaml = "\n---\n".join(r["yaml"] for r in rules)

    return {
        "status": "success",
        "count": len(rules),
        "rules": rules,
        "combined_yaml": combined_yaml
    }


def validate_sigma_yaml(yaml_content: str) -> bool:
    """
    Validate that the generated Sigma rule string is valid YAML and contains required Sigma keys.
    """
    if not yaml_content or not isinstance(yaml_content, str):
        raise ValueError("Sigma YAML content must be a non-empty string.")

    try:
        documents = list(yaml.safe_load_all(yaml_content))
    except Exception as e:
        raise ValueError(f"YAML Syntax Error in Sigma rule: {e}")

    if not documents:
        raise ValueError("No documents parsed from Sigma YAML.")

    required_keys = ["title", "id", "status", "description", "logsource", "detection", "level"]

    for idx, doc in enumerate(documents):
        if not isinstance(doc, dict):
            raise ValueError(f"Document {idx} in Sigma YAML is not a valid dictionary.")
        for rk in required_keys:
            if rk not in doc:
                raise ValueError(f"Document {idx} is missing required Sigma field '{rk}'.")
        if "condition" not in doc["detection"]:
            raise ValueError(f"Document {idx} 'detection' block is missing 'condition'.")

    return True
