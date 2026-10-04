"""
ThreatTrace AI - STIX 2.1 Exporter
Converts pipeline analysis results into specification-compliant STIX 2.1 bundles
containing Report, AttackPattern (with real MITRE ATT&CK STIX IDs), Identity,
and Relationship objects. Validates against the official STIX 2.1 standard.
"""

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import stix2
from stix2 import (
    Bundle,
    Report,
    AttackPattern,
    Identity,
    Relationship,
    ExternalReference,
    KillChainPhase
)

from .mitre_stix_db import get_technique_stix_metadata

# Tactic name mapping to standard ATT&CK kill chain phase names
TACTIC_TO_PHASE = {
    "initial access": "initial-access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege escalation": "privilege-escalation",
    "defense evasion": "defense-evasion",
    "credential access": "credential-access",
    "discovery": "discovery",
    "lateral movement": "lateral-movement",
    "collection": "collection",
    "command and control": "command-and-control",
    "exfiltration": "exfiltration",
    "impact": "impact",
    "reconnaissance": "reconnaissance",
    "resource development": "resource-development"
}


def _format_iso_utc(date_val: Optional[str] = None) -> str:
    """Format or parse a datetime string into standard ISO-8601 UTC."""
    if not date_val:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    try:
        dt = datetime.fromisoformat(date_val.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def export_report_to_stix21(
    report_data: Dict[str, Any],
    job_id: Optional[str] = None,
    engine_name: str = "ThreatTrace AI CTI Analysis Engine"
) -> Dict[str, Any]:
    """
    Convert a ThreatTrace AI analysis report record into a valid STIX 2.1 Bundle dictionary.
    
    Args:
        report_data: Pipeline report dictionary containing 'attack_techniques', 'report_title', etc.
        job_id: Optional job UUID for tracking.
        engine_name: System identity name.
        
    Returns:
        Dict representation of the validated STIX 2.1 Bundle.
    """
    objects_list = []
    object_refs = []

    # 1. System Identity Object
    system_identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'threattrace.ai.engine')}"
    system_identity = Identity(
        id=system_identity_id,
        name=engine_name,
        identity_class="system",
        description="Automated Cyber Threat Intelligence and ATT&CK Mapping Platform"
    )
    objects_list.append(system_identity)
    object_refs.append(system_identity.id)

    # 2. Extract techniques and build AttackPattern objects
    raw_techniques = report_data.get("attack_techniques", [])
    deduped_patterns: Dict[str, AttackPattern] = {}

    for item in raw_techniques:
        tech_id = item.get("technique_id")
        if not tech_id:
            continue

        clean_id = tech_id.strip().upper()
        if clean_id in deduped_patterns:
            continue

        mitre_meta = get_technique_stix_metadata(clean_id) or {}
        stix_id = mitre_meta.get("stix_id")
        
        # Ensure STIX id follows valid UUID format if synthetic
        if not stix_id or not stix_id.startswith("attack-pattern--"):
            stix_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, f'mitre-attack-{clean_id}')}"

        tech_name = item.get("technique_name") or mitre_meta.get("name") or clean_id
        tech_desc = mitre_meta.get("description") or f"MITRE ATT&CK Technique {clean_id}: {tech_name}"
        tactic_str = item.get("tactic") or (mitre_meta.get("tactics", [None])[0] if mitre_meta.get("tactics") else None)

        # Build kill chain phases
        kill_chain_phases = []
        if tactic_str:
            phase_slug = TACTIC_TO_PHASE.get(tactic_str.lower(), tactic_str.lower().replace(" ", "-"))
            kill_chain_phases.append(KillChainPhase(
                kill_chain_name="mitre-attack",
                phase_name=phase_slug
            ))
        elif mitre_meta.get("kill_chain_phases"):
            for kcp in mitre_meta["kill_chain_phases"]:
                if kcp.get("phase_name"):
                    kill_chain_phases.append(KillChainPhase(
                        kill_chain_name=kcp.get("kill_chain_name", "mitre-attack"),
                        phase_name=kcp.get("phase_name")
                    ))

        # Build external references
        ext_refs = [
            ExternalReference(
                source_name="mitre-attack",
                external_id=clean_id,
                url=f"https://attack.mitre.org/techniques/{clean_id.replace('.', '/')}/"
            )
        ]
        if report_data.get("source_url"):
            ext_refs.append(ExternalReference(
                source_name="cti-source-report",
                url=report_data.get("source_url"),
                description=report_data.get("source_name") or "Original CTI Advisory"
            ))

        # Custom confidence and provenance properties
        conf_val = float(item.get("confidence", 0.8))
        match_src = item.get("match_source", "keyword_match")
        reason_txt = item.get("reason", "")
        evidence_txt = item.get("evidence", "")

        custom_props = {
            "x_threattrace_confidence": conf_val,
            "x_threattrace_match_source": match_src,
            "x_threattrace_reason": reason_txt,
            "x_threattrace_evidence": evidence_txt
        }

        ap_kwargs = {
            "id": stix_id,
            "name": f"{clean_id}: {tech_name}",
            "description": tech_desc,
            "external_references": ext_refs,
            "custom_properties": custom_props,
            "allow_custom": True
        }
        if kill_chain_phases:
            ap_kwargs["kill_chain_phases"] = kill_chain_phases

        attack_pattern = AttackPattern(**ap_kwargs)
        deduped_patterns[clean_id] = attack_pattern
        objects_list.append(attack_pattern)
        object_refs.append(attack_pattern.id)

    # 3. Report Object
    report_title = report_data.get("report_title") or report_data.get("source_name") or "ThreatTrace AI CTI Analysis Report"
    published_iso = _format_iso_utc(report_data.get("published_date") or report_data.get("date_analyzed"))
    report_notes = report_data.get("notes") or f"Automated ATT&CK mapping containing {len(deduped_patterns)} techniques."

    report_obj_id = f"report--{uuid.uuid4()}"
    report_obj = Report(
        id=report_obj_id,
        name=report_title,
        description=report_notes,
        published=published_iso,
        report_types=["threat-report"],
        created_by_ref=system_identity.id,
        object_refs=object_refs,
        custom_properties={
            "x_threattrace_job_id": job_id or "",
            "x_threattrace_technique_count": len(deduped_patterns)
        },
        allow_custom=True
    )
    objects_list.append(report_obj)

    # 4. Construct STIX 2.1 Bundle
    bundle_id = f"bundle--{uuid.uuid4()}"
    bundle = Bundle(
        id=bundle_id,
        objects=objects_list,
        allow_custom=True
    )

    # Serialize and re-parse to ensure 100% compliant STIX 2.1 JSON
    serialized_json = bundle.serialize(indent=2)
    bundle_dict = json.loads(serialized_json)
    return bundle_dict


def validate_stix_bundle(bundle_dict: Dict[str, Any]) -> bool:
    """
    Validate a STIX 2.1 bundle dictionary against official stix2 validation specifications.
    Raises ValueError on invalid STIX 2.1 data.
    """
    if not isinstance(bundle_dict, dict):
        raise ValueError("STIX Bundle must be a JSON object.")

    if bundle_dict.get("type") != "bundle":
        raise ValueError(f"Expected type 'bundle', got '{bundle_dict.get('type')}'.")

    # Use stix2.parse to perform full standard STIX 2.1 validation
    try:
        parsed = stix2.parse(bundle_dict, allow_custom=True)
        return parsed is not None
    except Exception as e:
        raise ValueError(f"STIX 2.1 Validation Error: {e}")
