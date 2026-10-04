import unittest
import copy
from pathlib import Path
import json
import jsonschema

from scripts.cti.map_mitre_techniques import (
    load_json_schema,
    load_mitre_techniques,
    extract_evidence_snippet,
    map_techniques_in_text,
    map_report_techniques,
    validate_mapped_record,
    map_all_reports,
    SCHEMA_FILE,
    TECHNIQUES_CSV_FILE,
    OUTPUT_FILE,
)


class TestCTIMITREMapping(unittest.TestCase):
    """Test suite for MITRE ATT&CK technique extraction, mapping, and schema compliance."""

    @classmethod
    def setUpClass(cls):
        cls.schema = load_json_schema(SCHEMA_FILE)
        cls.id_to_name, cls.name_to_id = load_mitre_techniques(TECHNIQUES_CSV_FILE)

        cls.base_report = {
            "report_id": "RPT-001",
            "source_name": "APT28: At the Center of the Storm",
            "report_title": "APT28: At the Center of the Storm",
            "source_organization": "FireEye/Mandiant",
            "publication_date": "2017-01-11",
            "source_url": "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf",
            "threat_actors": [{"name": "APT28", "aliases": [], "mitre_group_id": None}],
            "malware_software": [],
            "attack_techniques": [],
            "report_text": "Sample text for testing.",
            "text_status": "cleaned",
            "notes": "Base test report record."
        }

    # 1. Explicit T1059.001 ID maps to canonical "PowerShell"
    def test_explicit_subtechnique_id_maps_to_canonical_name(self):
        text = "The adversary executed commands using T1059.001 on the compromised host."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["technique_id"], "T1059.001")
        self.assertEqual(mapped[0]["technique_name"], "PowerShell")
        self.assertIn("T1059.001", mapped[0]["evidence"])

    # 2. Explicit T1189 maps to "Drive-by Compromise"
    def test_explicit_technique_id_maps_to_canonical_name(self):
        text = "Threat actors utilized T1189 to infect unsuspecting visitors to legitimate websites."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["technique_id"], "T1189")
        self.assertEqual(mapped[0]["technique_name"], "Drive-by Compromise")
        self.assertIn("T1189", mapped[0]["evidence"])

    # 3. Unknown ATT&CK ID is ignored
    def test_unknown_attack_id_is_ignored(self):
        text = "The attacker used fictitious technique T9999 and invalid sub-technique T0000.999 in the campaign."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        self.assertEqual(len(mapped), 0, "Unknown technique IDs not in techniques.csv must be ignored")

    # 4. Technique names can be mapped conservatively
    def test_technique_name_conservative_mapping(self):
        text = "The attack chain initiated via Spearphishing Attachment sent to targeted executives."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        matched_ids = [m["technique_id"] for m in mapped]
        self.assertIn("T1566.001", matched_ids)
        
        entry = next(m for m in mapped if m["technique_id"] == "T1566.001")
        self.assertEqual(entry["technique_name"], "Spearphishing Attachment")
        self.assertIn("Spearphishing Attachment", entry["evidence"])

    # 5. Duplicate mentions produce one technique object
    def test_duplicate_mentions_produce_single_technique_object(self):
        text = (
            "The adversary used T1059.001 in phase one. "
            "Later, PowerShell was invoked again, executing T1059.001 with bypass flags. "
            "Finally, PowerShell script execution concluded the attack."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        powershell_matches = [m for m in mapped if m["technique_id"] == "T1059.001"]
        self.assertEqual(len(powershell_matches), 1, "Duplicate mentions must be deduplicated into a single entry")

    # 6. Evidence comes from the source text
    def test_evidence_comes_from_source_text(self):
        unique_phrase = "adversary leveraged T1047 to query remote system hardware configurations"
        text = f"During the incident, the {unique_phrase} silently."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["technique_id"], "T1047")
        self.assertIn("T1047", mapped[0]["evidence"])
        self.assertIn("query remote system", mapped[0]["evidence"])

    # 7. report_text = null produces attack_techniques = []
    def test_null_report_text_produces_empty_techniques(self):
        report = copy.deepcopy(self.base_report)
        report["report_text"] = None
        report["text_status"] = "not_extracted"

        mapped_record = map_report_techniques(report, self.id_to_name, self.name_to_id)
        self.assertEqual(mapped_record["attack_techniques"], [])
        validate_mapped_record(mapped_record, self.schema)

    # 8. Existing report metadata is preserved
    def test_existing_report_metadata_preserved(self):
        report = copy.deepcopy(self.base_report)
        report["report_text"] = "The intrusion relied on T1059.001 for automation."
        
        mapped_record = map_report_techniques(report, self.id_to_name, self.name_to_id)
        self.assertEqual(mapped_record["report_id"], "RPT-001")
        self.assertEqual(mapped_record["source_name"], "APT28: At the Center of the Storm")
        self.assertEqual(mapped_record["source_organization"], "FireEye/Mandiant")
        self.assertEqual(mapped_record["publication_date"], "2017-01-11")
        self.assertEqual(mapped_record["source_url"], "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf")
        self.assertEqual(mapped_record["threat_actors"], [{"name": "APT28", "aliases": [], "mitre_group_id": None}])
        self.assertEqual(mapped_record["text_status"], "cleaned")
        self.assertEqual(len(mapped_record["attack_techniques"]), 1)

    # 9. Every output record passes canonical JSON schema validation
    def test_mapped_record_passes_canonical_schema_validation(self):
        report = copy.deepcopy(self.base_report)
        report["report_text"] = "Adversaries deployed T1189 alongside T1059.001 scripts."

        mapped_record = map_report_techniques(report, self.id_to_name, self.name_to_id)
        try:
            validate_mapped_record(mapped_record, self.schema)
        except jsonschema.ValidationError as e:
            self.fail(f"Schema validation failed: {e.message}")

    # 10. additionalProperties=false is respected (no extraneous unallowed keys)
    def test_additional_properties_false_respected(self):
        report = copy.deepcopy(self.base_report)
        report["report_text"] = "Adversaries deployed T1189."
        mapped_record = map_report_techniques(report, self.id_to_name, self.name_to_id)

        # Confirm each technique object has allowed canonical schema keys
        allowed_keys = {"technique_id", "technique_name", "evidence", "tactic", "confidence", "match_source", "reason"}
        for tech in mapped_record["attack_techniques"]:
            self.assertTrue(set(tech.keys()).issubset(allowed_keys))

        # Injecting unallowed arbitrary property must cause schema validation error
        invalid_record = copy.deepcopy(mapped_record)
        invalid_record["attack_techniques"][0]["unauthorized_custom_field"] = "malicious_injection"
        with self.assertRaises(jsonschema.ValidationError):
            validate_mapped_record(invalid_record, self.schema)

    # 11. Common / generic phrase does NOT produce false-positive mapping
    def test_generic_phrases_do_not_produce_false_positives(self):
        generic_text = (
            "The user created a new security account to run a service on the system. "
            "Access to the file was granted for a short period of time to manage network storage."
        )
        mapped = map_techniques_in_text(generic_text, self.id_to_name, self.name_to_id)
        self.assertEqual(len(mapped), 0, "Generic common phrases must not trigger technique mappings")

    # 12. Specific ambiguous multi-word action phrases do NOT produce false positives
    def test_specific_ambiguous_action_phrases_excluded(self):
        ambiguous_text = (
            "Please open the control panel to create account or manage local accounts. "
            "Administrators should check cloud services and domain accounts before system shutdown. "
            "Users may review chat messages or perform file deletion and data encoding manually."
        )
        mapped = map_techniques_in_text(ambiguous_text, self.id_to_name, self.name_to_id)
        self.assertEqual(len(mapped), 0, "Ambiguous multi-word common IT phrases must not trigger mappings")

    # 13. Sub-technique ID does not break sentence-boundary detection for subsequent techniques
    def test_subtechnique_id_does_not_break_sentence_boundary(self):
        text = "The adversary executed commands using T1059.001 PowerShell and used T1189 Drive-by Compromise."
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)

        self.assertEqual(len(mapped), 2)
        entry_t1059 = next(m for m in mapped if m["technique_id"] == "T1059.001")
        entry_t1189 = next(m for m in mapped if m["technique_id"] == "T1189")

        self.assertEqual(entry_t1059["technique_name"], "PowerShell")
        self.assertEqual(entry_t1189["technique_name"], "Drive-by Compromise")

        # Verify evidence for T1189 starts from actual sentence start, not "001 PowerShell..."
        self.assertTrue(entry_t1189["evidence"].startswith("The adversary executed"))
        self.assertFalse(entry_t1189["evidence"].startswith("001"))

    # 14. Sentence boundary detection handles IP addresses and versions cleanly
    def test_sentence_boundary_handles_ips_and_versions(self):
        text = (
            "Prior activity completed. "
            "The adversary deployed v1.2 tool from 192.168.1.100 using T1059.001 PowerShell to run scripts. "
            "Follow-up analysis ongoing."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)
        self.assertEqual(len(mapped), 1)
        evidence = mapped[0]["evidence"]
        self.assertIn("192.168.1.100", evidence)
        self.assertTrue(evidence.startswith("The adversary deployed"))
        self.assertFalse(evidence.startswith("100"))
        self.assertFalse(evidence.startswith("2"))

    # 15. Distinctive legitimate technique names remain fully supported
    def test_distinctive_technique_names_supported(self):
        distinctive_names_text = (
            "The campaign leveraged Drive-by Compromise and Pass the Hash alongside "
            "Windows Management Instrumentation and Scheduled Task for persistence."
        )
        mapped = map_techniques_in_text(distinctive_names_text, self.id_to_name, self.name_to_id)
        mapped_ids = {m["technique_id"] for m in mapped}

        self.assertIn("T1189", mapped_ids)       # Drive-by Compromise
        self.assertIn("T1550.002", mapped_ids)   # Pass the Hash
        self.assertIn("T1047", mapped_ids)       # Windows Management Instrumentation
        self.assertIn("T1053.005", mapped_ids)   # Scheduled Task

    # 16. Full pipeline mapping batch validates successfully
    def test_map_all_reports_batch_validation(self):
        test_reports = [
            copy.deepcopy(self.base_report),
            {
                "report_id": "RPT-002",
                "source_name": "Unextracted Report",
                "report_title": "Unextracted Report",
                "source_organization": None,
                "publication_date": None,
                "source_url": "https://threattrace-ai.local/reports/unextracted.pdf",
                "threat_actors": [],
                "malware_software": [],
                "attack_techniques": [],
                "report_text": None,
                "text_status": "not_extracted",
                "notes": None
            }
        ]
        test_reports[0]["report_text"] = "Adversary used T1059.001 and T1189 in the intrusion."

        mapped_batch = map_all_reports(test_reports, self.id_to_name, self.name_to_id, self.schema)
        self.assertEqual(len(mapped_batch), 2)
        self.assertEqual(len(mapped_batch[0]["attack_techniques"]), 2)
        self.assertEqual(len(mapped_batch[1]["attack_techniques"]), 0)


    # 17. Figure captions, footnotes, and generic IT terms are not mapped as false positives
    def test_generic_terms_and_captions_rejected(self):
        text = (
            "Figure 12: Network service architecture showing IP addresses and server connections. "
            "Footnote 41: This is a screen capture of the user login session. "
            "The organization configured security software on domain accounts."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)
        # None of the generic terms or captions should become techniques
        self.assertEqual(len(mapped), 0)

    # 18. Context scoring selects active adversary behavior sentence over definition
    def test_context_scoring_selects_adversary_behavior(self):
        text = (
            "In order to make a user's experience as seamless as possible, the Remote Desktop protocol requires client applications. "
            "Over a two-year period, we observed APT1 actors logging into systems with Remote Desktop to execute commands."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)
        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["technique_id"], "T1021.001")
        self.assertIn("APT1 actors logging into", mapped[0]["evidence"])

    # 19. Mitigation sections and defensive recommendations are filtered out as false positives
    def test_mitigation_and_defensive_recommendations_rejected(self):
        text = (
            "MITIGATIONS\n"
            "Implement multi-factor authentication (MFA) on all VPN connections to increase security.\n"
            "Monitor network traffic for unexpected and unapproved protocols (e.g., Secure Shell [SSH], SMB, RDP).\n"
            "Reset the Kerberos Ticket Granting Ticket (krbtgt) password to protect domain controllers.\n"
            "Patch systems and equipment promptly and diligently to defend against adversary TTPs."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)
        self.assertEqual(len(mapped), 0)

    # 20. Parent and sub-technique collisions are deduplicated in favor of specific sub-technique
    def test_parent_subtechnique_deduplication(self):
        text = (
            "Actors obtained valid account credentials (Valid Accounts [T1078]). "
            "Actors exploited CVE-2020-1472 to compromise domain controllers (Valid Accounts: Domain Accounts [T1078.002]). "
            "Actors were observed using Remote Desktop Protocol (RDP) to access the environment."
        )
        mapped = map_techniques_in_text(text, self.id_to_name, self.name_to_id)
        mapped_ids = [m["technique_id"] for m in mapped]

        # Specific sub-technique T1078.002 should be present; parent T1078 should be collapsed
        self.assertIn("T1078.002", mapped_ids)
        self.assertNotIn("T1078", mapped_ids)
        # RDP mapped to subtechnique T1021.001; parent T1021 not duplicated
        self.assertIn("T1021.001", mapped_ids)
        self.assertNotIn("T1021", mapped_ids)

    # 21. Full CISA AA20-283A advisory end-to-end mapping precision
    def test_aa20_283a_advisory_mapping_precision(self):
        aa20_sample_text = (
            "TECHNICAL DETAILS\n"
            "Initial Access\n"
            "APT threat actors are actively leveraging legacy vulnerabilities in internet-facing infrastructure "
            "(Exploit Public-Facing Application [T1190], External Remote Services [T1133]) to gain initial access into systems.\n"
            "Privilege Escalation\n"
            "Actors have then been observed using legitimate remote access tools, such as VPN and Remote Desktop Protocol (RDP), "
            "to access the environment with the compromised credentials.\n"
            "This vulnerability could allow an unauthenticated attacker with network access to a domain controller "
            "to completely compromise all AD identity services (Valid Accounts: Domain Accounts [T1078.002]).\n"
            "MITIGATIONS\n"
            "Implement multi-factor authentication (MFA) on all VPN connections to increase security.\n"
            "Monitor network traffic for unexpected protocols (e.g., Secure Shell [SSH], SMB, RDP).\n"
            "Reset the Kerberos Ticket Granting Ticket (krbtgt) password."
        )
        mapped = map_techniques_in_text(aa20_sample_text, self.id_to_name, self.name_to_id)
        mapped_ids = [m["technique_id"] for m in mapped]

        # Exactly 4 high-fidelity attacker behavior techniques
        self.assertEqual(len(mapped), 4)
        self.assertIn("T1021.001", mapped_ids)
        self.assertIn("T1078.002", mapped_ids)
        self.assertIn("T1133", mapped_ids)
        self.assertIn("T1190", mapped_ids)

        # Defensive mitigations must not be present
        self.assertNotIn("T1556.006", mapped_ids)
        self.assertNotIn("T1021", mapped_ids)
        self.assertNotIn("T1078", mapped_ids)

        for item in mapped:
            self.assertTrue(len(item["evidence"]) > 10)
            self.assertFalse(item["evidence"].startswith("TECHNICAL DETAILS"))
            self.assertFalse(item["evidence"].startswith("Initial Access"))


if __name__ == "__main__":
    unittest.main()
