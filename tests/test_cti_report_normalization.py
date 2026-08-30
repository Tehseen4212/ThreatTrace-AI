import unittest
import copy
from pathlib import Path
import json
import jsonschema

from scripts.cti.normalize_reports import (
    load_json_schema,
    load_sources_registry,
    load_cleaned_reports,
    parse_threat_actors,
    find_matching_cleaned_report,
    normalize_cti_record,
    validate_cti_record,
    normalize_all_reports,
    SCHEMA_FILE,
    OUTPUT_FILE,
)


class TestCTIReportNormalization(unittest.TestCase):
    """Test suite for CTI report normalization and canonical schema validation."""

    @classmethod
    def setUpClass(cls):
        cls.schema = load_json_schema(SCHEMA_FILE)
        cls.valid_base_record = {
            "report_id": "RPT-001",
            "source_name": "APT28: At the Center of the Storm",
            "report_title": "APT28: At the Center of the Storm",
            "source_organization": "FireEye/Mandiant",
            "publication_date": "2017-01-11",
            "source_url": "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf",
            "threat_actors": [
                {
                    "name": "APT28",
                    "aliases": ["Sofacy", "Fancy Bear"],
                    "mitre_group_id": "G0007"
                }
            ],
            "malware_software": [
                {
                    "name": "CHOPSTICK",
                    "type": "backdoor",
                    "mitre_software_id": "S0023"
                }
            ],
            "attack_techniques": [
                {
                    "technique_id": "T1189",
                    "technique_name": "Drive-by Compromise",
                    "evidence": "Strategic web compromise."
                },
                {
                    "technique_id": "T1566.001",
                    "technique_name": "Phishing: Spearphishing Attachment",
                    "evidence": "Targeted malicious attachments."
                }
            ],
            "report_text": "Sample cleaned CTI text content.",
            "text_status": "cleaned",
            "notes": "Valid base record for unit testing."
        }

    # 1. Valid record passes schema
    def test_valid_record_passes_schema(self):
        record = copy.deepcopy(self.valid_base_record)
        try:
            validate_cti_record(record, self.schema)
        except jsonschema.ValidationError as e:
            self.fail(f"Validation failed unexpectedly: {e.message}")

    # 2. Missing required fields fails
    def test_missing_required_fields_fails(self):
        required_fields = ["report_id", "source_name", "report_title", "source_url"]
        for field in required_fields:
            with self.subTest(missing_field=field):
                invalid_record = copy.deepcopy(self.valid_base_record)
                del invalid_record[field]
                with self.assertRaises(jsonschema.ValidationError):
                    validate_cti_record(invalid_record, self.schema)

    # 3. Invalid report_id fails
    def test_invalid_report_id_fails(self):
        invalid_ids = [
            "RPT-1",          # Too few digits (needs >= 3 digits)
            "RPT-12",         # 2 digits only
            "REPORT-001",     # Wrong prefix
            "rpt-001",        # Lowercase prefix
            "RPT_001",        # Underscore separator
            "12345",          # No prefix
            ""                # Empty string
        ]
        for invalid_id in invalid_ids:
            with self.subTest(report_id=invalid_id):
                invalid_record = copy.deepcopy(self.valid_base_record)
                invalid_record["report_id"] = invalid_id
                with self.assertRaises(jsonschema.ValidationError):
                    validate_cti_record(invalid_record, self.schema)

    # 4. Valid ATT&CK technique IDs pass
    def test_valid_attack_technique_ids_pass(self):
        valid_techniques = [
            ("T1059", "Command and Scripting Interpreter"),
            ("T1059.001", "PowerShell"),
            ("T1566.002", "Spearphishing Link"),
            ("T1190", "Exploit Public-Facing Application"),
            ("T1027.005", "Indicator Removal on Host")
        ]
        for tech_id, tech_name in valid_techniques:
            with self.subTest(technique_id=tech_id):
                record = copy.deepcopy(self.valid_base_record)
                record["attack_techniques"] = [
                    {"technique_id": tech_id, "technique_name": tech_name, "evidence": None}
                ]
                try:
                    validate_cti_record(record, self.schema)
                except jsonschema.ValidationError as e:
                    self.fail(f"Valid technique ID '{tech_id}' failed: {e.message}")

    # 5. Invalid technique IDs fail
    def test_invalid_technique_ids_fail(self):
        invalid_tech_ids = [
            "T105",           # Only 3 digits
            "T10591",         # 5 digits before dot
            "T1059.1",        # 1 digit sub-technique (needs 3)
            "T1059.01",       # 2 digits sub-technique
            "T1059.0001",     # 4 digits sub-technique
            "TECH-1059",      # Wrong prefix
            "t1059",          # Lowercase prefix
            ""                # Empty string
        ]
        for invalid_id in invalid_tech_ids:
            with self.subTest(technique_id=invalid_id):
                record = copy.deepcopy(self.valid_base_record)
                record["attack_techniques"] = [
                    {"technique_id": invalid_id, "technique_name": "Test", "evidence": None}
                ]
                with self.assertRaises(jsonschema.ValidationError):
                    validate_cti_record(record, self.schema)

    # 6. Invalid text_status fails
    def test_invalid_text_status_fails(self):
        invalid_statuses = ["pending", "done", "processed", "COMPLETE", "raw", ""]
        for status in invalid_statuses:
            with self.subTest(text_status=status):
                record = copy.deepcopy(self.valid_base_record)
                record["text_status"] = status
                with self.assertRaises(jsonschema.ValidationError):
                    validate_cti_record(record, self.schema)

    # 7. Cleaned text correctly maps to report_text
    def test_cleaned_text_correctly_maps_to_report_text(self):
        source_row = {
            "source_id": "RPT-001",
            "source_name": "Test Report",
            "source_organization": "Cyber Org",
            "source_url": "https://example.com/test_report.pdf",
            "related_threat_actor": "APT28",
            "usage_notes": "Sample note"
        }
        cleaned_report = {
            "filename": "test_report.pdf",
            "source": "data/raw/cti/test_report.pdf",
            "full_cleaned_text": "Extracted and cleaned threat intelligence analysis.",
            "text_status": "cleaned",
            "status": "success"
        }

        normalized = normalize_cti_record(source_row, cleaned_report)
        self.assertEqual(normalized["report_text"], "Extracted and cleaned threat intelligence analysis.")
        self.assertEqual(normalized["text_status"], "cleaned")
        validate_cti_record(normalized, self.schema)

    # 8. Unexpected additional fields fail
    def test_unexpected_additional_fields_fail(self):
        extra_fields = [
            ("extra_metadata", "unexpected"),
            ("custom_field", 12345),
            ("internal_score", 0.95),
            ("tags", ["apt", "malware"])
        ]
        for field_name, field_val in extra_fields:
            with self.subTest(extra_field=field_name):
                invalid_record = copy.deepcopy(self.valid_base_record)
                invalid_record[field_name] = field_val
                with self.assertRaises(jsonschema.ValidationError):
                    validate_cti_record(invalid_record, self.schema)

    # 9. Provenance: Unrelated single PDF is NOT assigned to RPT-001
    def test_unrelated_pdf_not_assigned_to_rpt001(self):
        source_row = {
            "source_id": "RPT-001",
            "source_name": "APT28: At the Center of the Storm",
            "source_url": "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf",
            "related_threat_actor": "APT28"
        }
        unrelated_cleaned = [
            {
                "filename": "pdf_1751352850_b812a47baf.pdf",
                "source": "data/raw/cti/pdf_1751352850_b812a47baf.pdf",
                "full_cleaned_text": "SPU-journal of science CTI review text.",
                "text_status": "cleaned",
                "status": "success"
            }
        ]

        match = find_matching_cleaned_report(source_row, unrelated_cleaned)
        self.assertIsNone(match, "Unrelated single PDF must NEVER be matched to RPT-001")

        normalized = normalize_cti_record(source_row, match)
        self.assertIsNone(normalized["report_text"])
        self.assertEqual(normalized["text_status"], "not_extracted")
        validate_cti_record(normalized, self.schema)

    # 10. Provenance: Verified filename matching works
    def test_verified_filename_matching_works(self):
        source_row = {
            "source_id": "RPT-001",
            "source_name": "APT28: At the Center of the Storm",
            "source_url": "https://www.mandiant.com/sites/default/files/2021-09/APT28-Center-of-Storm-2017.pdf",
            "related_threat_actor": "APT28"
        }
        matching_cleaned = [
            {
                "filename": "APT28-Center-of-Storm-2017.pdf",
                "source": "data/raw/cti/APT28-Center-of-Storm-2017.pdf",
                "full_cleaned_text": "Actual APT28 threat intelligence report text.",
                "text_status": "cleaned",
                "status": "success"
            }
        ]

        match = find_matching_cleaned_report(source_row, matching_cleaned)
        self.assertIsNotNone(match)
        self.assertEqual(match["filename"], "APT28-Center-of-Storm-2017.pdf")

        normalized = normalize_cti_record(source_row, match)
        self.assertEqual(normalized["report_text"], "Actual APT28 threat intelligence report text.")
        self.assertEqual(normalized["text_status"], "cleaned")
        validate_cti_record(normalized, self.schema)

    # 11. Normalization output validates successfully
    def test_normalization_output_validates_successfully(self):
        sources = load_sources_registry()
        cleaned_reports = load_cleaned_reports()
        normalized_records = normalize_all_reports(sources, cleaned_reports, self.schema)

        self.assertGreaterEqual(len(normalized_records), len(sources))
        for record in normalized_records:
            validate_cti_record(record, self.schema)
            self.assertTrue(record["report_id"].startswith("RPT-"))
            self.assertIn(record["text_status"], ["not_extracted", "extracted", "cleaned"])

        # Verify catalog records without matched files stay not_extracted (e.g. RPT-002)
        for record in normalized_records:
            if record["report_id"] == "RPT-002":
                self.assertEqual(record["text_status"], "not_extracted")
                self.assertIsNone(record["report_text"])

    # 12. Optional nullable fields handled gracefully
    def test_optional_nullable_fields_handled_gracefully(self):
        minimal_record = {
            "report_id": "RPT-099",
            "source_name": "Minimal Report",
            "report_title": "Minimal Report",
            "source_organization": None,
            "publication_date": None,
            "source_url": "https://threattrace.local/reports/RPT-099",
            "threat_actors": [],
            "malware_software": [],
            "attack_techniques": [],
            "report_text": None,
            "text_status": "not_extracted",
            "notes": None
        }
        try:
            validate_cti_record(minimal_record, self.schema)
        except jsonschema.ValidationError as e:
            self.fail(f"Minimal record with nulls failed validation: {e.message}")

    # 13. Threat actor parsing
    def test_threat_actor_parsing(self):
        multi = "Lazarus Group; Kimsuky; Mustang Panda"
        parsed_multi = parse_threat_actors(multi)
        self.assertEqual(len(parsed_multi), 3)
        self.assertEqual(parsed_multi[0]["name"], "Lazarus Group")
        self.assertEqual(parsed_multi[1]["name"], "Kimsuky")
        self.assertEqual(parsed_multi[2]["name"], "Mustang Panda")

        single = "APT29"
        parsed_single = parse_threat_actors(single)
        self.assertEqual(len(parsed_single), 1)
        self.assertEqual(parsed_single[0]["name"], "APT29")

        self.assertEqual(parse_threat_actors("N/A"), [])
        self.assertEqual(parse_threat_actors(""), [])
        self.assertEqual(parse_threat_actors(None), [])


if __name__ == "__main__":
    unittest.main()
