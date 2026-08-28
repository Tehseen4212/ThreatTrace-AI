import unittest
from scripts.cti.text_preprocessing import (
    normalize_whitespace,
    normalize_line_endings,
    clean_pdf_artifacts,
    detect_headers_and_footers,
    remove_headers_and_footers,
    clean_page_text,
    preprocess_report,
    preprocess_reports,
)


class TestCTITextPreprocessing(unittest.TestCase):
    """Test suite for CTI text preprocessing and cleaning pipeline."""

    # 1. Whitespace Normalization
    def test_whitespace_normalization(self):
        raw_text = "This   is   a    sentence \t with   multiple \t\t spaces."
        cleaned = normalize_whitespace(raw_text)
        self.assertEqual(cleaned, "This is a sentence with multiple spaces.")

    # 2. Excessive Blank-Line Removal
    def test_excessive_blank_line_removal(self):
        raw_text = "Paragraph 1\n\n\n\n\n\nParagraph 2\n\n\n\nParagraph 3"
        cleaned = normalize_whitespace(raw_text)
        self.assertEqual(cleaned, "Paragraph 1\n\nParagraph 2\n\nParagraph 3")

    # 3. Common PDF Encoding / Artifact Cleanup
    def test_pdf_encoding_artifact_cleanup(self):
        # Test ligatures (fi, fl, ffi), smart quotes, dashes, bullets
        raw_text = "The \ufb01rst \ufb02ight of the \ufb03cient system. “Smart quotes” & ‘single’ – dash. Bullet \u2022 point."
        cleaned = clean_pdf_artifacts(raw_text)
        self.assertIn("first flight of the fficient", cleaned)
        self.assertIn('"Smart quotes" & \'single\' - dash.', cleaned)
        self.assertIn("Bullet * point.", cleaned)

        # Test hyphenated line break
        hyphen_text = "The cyber-\nsecurity team mitigated the mal-\nware infection."
        cleaned_hyphen = clean_pdf_artifacts(hyphen_text)
        self.assertIn("cybersecurity", cleaned_hyphen)
        self.assertIn("malware", cleaned_hyphen)

    # 4. Repeated Header / Footer Removal
    def test_repeated_header_footer_removal(self):
        pages = [
            "ACME Cyber Intelligence Report Vol 1\nPage 1 | www.acme-cti.com\n\nThreat Actor APT28 was observed targeting government networks.",
            "ACME Cyber Intelligence Report Vol 1\nPage 2 | www.acme-cti.com\n\nThe malware payload included a custom backdoor.",
            "ACME Cyber Intelligence Report Vol 1\nPage 3 | www.acme-cti.com\n\nIndicators of compromise include IP 192.168.1.1.",
        ]

        header_sigs, footer_sigs = detect_headers_and_footers(pages)
        self.assertTrue(len(header_sigs) > 0)

        cleaned_p1 = remove_headers_and_footers(pages[0], header_sigs, footer_sigs)
        self.assertNotIn("ACME Cyber Intelligence Report", cleaned_p1)
        self.assertNotIn("Page 1 | www.acme-cti.com", cleaned_p1)
        self.assertIn("Threat Actor APT28", cleaned_p1)

    # 5. Preservation of CVE Identifiers
    def test_preservation_of_cve_identifiers(self):
        cve_text = "Exploited vulnerability CVE-2023-38831 and cve-2021-44228 in the wild."
        cleaned = clean_page_text(cve_text)
        self.assertIn("CVE-2023-38831", cleaned)
        self.assertIn("cve-2021-44228", cleaned)

    # 6. Preservation of MITRE ATT&CK IDs
    def test_preservation_of_mitre_attack_ids(self):
        mitre_text = "Adversaries utilized Command and Scripting Interpreter (T1059) and PowerShell sub-technique T1059.001."
        cleaned = clean_page_text(mitre_text)
        self.assertIn("T1059", cleaned)
        self.assertIn("T1059.001", cleaned)

    # 7. Preservation of URLs / IPs / Hashes
    def test_preservation_of_urls_ips_hashes(self):
        ioc_text = (
            "C2 Server: http://192.168.1.100/api/v1/gate\n"
            "Domain: malicious-domain.com\n"
            "IP Address: 185.220.101.5\n"
            "MD5: d41d8cd98f00b204e9800998ecf8427e\n"
            "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
            "Email: attacker@phishing-camp.org"
        )
        cleaned = clean_page_text(ioc_text)
        self.assertIn("http://192.168.1.100/api/v1/gate", cleaned)
        self.assertIn("185.220.101.5", cleaned)
        self.assertIn("malicious-domain.com", cleaned)
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", cleaned)
        self.assertIn(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", cleaned
        )
        self.assertIn("attacker@phishing-camp.org", cleaned)

    # 8. Empty Text Handling
    def test_empty_text_handling(self):
        empty_report = {
            "filename": "empty_report.pdf",
            "source": "data/raw/cti/empty_report.pdf",
            "page_count": 1,
            "status": "success",
            "extracted_pages": [{"page": 1, "text": ""}],
            "failed_pages": [],
        }

        cleaned_report = preprocess_report(empty_report)
        self.assertEqual(cleaned_report["text_status"], "empty")
        self.assertEqual(cleaned_report["full_cleaned_text"], "")
        self.assertFalse(cleaned_report["processing_stats"]["has_content"])

        # Pipeline level empty report summary check
        input_data = {"total_reports": 1, "reports": [empty_report]}
        result = preprocess_reports(input_data)
        self.assertEqual(result["total_reports"], 1)
        self.assertEqual(result["empty_reports"], 1)
        self.assertEqual(result["successful_reports"], 1)

    # 9. Failed / Invalid Report Handling
    def test_failed_invalid_report_handling(self):
        failed_report = {
            "filename": "corrupt_report.pdf",
            "source": "data/raw/cti/corrupt_report.pdf",
            "page_count": 0,
            "status": "failed",
            "error": "PdfReadError: Invalid header",
            "extracted_pages": [],
            "failed_pages": [{"page": 1, "error": "Cannot read page"}],
        }

        cleaned_report = preprocess_report(failed_report)
        self.assertEqual(cleaned_report["status"], "failed")
        self.assertEqual(cleaned_report["error"], "PdfReadError: Invalid header")
        self.assertEqual(len(cleaned_report["failed_pages"]), 1)

        input_data = {"total_reports": 1, "reports": [failed_report]}
        result = preprocess_reports(input_data)
        self.assertEqual(result["total_reports"], 1)
        self.assertEqual(result["failed_reports"], 1)

    # 10. Metadata Preservation
    def test_metadata_preservation(self):
        raw_report = {
            "filename": "sample_cti_report.pdf",
            "source": "data/raw/cti/sample_cti_report.pdf",
            "page_count": 2,
            "status": "success",
            "failed_pages": [],
            "extracted_pages": [
                {"page": 1, "text": "Page 1 CTI analysis content."},
                {"page": 2, "text": "Page 2 Indicators and conclusion."},
            ],
        }

        cleaned_report = preprocess_report(raw_report)
        self.assertEqual(cleaned_report["filename"], "sample_cti_report.pdf")
        self.assertEqual(
            cleaned_report["source"], "data/raw/cti/sample_cti_report.pdf"
        )
        self.assertEqual(cleaned_report["page_count"], 2)
        self.assertEqual(cleaned_report["status"], "success")
        self.assertEqual(cleaned_report["text_status"], "cleaned")
        self.assertEqual(len(cleaned_report["extracted_pages"]), 2)
        self.assertIn(
            "Page 1 CTI analysis content.", cleaned_report["full_cleaned_text"]
        )
        self.assertIn(
            "Page 2 Indicators and conclusion.", cleaned_report["full_cleaned_text"]
        )


if __name__ == "__main__":
    unittest.main()
