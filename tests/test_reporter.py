
import unittest
from reporter import generate_report


class TestSentinelReporter(unittest.TestCase):

    def test_clean_package(self):
        report = generate_report("requests", "2.32.0", [])

        self.assertEqual(report["package"], "requests")
        self.assertEqual(report["version"], "2.32.0")
        self.assertEqual(report["vulnerability_count"], 0)
        self.assertEqual(
            report["status"],
            "NO KNOWN VULNERABILITIES"
        )

    def test_vulnerable_package(self):
        vulnerabilities = [
            {
                "id": "TEST-2026-001",
                "summary": "Test vulnerability"
            }
        ]

        report = generate_report(
            "example-package",
            "1.0.0",
            vulnerabilities
        )

        self.assertEqual(report["vulnerability_count"], 1)
        self.assertEqual(report["status"], "VULNERABLE")

    def test_multiple_vulnerabilities(self):
        vulnerabilities = [
            {"id": "TEST-001"},
            {"id": "TEST-002"},
            {"id": "TEST-003"}
        ]

        report = generate_report(
            "example-package",
            "1.0.0",
            vulnerabilities
        )

        self.assertEqual(report["vulnerability_count"], 3)


if __name__ == "__main__":
    unittest.main()
