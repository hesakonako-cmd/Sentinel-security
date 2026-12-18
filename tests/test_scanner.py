
import json
import unittest
import urllib.error
from unittest.mock import patch, MagicMock

from scanner import check_vulnerability


class TestSentinelScanner(unittest.TestCase):

    @patch("scanner.urllib.request.urlopen")
    def test_detects_vulnerabilities(self, mock_urlopen):

        mock_response = MagicMock()
        mock_response.__enter__.return_value.read.return_value = (
            json.dumps({
                "vulns": [
                    {
                        "id": "TEST-2026-001",
                        "summary": "Test security vulnerability"
                    }
                ]
            }).encode("utf-8")
        )

        mock_urlopen.return_value = mock_response

        result = check_vulnerability("requests", "2.32.0")

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "TEST-2026-001")

    @patch("scanner.urllib.request.urlopen")
    def test_no_vulnerabilities(self, mock_urlopen):

        mock_response = MagicMock()
        mock_response.__enter__.return_value.read.return_value = (
            json.dumps({"vulns": []}).encode("utf-8")
        )

        mock_urlopen.return_value = mock_response

        result = check_vulnerability("requests", "2.32.0")

        self.assertEqual(result, [])

    @patch("scanner.urllib.request.urlopen")
    def test_connection_error(self, mock_urlopen):

        mock_urlopen.side_effect = urllib.error.URLError(
            "Connection failed"
        )

        result = check_vulnerability("requests", "2.32.0")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
