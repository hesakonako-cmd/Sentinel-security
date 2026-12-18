
import json
from datetime import datetime, timezone


def generate_report(package_name, version, vulnerabilities):
    """Generate a structured JSON security report."""

    report = {
        "tool": "Sentinel Security",
        "scan_date": datetime.now(timezone.utc).isoformat(),
        "package": package_name,
        "version": version,
        "vulnerability_count": len(vulnerabilities),
        "status": "VULNERABLE" if vulnerabilities else "NO KNOWN VULNERABILITIES",
        "vulnerabilities": []
    }

    for vulnerability in vulnerabilities:
        report["vulnerabilities"].append({
            "id": vulnerability.get("id", "Unknown"),
            "summary": vulnerability.get(
                "summary", "No summary available"
            ),
            "modified": vulnerability.get("modified")
        })

    return report


def save_report(report, filename="sentinel_report.json"):
    """Save the security report as a JSON file."""

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"\nReport saved successfully: {filename}")
