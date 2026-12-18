
import json
import urllib.request
import urllib.error


OSV_API = "https://api.osv.dev/v1/query"


def check_vulnerability(package_name, version):
    """Check a Python package against the OSV vulnerability database."""

    payload = {
        "version": version,
        "package": {
            "name": package_name,
            "ecosystem": "PyPI"
        }
    }

    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        OSV_API,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.loads(response.read().decode("utf-8"))

        vulnerabilities = result.get("vulns", [])

        return vulnerabilities

    except urllib.error.URLError as error:
        print(f"[ERROR] Could not connect to OSV: {error}")
        return None


def main():
    print("=" * 50)
    print("        SENTINEL SECURITY SCANNER")
    print("=" * 50)

    package = input("Enter Python package name: ").strip()
    version = input("Enter package version: ").strip()

    if not package or not version:
        print("[ERROR] Package name and version are required.")
        return

    print(f"\nScanning {package} version {version}...")

    vulnerabilities = check_vulnerability(package, version)

    if vulnerabilities is None:
        return

    if not vulnerabilities:
        print("\n[SAFE] No known vulnerabilities found.")
    else:
        print(f"\n[WARNING] Found {len(vulnerabilities)} vulnerability(s):")

        for vulnerability in vulnerabilities:
            print(f"\nID: {vulnerability.get('id', 'Unknown')}")
            print(f"Summary: {vulnerability.get('summary', 'No summary available')}")

    print("\nScan completed.")


if __name__ == "__main__":
    main()
