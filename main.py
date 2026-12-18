
from scanner import check_vulnerability
from reporter import generate_report, save_report


def main():
    print("=" * 50)
    print("          SENTINEL SECURITY")
    print("     Python Dependency Vulnerability Scanner")
    print("=" * 50)

    package_name = input("\nPackage name: ").strip()
    version = input("Package version: ").strip()

    if not package_name or not version:
        print("[ERROR] Both fields are required.")
        return

    print(f"\n[INFO] Scanning {package_name}=={version}...")

    vulnerabilities = check_vulnerability(package_name, version)

    if vulnerabilities is None:
        print("[ERROR] Scan failed. Please try again.")
        return

    report = generate_report(
        package_name,
        version,
        vulnerabilities
    )

    print("\n" + "=" * 50)
    print("             SCAN RESULTS")
    print("=" * 50)

    print(f"Package: {package_name}")
    print(f"Version: {version}")
    print(f"Vulnerabilities found: {len(vulnerabilities)}")
    print(f"Security status: {report['status']}")

    save_report(report)

    print("\n[INFO] Scan completed successfully.")


if __name__ == "__main__":
    main()
