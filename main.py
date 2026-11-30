# Check an IP, domain or URL --> AbuseIPDB and VirusTotal.

import abuseipdb_client
import virustotal_client
from risk import overall_risk
from utils import is_ip, resolve_ip

# Fields shown in the report. Add or remove names to change the output.
ABUSEIPDB_FIELDS = ["ipAddress", "abuseConfidenceScore", "countryCode", "isp", "totalReports"]
VIRUSTOTAL_FIELDS = ["last_analysis_stats", "reputation", "country", "as_owner"]

# ValueError = missing key, RuntimeError = API error, OSError = DNS/network errors
HANDLED_ERRORS = (ValueError, RuntimeError, OSError)


def abuseipdb_lookup(target: str) -> dict:
    # AbuseIPDB only accepts IPs, so resolve domains/URLs first.
    return abuseipdb_client.check_ip(resolve_ip(target))


def virustotal_lookup(target: str) -> dict:
    # VirusTotal accepts IPs, domains and URLs directly.
    if is_ip(target):
        return virustotal_client.check_ip(target)
    if "/" in target:
        print("(A URL VirusTotal hasn't seen before is scanned first; this can take up to a minute.)")
        return virustotal_client.check_url(target)
    return virustotal_client.check_domain(target)


def run_service(title: str, lookup, target: str, fields: list[str]) -> dict | None:
    """Run one lookup, print its report and return the data (None on failure).
    A failure here never stops the other service."""
    print(f"\n=== {title} ===")
    try:
        data = lookup(target)
    except HANDLED_ERRORS as exc:
        print(f"Error: {exc}")
        return None
    for field in fields:
        if field in data:
            print(f"{field}: {data[field]}")
    return data


def main() -> None:
    target = input("Enter your URL/IP/domain: ").strip()
    abuse_data = run_service("AbuseIPDB", abuseipdb_lookup, target, ABUSEIPDB_FIELDS)
    vt_data = run_service("VirusTotal", virustotal_lookup, target, VIRUSTOTAL_FIELDS)

    level, details = overall_risk(abuse_data, vt_data)
    breakdown = ", ".join(f"{service}: {lvl}" for service, lvl in details.items())
    print(f"\nOverall risk: {level}" + (f" ({breakdown})" if breakdown else ""))


if __name__ == "__main__":
    main()