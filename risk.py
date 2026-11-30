# Turn AbuseIPDB and VirusTotal results into one LOW / MEDIUM / HIGH risk level.

LEVELS = ["LOW", "MEDIUM", "HIGH"]  # ordered from least to most risky

# Thresholds: tune these to be stricter or more relaxed.
ABUSEIPDB_HIGH = 75    # abuseConfidenceScore >= 75  -> HIGH
ABUSEIPDB_MEDIUM = 25  # abuseConfidenceScore >= 25  -> MEDIUM
VIRUSTOTAL_HIGH = 5    # >= 5 engines flag it as malicious -> HIGH
                       # any malicious/suspicious flag     -> MEDIUM


def abuseipdb_level(data: dict) -> str:
    score = data.get("abuseConfidenceScore", 0)
    if score >= ABUSEIPDB_HIGH:
        return "HIGH"
    return "MEDIUM" if score >= ABUSEIPDB_MEDIUM else "LOW"


def virustotal_level(data: dict) -> str:
    stats = data.get("last_analysis_stats", {})
    malicious, suspicious = stats.get("malicious", 0), stats.get("suspicious", 0)
    if malicious >= VIRUSTOTAL_HIGH:
        return "HIGH"
    return "MEDIUM" if malicious or suspicious else "LOW"


def overall_risk(abuseipdb_data: dict | None = None, virustotal_data: dict | None = None):
    """Return (overall_level, {service: level}). Overall = the highest level found.
    Services that failed (None) are skipped; if both failed the level is UNKNOWN."""
    levels = {}
    if abuseipdb_data:
        levels["AbuseIPDB"] = abuseipdb_level(abuseipdb_data)
    if virustotal_data:
        levels["VirusTotal"] = virustotal_level(virustotal_data)
    if not levels:
        return "UNKNOWN", levels
    return max(levels.values(), key=LEVELS.index), levels