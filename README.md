# URL Reputation Checker

A small Python tool that checks the reputation of an **IP address, domain or URL** using two threat-intelligence services and combines the results into one risk level.

- **[VirusTotal API v3](https://docs.virustotal.com/reference/overview)**: results from 70+ antivirus engines and blocklists
- **[AbuseIPDB API v2](https://docs.abuseipdb.com/)**: a community-driven database of reported abusive IPs
- **Input:** URL, domain or IP
- **Output:** a report from each service plus an overall **LOW / MEDIUM / HIGH** risk level

## Features

- Accepts an IP, a domain or a full URL (domains and URLs are resolved to an IP for AbuseIPDB)
- Submits URLs that VirusTotal has never seen for scanning, then waits for the result
- Each service fails independently: if one is down or rate-limited, the other still reports
- Clients are separate, importable modules, so you can reuse them in other projects
- Easy to customise: choose which fields to show and tune the risk thresholds

## Project structure

```
url_reputation_checker/
├── main.py                # CLI: asks for input, runs both services, prints the report
├── abuseipdb_client.py    # AbuseIPDB client: check_ip(ip) -> dict
├── virustotal_client.py   # VirusTotal client: check_ip / check_domain / check_url / check_file_hash -> dict
├── risk.py                # Combines both results into a LOW / MEDIUM / HIGH level
├── utils.py               # Shared helpers: is_ip, resolve_ip
├── requirements.txt
└── .env.example           # Template for your API keys
```

## Requirements

- Python 3.10 or newer
- A free [AbuseIPDB API key](https://www.abuseipdb.com/account/api) (v2 key)
- A free [VirusTotal API key](https://www.virustotal.com/gui/my-apikey)

## Setup

1. Install the dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Copy `.env.example` to `.env` and add your keys (no quotes, no spaces around `=`):

   ```
   ABUSEIPDB_API_KEY=your_abuseipdb_key_here
   VIRUSTOTAL_API_KEY=your_virustotal_key_here
   ```

3. Add `.env` to your `.gitignore` so your keys are never committed.

## Usage

```bash
python main.py
```

Enter an IP, domain or URL when prompted. Example (values are illustrative):

```
Enter your URL/IP/domain: 8.8.8.8

=== AbuseIPDB ===
ipAddress: 8.8.8.8
abuseConfidenceScore: 0
countryCode: US
isp: Google LLC
totalReports: 0

=== VirusTotal ===
last_analysis_stats: {'malicious': 0, 'suspicious': 0, 'harmless': 70, 'undetected': 20}
reputation: 500
country: US
as_owner: GOOGLE

Overall risk: LOW (AbuseIPDB: LOW, VirusTotal: LOW)
```

### Use the clients in your own code

```python
from virustotal_client import check_domain
from abuseipdb_client import check_ip
from risk import overall_risk

abuse = check_ip("8.8.8.8")
vt = check_domain("example.com")
level, details = overall_risk(abuse, vt)
```

## How the risk level works

Each service gets its own level, and the overall level is the **highest** of them. The default thresholds are at the top of `risk.py`:

| Level  | AbuseIPDB `abuseConfidenceScore` | VirusTotal `last_analysis_stats` |
|--------|----------------------------------|----------------------------------|
| HIGH   | 75 or more                       | 5 or more engines say malicious  |
| MEDIUM | 25 or more                       | any malicious or suspicious flag |
| LOW    | below 25                         | no flags                         |

If one service fails, the level is based on the other one (the brackets show which were used). If both fail, the result is `UNKNOWN`.

The thresholds are reasonable starting points, not official values. Adjust them to suit your use case.

## Customisation

- **Change the fields shown:** edit `ABUSEIPDB_FIELDS` and `VIRUSTOTAL_FIELDS` at the top of `main.py`. Available fields are listed in the [AbuseIPDB CHECK endpoint](https://docs.abuseipdb.com/#check-endpoint) and [VirusTotal object docs](https://docs.virustotal.com/reference/ip-object).
- **Change the risk thresholds:** edit the constants at the top of `risk.py`.
- **Add another service:** create a `xyz_client.py`, add a lookup function and field list in `main.py`, and add one `run_service(...)` line in `main()`.

## Limits and notes

- **VirusTotal Public API:** 4 requests per minute and 500 per day. It must not be used in commercial products or services. URL scans wait 15 seconds between checks to stay within the rate limit.
- **AbuseIPDB free tier:** 1,000 `check` requests per day.
- **Domains and URLs:** AbuseIPDB only sees the single IP the domain resolves to, so treat the result as a hint, not a verdict.
- **New sites:** a low score on a brand-new site doesn't prove it is safe, since detection can lag behind new threats.
- **Privacy:** scanning a URL submits it to VirusTotal, where it may be visible to other VirusTotal users. Don't scan private or internal URLs.
- **Not a security guarantee:** this tool gives an indication of reputation. Always use your own judgement.