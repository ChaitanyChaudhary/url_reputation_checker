# AbuseIPDB API(v2) client.

import os

import requests
from dotenv import load_dotenv

load_dotenv()

API_URL = "https://api.abuseipdb.com/api/v2/check"


def check_ip(ip: str, api_key: str | None = None, max_age_days: int = 90) -> dict:
    # Return the full AbuseIPDB result (a dictionary) for an IP address.
    api_key = api_key or os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise ValueError("AbuseIPDB API key not found. Set ABUSEIPDB_API_KEY in your .env file.")

    response = requests.get(
        API_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": max_age_days},
        timeout=10,
    )
    if not response.ok:
        raise RuntimeError(f"AbuseIPDB error {response.status_code}: {response.text}")
    return response.json()["data"]