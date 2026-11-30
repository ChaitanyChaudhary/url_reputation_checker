# VirusTotal client (Public API: 4 requests/min, 500/day).

import base64
import os
import time

import requests
from dotenv import load_dotenv

load_dotenv()

BASE_URL = "https://www.virustotal.com/api/v3"


class NotFoundError(RuntimeError):
    """VirusTotal has no record for the requested object (HTTP 404)."""


def _request(method: str, path: str, api_key: str | None = None, **kwargs) -> dict:
    # Call a VirusTotal v3 endpoint and return the response's 'data' object.
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        raise ValueError("VirusTotal API key not found. Set VIRUSTOTAL_API_KEY in your .env file.")

    response = requests.request(
        method, f"{BASE_URL}/{path}", headers={"x-apikey": api_key}, timeout=15, **kwargs
    )
    if response.status_code == 404:
        raise NotFoundError("VirusTotal has no record of this item yet.")
    if not response.ok:
        raise RuntimeError(f"VirusTotal error {response.status_code}: {response.text}")
    return response.json()["data"]


def _get(path: str) -> dict:
    # GET an object and return its 'attributes' dict.
    return _request("GET", path)["attributes"]


def check_ip(ip: str) -> dict:
    return _get(f"ip_addresses/{ip}")


def check_domain(domain: str) -> dict:
    return _get(f"domains/{domain}")


def check_file_hash(file_hash: str) -> dict:
    return _get(f"files/{file_hash}")  # md5, sha1 or sha256


def check_url(url: str, scan_if_missing: bool = True, poll_interval: int = 15, max_polls: int = 8) -> dict:
    """Return the report for a URL. If VirusTotal has never seen it, submit it for
    scanning, wait until the analysis completes, then return the fresh report."""
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")  # VT URL identifier
    try:
        return _get(f"urls/{url_id}")
    except NotFoundError:
        if not scan_if_missing:
            raise

    analysis_id = _request("POST", "urls", data={"url": url})["id"]
    for _ in range(max_polls):
        time.sleep(poll_interval)  # also keeps us under the free 4 requests/minute limit
        if _get(f"analyses/{analysis_id}")["status"] == "completed":
            return _get(f"urls/{url_id}")
    raise RuntimeError("VirusTotal scan is still running. Try again in a minute.")