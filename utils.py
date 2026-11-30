# Small helpers shared by the reputation clients.

import ipaddress
import socket
from urllib.parse import urlparse


def is_ip(value: str) -> bool:
    # Return True if value is a valid IPv4/IPv6 address.
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def resolve_ip(target: str) -> str:
    # Return an IP address for a domain or URL.
    if is_ip(target):
        return target
    host = urlparse(target if "://" in target else f"//{target}").hostname or target
    return socket.gethostbyname(host)