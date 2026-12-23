"""Validate the configured browser origin and select its WebAuthn RP ID."""
import ipaddress
import re
from urllib.parse import urlsplit

DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def origin_config(value):
    if not isinstance(value, str) or not re.fullmatch(r"https?://[a-z0-9.:[\]-]+", value):
        raise ValueError("Invalid demo origin")
    parts = urlsplit(value)
    host = parts.hostname
    if not host or parts.netloc.endswith(":") or parts.port == 0:
        raise ValueError("Invalid demo origin")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("Invalid demo hostname") from None
        if "[" in parts.netloc or re.fullmatch(r"[0-9]+|0x[0-9a-f]*", host.rsplit(".", 1)[-1]):
            raise ValueError("Invalid demo hostname") from None
    else:
        return value, None
    return value, host if parts.scheme == "https" or host == "localhost" else None
