"""Project a single unfiltered archive page into public HTTP authority groups."""

import ipaddress
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

LIMIT = 100
_SAFE_INTEGER = 2**53 - 1
_AUTHORITY = re.compile(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?", re.ASCII)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_CONTROL = re.compile(r"[\x00-\x20\x7f\\]|%(?:0[0-9a-f]|1[0-9a-f]|7f)", re.I)


def _authority(url):
    if not isinstance(url, str) or len(url) > 8192 or _CONTROL.search(url):
        return None
    try:
        parts = urlsplit(url)
        match = _AUTHORITY.fullmatch(parts.netloc)
        if parts.scheme not in ("http", "https") or not match:
            return None
        host = match[1].lower().removesuffix(".")
        if host.startswith("["):
            address = ipaddress.IPv6Address(host[1:-1])
            if address.ipv4_mapped is None:
                host = f"[{address}]"
            else:
                # Browsers serialize mapped IPv4 as two hexadecimal groups.
                high, low = divmod(int(address.ipv4_mapped), 1 << 16)
                host = f"[::ffff:{high:x}:{low:x}]"
        elif re.fullmatch(r"[0-9.]+", host):
            host = str(ipaddress.IPv4Address(host))
        elif (
            len(host) > 253
            or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.rsplit(".", 1)[-1])
            or not all(_LABEL.fullmatch(label) for label in host.split("."))
        ):
            return None
        port = parts.port if match[2] else (443 if parts.scheme == "https" else 80)
        return (parts.scheme, host, port) if port else None
    except ValueError:
        return None


def _integer(value):
    return type(value) is int and 0 <= value <= _SAFE_INTEGER


def project_observations(page, run_id, job_id):
    entries, search = page["entries"], page["search"]
    if not isinstance(entries, (list, tuple)) or not isinstance(search, Mapping):
        raise ValueError("invalid traffic page")
    n, matched, pin = len(entries), page["matched_total"], search["as_of_seq"]
    missing = search["storage"] == "not_configured"
    if (
        page["run_id"] != run_id
        or search["coverage"] != "complete"
        or search["storage"] not in ("available", "not_configured")
        or any(
            not _integer(v) or v != n
            for v in (page["total"], page["returned_count"], search["scanned"])
        )
        or (missing and (matched is not None or pin is not None or n))
        or (
            not missing
            and (
                not _integer(matched)
                or not _integer(pin)
                or matched > pin
                or n != min(LIMIT, matched)
            )
        )
        or page["has_more"] is not (not missing and matched > n)
    ):
        raise ValueError("inconsistent traffic coverage")
    hosts, services = {}, {}
    copies = omitted = previous = 0
    for row in entries:
        if row.run_id != run_id or not _integer(row.seq) or not previous < row.seq <= pin:
            raise ValueError("inconsistent traffic sequence")
        previous = row.seq
        if row.source in ("reference", "assessment"):
            copies += 1
            continue
        request = row.record.get("request")
        authority = _authority(row.url)
        if (
            row.source not in ("proxy", "tool")
            or not authority
            or (
                request is not None
                and (not isinstance(request, Mapping) or request.get("url") != row.url)
            )
        ):
            omitted += 1
            continue
        scheme, host, port = authority
        status = row.status_code
        response = row.record.get("response")
        if response is not None and (
            not isinstance(response, Mapping)
            or type(response.get("status")) is not int
            or response["status"] != status
        ):
            status = None
        first = {
            "host": host,
            "first_seq": row.seq,
            "count": 0,
            "status": status if type(status) is int and 100 <= status <= 599 else None,
        }
        hosts.setdefault(host, dict(first))["count"] += 1
        services.setdefault(authority, dict(first, scheme=scheme, port=port))["count"] += 1

    if not missing and (
        previous + (matched - n) > pin or (not page["has_more"] and previous != pin)
    ):
        raise ValueError("inconsistent final traffic sequence")
    coverage = "complete"
    if missing:
        coverage = "not_captured"
    elif page["has_more"] or omitted:
        coverage = "partial"
    return {
        "run_id": run_id,
        "job_id": job_id,
        "as_of_seq": pin,
        "matched_total": matched,
        "coverage": coverage,
        "storage": search["storage"],
        "eligible": n - copies - omitted,
        "inspected": n,
        "excluded_copies": copies,
        "omitted": omitted,
        "hosts": list(hosts.values()),
        "services": list(services.values()),
    }
