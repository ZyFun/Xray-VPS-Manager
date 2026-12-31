"""Общий разбор адресов для исключений и глобальных блокировок."""

import fnmatch
import ipaddress
import re
from urllib.parse import urlparse

from xray_vps_manager.xray.accesslog import parse_target


VALUE_RE = re.compile(r"[A-Za-z0-9_.:*?/-]+")
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _ipv6_mask(value: str) -> bool:
    # В доменной маске числовой порт уже снят. Двоеточие может остаться
    # только внутри маски IPv6, в том числе с IPv4 в последней части.
    if "*" not in value and "?" not in value:
        return False
    prefix, _, last = value.rpartition(":")
    if not prefix and not value.startswith((":*", ":?")):
        return False
    if not re.fullmatch(r"[0-9a-f:*?]*", prefix):
        return False
    if "." not in last:
        return bool(re.fullmatch(r"[0-9a-f*?]+", last)) if last else ":" in prefix

    # В ::f*.0.* звёздочка покрывает и конец IPv6, и начало IPv4.
    # Вопросительный знак тоже может совпадать с разделителем — двоеточием или точкой.
    tail = re.sub(r"^[0-9a-f*?]*\*", "*", last)
    tail = re.sub(r"^[0-9a-f?]*[a-f][0-9]*\?", "", tail)
    if "*" not in tail and tail.count(".") + tail.count("?") < 3:
        return False
    return bool(re.fullmatch(r"[0-9*?]+(?:\.[0-9*?]+){1,3}", tail))


def ip_key(value: str) -> str:
    """Сравниваем разные записи IPv6, сохраняя исходные ключи правил."""
    if ":" in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return value


def host_for_match(host: str) -> str:
    value = str(host or "").strip().lower()
    if value.startswith("["):
        address, closing, suffix = value[1:].partition("]")
        if closing and not suffix:
            return address
        if closing and suffix.startswith(":") and suffix[1:].isdigit():
            if _ipv6_mask(address):
                return address
            try:
                ipaddress.ip_address(address)
            except ValueError:
                return value
            return address
        return value
    if "/" not in value and value.count(":") == 1:
        address, port = value.rsplit(":", 1)
        if port.isdigit():
            value = address
    return value


def matches_host(item: dict, host: str, *, blocklist: bool) -> bool:
    value = item.get("value", "")
    kind = item.get("kind", "")
    host_value = host_for_match(host)
    if not value or not host_value:
        return False
    if kind == "cidr":
        try:
            return ipaddress.ip_address(host_value) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    if kind == "ip":
        return ip_key(host_value) == ip_key(value)
    if kind == "mask":
        return fnmatch.fnmatchcase(host_value, value)
    if not blocklist:
        return host_value == value
    if kind == "domain":
        return host_value == value or host_value.endswith("." + value)
    return False


def block_matches_host(item: dict, host: str) -> bool:
    return matches_host(item, host, blocklist=True)


def normalize_value(value: str, *, blocklist: bool) -> str:
    label = "Blocklist value" if blocklist else "Exception value"
    raw = str(value or "").strip()
    if not raw:
        raise ValueError(f"{label} must not be empty.")

    if "://" in raw:
        parsed = urlparse(raw)
        # hostname молча отбрасывает ошибочный порт. Свойство port проверяет
        # число и диапазон, но считает пустой суффикс отсутствием порта.
        if parsed.port is None and parsed.netloc.endswith(":"):
            raise ValueError(f"{label} URL port must not be empty.")
        raw = parsed.hostname or raw
    elif raw.startswith(("tcp:[", "udp:[")):
        # Сохраняем скобки до общего разбора, чтобы не принять часть IPv6 за порт.
        raw = raw.split(":", 1)[1]
    elif raw.startswith(("tcp:", "udp:")):
        _network, host, port = parse_target(raw)
        extra_port = host.count(":") == 1 and not _ipv6_mask(host.lower())
        if not blocklist and (raw.endswith(":") or (port and not port.isdigit()) or extra_port):
            raise ValueError("Exception port must be numeric.")
        raw = host or raw

    if blocklist and raw.lower().startswith(("domain:", "full:")):
        raw = raw.split(":", 1)[1]

    raw = host_for_match(raw).strip()
    if not raw:
        raise ValueError(f"{label} must contain a domain, IP, CIDR, or wildcard mask.")
    if not VALUE_RE.fullmatch(raw):
        subject = "Blocklist value" if blocklist else "Exception"
        raise ValueError(f"{subject} may contain only letters, digits, dot, dash, underscore, *, ?, /, and :.")
    return raw


def classify_value(value: str, *, blocklist: bool, fatal: bool) -> tuple[str, str]:
    normalized = normalize_value(value, blocklist=blocklist)
    if "/" in normalized:
        try:
            network = ipaddress.ip_network(normalized, strict=False)
        except ValueError:
            if not fatal:
                raise
            subject = "block" if blocklist else "exception"
            raise ValueError(f"CIDR {subject} must be a valid IP network, for example 203.0.113.0/24.")
        # В блокировках исходная строка служит ключом правила Xray.
        return (normalized if blocklist else str(network)), "cidr"
    try:
        address = ipaddress.ip_address(normalized)
        return (normalized if blocklist else str(address)), "ip"
    except ValueError:
        pass
    if blocklist and ":" in normalized:
        raise ValueError("Blocklist value is not a valid IP address or domain.")
    if "*" in normalized or "?" in normalized:
        if ":" in normalized and not _ipv6_mask(normalized):
            raise ValueError("Exception port must be numeric.")
        if not blocklist and not any(char.isalnum() for char in normalized):
            raise ValueError("Exception mask must contain at least one letter or digit.")
        return normalized, "mask"
    if not blocklist and (len(normalized) > 253 or not all(HOST_LABEL.fullmatch(s) for s in normalized.split("."))):
        raise ValueError("Exception domain must be a valid hostname.")
    return normalized, "domain"
