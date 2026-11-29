"""Модели Caddy и чистые операции над конфигурацией."""

import re
from dataclasses import dataclass, field
from enum import Enum, auto
from ipaddress import IPv6Address, ip_address
from pathlib import Path

DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+$")
TLS_VERSIONS = {"default", "tls1.2", "tls1.3"}
REVERSE_PROXY_RE = re.compile(
    r"reverse_proxy(?:\s+@[A-Za-z0-9_.-]+)?\s+(?P<scheme>h2c://)?127\.0\.0\.1:(?P<port>[0-9]+)"
)
PATH_MATCHER_RE = re.compile(r"^\s*@[A-Za-z0-9_.-]+\s+path\s+(?P<path>/\S+)\s*(?:#.*)?$", re.MULTILINE)
PROTOCOLS_RE = re.compile(r"protocols[ \t]+(?P<min>tls1\.[23])(?:[ \t]+(?P<max>tls1\.[23]))?")
PROTOCOLS_LINE_RE = re.compile(r"^\s*protocols\s+tls1\.[23]\s+tls1\.[23]\s*(?:#.*)?$")
CADDY_HEREDOC_PATTERN = r'<<(?P<heredoc_marker>[A-Za-z0-9_-]+)\r?\n(?s:.*?)^[ \t]*(?P=heredoc_marker)'
_CADDY_TOKENS_RE = re.compile(
    rf'#[^\n]*|\n|"(?:\\[\s\S]|[^"\\])*"|`[^`]*`|{CADDY_HEREDOC_PATTERN}|\S+', re.MULTILINE,
)
ROOT_DIRECTIVE_RE = re.compile(r"(?m)^\s*root\s+(?:\*\s+)?(?P<path>/\S+)")


@dataclass(frozen=True)
class SiteConfig:
    path: Path
    domain: str
    local_port: int | None
    tls_min_version: str
    tls_max_version: str
    modified_at: str = ""
    upstream_transport: str = "xhttp"
    match_path: str = ""


@dataclass(frozen=True)
class TlsVersionChoice:
    key: str
    label: str
    tls_min_version: str
    tls_max_version: str


@dataclass(frozen=True)
class SiteWriteResult:
    path: Path
    backup: Path | None


class PublicListener(Enum):
    ABSENT = auto()
    UNVERIFIED = auto()
    CONFIRMED = auto()


@dataclass(frozen=True)
class SiteProxyRoute:
    listeners: tuple[str, ...]
    upstream_ports: frozenset[int]
    incomplete: bool

    def listens_on(self, port: int) -> bool:
        return any(address.rpartition(":")[2] == str(port) for address in self.listeners)

    def public_listener(self, port: int, public_host: str) -> PublicListener:
        """Оценивает привязку TCP для адреса ссылки без запроса DNS."""
        try:
            public_ip = ip_address(public_host)
        except ValueError:
            public_ip = None
        if isinstance(public_ip, IPv6Address) and public_ip.ipv4_mapped is not None:
            public_ip = public_ip.ipv4_mapped

        result = PublicListener.ABSENT
        for address in self.listeners:
            listener = re.fullmatch(r"(?:tcp(?P<version>[46])?/)?(?P<host>[^/]*):(?P<port>[0-9]+)", address)
            if listener is None or listener["port"] != str(port):
                continue
            version = listener["version"]
            if version is not None and public_ip is not None and public_ip.version != int(version):
                continue
            wildcard_matches = version is None or public_ip is not None
            host = listener["host"]
            if not host:
                if wildcard_matches:
                    return PublicListener.CONFIRMED
                result = PublicListener.UNVERIFIED
                continue
            if host.lower().rstrip(".") == "localhost":
                continue
            try:
                ip = ip_address(host.removeprefix("[").removesuffix("]"))
            except ValueError:
                result = PublicListener.UNVERIFIED
                continue
            if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_loopback:
                continue
            if ip == public_ip or (ip.is_unspecified and wildcard_matches):
                return PublicListener.CONFIRMED
            result = PublicListener.UNVERIFIED
        return result


TLS_VERSION_CHOICES: tuple[TlsVersionChoice, ...] = (
    TlsVersionChoice("default", "Caddy default", "default", "default"),
    TlsVersionChoice("tls12", "TLS 1.2", "tls1.2", "tls1.2"),
    TlsVersionChoice("tls12_13", "TLS 1.2 + TLS 1.3", "tls1.2", "tls1.3"),
    TlsVersionChoice("tls13", "TLS 1.3", "tls1.3", "tls1.3"),
)


def validate_domain(value: str) -> str:
    domain = (value or "").strip().lower()
    if not domain or "/" in domain or ":" in domain or not DOMAIN_RE.fullmatch(domain):
        raise ValueError("TLS domain must be a domain without https://, path, or port.")
    return domain


def validate_http_path(value: str | None) -> str:
    path = (value or "").strip()
    if not path.startswith("/") or any(char.isspace() for char in path) or len(path) > 256:
        raise ValueError("HTTP path must start with /, contain no spaces, and be at most 256 chars.")
    return path


def caddy_fallback_block(domain: str) -> str:
    if domain.startswith("api."):
        return (
            "    handle {\n"
            "        header Content-Type application/json\n"
            "        respond \"{\\\"error\\\":\\\"not_found\\\"}\" 404\n"
            "    }\n"
        )
    return (
        "    handle {\n"
        "        root * /usr/share/caddy\n"
        "        try_files {path} /index.html\n"
        "        file_server\n"
        "    }\n"
    )


def normalize_tls_version(value: str | None, default: str = "tls1.2") -> str:
    version = (value or default).strip().lower()
    if version not in TLS_VERSIONS:
        raise ValueError("TLS version must be one of: default, tls1.2, tls1.3")
    return version


def normalize_tls_version_pair(tls_min_version: str | None, tls_max_version: str | None) -> tuple[str, str]:
    tls_min = normalize_tls_version(tls_min_version, "tls1.2")
    tls_max = normalize_tls_version(tls_max_version, tls_min)
    if "default" in (tls_min, tls_max) and (tls_min, tls_max) != ("default", "default"):
        raise ValueError("TLS default must be selected for both min and max versions.")
    if (tls_min, tls_max) == ("tls1.3", "tls1.2"):
        raise ValueError("TLS max version must not be lower than TLS min version.")
    return tls_min, tls_max


def tls_version_choice(value: str) -> TlsVersionChoice:
    key = str(value or "").strip().lower().replace("-", "_")
    aliases = {
        "caddy": "default",
        "auto": "default",
        "tls1.2": "tls12",
        "tls12": "tls12",
        "tls_12": "tls12",
        "tls1.2+tls1.3": "tls12_13",
        "tls1.2_1.3": "tls12_13",
        "tls12_13": "tls12_13",
        "tls1.3": "tls13",
        "tls13": "tls13",
        "tls_13": "tls13",
    }
    key = aliases.get(key, key)
    for choice in TLS_VERSION_CHOICES:
        if choice.key == key:
            return choice
    raise ValueError("TLS choice must be one of: " + ", ".join(choice.key for choice in TLS_VERSION_CHOICES))


def tls_version_label(tls_min_version: str | None, tls_max_version: str | None) -> str:
    tls_min, tls_max = normalize_tls_version_pair(tls_min_version, tls_max_version)
    for choice in TLS_VERSION_CHOICES:
        if (choice.tls_min_version, choice.tls_max_version) == (tls_min, tls_max):
            return choice.label
    return f"{tls_min}..{tls_max}"


def tls_version_choice_key(tls_min_version: str | None, tls_max_version: str | None) -> str:
    tls_min, tls_max = normalize_tls_version_pair(tls_min_version, tls_max_version)
    for choice in TLS_VERSION_CHOICES:
        if (choice.tls_min_version, choice.tls_max_version) == (tls_min, tls_max):
            return choice.key
    return ""


def line_brace_delta(line: str) -> int:
    return line.count("{") - line.count("}")


def first_site_block_line_span(lines: list[str]) -> tuple[int, int]:
    start = None
    depth = 0
    for index, line in enumerate(lines):
        stripped = line.strip()
        if start is None:
            if not stripped or stripped.startswith("#"):
                continue
            if "{" in stripped:
                start = index
                depth = line_brace_delta(line)
                if depth <= 0:
                    return start, index
            continue
        depth += line_brace_delta(line)
        if depth <= 0:
            return start, index
    raise ValueError("Caddy site block not found.")


def top_level_tls_block_line_span(lines: list[str], site_start: int, site_end: int) -> tuple[int, int] | None:
    depth = line_brace_delta(lines[site_start])
    index = site_start + 1
    while index < site_end:
        stripped = lines[index].strip()
        if depth == 1 and re.fullmatch(r"tls\s*\{\s*(?:#.*)?", stripped):
            tls_start = index
            tls_depth = depth + line_brace_delta(lines[index])
            tls_end = index
            while tls_depth > 1 and tls_end < site_end:
                tls_end += 1
                tls_depth += line_brace_delta(lines[tls_end])
            if tls_depth == 1:
                return tls_start, tls_end
            raise ValueError("Caddy TLS block could not be parsed.")
        depth += line_brace_delta(lines[index])
        index += 1
    return None


@dataclass(frozen=True)
class _CaddyLine:
    tokens: list[str]
    start: int
    end: int

    def start_of_line(self, text: str) -> int:
        return text.rfind("\n", 0, self.start) + 1

    def after_line(self, text: str) -> int:
        newline = text.find("\n", self.end)
        return len(text) if newline == -1 else newline + 1


def _caddy_token_lines(text: str):
    tokens = []
    start = end = 0
    for match in _CADDY_TOKENS_RE.finditer(text):
        token = match[0]
        if token == "\n":
            if tokens:
                yield _CaddyLine(tokens, start, end)
                tokens = []
        elif not token.startswith("#"):
            if not tokens:
                start = match.start()
            tokens.append(token)
            end = match.end()
    if tokens:
        yield _CaddyLine(tokens, start, end)


def _site_header_matches(addresses: list[str], host: str | None, public_port: int) -> bool:
    if host is None:
        return True
    for address in addresses:
        name, _, port = address.removeprefix("https://").partition(":")
        port = port or "443"
        if name == host.lower() and port.isascii() and port.isdigit() and int(port) == public_port:
            return True
    return False


@dataclass
class _SiteTls:
    header: _CaddyLine
    addresses: list[str]
    tls: _CaddyLine | None = None
    tls_end: _CaddyLine | None = None
    protocols: _CaddyLine | None = None
    other_tls_directives: bool = False
    imports: list[str] = field(default_factory=list)
    tls_import: bool = False

    def imports_are_known(self, snippets: dict[str, bool]) -> bool:
        return not self.tls_import and all(snippets.get(name, False) for name in self.imports)


def _find_site_tls(text: str, host: str | None, public_port: int) -> tuple[_SiteTls, bool] | None:
    """Найти строки выбранного блока и проверить, можно ли исключить TLS в его импортах."""
    depth = 0
    current = selected = None
    snippet = None
    snippet_is_safe = False
    snippets: dict[str, bool] = {}
    address_prefix: list[str] = []
    for line in _caddy_token_lines(text):
        tokens = line.tokens
        directive = tokens[0].strip('"`')
        if any(token.startswith("<<") and "\n" not in token for token in tokens):
            return None
        if depth == 0:
            if tokens[-1].endswith(","):
                address_prefix.extend(tokens)
                continue
            if tokens[-1] == "{" and len(tokens) > 1:
                if len(tokens) == 2 and directive.startswith("(") and directive.endswith(")"):
                    snippet = directive[1:-1]
                    snippet_is_safe = True
                elif host is not None or selected is None:
                    addresses = [address for token in (*address_prefix, *tokens[:-1])
                                 for address in token.strip('"`').lower().split(",") if address]
                    if _site_header_matches(addresses, host, public_port):
                        if selected is not None:
                            return None
                        current = _SiteTls(line, addresses)
            address_prefix.clear()
        if snippet is not None and depth > 0:
            if directive in ("tls", "protocols", "import") or directive.startswith("{"):
                snippet_is_safe = False
        if current is not None and depth == 1:
            if directive == "import":
                current.imports.append(tokens[1].strip('"`') if len(tokens) > 1 else "")
            elif directive == "tls":
                if current.tls is not None:
                    return None
                current.tls = line
        if (current is not None and depth == 2 and current.tls is not None
                and current.tls.tokens[-1] == "{" and current.tls_end is None):
            if tokens == ["}"]:
                current.tls_end = line
            elif directive == "protocols":
                if current.protocols is not None:
                    return None
                current.protocols = line
            else:
                current.other_tls_directives = True
                if directive == "import":
                    current.tls_import = True
        depth += tokens.count("{") - tokens.count("}")
        if depth == 0:
            if current is not None:
                selected, current = current, None
            if snippet is not None:
                snippets[snippet] = snippets.get(snippet, True) and snippet_is_safe
                snippet = None
        elif depth < 0:
            return None
    if depth != 0 or selected is None:
        return None
    return selected, selected.imports_are_known(snippets)


def site_tls_versions(text: str, *, host: str | None = None, public_port: int = 443) -> tuple[str, str] | None:
    """Прочитать protocols выбранного сайта. None означает, что диапазон определить не удалось."""
    found = _find_site_tls(text, host, public_port)
    if found is None:
        return None
    site, imports_are_known = found
    if site.tls_import:
        return None
    if site.protocols is None:
        return ("default", "default") if imports_are_known else None
    match = PROTOCOLS_RE.fullmatch(" ".join(site.protocols.tokens))
    return (match["min"], match["max"] or "tls1.3") if match else None


def _remove_caddy_directive(text: str, line: _CaddyLine) -> str:
    after = line.after_line(text)
    if text[line.end:after].strip():
        # Комментарий после директивы остаётся на месте.
        return text[:line.start] + text[line.end:]
    return text[:line.start_of_line(text)] + text[after:]


def set_address_tls_versions_in_text(
    text: str, host: str, public_port: int, tls_min: str, tls_max: str,
) -> str:
    """Изменить только protocols или обрамляющий их TLS-блок выбранного сайта."""
    tls_min, tls_max = normalize_tls_version_pair(tls_min, tls_max)
    site, imports_are_known = _find_site_tls(text, host, public_port) or (None, False)
    if site is None or len(site.addresses) != 1 or not imports_are_known:
        raise ValueError(f"Не удалось однозначно изменить TLS сайта {host}:{public_port}.")
    protocols = f"protocols {tls_min} {tls_max}"
    if site.protocols is not None:
        if tls_min != "default":
            return text[:site.protocols.start] + protocols + text[site.protocols.end:]
        remove = [site.protocols]
        if site.tls_end is not None and len(site.tls.tokens) == 2 and not site.other_tls_directives:
            remove = [site.tls_end, site.protocols, site.tls]
        for line in remove:
            text = _remove_caddy_directive(text, line)
        return text
    if tls_min == "default":
        return text

    header = site.tls or site.header
    after = header.after_line(text)
    newline = "\r\n" if text[after - 2:after] == "\r\n" else "\n"
    indent = text[header.start_of_line(text):header.start]
    if site.tls is None:
        block = f"{indent}    tls {{{newline}{indent}        {protocols}{newline}{indent}    }}{newline}"
        return text[:after] + block + text[after:]
    if site.tls_end is None:
        block = f"{indent}    {protocols}{newline}{indent}}}{newline}"
        return text[:header.end] + " {" + text[header.end:after] + block + text[after:]
    return text[:after] + f"{indent}    {protocols}{newline}" + text[after:]


def set_site_tls_versions_in_text(text: str, tls_min_version: str | None, tls_max_version: str | None) -> str:
    tls_min, tls_max = normalize_tls_version_pair(tls_min_version, tls_max_version)
    lines = text.splitlines(keepends=True)
    if not lines:
        raise ValueError("Caddy site config is empty.")

    site_start, site_end = first_site_block_line_span(lines)
    tls_span = top_level_tls_block_line_span(lines, site_start, site_end)
    tls_indent = "    "
    protocols_indent = "        "
    protocols_line = f"{protocols_indent}protocols {tls_min} {tls_max}\n"

    if tls_span is None:
        if tls_min == "default":
            return text
        lines[site_start + 1 : site_start + 1] = [
            f"{tls_indent}tls {{\n",
            protocols_line,
            f"{tls_indent}}}\n",
            "\n",
        ]
        return "".join(lines)

    tls_start, tls_end = tls_span
    if tls_min != "default":
        for index in range(tls_start + 1, tls_end):
            if PROTOCOLS_LINE_RE.fullmatch(lines[index].strip()):
                lines[index] = protocols_line
                return "".join(lines)
        lines[tls_start + 1 : tls_start + 1] = [protocols_line]
        return "".join(lines)

    block = list(lines[tls_start : tls_end + 1])
    block = [line for index, line in enumerate(block) if index in (0, len(block) - 1) or not PROTOCOLS_LINE_RE.fullmatch(line.strip())]
    meaningful_inner = [line for line in block[1:-1] if line.strip() and not line.strip().startswith("#")]
    if meaningful_inner:
        lines[tls_start : tls_end + 1] = block
        return "".join(lines)

    del lines[tls_start : tls_end + 1]
    if tls_start < len(lines) and not lines[tls_start].strip():
        del lines[tls_start]
    return "".join(lines)


def validate_port(value: int | str) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("TLS random local port must be a number from 1 to 65535.") from exc
    if port < 1 or port > 65535:
        raise ValueError("TLS random local port must be a number from 1 to 65535.")
    return port


def site_filename(domain: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", validate_domain(domain)) + ".caddy"


def format_size(value: int) -> str:
    value = int(value or 0)
    if value < 1024:
        return f"{value}B"
    for suffix, size in (("KB", 1024), ("MB", 1024**2), ("GB", 1024**3)):
        next_size = size * 1024
        if value < next_size or suffix == "GB":
            return f"{value / size:.2f}{suffix}"
    return f"{value}B"


def _first_site_address_span(text: str) -> tuple[int, int] | None:
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.endswith("{") and not stripped.startswith("#"):
            start = offset + len(line) - len(line.lstrip())
            address = stripped[:-1].rstrip()
            return start, start + len(address)
        offset += len(line)
    return None


def first_site_address(text: str) -> str:
    span = _first_site_address_span(text)
    return text[span[0]:span[1]] if span is not None else ""


def parse_site_address(address: str) -> tuple[str, int | None]:
    match = re.fullmatch(r"([^:]+)(?::([0-9]{1,5}))?", address)
    if match and DOMAIN_RE.fullmatch(match[1]):
        port = int(match[2]) if match[2] else None
        if port is None or 1 <= port <= 65535:
            return match[1].lower(), port
    raise ValueError("Формат адреса Caddy site не поддерживается. Ожидается DOMAIN или DOMAIN:PORT.")


def replace_site_address(text: str, address: str, new_address: str) -> str:
    span = _first_site_address_span(text)
    if span is None or not address or text[span[0]:span[1]] != address:
        raise ValueError("Не удалось определить адрес выбранного блока Caddy.")
    start, end = span
    return text[:start] + new_address + text[end:]


def _route_handlers(routes):
    for route in routes:
        for handler in route.get("handle", []):
            if handler.get("handler") == "subroute":
                yield from _route_handlers(handler.get("routes", []))
            else:
                yield handler


def _site_proxy_route(listeners, route) -> SiteProxyRoute:
    ports = set()
    incomplete = False
    for handler in _route_handlers((route,)):
        if handler.get("handler") == "invoke":
            incomplete = True
        if handler.get("handler") != "reverse_proxy":
            continue
        if handler.get("dynamic_upstreams") or handler.get("handle_response"):
            incomplete = True
        for upstream in handler.get("upstreams", []):
            dial = re.fullmatch(r"(?:tcp/)?127\.0\.0\.1:([0-9]+)", upstream.get("dial", ""))
            if dial:
                ports.add(int(dial[1]))
            else:
                incomplete = True
    return SiteProxyRoute(tuple(listeners), frozenset(ports), incomplete)


def _matches_host(pattern: str, domain: str) -> bool:
    labels = pattern.lower().split(".")
    domain_labels = domain.lower().split(".")
    return len(labels) == len(domain_labels) and all(
        label == "*" or label == expected for label, expected in zip(labels, domain_labels)
    )


def _site_proxy_routes(adapted: dict, domain: str, *, include_fallbacks: bool = False):
    servers = adapted.get("apps", {}).get("http", {}).get("servers", {})
    for server in servers.values():
        for route in server.get("routes", []):
            matchers = route.get("match") or ({},)
            if include_fallbacks:
                matched = any(
                    "host" not in matcher or any(_matches_host(host, domain) for host in matcher["host"])
                    for matcher in matchers
                )
            else:
                matched = any(domain in matcher.get("host", []) for matcher in matchers)
            if matched:
                yield _site_proxy_route(server.get("listen", []), route)


def site_rename_routes(
    adapted: dict, domain: str, previous_domain: str, *, public_port: int | None = None,
) -> tuple[SiteProxyRoute, tuple[SiteProxyRoute, ...]]:
    """Маршруты переименованного site и оставшихся блоков прежнего домена."""
    selected = [
        route for route in _site_proxy_routes(adapted, domain)
        if public_port is None or route.listens_on(public_port)
    ]
    if len(selected) > 1:
        raise ValueError(f"Новый домен {domain} используется в нескольких блоках Caddy.")
    renamed = selected[0] if selected else SiteProxyRoute((), frozenset(), incomplete=True)
    return renamed, tuple(_site_proxy_routes(adapted, previous_domain, include_fallbacks=True))


def first_path_matcher_path(text: str) -> str:
    inline_match = PATH_MATCHER_RE.search(text)
    if inline_match:
        return inline_match.group("path")

    lines = text.splitlines()
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if not re.fullmatch(r"@[A-Za-z0-9_.-]+\s*\{", stripped):
            index += 1
            continue
        depth = line_brace_delta(lines[index])
        index += 1
        while index < len(lines) and depth > 0:
            inner = lines[index].strip()
            if inner.startswith("path "):
                parts = inner.split()
                if len(parts) >= 2:
                    return parts[1]
            depth += line_brace_delta(lines[index])
            index += 1
    return ""


def xhttp_route_match_path(route_path: str) -> str:
    path = validate_http_path(route_path)
    return path if path.endswith("*") else f"{path}*"


def normalized_site_match_path(path: str, upstream_transport: str) -> str:
    if upstream_transport == "xhttp" and path.endswith("*"):
        return path[:-1]
    return path


def format_site_config_conflict(site: SiteConfig) -> str:
    upstream = f"127.0.0.1:{site.local_port}" if site.local_port else "unknown upstream"
    route = f", path={site.match_path}" if site.match_path else ""
    return f"{site.path} ({upstream}, transport={site.upstream_transport}{route})"


def caddy_site_block(
    domain: str,
    local_port: int,
    *,
    tls_min_version: str = "tls1.2",
    tls_max_version: str = "tls1.2",
    upstream_transport: str = "xhttp",
    route_path: str = "",
) -> str:
    domain = validate_domain(domain)
    tls_min_version, tls_max_version = normalize_tls_version_pair(tls_min_version, tls_max_version)
    upstream_transport = (upstream_transport or "xhttp").strip().lower()
    if upstream_transport not in ("xhttp", "http"):
        raise ValueError("Caddy upstream transport must be xhttp or http.")
    if route_path:
        route_path = validate_http_path(route_path)
    tls_block = ""
    if tls_min_version != "default":
        tls_block = (
            "    tls {\n"
            f"        protocols {tls_min_version} {tls_max_version}\n"
            "    }\n\n"
        )
    upstream = f"h2c://127.0.0.1:{local_port}" if upstream_transport == "xhttp" else f"127.0.0.1:{local_port}"
    fallback_block = caddy_fallback_block(domain)
    if route_path and upstream_transport == "http":
        proxy_block = (
            "    @xray_path {\n"
            f"        path {route_path}\n"
            "        header Connection *Upgrade*\n"
            "        header Upgrade websocket\n"
            "    }\n"
            "    handle @xray_path {\n"
            f"        reverse_proxy {upstream}\n"
            "    }\n"
            "\n"
            f"{fallback_block}"
        )
    elif route_path:
        match_path = xhttp_route_match_path(route_path)
        proxy_block = (
            f"    @xray_path path {match_path}\n"
            "    handle @xray_path {\n"
            f"        reverse_proxy {upstream}\n"
            "    }\n"
            "\n"
            f"{fallback_block}"
        )
    else:
        proxy_block = f"    reverse_proxy {upstream}\n"
    return (
        f"{domain} {{\n"
        f"{tls_block}"
        f"{proxy_block}"
        "}\n"
    )
