"""Helpers for named Xray cascade outbounds."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray.config import (
    effective_routing_field, json_field, json_string_field, literal_port_ranges, probe_outbounds, routing_member,
    routing_rule_list,
)

CASCADE_TAG_PREFIX = "cascade-"
DEFAULT_CASCADE_NAME = "upstream"
LEGACY_CASCADE_TAG = "cascade-upstream"
DIRECT_TAG = "direct"
BLOCKED_TAG = "blocked"
API_TAG = "api"
WARP_OUTBOUND_TAG = "warp-out"
TELEGRAM_SOCKS_TAG = "telegram-bot-socks"
TELEGRAM_SOCKS_HOST = "127.0.0.1"
TELEGRAM_SOCKS_PORT = 10810

NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
MANAGED_CATCHALL_FIXED_TAGS = {DIRECT_TAG, WARP_OUTBOUND_TAG}


def normalize_cascade_name(value: str | None, default: str = DEFAULT_CASCADE_NAME) -> str:
    name = (value or default).strip()
    if name.startswith(CASCADE_TAG_PREFIX):
        name = name[len(CASCADE_TAG_PREFIX):]
    name = name.lower()
    if not NAME_RE.fullmatch(name):
        raise ValueError("Cascade name must use 1-32 chars: a-z, 0-9, dash, underscore; first char must be a letter or digit.")
    return name


def cascade_tag(name: str | None = None) -> str:
    return f"{CASCADE_TAG_PREFIX}{normalize_cascade_name(name)}"


def is_cascade_tag(tag: str | None) -> bool:
    return str(tag or "").startswith(CASCADE_TAG_PREFIX)


def cascade_name_from_tag(tag: str | None) -> str:
    text = str(tag or "")
    if is_cascade_tag(text):
        return text[len(CASCADE_TAG_PREFIX):]
    return ""


def routing_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    section, key = routing_member(config, "domainStrategy")
    section.setdefault(key, "IPIfNonMatch")
    return routing_rule_list(config)


def rule_values(rule: dict[str, Any], key: str) -> list[Any]:
    value = rule.get(key, [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    return []


def _xhttp_download_dialer(stream: dict) -> str:
    if str(json_field(stream, "network") or "").lower() not in {"xhttp", "splithttp"}:
        return ""
    transport = json_field(stream, "xhttpSettings")
    if transport is None:
        transport = json_field(stream, "splithttpSettings")
    # В Xray extra заменяет расширенные настройки внешнего транспорта.
    extra = json_field(transport, "extra")
    download = json_field(extra if extra is not None else transport, "downloadSettings")
    return json_string_field(json_field(download, "sockopt"), "dialerProxy")


def referenced_outbound_tags(config: dict, *, balancers: Iterable[dict] | None = None) -> set[str]:
    """Зависимости outbound и запасные маршруты балансеров."""
    if balancers is None:
        balancers = effective_routing_field(config, "balancers") or ()
    tags = {balancer_fallback_tag(item) for item in balancers}
    for outbound in json_field(config, "outbounds") or ():
        tags.add(json_string_field(json_field(outbound, "proxySettings"), "tag"))
        stream = json_field(outbound, "streamSettings") or {}
        tags.add(json_string_field(json_field(stream, "sockopt"), "dialerProxy"))
        tags.add(_xhttp_download_dialer(stream))
    return {tag for tag in tags if tag}


def balancer_fallback_tag(balancer: dict) -> str:
    return json_string_field(balancer, "fallbackTag")


def balancer_may_use_default(balancer: dict, *, has_candidates: bool) -> bool:
    """Может ли ошибка выбора передать запрос физически первому выходу Xray."""
    if balancer_fallback_tag(balancer):
        return False
    if not has_candidates:
        return True
    # Без fallback стратегии random и roundRobin выбирают существующего
    # кандидата без фильтрации по данным observatory.
    strategy_type = ""
    for key, strategy in balancer.items():
        if key.casefold() != "strategy" or strategy is None:
            continue
        if not isinstance(strategy, dict):
            return True
        # Go дополняет вложенный struct, оставляя прежний Type при null или отсутствии поля.
        strategy_type = json_string_field(strategy, "type", strategy_type)
    return strategy_type.lower() not in {"", "random", "roundrobin"}


_RULE_METADATA = {"type", "network", "outboundtag", "balancertag", "ruletag", "webhook"}
_LIST_FILTERS = {"user", "domain", "domains", "ip", "source", "sourceIP", "localIP", "inboundTag",
                 "protocol", "process", "localOS"}
_PORT_FILTERS = {"port", "localPort", "sourcePort", "vlessRoute"}
_RULE_FILTERS = {key.casefold(): key for key in _LIST_FILTERS | _PORT_FILTERS | {"network", "attrs"}}
# SOCKS передаёт порт назначения как uint16. У принятого TCP-сокета sourcePort
# ненулевой, localPort известен из входа, а VLESS route у SOCKS-сессии равен нулю.
_TELEGRAM_PORT_BOUNDS = {
    "port": (0, 65535), "sourcePort": (1, 65535),
    "localPort": (TELEGRAM_SOCKS_PORT, TELEGRAM_SOCKS_PORT), "vlessRoute": (0, 0),
}


def is_empty_rule_filter(key: str, value: Any) -> bool:
    return ((key in _LIST_FILTERS and value in (None, []))
            or (key == "attrs" and value in (None, {}))
            or (key in _PORT_FILTERS and value is None))


def is_xray_catchall_rule(rule: dict[str, Any], tag: str | None = None, *, inbound_tag: str | None = None) -> bool:
    """Покрывает ли правило весь трафик, при указании входа — весь трафик этого входа."""
    if json_string_field(rule, "type", "field") != "field":
        return False
    outbound = json_string_field(rule, "outboundTag")
    if tag and outbound != tag:
        return False
    filters = routing_rule_filters(rule)
    matches_inbound = inbound_tag is not None and inbound_tag in (filters.get("inboundTag") or ())
    networks = filters.pop("network", None)
    if matches_inbound and networks in (None, []):
        networks = ["tcp", "udp"]
    if not isinstance(networks, list) or not all(isinstance(network, str) for network in networks):
        return False
    # Xray не убирает пробелы и делит по запятым только строку, а не элементы списка.
    if {network.lower() for network in networks} != {"tcp", "udp"}:
        return False
    # Xray создаёт фильтры списков и attrs только при наличии элементов. Даже пустая
    # строка в user — элемент списка. Порт создаёт условие при любом значении, кроме null.
    if any(key.casefold() not in _RULE_METADATA and key.casefold() not in _RULE_FILTERS for key in rule):
        return False
    for key, value in filters.items():
        if key == "inboundTag" and matches_inbound:
            continue
        if not is_empty_rule_filter(key, value):
            return False
    return bool(outbound or json_string_field(rule, "balancerTag"))


is_catchall_rule = is_xray_catchall_rule


def effective_catchall_rule(config: dict[str, Any]) -> dict[str, Any] | None:
    rules = effective_routing_field(config, "rules") or []
    return next((rule for rule in rules if is_xray_catchall_rule(rule)), None)


def effective_catchall_tag(config: dict[str, Any]) -> str:
    return json_string_field(effective_catchall_rule(config), "outboundTag")


current_catchall_tag = effective_catchall_tag


def effective_balancer_tag(config: dict[str, Any]) -> str:
    rule = effective_catchall_rule(config)
    return json_string_field(rule, "balancerTag") if not json_string_field(rule, "outboundTag") else ""


def cascade_outbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Представление для чтения с фактическим тегом Xray без изменения исходного конфига."""
    # При повторе секции Outbounds предыдущий слот может дать тег даже для null.
    if sum(key.casefold() == "outbounds" for key in config) > 1:
        return [item for item in probe_outbounds(config) if is_cascade_tag(item.get("tag"))]
    result = []
    for outbound in json_field(config, "outbounds") or ():
        tag = json_string_field(outbound, "tag")
        if is_cascade_tag(tag):
            result.append(outbound if outbound.get("tag") == tag else {**outbound, "tag": tag})
    return result


def cascade_tags(config: dict[str, Any]) -> list[str]:
    return [outbound["tag"] for outbound in cascade_outbounds(config)]


def cascade_outbound(config: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for outbound in cascade_outbounds(config):
        if outbound.get("tag") == tag:
            return outbound
    return None


def first_cascade_tag(config: dict[str, Any]) -> str:
    tags = cascade_tags(config)
    return tags[0] if tags else ""


def effective_cascade_tag(config: dict[str, Any]) -> str:
    """Каскад из первого глобального правила Xray."""
    tag = effective_catchall_tag(config)
    if is_cascade_tag(tag) and cascade_outbound(config, tag):
        return tag
    return ""


active_cascade_tag = effective_cascade_tag


def available_cascade_history(config: dict[str, Any], history: tuple[str, ...]) -> tuple[str, ...]:
    available = set(cascade_tags(config))
    return tuple(tag for tag in history if tag in available)


def applied_cascade_history(config: dict[str, Any], history: tuple[str, ...]) -> tuple[str, ...]:
    recent = available_cascade_history(config, history)
    active = effective_cascade_tag(config)
    return (active, *(tag for tag in recent if tag != active)) if active else recent


def selected_cascade_tag(config: dict[str, Any], history: tuple[str, ...] = ()) -> str:
    active = active_cascade_tag(config)
    if active:
        return active
    recent = available_cascade_history(config, history)
    return recent[0] if recent else first_cascade_tag(config)


def active_cascade_outbound(config: dict[str, Any]) -> dict[str, Any] | None:
    tag = active_cascade_tag(config)
    return cascade_outbound(config, tag) if tag else None


def ensure_direct_first(config: dict[str, Any]) -> bool:
    """Keep direct the first outbound: Xray sends traffic that matches no rule to the first outbound."""
    outbounds = config.setdefault("outbounds", [])
    index = next((index for index, outbound in enumerate(outbounds) if outbound.get("tag") == DIRECT_TAG), None)
    if index == 0:
        return False
    outbounds.insert(0, outbounds.pop(index) if index is not None else {"tag": DIRECT_TAG, "protocol": "freedom"})
    return True


def ensure_direct_outbound(config: dict[str, Any]) -> dict[str, Any]:
    ensure_direct_first(config)
    return config["outbounds"][0]


def default_outbound(config: dict[str, Any]) -> dict[str, Any] | None:
    """Outbound for traffic that matches no routing rule: Xray uses the first one."""
    outbounds = config.get("outbounds") or []
    return outbounds[0] if outbounds else None


def default_route_label(config: dict[str, Any]) -> str:
    outbound = default_outbound(config) or {}
    return f"default {outbound.get('tag') or DIRECT_TAG}"


def effective_route_label(config: dict[str, Any]) -> str:
    rule = effective_catchall_rule(config)
    if rule is None:
        return default_route_label(config)
    return json_string_field(rule, "outboundTag") or f"balancer {json_string_field(rule, 'balancerTag')}"


def ensure_blocked_outbound(config: dict[str, Any]) -> dict[str, Any]:
    outbounds = config.setdefault("outbounds", [])
    for outbound in outbounds:
        if outbound.get("tag") == BLOCKED_TAG:
            return outbound
    outbound = {"tag": BLOCKED_TAG, "protocol": "blackhole"}
    outbounds.append(outbound)
    return outbound


def ensure_base_outbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    ensure_direct_outbound(config)
    ensure_blocked_outbound(config)
    return config.setdefault("outbounds", [])


def is_managed_catchall_tag(tag: str | None) -> bool:
    return str(tag or "") in MANAGED_CATCHALL_FIXED_TAGS or is_cascade_tag(tag)


def is_managed_catchall_rule(rule: dict[str, Any]) -> bool:
    return is_managed_catchall_tag(json_string_field(rule, "outboundTag")) and is_xray_catchall_rule(rule)


def remove_managed_catchall_routes(config: dict[str, Any]) -> bool:
    rules = routing_rules(config)
    kept = [rule for rule in rules if not is_managed_catchall_rule(rule)]
    changed = len(kept) != len(rules)
    rules[:] = kept
    return changed


def append_catchall_route(config: dict[str, Any], tag: str, *, preserve_strategy: bool = False) -> None:
    rules = routing_rule_list(config) if preserve_strategy else routing_rules(config)
    rules.append(
        {
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": tag,
        }
    )


def ensure_legacy_catchall_safe(config: dict, *, restored_strategy: str = "") -> None:
    strategy = str(effective_routing_field(config, "domainStrategy") or "")
    if ("ipifnonmatch" in (strategy.lower(), restored_strategy.lower())
            and any(json_field(rule, "ip") for rule in effective_routing_field(config, "rules") or ())):
        raise ValidationError("Cannot add catch-all: IPIfNonMatch must retain IP routing rules.")


def activate_cascade_route(config: dict[str, Any], tag: str) -> None:
    if not cascade_outbound(config, tag):
        raise ValueError(f"Cascade outbound is not configured: {tag}")
    replace_managed_catchall_route(config, tag).update(type="field", network="tcp,udp")


def with_outbound_tag(rule: dict[str, Any], tag: str) -> dict[str, Any]:
    """Заменить все варианты имени одного поля, сохранив фильтры и аннотации."""
    return {**{key: value for key, value in rule.items() if key.casefold() != "outboundtag"}, "outboundTag": tag}


def replace_managed_catchall_route(config: dict[str, Any], tag: str) -> dict[str, Any]:
    rules = routing_rules(config)
    for index, rule in enumerate(rules):
        if is_managed_catchall_rule(rule):
            replacement = with_outbound_tag(rule, tag)
            rules[:] = [
                *rules[:index], replacement,
                *(other for other in rules[index + 1:] if not is_managed_catchall_rule(other)),
            ]
            return replacement
    append_catchall_route(config, tag)
    return rules[-1]


def _known_settings(options: object, fields: tuple[str, ...] = (), **defaults: Any) -> bool:
    """Только канонические имена. Кортеж перечисляет эквивалентные строковые значения Xray."""
    if options is None:
        return True
    if not isinstance(options, dict) or options.keys() - defaults.keys() - set(fields):
        return False
    for key, default in defaults.items():
        value = options.get(key)
        if value is None:
            continue
        if isinstance(default, tuple):
            if not isinstance(value, str) or value.lower() not in default:
                return False
        elif value != default:
            return False
    return True


def _accepts_plain_tcp(stream: dict[str, Any] | None) -> bool:
    if stream is None:
        return True
    if not _known_settings(stream, ("tcpSettings", "rawSettings", "sockopt", "finalmask"),
                           network=("tcp", "raw"), security=("", "none")):
        return False
    # В Xray rawSettings имеет приоритет над tcpSettings, включая пустой объект.
    raw = stream.get("rawSettings")
    tcp = stream.get("tcpSettings") if raw is None else raw
    if not _known_settings(tcp, ("header",), acceptProxyProtocol=False):
        return False
    header = (tcp or {}).get("header")
    if header is not None and not (isinstance(header, dict) and header.keys() == {"type"}
                                   and str(header["type"]).lower() == "none"):
        return False
    return (
        _known_settings(stream.get("finalmask"), tcp=[], udp=[])
        and _known_settings(
            stream.get("sockopt"),
            ("tcpKeepAliveIdle", "tcpKeepAliveInterval", "tcpNoDelay", "tcpFastOpen", "tcpCongestion",
             "tcpMaxSeg", "tcpWindowClamp", "tcpUserTimeout"),
            acceptProxyProtocol=False, customSockopt=[], v6only=False, mark=0, interface="", dialerProxy="",
            tcpMptcp=False, penetrate=False, trustedXForwardedFor=[], domainStrategy=("", "asis"),
            addressPortStrategy=("", "none"), tproxy=("", "off"),
        )
    )


def _is_telegram_socks_inbound(item: dict[str, Any]) -> bool:
    settings = item.get("settings")
    sniffing = item.get("sniffing")
    return (
        _known_settings(item, ("tag", "protocol", "listen", "port", "settings", "sniffing", "streamSettings"))
        and item.get("tag") == TELEGRAM_SOCKS_TAG
        and item.get("protocol") == "socks"
        and item.get("listen") == TELEGRAM_SOCKS_HOST
        and set(literal_port_ranges(item.get("port"))) == {(TELEGRAM_SOCKS_PORT, TELEGRAM_SOCKS_PORT)}
        and _known_settings(settings, ("auth",), udp=False, accounts=[], userLevel=0, ip=TELEGRAM_SOCKS_HOST)
        and (settings or {}).get("auth") in (None, "", "noauth")
        and _known_settings(sniffing, ("enabled", "destOverride"), routeOnly=False, metadataOnly=False,
                            domainsExcluded=[], ipsExcluded=[])
        and (sniffing or {}).get("destOverride") in (None, [], ["http", "tls"], ["tls", "http"])
        and _accepts_plain_tcp(item.get("streamSettings"))
    )


def _covers_port_range(ranges: list[tuple[int, int]], first: int, last: int) -> bool:
    for start, end in sorted(ranges):
        if start > first:
            break
        first = max(first, end + 1)
        if first > last:
            return True
    return False


def _rule_port_ranges(value: object) -> list[tuple[int, int] | None]:
    # Число 0 не добавляет порт в PortList, в отличие от строки "0".
    if value == 0:
        return []
    return [pair if pair is not None and 0 <= pair[0] <= pair[1] <= 65535 else None
            for pair in literal_port_ranges(value)]


def rule_port_ranges(rule: dict, field: str) -> list[tuple[int, int] | None] | None:
    """Отсутствующий PortList — None, неразрешённый интервал — None внутри списка."""
    ranges = None
    folded = field.casefold()
    for key, value in rule.items():
        if key.casefold() == folded:
            # Go дополняет PortList при повторе поля. Null сбрасывает указатель.
            ranges = None if value is None else (ranges or []) + _rule_port_ranges(value)
    return ranges


def rule_port_filter_covers(rule: dict, field: str, first: int, last: int) -> bool:
    """Вернуть True для отсутствующего ограничения либо доказанного покрытия диапазона."""
    ranges = rule_port_ranges(rule, field)
    if ranges is None:
        return True
    known = [pair for pair in ranges if pair is not None]
    return len(known) == len(ranges) and _covers_port_range(known, first, last)


def routing_rule_filters(rule: dict[str, Any]) -> dict:
    filters = {}
    for key, value in rule.items():
        field = _RULE_FILTERS.get(key.casefold())
        if field is None:
            continue
        # Go обрабатывает поля по порядку. StringList/NetworkList заменяются,
        # объекты attrs и интервалы PortList дополняются, а null сбрасывает значение.
        if (field in _LIST_FILTERS or field == "network") and isinstance(value, str):
            value = value.split(",")
        elif field == "attrs" and isinstance(value, dict) and isinstance(filters.get(field), dict):
            value = filters[field] | value
        elif field in _PORT_FILTERS and value is not None:
            value = (filters.get(field) or []) + [pair for pair in _rule_port_ranges(value) if pair is not None]
        filters[field] = value
    if filters.get("sourceIP") is not None:
        filters.pop("source", None)
    return filters


def _covers_telegram_tcp(rule: dict[str, Any], earlier_ports: dict[str, list[tuple[int, int]]]) -> bool:
    """Проверить правило и учесть интервалы, если маршрут ограничен только одним портовым полем."""
    filters = routing_rule_filters(rule)
    inbounds = filters.pop("inboundTag", None)
    networks = filters.pop("network", None)
    ports = {key: filters.pop(key) for key in _TELEGRAM_PORT_BOUNDS if key in filters}
    if not (
        (not inbounds or isinstance(inbounds, list) and TELEGRAM_SOCKS_TAG in inbounds)
        and (not networks or isinstance(networks, list) and any(str(net).lower() == "tcp" for net in networks))
        and all(is_empty_rule_filter(key, value) for key, value in filters.items())
    ):
        return False
    partial = {key: ranges for key, ranges in ports.items()
               if ranges is not None and not _covers_port_range(ranges, *_TELEGRAM_PORT_BOUNDS[key])}
    if len(partial) == 1:
        key, ranges = next(iter(partial.items()))
        earlier_ports.setdefault(key, []).extend(ranges)
    return not partial


def sync_telegram_cascade_rules(config: dict[str, Any], tag: str, *, managed_only: bool = False) -> bool:
    if managed_only and not any(_is_telegram_socks_inbound(item) for item in config.get("inbounds", [])):
        return False
    changed = False
    earlier_ports: dict[str, list[tuple[int, int]]] = {}
    for rule in routing_rules(config):
        inbounds = rule_values(rule, "inboundTag")
        if managed_only:
            if not _covers_telegram_tcp(rule, earlier_ports):
                continue
            # Нижние маршруты затенены. Менять можно только штатное выделенное правило.
            if (set(inbounds) != {TELEGRAM_SOCKS_TAG}
                    or any(_RULE_FILTERS.get(key.casefold(), key) != key for key in rule)
                    or not is_xray_catchall_rule(rule, inbound_tag=TELEGRAM_SOCKS_TAG)):
                break
            if any(_covers_port_range(ranges, *_TELEGRAM_PORT_BOUNDS[key]) for key, ranges in earlier_ports.items()):
                break
        elif TELEGRAM_SOCKS_TAG not in inbounds:
            continue
        current = json_string_field(rule, "outboundTag")
        if is_cascade_tag(current) and current != tag:
            # Xray читает последнее написание поля. Обновляем его на месте.
            key = next(k for k in reversed(rule) if k.casefold() == "outboundtag")
            rule[key] = tag
            changed = True
        if managed_only:
            break
    return changed
