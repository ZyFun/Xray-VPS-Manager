"""Helpers for GeoIP bypass routing through named VLESS outbounds."""

from __future__ import annotations

import copy
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum, auto
from functools import cached_property
from graphlib import CycleError, TopologicalSorter
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, collapse_addresses, ip_address, ip_network
import json
import re
from typing import Any, Iterable
from uuid import UUID, uuid5

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import client_routes, geoip, warp
from xray_vps_manager.xray.geoip import (
    WARNING_PREFIX as GEOIP_WARNING_OUTBOUND_PREFIX, client_warning_region, clone_outbound_with_tag,
)
from xray_vps_manager.xray.config import (
    effective_routing_field, json_field, json_string_field, observatory_selectors,
    ordered_diagnostic_json, probe_balancers, probe_outbounds, routing_member, routing_rule_list,
)

BYPASS_TAG_PREFIX = "bypass-"
GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV = "ACTIVITY_XRAY_GEOIP_PREVIOUS_DOMAIN_STRATEGY"
_IP_NETWORKS = frozenset({"tcp", "udp"})
_BLACKHOLE_PROTOCOLS = {"block", "blackhole"}
_ALL_PORTS = [(0, 65535)]
NAME_RE = cascade_config.NAME_RE
REGION_CODE_RE = re.compile(r"[A-Za-z0-9_-]{2,64}")


def normalize_bypass_name(value: str | None) -> str:
    name = (value or "").strip()
    if name.startswith(BYPASS_TAG_PREFIX):
        name = name[len(BYPASS_TAG_PREFIX):]
    name = name.lower()
    if not NAME_RE.fullmatch(name):
        raise ValueError("Bypass name must use 1-32 chars: a-z, 0-9, dash, underscore; first char must be a letter or digit.")
    return name


def bypass_tag(name: str | None) -> str:
    return f"{BYPASS_TAG_PREFIX}{normalize_bypass_name(name)}"


def is_bypass_tag(tag: str | None) -> bool:
    return str(tag or "").startswith(BYPASS_TAG_PREFIX)


def bypass_name_from_tag(tag: str | None) -> str:
    text = str(tag or "")
    if is_bypass_tag(text):
        return text[len(BYPASS_TAG_PREFIX):]
    return ""


def normalize_region_code(value: str | None) -> str:
    code = (value or "").strip().upper()
    if not REGION_CODE_RE.fullmatch(code):
        raise ValueError("GeoIP region code must use 2-64 chars: A-Z, 0-9, dash, underscore.")
    return code


def geoip_rule_value(region_code: str) -> str:
    return f"geoip:{normalize_region_code(region_code).lower()}"


def geoip_warning_tag(region_code: str) -> str:
    return f"{GEOIP_WARNING_OUTBOUND_PREFIX}{normalize_region_code(region_code)}"


def is_geoip_warning_tag(tag: str | None) -> bool:
    return str(tag or "").startswith(GEOIP_WARNING_OUTBOUND_PREFIX)


def region_from_geoip_warning_tag(tag: str | None) -> str:
    text = str(tag or "")
    if not is_geoip_warning_tag(text):
        return ""
    return client_warning_region(text) or normalize_region_code(text[len(GEOIP_WARNING_OUTBOUND_PREFIX):])


def routing_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    routing, key = routing_member(config, "domainStrategy")
    routing.setdefault(key, "IPIfNonMatch")
    return routing_rule_list(config)


def outbound_by_tag(config: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for outbound in config.get("outbounds", []):
        if outbound.get("tag") == tag:
            return outbound
    return None


def client_warnings_need_bypass_routes(config: dict[str, Any]) -> bool:
    """Для выбора маршрута учитываем также импортированные выходы без права их редактировать."""
    return bool(
        client_routes.client_routes_allowed(config) and client_routes.client_route_rule_count(config)
        and warning_tags(config)
        and any(is_bypass_tag(json_string_field(item, "tag")) for item in json_field(config, "outbounds") or ())
    )


def bypass_outbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        outbound
        for outbound in config.get("outbounds", [])
        if is_bypass_tag(outbound.get("tag"))
    ]


def bypass_outbound(config: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for outbound in bypass_outbounds(config):
        if outbound.get("tag") == tag:
            return outbound
    return None


def remove_tagged_outbounds(config: dict[str, Any], tag: str) -> bool:
    outbounds = config.setdefault("outbounds", [])
    kept = [outbound for outbound in outbounds if json_string_field(outbound, "tag") != tag]
    if len(kept) == len(outbounds):
        return False
    config["outbounds"] = kept
    return True


def upsert_bypass_outbound(config: dict[str, Any], outbound: dict[str, Any], *, restored_strategy: str = "") -> None:
    tag = str(outbound.get("tag") or "")
    if not is_bypass_tag(tag):
        raise ValueError(f"Bypass outbound tag must start with {BYPASS_TAG_PREFIX}: {tag}")
    preserve_legacy_warp_default(config, restored_strategy=restored_strategy)
    cascade_config.ensure_base_outbounds(config)
    previous_index = next(
        (
            index
            for index, item in enumerate(config.get("outbounds", []))
            if item.get("tag") == tag
        ),
        None,
    )
    config["outbounds"] = [item for item in config.get("outbounds", []) if item.get("tag") != tag]
    if previous_index is not None:
        config["outbounds"].insert(min(previous_index, len(config["outbounds"])), outbound)
        return

    # After the other bypass outbounds; direct stays first as the route for traffic without a rule.
    insert_index = 1
    for index, item in enumerate(config["outbounds"]):
        if is_bypass_tag(item.get("tag")):
            insert_index = index + 1
    config["outbounds"].insert(insert_index, outbound)


def rule_values(rule: dict[str, Any], key: str) -> list[str]:
    value = json_field(rule, key)
    if isinstance(value, str):
        return value.split(",")
    return value if isinstance(value, list) and all(isinstance(item, str) for item in value) else []


def is_api_rule(rule: dict[str, Any]) -> bool:
    return json_string_field(rule, "outboundTag") == cascade_config.API_TAG or cascade_config.API_TAG in rule_values(rule, "inboundTag")


def ensure_private_block_rule(config: dict[str, Any]) -> None:
    rules = routing_rules(config)
    for rule in rules:
        if (
            json_string_field(rule, "type", "field") == "field"
            and json_string_field(rule, "outboundTag") == cascade_config.BLOCKED_TAG
            and "geoip:private" in rule_values(rule, "ip")
        ):
            return
    insert_index = 0
    while insert_index < len(rules) and is_api_rule(rules[insert_index]):
        insert_index += 1
    rules.insert(
        insert_index,
        {
            "type": "field",
            "ip": ["geoip:private"],
            "outboundTag": cascade_config.BLOCKED_TAG,
        },
    )


def rule_targets_region(rule: dict[str, Any], region_code: str) -> bool:
    target = geoip_rule_value(region_code)
    return any(value.startswith("geoip:") and value.lower() == target for value in rule_values(rule, "ip"))


def _only_region(rule: dict, region_code: str) -> bool:
    # Дополнительный фильтр или другой IP делает это самостоятельным правилом оператора.
    values = rule_values(rule, "ip")
    target = geoip_rule_value(region_code)
    if not values or not all(value.startswith("geoip:") and value.lower() == target for value in values):
        return False
    return _covers_all_traffic(rule, within_ip=True)


def _remaining_ports(remaining: list[tuple[int, int]], covered: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Вычесть отсортированные интервалы назначения из ещё не распределённых портов."""
    result = []
    index = 0
    for start, end in remaining:
        while index < len(covered) and covered[index][0] <= end:
            first, last = covered[index]
            if start < first:
                result.append((start, first - 1))
            start = max(start, last + 1)
            if start > end:
                break
            index += 1
        if start <= end:
            result.append((start, end))
    return result


@dataclass
class _RuleScope:
    networks: frozenset[str]
    ports: list[tuple[int, int]]
    users: frozenset[str]
    # Сопоставимые условия помимо сети, порта назначения и user.
    conditions: dict | None

    @property
    def unrestricted(self) -> bool:
        return self.conditions == {} and not self.users

    def covers_conditions_of(self, other: _RuleScope) -> bool:
        if self.conditions == {}:
            return True
        if self.conditions is None or other.conditions is None:
            return False
        return all(
            other.conditions.get(field) == value or (field == "ip" and self._covers_destination_ips_of(other))
            for field, value in self.conditions.items()
        )

    def _covers_destination_ips_of(self, other: _RuleScope) -> bool:
        earlier = self._destination_networks
        later = other._destination_networks
        return earlier is not None and later is not None and all(
            any(network.version == parent.version and network.subnet_of(parent) for parent in earlier)
            for network in later
        )

    @cached_property
    def _destination_networks(self) -> tuple[IPv4Network | IPv6Network, ...] | None:
        values = (self.conditions or {}).get("ip")
        if not isinstance(values, list) or not values:
            return None
        by_version: dict[int, list[IPv4Network | IPv6Network]] = {4: [], 6: []}
        for value in values:
            if not isinstance(value, str):
                return None
            literal = re.fullmatch(r"([^/]+)(?:/([0-9]*))?", value)
            if literal is None:
                return None
            host, prefix = literal.groups()
            # В Xray скобки снимаются до удаления пробелов по краям адреса.
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            if "%" in host:
                return None
            try:
                address = ip_address(host.strip())
                # Xray превращает IPv4-mapped IPv6 в IPv4 до разбора маски.
                if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
                    address = address.ipv4_mapped
                bits = int(prefix) if prefix else address.max_prefixlen
                network = ip_network((address, bits), strict=False)
            except ValueError:
                return None
            by_version[network.version].append(network)
        return tuple(network for family in by_version.values() for network in collapse_addresses(family))


def _rule_scope(rule: dict, *, within_ip: bool = False, within_protocol: bool = False) -> _RuleScope:
    filters = cascade_config.routing_rule_filters(rule)
    known = {key.casefold() for key in filters} | {"type", "outboundtag", "balancertag", "ruletag", "webhook"}
    if filters.get("sourceIP") is not None:
        known.add("source")
    comparable = all(key.casefold() in known for key in rule)
    if within_ip:
        filters.pop("ip", None)
    if within_protocol:
        filters.pop("protocol", None)
    user_filter = filters.pop("user", None)
    users = frozenset()
    if not cascade_config.is_empty_rule_filter("user", user_filter):
        if isinstance(user_filter, list) and all(isinstance(item, str) for item in user_filter):
            users = frozenset(user_filter)
        else:
            comparable = False
    ports = _ALL_PORTS
    has_condition = within_ip or within_protocol
    if "port" in filters:
        filters.pop("port")
        ranges = cascade_config.rule_port_ranges(rule, "port")
        if ranges is not None:
            has_condition = True
            if any(pair is None for pair in ranges):
                comparable = False
            else:
                ports = sorted(ranges)
    for field in {"sourcePort", "localPort", "vlessRoute"} & filters.keys():
        ranges = cascade_config.rule_port_ranges(rule, field)
        filters.pop(field)
        if ranges is not None:
            has_condition = True
            if any(pair is None for pair in ranges):
                comparable = False
            elif excluded := _remaining_ports(_ALL_PORTS, sorted(ranges)):
                filters[field] = excluded
    networks = _IP_NETWORKS
    values = filters.pop("network", None)
    if values not in (None, []):
        has_condition = True
        if isinstance(values, list) and all(isinstance(item, str) for item in values):
            named = {item.lower() for item in values}
            if named <= _IP_NETWORKS | {"unix"}:
                networks = _IP_NETWORKS.intersection(named)
            else:
                comparable = False
        else:
            comparable = False
    extra = {field: value for field, value in filters.items() if not cascade_config.is_empty_rule_filter(field, value)}
    conditions = None
    if comparable and (has_condition or extra or users) and cascade_config.is_xray_catchall_rule({
        "network": "tcp,udp", "type": json_string_field(rule, "type", "field"),
        "outboundTag": json_string_field(rule, "outboundTag"), "balancerTag": json_string_field(rule, "balancerTag"),
    }):
        conditions = extra
    return _RuleScope(networks, ports, users, conditions)


def protocol_rule_networks(rule: dict) -> tuple[frozenset[str], bool]:
    """Сети правила и полнота охвата после совпадения протокола."""
    scope = _rule_scope(rule, within_protocol=True)
    return scope.networks, scope.unrestricted and not _remaining_ports(_ALL_PORTS, scope.ports)


def _covers_all_traffic(rule: dict, *, within_ip: bool = False) -> bool:
    scope = _rule_scope(rule, within_ip=within_ip)
    return scope.unrestricted and scope.networks == _IP_NETWORKS and not _remaining_ports(_ALL_PORTS, scope.ports)


def is_client_route_rule(rule: dict[str, Any]) -> bool:
    return json_string_field(rule, "balancerTag").startswith(client_routes.CLIENT_BALANCER_PREFIX)


def is_geoip_warning_rule_for_region(rule: dict[str, Any], region_code: str) -> bool:
    return (
        json_string_field(rule, "outboundTag") == geoip_warning_tag(region_code)
        and _only_region(rule, region_code)
    )


def is_direct_bypass_region_rule(rule: dict[str, Any], region_code: str) -> bool:
    return is_bypass_tag(json_string_field(rule, "outboundTag")) and rule_targets_region(rule, region_code)


def _reachable_networks(
    scope: _RuleScope, remaining: dict[str, list[tuple[int, int]]],
    scoped: list[tuple[_RuleScope, bool]], *, prove_user_grant: bool = False,
) -> set[str]:
    users = scope.users or (None,)
    if prove_user_grant:
        # Существование разрешённой доли региона следует из буквального user и
        # известных портов. Прочие ограничения могут не совпасть ни с одним запросом.
        if scope.conditions != {}:
            return set()
        users = [user for user in scope.users if user and not user.startswith("regexp:")]
    comparable = [(prior, blocked) for prior, blocked in scoped if prior.covers_conditions_of(scope)
                  or (prove_user_grant and blocked and prior.conditions is None)]
    reachable = set()
    outside = _remaining_ports(_ALL_PORTS, scope.ports)
    for network in scope.networks:
        candidate_ports = _remaining_ports(remaining[network], outside)
        for user in users:
            available = candidate_ports
            for prior, blocked in comparable:
                if not available:
                    break
                if network not in prior.networks:
                    continue
                if prior.users and user not in prior.users:
                    # Неизвестное пересечение regexp: с именем не закрывает маркер,
                    # но и не доказывает, что этот пользователь прошёл ранний запрет.
                    if not (prove_user_grant and blocked and any(name.startswith("regexp:") for name in prior.users)):
                        continue
                available = _remaining_ports(available, prior.ports)
            if available:
                reachable.add(network)
                break
    return reachable


def _rule_target(rule: dict) -> tuple[str, str]:
    if tag := json_string_field(rule, "outboundTag"):
        return "outbound", tag
    return "balancer", json_string_field(rule, "balancerTag")


def _is_blackhole(outbound: dict | None) -> bool:
    return json_string_field(outbound, "protocol").lower() in _BLACKHOLE_PROTOCOLS


def _outbound_link(node: dict, *fields: str) -> str | None:
    # Go дополняет существующие вложенные структуры, пока null не сбросит указатель.
    parts = [node]
    for field in fields[:-1]:
        children = []
        for part in parts:
            for key, value in part.items():
                if key.casefold() == field:
                    if value is None:
                        children.clear()
                    elif isinstance(value, dict):
                        children.append(value)
                    else:
                        return None
        parts = children
    link = ""
    for part in parts:
        for key, value in part.items():
            if key.casefold() == fields[-1] and value is not None:
                if not isinstance(value, str):
                    return None
                link = value
    return link


def _freedom_next_tag(node: dict) -> str | None:
    proxy = _outbound_link(node, "proxysettings", "tag")
    dialer = _outbound_link(node, "streamsettings", "sockopt", "dialerproxy")
    if proxy is None or dialer is None:
        return None
    primary = {tag for tag in (proxy, dialer) if tag}
    # Отдельный dialer для загрузки xHTTP сам по себе не задаёт путь всего запроса.
    references = cascade_config.referenced_outbound_tags({"outbounds": [node]})
    if len(primary) > 1 or references - primary:
        return None
    return next(iter(primary), "")


class RoutingTargetIndex:
    """Ссылки на выходы одного снимка config.json и результаты уже разобранных маршрутов."""

    def __init__(self, config: dict):
        self.config = config
        self._blocked: dict[tuple[tuple[str, str], bool], bool] = {}
        self._terminals: dict[int, dict | None] = {}

    @cached_property
    def outbounds(self) -> dict[str, dict]:
        return self._by_tag(json_field(self.config, "outbounds") or ())

    @cached_property
    def _balancers(self) -> dict[str, dict]:
        return self._by_tag(probe_balancers(self.config))

    @staticmethod
    def _by_tag(items: Iterable[dict]) -> dict[str, dict]:
        result = {}
        for item in items:
            if tag := json_string_field(item, "tag"):
                result.setdefault(tag, item)
        return result

    @cached_property
    def _sorted_tags(self) -> list[str]:
        return sorted(self.outbounds)

    @cached_property
    def _positions(self) -> dict[str, int]:
        return {tag: i for i, tag in enumerate(self.outbounds)}

    @cached_property
    def _observed_prefixes(self) -> tuple[str, ...]:
        return observatory_selectors(self.config)

    def balancer_sources(self, tag: str | None, *, assess_fallback: bool = False) -> BalancerSources:
        balancer = self._balancers.get(tag) if tag else None
        if balancer is None:
            return BalancerSources(tag or "", {}, "")
        selected = set()
        for prefix in balancer["selector"]:
            i = bisect_left(self._sorted_tags, prefix)
            while i < len(self._sorted_tags) and self._sorted_tags[i].startswith(prefix):
                selected.add(self._sorted_tags[i])
                i += 1
        fallback = cascade_config.balancer_fallback_tag(balancer)
        if (assess_fallback and fallback and balancer["strategy"]["type"].lower() in {"", "random", "roundrobin"}
                and any(not name.startswith(self._observed_prefixes) for name in selected)):
            # Ненаблюдаемый кандидат остаётся доступным этим стратегиям.
            fallback = ""
        if fallback in self.outbounds:
            selected.add(fallback)
        nodes = {name: self.outbounds[name] for name in sorted(selected, key=self._positions.__getitem__)}
        may_use_default = cascade_config.balancer_may_use_default(balancer, has_candidates=bool(nodes))
        default = _warning_default_outbound(self.config) if may_use_default else None
        return BalancerSources(tag, nodes, fallback, may_use_default, default)

    def balancer_candidates(self, tag: str, *, assess_fallback: bool = False) -> list[dict | None]:
        sources = self.balancer_sources(tag, assess_fallback=assess_fallback)
        if sources.fallback and sources.fallback not in sources.outbounds:
            return [None]
        nodes = list(sources.outbounds.values())
        if sources.may_use_default:
            nodes.append(sources.default_outbound)
        return nodes

    def outbound_path(self, node: dict | None, *, cache_terminal: bool = False) -> tuple[list[dict], dict | None]:
        path = []
        seen = set()
        terminal = None
        while node is not None and id(node) not in seen:
            path.append(node)
            identity = id(node)
            if cache_terminal and identity in self._terminals:
                terminal = self._terminals[identity]
                break
            seen.add(identity)
            protocol = json_string_field(node, "protocol").lower()
            if protocol not in {"direct", "freedom"}:
                terminal = node if protocol in _TERMINAL_PROXY_PROTOCOLS else None
                break
            next_tag = _freedom_next_tag(node)
            if next_tag == "":
                terminal = node
                break
            node = self.outbounds.get(next_tag) if next_tag else None
        if cache_terminal:
            for item in reversed(path):
                if (json_string_field(item, "protocol").lower() in {"direct", "freedom"}
                        and _effective_freedom_redirect(json_field(item, "settings")) is None):
                    terminal = None
                self._terminals[id(item)] = terminal
        return path, terminal

    def blocks(self, target: tuple[str, str], *, assess_fallback: bool = False) -> bool:
        key = (target, assess_fallback)
        if key not in self._blocked:
            kind, tag = target
            nodes = ([self.outbounds.get(tag)] if kind == "outbound"
                     else self.balancer_candidates(tag, assess_fallback=assess_fallback))
            self._blocked[key] = bool(nodes) and all(
                _is_blackhole(self.outbound_path(node, cache_terminal=True)[1]) for node in nodes
            )
        return self._blocked[key]


@dataclass
class _RegionCoverage:
    blocked: list[tuple[int, int]] = field(default_factory=list)
    diverted: list[tuple[int, int]] = field(default_factory=list)
    scoped_blocked: set[str] = field(default_factory=set)
    scoped_diverted: set[str] = field(default_factory=set)


def shadowing_region_rule(
    config: dict, region_code: str, *, index: RoutingTargetIndex | None = None,
    networks: frozenset[str] = _IP_NETWORKS, coverage: _RegionCoverage | None = None,
) -> dict[str, list[dict]] | None:
    """Найти правила, которые вместе перехватывают весь разрешённый трафик до маркера."""
    marker_tag = geoip_warning_tag(region_code)
    rules = effective_routing_field(config, "rules") or []
    if index is None:
        index = RoutingTargetIndex(config)
    remaining = {network: _ALL_PORTS if network in networks else [] for network in _IP_NETWORKS}
    winners = {network: [] for network in _IP_NETWORKS}
    permitted = False
    marker_reached = False
    scoped = []
    for rule in rules:
        target = _rule_target(rule)
        scope = _rule_scope(rule, within_ip=rule_targets_region(rule, region_code))
        is_marker = target == ("outbound", marker_tag)
        if is_marker:
            if not _reachable_networks(scope, remaining, scoped):
                continue
            if coverage is None:
                return None
            # После условного правила bypass проверяем трафик вне его условий.
            marker_reached = True
        blocked = index.blocks(target, assess_fallback=coverage is not None)
        if scope.unrestricted:
            for network in scope.networks:
                rest = _remaining_ports(remaining[network], scope.ports)
                if rest != remaining[network]:
                    if coverage is not None and not is_marker:
                        claimed = _remaining_ports(remaining[network], rest)
                        ports = coverage.blocked if blocked else coverage.diverted
                        ports.extend(claimed)
                    remaining[network] = rest
                    winners[network].append(rule)
                    permitted |= not blocked
        else:
            user_share = bool(scope.users) and scope.conditions is not None and "ip" not in scope.conditions
            if not is_marker and scope.conditions is not None and (coverage is not None or user_share):
                available = _reachable_networks(scope, remaining, scoped)
                if coverage is not None and available:
                    # Для правила с дополнительными условиями сравниваем действие того же правила.
                    scoped_rules = coverage.scoped_blocked if blocked else coverage.scoped_diverted
                    scoped_rules.add(json.dumps(rule))
                if user_share:
                    for network in available:
                        winners[network].append(rule)
                    if available and not blocked and not permitted:
                        permitted = bool(_reachable_networks(scope, remaining, scoped, prove_user_grant=True))
            scoped.append((scope, blocked))
        if not any(remaining.values()):
            return winners if permitted and not marker_reached else None
    return None


def region_shadow_targets(conflict: dict[str, list[dict]]) -> dict[str, tuple[str, ...]]:
    targets = {}
    for network, rules in conflict.items():
        labels = []
        for rule in rules:
            kind, tag = _rule_target(rule)
            labels.append(f"{kind} {tag}")
        targets[network] = tuple(dict.fromkeys(labels))
    return targets


def region_shadow_summary(conflict: dict[str, list[dict]]) -> str:
    targets = region_shadow_targets(conflict)
    return ", ".join(f"{net.upper()} -> {' / '.join(targets[net])}" for net in ("tcp", "udp"))


def remove_direct_bypass_region_rules(config: dict[str, Any], region_code: str, *, tag: str = "") -> bool:
    rules = routing_rules(config)
    kept = [
        rule for rule in rules
        if not (is_direct_bypass_region_rule(rule, region_code) and _only_region(rule, region_code)
                and (not tag or json_string_field(rule, "outboundTag") == tag))
    ]
    if len(kept) == len(rules):
        return False
    rules[:] = kept
    return True


def _planned_warning_rules(rules: list[dict], region_code: str, index: RoutingTargetIndex) -> list[dict]:
    kept = []
    marker = None
    marker_index = None
    insert_index = None
    global_seen = False
    for rule in rules:
        if is_geoip_warning_rule_for_region(rule, region_code):
            if marker is None:
                marker = rule
                if not global_seen:
                    marker_index = len(kept)
            continue
        if marker_index is None and not global_seen:
            common = _covers_all_traffic(rule)
            if common:
                if index.blocks(_rule_target(rule)):
                    # Даже ранее замеченное правило клиента не повод переступить общий запрет.
                    insert_index = None
                else:
                    global_seen = True
                    if insert_index is None:
                        insert_index = len(kept)
            elif insert_index is None and is_client_route_rule(rule) and not index.blocks(_rule_target(rule)):
                insert_index = len(kept)
        kept.append(rule)
    if marker_index is None:
        marker_index = insert_index if insert_index is not None else len(kept)
    kept.insert(marker_index, marker or {"type": "field", "ip": [geoip_rule_value(region_code)],
                                         "outboundTag": geoip_warning_tag(region_code)})
    return kept


def ensure_geoip_warning_rule(config: dict[str, Any], region_code: str, *, index: RoutingTargetIndex | None = None) -> None:
    rules = routing_rules(config)
    rules[:] = _planned_warning_rules(rules, region_code, index or RoutingTargetIndex(config))


def remove_geoip_warning_route(config: dict[str, Any], region_code: str) -> bool:
    tag = geoip_warning_tag(region_code)
    rules = routing_rules(config)
    kept = [rule for rule in rules if not is_geoip_warning_rule_for_region(rule, region_code)]
    if any(json_string_field(rule, "outboundTag") == tag for rule in kept):
        raise ValidationError(f"Cannot remove {tag}: a custom routing rule still uses this outbound.")
    outbounds = json_field(config, "outbounds") or []
    remaining = [item for item in outbounds if json_string_field(item, "tag") != tag]
    effective = probe_outbounds(config)
    effective_remaining = [item for item in effective if json_string_field(item, "tag") != tag]
    removed = len(outbounds) - len(remaining)
    effective_removed = len(effective) - len(effective_remaining)
    if (removed or effective_removed) and (
        removed != 1 or effective_removed != 1 or sum(key.casefold() == "outbounds" for key in config) != 1
    ):
        raise ValidationError(f"Cannot confirm ownership of GeoIP outbound {tag}.")
    changed = bool(removed)
    if changed:
        balancers = probe_balancers(config)
        references = cascade_config.referenced_outbound_tags({"outbounds": effective_remaining}, balancers=balancers)
        if tag in references:
            raise ValidationError(f"Cannot remove {tag}: another outbound or a balancer fallback still uses it.")
        if any(tag.startswith(prefix) for balancer in balancers for prefix in balancer["selector"]):
            raise ValidationError(f"Cannot remove {tag}: a balancer selector still matches this outbound.")
        if tag.startswith(observatory_selectors(config)):
            raise ValidationError(f"Cannot remove {tag}: an observatory or burstObservatory subjectSelector "
                                  "still matches this outbound.")
        outbounds[:] = remaining
    if len(kept) != len(rules):
        rules[:] = kept
        changed = True
    return changed


def outbound_without_tag(outbound: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(outbound)
    result.pop("tag", None)
    return result


def outbounds_equivalent(left: dict[str, Any] | None, right: dict[str, Any] | None) -> bool:
    if not left or not right:
        return False
    return json.dumps(outbound_without_tag(left), sort_keys=True) == json.dumps(outbound_without_tag(right), sort_keys=True)


def ensure_geoip_warning_outbound(config: dict[str, Any], region_code: str, source_outbound: dict[str, Any]) -> None:
    tag = geoip_warning_tag(region_code)
    replacement = _warning_outbound(config, tag, source_outbound)
    outbounds = json_field(config, "outbounds")
    if outbounds is None:
        outbounds = config.setdefault("outbounds", [])
    matches = [index for index, item in enumerate(outbounds) if json_string_field(item, "tag") == tag]
    if len(matches) > 1:
        raise ValidationError(f"Cannot confirm ownership of GeoIP outbound {tag}.")
    if not matches:
        if not is_bypass_tag(json_string_field(source_outbound, "tag")):
            _check_new_warning_tag(config, tag)
        outbounds.append(replacement)
    else:
        outbounds[matches[0]] = replacement


def _check_new_warning_tag(config: dict, tag: str) -> None:
    for balancer in probe_balancers(config):
        if tag.startswith(tuple(balancer["selector"])) or cascade_config.balancer_fallback_tag(balancer) == tag:
            raise ValidationError(f"Cannot add {tag}: it would change the candidates of balancer {balancer['tag']}.")


def _shared_warp_marker(tag: str) -> dict:
    return {"tag": tag, "protocol": "freedom", "proxySettings": {"tag": warp.WARP_OUTBOUND_TAG}}


def is_shared_warp_marker(outbound: dict | None) -> bool:
    tag = json_string_field(outbound, "tag")
    return _marker_region(tag) != "" and outbound == _shared_warp_marker(tag)


def _require_warp_target(config: dict) -> None:
    outbounds = probe_outbounds(config)
    tags = Counter(json_string_field(item, "tag") for item in outbounds)
    by_tag = {json_string_field(item, "tag"): item for item in outbounds}
    target = by_tag.get(warp.WARP_OUTBOUND_TAG)
    if tags[warp.WARP_OUTBOUND_TAG] != 1 or not warp.wireguard_identities(target):
        raise ValidationError("GeoIP requires a unique WireGuard outbound warp-out.")
    unavailable = {tag for tag, count in tags.items() if count > 1 or is_geoip_warning_tag(tag)}
    graph = WarningSourceGraph(by_tag, unavailable)
    if graph.wireguard_profiles(target) is None:
        raise ValidationError("Cannot resolve independent outbound dependencies for warp-out.")


def warp_is_default_outbound(config: dict) -> bool:
    return json_string_field(_warning_default_outbound(config), "tag") == warp.WARP_OUTBOUND_TAG


def preserve_legacy_warp_default(config: dict, *, restored_strategy: str = "") -> None:
    """Сохранить неявный WARP-маршрут при переносе direct на первое место."""
    if not warp_is_default_outbound(config):
        return
    index = RoutingTargetIndex(config)
    for rule in effective_routing_field(config, "rules") or ():
        kind, tag = _rule_target(rule)
        if kind == "balancer" and index.balancer_sources(tag).may_use_default:
            raise ValidationError(f"Cannot move legacy default warp-out: balancer {tag} can use it.")
    if _warning_catchall_rule(config) is None:
        cascade_config.ensure_legacy_catchall_safe(config, restored_strategy=restored_strategy)
        _require_warp_target(config)
        cascade_config.append_catchall_route(config, warp.WARP_OUTBOUND_TAG, preserve_strategy=True)
    cascade_config.ensure_direct_first(config)


def _warning_outbound(config: dict, tag: str, source: dict) -> dict:
    if not _source_uses_warp(config, source):
        return clone_outbound_with_tag(source, tag)
    _require_warp_target(config)
    if any(key != "outbounds" and key.casefold() == "outbounds" for key in config):
        raise ValidationError("GeoIP WARP markers require a single lowercase outbounds array.")
    matches = [item for item in json_field(config, "outbounds") or () if json_string_field(item, "tag") == tag]
    rules = effective_routing_field(config, "rules") or ()
    if len(matches) > 1 or (matches and not any(
        is_geoip_warning_rule_for_region(rule, region_from_geoip_warning_tag(tag)) for rule in rules
    )):
        raise ValidationError(f"Cannot confirm ownership of GeoIP outbound {tag}.")
    if json_string_field(source, "tag") == warp.WARP_OUTBOUND_TAG:
        return _shared_warp_marker(tag)
    return clone_outbound_with_tag(source, tag)


def current_catchall_source_outbound(config: dict[str, Any], fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    catchall = json_string_field(_warning_catchall_rule(config), "outboundTag")
    if catchall:
        outbound = diagnostic_outbound_by_tag(config, catchall)
        if outbound:
            return outbound
    # Without a catch-all rule the copy keeps the actual default route and does not reorder outbounds.
    # A copy of bypass-* (or of an outbound with the same settings) would be taken for a bypass marker of the region.
    default = _warning_default_outbound(config)
    if json_string_field(default, "tag") == warp.WARP_OUTBOUND_TAG:
        return default
    if fallback:
        return fallback
    if default and not matching_bypass_outbound_for_warning(config, default):
        return default
    return diagnostic_outbound_by_tag(config, cascade_config.DIRECT_TAG) or cascade_config.ensure_direct_outbound(config)


def enabled_route_for_region(
    enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None,
    region_code: str,
) -> dict[str, Any] | None:
    if enabled_routes is None:
        return None
    records = enabled_routes.values() if isinstance(enabled_routes, dict) else enabled_routes
    code = normalize_region_code(region_code)
    for record in records:
        record_code = str(record.get("regionCode") or "").strip()
        if not record_code:
            continue
        if normalize_region_code(record_code) == code and record.get("enabled") is True:
            return record
    return None


def matching_bypass_outbound_for_warning(config: dict[str, Any], warning_outbound: dict[str, Any] | None) -> dict[str, Any] | None:
    for outbound in bypass_outbounds(config):
        if outbounds_equivalent(outbound, warning_outbound):
            return outbound
    return None


def warning_tags(config: dict[str, Any]) -> list[str]:
    tags = {
        tag for item in json_field(config, "outbounds") or ()
        if is_geoip_warning_tag(tag := json_string_field(item, "tag"))
    }
    tags.update(
        tag for rule in effective_routing_field(config, "rules") or ()
        if is_geoip_warning_tag(tag := json_string_field(rule, "outboundTag"))
    )
    return sorted(tag for tag in tags if not client_warning_region(tag))


def sync_client_warnings(config: dict, *, enabled_routes=None) -> bool:
    ordinary = {}
    has_clients = client_routes.client_routes_allowed(config) and client_routes.client_route_rule_count(config)
    for tag in warning_tags(config) if has_clients else ():
        region = region_from_geoip_warning_tag(tag)
        if enabled_route_for_region(enabled_routes, region):
            continue
        warning = diagnostic_outbound_by_tag(config, tag)
        if enabled_routes is None and matching_bypass_outbound_for_warning(config, warning):
            continue
        if warning:
            for index, rule in enumerate(effective_routing_field(config, "rules") or ()):
                if is_geoip_warning_rule_for_region(rule, region):
                    # Общее правило GeoIP может сработать раньше управляемого
                    # catch-all, например при port="0-65535". Берём тот же источник.
                    source = ordinary_warning_outbound(config, region, reuse_marker=False)
                    ordinary[index] = (region, json_string_field(source, "tag"))
                    break
    return geoip.sync_client_markers(config, ordinary, RoutingTargetIndex(config).balancer_candidates)


def _references_any_outbound(config: dict, outbound: dict, targets: set[str]) -> bool:
    pending = _outbound_dependencies(outbound)
    if not pending:
        return False
    index = RoutingTargetIndex._by_tag(probe_outbounds(config))
    seen = set()
    while pending:
        tag = pending.pop()
        if tag in targets:
            return True
        seen.add(tag)
        linked = index.get(tag)
        if linked:
            pending.update(_outbound_dependencies(linked) - seen)
    return False


def _outbound_dependencies(outbound: dict) -> set[str]:
    return cascade_config.referenced_outbound_tags({"outbounds": probe_outbounds({"outbounds": [outbound]})})


def _source_uses_warp(config: dict, outbound: dict | None) -> bool:
    return bool(outbound) and (
        json_string_field(outbound, "tag") == warp.WARP_OUTBOUND_TAG
        or _references_any_outbound(config, outbound, {warp.WARP_OUTBOUND_TAG})
    )


@dataclass(frozen=True)
class BalancerSources:
    tag: str
    outbounds: dict[str, dict]
    fallback: str
    may_use_default: bool = False
    default_outbound: dict | None = None


def _balancer_sources(config: dict, tag: str | None) -> BalancerSources:
    return copy.deepcopy(RoutingTargetIndex(config).balancer_sources(tag))


def effective_balancer_sources(config: dict) -> BalancerSources:
    rule = _warning_catchall_rule(config)
    tag = "" if json_string_field(rule, "outboundTag") else json_string_field(rule, "balancerTag")
    return _balancer_sources(config, tag)


def _fixed_outbound(candidates: Iterable[dict]) -> dict | None:
    options = iter(candidates)
    first = next(options, None)
    return first if first and all(_compare_diagnostic_outbounds(first, item) is True for item in options) else None


def _enabled_bypass_source(config: dict, region: str, enabled_routes) -> dict | None:
    route = enabled_route_for_region(enabled_routes, region)
    if route is None:
        return None
    tag = str(route.get("tag") or "")
    outbound = diagnostic_outbound_by_tag(config, tag) if is_bypass_tag(tag) else None
    if outbound is None:
        raise ValidationError(f"Cannot find outbound {tag!r} for enabled GeoIP bypass region {region}.")
    if json_string_field(outbound, "protocol").lower() != "vless":
        raise ValidationError(f"Outbound {tag!r} for enabled GeoIP bypass region {region} must use protocol=vless.")
    return outbound


@dataclass
class WarningSourceGraph:
    outbounds: dict[str, dict]
    unavailable: set[str]

    def wireguard_profiles(self, source: dict) -> frozenset | None:
        """Профили во всей достижимой цепочке. None означает недоступную зависимость или цикл."""
        profiles = set()
        if json_string_field(source, "protocol") == "wireguard":
            profiles.add(warp.wireguard_profile_key(source))
        pending = _outbound_dependencies(source)
        dependencies = {}
        while pending:
            tag = pending.pop()
            if tag in self.unavailable:
                return None
            outbound = self.outbounds.get(tag)
            if outbound is None:
                return None
            if json_string_field(outbound, "protocol") == "wireguard":
                profiles.add(warp.wireguard_profile_key(outbound))
            dependencies[tag] = _outbound_dependencies(outbound)
            pending.update(dependencies[tag] - dependencies.keys())
        try:
            TopologicalSorter(dependencies).prepare()
        except CycleError:
            return None
        return frozenset(profiles)

    def balancer_sources(self, candidates: dict[str, dict], marker: dict | None) -> tuple[dict[str, dict], dict | None]:
        independent = {}
        transports = set()
        for tag, outbound in candidates.items():
            source = self.outbounds.get(tag, outbound)
            if tag not in self.unavailable and (profiles := self.wireguard_profiles(source)) is not None:
                independent[tag] = source
                transports.add(profiles)
        return independent, marker if marker and self.wireguard_profiles(marker) in transports else None


def _omit_defaults(values: dict, defaults: dict) -> None:
    for key, default in defaults.items():
        if values.get(key) in (None, default):
            values.pop(key, None)


def _normalize_warning_sockopt(sockopt: dict) -> None:
    """Сравнить эффективные режимы сокета, сохранив пользовательские параметры TCP маркера."""
    for key, default in (("domainStrategy", "asis"), ("addressPortStrategy", "none"), ("tproxy", "off")):
        value = sockopt.get(key)
        if isinstance(value, str):
            sockopt[key] = value.lower() or default
    happy = sockopt.get("happyEyeballs")
    if isinstance(happy, dict):
        _omit_defaults(happy, {"prioritizeIPv6": False, "tryDelayMs": 0, "interleave": 1, "maxConcurrentTry": 4})
    _omit_defaults(sockopt, {
        "domainStrategy": "asis", "addressPortStrategy": "none", "tproxy": "off", "dialerProxy": "",
        "mark": 0, "interface": "", "acceptProxyProtocol": False, "penetrate": False,
        "v6only": False, "tcpMptcp": False, "customSockopt": [], "trustedXForwardedFor": [], "happyEyeballs": {},
    })
    for key in ("tcpKeepAliveIdle", "tcpKeepAliveInterval", "tcpUserTimeout", "tcpMaxSeg",
                "tcpNoDelay", "tcpFastOpen", "tcpCongestion", "tcpWindowClamp"):
        sockopt.pop(key, None)


def _normalize_warning_stream(stream: dict) -> None:
    """Оставить параметры пути. Xray использует TCP без защиты по умолчанию."""
    network = stream.get("network")
    if network is None or (isinstance(network, str) and network.lower() in ("tcp", "raw")):
        stream.pop("network", None)
    security = stream.get("security")
    if security is None or (isinstance(security, str) and security.lower() in ("", "none")):
        stream.pop("security", None)
    raw = stream.pop("rawSettings", None)
    if raw is not None:
        stream["tcpSettings"] = raw
    tcp = stream.get("tcpSettings")
    if isinstance(tcp, dict):
        _omit_defaults(tcp, {"header": {"type": "none"}, "acceptProxyProtocol": False})
    sockopt = stream.get("sockopt")
    if isinstance(sockopt, dict):
        _normalize_warning_sockopt(sockopt)
    _omit_defaults(stream, {"tcpSettings": {}, "sockopt": {}})


def _fixed_warning_route(outbound: dict) -> dict:
    """Сравнить путь однозначного выхода с маркером с собственными параметрами TCP."""
    route = outbound_without_tag(outbound)
    if route.get("sendThrough") in (None, "", "0.0.0.0", "::"):
        route.pop("sendThrough", None)
    settings = route.get("settings")
    if route.get("protocol") == "freedom":
        if isinstance(settings, dict):
            domain_strategy = settings.pop("domainStrategy", "")
            strategy = settings.pop("targetStrategy", "") or domain_strategy
            if isinstance(strategy, str):
                strategy = strategy.lower()
            if strategy not in ("", "asis", None):
                settings["targetStrategy"] = strategy
            redirect = _freedom_redirect(settings)
            if redirect == ("", 0):
                settings.pop("redirect", None)
            elif redirect is not None:
                host, port = redirect
                settings["redirect"] = (_route_host(host, keep_trailing_dot=True) if host else None, port)
            _omit_defaults(settings, {"userLevel": 0, "proxyProtocol": 0})
        _omit_defaults(route, {"settings": {}})
    if route.get("protocol") == "wireguard":
        route["settings"] = warp.wireguard_profile_key(outbound)
    stream = route.get("streamSettings")
    if isinstance(stream, dict):
        _normalize_warning_stream(stream)
    _omit_defaults(route, {"streamSettings": {}})
    return route


def ordinary_warning_outbound(config: dict, region: str, *, previous_balancer: BalancerSources | None = None,
                             removed_tag: str | None = None, fallback_source: dict | None = None,
                             reuse_marker: bool = True, graph: WarningSourceGraph | None = None) -> dict:
    """Выбрать фиксированный источник без регионального bypass с учётом изменения выходов балансера."""
    rule = _warning_catchall_rule(config)
    marker_tag = geoip_warning_tag(region)
    outbound_tag = json_string_field(rule, "outboundTag")
    if rule is None or outbound_tag:
        if rule is None:
            outbound = current_catchall_source_outbound(config, fallback=fallback_source)
        elif graph is not None:
            outbound = graph.outbounds.get(outbound_tag)
        else:
            outbound = diagnostic_outbound_by_tag(config, outbound_tag)
        if outbound is None:
            raise ValidationError(f"Cannot find the outbound for {marker_tag}.")
        tag = outbound_tag or json_string_field(outbound, "tag")
        if graph is not None:
            source = graph.outbounds.get(tag, outbound)
            if tag in graph.unavailable or graph.wireguard_profiles(source) is None:
                raise ValidationError(f"Cannot choose an independent outbound for {marker_tag} from {tag}.")
            return source
        if removed_tag and (tag == removed_tag or _references_any_outbound(config, outbound, {removed_tag})):
            raise ValidationError(f"Outbound {tag} for {marker_tag} depends on removed {removed_tag}.")
        return outbound

    current = _balancer_sources(config, json_string_field(rule, "balancerTag"))
    candidates = current.outbounds
    marker = diagnostic_outbound_by_tag(config, marker_tag) if reuse_marker else None
    # Ссылку на WARP нельзя использовать как запасной выбор для нового общего маршрута.
    if is_shared_warp_marker(marker):
        marker = None
    if graph is not None:
        candidates, marker = graph.balancer_sources(candidates, marker)
    if marker and graph is None and removed_tag and _references_any_outbound(config, marker, {removed_tag}):
        marker = None
    complete = not current.fallback or current.fallback in current.outbounds
    possible = list(candidates.values())
    if current.may_use_default:
        default = current.default_outbound
        if default is None:
            complete = False
        else:
            default_tag = json_string_field(default, "tag")
            if graph is not None:
                default = graph.outbounds.get(default_tag, default)
                complete = complete and (
                    default_tag not in graph.unavailable and graph.wireguard_profiles(default) is not None
                )
            elif removed_tag:
                complete = complete and (
                    default_tag != removed_tag and not _references_any_outbound(config, default, {removed_tag})
                )
            possible.append(default)
    fixed = _fixed_outbound(possible) if complete else None
    uses_warp = any(_source_uses_warp(config, source)
                    for source in (*current.outbounds.values(), current.default_outbound))
    if uses_warp and removed_tag != warp.WARP_OUTBOUND_TAG:
        if (fixed and len(candidates) == len(current.outbounds)
                and not is_geoip_warning_tag(json_string_field(fixed, "tag"))):
            return fixed
        raise ValidationError(f"Cannot confirm warp-out as the only source for {marker_tag} from balancer {current.tag}.")
    if marker and previous_balancer == current:
        if graph is None or fixed is None or _fixed_warning_route(marker) == _fixed_warning_route(fixed):
            return marker
    if fixed and not (graph is None and removed_tag and _references_any_outbound(config, fixed, {removed_tag})):
        return fixed

    if marker:
        if previous_balancer is None:
            return marker
        if previous_balancer.tag == current.tag and complete:
            if any(name != marker_tag and outbounds_equivalent(marker, item) for name, item in candidates.items()):
                return marker
            # Если клон однозначно указывал на заменённый выход, следуем за его настройками.
            # Порядок выходов не определяет выбор динамической стратегии.
            updated = _fixed_outbound(
                candidates[name] for name, old in previous_balancer.outbounds.items()
                if name != marker_tag and name in candidates and outbounds_equivalent(marker, old)
            )
            if updated and not (graph is None and removed_tag and _references_any_outbound(config, updated, {removed_tag})):
                return updated
    detail = f" after removing {removed_tag}" if removed_tag else ""
    raise ValidationError(f"Cannot choose a fixed outbound for {marker_tag} from balancer {current.tag}{detail}.")


def warning_source_outbound(
    config: dict[str, Any],
    region_code: str,
    *,
    source_outbound: dict[str, Any] | None = None,
    enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
    previous_balancer: BalancerSources | None = None,
    removed_tag: str | None = None,
    graph: WarningSourceGraph | None = None,
    reuse_marker: bool = True,
) -> dict[str, Any]:
    if (outbound := _enabled_bypass_source(config, region_code, enabled_routes)) is not None:
        return outbound
    if reuse_marker and enabled_routes is None:
        existing = diagnostic_outbound_by_tag(config, geoip_warning_tag(region_code))
        matched_bypass = matching_bypass_outbound_for_warning(config, existing)
        if matched_bypass:
            return matched_bypass
    return ordinary_warning_outbound(config, region_code, previous_balancer=previous_balancer,
                                    removed_tag=removed_tag, fallback_source=source_outbound,
                                    graph=graph, reuse_marker=reuse_marker)


def sync_geoip_warning_outbounds(
    config: dict[str, Any],
    *,
    source_outbound: dict[str, Any] | None = None,
    enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
    previous_balancer: BalancerSources | None = None,
    removed_tag: str | None = None,
    check_wireguard_source: bool = False,
    check_dependencies: bool = False,
    reselect_region: str = "",
) -> bool:
    tags = warning_tags(config)
    if not tags:
        return False
    if enabled_routes is not None and not isinstance(enabled_routes, dict):
        enabled_routes = tuple(enabled_routes)
    outbounds_by_tag = RoutingTargetIndex(config).outbounds if check_dependencies or check_wireguard_source else {}
    graph = None
    if check_wireguard_source:
        # Используем привязки bypass, которые получит итоговый config.json.
        # Обычные маркеры до выбора их источников не подтверждают друг друга.
        bound = {tag: source for tag in tags
                 if (source := _enabled_bypass_source(config, region_from_geoip_warning_tag(tag), enabled_routes))}
        unavailable = set(tags) - bound.keys()
        if removed_tag:
            unavailable.add(removed_tag)
        graph = WarningSourceGraph(outbounds_by_tag | bound, unavailable)
    reselect_tag = geoip_warning_tag(reselect_region) if reselect_region else ""
    sources = {
        tag: warning_source_outbound(
            config,
            region_from_geoip_warning_tag(tag),
            source_outbound=source_outbound,
            enabled_routes=enabled_routes, previous_balancer=previous_balancer, removed_tag=removed_tag,
            graph=graph, reuse_marker=tag != reselect_tag,
        )
        for tag in tags
    }
    planned = {tag: _warning_outbound(config, tag, source) for tag, source in sources.items()}
    if check_dependencies or check_wireguard_source or any(map(is_shared_warp_marker, planned.values())):
        index = outbounds_by_tag or RoutingTargetIndex(config).outbounds
        final = WarningSourceGraph(index | planned, {removed_tag} if removed_tag else set())
        for tag, outbound in planned.items():
            if final.wireguard_profiles(outbound) is None:
                raise ValidationError(f"Cannot resolve outbound dependencies for {tag} in the final routing configuration.")
    changed = False
    outbounds = json_field(config, "outbounds")
    for tag, replacement in planned.items():
        existing = diagnostic_outbound_by_tag(config, tag)
        if not outbounds_equivalent(existing, replacement):
            if outbounds is None:
                outbounds = config.setdefault("outbounds", [])
            if existing is None:
                if not is_bypass_tag(json_string_field(sources[tag], "tag")):
                    _check_new_warning_tag(config, tag)
                outbounds.append(replacement)
            else:
                outbounds[outbounds.index(existing)] = replacement
            changed = True
    if ordinary_warning_uses_warp(config):
        for tag in tags:
            region = region_from_geoip_warning_tag(tag)
            if enabled_route_for_region(enabled_routes, region) or (
                enabled_routes is None and matching_bypass_outbound_for_warning(config, planned[tag])
            ):
                continue
            if not warning_matches_active_ordinary_outbound(config, diagnostic_outbound_by_tag(config, tag)):
                raise ValidationError(f"Cannot confirm the shared warp-out route for {tag}.")
    return sync_client_warnings(config, enabled_routes=enabled_routes) or changed


def apply_bypass_route(
    config: dict[str, Any], tag: str, region_code: str, *, replaced_tag: str = "", check_reachability: bool = True,
    restored_strategy: str = "",
) -> None:
    region = normalize_region_code(region_code)
    source = bypass_outbound(config, tag)
    if not source:
        raise ValueError(f"Bypass outbound is not configured: {tag}")
    preserve_legacy_warp_default(config, restored_strategy=restored_strategy)
    cascade_config.ensure_direct_first(config)
    ensure_private_block_rule(config)
    remove_direct_bypass_region_rules(config, region, tag=tag)
    if replaced_tag and replaced_tag != tag:
        remove_direct_bypass_region_rules(config, region, tag=replaced_tag)
    ensure_geoip_warning_outbound(config, region, source)
    index = RoutingTargetIndex(config)
    ensure_geoip_warning_rule(config, region, index=index)
    if check_reachability:
        ensure_bypass_route_reachable(config, tag, region, index=index)
    ensure_geoip_domain_strategy(config)


def ensure_retained_bypass_routes_reachable(
    config: dict, previous: dict, routes: Iterable[dict], *, index: RoutingTargetIndex | None = None,
) -> None:
    """Отклонить новое перекрытие протокола или открытие ранее заблокированных портов."""
    index = index or RoutingTargetIndex(config)
    previous_index = RoutingTargetIndex(previous)
    for route in routes:
        if route.get("regionCode"):
            ensure_bypass_route_reachable(
                config, route["tag"], route["regionCode"], index=index, previous_index=previous_index,
            )


def ensure_bypass_route_reachable(
    config: dict, tag: str, region: str, *, index: RoutingTargetIndex | None = None,
    previous_index: RoutingTargetIndex | None = None,
) -> None:
    if previous_index is None:
        conflict = shadowing_region_rule(config, region, index=index)
        if conflict is None:
            return
    else:
        conflict = {network: [] for network in _IP_NETWORKS}
        opened = []
        for network in sorted(_IP_NETWORKS):
            scope = frozenset({network})
            after_coverage = _RegionCoverage()
            before_coverage = _RegionCoverage()
            after = shadowing_region_rule(config, region, index=index, networks=scope, coverage=after_coverage)
            before = shadowing_region_rule(
                previous_index.config, region, index=previous_index, networks=scope, coverage=before_coverage,
            )
            if after is not None and before is None:
                conflict[network] = after[network]
            blocked = sorted(before_coverage.blocked)
            if (before_coverage.scoped_blocked & after_coverage.scoped_diverted
                    or _remaining_ports(blocked, sorted(after_coverage.diverted)) != blocked):
                opened.append(network.upper())
        if not any(conflict.values()):
            if opened:
                protocols = ", ".join(opened)
                raise ValidationError(
                    f"Cannot keep {tag} reachable for {region}: previously blocked {protocols} traffic "
                    "would be diverted by earlier routing rules."
                )
            return
    if len(conflict["tcp"]) == len(conflict["udp"]) == 1 and conflict["tcp"][0] is conflict["udp"][0]:
        target = region_shadow_targets(conflict)["tcp"][0]
        detail = f"an earlier routing rule sends the entire region to {target}"
    elif not all(conflict.values()):
        network = "tcp" if conflict["tcp"] else "udp"
        targets = " / ".join(region_shadow_targets(conflict)[network])
        detail = f"earlier routing rules cover all {network.upper()} traffic for the region ({targets})"
    else:
        detail = f"earlier routing rules cover the entire region ({region_shadow_summary(conflict)})"
    operation = f"enable {tag} for {region}" if previous_index is None else f"keep {tag} reachable for {region}"
    raise ValidationError(f"Cannot {operation}: {detail}.")


def disable_bypass_route(
    config: dict[str, Any],
    tag: str,
    region_code: str,
    *,
    remove_outbound: bool = False,
    env_values: dict[str, str] | None = None,
    retained_owner: str = "",
    defer_warning_source: bool = False,
) -> None:
    region = normalize_region_code(region_code)
    preserve_legacy_warp_default(config, restored_strategy=geoip_restored_strategy(config, env_values))
    cascade_config.ensure_direct_first(config)
    if retained_owner and retained_owner != tag:
        remove_direct_bypass_region_rules(config, region, tag=tag)
        if remove_outbound:
            _remove_unused_bypass_outbound(config, tag)
        return
    had_geoip_rules = has_geoip_dependent_rules(config)
    keep_warning = (env_values or {}).get("ACTIVITY_XRAY_GEOIP_WARNING_CODE", "").strip().upper() == region
    if not keep_warning:
        remove_geoip_warning_route(config, region)
    remove_direct_bypass_region_rules(config, region, tag=tag)
    if remove_outbound:
        _remove_unused_bypass_outbound(config, tag)
    if keep_warning:
        if not defer_warning_source:
            ensure_geoip_warning_outbound(config, region, ordinary_warning_outbound(config, region, reuse_marker=False))
        ensure_geoip_warning_rule(config, region)
        ensure_geoip_domain_strategy(config, env_values)
    else:
        restore_geoip_domain_strategy_if_unused(config, env_values, had_geoip_rules=had_geoip_rules)


def has_geoip_dependent_rules(config: dict[str, Any]) -> bool:
    for rule in effective_routing_field(config, "rules") or ():
        tag = json_string_field(rule, "outboundTag")
        if is_geoip_warning_tag(tag) and not client_warning_region(tag):
            return True
        if is_bypass_tag(tag) and any(value.startswith("geoip:") for value in rule_values(rule, "ip")):
            return True
    return False


def geoip_restored_strategy(config: dict, env_values: dict[str, str] | None) -> str:
    previous = (env_values or {}).get(GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV)
    if previous:
        return previous
    if (str(effective_routing_field(config, "domainStrategy") or "").lower() == "ipondemand"
            and has_geoip_dependent_rules(config)):
        return "IPIfNonMatch"
    return ""


def _remove_unused_bypass_outbound(config: dict, tag: str) -> None:
    if any(json_string_field(rule, "outboundTag") == tag for rule in routing_rules(config)):
        raise ValidationError(f"Cannot remove {tag}: a custom routing rule still uses this outbound.")
    remove_tagged_outbounds(config, tag)


def ensure_geoip_domain_strategy(config: dict[str, Any], env_values: dict[str, str] | None = None) -> None:
    routing, key = routing_member(config, "domainStrategy")
    previous = str(routing.get(key) or "AsIs")
    # В старой установке с действующими правилами и без сохранённого
    # значения IPOnDemand уже мог выставить менеджер.
    if (env_values is not None and not env_values.get(GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV)
            and (previous != "IPOnDemand" or not has_geoip_dependent_rules(config))):
        env_values[GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV] = previous
    routing[key] = "IPOnDemand"


def restore_geoip_domain_strategy_if_unused(
    config: dict[str, Any], env_values: dict[str, str] | None = None, *, had_geoip_rules: bool,
) -> bool:
    """Восстанавливать стратегию только при снятии последнего правила GeoIP."""
    if not had_geoip_rules or has_geoip_dependent_rules(config):
        return False
    routing, key = routing_member(config, "domainStrategy")
    previous = ""
    if env_values is not None:
        previous = env_values.pop(GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, "")
    if previous:
        routing[key] = previous
        return True
    if str(routing.get(key) or "").lower() == "ipondemand":
        routing[key] = "IPIfNonMatch"
        return True
    return False


def configured_bypass_for_warning(
    config: dict[str, Any],
    region_code: str,
    *,
    enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
) -> str:
    """При известных метаданных совпадение настроек само по себе не означает включённый bypass."""
    warning = outbound_by_tag(config, geoip_warning_tag(region_code))
    if enabled_routes is not None:
        route = enabled_route_for_region(enabled_routes, region_code)
        tag = str((route or {}).get("tag") or "")
        return tag if outbounds_equivalent(bypass_outbound(config, tag), warning) else ""
    matched = matching_bypass_outbound_for_warning(config, warning)
    return str(matched.get("tag") or "") if matched else ""


def bypass_event_risk(
    config: dict[str, Any], outbound_tag: str,
    *, enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
) -> str:
    if not is_geoip_warning_tag(outbound_tag) or client_warning_region(outbound_tag):
        return ""
    region = region_from_geoip_warning_tag(outbound_tag)
    if configured_bypass_for_warning(config, region, enabled_routes=enabled_routes):
        return f"xray-bypass:{region}"
    return ""


class ForeignRoute(Enum):
    """Результат сопоставления наблюдаемого маршрута FOREIGN с настройками Xray."""

    ORDINARY = auto()
    BYPASS = auto()
    MISSING = auto()
    UNVERIFIED_WARNING = auto()
    UNVERIFIED_OUTBOUND = auto()


def _route_host(host: str, *, keep_trailing_dot: bool = False) -> str | IPv4Address | IPv6Address:
    try:
        address = ip_address(host)
    except ValueError:
        return (host if keep_trailing_dot else host.removesuffix(".")).lower()
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def matches_access_log_destination(target: str, host: str, port: int) -> bool:
    network, _, endpoint = target.partition(":")
    logged_host, _, logged_port = endpoint.rpartition(":")
    if network.lower() != "tcp" or logged_port != str(port):
        return False
    if ":" in logged_host and logged_host.startswith("[") and logged_host.endswith("]"):
        logged_host = logged_host[1:-1]
    return _route_host(logged_host) == _route_host(host)


def _freedom_redirect(settings: object) -> tuple[str, int] | None:
    """Пустой хост и нулевой порт наследуются от назначения. None означает ошибку разбора."""
    if settings is None:
        return "", 0
    if not isinstance(settings, dict):
        return None
    redirect = settings.get("redirect")
    if redirect is None or redirect == "":
        return "", 0
    if not isinstance(redirect, str):
        return None
    match = re.fullmatch(r"(?:\[([^\[\]]*)\]|([^:\[\]]*)):([0-9]+)", redirect)
    if not match:
        return None
    host = match[1] or match[2] or ""
    digits = match[3].lstrip("0") or "0"
    if len(digits) > 5:
        return None
    port = int(digits)
    if port > 65535:
        return None
    if host:
        host = host.strip()
        if not host:
            return None
        address = _route_host(host)
        if not isinstance(address, str) and address.is_unspecified:
            host = ""
    return host, port


def _effective_freedom_redirect(settings: object) -> tuple[str, int] | None:
    if isinstance(settings, dict):
        # В строковом поле FreedomConfig последующий null сохраняет прежнее значение.
        fields = {key: value for key, value in settings.items() if value is not None}
        settings = {"redirect": json_field(fields, "redirect")}
    return _freedom_redirect(settings)


def _redirect_destination(destination: tuple[str, int], settings: object) -> tuple[str, int] | None:
    override = _effective_freedom_redirect(settings)
    if override is None:
        return None
    host, port = override
    return host or destination[0], port or destination[1]


def diagnostic_outbound_by_tag(config: dict, tag: str) -> dict | None:
    """Найти импортированный тег с правилами чтения Xray для пробы и диагностики."""
    return next((item for item in json_field(config, "outbounds") or () if json_string_field(item, "tag") == tag), None)


_VLESS_USER_FIELDS = {"id", "encryption", "flow", "email", "level"}
_VLESS_SERVER_FIELDS = {"address", "port", "users"}
_TERMINAL_PROXY_PROTOCOLS = _BLACKHOLE_PROTOCOLS | {
    "http", "shadowsocks", "socks", "vless", "vmess", "trojan", "hysteria", "dns", "wireguard",
}


def _vless_fields(obj: object, names: set[str]) -> dict | None:
    """Читать только известную структуру VLESS. В прикладные словари не заходим."""
    if not isinstance(obj, dict):
        return None
    fields = {}
    for key, value in obj.items():
        name = key.casefold()
        if name not in names:
            return None
        if name == "vnext" and fields.get(name) and value is not None:
            # Go может дополнить элементы предыдущего среза указателей.
            return None
        if value is not None or name in {"address", "users", "vnext"}:
            fields[name] = value
    return fields


def _vless_uuid(value: str) -> str | None:
    try:
        size = len(value.encode())
    except UnicodeEncodeError:
        return None
    if 0 < size <= 30:
        # Xray использует UUID v5 с нулевым namespace для коротких идентификаторов.
        return uuid5(UUID(int=0), value).hex
    if re.fullmatch(r"[0-9a-fA-F]{8}(?:-?[0-9a-fA-F]{4}){3}-?[0-9a-fA-F]{12}", value):
        return value.replace("-", "").lower()
    return None


def _diagnostic_vless_peer(settings: object) -> tuple[dict, bool]:
    """Доказанные свойства peer и признак полного разбора настроек."""
    fields = _vless_fields(settings, {"address", "port", "vnext"} | _VLESS_USER_FIELDS)
    if fields is None:
        return {}, False
    server = user = fields
    if fields.get("address") is None:
        servers = fields.get("vnext")
        if not isinstance(servers, list) or len(servers) != 1:
            return {}, False
        server = _vless_fields(servers[0], _VLESS_SERVER_FIELDS)
        if server is None:
            return {}, False
        users = server.get("users")
        user = _vless_fields(users[0], _VLESS_USER_FIELDS) if isinstance(users, list) and len(users) == 1 else None
    facts = {}
    host, port = server.get("address"), server.get("port")
    if isinstance(host, str) and host and not host.startswith("env:"):
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if host.strip():
            facts["address"] = str(_route_host(host.strip(), keep_trailing_dot=True))
    if type(port) is int and 0 < port <= 65535:
        facts["port"] = port
    if user is None or not isinstance(user.get("id"), str) or not (user_id := _vless_uuid(user["id"])):
        return facts, False
    facts["id"] = user_id
    for name in ("encryption", "flow", "email"):
        value = user.get(name, "")
        if not isinstance(value, str):
            return facts, False
        facts[name] = value
    level = user.get("level", 0)
    if type(level) is not int or not 0 <= level < 2**32:
        return facts, False
    facts["level"] = level
    return facts, "address" in facts and "port" in facts


def _diagnostic_outbound(outbound: dict) -> tuple[str, dict, str | None]:
    protocol = json_string_field(outbound, "protocol").lower()
    settings = json_field(outbound, "settings")
    facts, complete = _diagnostic_vless_peer(settings) if protocol == "vless" else ({}, False)
    fields = {}
    for key, value in outbound.items():
        name = key.casefold()
        if name == "tag":
            continue
        if name == "protocol":
            if value is not None and not isinstance(value, str):
                return "", {}, None
            fields[name] = protocol
        elif name == "settings":
            # Settings хранится в RawMessage и при повторе заменяется целиком.
            fields[name] = facts if complete else settings
        else:
            if name not in {"streamsettings", "proxysettings", "sendthrough", "mux", "targetstrategy"}:
                name = key
            if name in fields:
                return protocol, facts, None
            fields[name] = value
    return protocol, facts, json.dumps([complete, ordered_diagnostic_json(fields)])


def _compare_diagnostic_outbounds(left: dict | None, right: dict | None, *, retagged_copy: bool = False) -> bool | None:
    """True — копия, False — доказан другой peer, None — данных для решения недостаточно."""
    if not left or not right:
        return None
    protocol, peer, config = _diagnostic_outbound(left)
    other_protocol, other_peer, other_config = _diagnostic_outbound(right)
    if config is not None and config == other_config:
        return True
    if config is None and other_config is None and protocol and protocol == other_protocol:
        # Когда порядок повторов значим, дословная копия всё равно доказуема.
        # У двух ссылок балансера должен совпадать и тег. У копии для GeoIP тег меняет менеджер.
        def original(outbound):
            if retagged_copy:
                outbound = {key: value for key, value in outbound.items() if key.casefold() != "tag"}
            return json.dumps(outbound)

        if original(left) == original(right):
            return True
    known_protocols = _TERMINAL_PROXY_PROTOCOLS | {"freedom", "direct", "loopback"}
    pair = {protocol, other_protocol}
    if len(pair) == 2 and "vless" in pair and pair <= known_protocols:
        return False
    for field in ("address", "port", "id", "flow", "encryption"):
        if field in peer and field in other_peer and peer[field] != other_peer[field]:
            return False
    return None


def diagnostic_outbounds_equivalent(left: dict | None, right: dict | None) -> bool:
    return _compare_diagnostic_outbounds(left, right, retagged_copy=True) is True


def _matches_ordinary_outbound(candidate: dict | None, warning: dict | None) -> bool:
    tag = json_string_field(candidate, "tag")
    return (
        not is_bypass_tag(tag)
        and not is_geoip_warning_tag(tag)
        and diagnostic_outbounds_equivalent(candidate, warning)
    )


def _warning_catchall_rule(config: dict) -> dict | None:
    return next((rule for rule in effective_routing_field(config, "rules") or () if _covers_all_traffic(rule)), None)


def _warning_default_outbound(config: dict) -> dict | None:
    return next(iter(json_field(config, "outbounds") or ()), None)


def _active_warning_sources(config: dict) -> list[dict | None]:
    rule = _warning_catchall_rule(config)
    if rule is None:
        return [_warning_default_outbound(config)]
    if tag := json_string_field(rule, "outboundTag"):
        return [diagnostic_outbound_by_tag(config, tag)]
    return RoutingTargetIndex(config).balancer_candidates(json_string_field(rule, "balancerTag"))


def ordinary_warning_uses_warp(config: dict) -> bool:
    """Выбран ли warp-out для обычного маркера, даже если сам выход отсутствует."""
    rule = _warning_catchall_rule(config)
    if tag := json_string_field(rule, "outboundTag"):
        return tag == warp.WARP_OUTBOUND_TAG or _source_uses_warp(config, diagnostic_outbound_by_tag(config, tag))
    if rule is None:
        return _source_uses_warp(config, _warning_default_outbound(config))
    balancer = RoutingTargetIndex(config).balancer_sources(json_string_field(rule, "balancerTag"))
    return any(_source_uses_warp(config, item) for item in (*balancer.outbounds.values(), balancer.default_outbound))


def warning_matches_active_ordinary_outbound(config: dict, warning: dict | None) -> bool:
    """Найти обычный источник маркера при однозначном общем маршруте."""
    uses_warp = ordinary_warning_uses_warp(config)
    if uses_warp or is_shared_warp_marker(warning):
        if not uses_warp or not warning:
            return False
        try:
            _require_warp_target(config)
            region = _marker_region(json_string_field(warning, "tag"))
            if not region:
                return False
            source = ordinary_warning_outbound(config, region, reuse_marker=False)
            effective = RoutingTargetIndex._by_tag(probe_outbounds(config))
            graph = WarningSourceGraph(effective, set(warning_tags(config)))
            source_tag = json_string_field(source, "tag")
            if source_tag in graph.unavailable or graph.wireguard_profiles(effective.get(source_tag, source)) is None:
                return False
        except ValidationError:
            return False
        if source_tag == warp.WARP_OUTBOUND_TAG:
            return is_shared_warp_marker(warning)
        return _matches_ordinary_outbound(source, warning)
    candidates = _active_warning_sources(config)
    return bool(candidates) and all(_matches_ordinary_outbound(outbound, warning) for outbound in candidates)


def matches_managed_orphan_warning(config: dict, tag: str) -> bool:
    marker = diagnostic_outbound_by_tag(config, tag)
    if is_shared_warp_marker(marker) or warning_matches_active_ordinary_outbound(config, marker):
        return True
    return any(
        (json_string_field(source, "tag") in (cascade_config.DIRECT_TAG, warp.WARP_OUTBOUND_TAG)
         or cascade_config.is_cascade_tag(json_string_field(source, "tag")))
        and _matches_ordinary_outbound(source, marker)
        for source in json_field(config, "outbounds") or ()
    )


def _marker_region(tag: str) -> str:
    try:
        region = region_from_geoip_warning_tag(tag)
    except ValueError:
        return ""
    return region if region and tag == geoip_warning_tag(region) else ""


def _foreign_outbound_path(config: dict, tag: str) -> tuple[list[dict], bool]:
    """Проследить явные ссылки freedom до выхода запроса. Ссылки VLESS относятся к его upstream."""
    index = RoutingTargetIndex(config)
    path, terminal = index.outbound_path(index.outbounds.get(tag))
    return path, terminal is not None


def _copied_warning_uses_bypass(
    config: dict, routes: dict[str, dict], warning: dict, region: str, warning_region: str,
) -> bool | None:
    """Определить назначение копии по её настройкам. None означает неподтверждённый источник."""
    rules = effective_routing_field(config, "rules") or ()
    if warning_matches_active_ordinary_outbound(config, warning):
        return False
    matched_bypass = any(
        is_bypass_tag(json_string_field(item, "tag")) and diagnostic_outbounds_equivalent(item, warning)
        for item in json_field(config, "outbounds") or ()
    )
    standalone = (
        region == warning_region
        and not enabled_route_for_region(routes, region)
        and any(
            is_geoip_warning_rule_for_region(rule, region)
            for rule in rules
        )
    )
    if standalone and any(_matches_ordinary_outbound(item, warning) for item in config.get("outbounds", [])):
        # При общем endpoint сохранённые выходы не позволяют определить источник копии.
        return None if matched_bypass else False
    return True if matched_bypass else None


def target_warning_matches_bypass(
    config: dict, routes: dict[str, dict], tag: str, region: str, warning_region: str,
) -> bool:
    """Подтвердить выбранный обход по маркеру и его фактическому выходу."""
    selected = diagnostic_outbound_by_tag(config, tag)
    marker = diagnostic_outbound_by_tag(config, geoip_warning_tag(region))
    if (
        not is_bypass_tag(tag) or json_string_field(selected, "protocol").lower() != "vless"
        or json_string_field(marker, "protocol").lower() != "vless" or not diagnostic_outbounds_equivalent(selected, marker)
    ):
        return False
    rules = effective_routing_field(config, "rules") or ()
    if not any(is_geoip_warning_rule_for_region(rule, region) for rule in rules):
        return False
    owner = enabled_route_for_region(routes, region)
    if owner:
        return routes.get(tag) == owner and owner.get("tag") == tag
    # Без записи владельца требуется исключить каждый возможный обычный источник
    # и каждый другой bypass. Для отдельного предупреждения возможен и прежний обычный выход.
    candidates = _active_warning_sources(config)
    if not candidates:
        return False
    for outbound in json_field(config, "outbounds") or ():
        other = json_string_field(outbound, "tag")
        if is_bypass_tag(other) or (warning_region == region and not is_geoip_warning_tag(other)):
            candidates.append(outbound)
    return all(
        json_string_field(source, "tag") == tag or _compare_diagnostic_outbounds(source, marker) is False
        for source in candidates
    )


def classify_foreign_route(
    config: dict, routes: dict[str, dict], outbound: str, expected_marker: str, warning_region: str,
    destination: tuple[str, int],
) -> ForeignRoute:
    """Определить исход FOREIGN по тегу журнала, снимку маршрутов и исходному назначению запроса."""
    if not outbound:
        return ForeignRoute.MISSING
    if outbound == expected_marker or is_bypass_tag(outbound):
        return ForeignRoute.BYPASS
    path, complete = _foreign_outbound_path(config, outbound)
    is_marker = bool(_marker_region(outbound))
    if not path and not is_marker:
        # Нет описания прямо зафиксированного обычного тега и явных указаний на bypass.
        return ForeignRoute.ORDINARY
    unverified = not complete
    effective: tuple[str, int] | None = destination
    for node in path:
        tag = json_string_field(node, "tag")
        if tag == expected_marker or is_bypass_tag(tag):
            return ForeignRoute.BYPASS
        freedom = json_string_field(node, "protocol").lower() in {"freedom", "direct"}
        if freedom and effective is not None:
            effective = _redirect_destination(effective, json_field(node, "settings"))
        node_region = _marker_region(tag)
        if not node_region:
            continue
        owner = enabled_route_for_region(routes, node_region) or {}
        owner_tag = owner.get("tag")
        if is_bypass_tag(owner_tag) and diagnostic_outbounds_equivalent(diagnostic_outbound_by_tag(config, owner_tag), node):
            return ForeignRoute.BYPASS
        if freedom:
            # Назначение freedom и явный следующий outbound известны из самого пути.
            continue
        uses_bypass = _copied_warning_uses_bypass(config, routes, node, node_region, warning_region)
        if uses_bypass:
            return ForeignRoute.BYPASS
        if uses_bypass is None:
            unverified = True
    if (
        unverified or effective is None
        or effective[1] != destination[1] or _route_host(effective[0]) != _route_host(destination[0])
    ):
        return ForeignRoute.UNVERIFIED_WARNING if is_marker else ForeignRoute.UNVERIFIED_OUTBOUND
    return ForeignRoute.ORDINARY
