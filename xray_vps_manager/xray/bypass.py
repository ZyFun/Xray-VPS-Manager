"""Helpers for GeoIP bypass routing through named VLESS outbounds."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from enum import Enum, auto
from graphlib import CycleError, TopologicalSorter
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import re
from typing import Any, Iterable

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import client_routes, warp

BYPASS_TAG_PREFIX = "bypass-"
GEOIP_WARNING_OUTBOUND_PREFIX = "geoip-warning-"
GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV = "ACTIVITY_XRAY_GEOIP_PREVIOUS_DOMAIN_STRATEGY"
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
    return normalize_region_code(text[len(GEOIP_WARNING_OUTBOUND_PREFIX):])


def routing_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    return cascade_config.routing_rules(config)


def outbound_by_tag(config: dict[str, Any], tag: str) -> dict[str, Any] | None:
    for outbound in config.get("outbounds", []):
        if outbound.get("tag") == tag:
            return outbound
    return None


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
    kept = [outbound for outbound in outbounds if outbound.get("tag") != tag]
    if len(kept) == len(outbounds):
        return False
    config["outbounds"] = kept
    return True


def upsert_bypass_outbound(config: dict[str, Any], outbound: dict[str, Any]) -> None:
    tag = str(outbound.get("tag") or "")
    if not is_bypass_tag(tag):
        raise ValueError(f"Bypass outbound tag must start with {BYPASS_TAG_PREFIX}: {tag}")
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
    return [str(value) for value in cascade_config.rule_values(rule, key)]


def is_api_rule(rule: dict[str, Any]) -> bool:
    return rule.get("outboundTag") == cascade_config.API_TAG or cascade_config.API_TAG in rule_values(rule, "inboundTag")


def ensure_private_block_rule(config: dict[str, Any]) -> None:
    rules = routing_rules(config)
    for rule in rules:
        if (
            rule.get("type") == "field"
            and rule.get("outboundTag") == cascade_config.BLOCKED_TAG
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
    return geoip_rule_value(region_code) in {value.lower() for value in rule_values(rule, "ip")}


def is_client_route_rule(rule: dict[str, Any]) -> bool:
    return str(rule.get("balancerTag") or "").startswith(client_routes.CLIENT_BALANCER_PREFIX)


def insert_before_client_or_catchall(config: dict[str, Any], rule: dict[str, Any]) -> None:
    rules = routing_rules(config)
    insert_index = len(rules)
    for index, existing in enumerate(rules):
        if is_client_route_rule(existing) or cascade_config.is_xray_catchall_rule(existing):
            insert_index = index
            break
    rules.insert(insert_index, rule)


def is_geoip_warning_rule_for_region(rule: dict[str, Any], region_code: str) -> bool:
    return rule.get("outboundTag") == geoip_warning_tag(region_code) and rule_targets_region(rule, region_code)


def is_direct_bypass_region_rule(rule: dict[str, Any], region_code: str) -> bool:
    return is_bypass_tag(rule.get("outboundTag")) and rule_targets_region(rule, region_code)


def remove_direct_bypass_region_rules(config: dict[str, Any], region_code: str) -> bool:
    rules = routing_rules(config)
    kept = [rule for rule in rules if not is_direct_bypass_region_rule(rule, region_code)]
    if len(kept) == len(rules):
        return False
    config["routing"]["rules"] = kept
    return True


def ensure_geoip_warning_rule(config: dict[str, Any], region_code: str) -> None:
    tag = geoip_warning_tag(region_code)
    rules = routing_rules(config)
    kept: list[dict[str, Any]] = []
    found = None
    global_before_warning = False
    for rule in rules:
        if is_geoip_warning_rule_for_region(rule, region_code):
            if found is not None:
                continue
            found = rule
            if global_before_warning:
                continue
        elif found is None and cascade_config.is_xray_catchall_rule(rule):
            global_before_warning = True
        kept.append(rule)
    config["routing"]["rules"] = kept
    if found is not None and not global_before_warning:
        return
    insert_before_client_or_catchall(
        config,
        found if found is not None else {
            "type": "field",
            "ip": [geoip_rule_value(region_code)],
            "outboundTag": tag,
        },
    )


def remove_geoip_warning_route(config: dict[str, Any], region_code: str) -> bool:
    tag = geoip_warning_tag(region_code)
    changed = remove_tagged_outbounds(config, tag)
    rules = routing_rules(config)
    kept = [
        rule
        for rule in rules
        if not (rule.get("outboundTag") == tag and rule_targets_region(rule, region_code))
    ]
    if len(kept) != len(rules):
        config["routing"]["rules"] = kept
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


def clone_outbound_with_tag(outbound: dict[str, Any], tag: str) -> dict[str, Any]:
    result = copy.deepcopy(outbound)
    result["tag"] = tag
    return result


def ensure_geoip_warning_outbound(config: dict[str, Any], region_code: str, source_outbound: dict[str, Any]) -> None:
    tag = geoip_warning_tag(region_code)
    remove_tagged_outbounds(config, tag)
    config.setdefault("outbounds", []).append(clone_outbound_with_tag(source_outbound, tag))


def current_catchall_source_outbound(config: dict[str, Any], fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    catchall = cascade_config.current_catchall_tag(config)
    if catchall:
        outbound = outbound_by_tag(config, catchall)
        if outbound:
            return outbound
    if fallback:
        return fallback
    # Without a catch-all rule the copy keeps the actual default route and does not reorder outbounds.
    # A copy of bypass-* (or of an outbound with the same settings) would be taken for a bypass marker of the region.
    default = cascade_config.default_outbound(config)
    if default and not matching_bypass_outbound_for_warning(config, default):
        return default
    return outbound_by_tag(config, cascade_config.DIRECT_TAG) or cascade_config.ensure_direct_outbound(config)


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
        item.get("tag")
        for item in config.get("outbounds", [])
        if is_geoip_warning_tag(item.get("tag"))
    }
    tags.update(
        rule.get("outboundTag")
        for rule in routing_rules(config)
        if is_geoip_warning_tag(rule.get("outboundTag"))
    )
    return sorted(str(tag) for tag in tags if tag)


def _references_any_outbound(config: dict, outbound: dict, targets: set[str]) -> bool:
    pending = cascade_config.referenced_outbound_tags({"outbounds": [outbound]})
    seen = set()
    while pending:
        tag = pending.pop()
        if tag in targets:
            return True
        seen.add(tag)
        linked = outbound_by_tag(config, tag)
        if linked:
            pending.update(cascade_config.referenced_outbound_tags({"outbounds": [linked]}) - seen)
    return False


@dataclass(frozen=True)
class BalancerSources:
    tag: str
    outbounds: dict[str, dict]
    fallback: str


def effective_balancer_sources(config: dict) -> BalancerSources:
    tag = cascade_config.effective_balancer_tag(config)
    if not tag:
        return BalancerSources("", {}, "")
    balancer = next((item for item in config["routing"].get("balancers", []) if item.get("tag") == tag), {})
    selected = balancer.get("selector")
    if isinstance(selected, str):
        selected = selected.split(",")
    selectors = tuple(value for value in (selected or ()) if isinstance(value, str))
    fallback = balancer.get("fallbackTag") or ""
    outbounds = {
        name: copy.deepcopy(item) for item in config.get("outbounds", [])
        if isinstance(name := item.get("tag"), str) and (name.startswith(selectors) or name == fallback)
    }
    return BalancerSources(tag, outbounds, fallback)


def _fixed_outbound(candidates: Iterable[dict]) -> dict | None:
    options = iter(candidates)
    first = next(options, None)
    return first if first and all(outbounds_equivalent(first, item) for item in options) else None


def _enabled_bypass_source(config: dict, region: str, enabled_routes) -> dict | None:
    route = enabled_route_for_region(enabled_routes, region)
    return bypass_outbound(config, str(route.get("tag") or "")) if route else None


@dataclass
class WarningSourceGraph:
    outbounds: dict[str, dict]
    unavailable: set[str]

    def wireguard_profiles(self, source: dict) -> frozenset | None:
        """Профили во всей достижимой цепочке. None означает недоступную зависимость или цикл."""
        profiles = set()
        if source.get("protocol") == "wireguard":
            profiles.add(warp.wireguard_profile_key(source))
        pending = cascade_config.referenced_outbound_tags({"outbounds": [source]})
        dependencies = {}
        while pending:
            tag = pending.pop()
            if tag in self.unavailable:
                return None
            outbound = self.outbounds.get(tag)
            if outbound is None:
                return None
            if outbound.get("protocol") == "wireguard":
                profiles.add(warp.wireguard_profile_key(outbound))
            dependencies[tag] = cascade_config.referenced_outbound_tags({"outbounds": [outbound]})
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
    rule = cascade_config.effective_catchall_rule(config)
    marker_tag = geoip_warning_tag(region)
    if rule is None or rule.get("outboundTag"):
        if rule is None:
            outbound = current_catchall_source_outbound(config, fallback=fallback_source)
        elif graph is not None:
            outbound = graph.outbounds.get(rule["outboundTag"])
        else:
            outbound = outbound_by_tag(config, rule["outboundTag"])
        if outbound is None:
            raise ValidationError(f"Cannot find the outbound for {marker_tag}.")
        if graph is not None:
            tag = rule["outboundTag"] if rule else outbound.get("tag", "")
            source = graph.outbounds.get(tag, outbound)
            if tag in graph.unavailable or graph.wireguard_profiles(source) is None:
                raise ValidationError(f"Cannot choose an independent outbound for {marker_tag} from {outbound.get('tag')}.")
            return source
        if removed_tag and _references_any_outbound(config, outbound, {removed_tag}):
            raise ValidationError(f"Outbound {outbound.get('tag')} for {marker_tag} depends on removed {removed_tag}.")
        return outbound

    current = effective_balancer_sources(config)
    candidates = current.outbounds
    marker = outbound_by_tag(config, marker_tag) if reuse_marker else None
    if graph is not None:
        candidates, marker = graph.balancer_sources(candidates, marker)
    if marker and graph is None and removed_tag and _references_any_outbound(config, marker, {removed_tag}):
        marker = None
    complete = not current.fallback or current.fallback in current.outbounds
    fixed = _fixed_outbound(candidates.values()) if complete else None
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
) -> dict[str, Any]:
    if (outbound := _enabled_bypass_source(config, region_code, enabled_routes)) is not None:
        return outbound
    if enabled_routes is None:
        existing = outbound_by_tag(config, geoip_warning_tag(region_code))
        matched_bypass = matching_bypass_outbound_for_warning(config, existing)
        if matched_bypass:
            return matched_bypass
    return ordinary_warning_outbound(config, region_code, previous_balancer=previous_balancer,
                                    removed_tag=removed_tag, fallback_source=source_outbound,
                                    graph=graph)


def sync_geoip_warning_outbounds(
    config: dict[str, Any],
    *,
    source_outbound: dict[str, Any] | None = None,
    enabled_routes: Iterable[dict[str, Any]] | dict[str, dict[str, Any]] | None = None,
    previous_balancer: BalancerSources | None = None,
    removed_tag: str | None = None,
    check_wireguard_source: bool = False,
) -> bool:
    tags = warning_tags(config)
    if not tags:
        return False
    if enabled_routes is not None and not isinstance(enabled_routes, dict):
        enabled_routes = tuple(enabled_routes)
    graph = None
    if check_wireguard_source:
        # Используем привязки bypass, которые получит итоговый config.json.
        # Обычные маркеры до выбора их источников не подтверждают друг друга.
        outbounds = {item["tag"]: item for item in config.get("outbounds", []) if item.get("tag")}
        bound = {tag: source for tag in tags
                 if (source := _enabled_bypass_source(config, region_from_geoip_warning_tag(tag), enabled_routes))}
        unavailable = set(tags) - bound.keys()
        if removed_tag:
            unavailable.add(removed_tag)
        graph = WarningSourceGraph(outbounds | bound, unavailable)
    sources = {
        tag: warning_source_outbound(
            config,
            region_from_geoip_warning_tag(tag),
            source_outbound=source_outbound,
            enabled_routes=enabled_routes, previous_balancer=previous_balancer, removed_tag=removed_tag,
            graph=graph,
        )
        for tag in tags
    }
    if graph is not None:
        final = WarningSourceGraph(graph.outbounds | sources, {removed_tag} if removed_tag else set())
        for tag, source in sources.items():
            if final.wireguard_profiles(source) is None:
                raise ValidationError(f"Cannot resolve outbound dependencies for {tag} in the final routing configuration.")
    changed = False
    for tag, source in sources.items():
        existing = outbound_by_tag(config, tag)
        if not outbounds_equivalent(existing, source):
            replacement = clone_outbound_with_tag(source, tag)
            if existing is None:
                config.setdefault("outbounds", []).append(replacement)
            else:
                config["outbounds"][config["outbounds"].index(existing)] = replacement
            changed = True
    return changed


def apply_bypass_route(config: dict[str, Any], tag: str, region_code: str) -> None:
    region = normalize_region_code(region_code)
    source = bypass_outbound(config, tag)
    if not source:
        raise ValueError(f"Bypass outbound is not configured: {tag}")
    cascade_config.ensure_direct_first(config)
    ensure_private_block_rule(config)
    remove_direct_bypass_region_rules(config, region)
    ensure_geoip_warning_outbound(config, region, source)
    ensure_geoip_warning_rule(config, region)
    config.setdefault("routing", {})["domainStrategy"] = "IPOnDemand"


def disable_bypass_route(
    config: dict[str, Any],
    tag: str,
    region_code: str,
    *,
    remove_outbound: bool = False,
    env_values: dict[str, str] | None = None,
) -> None:
    region = normalize_region_code(region_code)
    keep_warning = (env_values or {}).get("ACTIVITY_XRAY_GEOIP_WARNING_CODE", "").strip().upper() == region
    if not keep_warning:
        remove_geoip_warning_route(config, region)
    remove_direct_bypass_region_rules(config, region)
    if remove_outbound:
        remove_tagged_outbounds(config, tag)
    cascade_config.ensure_direct_first(config)
    if keep_warning:
        ensure_geoip_warning_outbound(config, region, ordinary_warning_outbound(config, region, reuse_marker=False))
        ensure_geoip_warning_rule(config, region)
        ensure_geoip_domain_strategy(config, env_values)
    else:
        restore_geoip_domain_strategy_if_unused(config, env_values)


def has_geoip_dependent_rules(config: dict[str, Any]) -> bool:
    for rule in routing_rules(config):
        if is_geoip_warning_tag(rule.get("outboundTag")):
            return True
        if is_bypass_tag(rule.get("outboundTag")) and any(str(value).lower().startswith("geoip:") for value in rule_values(rule, "ip")):
            return True
    return False


def ensure_geoip_domain_strategy(config: dict[str, Any], env_values: dict[str, str] | None = None) -> None:
    routing = config.setdefault("routing", {})
    previous = str(routing.get("domainStrategy") or "")
    if env_values is not None and not env_values.get(GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV) and previous != "IPOnDemand":
        env_values[GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV] = previous
    routing["domainStrategy"] = "IPOnDemand"


def restore_geoip_domain_strategy_if_unused(config: dict[str, Any], env_values: dict[str, str] | None = None) -> bool:
    if has_geoip_dependent_rules(config):
        return False
    routing = config.setdefault("routing", {})
    previous = ""
    if env_values is not None:
        previous = env_values.pop(GEOIP_PREVIOUS_DOMAIN_STRATEGY_ENV, "")
    if previous:
        routing["domainStrategy"] = previous
        return True
    if routing.get("domainStrategy") == "IPOnDemand":
        routing["domainStrategy"] = "IPIfNonMatch"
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
    if not is_geoip_warning_tag(outbound_tag):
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


def _redirect_destination(destination: tuple[str, int], settings: object) -> tuple[str, int] | None:
    override = _freedom_redirect(settings)
    if override is None:
        return None
    host, port = override
    return host or destination[0], port or destination[1]


def _matches_ordinary_outbound(candidate: dict | None, warning: dict) -> bool:
    tag = (candidate or {}).get("tag")
    return (
        not is_bypass_tag(tag)
        and not is_geoip_warning_tag(tag)
        and outbounds_equivalent(candidate, warning)
    )


def _marker_region(tag: str) -> str:
    try:
        region = region_from_geoip_warning_tag(tag)
    except ValueError:
        return ""
    return region if region and tag == geoip_warning_tag(region) else ""


def _foreign_outbound_path(config: dict, tag: str) -> tuple[list[dict], bool]:
    """Проследить явные ссылки freedom до выхода запроса. Ссылки VLESS относятся к его upstream."""
    path = []
    seen = set()
    while tag not in seen:
        node = outbound_by_tag(config, tag)
        if not node:
            break
        path.append(node)
        seen.add(tag)
        if node.get("protocol") != "freedom":
            return path, True
        proxies = cascade_config.referenced_outbound_tags({"outbounds": [node]}) - {""}
        if not proxies:
            return path, True
        if len(proxies) != 1:
            break
        tag = proxies.pop()
    return path, False


def _copied_warning_uses_bypass(
    config: dict, routes: dict[str, dict], warning: dict, region: str, warning_region: str,
) -> bool | None:
    """Определить назначение копии по её настройкам. None означает неподтверждённый источник."""
    routing = config.get("routing", {})
    rule = cascade_config.effective_catchall_rule(config)
    current = cascade_config.default_outbound(config) if rule is None else None
    if rule and rule.get("outboundTag"):
        current = outbound_by_tag(config, rule["outboundTag"])
    if _matches_ordinary_outbound(current, warning):
        return False
    matched_bypass = matching_bypass_outbound_for_warning(config, warning)
    standalone = (
        region == warning_region
        and not enabled_route_for_region(routes, region)
        and any(
            is_geoip_warning_rule_for_region(rule, region)
            for rule in routing.get("rules", [])
        )
    )
    if standalone and any(_matches_ordinary_outbound(item, warning) for item in config.get("outbounds", [])):
        # При общем endpoint сохранённые выходы не позволяют определить источник копии.
        return None if matched_bypass else False
    return True if matched_bypass else None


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
        tag = node["tag"]
        if tag == expected_marker or is_bypass_tag(tag):
            return ForeignRoute.BYPASS
        freedom = node.get("protocol") == "freedom"
        if freedom and effective is not None:
            effective = _redirect_destination(effective, node.get("settings"))
        node_region = _marker_region(tag)
        if not node_region:
            continue
        if configured_bypass_for_warning(config, node_region, enabled_routes=routes):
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
