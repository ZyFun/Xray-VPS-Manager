"""Конфигурация локальных SOCKS-входов для проб WARP."""

import configparser
from collections.abc import Iterator
from copy import deepcopy
import json
import re

from xray_vps_manager.core.errors import ConflictError, ValidationError
from xray_vps_manager.xray import client_routes, socks
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray.cascade import (
    WARP_OUTBOUND_TAG, is_managed_catchall_rule, referenced_outbound_tags as _referenced_outbound_tags,
)
from xray_vps_manager.xray.config import inbound_port_ranges

TEST_INBOUND_TAG = "warp-test-socks"
TEST_SOCKS_PORT = 10809
VERIFY_SOCKS_PORT = 10819
VERIFY_INBOUND_TAG = "warp-verify-disabled-socks"


def outbound_at_endpoint(outbound: dict, endpoint: str) -> dict:
    candidate = deepcopy(outbound)
    candidate["settings"]["peers"][0]["endpoint"] = endpoint
    return candidate


def disabled_probe_config(config: dict) -> dict:
    """Добавить SOCKS для обычного маршрута без специального правила для него."""
    probe = deepcopy(config)
    socks.add_ordinary_inbound(probe, VERIFY_INBOUND_TAG, VERIFY_SOCKS_PORT)
    return probe


def endpoint_probe_ports(config: dict) -> Iterator[int]:
    """Порты вне текущих inbound (включая диапазоны) и порта verify-disabled."""
    ranges = [(VERIFY_SOCKS_PORT, VERIFY_SOCKS_PORT), *inbound_port_ranges(config)]
    for port in range(TEST_SOCKS_PORT, 65536):
        if not any(start <= port <= end for start, end in ranges):
            yield port


def _endpoint_rule(inbound_tag: str, outbound_tag: str) -> dict:
    return {"type": "field", "inboundTag": [inbound_tag], "outboundTag": outbound_tag}


def _balancer_selectors(config: dict) -> tuple[str, ...]:
    return tuple(
        selector
        for balancer in (config.get("routing", {}).get("balancers") or ())
        for selector in (balancer.get("selector") or ())
        if isinstance(selector, str)
    )


def wireguard_identities(outbound: dict | None) -> set[tuple[str, str]]:
    if not outbound or outbound.get("protocol") != "wireguard":
        return set()
    settings = outbound.get("settings", {})
    key = settings.get("secretKey")
    return {(key, peer["publicKey"]) for peer in settings.get("peers", []) if key and peer.get("publicKey")}


def wireguard_profile_key(outbound: dict) -> frozenset[tuple[str, str]] | str:
    """Ключи профиля сохраняются при замене endpoint. Без них сравниваются все настройки."""
    return frozenset(wireguard_identities(outbound)) or json.dumps(outbound.get("settings"), sort_keys=True)


def routed_wireguard_identities(config: dict, inbound_tags: set[str] | None = None) -> set[tuple[str, str]]:
    """Возможные WireGuard-пиры маршрута: ключ клиента и ключ удалённого пира.

    Для обычного входа учитываем все правила и балансеры консервативно: без
    GeoIP/DNS Xray нельзя заранее исключить условную ветку. Безусловное первое
    правило тестового входа позволяет ограничить корень заданным outbound.
    Фоновые observer и DNS имеют собственные корни, не ограниченные SOCKS-правилом.
    Неиспользуемый сохранённый профиль не считается активным маршрутом.
    """
    outbounds = config.get("outbounds", [])
    by_tag = {item.get("tag"): item for item in outbounds}
    rules = config.get("routing", {}).get("rules", [])
    normal = {item.get("outboundTag") for item in rules}
    normal.update(item.get("fallbackTag") for item in config.get("routing", {}).get("balancers", []))
    selectors = _balancer_selectors(config)
    normal.update(tag for tag in by_tag if isinstance(tag, str) and tag.startswith(selectors))
    if outbounds:
        normal.add(outbounds[0].get("tag"))
    roots = set()
    observer_selectors = tuple(
        selector for key in ('observatory', 'burstObservatory')
        for selector in ((config.get(key) or {}).get('subjectSelector') or ()) if isinstance(selector, str)
    )
    roots.update(tag for tag in by_tag if isinstance(tag, str) and tag.startswith(observer_selectors))
    source_tags = set(inbound_tags or ())
    dns = config.get('dns') or {}
    for server in dns.get('servers') or ():
        tag = (server.get('tag') if isinstance(server, dict) else None) or dns.get('tag') or ''
        source_tags.add(tag)
    for tag in source_tags:
        for rule in rules:
            sources = cascade_config.rule_values(rule, "inboundTag")
            if sources and tag not in sources:
                continue
            if (tag in sources and rule.get("type") == "field" and rule.get("outboundTag")
                    and set(rule) <= {"type", "inboundTag", "outboundTag"}):
                roots.add(rule["outboundTag"])
            else:
                roots.update(normal)
            break
        else:
            roots.update(normal)
    if inbound_tags is None:
        roots.update(normal)
    seen = set()
    identities = set()
    while roots:
        tag = roots.pop()
        if tag in seen:
            continue
        seen.add(tag)
        outbound = by_tag.get(tag)
        if not outbound:
            continue
        roots.update(_referenced_outbound_tags({"outbounds": [outbound]}))
        identities.update(wireguard_identities(outbound))
    return identities


def remove_endpoint_probe_artifacts(config: dict) -> bool:
    """Удалить только узнаваемые тройки от прерванной пакетной пробы."""
    inbounds = config.get("inbounds", [])
    outbounds = config.get("outbounds", [])
    rules = config.get("routing", {}).get("rules", [])
    inbounds_by_tag = {item.get("tag"): item for item in inbounds}
    wireguard = {item.get("tag") for item in outbounds if item.get("protocol") == "wireguard"}
    selectors = _balancer_selectors(config)
    referenced_tags = _referenced_outbound_tags(config)
    if outbounds:
        referenced_tags.add(outbounds[0].get("tag"))
    removed_inbounds = set()
    removed_outbounds = set()
    removed_rules = set()
    for index, rule in enumerate(rules):
        outbound_tag = rule.get("outboundTag", "")
        if not isinstance(outbound_tag, str) or outbound_tag not in wireguard:
            continue
        if not re.fullmatch(r"warp-test-[1-9][0-9]*", outbound_tag):
            continue
        if outbound_tag in referenced_tags or outbound_tag.startswith(selectors):
            continue
        inbound_tag = f"{outbound_tag}-socks"
        inbound = inbounds_by_tag.get(inbound_tag)
        if not inbound or inbound != socks.inbound(inbound_tag, inbound.get("port"), udp=False):
            continue
        if rule != _endpoint_rule(inbound_tag, outbound_tag):
            continue
        if any(index != other and (
            candidate.get("outboundTag") == outbound_tag
            or inbound_tag in (candidate.get("inboundTag") or [])
        ) for other, candidate in enumerate(rules)):
            continue
        removed_inbounds.add(inbound_tag)
        removed_outbounds.add(outbound_tag)
        removed_rules.add(index)
    if not removed_rules:
        return False
    config["inbounds"] = [item for item in inbounds if item.get("tag") not in removed_inbounds]
    config["outbounds"] = [item for item in outbounds if item.get("tag") not in removed_outbounds]
    config["routing"]["rules"] = [rule for index, rule in enumerate(rules) if index not in removed_rules]
    return True


def endpoint_probe_config(config: dict, outbound: dict, endpoints: list[str], ports: list[int]) -> dict:
    """Дополнить действующий маршрут входом и выходом для каждого кандидата."""
    probe = deepcopy(config)
    inbounds = probe.get("inbounds", [])
    outbounds = probe.setdefault("outbounds", [])
    if not outbounds:
        raise ConflictError("Cannot probe WARP without an existing default outbound.")
    tags = {item.get("tag") for item in (*inbounds, *outbounds)} | _referenced_outbound_tags(probe)
    selectors = _balancer_selectors(probe)
    if "warp-test-".startswith(selectors) or all(
        f"warp-test-{digit}".startswith(selectors) for digit in range(1, 10)
    ):
        raise ConflictError("An existing balancer selects all WARP probe tags.")
    rules = []
    number = 0
    for endpoint, port in zip(endpoints, ports, strict=True):
        while True:
            number += 1
            outbound_tag = f"warp-test-{number}"
            inbound_tag = f"{outbound_tag}-socks"
            if outbound_tag not in tags and inbound_tag not in tags and not outbound_tag.startswith(selectors):
                break
        candidate = outbound_at_endpoint(outbound, endpoint)
        candidate["tag"] = outbound_tag
        outbounds.append(candidate)
        socks.add_inbound(probe, inbound_tag, port, udp=False)
        rules.append(_endpoint_rule(inbound_tag, outbound_tag))
    probe.setdefault("routing", {}).setdefault("rules", [])[0:0] = rules
    return probe


def _split_csv(value: str) -> list[str]:
    items = []
    for part in value.split(","):
        item = part.strip()
        if item:
            items.append(item)
    return items


def _parse_reserved(value: str) -> list[int]:
    raw = value.strip().strip("[]")
    if not raw:
        return []
    result = []
    for part in raw.split(","):
        part = part.strip()
        if not re.fullmatch(r"\d+", part):
            return []
        result.append(int(part, 10))
    return result


def parse_wgcf_profile(text: str, *, source: str) -> dict:
    parser = configparser.ConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(text, source=source)
    if "Interface" not in parser or "Peer" not in parser:
        raise ValidationError(f"Invalid WireGuard profile: {source}")

    interface = parser["Interface"]
    peer = parser["Peer"]
    private_key = interface.get("PrivateKey", "").strip()
    public_key = peer.get("PublicKey", "").strip()
    endpoint = peer.get("Endpoint", "").strip()
    if not private_key or not public_key or not endpoint:
        raise ValidationError("WireGuard profile must contain PrivateKey, PublicKey and Endpoint.")

    addresses = _split_csv(interface.get("Address", ""))
    if not addresses:
        raise ValidationError("WireGuard profile must contain Address.")
    allowed_ips = _split_csv(peer.get("AllowedIPs", "0.0.0.0/0"))
    if not allowed_ips:
        allowed_ips = ["0.0.0.0/0"]

    settings = {
        "secretKey": private_key,
        "address": addresses,
        "peers": [
            {
                "publicKey": public_key,
                "endpoint": endpoint,
                "keepAlive": 25,
                "allowedIPs": allowed_ips,
            }
        ],
        "mtu": int(interface.get("MTU", "1280").strip() or "1280"),
        "noKernelTun": True,
        "domainStrategy": "ForceIPv4",
    }
    reserved = _parse_reserved(peer.get("Reserved", ""))
    if reserved:
        settings["reserved"] = reserved
    return settings


def warp_outbound_from_profile(settings: dict) -> dict:
    return {
        "tag": WARP_OUTBOUND_TAG,
        "protocol": "wireguard",
        "settings": settings,
    }


def upsert_warp_outbound(config: dict, outbound: dict, *, replace: bool = True, keep_order: bool = False) -> None:
    # Проба копирует порядок outbound, чтобы маршрут по умолчанию совпал с рабочим.
    outbounds = config.setdefault("outbounds", []) if keep_order else cascade_config.ensure_base_outbounds(config)
    for index, item in enumerate(outbounds):
        if item.get("tag") == WARP_OUTBOUND_TAG:
            if replace:
                outbounds[index] = outbound
            return
    outbounds.append(outbound)


def catchall_to_restore(config: dict) -> str:
    """Запомнить заменяемое правило, сохранив приоритет отдельного пользовательского."""
    for rule in config.get("routing", {}).get("rules", []):
        if is_managed_catchall_rule(rule):
            return rule["outboundTag"]
    return cascade_config.effective_catchall_tag(config)


def enable_warp_route(config: dict, outbound: dict) -> None:
    upsert_warp_outbound(config, outbound)
    remove_temporary_warp_test_config(config)
    client_routes.remove_all_client_route_config(config)
    cascade_config.replace_managed_catchall_route(config, WARP_OUTBOUND_TAG)


def disable_warp_route(
    config: dict, previous_catchall: str | None = None, *, cascade_history: tuple[str, ...] = (),
) -> bool:
    changed = remove_temporary_warp_test_config(config)
    changed = cascade_config.ensure_direct_first(config) or changed
    rules = cascade_config.routing_rules(config)
    for index, rule in enumerate(rules):
        if not cascade_config.is_xray_catchall_rule(rule, WARP_OUTBOUND_TAG):
            continue
        was_effective = rule is cascade_config.effective_catchall_rule(config)
        kept = [candidate for candidate in rules[index + 1:]
                if not cascade_config.is_xray_catchall_rule(candidate, WARP_OUTBOUND_TAG)]
        other_rules = [*rules[:index], *kept]
        if previous_catchall is None or (previous_catchall and not any(
            outbound.get("tag") == previous_catchall for outbound in config.get("outbounds", [])
        )):
            previous_catchall = cascade_config.selected_cascade_tag(config, cascade_history)
        if previous_catchall and not any(
            is_managed_catchall_rule(candidate) or cascade_config.is_xray_catchall_rule(candidate, previous_catchall)
            for candidate in other_rules
        ):
            other_rules.insert(index, {**rule, "outboundTag": previous_catchall})
        config["routing"]["rules"] = other_rules
        if was_effective and (restored := cascade_config.effective_cascade_tag(config)):
            cascade_config.sync_telegram_cascade_rules(config, restored, managed_only=True)
        return True
    return changed


def remove_warp_outbound(config: dict) -> bool:
    before = config.setdefault("outbounds", [])
    after = [item for item in before if item.get("tag") != WARP_OUTBOUND_TAG]
    config["outbounds"] = after
    return len(after) != len(before)


def _remove_inbound(config: dict, tag: str) -> bool:
    inbounds = config.setdefault("inbounds", [])
    kept = [inbound for inbound in inbounds if inbound.get("tag") != tag]
    config["inbounds"] = kept
    return len(kept) != len(inbounds)


def remove_temporary_warp_test_config(config: dict) -> bool:
    changed = remove_endpoint_probe_artifacts(config)
    for tag in (TEST_INBOUND_TAG, VERIFY_INBOUND_TAG):
        if any(item.get("tag") == tag for item in config.get("inbounds", [])):
            changed = _remove_inbound(config, tag) or changed
        changed = socks.remove_inbound_from_rules(config, tag) or changed
    return changed
