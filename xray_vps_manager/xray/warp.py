"""Конфигурация локальных SOCKS-входов для проб WARP."""

import base64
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
from xray_vps_manager.xray.config import (
    dns_source_tags, effective_routing_field, effective_slice_values, inbound_port_ranges, json_field,
    json_string_field, json_string_list, observatory_selectors, probe_balancers, probe_outbounds, reverse_tags,
    routing_member, routing_rule_list,
)

TEST_INBOUND_TAG = "warp-test-socks"
TEST_SOCKS_PORT = 10809
VERIFY_SOCKS_PORT = 10819
VERIFY_INBOUND_TAG = "warp-verify-disabled-socks"
_PROBE_NETWORKS = frozenset({"tcp", "udp"})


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


def _noncanonical_probe_array(config: dict) -> str | None:
    # Меняем длину массивов. При повторе Go может перенести поля между слотами двух объявлений.
    for key in config:
        field = key.casefold()
        if field in {"inbounds", "outbounds"} and key != field:
            return field
    return None


def _endpoint_probe_references(config: dict, outbounds: list[dict]) -> tuple[set[str], tuple[str, ...]]:
    balancers = probe_balancers(config)
    tags = _referenced_outbound_tags({"outbounds": outbounds}, balancers=balancers)
    selectors = tuple(selector for balancer in balancers for selector in balancer["selector"])
    return tags, selectors


def wireguard_identities(outbound: dict | None) -> set[tuple[str, str]]:
    if json_string_field(outbound, "protocol").lower() != "wireguard":
        return set()
    settings = json_field(outbound, "settings")
    key = json_string_field(settings, "secretKey")
    if not key:
        return set()
    peers = effective_slice_values((settings,), "peers", "", _peer_public_key)
    secret = _wireguard_key(key)
    return {(secret, _wireguard_key(public)) for public in peers if public}


def _wireguard_key(value: str) -> str:
    """Сопоставить одну пару ключей независимо от принятой Xray записи."""
    try:
        if re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raw = bytes.fromhex(value)
        else:
            encoded = value.removesuffix("=").replace("\r", "").replace("\n", "")
            alphabet = None if re.search(r"[+/]", encoded) else b"-_"
            raw = base64.b64decode(encoded + "=", altchars=alphabet, validate=True)
    except ValueError:
        return value
    return base64.b64encode(raw).decode("ascii") if len(raw) == 32 else value


def _peer_public_key(peer: object, previous: str) -> str:
    if peer is None:
        return ""
    if not isinstance(peer, dict):
        raise ValidationError("Expected an object in WireGuard peers.")
    return json_string_field(peer, "publicKey", previous)


def wireguard_profile_key(outbound: dict) -> frozenset[tuple[str, str]] | str:
    """Ключи профиля сохраняются при замене endpoint. Без них сравниваются все настройки."""
    return frozenset(wireguard_identities(outbound)) or json.dumps(outbound.get("settings"), sort_keys=True)


def isolate_wireguard_probe(config: dict, target_tag: str) -> None:
    """Сохранить обращения к копиям проверяемого пира во временном конфиге."""
    if field := _noncanonical_probe_array(config):
        raise ConflictError(f"WARP probe requires a single lowercase {field} array.")
    outbounds = config["outbounds"]
    targets = [item for item in outbounds if json_string_field(item, "tag") == target_tag]
    if len(targets) != 1:
        raise ConflictError(f"WARP probe requires a unique outbound {target_tag}.")
    target = targets[0]
    identities = wireguard_identities(target)
    if not identities:
        raise ValidationError(f"WARP probe requires a WireGuard peer on outbound {target_tag}.")
    # Другая конфигурация того же пира может иметь собственные параметры.
    # Она остаётся видимой проверке достижимости и не подменяется прямым выходом.
    settings = _probe_peer_settings(target)
    if settings is None:
        return
    for index, outbound in enumerate(outbounds):
        if outbound is not target and identities == wireguard_identities(outbound):
            if _probe_peer_settings(outbound) == settings:
                outbounds[index] = {
                    "tag": json_string_field(outbound, "tag"), "protocol": "freedom",
                    "proxySettings": {"tag": target_tag},
                }


def _probe_peer_settings(outbound: dict) -> dict | None:
    fields = _unambiguous_fields(outbound)
    if fields is None or fields.keys() != {"tag", "protocol", "settings"}:
        return None
    settings = _unambiguous_fields(fields["settings"])
    if settings is None or not isinstance(settings.get("peers"), list):
        return None
    settings["secretkey"] = _wireguard_key(json_string_field(settings, "secretkey"))
    peers = []
    for peer in settings["peers"]:
        peer_fields = _unambiguous_fields(peer)
        if peer_fields is None or not json_string_field(peer_fields, "endpoint"):
            return None
        peer_fields.pop("endpoint", None)
        for field in ("publickey", "presharedkey"):
            if key := json_string_field(peer_fields, field):
                peer_fields[field] = _wireguard_key(key)
        peers.append(peer_fields)
    settings["peers"] = peers
    return settings


def _unambiguous_fields(value: object) -> dict | None:
    """Сравнение пиров допускает регистр полей, но не догадки о повторных значениях."""
    if not isinstance(value, dict):
        return None
    fields = {key.casefold(): item for key, item in value.items()}
    return fields if len(fields) == len(value) else None


def _rule_networks(value: object) -> frozenset[str] | None:
    if value is None or value == []:
        return _PROBE_NETWORKS
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list) or not all(isinstance(network, str) for network in value):
        return None
    networks = frozenset(network.lower() for network in value)
    return networks if networks <= _PROBE_NETWORKS | {"unix"} else None


def _has_no_other_conditions(rule: dict, source: str, inbounds: list[str], network_filter: object) -> bool:
    # Проверяем все фильтры кроме уже разобранных network и inboundTag.
    # Для портов используем всю область net.Port: тег повторного входа или DNS
    # не доказывает конкретный локальный порт либо ненулевой исходящий порт.
    port_fields = {"port", "sourceport", "localport"} & {key.casefold() for key in rule}
    covered_ports = {field for field in port_fields if cascade_config.rule_port_filter_covers(rule, field, 0, 65535)}
    if not inbounds and network_filter in (None, []) and not any(
        json_field(rule, field) is not None for field in covered_ports
    ):
        return False
    # Неоднозначные условия сохраняются и не позволяют исключить последующие маршруты.
    checked_fields = {"type", "network", "inboundtag", "outboundtag", "balancertag"} | covered_ports
    normalized = {key: value for key, value in rule.items() if key.casefold() not in checked_fields}
    normalized.update(
        type=json_string_field(rule, "type", "field"), network="tcp,udp", inboundTag=inbounds,
        outboundTag=json_string_field(rule, "outboundTag"), balancerTag=json_string_field(rule, "balancerTag"),
    )
    return cascade_config.is_xray_catchall_rule(normalized, inbound_tag=source)


def _possible_outbounds(
    rules: list[dict], source: str | None, by_tag: dict[str, dict], default: dict | None,
    balancers: dict[str, dict],
) -> list[dict]:
    """Собрать возможные выходы для каждого ещё не распределённого протокола."""
    targets = set()
    remaining = set(_PROBE_NETWORKS)
    possible_default = False
    for raw in rules:
        # При чтении источника и цели Xray принимает имена полей без учёта регистра.
        sources = json_field(raw, "inboundTag")
        if sources is None:
            sources = []
        if isinstance(sources, str):
            sources = sources.split(",")
        known_sources = isinstance(sources, list) and all(isinstance(item, str) for item in sources)
        if source is not None and known_sources and sources and source not in sources:
            continue
        network_filter = json_field(raw, "network")
        networks = _rule_networks(network_filter)
        if source is not None and networks is not None and not remaining.intersection(networks):
            continue
        target = json_string_field(raw, "outboundTag")
        balancer_tag = json_string_field(raw, "balancerTag")
        terminal_rule = False
        if target:
            # Если явно указанный выход отсутствует, Xray завершает запрос.
            terminal_rule = True
            if target in by_tag:
                targets.add(target)
        elif balancer := balancers.get(balancer_tag):
            # После совпадения правила Xray уже не рассматривает следующие.
            # Ошибка балансировщика может отправить запрос на физический default.
            terminal_rule = True
            selectors = tuple(balancer["selector"])
            selected = {tag for tag in by_tag if tag.startswith(selectors)}
            targets.update(selected)
            fallback = cascade_config.balancer_fallback_tag(balancer)
            if fallback and fallback in by_tag:
                targets.add(fallback)
            possible_default |= cascade_config.balancer_may_use_default(balancer, has_candidates=bool(selected))
        else:
            # Неподтверждённая ссылка на балансировщик не доказывает покрытие.
            possible_default = True
        if (source is not None and known_sources and networks is not None and terminal_rule
                and _has_no_other_conditions(raw, source, sources, network_filter)):
            remaining.difference_update(networks)
            if not remaining:
                break
    candidates = [by_tag[tag] for tag in targets]
    if (remaining or possible_default) and default is not None:
        candidates.append(default)
    return candidates


def routed_wireguard_identities(config: dict, inbound_tags: set[str] | None = None) -> set[tuple[str, str]]:
    return {identity for profile in routed_wireguard_profiles(config, inbound_tags) for identity in profile}


def routed_wireguard_profiles(config: dict, inbound_tags: set[str] | None = None) -> Iterator[set[tuple[str, str]]]:
    """Пиры каждого WireGuard-выхода на путях пробы, DNS и фоновых наблюдателей."""
    for outbound in routed_wireguard_outbounds(config, inbound_tags):
        yield wireguard_identities(outbound)


def working_wireguard_outbounds(config: dict) -> Iterator[dict]:
    inbounds = effective_slice_values(
        (config,), "inbounds", "", lambda item, previous: json_string_field(item, "tag", previous),
    )
    # Reverse bridge передаёт свой тег диспетчеру как виртуальный вход.
    sources = set(inbounds) | reverse_tags(config, "bridges")
    return routed_wireguard_outbounds(config, sources or None)


def routed_wireguard_outbounds(config: dict, inbound_tags: set[str] | None = None) -> Iterator[dict]:
    outbounds = probe_outbounds(config)
    balancers = {row["tag"]: row for row in probe_balancers(config) if row["tag"]}
    rules = effective_routing_field(config, "rules") or []
    default = outbounds[0] if outbounds else None
    by_tag = {
        tag: item for item in outbounds
        if (tag := json_string_field(item, "tag"))
    }
    selectors = observatory_selectors(config)
    pending = [outbound for tag, outbound in by_tag.items() if tag.startswith(selectors)]
    sources = set(inbound_tags) if inbound_tags is not None else {None}
    sources.update(dns_source_tags(config))
    for source in sources:
        pending.extend(_possible_outbounds(rules, source, by_tag, default, balancers))
    seen = set()
    while pending:
        outbound = pending.pop()
        if id(outbound) in seen:
            continue
        seen.add(id(outbound))
        references = _referenced_outbound_tags({"outbounds": [outbound]}, balancers=())
        pending.extend(by_tag[tag] for tag in references if tag in by_tag)
        if json_string_field(outbound, "protocol") == "loopback":
            # Без явной метки повторной маршрутизации оставляем все возможные источники.
            source = json_string_field(json_field(outbound, "settings"), "inboundTag")
            pending.extend(_possible_outbounds(rules, source or None, by_tag, default, balancers))
        if wireguard_identities(outbound):
            yield outbound


def remove_endpoint_probe_artifacts(config: dict) -> bool:
    """Удалить только узнаваемые тройки от прерванной пакетной пробы."""
    if _noncanonical_probe_array(config):
        return False
    rules = effective_routing_field(config, "rules") or []
    candidates = [
        (index, rule, tag) for index, rule in enumerate(rules) if isinstance(rule, dict)
        and isinstance(tag := rule.get("outboundTag"), str) and re.fullmatch(r"warp-test-[1-9][0-9]*", tag)
    ]
    if not candidates:
        return False
    inbounds = config.get("inbounds") or []
    outbounds = config.get("outbounds") or []
    inbounds_by_tag = {json_string_field(item, "tag"): item for item in inbounds}
    effective = probe_outbounds(config)
    wireguard = {item.get("tag") for item in effective if item.get("protocol") == "wireguard"}
    referenced_tags, selectors = _endpoint_probe_references(config, effective)
    if effective:
        referenced_tags.add(effective[0].get("tag", ""))
    removed_inbounds = set()
    removed_outbounds = set()
    removed_rules = set()
    for index, rule, outbound_tag in candidates:
        if outbound_tag not in wireguard:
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
            json_string_field(candidate, "outboundTag") == outbound_tag
            or inbound_tag in json_string_list(json_field(candidate, "inboundTag"))
        ) for other, candidate in enumerate(rules)):
            continue
        removed_inbounds.add(inbound_tag)
        removed_outbounds.add(outbound_tag)
        removed_rules.add(index)
    if not removed_rules:
        return False
    config["inbounds"] = [item for item in inbounds if json_string_field(item, "tag") not in removed_inbounds]
    config["outbounds"] = [item for item in outbounds if json_string_field(item, "tag") not in removed_outbounds]
    rules[:] = [rule for index, rule in enumerate(rules) if index not in removed_rules]
    return True


def endpoint_probe_config(config: dict, outbound: dict, endpoints: list[str], ports: list[int]) -> dict:
    """Дополнить действующий маршрут входом и выходом для каждого кандидата."""
    if field := _noncanonical_probe_array(config):
        raise ConflictError(f"WARP endpoint probe requires a single lowercase {field} array to preserve user routes.")
    probe = deepcopy(config)
    inbounds = probe.get("inbounds") or []
    probe["inbounds"] = inbounds
    outbounds = probe.setdefault("outbounds", [])
    if not outbounds:
        raise ConflictError("Cannot probe WARP without an existing default outbound.")
    effective = probe_outbounds(probe)
    tags, selectors = _endpoint_probe_references(probe, effective)
    tags.update(json_string_field(item, "tag") for item in inbounds)
    tags.update(item.get("tag", "") for item in effective)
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
        inbounds.append(socks.inbound(inbound_tag, port, udp=False))
        rules.append(_endpoint_rule(inbound_tag, outbound_tag))
    routing_rule_list(probe)[0:0] = rules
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
    _warp_outbound_slot(config)
    # Проба копирует порядок outbound, чтобы маршрут по умолчанию совпал с рабочим.
    outbounds = config.setdefault("outbounds", []) if keep_order else cascade_config.ensure_base_outbounds(config)
    index = _warp_outbound_slot(config)
    if index is None:
        outbounds.append(outbound)
    elif replace:
        outbounds[index] = outbound


def _warp_outbound_slot(config: dict) -> int | None:
    if any(key != "outbounds" and key.casefold() == "outbounds" for key in config):
        raise ConflictError("WARP requires a single lowercase outbounds array.")
    slots = [
        index for index, item in enumerate(probe_outbounds(config))
        if json_string_field(item, "tag") == WARP_OUTBOUND_TAG
    ]
    if len(slots) > 1:
        raise ConflictError("WARP requires a unique outbound warp-out.")
    return slots[0] if slots else None


def catchall_to_restore(config: dict) -> str:
    """Запомнить заменяемое правило, сохранив приоритет отдельного пользовательского."""
    for rule in effective_routing_field(config, "rules") or ():
        if is_managed_catchall_rule(rule):
            return json_string_field(rule, "outboundTag")
    if legacy_warp_default(config):
        return WARP_OUTBOUND_TAG
    return cascade_config.effective_catchall_tag(config)


def legacy_warp_default(config: dict) -> bool:
    return (
        cascade_config.effective_catchall_rule(config) is None
        and json_string_field(cascade_config.default_outbound(config), "tag") == WARP_OUTBOUND_TAG
    )


def enable_warp_route(config: dict, outbound: dict) -> None:
    already_enabled = catchall_to_restore(config) == WARP_OUTBOUND_TAG
    routing, strategy = routing_member(config, "domainStrategy", create=False)
    strategy_was_missing = strategy not in routing
    upsert_warp_outbound(config, outbound)
    remove_temporary_warp_test_config(config)
    client_routes.remove_all_client_route_config(config)
    cascade_config.replace_managed_catchall_route(config, WARP_OUTBOUND_TAG)
    if already_enabled and strategy_was_missing:
        routing, strategy = routing_member(config, "domainStrategy", create=False)
        routing.pop(strategy, None)


def disable_warp_route(
    config: dict, previous_catchall: str | None = None, *, cascade_history: tuple[str, ...] = (),
    restored_strategy: str = "",
) -> bool:
    changed = remove_temporary_warp_test_config(config)
    legacy = legacy_warp_default(config)
    if legacy:
        cascade_config.append_catchall_route(config, WARP_OUTBOUND_TAG, preserve_strategy=True)
    changed = cascade_config.ensure_direct_first(config) or changed
    rules = routing_rule_list(config)
    for index, rule in enumerate(rules):
        if not cascade_config.is_xray_catchall_rule(rule, WARP_OUTBOUND_TAG):
            continue
        was_effective = rule is cascade_config.effective_catchall_rule(config)
        kept = [candidate for candidate in rules[index + 1:]
                if not cascade_config.is_xray_catchall_rule(candidate, WARP_OUTBOUND_TAG)]
        other_rules = [*rules[:index], *kept]
        if previous_catchall is None or (previous_catchall and not any(
            outbound.get("tag") == previous_catchall for outbound in probe_outbounds(config)
        )):
            previous_catchall = cascade_config.selected_cascade_tag(config, cascade_history)
        if previous_catchall and not any(
            is_managed_catchall_rule(candidate) or cascade_config.is_xray_catchall_rule(candidate, previous_catchall)
            for candidate in other_rules
        ):
            if legacy:
                cascade_config.ensure_legacy_catchall_safe(config, restored_strategy=restored_strategy)
            other_rules.insert(index, cascade_config.with_outbound_tag(rule, previous_catchall))
        rules[:] = other_rules
        if was_effective and (restored := cascade_config.effective_cascade_tag(config)):
            cascade_config.sync_telegram_cascade_rules(config, restored, managed_only=True)
        return True
    return changed


def remove_warp_outbound(config: dict) -> bool:
    index = _warp_outbound_slot(config)
    if index is None:
        return False
    del config["outbounds"][index]
    if _warp_outbound_slot(config) is not None:
        raise ConflictError("Cannot confirm removal of warp-out.")
    return True


def check_warp_removal_dependencies(config: dict) -> None:
    """Проверить ссылки и фактические селекторы после пересчёта маркеров."""
    rules = effective_routing_field(config, "rules") or ()
    balancers = probe_balancers(config)
    outbounds = probe_outbounds(config)
    if (WARP_OUTBOUND_TAG in _referenced_outbound_tags({"outbounds": outbounds}, balancers=balancers)
            or any(json_string_field(rule, "outboundTag") == WARP_OUTBOUND_TAG for rule in rules)):
        raise ValidationError("Cannot remove warp-out: a custom outbound or routing rule still uses it.")
    used = {json_string_field(rule, "balancerTag") for rule in rules if not json_string_field(rule, "outboundTag")}
    remaining = {tag for item in outbounds if (tag := json_string_field(item, "tag"))}
    for balancer in balancers:
        prefixes = tuple(balancer["selector"])
        if (balancer["tag"] in used and WARP_OUTBOUND_TAG.startswith(prefixes)
                and not any(tag.startswith(prefixes) for tag in remaining)
                and cascade_config.balancer_fallback_tag(balancer) not in remaining):
            raise ValidationError(f"Cannot remove warp-out: balancer {balancer['tag']} would lose its route.")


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
