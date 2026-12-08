"""Конфигурация локального SOCKS-входа для проб маршрутизации."""

from xray_vps_manager.core.errors import ConflictError
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.cascade import referenced_outbound_tags
from xray_vps_manager.xray.config import (
    effective_routing_field, effective_struct_sections, json_field, json_string_field, json_string_list, routing_rule_list,
)

SOCKS_HOST = "127.0.0.1"


def inbound(tag: str, port: int, *, udp: bool = True) -> dict:
    return {
        "tag": tag,
        "listen": SOCKS_HOST,
        "port": port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": udp},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
    }


def add_inbound(config: dict, tag: str, port: int, *, udp: bool = True) -> None:
    inbounds = [item for item in config.get("inbounds", []) if item.get("tag") != tag]
    inbounds.append(inbound(tag, port, udp=udp))
    config["inbounds"] = inbounds


def remove_inbound_from_rules(config: dict, tag: str) -> bool:
    rules = effective_routing_field(config, "rules") or []
    kept = []
    for rule in rules:
        tags = json_string_list(json_field(rule, "inboundTag"))
        if tag not in tags:
            kept.append(rule)
        elif remaining := [item for item in tags if item != tag]:
            key = next(key for key in reversed(rule) if key.casefold() == "inboundtag")
            kept.append({**rule, key: remaining})
    if kept == rules:
        return False
    rules[:] = kept
    return True


def add_ordinary_inbound(config: dict, tag: str, port: int) -> None:
    add_inbound(config, tag, port)
    remove_inbound_from_rules(config, tag)
    blocklist.include_ordinary_probe(routing_rule_list(config), tag)


def _reverse_portal_tags(config: dict) -> set[str]:
    tags: list[str] = []
    size = 0
    for section in effective_struct_sections(config, 'reverse'):
        for key, portals in section.items():
            if key.casefold() != 'portals':
                continue
            if portals is None or portals == []:
                tags.clear()
                size = 0
            elif isinstance(portals, list):
                # Go декодирует непустой список поверх прежних структур по их индексам.
                size = len(portals)
                tags.extend([''] * (size - len(tags)))
                for index, portal in enumerate(portals):
                    tags[index] = json_string_field(portal, 'tag', tags[index])
    return set(tags[:size]) - {''}


def isolated_config(config: dict, inbound_tags: set[str], access_log: str) -> dict:
    """Копия маршрута с тестовыми входами и отдельными журналами, без служб API."""
    from copy import deepcopy
    probe = deepcopy(config)
    inbounds = [item for item in probe.get('inbounds', []) if item.get('tag') in inbound_tags]
    api_tag = ''
    for section in effective_struct_sections(probe, 'api'):
        api_tag = json_string_field(section, 'tag', api_tag)
    rules = effective_routing_field(probe, 'rules') or []
    if api_tag and rules:
        rules[:] = [rule for rule in rules if json_string_field(rule, 'outboundTag') != api_tag]
    portals = _reverse_portal_tags(probe)
    references = referenced_outbound_tags(probe)
    references.update(json_string_field(rule, 'outboundTag') for rule in rules)
    selectors = tuple(
        selector for balancer in effective_routing_field(probe, 'balancers') or ()
        for selector in json_string_list(json_field(balancer, 'selector'))
    )
    required_portals = portals & references | {tag for tag in portals if tag.startswith(selectors)}
    if required_portals:
        raise ConflictError(
            f"Cannot probe routing that references reverse portals: {', '.join(sorted(required_portals))}. "
            "Temporary Xray cannot reuse the live reverse connection; it was not started."
        )
    for key in tuple(probe):
        if key.casefold() in {'api', 'stats', 'metrics', 'reverse', 'inbounds', 'log'}:
            del probe[key]
    probe['inbounds'] = inbounds
    probe['log'] = {'access': access_log, 'error': access_log + '.error', 'loglevel': 'warning'}
    return probe
