"""Конфигурация локального SOCKS-входа для проб маршрутизации."""

from xray_vps_manager.core.errors import ConflictError
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.cascade import referenced_outbound_tags, rule_values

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
    rules = config.get("routing", {}).get("rules", [])
    kept = []
    for rule in rules:
        tags = rule_values(rule, "inboundTag")
        if tag not in tags:
            kept.append(rule)
        elif remaining := [item for item in tags if item != tag]:
            kept.append({**rule, "inboundTag": remaining})
    if kept == rules:
        return False
    rules[:] = kept
    return True


def add_ordinary_inbound(config: dict, tag: str, port: int) -> None:
    add_inbound(config, tag, port)
    remove_inbound_from_rules(config, tag)
    rules = config.setdefault("routing", {}).setdefault("rules", [])
    blocklist.include_ordinary_probe(rules, tag)


def isolated_config(config: dict, inbound_tags: set[str], access_log: str) -> dict:
    """Копия маршрута с тестовыми входами и отдельными журналами, без служб API."""
    from copy import deepcopy
    probe = deepcopy(config)
    probe['inbounds'] = [item for item in probe.get('inbounds', []) if item.get('tag') in inbound_tags]
    api_tag = probe.get('api', {}).get('tag')
    if api_tag:
        routing = probe.get('routing', {})
        routing['rules'] = [rule for rule in routing.get('rules', []) if rule.get('outboundTag') != api_tag]
    portals = {item.get('tag') for item in probe.get('reverse', {}).get('portals', [])
               if isinstance(item.get('tag'), str)}
    routing = probe.get('routing', {})
    references = referenced_outbound_tags(probe)
    references.update(rule.get('outboundTag') for rule in routing.get('rules', []))
    selectors = tuple(selector for balancer in routing.get('balancers', [])
                      for selector in balancer.get('selector', []) if isinstance(selector, str))
    required_portals = portals & references | {tag for tag in portals if tag.startswith(selectors)}
    if required_portals:
        raise ConflictError(
            f"Cannot probe routing that references reverse portals: {', '.join(sorted(required_portals))}. "
            "Temporary Xray cannot reuse the live reverse connection; it was not started."
        )
    for key in ('api', 'stats', 'metrics', 'reverse'):
        probe.pop(key, None)
    probe['log'] = {'access': access_log, 'error': access_log + '.error', 'loglevel': 'warning'}
    return probe
