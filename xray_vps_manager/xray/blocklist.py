"""Helpers for Xray global domain/IP blocklist routing rules."""

from __future__ import annotations

import re
from typing import Any, Iterable

from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray.config import managed_connection_inbounds

BLOCKED_TAG = "blocked"
USER_BLOCK_FIELDS = {f"manager-blocklist-user-{field}": field for field in ("domain", "ip")}
CLIENT_BLOCK_TAGS = set(USER_BLOCK_FIELDS) | {f"manager-blocklist-inbound-{field}" for field in USER_BLOCK_FIELDS.values()}


def wildcard_to_regexp(value: str) -> str:
    pattern = re.escape(value).replace(r"\*", ".*").replace(r"\?", ".")
    return f"regexp:^{pattern}$"


def domain_rule_value(item: dict[str, Any]) -> str:
    value = str(item.get("value") or "").strip().lower()
    kind = item.get("kind")
    if kind == "mask":
        return wildcard_to_regexp(value)
    return f"domain:{value}"


def ip_rule_value(item: dict[str, Any]) -> str:
    return str(item.get("value") or "").strip().lower()


def split_rule_values(items: Iterable[dict[str, Any]]) -> tuple[list[str], list[str]]:
    domains = set()
    ips = set()
    for item in items:
        value = str(item.get("value") or "").strip()
        kind = item.get("kind")
        if not value:
            continue
        if kind in ("ip", "cidr"):
            ips.add(ip_rule_value(item))
        elif kind in ("domain", "mask"):
            domains.add(domain_rule_value(item))
    return sorted(domains), sorted(ips)


def rule_values(rule: dict[str, Any], key: str) -> list[str]:
    value = rule.get(key, [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def remove_values_from_blocked_rules(config: dict[str, Any], items: Iterable[dict[str, Any]]) -> bool:
    domains, ips = split_rule_values(items)
    domain_set = set(domains)
    ip_set = set(ips)
    rules = cascade_config.routing_rules(config)
    kept_rules: list[dict[str, Any]] = []
    changed = False
    for rule in rules:
        if rule.get("outboundTag") == BLOCKED_TAG and rule.get("ruleTag") in CLIENT_BLOCK_TAGS:
            changed = True
            continue
        # Старые управляемые запреты содержали только domain или ip. Чужие
        # правила с дополнительными условиями и собственным тегом не редактируем.
        if (rule.get("outboundTag") != BLOCKED_TAG or set(rule) - {"type", "outboundTag", "domain", "ip"}
                or len(rule.keys() & {"ip", "domain"}) != 1):
            kept_rules.append(rule)
            continue
        updated = dict(rule)
        for key, blocked_values in (("domain", domain_set), ("ip", ip_set)):
            values = rule_values(updated, key)
            if not values:
                continue
            kept_values = [value for value in values if value not in blocked_values]
            if kept_values != values:
                changed = True
                if kept_values:
                    updated[key] = kept_values
                else:
                    updated.pop(key, None)
        if "domain" not in updated and "ip" not in updated:
            changed = True
            continue
        kept_rules.append(updated)

    if changed:
        config.setdefault("routing", {})["rules"] = kept_rules
    return changed


def _user_block(rule: dict, field: str) -> dict:
    return {**rule, "user": ["regexp:.+"], "ruleTag": f"manager-blocklist-user-{field}"}


def include_ordinary_probe(rules: list[dict], tag: str) -> None:
    """Применить глобальные запреты менеджера к новому SOCKS-входу без email."""
    expanded = []
    for rule in rules:
        expanded.append(rule)
        field = USER_BLOCK_FIELDS.get(rule.get("ruleTag"))
        if field and rule.get(field):
            block = {"type": "field", field: rule[field], "outboundTag": BLOCKED_TAG}
            if rule == _user_block(block, field):
                expanded.append({**block, "inboundTag": [tag]})
    rules[:] = expanded


def insert_global_block(config: dict[str, Any], rule: dict[str, Any]) -> None:
    rules = cascade_config.routing_rules(config)
    api = config.get("api", {}).get("tag", cascade_config.API_TAG)
    services = {api, cascade_config.TELEGRAM_SOCKS_TAG}
    inbound_tags = {item.get("tag") for item in config.get("inbounds", [])}
    rule_inbounds = [set(rule_values(existing, "inboundTag")) for existing in rules]
    routed_tags = {tag for inbound in rule_inbounds for tag in inbound}
    pending_services = services & (inbound_tags | routed_tags)
    first_client = len(rules)
    service_end = 0
    for index, (existing, inbound) in enumerate(zip(rules, rule_inbounds)):
        # Условный маршрут службы оставляет часть запросов следующим правилам
        # или неявному выходу Xray. Общий запрет безопасен только после безусловного.
        if pending_services & inbound and cascade_config.is_xray_catchall_rule(
            {"network": "tcp,udp", **existing, "inboundTag": []}
        ):
            pending_services.difference_update(inbound)
            service_end = index + 1
        if existing.get("outboundTag") != BLOCKED_TAG and (not inbound or inbound - services):
            first_client = min(first_client, index)
    if pending_services or service_end > first_client:
        # Локальный SOCKS Telegram работает без авторизации. Каждый клиент
        # менеджера имеет email, в том числе на добавленных позднее входах.
        field = "domain" if "domain" in rule else "ip"
        scoped = [_user_block(rule, field)]
        managed = managed_connection_inbounds(config)
        client_inbounds = routed_tags | (inbound_tags - {item.get("tag") for item in managed})
        client_inbounds.difference_update({None, "", *services})
        if client_inbounds:
            scoped.append({**rule, "inboundTag": sorted(client_inbounds), "ruleTag": f"manager-blocklist-inbound-{field}"})
        if not pending_services:
            rules.insert(service_end, rule)
        rules[first_client:first_client] = scoped
    else:
        rules.insert(first_client, rule)


def sync_blocklist_rules(
    config: dict[str, Any],
    active_items: Iterable[dict[str, Any]],
    *,
    known_items: Iterable[dict[str, Any]] | None = None,
    removed_items: Iterable[dict[str, Any]] | None = None,
) -> bool:
    active = list(active_items)
    known = list(known_items if known_items is not None else active)
    removed = list(removed_items or [])
    before = repr(config.get("outbounds", [])) + repr(config.get("routing", {}))

    remove_values_from_blocked_rules(config, [*known, *removed])

    domains, ips = split_rule_values(active)
    if domains or ips:
        cascade_config.ensure_blocked_outbound(config)
    if domains:
        insert_global_block(
            config,
            {
                "type": "field",
                "domain": domains,
                "outboundTag": BLOCKED_TAG,
            },
        )
    if ips:
        insert_global_block(
            config,
            {
                "type": "field",
                "ip": ips,
                "outboundTag": BLOCKED_TAG,
            },
        )

    after = repr(config.get("outbounds", [])) + repr(config.get("routing", {}))
    return before != after
