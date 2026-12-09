"""Helpers for Xray global domain/IP blocklist routing rules."""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Iterable

from xray_vps_manager.core.errors import ConflictError
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray.client_routes import is_client_balancer_tag
from xray_vps_manager.xray.config import effective_routing_field, managed_connection_inbounds, routing_rule_list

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


def check_new_block(config, item, known, active, *, owned=None):
    """Обнаружить уже существующий простой запрет до первой записи адреса в SQLite."""
    domains, ips = split_rule_values([item])
    field, values = ("domain", domains) if domains else ("ip", ips)
    rules = effective_routing_field(config, "rules", []) or []
    for rule in _unmanaged_rules(config, rules, known, active, owned=owned):
        if (rule.get("outboundTag") == BLOCKED_TAG and not rule.get("ruleTag")
                and set(rule) <= {"type", field, "outboundTag"}
                and set(values).intersection(rule_values(rule, field))):
            raise ConflictError("Адрес уже заблокирован пользовательским правилом Xray.")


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
        field = "domain" if "domain" in rule else "ip"
        rules.insert(first_client, {**rule, "ruleTag": f"manager-blocklist-inbound-{field}"})


FIELDS = ("domain", "ip")
CONDITIONS_333 = {"domain", "ip", "protocol", "inboundTag", "port", "network", "source", "sourcePort", "user", "attrs"}


def _legacy_insert_before(rule):
    from xray_vps_manager.xray.bypass import is_geoip_warning_tag

    # У 3.3.3 собственное определение catch-all, отличное от современного Xray.
    return (is_geoip_warning_tag(rule.get("outboundTag")) or is_client_balancer_tag(rule.get("balancerTag"))
            or (cascade_config.is_managed_catchall_tag(rule.get("outboundTag")) and rule.get("type") == "field"
                and rule.get("network") == "tcp,udp"
                and not rule.keys() & (CONDITIONS_333 - {"user", "network"})))


def _plain(field, values):
    return {"type": "field", field: list(values), "outboundTag": BLOCKED_TAG}


def _legacy_layout(others, values):
    index = next((i for i, rule in enumerate(others) if _legacy_insert_before(rule)), len(others))
    return [*others[:index], *(_plain(field, values[field]) for field in FIELDS if values.get(field)), *others[index:]]


def _tagged_values(rule, field, known):
    tag = rule["ruleTag"]
    values = rule.get(field)
    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        raise ConflictError(f"Изменён список адресов в правиле {tag}.")
    expected = {"type": "field", field: rule.get(field), "outboundTag": BLOCKED_TAG, "ruleTag": tag}
    if tag in USER_BLOCK_FIELDS:
        expected["user"] = ["regexp:.+"]
    elif "inboundTag" in rule:
        group = rule.get("inboundTag")
        if not isinstance(group, list) or not group or not all(isinstance(t, str) and t for t in group):
            raise ConflictError(f"Изменён фильтр входа в правиле {tag}.")
        expected["inboundTag"] = group
    if expected != rule or not set(values) <= known[field]:
        raise ConflictError(f"Правило {tag} изменено. Операция остановлена, чтобы сохранить маршрут.")
    return list(dict.fromkeys(values))


def is_written_rule(rule):
    if not isinstance(rule, dict) or rule.get("outboundTag") != BLOCKED_TAG:
        return False
    fields = rule.keys() & set(FIELDS)
    if len(fields) != 1:
        return False
    field, = fields
    values = rule[field]
    if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
        return False
    if "ruleTag" not in rule:
        return rule == _plain(field, values)
    if rule["ruleTag"] not in (f"manager-blocklist-user-{field}", f"manager-blocklist-inbound-{field}"):
        return False
    try:
        _tagged_values(rule, field, {field: set(values)})
    except ConflictError:
        return False
    return True


def _expected_rules(config, kept, previous):
    generated = deepcopy(config)
    generated_rules = routing_rule_list(generated)
    generated_rules[:] = kept
    for field in FIELDS:
        if previous.get(field):
            insert_global_block(generated, _plain(field, previous[field]))
    return generated_rules


def _matches_334_layout(generated, rules):
    # Версия 3.3.4 ставила простое общее правило без тега. Составные части
    # проверяются целиком: одно совпадение адреса или фильтра входа недостаточно.
    return rules == [
        {key: value for key, value in rule.items() if key != "ruleTag"}
        if rule.get("ruleTag") in CLIENT_BLOCK_TAGS and not ({"user", "inboundTag"} & rule.keys()) else rule
        for rule in generated
    ]


def _rules_outside_copy(rules, owned):
    for recorded in owned:
        if rules.count(recorded) != 1:
            raise ConflictError("Управляемое правило блокировки изменено, отсутствует или продублировано.")
    kept = [rule for rule in rules if rule not in owned]
    if any(rule.get("ruleTag") in CLIENT_BLOCK_TAGS for rule in kept):
        raise ConflictError("В конфигурации есть помеченный запрет, отсутствующий в сохранённой копии.")
    return kept


def _protect_legacy_foreign(kept, known):
    for rule in kept:
        if rule.get("outboundTag") != BLOCKED_TAG:
            continue
        if any(known[field].intersection(rule_values(rule, field)) for field in FIELDS):
            raise ConflictError("3.3.3 изменит независимое правило оператора с адресом из списка блокировок.")
        if any(known.values()) and not any(rule_values(rule, key) for key in CONDITIONS_333):
            raise ConflictError("3.3.3 удалит пользовательское правило blocked с неизвестным ей условием.")


def unmanaged_rules(config, known, active, owned):
    return _unmanaged_rules(config, effective_routing_field(config, "rules", []) or [], known, active, owned=owned)


def after_handoff(config, saved, version, known_items, active_items):
    rules = effective_routing_field(config, "rules", []) or []
    known = dict(zip(FIELDS, map(set, split_rule_values(known_items))))
    intact = all(rules.count(rule) == 1 for rule in saved)
    if intact:
        extra = [rule for rule in rules if rule not in saved and rule.get("outboundTag") == BLOCKED_TAG and
                 (rule.get("ruleTag") in CLIENT_BLOCK_TAGS or
                  any(rule == _plain(field, rule_values(rule, field)) and
                      known[field].intersection(rule_values(rule, field)) for field in FIELDS))]
        # Пока исходный комплект сохранился, отдельный запрет тех же адресов
        # может принадлежать оператору. Совпадение позиции не передаёт владение.
        if not extra:
            return saved
        addressed = {field: {value for old in saved for value in rule_values(old, field)} for field in FIELDS}
        overlaps = [any(addressed[field].intersection(rule_values(rule, field)) for field in FIELDS) for rule in extra]
        if all(overlaps):
            return saved
        if any(overlaps):
            raise ConflictError("После работы старой версии остались одновременно новые и пересекающиеся запреты.")
    kept = _unmanaged_rules(config, rules, known_items, active_items, version=version)
    retained = {id(rule) for rule in kept}
    recognized = [rule for rule in rules if id(rule) not in retained]
    if not recognized and active_items:
        raise ConflictError(f"Нет подтверждённого комплекта правил прежней версии {version}.")
    return recognized


def _unmanaged_rules(config, rules, known_items, active_items, *, for_333=False, owned=None, version=None):
    known = dict(zip(FIELDS, map(set, split_rule_values(known_items))))
    active = dict(zip(FIELDS, split_rule_values(active_items)))
    if owned is not None:
        kept = _rules_outside_copy(rules, owned)
        if for_333:
            _protect_legacy_foreign(kept, known)
        return kept
    kept, plain, previous = [], {}, {}
    tagged = False
    for rule in rules:
        if rule.get("outboundTag") != BLOCKED_TAG:
            kept.append(rule)
            continue
        tag = rule.get("ruleTag")
        if tag in CLIENT_BLOCK_TAGS:
            field = tag.rsplit("-", 1)[1]
            values = _tagged_values(rule, field, known)
            if field in previous and previous[field] != values:
                raise ConflictError(f"Списки адресов в правилах {field} расходятся.")
            previous[field] = values
            tagged = True
            continue
        for field in FIELDS:
            values = rule.get(field)
            old_values = rule_values(rule, field)
            if not known[field].intersection(old_values):
                continue
            if (isinstance(values, list) and all(isinstance(v, str) and v in known[field] for v in values)
                    and rule == _plain(field, values) and field not in plain):
                plain[field] = values
                break
            if for_333:
                raise ConflictError("3.3.3 изменит пользовательское правило blocked с адресом из списка блокировок.")
            if set(rule) <= {"type", field, "outboundTag"}:
                raise ConflictError("Не удалось подтвердить принадлежность простого правила blocked.")
            kept.append(rule)
            break
        else:
            if for_333 and any(known.values()) and not any(rule_values(rule, key) for key in CONDITIONS_333):
                raise ConflictError("3.3.3 удалит пользовательское правило blocked с неизвестным ей условием.")
            kept.append(rule)
    if tagged or plain:
        for field, values in plain.items():
            if field not in previous and not set(values) <= set(active[field]):
                raise ConflictError("Неизвестно, кому принадлежит простой запрет с неактивным адресом.")
        values_before = {**plain, **previous}
        if any(set(active[field]) - set(values_before.get(field, ())) for field in FIELDS):
            raise ConflictError("Запреты не совпадают с полным активным списком менеджера.")
        generated = _expected_rules(config, kept, values_before)
        from_333 = version != "3.3.4" and not tagged and rules == _legacy_layout(kept, plain)
        from_334 = version != "3.3.3" and _matches_334_layout(generated, rules)
        if not (from_333 or from_334 or (version is None and rules == generated)):
            raise ConflictError("Не удалось подтвердить полный комплект управляемых правил блокировки.")
    return kept


def prepare_legacy_rules(config, known_items, active_items, *, owned=None, written=None):
    """Подготовить стабильные правила 3.3.3, сохранив пользовательские маршруты."""
    rules = effective_routing_field(config, "rules", [])
    routing = config.get("routing")
    if not isinstance(routing, dict) or not isinstance(rules, list) or routing.get("rules") is not rules:
        raise ConflictError("3.3.3 требует список routing.rules в обычном написании.")
    kept = _unmanaged_rules(config, rules, known_items, active_items, for_333=True, owned=owned)
    legacy = _legacy_layout(kept, dict(zip(FIELDS, split_rule_values(active_items))))
    _record_generated(legacy, kept, written)
    if repr(legacy) == repr(rules):
        return False
    rules[:] = legacy
    return True


def _record_generated(rules, kept, written):
    retained = {id(rule) for rule in kept}
    generated = [rule for rule in rules if id(rule) not in retained]
    if any(rules.count(rule) != 1 for rule in generated):
        raise ConflictError("Новый управляемый запрет совпадает с другим правилом. Конфигурация сохранена.")
    if written is not None:
        written.extend(generated)


def require_unowned(config, known):
    """Без записи источника допускаем только явно независимые условия оператора."""
    values = dict(zip(FIELDS, map(set, split_rule_values(known))))
    for rule in effective_routing_field(config, "rules", []) or []:
        if rule.get("outboundTag") != BLOCKED_TAG:
            continue
        known_rule = is_written_rule(rule) and any(values[field].intersection(rule_values(rule, field)) for field in FIELDS)
        if known_rule or rule.get("ruleTag") in CLIENT_BLOCK_TAGS:
            raise ConflictError("Нет подтверждения исходной версии для существующих блокировок. Сверьте правила до изменения конфига.")


def sync_blocklist_rules(
    config: dict[str, Any],
    active_items: Iterable[dict[str, Any]],
    *,
    known_items: Iterable[dict[str, Any]] | None = None,
    removed_items: Iterable[dict[str, Any]] | None = None,
    previous_active: Iterable[dict[str, Any]] | None = None,
    owned=None, written=None,
) -> bool:
    active = list(active_items)
    known = list(known_items if known_items is not None else active)
    removed = list(removed_items or [])
    before = repr(config)

    rules = effective_routing_field(config, "rules") or []
    if owned is None:
        require_unowned(config, [*known, *removed])
        owned = []
    kept = _unmanaged_rules(config, rules, [*known, *removed], active if previous_active is None else previous_active, owned=owned)
    cascade_config.routing_rules(config)[:] = kept

    domains, ips = split_rule_values(active)
    if domains or ips:
        cascade_config.ensure_blocked_outbound(config)
    for field, values in (("domain", domains), ("ip", ips)):
        if values:
            insert_global_block(config, {"type": "field", field: values, "outboundTag": BLOCKED_TAG})

    _record_generated(routing_rule_list(config), kept, written)
    after = repr(config)
    return before != after
