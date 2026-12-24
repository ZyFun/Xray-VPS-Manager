"""Теги предупреждений GeoIP в маршрутах и событиях access log."""

from copy import deepcopy
from hashlib import sha256
import json
import re

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray import cascade, client_routes
from xray_vps_manager.xray.config import (
    effective_routing_field, json_field, json_string_field, json_string_list, ordered_diagnostic_json, probe_balancers,
)

WARNING_PREFIX = "geoip-warning-"
_CLIENT_MARKER = re.compile(r"geoip-warning-([A-Za-z0-9_-]{2,64})@([0-9a-f]{16})", re.ASCII)


def client_warning_tag(region: str, outbound: str) -> str:
    """Один тег на выход и регион. Имя клиента в журнал не попадает."""
    suffix = sha256(outbound.encode()).hexdigest()[:16]
    return f"{WARNING_PREFIX}{region.upper()}@{suffix}"


def client_warning_region(tag: str) -> str:
    match = _CLIENT_MARKER.fullmatch(tag)
    return match[1].upper() if match else ""


def event_region(tag: str) -> str:
    tag = tag.lower()
    if not tag.startswith(WARNING_PREFIX):
        return ""
    return client_warning_region(tag) or tag[len(WARNING_PREFIX):].upper()


def clone_outbound_with_tag(outbound: dict, tag: str) -> dict:
    result = deepcopy({key: value for key, value in outbound.items() if key == "tag" or key.casefold() != "tag"})
    result["tag"] = tag
    return result


_BALANCER = re.compile(r"geoip-client-([A-Za-z0-9_-]{2,64})@([0-9a-f]{16})", re.ASCII)
_POOL = re.compile(r"geoip-pool-([A-Za-z0-9_-]{2,64})", re.ASCII)


def client_balancer_region(tag: str) -> str:
    match = _BALANCER.fullmatch(tag)
    return match[1] if match else ""


def _client_balancer(region, owner):
    return f"geoip-client-{region}@{sha256(owner.encode()).hexdigest()[:16]}"


def _pool(region):
    return "geoip-pool-" + region


def _client_entries(rules, balancer_candidates):
    """Сохраняем порядок совпадений Xray, включая regexp: и разные сети."""
    for rule in rules:
        if cascade.is_xray_catchall_rule(rule):
            break
        owner = client_routes.rule_balancer_tag(rule)
        users = json_string_list(json_field(rule, "user"))
        if not client_routes.is_client_balancer_tag(owner) or not users:
            continue
        candidates = balancer_candidates(owner)
        target = json_string_field(candidates[0], "tag") if len(candidates) == 1 else ""
        if not cascade.is_cascade_tag(target):
            raise ValidationError(f"Неоднозначный выход клиентского балансера {owner} для GeoIP.")
        base = {key: value for key, value in rule.items() if key.casefold() not in ("network", "user")}
        networks = cascade.routing_rule_filters(rule).get("network") or ["tcp", "udp"]
        if (not cascade.is_xray_catchall_rule({**base, "network": "tcp,udp"})
                or not isinstance(networks, list)
                or not all(isinstance(n, str) and n.lower() in ("tcp", "udp") for n in networks)):
            raise ValidationError(f"Нельзя безопасно совместить условия маршрута {owner} с GeoIP.")
        scope = {n.lower() for n in networks}
        yield owner, target, "" if len(scope) == 2 else next(iter(scope)), list(users)


def _marker_rule(tag, region, users, network, occurrences):
    label = "manager-" + tag + ("-" + network if network else "")
    occurrences[label] = number = occurrences.get(label, 0) + 1
    if number > 1:
        label += f"-{number}"
    rule = {"type": "field", "ruleTag": label, "user": users,
            "ip": ["geoip:" + region.lower()], "outboundTag": tag}
    if client_balancer_region(tag):
        rule["balancerTag"] = rule.pop("outboundTag")
    if network:
        rule["network"] = network
    return rule


def remove_client_markers(config, owner, emails):
    """При отзыве не пересчитывать выходы соседей по неоднозначным селекторам."""
    rules = effective_routing_field(config, "rules") or []
    outbounds = json_field(config, "outbounds") or []
    removed = set()
    kept = []
    clients = set()
    occurrences = {}
    for rule in rules:
        tag = json_string_field(rule, "outboundTag")
        region = client_warning_region(tag)
        balancer = client_routes.rule_balancer_tag(rule)
        code = client_balancer_region(balancer)
        if code and balancer == _client_balancer(code, owner):
            clients.add(balancer)
            continue
        users = rule.get("user")
        if (region and users and isinstance(users, list)
                and rule == _marker_rule(tag, region, users, rule.get("network", ""), occurrences)):
            remaining = [user for user in users if user not in emails]
            if not remaining:
                removed.add(tag)
                continue
            if remaining != users:
                rule = {**rule, "user": remaining}
        kept.append(rule)
    rules[:] = kept
    if clients:
        existing = client_routes.routing_balancers(config)
        existing[:] = [b for b in existing if json_string_field(b, "tag") not in clients]
    removed.difference_update(json_string_field(rule, "outboundTag") for rule in kept)
    if removed:
        balancers = probe_balancers(config)
        removed.difference_update(cascade.referenced_outbound_tags(config, balancers=balancers))
        outbounds[:] = [item for item in outbounds if json_string_field(item, "tag") not in removed
                        or any(json_string_field(item, "tag").startswith(prefix)
                               for b in balancers for prefix in b["selector"])]


def _previous_markers(balancers):
    ordinary = []
    owned = set()
    for item in balancers:
        tag = json_string_field(item, "tag")
        pool = _POOL.fullmatch(tag)
        region = pool[1] if pool else client_balancer_region(tag)
        if not region:
            ordinary.append(item)
            continue
        selectors = item.get("selector")
        if (set(item) != {"tag", "selector"} or not isinstance(selectors, list)
                or not selectors or (pool and selectors[0] != "cascade-")
                or (not pool and len(selectors) != 1)):
            raise ValidationError(f"Конфликт балансера GeoIP {tag}.")
        aliases = selectors[1:] if pool else selectors
        if not aliases or not all(isinstance(t, str) and client_warning_region(t) == region for t in aliases):
            raise ValidationError(f"Не подтверждены выходы балансера GeoIP {tag}.")
        owned.update(aliases)
    return ordinary, owned


def sync_client_markers(config: dict, ordinary: dict[int, tuple[str, str]], balancer_candidates) -> bool:
    """Заранее подготовить копии выходов и балансеры для смены страны через RoutingService."""
    rules = effective_routing_field(config, "rules") or []
    outbounds = json_field(config, "outbounds") or []
    existing = effective_routing_field(config, "balancers") or []
    planned, owned = _previous_markers(existing)
    kept = {}
    occurrences = {}
    for index, rule in enumerate(rules):
        tag = json_string_field(rule, "outboundTag")
        region = client_warning_region(tag)
        if region:
            # Переход с прежних правил, которые указывали прямо на копию выхода.
            owned.add(tag)
        else:
            tag = client_routes.rule_balancer_tag(rule)
            region = client_balancer_region(tag)
        if not region:
            if _POOL.fullmatch(tag):
                raise ValidationError("Служебный пул GeoIP не может использоваться в правилах.")
            kept[index] = rule
            continue
        network = rule.get("network", "")
        if (network not in ("", "tcp", "udp") or not rule.get("user")
                or rule != _marker_rule(tag, region, rule["user"], network, occurrences)):
            raise ValidationError(f"Конфликт клиентского маркера GeoIP с правилом {tag}.")
    remaining = [item for item in outbounds if json_string_field(item, "tag") not in owned]
    if any(client_warning_region(json_string_field(item, "tag")) for item in remaining):
        raise ValidationError("Не подтверждена принадлежность клиентских выходов GeoIP.")
    if not ordinary and not owned and len(kept) == len(rules):
        return False
    balancers = [b for b in probe_balancers(config)
                 if not client_balancer_region(b["tag"]) and not _POOL.fullmatch(b["tag"])]
    updated = []
    generated = {}
    occurrences = {}
    choices = cascade.cascade_outbounds(config)
    entries = list(_client_entries(kept.values(), balancer_candidates)) if ordinary else []
    for index, rule in kept.items():
        if index in ordinary and entries:
            region, common_tag = ordinary[index]
            if len(choices) > 1 or any(target != common_tag for _, target, _, _ in entries):
                aliases = []
                for source in choices:
                    tag = client_warning_tag(region, source["tag"])
                    generated[tag] = clone_outbound_with_tag(source, tag)
                    aliases.append(tag)
                # Служебный пул не маршрутизирует трафик. Через api bi он подтверждает
                # наличие и каскадов, и всех копий в работающем процессе Xray.
                planned.append({"tag": _pool(region), "selector": ["cascade-", *aliases]})
                targets = {}
                for owner, target, network, users in entries:
                    tag = _client_balancer(region, owner)
                    targets[tag] = client_warning_tag(region, target)
                    updated.append(_marker_rule(tag, region, users, network, occurrences))
                planned.extend({"tag": key, "selector": [value]} for key, value in targets.items())
        updated.append(rule)
    # Выход для предупреждения не должен попадать в чужой пул или быть
    # удалённым при наличии ссылок из других выходов.
    affected = owned | generated.keys()
    if affected and (any(tag.startswith(prefix) for b in balancers for prefix in b["selector"] for tag in affected)
                     or affected & cascade.referenced_outbound_tags({"outbounds": remaining}, balancers=balancers)):
        raise ValidationError("Клиентский маркер GeoIP пересекается с другим маршрутом.")
    # Сохраняем позиции существующих выходов. Добавленный оператором выход
    # после маркера сам по себе не требует перезапуска при смене режима.
    desired = []
    changed = False
    for item in outbounds:
        tag = json_string_field(item, "tag")
        if tag in generated:
            replacement = generated.pop(tag)
            # Равенство словарей не замечает перестановки port и Port у одного peer.
            if json.dumps(ordered_diagnostic_json(item)) != json.dumps(ordered_diagnostic_json(replacement)):
                changed = True
            desired.append(replacement)
        elif tag not in owned:
            desired.append(item)
    desired.extend(generated.values())
    if updated == rules and planned == existing and not changed and desired == outbounds:
        return False
    if planned != existing:
        client_routes.routing_balancers(config)[:] = planned
    rules[:] = updated
    outbounds[:] = desired
    return True


def select_client_markers(config, owner, target):
    """Изменить только селекторы подготовленных балансеров одного клиента."""
    targets = {}
    for item in effective_routing_field(config, "balancers") or ():
        tag = json_string_field(item, "tag")
        region = client_balancer_region(tag)
        if region and tag == _client_balancer(region, owner):
            marker = client_warning_tag(region, target)
            item["selector"] = [marker]
            targets[tag] = (_pool(region), marker)
    return targets
