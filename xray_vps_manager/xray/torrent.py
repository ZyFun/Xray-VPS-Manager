"""Чистые правила блокировки BitTorrent в конфигурации Xray."""


from enum import Enum, auto

from xray_vps_manager.xray import bypass, cascade
from xray_vps_manager.xray.config import (
    effective_routing_field, is_api_rule, json_field, json_string_field, json_string_list, preserves_restricted_api,
)


class TorrentPolicy(Enum):
    ALLOWED = auto()
    MANAGED = auto()
    CUSTOM = auto()
    PARTIAL = auto()


def policy(config: dict) -> TorrentPolicy:
    """Оценить запреты BitTorrent в порядке маршрутизации, не присваивая правила оператора."""
    pending = {"tcp", "udp"}
    blocked = set()
    selective = False
    exceptions = set()
    api = json_string_field(config.get("api"), "tag", "api")
    for rule in effective_routing_field(config, "rules") or ():
        protocols = json_string_list(json_field(rule, "protocol"))
        if protocols and "bittorrent" not in protocols:
            continue
        if json_string_list(json_field(rule, "inboundTag")) == (api,):
            continue
        networks, full = bypass.protocol_rule_networks(rule)
        active = pending.intersection(networks)
        if not active:
            continue
        if json_string_field(rule, "outboundTag") == cascade.BLOCKED_TAG:
            # Обычные ограничения по адресу (например, geoip:private) сами
            # по себе не являются настройкой доступа к BitTorrent.
            if full:
                blocked.update(active)
                if blocked == {"tcp", "udp"} and not exceptions:
                    return TorrentPolicy.MANAGED if is_bittorrent_rule(rule) else TorrentPolicy.CUSTOM
            elif protocols:
                selective = True
        else:
            exceptions.update(active)
        if full:
            pending.difference_update(active)
            if not pending:
                break
    return TorrentPolicy.PARTIAL if blocked or selective else TorrentPolicy.ALLOWED


def is_bittorrent_rule(rule: dict) -> bool:
    """Только глобальный запрет менеджера, без условий и меток оператора."""
    return (set(rule) <= {"type", "protocol", "outboundTag"}
            and rule.get("type", "field") == "field" and rule.get("outboundTag") == "blocked"
            and rule.get("protocol") in ("bittorrent", ["bittorrent"]))


def torrent_block_rule() -> dict:
    return {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"}


def torrent_block_enabled(config: dict) -> bool:
    """Наличие именно того правила, которым управляет переключатель."""
    return any(is_bittorrent_rule(rule) for rule in effective_routing_field(config, "rules") or ())


def set_blocked(config: dict, blocked: bool) -> bool:
    rules = cascade.routing_rules(config)
    updated = [rule for rule in rules if not is_bittorrent_rule(rule)]
    if blocked:
        api = json_string_field(config.get("api"), "tag", "api")
        index = 0
        while index < len(updated) and is_api_rule(updated[index], api):
            index += 1
        if not index and preserves_restricted_api(updated, api, config):
            index = 1
        updated.insert(index, torrent_block_rule())
    outbounds = config.setdefault("outbounds", [])
    size = len(outbounds)
    cascade.ensure_blocked_outbound(config)
    if updated == rules and len(outbounds) == size:
        return False
    rules[:] = updated
    return True
