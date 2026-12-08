"""Просмотр и изменение доступа к BitTorrent."""

from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.xray import torrent
from xray_vps_manager.xray.apply import ApplyResult, apply_config
from xray_vps_manager.xray.config import ensure_api_rule_first, load_config


def is_blocked() -> bool:
    return torrent.torrent_block_enabled(load_config())


def set_blocked(blocked: bool) -> ApplyResult:
    with manager_lock(purpose="torrent"):
        config = load_config()
        ensure_api_rule_first(config)
        if not torrent.set_blocked(config, blocked):
            return ApplyResult(False)
        return apply_config(config)
