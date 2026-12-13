"""Xray service actions used by the interactive menu."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from xray_vps_manager.core.paths import CONFIG_PATH, paths
from xray_vps_manager.core.systemd import MANAGER_UNITS
from xray_vps_manager.core.terminal import green, red
from xray_vps_manager.commands import warp
from xray_vps_manager.commands.presenters import apply_error_text, backup_text, menu_error_boundary
from xray_vps_manager.core.errors import ApplyConfigError
from xray_vps_manager.routing import torrent as torrent_service
from xray_vps_manager.xray import apply as xray_apply
from xray_vps_manager.xray.torrent import TorrentPolicy
from xray_vps_manager.caddy import random_tls

CLIENT_LINK_PATH = Path("/root/xray-reality-client.txt")

CommandRunner = Callable[[list[str]], None]
ConfirmCallback = Callable[[str], bool]


def die(message: str) -> None:
    raise SystemExit(message)


def print_torrent_status() -> TorrentPolicy:
    try:
        policy = torrent_service.policy()
    except FileNotFoundError as exc:
        # Сохраняем отдельную диагностику ошибки открытия после проверки наличия.
        if exc.filename is not None:
            raise
        die(str(exc))
    if policy is TorrentPolicy.MANAGED:
        print(f"Торренты: {green('запрещены')}")
    elif policy is TorrentPolicy.CUSTOM:
        print(f"Торренты: {green('запрещены пользовательским правилом')}")
    elif policy is TorrentPolicy.PARTIAL:
        print("Торренты: есть выборочные ограничения.")
    else:
        print(f"Торренты: {red('разрешены')}")
        print("Рекомендуемое состояние для сервера: запрещены.")
    return policy


def set_torrent_block(blocked: bool) -> None:
    try:
        result = torrent_service.set_blocked(blocked)
    except ApplyConfigError as exc:
        if exc.exit_code == 130:
            raise KeyboardInterrupt from exc
        die(apply_error_text(exc))
    policy = print_torrent_status()
    if not blocked and policy in (TorrentPolicy.CUSTOM, TorrentPolicy.PARTIAL):
        print("Пользовательские правила сохранены. Меню снимает только запрет менеджера.")
    elif not result.changed:
        print("Изменения не требуются.")
    if result.changed:
        print(f"Backup: {backup_text(result.backup)}")


def show_xray_status(call: CommandRunner) -> None:
    call(["systemctl", "status", "xray", "--no-pager"])


def restart_xray(call: CommandRunner) -> None:
    from xray_vps_manager.system.xray_restart import restart
    with menu_error_boundary():
        restart()
    call(["systemctl", "is-active", "xray"])


def check_config(call: CommandRunner) -> None:
    call(xray_apply.config_test_command(CONFIG_PATH))


def check_timers(call: CommandRunner) -> None:
    configs = random_tls.list_random_tls_configs(paths().caddy_random_tls_dir)
    instances = dict.fromkeys(random_tls.random_tls_timer_instance(config.domain) for config in configs)
    call(["systemctl", "status", *MANAGER_UNITS, *instances, "--no-pager"])


def run_all_tests(call: CommandRunner) -> None:
    call(["xray-test"])


def print_initial_link() -> None:
    if CLIENT_LINK_PATH.exists():
        print(CLIENT_LINK_PATH.read_text())
    else:
        print("Файл /root/xray-reality-client.txt не найден. Можно вывести ссылку через xray-client link NAME.")


def check_update(call: CommandRunner) -> None:
    call(["xray-update", "--check"])


def test_latest(call: CommandRunner) -> None:
    call(["xray-update", "--test-latest"])


def update_xray(call: CommandRunner) -> None:
    call(["xray-update", "--update"])


def show_update_backups(call: CommandRunner) -> None:
    call(["xray-update", "--backups"])


def rollback_xray(call: CommandRunner, confirm: ConfirmCallback) -> None:
    if confirm("Откатить Xray к последней сохранённой предыдущей версии?"):
        call(["xray-update", "--rollback"])
    else:
        print("Откат отменён.")


def update_assets(call: CommandRunner, source: str) -> None:
    call(["xray-update", "--update-assets", source])


def sqlite_status(call: CommandRunner) -> None:
    call(["xray-vps-manager", "sqlite", "status"])


def check_manager_update(call: CommandRunner) -> None:
    call(["xray-manager-update", "--check"])


def update_manager(call: CommandRunner) -> None:
    call(["xray-manager-update", "--update"])


def update_manager_tag(call: CommandRunner) -> None:
    tag = input("Тег релиза, например v1.0.1: ").strip()
    if not tag:
        print("Тег не указан.")
        return
    call(["xray-manager-update", "--update", tag])


def show_manager_update_backups(call: CommandRunner) -> None:
    call(["xray-manager-update", "--backups"])


def rollback_manager(call: CommandRunner, confirm: ConfirmCallback) -> None:
    if confirm("Откатить Xray VPS Manager к последнему backup?"):
        call(["xray-manager-update", "--rollback"])
    else:
        print("Откат отменён.")


def recreate_warp_profile(confirm: ConfirmCallback) -> None:
    print("Будет создан новый WARP-аккаунт и новый WireGuard profile.")
    print("Старые файлы wgcf-account.toml и wgcf-profile.conf будут заменены.")
    if not confirm("Пересоздать WARP профиль"):
        print("Действие отменено.")
        return
    warp.run_menu_action(warp.cmd_create, force=True)


def block_torrents() -> None:
    set_torrent_block(True)


def allow_torrents() -> None:
    set_torrent_block(False)
