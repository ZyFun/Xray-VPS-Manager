"""Временная проверка маршрута под блокировкой менеджера."""

from collections.abc import Callable
from contextlib import contextmanager
from os import devnull
import socket
from subprocess import CompletedProcess
import time

from xray_vps_manager.core import process
from xray_vps_manager.core.errors import ManagerError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.xray import cascade as cascade_config, socks
from xray_vps_manager.xray.apply import temporary_config


class ProbeFailed(ManagerError):
    def __init__(self) -> None:
        # Ошибка уже показана до возврата конфига; при сбое возврата сохраняем «Проба: 1».
        super().__init__(str(self.exit_code))


@contextmanager
def probe_config(config):
    with manager_lock(purpose="route probe"), temporary_config(config):
        yield


def add_forced_inbound(config: dict, tag: str, port: int, outbound_tag: str) -> None:
    socks.add_inbound(config, tag, port)
    rules = [
        rule for rule in cascade_config.routing_rules(config)
        if tag not in cascade_config.rule_values(rule, "inboundTag")
    ]
    rules.insert(0, {"type": "field", "inboundTag": [tag], "outboundTag": outbound_tag})
    config["routing"]["rules"] = rules


def wait_for_tcp(
    host: str, port: int, *, timeout: float = 10.0, interval: float = 0.25,
    clock: Callable[[], float] | None = None, report_error: Callable[[str], None] | None = None,
) -> bool:
    now = time.monotonic if clock is None else clock
    deadline = now() + timeout
    last_error = None
    while now() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError as exc:
            last_error = exc
            time.sleep(interval)
    if last_error and report_error is not None:
        report_error(f"ERROR: {host}:{port} did not open in time: {last_error}")
    return False


def curl_probe(proxy: str, url: str, *, bypass: bool = False, capture_body: bool = True) -> CompletedProcess[str]:
    command = ["curl", "-4", "--proxy", proxy]
    if bypass:
        command.extend(["--noproxy", ""])
    command.extend(["--connect-timeout", "8", "--max-time", "20"])
    if bypass:
        command.append("-k")
    command.append("-sS")
    if not capture_body:
        command.extend(["-o", devnull, "-w", "%{http_code}"])
    command.append(url)
    return process.run(command, timeout=25)
