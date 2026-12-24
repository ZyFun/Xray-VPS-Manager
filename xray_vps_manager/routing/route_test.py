"""Временная проверка маршрута под блокировкой менеджера."""

from contextlib import contextmanager
from os import devnull
from subprocess import CalledProcessError, CompletedProcess

from xray_vps_manager.core import process, systemd
from xray_vps_manager.core.errors import Cancelled, ConflictError, ManagerError, ValidationError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.xray import socks, warp
from xray_vps_manager.xray.apply import isolated_probe
from xray_vps_manager.xray.config import routing_member, routing_rule_list


class ProbeFailed(ManagerError):
    def __init__(self) -> None:
        # Текст ошибки уже показан интерфейсом; наружу передаётся только код.
        super().__init__(str(self.exit_code))


def require_stopped_xray_for_wireguard() -> None:
    limitation = (
        "WireGuard probe requires xray.service to be confirmed stopped: "
        "the live service's WireGuard identities cannot be verified. Temporary Xray was not started."
    )
    try:
        stopped = systemd.xray_is_stopped()
    except Cancelled:
        raise
    except (ManagerError, CalledProcessError, OSError) as error:
        raise ConflictError(limitation, detail=str(error)) from error
    if not stopped:
        raise ConflictError(limitation)


@contextmanager
def probe_config(config, inbound_tags, *, ready_timeout=10.0, require_unique_wireguard=False):
    with manager_lock(purpose="route probe"):
        tags = set(inbound_tags)

        def check_route(candidate):
            # Изолированная конфигурация уже очищена от служебных маршрутов рабочего Xray.
            seen = set()
            for profile in warp.routed_wireguard_profiles(candidate, tags):
                if require_unique_wireguard and seen & profile:
                    raise ValidationError("Temporary WARP probe would reach multiple outbounds using the same WireGuard peer.")
                seen.update(profile)
            if seen:
                require_stopped_xray_for_wireguard()

        with isolated_probe(config, tags, ready_timeout=ready_timeout, check_route=check_route) as access_log:
            yield access_log


def add_forced_inbound(config: dict, tag: str, port: int, outbound_tag: str, *, udp: bool = True) -> None:
    socks.add_inbound(config, tag, port, udp=udp)
    socks.remove_inbound_from_rules(config, tag)
    routing, strategy_key = routing_member(config, "domainStrategy")
    routing.setdefault(strategy_key, "IPIfNonMatch")
    rules = routing_rule_list(config)
    rules.insert(0, {"type": "field", "inboundTag": [tag], "outboundTag": outbound_tag})


def curl_probe(proxy: str, url: str, *, bypass: bool = False, capture_body: bool = True) -> CompletedProcess[str]:
    command = ["curl", "-4", "--proxy", proxy, "--noproxy", ""]
    command.extend(["--connect-timeout", "8", "--max-time", "20"])
    if bypass:
        command.append("-k")
    command.append("-sS")
    if not capture_body:
        command.extend(["-o", devnull, "-w", "%{http_code}"])
    command.append(url)
    return process.run(command, timeout=25)
