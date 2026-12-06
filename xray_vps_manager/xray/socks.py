"""Конфигурация локального SOCKS-входа для проб маршрутизации."""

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
