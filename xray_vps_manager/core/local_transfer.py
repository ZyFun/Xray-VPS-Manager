"""Подготовка адреса для команд scp в CLI и меню."""

from ipaddress import IPv6Address


def format_ssh_target(value: str) -> str:
    """Оставляет SSH-алиас и явно заданного пользователя без изменений."""
    user, separator, host = value.rpartition("@")
    try:
        IPv6Address(host)
    except ValueError:
        return value
    return f"{user}{separator}[{host}]"


def default_ssh_target(server_addr: str) -> str:
    address = (server_addr or "").strip() or "SERVER_HOST"
    return format_ssh_target(address if "@" in address else f"root@{address}")
