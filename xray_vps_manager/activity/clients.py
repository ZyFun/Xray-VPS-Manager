"""Соответствие email клиентам и подключениям в журнале активности."""

from xray_vps_manager.activity.constants import ADMIN_PORTS, SMTP_PORTS
from xray_vps_manager.clients import credentials as client_credentials
from xray_vps_manager.core import clock
from xray_vps_manager.xray.accesslog import AccessEvent, parse_target
from xray_vps_manager.xray.config import INBOUND_TAG, inbound_tag
from xray_vps_manager.xray.email import name_before_created
from xray_vps_manager.xray.geoip import event_region


def event_risks(event: dict) -> list[str]:
    risks = []
    port = str(event.get("port") or "")
    outbound = (event.get("outbound") or "").lower()
    target = (event.get("target") or "").lower()
    if port in SMTP_PORTS:
        risks.append("smtp")
    if port in ADMIN_PORTS:
        risks.append("admin-port")
    if "block" in outbound or "blocked" in outbound or "blackhole" in outbound:
        risks.append("blocked")
    if "bittorrent" in target or "torrent" in outbound:
        risks.append("torrent")
    if code := event_region(outbound):
        risks.append(f"xray-geoip:{code}")
    return risks


def activity_event(record: AccessEvent | None, clients: dict) -> dict | None:
    """Привязать разобранную запись Xray к известному клиенту и его подключению."""
    if record is None or not record.email:
        return None
    email = record.email
    name = name_before_created(email)
    client_info = clients.get(email) or clients.get(name)
    if not client_info:
        return None

    network, host, port = parse_target(record.target)
    event = {
        "time": clock.xray_access_time_to_iso(record.time),
        "client": client_info.get("client") or name,
        "email": email,
        "connection": client_info.get("connection", ""),
        "source": record.source,
        "status": record.status,
        "network": network,
        "target": record.target,
        "host": host,
        "port": port,
        "inbound": record.inbound,
        "outbound": record.outbound,
    }
    risks = event_risks(event)
    if risks:
        event["risks"] = risks
    return event


def config_clients(config: dict, client_db: dict) -> dict:
    clients = {}
    for inbound in config.get("inbounds", []):
        if inbound.get("protocol") not in ("vless", "trojan"):
            continue
        tag = inbound_tag(inbound)
        items = inbound.get("settings", {}).get("clients", [])
        if not items and inbound.get("protocol") == "trojan":
            items = inbound.get("settings", {}).get("users", [])
        for item in items:
            email = item.get("email", "")
            if not email:
                continue
            name = name_before_created(email)
            record = {"client": name, "email": email, "connection": tag}
            clients[email] = record
            clients.setdefault(name, record)

    for name, entry in client_db.get("clients", {}).items():
        credentials = client_credentials.sorted_credentials(entry)
        if not credentials:
            email = entry.get("client", {}).get("email") or name
            record = {"client": name, "email": email, "connection": entry.get("connection") or INBOUND_TAG}
            clients[email] = record
            clients.setdefault(name, record)
            continue
        for credential in credentials:
            email = client_credentials.credential_email(name, entry, credential)
            record = {"client": name, "email": email, "connection": credential.get("connection") or INBOUND_TAG}
            clients[email] = record
            clients.setdefault(name, record)
    return clients
