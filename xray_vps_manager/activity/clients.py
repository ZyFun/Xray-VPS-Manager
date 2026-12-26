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
    """До VIREI-168 сохраняем прежние поля события для sync и backfill."""
    if record is None or record.original is None:
        return None
    original = record.original
    email = original.first_email
    name = name_before_created(email)
    client_info = clients.get(email) or clients.get(name)
    if not client_info:
        return None

    source = original.first_token
    if ":" not in source or source.startswith(("accepted", "rejected", "tcp:", "udp:")):
        source = ""
    inbound, outbound = original.first_route
    network, host, port = parse_target(original.network_target)
    event = {
        "time": clock.xray_access_time_to_iso(record.time),
        "client": client_info.get("client") or name,
        "email": email,
        "connection": client_info.get("connection", ""),
        "source": source,
        "status": original.network_status,
        "network": network,
        "target": original.network_target,
        "host": host,
        "port": port,
        "inbound": inbound,
        "outbound": outbound,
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
