"""Доступные коды регионов из geoip.dat для команд и отчётов активности."""

from pathlib import Path

from xray_vps_manager.core.paths import paths

_GEOIP_CODES_CACHE: list[str] | None = None


def read_varint(data: bytes, index: int) -> tuple[int, int]:
    shift = 0
    value = 0
    while index < len(data):
        byte = data[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, index
        shift += 7
    raise ValueError("truncated varint")


def parse_proto_fields(data: bytes) -> list[tuple[int, int, int | bytes]]:
    index = 0
    fields = []
    while index < len(data):
        key, index = read_varint(data, index)
        field_number = key >> 3
        wire_type = key & 0x07
        if wire_type == 0:
            value, index = read_varint(data, index)
            fields.append((field_number, wire_type, value))
        elif wire_type == 1:
            value = data[index:index + 8]
            index += 8
            fields.append((field_number, wire_type, value))
        elif wire_type == 2:
            length, index = read_varint(data, index)
            value = data[index:index + length]
            index += length
            fields.append((field_number, wire_type, value))
        elif wire_type == 5:
            value = data[index:index + 4]
            index += 4
            fields.append((field_number, wire_type, value))
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire_type}")
    return fields


def geoip_path() -> Path | None:
    for path in paths().geoip_files:
        if path.exists():
            return path
    return None


def iter_geoip_entries():
    path = geoip_path()
    if not path:
        return
    data = path.read_bytes()
    for field_number, wire_type, geoip_blob in parse_proto_fields(data):
        if field_number != 1 or wire_type != 2:
            continue
        country_code = ""
        for inner_number, inner_type, inner_value in parse_proto_fields(geoip_blob):
            if inner_number == 1 and inner_type == 2:
                country_code = inner_value.decode("utf-8", errors="ignore").upper()
        if country_code:
            yield country_code


def read_geoip_codes() -> list[str]:
    try:
        return sorted(set(iter_geoip_entries()))
    except Exception:
        return []


def available_geoip_codes() -> list[str]:
    global _GEOIP_CODES_CACHE
    if _GEOIP_CODES_CACHE is None:
        _GEOIP_CODES_CACHE = read_geoip_codes()
    return _GEOIP_CODES_CACHE
