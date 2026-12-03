"""Чтение текущих счётчиков трафика через Xray Stats API."""

import json
import re

from xray_vps_manager.core.errors import ExternalCommandError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.core.process import run

STATS_SERVER = "127.0.0.1:10085"
STATS_QUERY_TIMEOUT = 5


def parse_stats_output(text: str) -> dict[str, int]:
    stats = {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict):
        items = parsed.get("stat") or parsed.get("stats") or []
        for item in items:
            name = item.get("name")
            value = item.get("value")
            if name is not None and value is not None:
                stats[str(name)] = int(value)
        if stats:
            return stats

    for name, value in re.findall(r'name:\s*"([^"]+)".*?value:\s*([0-9]+)', text, re.S):
        stats[name] = int(value)
    return stats


def query_runtime_stats(*, timeout: float = STATS_QUERY_TIMEOUT) -> dict[str, int]:
    result = run(
        [
            str(paths().xray_bin),
            "api",
            "statsquery",
            f"--server={STATS_SERVER}",
            "-pattern",
            "user>>>",
        ],
        timeout=timeout,
    )
    if result.returncode != 0:
        raise ExternalCommandError(
            (result.stderr or result.stdout or "xray stats API is unavailable").strip(),
            command=result.args,
            returncode=result.returncode,
        )
    return parse_stats_output(result.stdout)
