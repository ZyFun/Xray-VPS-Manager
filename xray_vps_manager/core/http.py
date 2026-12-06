"""Общий HTTP-транспорт и проверка TLS; ошибки обрабатывает вызывающий сценарий."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import json
import socket
import ssl
import urllib.request

_opener = ContextVar('http_opener', default=None)


@contextmanager
def fake(opener):
    """Обратимая подмена транспорта, включая вложенные Sandbox."""
    token = _opener.set(opener)
    try:
        yield
    finally:
        _opener.reset(token)


def open_url(url: str, timeout: float, *, user_agent: str = 'xray-vps-manager'):
    request = urllib.request.Request(url, headers={'User-Agent': user_agent})
    opener = _opener.get() or urllib.request.urlopen
    return opener(request, timeout=timeout)


def http_json(url: str, timeout: float = 20, *, user_agent: str = 'xray-vps-manager'):
    with open_url(url, timeout, user_agent=user_agent) as response:
        return json.loads(response.read().decode('utf-8'))


def tls_handshake_ok(host: str, server_name: str, timeout: float = 6) -> bool:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=server_name):
                return True
    except OSError:
        return False
