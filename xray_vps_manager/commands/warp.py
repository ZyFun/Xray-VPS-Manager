#!/usr/bin/env python3
"""Адаптер xray-warp и представление результатов для меню."""

import sys
import traceback
from contextlib import contextmanager
from subprocess import CalledProcessError

from xray_vps_manager.core.errors import ManagerError, NotFoundError, ValidationError
from xray_vps_manager.core.terminal import green
from xray_vps_manager.routing import warp
from xray_vps_manager.routing.route_test import ProbeFailed
from xray_vps_manager.runner import command_entry, error_exit, fail


def confirm_hosts_pin(path, line):
    print(f"{path} will get this line (a backup is made first):")
    print(f"  {line}")
    try:
        answer = input(f"Pin {warp.API_HOST} in {path}? [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def _interactive_pin():
    return confirm_hosts_pin if sys.stdin.isatty() else None


def print_status():
    result = warp.status()
    if result.profile_error is not None:
        report_error(result.profile_error.message)
    rows = [
        ("wgcf", result.binary or "not installed"),
        ("account", result.account or "not created"),
        ("profile", result.profile or "not created"),
        ("profile endpoint", result.profile_endpoint or "-"),
        ("config endpoint", result.config_endpoint or "-"),
        ("outbound", "configured" if result.configured else "not configured"),
        ("route", "enabled" if result.enabled else f"disabled (catch-all: {result.route_label})"),
    ]
    width = max(len(key) for key, _ in rows)
    for key, value in rows:
        print(f"{key.ljust(width)} : {value}")
    if result.stale_client_rules:
        print(
            f"WARN: WARP включён, но в config.json остались клиентские правила client-route-* ({result.stale_client_rules}): "
            "трафик этих клиентов идёт мимо warp-out. Сними их командой xray-client sync-routes."
        )


def cmd_create(force=False, pin_hosts=None):
    endpoint, applied = warp.create(force=force, pin_hosts=pin_hosts, confirm_pin=_interactive_pin(), progress=print)
    print("WARP outbound configured but not enabled.")
    print(f"WARP endpoint: {endpoint}")
    print(f"Backup: {applied.backup}")


def cmd_enable(pin_hosts=None):
    endpoint, applied = warp.enable(pin_hosts=pin_hosts, confirm_pin=_interactive_pin(), progress=print)
    print("WARP is enabled for Xray outbound traffic.")
    print("All managed catch-all tcp/udp traffic now goes through tag: warp-out")
    print(f"WARP endpoint: {endpoint}")
    print(f"Backup: {applied.backup}")


def cmd_disable():
    report_warp_disabled(*warp.disable(progress=print))


def cmd_remove():
    warp.remove(progress=print)


def cmd_verify_disabled():
    report_warp_disabled(*warp.verify_disabled(progress=print))


def report_warp_disabled(ok, detail, warp_active):
    print("Probe scope: configured routing in temporary Xray; live xray.service traffic was not checked.")
    if not ok:
        fail(f"Could not verify the configured route in temporary Xray: {detail}")
    if warp_active:
        fail(f"Configured route in temporary Xray still uses WARP: {detail}")
    message = f"OK configured route in temporary Xray does not use WARP -> {detail}"
    print(green(message) if sys.stdout.isatty() else message)


def report_error(message):
    print(f"ERROR: {message}", file=sys.stderr)


def cmd_test():
    warp.test(progress=print, report_failure=report_error)


def present_command_failure(exc):
    stdout = (exc.stdout or "").strip()
    stderr = (exc.stderr or "").strip()
    if stdout:
        print(stdout)
    if stderr:
        print(stderr, file=sys.stderr)
    return ManagerError(f"Command failed: {' '.join(str(item) for item in exc.cmd)}")


@contextmanager
def _command_errors():
    try:
        yield
    except CalledProcessError as exc:
        error_exit(present_command_failure(exc))
    except ProbeFailed as exc:
        raise SystemExit(exc.exit_code) from None
    except (NotFoundError, ValidationError) as exc:
        # Эти ожидаемые ошибки прежний адаптер выводил без traceback, даже в режиме отладки.
        fail(exc.message)


def run_menu_action(action, **kwargs):
    try:
        with _command_errors():
            action(**kwargs)
    except ManagerError as exc:
        try:
            error_exit(exc)
        except SystemExit as exit_status:
            if exit_status.code == 130:
                raise KeyboardInterrupt from exc
    except SystemExit:
        pass  # Ошибка команды завершает действие, сохраняя меню.
    except Exception:
        traceback.print_exc()


def usage():
    print(
        """Usage:
  xray-warp status
  xray-warp create [--force] [--pin-hosts|--no-pin-hosts]
  xray-warp enable [--pin-hosts|--no-pin-hosts]
  xray-warp disable
  xray-warp verify-disabled
  xray-warp remove
  xray-warp test
"""
    )


PIN_HOSTS_FLAGS = ("--pin-hosts", "--no-pin-hosts")


def parse_flags(args, allowed):
    """Set of flags from ``args``; None on an unknown, repeated or conflicting flag."""
    flags = set()
    for arg in args:
        if arg not in allowed or arg in flags:
            return None
        flags.add(arg)
    if set(PIN_HOSTS_FLAGS) <= flags:
        return None
    return flags


def pin_hosts_choice(flags):
    if "--pin-hosts" in flags:
        return True
    if "--no-pin-hosts" in flags:
        return False
    return None


@command_entry('warp')
def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "status"
    with _command_errors():
        if command == "status":
            print_status()
        elif command in ("create", "enable"):
            allowed = ("--force", *PIN_HOSTS_FLAGS) if command == "create" else PIN_HOSTS_FLAGS
            flags = parse_flags(sys.argv[2:], allowed)
            if flags is None:
                usage()
                sys.exit(1)
            if command == "create":
                cmd_create(force="--force" in flags, pin_hosts=pin_hosts_choice(flags))
            else:
                cmd_enable(pin_hosts=pin_hosts_choice(flags))
        elif command == "disable" and len(sys.argv) == 2:
            cmd_disable()
        elif command == "verify-disabled" and len(sys.argv) == 2:
            cmd_verify_disabled()
        elif command == "remove" and len(sys.argv) == 2:
            cmd_remove()
        elif command == "test" and len(sys.argv) == 2:
            cmd_test()
        else:
            usage()
            sys.exit(1)


if __name__ == "__main__":
    main()
