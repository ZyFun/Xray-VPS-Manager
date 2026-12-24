#!/usr/bin/env python3
"""Разбор аргументов, вопросы и вывод сценариев каскада."""

import sys
import traceback

from xray_vps_manager.core.errors import ManagerError, ValidationError
from xray_vps_manager.core.terminal import print_table
from xray_vps_manager.routing import cascade, route_test
from xray_vps_manager.runner import command_entry, error_exit
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import client_routes


def report_error(message):
    print(message, file=sys.stderr)


def outbound_address(outbound):
    vnext = outbound.get("settings", {}).get("vnext", [])
    if not vnext:
        return "-"
    address = vnext[0].get("address", "")
    port = vnext[0].get("port", "")
    return f"{address}:{port}" if address and port else address or "-"


def cascade_rows(config):
    active = cascade_config.effective_cascade_tag(config)
    rows = []
    for index, (outbound, country) in enumerate(cascade.cascade_entries(config), start=1):
        tag = outbound.get("tag", "")
        rows.append([index, cascade_config.cascade_name_from_tag(tag), country, tag,
                     "active" if tag == active else "-", outbound_address(outbound)])
    return rows


def print_cascade_table(config):
    print_table(
        ["#", "Name", "Country", "Tag", "Route", "Address"],
        cascade_rows(config),
        empty_message="Cascade outbounds are not configured.",
    )
    print(f"Current catch-all route: {cascade.current_route_label(config)}")


def normalize_name(value):
    try:
        return cascade_config.normalize_cascade_name(value)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


def choose_cascade_tag(config, prompt="Cascade", allow_empty=False):
    outbounds = cascade_config.cascade_outbounds(config)
    if not outbounds:
        raise ValidationError("Cascade outbounds are not configured. Add a cascade first.")
    while True:
        print_cascade_table(config)
        default = "1" if len(outbounds) == 1 and not allow_empty else ""
        suffix = f" [{default}]" if default else ""
        choice = input(f"{prompt}{suffix}: ").strip()
        if not choice and default:
            choice = default
        if not choice and allow_empty:
            return ""
        if choice.isdigit():
            index = int(choice, 10)
            if 1 <= index <= len(outbounds):
                return str(outbounds[index - 1].get("tag"))
        try:
            tag = cascade_config.cascade_tag(choice)
        except ValueError:
            tag = choice
        if cascade_config.cascade_outbound(config, tag):
            return tag
        print("Unknown cascade. Choose a number, name, or tag from the table.")


def ask_cascade_name(default=cascade_config.DEFAULT_CASCADE_NAME):
    while True:
        value = input(f"Cascade name [{default}]: ").strip() or default
        try:
            return cascade_config.normalize_cascade_name(value)
        except ValueError as exc:
            print(f"ERROR: {exc}")


def read_cascade_name(args):
    if args:
        return normalize_name(args[0])
    if sys.stdin.isatty():
        print("Cascade name is used in the outbound tag: cascade-{name}.")
        print("Allowed chars: a-z, 0-9, dash, underscore.")
        return ask_cascade_name()
    return cascade_config.DEFAULT_CASCADE_NAME


def parse_add_args(args):
    country = ""
    rest = []
    index = 0
    while index < len(args):
        item = args[index]
        if item == "--country":
            if index + 1 >= len(args):
                raise ValidationError("--country requires value.")
            country = args[index + 1]
            index += 2
            continue
        rest.append(item)
        index += 1
    return read_cascade_name(rest), country


def ask_cascade_country(name):
    value = input(f"Cascade country [{name}]: ").strip()
    try:
        return client_routes.normalize_country(value)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


def read_cascade_country(initial="", *, name=cascade_config.DEFAULT_CASCADE_NAME):
    if initial:
        try:
            return client_routes.normalize_country(initial)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
    if not sys.stdin.isatty():
        return ""
    return ask_cascade_country(name)


def read_vless_link():
    if sys.stdin.isatty():
        print("Paste upstream VLESS link and press Enter:")
    uri = sys.stdin.readline().strip()
    if not uri:
        raise ValidationError("Empty link.")
    return uri


def cmd_status():
    print_cascade_table(cascade.load_config())


def cmd_add(args):
    name, initial_country = parse_add_args(args)
    country = read_cascade_country(initial_country, name=name)
    tag = cascade_config.cascade_tag(name)
    result = cascade.add(name, country, read_vless_link(), warn=report_error)
    print(f"Cascade configured: {name} ({tag})")
    print(f"Country: {country or 'not specified'}")
    print(f"Upstream: {result.upstream}")
    print(f"Backup: {result.backup}")
    if result.active:
        print(f"Active cascade: {name} ({tag})")
        print(f"All non-private outbound traffic now goes through tag: {tag}")
    else:
        print(f"Current catch-all route: {result.route}")
        print(f"New cascade was not activated. To switch: xray-set-cascade use {name}")
    print("To disable cascade routing: xray-set-cascade --disable")


def cmd_use(args):
    config = cascade.load_config()
    tag = cascade.tag_for_input(args[0]) if args else choose_cascade_tag(config, "Active cascade")
    result = cascade.use(tag, warn=report_error)
    if result.route == tag:
        print(f"Active cascade: {cascade_config.cascade_name_from_tag(tag)} ({tag})")
    else:
        print(f"Cascade rule configured for {tag}. Current catch-all route: {result.route}")
    print(f"Backup: {result.backup}")


def cmd_country(args, choose=False):
    if choose:
        tag = choose_cascade_tag(cascade.load_config(), "Cascade country")
        value = ask_cascade_country(cascade_config.cascade_name_from_tag(tag))
    else:
        if len(args) < 2:
            raise ValidationError("Usage: xray-set-cascade country NAME_OR_TAG COUNTRY")
        tag, value = args[0], " ".join(args[1:])
    tag, country = cascade.set_country(tag, value)
    print(f"Cascade: {cascade_config.cascade_name_from_tag(tag)} ({tag})")
    print(f"Country: {country or 'not specified'}")


def confirm_remove(tag):
    answer = input(f"Remove cascade {cascade_config.cascade_name_from_tag(tag)} ({tag})? [y/N]: ").strip().lower()
    return answer in ("y", "yes", "д", "да")


def cmd_remove(args):
    config = cascade.load_config()
    tag = cascade.tag_for_input(args[0]) if args else choose_cascade_tag(config, "Remove cascade")
    if sys.stdin.isatty() and not confirm_remove(tag):
        print("Remove cancelled.")
        return
    result = cascade.remove(tag, warn=report_error)
    print(f"Cascade removed: {cascade_config.cascade_name_from_tag(tag)} ({tag})")
    print(f"Current catch-all route: {result.route}")
    print(f"Backup: {result.backup}")


def cmd_disable():
    result = cascade.disable(warn=report_error)
    print("Cascade routing disabled. Configured cascade outbounds were kept.")
    print(f"Current catch-all route: {result.route}")
    print(f"Backup: {result.backup}")


def cmd_test(args, choose=False):
    config = cascade.load_config()
    if choose:
        tag = choose_cascade_tag(config, "Test cascade")
    elif args:
        tag = cascade.tag_for_input(args[0])
    else:
        tag = None
    try:
        cascade.test(tag, progress=print, report_error=report_error)
    except route_test.ProbeFailed as error:
        raise SystemExit(error.exit_code) from None


def run_menu_action(action, *args, **kwargs):
    try:
        try:
            cascade.check_config_exists()
            action(*args, **kwargs)
        except ManagerError as error:
            error_exit(error)
    except SystemExit:
        # Меню игнорировало числовой код внешней команды после печати ошибки.
        pass
    except Exception:
        # EOF в вопросе и другие необработанные ошибки завершали только дочернюю команду.
        traceback.print_exc()


def print_usage():
    print(
        """Usage:
  xray-set-cascade                 Add/replace cascade interactively
  xray-set-cascade add [NAME]      Add/replace named cascade; first cascade becomes active
  xray-set-cascade list            Show configured cascades
  xray-set-cascade use [NAME]      Select active cascade
  xray-set-cascade country NAME COUNTRY
  xray-set-cascade test [NAME]     Test active or named cascade
  xray-set-cascade test-select     Select cascade from table and test it
  xray-set-cascade remove [NAME]   Remove named cascade
  xray-set-cascade --disable       Disable cascade routing, keep outbounds
"""
    )


@command_entry('cascade')
def main():
    cascade.check_config_exists()

    args = sys.argv[1:]
    try:
        if not args:
            cmd_add([])
            return

        command = args[0]
        rest = args[1:]
        if command in ("-h", "--help", "help"):
            print_usage()
        elif command in ("list", "status", "--list", "--status"):
            cmd_status()
        elif command in ("add", "set", "replace"):
            cmd_add(rest)
        elif command == "--country":
            cmd_add(args)
        elif command in ("use", "switch", "select"):
            cmd_use(rest)
        elif command in ("country", "set-country"):
            cmd_country(rest)
        elif command in ("remove", "delete", "rm"):
            cmd_remove(rest)
        elif command in ("--disable", "--direct", "disable", "direct"):
            cmd_disable()
        elif command in ("--test", "test"):
            cmd_test(rest)
        elif command in ("test-select", "select-test"):
            cmd_test([], choose=True)
        else:
            print_usage()
            raise SystemExit(1)
    except ManagerError as exc:
        error_exit(exc)


if __name__ == "__main__":
    main()
