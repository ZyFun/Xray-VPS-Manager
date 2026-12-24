#!/usr/bin/env python3
"""Разбор аргументов, вопросы и вывод сценариев GeoIP bypass."""

import sys
from functools import cache, partial

from xray_vps_manager.activity import parser as activity_parser
from xray_vps_manager.commands.presenters import (
    bypass_errors, print_added_bypass, print_bypass_conflict, print_bypass_details, print_bypass_table,
    print_geoip_region_table,
)
from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.routing import bypass, route_test
from xray_vps_manager.runner import command_entry
from xray_vps_manager.xray import bypass as bypass_config

GEOIP_REGION_PRESETS = {
    "RU": "Россия", "US": "США", "CN": "Китай", "KZ": "Казахстан",
    "BY": "Беларусь", "UA": "Украина", "TR": "Турция", "DE": "Германия",
    "NL": "Нидерланды", "FI": "Финляндия", "EE": "Эстония", "GB": "Великобритания",
}


def report_error(message: str) -> None:
    print(message, file=sys.stderr)


def search_geoip_region(geoip_codes) -> str:
    while True:
        query = input("Region filter or GeoIP code, e.g. Россия, RU or U (Enter - cancel): ").strip()
        if not query:
            return ""
        rows = {code: label for code, label in GEOIP_REGION_PRESETS.items()
                if query.upper() in code or query.lower() in label.lower()}
        for code in geoip_codes():
            if query.upper() in code:
                rows.setdefault(code, "geoip.dat")
        displayed = list(rows.items())[:30]
        if displayed:
            print_geoip_region_table(displayed)
            while True:
                choice = input("GeoIP region: ").strip()
                if choice in ("", "0"):
                    return ""
                if choice.isdigit() and 1 <= int(choice, 10) <= len(displayed):
                    return displayed[int(choice, 10) - 1][0]
                print("Unknown region. Choose a number from the list or 0 to cancel.")
        print("No GeoIP regions found for this filter.")


def choose_geoip_region() -> str:
    presets = list(GEOIP_REGION_PRESETS.items())
    geoip_codes = cache(activity_parser.read_geoip_codes)
    while True:
        print("Choose GeoIP region for this bypass route.")
        print_geoip_region_table(presets, search=True)
        choice = input("GeoIP region: ").strip().lower()
        if choice in ("", "0"):
            return ""
        if choice in ("s", "search", "поиск"):
            if code := search_geoip_region(geoip_codes):
                return code
            continue
        if choice.isdigit() and 1 <= int(choice, 10) <= len(presets):
            return presets[int(choice, 10) - 1][0]
        print("Unknown region. Choose a number, S for search, or 0 to cancel.")


def read_region(argument, missing_tag=""):
    if missing_tag:
        print(f"GeoIP bypass metadata is missing for {missing_tag}; choose region to repair it.")
    if not argument and not sys.stdin.isatty():
        raise ValidationError("--region CODE is required in non-interactive mode.")
    code = argument or choose_geoip_region()
    if not code:
        raise ValidationError("GeoIP region is required.")
    code = bypass_config.normalize_region_code(code)
    return code, GEOIP_REGION_PRESETS.get(code, "geoip.dat")


def read_test_target(argument, default):
    if not argument and sys.stdin.isatty():
        suffix = f" [{default}]" if default else " (Enter - skip)"
        argument = input(f"Expected bypass test target, domain/IP/URL{suffix}: ").strip()
    if not argument:
        return default
    if bypass.is_clear_test_target(argument):
        return ""
    try:
        return bypass.normalize_test_target(argument)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


def read_vless_link() -> str:
    if sys.stdin.isatty():
        print("Paste bypass VLESS link and press Enter:")
    uri = sys.stdin.readline().strip()
    if not uri:
        raise ValidationError("Empty link.")
    return uri


def select_tag(args, prompt, config, routes):
    if args:
        return bypass.tag_for_input(args[0])
    tags = bypass.route_tags(config, routes)
    if not tags:
        raise ValidationError("GeoIP bypass routes are not configured. Add a bypass first.")
    while True:
        print_bypass_table(config, routes)
        default = "1" if len(tags) == 1 else ""
        suffix = f" [{default}]" if default else ""
        choice = input(f"{prompt}{suffix}: ").strip() or default
        if choice.isdigit() and 1 <= int(choice, 10) <= len(tags):
            return tags[int(choice, 10) - 1]
        try:
            tag = bypass_config.bypass_tag(choice)
        except ValueError:
            tag = choice
        if tag in tags:
            return tag
        print("Unknown bypass. Choose a number, name, or tag from the table.")


def parse_options(args):
    options = {"--region": "", "--test-target": ""}
    replace = False
    rest = []
    items = iter(args)
    for item in items:
        if item == "--replace":
            replace = True
        elif item in ("--region", "--test-target", "--target"):
            value = next(items, None)
            if value is None:
                raise ValidationError(f"{item} requires value.")
            options["--test-target" if item == "--target" else item] = value
        else:
            rest.append(item)
    return rest, options["--region"], options["--test-target"], replace


def confirm_replace(conflict, region):
    if not sys.stdin.isatty():
        return False
    print(f"GeoIP region {region} is already enabled on {conflict.get('tag')}.")
    answer = input("Replace the active bypass route for this region? [y/N]: ")
    return answer.strip().lower() in ("y", "yes", "д", "да")


def confirm_remove(tag):
    if not sys.stdin.isatty():
        return True
    answer = input(f"Remove GeoIP bypass {tag}? [y/N]: ")
    return answer.strip().lower() in ("y", "yes", "д", "да")


def finish(change, event, *, show_backup=True):
    if show_backup:
        print(f"Backup: {change.backup}")
    bypass.notify_config_event(event, change.record, warn=report_error)


def cmd_status():
    print_bypass_table(*bypass.status())


def cmd_add(args):
    rest, region, target, replace = parse_options(args)
    if not rest and not sys.stdin.isatty():
        raise ValidationError("Usage: xray-set-bypass add NAME --region CODE")
    name = bypass.normalize_name(rest[0] if rest else input("Bypass name: ").strip())
    tag = bypass_config.bypass_tag(name)
    if not sys.stdin.isatty() and not region:
        raise ValidationError("--region CODE is required in non-interactive mode.")
    change = bypass.add(name, tag, read_vless_link(), partial(read_region, region), partial(read_test_target, target),
                        confirm_replace, replace=replace)
    print_added_bypass(change)
    finish(change, "enabled")


def cmd_enable(args):
    rest, region, target, replace = parse_options(args)

    def read_target(default, created):
        return read_test_target(target, default) if target or created else None

    change = bypass.enable(partial(select_tag, rest, "Enable bypass"), partial(read_region, region), read_target,
                           confirm_replace, replace=replace)
    print(f"GeoIP bypass enabled: {change.record['tag']}")
    print_bypass_details(change.record)
    print_bypass_conflict(change)
    finish(change, "enabled")


def cmd_region(args):
    rest, region, target, replace = parse_options(args)
    if not rest and not sys.stdin.isatty():
        raise ValidationError("Usage: xray-set-bypass region NAME [CODE] [--replace]")
    region = rest[1] if len(rest) >= 2 else region
    change = bypass.set_region(
        partial(select_tag, rest, "Bypass"), partial(read_region, region),
        partial(read_test_target, target) if target else None, confirm_replace, replace=replace,
    )
    print(f"GeoIP bypass region updated: {change.record['tag']}")
    print_bypass_details(change.record)
    finish(change, "region-changed", show_backup=bool(change.backup))


def cmd_target(args):
    rest, region, target, _ = parse_options(args)
    if not sys.stdin.isatty() and (not rest or len(rest) < 2 and not target):
        raise ValidationError("Usage: xray-set-bypass target NAME TARGET")
    target = rest[1] if len(rest) >= 2 else target
    record = bypass.set_target(
        partial(select_tag, rest, "Bypass"), partial(read_region, region), partial(read_test_target, target),
        read_repair_target=partial(read_test_target, "", ""),
    )
    print(f"GeoIP bypass test target updated: {record['tag']}")
    print(f"Test target: {bypass.record_test_target(record) or '-'}")


def cmd_disable(args):
    change = bypass.disable(partial(select_tag, args, "Disable bypass"))
    print(f"GeoIP bypass disabled: {change.record['tag']}")
    finish(change, "disabled")


def cmd_remove(args):
    change = bypass.remove(partial(select_tag, args, "Remove bypass"), confirm_remove)
    if change is None:
        print("Remove cancelled.")
        return
    print(f"GeoIP bypass removed: {change.record['tag']}")
    finish(change, "removed")


def cmd_test(args):
    rest, _, target, _ = parse_options(args)

    def read_target(default):
        if target or not default and sys.stdin.isatty():
            return read_test_target(target, default)
        return None

    try:
        bypass.test(partial(select_tag, rest, "Test bypass"), read_target, progress=print, report_error=report_error)
    except route_test.ProbeFailed as error:
        raise SystemExit(error.exit_code) from None


def print_usage():
    print(
        """Usage:
  xray-set-bypass list
  xray-set-bypass add NAME --region CODE [--test-target TARGET] [--replace]
  xray-set-bypass enable NAME [--test-target TARGET] [--replace]
  xray-set-bypass region NAME CODE [--test-target TARGET] [--replace]
  xray-set-bypass target NAME TARGET
  xray-set-bypass disable NAME
  xray-set-bypass test NAME [--test-target TARGET]
  xray-set-bypass remove NAME
  xray-set-bypass status

If --region is omitted in an interactive add/region command, a numbered GeoIP list with search is shown.
TARGET can be a domain, IP address, or http/https URL. Use "-" to clear the stored test target.
"""
    )


@command_entry('bypass')
@bypass_errors()
def main():
    bypass.check_config_exists()
    args = sys.argv[1:]
    command = args[0] if args else "add"
    handlers = {
        cmd_add: ("add", "set", "replace"),
        cmd_enable: ("enable",),
        cmd_region: ("region", "set-region"),
        cmd_target: ("target", "set-target", "test-target"),
        cmd_disable: ("disable",),
        cmd_remove: ("remove", "delete", "rm"),
        cmd_test: ("test", "--test"),
    }
    if command in ("list", "status", "--list", "--status"):
        return cmd_status()
    if command in ("--region", "--test-target", "--target", "--replace"):
        return cmd_add(args)
    for action, aliases in handlers.items():
        if command in aliases:
            return action(args[1:])
    print_usage()
    raise SystemExit(1)


if __name__ == "__main__":
    main()
