#!/usr/bin/env python3
"""CLI-адаптер синхронизации трафика."""

import sys

from xray_vps_manager.runner import command_entry
from xray_vps_manager.traffic.sync import run


def usage():
    print("Usage: xray-traffic-sync [--quiet] [--exec-stop | --archive-catch-up]")


@command_entry("traffic-sync")
def main():
    progress = (lambda message: None) if "--quiet" in sys.argv else print
    synced = run(progress, exec_stop="--exec-stop" in sys.argv, archive_catch_up="--archive-catch-up" in sys.argv)
    sys.exit(0 if synced else 1)


if __name__ == "__main__":
    main()
