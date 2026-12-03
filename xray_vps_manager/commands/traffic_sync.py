#!/usr/bin/env python3
"""CLI-адаптер синхронизации трафика."""

import sys

from xray_vps_manager.runner import command_entry
from xray_vps_manager.traffic.sync import run


def usage():
    print("Usage: xray-traffic-sync [--quiet] [--exec-stop]")


@command_entry("traffic-sync")
def main():
    progress = (lambda message: None) if "--quiet" in sys.argv else print
    sys.exit(0 if run(progress, exec_stop="--exec-stop" in sys.argv) else 1)


if __name__ == "__main__":
    main()
