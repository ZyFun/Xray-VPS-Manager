"""VIREI-158: изолированные пробы без рестартов; постоянное изменение применяет Xray."""

from tests.support.route_probe import script_probe, script_xray_state, access_log
import base64
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import socket
import subprocess
from subprocess import TimeoutExpired
import sys
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.test_apply_characterization import running_xray
from tests.test_default_outbound import legacy_config, VLESS_LINK
from xray_vps_manager.routing import warp
from xray_vps_manager.core import paths, systemd
from xray_vps_manager.core.errors import Cancelled
from xray_vps_manager.xray.cascade import current_catchall_tag
from xray_vps_manager.xray.warp import endpoint_probe_config

PROFILE_ENDPOINT = "profile.example:2408"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
STOPPED_QUERY = ("systemctl", "show", "--property=" + systemd.XRAY_STOPPED_PROPERTIES, "--all", "xray")


def curl(port, url, *, bypass=False):
    tls = ("-k",) if bypass else ()
    return ("curl", "-4", "--proxy", f"socks5h://127.0.0.1:{port}", "--noproxy", "",
            "--connect-timeout", "8", "--max-time", "20", *tls, "-sS", url)


def interrupt_profile_replacement(root, phase):
    location = paths.Paths.under(Path(root))
    replace = os.replace

    def generate(directory, _progress):
        for path in (location.wgcf_account, location.wgcf_profile):
            new = directory / path.name
            new.write_bytes(b"replacement")
            new.chmod(0o640)
        return directory / location.wgcf_profile.name

    def interrupt(source, destination):
        replace(source, destination)
        if phase == "publish" and destination == location.wgcf_account:
            os._exit(86)
        if phase == "rollback" and destination == location.wgcf_profile:
            if Path(source).name == destination.name:
                raise KeyboardInterrupt
            os._exit(86)

    with (
        paths.use(location),
        mock.patch.object(warp, "_generate_warp_profile", generate),
        mock.patch.object(warp, "_warp_permissions", lambda path, mode: path.chmod(mode)),
        mock.patch.object(os, "replace", interrupt),
        warp._profile_for_create(True, lambda _message: None) as (_, publish),
    ):
        publish(location.config.read_bytes())


class WarpProfileRecoveryTests(unittest.TestCase):
    def test_private_recovery_set_survives_process_exit_between_replacements(self):
        project = Path(__file__).resolve().parents[1]
        worker = ("import sys; sys.path.insert(0, sys.argv[1]); "
                  "from tests.test_routing_apply_characterization import interrupt_profile_replacement; "
                  "interrupt_profile_replacement(*sys.argv[2:])")
        for phase, exists, account, profile in (
            ("publish", True, True, True), ("publish", True, False, True), ("publish", True, True, False),
            ("publish", True, False, False), ("publish", False, False, False), ("rollback", True, True, True),
        ):
            with self.subTest(phase=phase, exists=exists, account=account, profile=profile), TemporaryDirectory() as root:
                location = paths.Paths.under(Path(root))
                location.config_dir.mkdir(parents=True)
                location.config.write_bytes(b"original config")
                if exists:
                    location.warp_dir.mkdir(mode=0o750)
                files = (location.wgcf_account, location.wgcf_profile)
                expected = {}
                for path, present, mode in zip(files, (account, profile), (0o440, 0o600), strict=True):
                    if present:
                        path.write_bytes(path.name.encode())
                        path.chmod(mode)
                        expected[path] = path.stat()

                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", worker, str(project), root, phase],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 86, result.stderr)
                parent = location.warp_dir if exists else location.config_dir
                recovery, = parent.glob(".wgcf-*")
                manifest = recovery / "originals.json"
                self.assertEqual(recovery.stat().st_mode & 0o777, 0o700)
                self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(manifest.read_bytes()), {
                    "directoryExisted": exists,
                    "files": {path.name: path.name + ".original" if path in expected else None for path in files},
                })
                for path in files:
                    saved = recovery / (path.name + ".original")
                    if path in expected:
                        old = expected[path]
                        current = saved.stat()
                        self.assertEqual((current.st_ino, current.st_mode, current.st_uid, current.st_gid),
                                         (old.st_ino, old.st_mode, old.st_uid, old.st_gid))
                        self.assertEqual(saved.read_bytes(), path.name.encode())
                    else:
                        self.assertFalse(saved.exists())
                self.assertEqual(location.config.read_bytes(), b"original config")
                self.assertEqual(location.wgcf_account.read_bytes(), b"replacement")
                self.assertEqual(location.wgcf_profile.exists(), profile)
                if profile:
                    self.assertEqual(location.wgcf_profile.read_bytes(), location.wgcf_profile.name.encode())
                messages = []
                with paths.use(location), mock.patch.object(warp, "_generate_warp_profile", side_effect=Cancelled("stop")):
                    with self.assertRaises(Cancelled), warp._profile_for_create(True, messages.append):
                        self.fail("generation was cancelled")
                self.assertTrue(any(str(manifest) in message for message in messages))
                self.assertEqual(location.wgcf_account.read_bytes(), b"replacement")


class RoutingApplyTests(unittest.TestCase):
    def setUp(self):
        self.box = self.enterContext(Sandbox())
        script_probe(self.box)
        self.path = self.box.paths.config
        self.restarts = []
        processes = self.box.processes
        ok = processes.ok()

        def record_restart(*args, **kwargs):
            self.restarts.append(self.path.read_bytes())
            return ok

        test_args = ("run", "-test", "-config", str(self.path))
        processes.script({
            ("/usr/local/bin/xray", *test_args): ok,
            (str(self.box.paths.xray_bin), *test_args): ok,
            (str(self.box.paths.xray_bin), "run", "-test", "-format", "json", "-config", str(self.path.with_suffix(".tmp.json"))): ok,
            "systemctl stop xray": ok,
            "systemctl reset-failed xray": ok,
            "systemctl restart xray": record_restart,
            curl(10809, TRACE): processes.ok("warp=on"),
            curl(10819, TRACE): processes.ok("warp=off"),
        })
        for url in ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com"):
            processes.script({curl(10808, url): processes.ok("192.0.2.1"),
                              curl(10809, url): processes.ok("192.0.2.1"),
                              curl(10809, url, bypass=True): processes.ok("192.0.2.1")})
        self.enterContext(running_xray(self.box))
        self.enterContext(mock.patch("socket.getaddrinfo", return_value=[]))
        self.port_in_use = self.enterContext(mock.patch("xray_vps_manager.core.process.tcp_port_in_use", return_value=False))
        profile = self.path.parent / "warp" / "wgcf-profile.conf"
        profile.parent.mkdir()
        private = base64.b64encode(bytes(range(32))).decode("ascii")
        public = base64.b64encode(bytes(range(32, 64))).decode("ascii")
        profile.write_text(f"[Interface]\nPrivateKey={private}\nAddress=192.0.2.1/32\n"
                           f"[Peer]\nPublicKey={public}\nEndpoint={PROFILE_ENDPOINT}\n")

    def cli(self, *argv, stdin=""):
        result = self.box.run_cli(*argv, stdin=stdin)
        self.assertEqual(result.exit_code, 0, result.stderr)
        return result.stdout

    def assert_probe(self, snapshot, tag, port, target=None):
        config = json.loads(snapshot)
        inbounds = [(item["protocol"], item["listen"], item["port"])
                    for item in config["inbounds"] if item.get("tag") == tag]
        self.assertEqual(inbounds, [("socks", "127.0.0.1", port)])
        targets = [rule.get("outboundTag") for rule in config["routing"]["rules"]
                   if tag in rule.get("inboundTag", [])]
        self.assertEqual(targets, [target] if target else [])

    def backups(self):
        return {path.name: path.read_bytes() for path in self.path.parent.glob("config.json.bak.*")}

    def assert_clean_config(self, data):
        self.assertNotIn(b"warp-test-", data)
        self.assertNotIn(b"warp-verify-disabled-socks", data)

    def test_menu_warp_enable_and_verify_share_the_cli_scenarios(self):
        processes = self.box.processes
        def activate_after_restart(*args, **kwargs):
            script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
            self.restarts.append(self.path.read_bytes())
            return processes.ok()
        processes.script({
            "/usr/local/bin/xray version": processes.ok("Xray 26.1.1\n"),
            ('systemctl', 'restart', 'xray'): activate_after_restart,
            curl(10819, TRACE): [processes.ok(state) for state in ("warp=off", "warp=off")],
        })
        result = self.box.run_menu(("3", "2", "3", "n", "4", "8", "y", "5", "8", "y", "1", "0", "0", "0"))

        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertIn("Действие отменено.", result.stdout)
        self.assertIn("WARP is enabled for Xray outbound traffic.", result.stdout)
        self.assertIn("config endpoint", result.stdout)
        self.assertIn("OK configured route in temporary Xray does not use WARP", result.stdout)
        self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
        self.assertEqual(len(self.restarts), 2)
        self.assertEqual(current_catchall_tag(json.loads(self.restarts[0])), "warp-out")
        self.assertEqual(current_catchall_tag(self.box.config()), "")
        self.assertEqual(self.restarts[-1], self.path.read_bytes())
        self.assertFalse(any(argv[0] == "xray-warp" for argv in self.box.processes.calls))

    def test_wgcf_registration_retries_keep_argv_input_and_failure_output(self):
        location = self.box.paths
        location.wgcf_bin.parent.mkdir(parents=True, exist_ok=True)
        location.wgcf_bin.touch(mode=0o755)
        process = self.box.processes
        binary = str(location.wgcf_bin)
        process.script({
            (binary, "register", "--accept-tos"): process.result(2, stderr="unsupported flag"),
            (binary, "register"): [process.result(1, stderr="consent needed"),
                                   process.result(7, stdout="registration output", stderr="registration failed")],
        })
        original = self.path.read_bytes()
        with mock.patch("ssl.SSLContext.wrap_socket"):
            result = self.box.run_cli("warp", "create", "--no-pin-hosts")

        check, *registration = process.requests
        self.assertEqual(check[0], STOPPED_QUERY)
        requests = [(argv[1:], kwargs.get("input"), kwargs["timeout"], kwargs["cwd"])
                    for argv, kwargs in registration]
        cwd = str(location.warp_dir)
        self.assertEqual(requests, [
            (("register", "--accept-tos"), None, 120, cwd),
            (("register",), None, 120, cwd),
            (("register",), "yes\n", 120, cwd),
        ])
        self.assertEqual(result.exit_code, 1)
        self.assertIn("registration output\n", result.stdout)
        self.assertEqual(result.stderr, f"registration failed\nERROR: Command failed: {binary} register\n")
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(self.restarts, [])

    def warp_file_snapshot(self):
        def snapshot(path):
            if not path.exists():
                return None
            info = path.stat()
            return path.read_bytes(), info.st_mode, info.st_uid, info.st_gid, info.st_ino

        return tuple(snapshot(path) for path in (self.box.paths.wgcf_account, self.box.paths.wgcf_profile))

    def script_force_registration(self, *, after_generate=None):
        location = self.box.paths
        processes = self.box.processes
        location.wgcf_bin.parent.mkdir(parents=True, exist_ok=True)
        location.wgcf_bin.touch(mode=0o755)
        new_profile = location.wgcf_profile.read_bytes().replace(b"profile.example", b"replacement.example")
        self.enterContext(mock.patch.object(warp.http, "tls_handshake_ok", return_value=True))

        def register(_argv, *, cwd, **_kwargs):
            directory = Path(cwd)
            self.assertNotEqual(directory, location.warp_dir)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            (directory / location.wgcf_account.name).write_bytes(b"new account")
            return processes.ok()

        def generate(_argv, *, cwd, **_kwargs):
            (Path(cwd) / location.wgcf_profile.name).write_bytes(new_profile)
            return after_generate() if after_generate else processes.ok()

        binary = str(location.wgcf_bin)
        processes.script({(binary, "register", "--accept-tos"): register, (binary, "generate"): generate})
        return new_profile

    def test_force_create_requires_stopped_service_before_registration_or_preparation(self):
        location = self.box.paths
        location.wgcf_account.write_bytes(b"old account")
        location.wgcf_account.chmod(0o600)
        location.wgcf_profile.chmod(0o400)
        before = self.warp_file_snapshot()
        original = self.path.read_bytes()
        for state in ({"ActiveState": "active", "SubState": "running", "MainPID": "42"},
                      {"LoadState": "not-found"}):
            with self.subTest(state=state):
                offset = len(self.box.processes.calls)
                script_xray_state(self.box, **state)
                result = self.box.run_cli("warp", "create", "--force")
                self.assertEqual(result.exit_code, 1)
                self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
                self.assertEqual(self.box.processes.calls[offset:], [STOPPED_QUERY])
                self.assertEqual(self.box.http.calls, [])
                self.assertEqual(self.box.processes.children, [])
                self.assertEqual(self.warp_file_snapshot(), before)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.restarts, [])

    def test_first_create_and_enable_check_service_before_preparing_wgcf(self):
        location = self.box.paths
        location.wgcf_profile.unlink()
        location.warp_dir.rmdir()
        original = self.path.read_bytes()
        for command in ("create", "enable"):
            for state in ({"ActiveState": "active", "SubState": "running", "MainPID": "42"},
                          {"LoadState": "not-found"}):
                with self.subTest(command=command, state=state), mock.patch.object(warp, "ensure_cloudflare_api_tls") as tls:
                    script_xray_state(self.box, **state)
                    offset = len(self.box.processes.calls)
                    result = self.box.run_cli("warp", command, "--pin-hosts")
                    self.assertEqual(result.exit_code, 1)
                    self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
                    self.assertEqual(self.box.processes.calls[offset:], [STOPPED_QUERY])
                    self.assertEqual(self.box.http.calls, [])
                    tls.assert_not_called()
                    self.assertFalse(location.wgcf_bin.exists())
                    self.assertFalse(location.warp_dir.exists())
                    self.assertEqual(self.path.read_bytes(), original)
                    self.assertEqual(self.backups(), {})

    def test_first_create_and_enable_recheck_after_profile_generation(self):
        location = self.box.paths
        profile = location.wgcf_profile.read_bytes()
        original = self.path.read_bytes()

        def generate(directory, _progress):
            self.assertEqual(directory, location.warp_dir)
            location.wgcf_profile.write_bytes(profile)
            script_xray_state(self.box, ActiveState="active", SubState="running", MainPID="42")
            return location.wgcf_profile

        for command in ("create", "enable"):
            with (
                self.subTest(command=command),
                mock.patch.object(warp, "install_wgcf"),
                mock.patch.object(warp, "ensure_cloudflare_api_tls"),
                mock.patch.object(warp, "_generate_warp_profile", side_effect=generate) as generated,
            ):
                location.wgcf_profile.unlink()
                script_xray_state(self.box)
                offset = len(self.box.processes.calls)
                result = self.box.run_cli("warp", command)
                self.assertEqual(result.exit_code, 1)
                self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
                generated.assert_called_once()
                calls = self.box.processes.calls[offset:]
                self.assertEqual(calls[0], STOPPED_QUERY)
                self.assertEqual(calls[-1], STOPPED_QUERY)
                self.assertEqual(calls.count(STOPPED_QUERY), 2)
                self.assertEqual(self.box.processes.children, [])
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.restarts, [])

    def test_force_create_keeps_original_files_on_generate_failure_and_rechecks_before_probe(self):
        location = self.box.paths
        location.wgcf_account.write_bytes(b"original account")
        location.wgcf_account.chmod(0o400)
        before = self.warp_file_snapshot()
        original = self.path.read_bytes()
        for failure, message in (("generate", "generation failed"), ("validation", "invalid candidate"),
                                 ("service started", "confirmed stopped")):
            def finish():
                self.assertEqual(self.warp_file_snapshot(), before)
                if failure == "generate":
                    return self.box.processes.result(1, stderr="generation failed")
                if failure == "service started":
                    script_xray_state(self.box, ActiveState="active", SubState="running", MainPID="42")
                return self.box.processes.ok()

            with self.subTest(failure=failure):
                children = len(self.box.processes.children)
                self.script_force_registration(after_generate=finish)
                if failure == "validation":
                    test = (str(location.xray_bin), "run", "-test", "-format", "json", "-config",
                            str(self.path.with_suffix(".tmp.json")))
                    self.box.processes.script({test: self.box.processes.result(1, stderr=message)})
                result = self.box.run_cli("warp", "create", "--force")
                self.assertEqual(result.exit_code, 1)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.warp_file_snapshot(), before)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(set(location.warp_dir.iterdir()), {location.wgcf_profile, location.wgcf_account})
                self.assertEqual(len(self.box.processes.children) - children, int(failure == "validation"))
                self.assertEqual(self.restarts, [])

    def test_force_create_publishes_both_files_after_probe_and_candidate_test(self):
        location = self.box.paths
        location.wgcf_account.write_bytes(b"old account")
        before = self.warp_file_snapshot()
        new_profile = self.script_force_registration()
        observations = []

        def observe(argv, **_kwargs):
            self.assertEqual(self.warp_file_snapshot(), before)
            observations.append(argv[0])
            return self.box.processes.ok("warp=on")

        self.box.processes.script({
            curl(10809, TRACE): observe,
            (str(location.xray_bin), "run", "-test", "-format", "json", "-config", str(self.path.with_suffix(".tmp.json"))): observe,
        })
        self.cli("warp", "create", "--force")
        self.assertEqual(observations, ["curl", str(location.xray_bin)])
        self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
        self.assertEqual(location.wgcf_profile.read_bytes(), new_profile)
        for path in (location.wgcf_account, location.wgcf_profile):
            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        outbound = next(item for item in self.box.config()["outbounds"] if item["tag"] == "warp-out")
        self.assertEqual(outbound["settings"]["peers"][0]["endpoint"], "replacement.example:2408")
        self.assertEqual(self.restarts, [self.path.read_bytes()])
        before = self.warp_file_snapshot()
        observations.clear()
        self.cli("warp", "create", "--force")
        self.assertEqual(observations, ["curl", str(location.xray_bin)])
        self.assertEqual(location.wgcf_profile.read_bytes(), new_profile)
        self.assertEqual(self.restarts, [self.path.read_bytes()])

    def test_force_create_restores_original_files_or_absence_after_late_errors(self):
        location = self.box.paths
        original = self.path.read_bytes()
        old_profile = location.wgcf_profile.read_bytes()
        new_profile = self.script_force_registration()
        replace = os.replace
        stages = []

        def fail_second_file(source, destination):
            if destination == location.wgcf_profile and Path(source).name == destination.name:
                self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
                stages.append("replace")
                raise OSError("cannot publish profile")
            return replace(source, destination)

        def restart(_argv, **_kwargs):
            if self.path.read_bytes() == original:
                return self.box.processes.ok()
            self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
            self.assertEqual(location.wgcf_profile.read_bytes(), new_profile)
            stages.append("restart")
            return self.box.processes.result(1, stderr="restart failed")

        for missing, stage in ((None, "replace"), ("account", "restart"), ("profile", "restart"), ("directory", "restart")):
            with self.subTest(missing=missing, stage=stage):
                location.wgcf_account.unlink(missing_ok=True)
                location.wgcf_account.write_bytes(b"old account")
                location.wgcf_account.chmod(0o440)
                location.wgcf_profile.unlink(missing_ok=True)
                location.wgcf_profile.write_bytes(old_profile)
                location.wgcf_profile.chmod(0o400)
                if missing in ("account", "directory"):
                    location.wgcf_account.unlink()
                if missing in ("profile", "directory"):
                    location.wgcf_profile.unlink()
                if missing == "directory":
                    location.warp_dir.rmdir()
                before = self.warp_file_snapshot()
                stages.clear()
                self.box.processes.script({"systemctl restart xray": restart})
                with mock.patch.object(os, "replace", side_effect=fail_second_file if stage == "replace" else replace):
                    result = self.box.run_cli("warp", "create", "--force")
                self.assertEqual(result.exit_code, 1)
                self.assertIn(stage, stages)
                self.assertEqual(self.warp_file_snapshot(), before)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(location.warp_dir.exists(), missing != "directory")
                self.assertFalse(list(location.warp_dir.glob(".wgcf-*")))

    def test_force_create_restores_profile_after_external_loglevel_change(self):
        self.box.paths.wgcf_account.write_bytes(b"old account")
        original = self.warp_file_snapshot()
        self.script_force_registration()
        edited = self.box.config()
        edited["log"] = {"loglevel": "debug"}
        raw = json.dumps(edited).encode()
        with mock.patch.object(warp.fs, "prune_backups", side_effect=lambda *a, **kw: self.path.write_bytes(raw)):
            result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 1, result.stderr)
        self.assertEqual(self.warp_file_snapshot(), original)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertFalse(list(self.box.paths.warp_dir.glob(".wgcf-*")))
        self.assertFalse(self.restarts)

    def test_partial_profile_publish_undoes_account_after_external_log_edit(self):
        location = self.box.paths
        location.wgcf_account.write_bytes(b"initial account")
        original = self.warp_file_snapshot()
        self.script_force_registration()
        config = self.box.config()
        config["log"] = {"loglevel": "none"}
        edited = json.dumps(config).encode()
        replace = os.replace

        def fail_profile(source, destination):
            if destination == location.wgcf_profile and Path(source).name == destination.name:
                self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
                self.path.write_bytes(edited)
                raise OSError("profile publish failed")
            return replace(source, destination)

        with mock.patch.object(os, "replace", side_effect=fail_profile):
            result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.warp_file_snapshot(), original)
        self.assertEqual(self.path.read_bytes(), edited)
        self.assertFalse(list(location.warp_dir.glob(".wgcf-*")))
        self.assertFalse(self.restarts)

    def test_backup_failure_after_profile_publish_undoes_both_credentials_after_log_edit(self):
        self.box.paths.wgcf_account.write_bytes(b"original account")
        original = self.warp_file_snapshot()
        self.script_force_registration()
        config = self.box.config()
        config["log"] = {"loglevel": "none"}
        edited = json.dumps(config).encode()
        replace = warp.fs.replace_file

        def fail_backup(path, *args, **kwargs):
            if path.name.startswith("config.json.bak."):
                self.assertEqual(self.box.paths.wgcf_account.read_bytes(), b"new account")
                self.path.write_bytes(edited)
                raise OSError("ENOSPC")
            return replace(path, *args, **kwargs)

        with mock.patch.object(warp.fs, "replace_file", side_effect=fail_backup):
            result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("ENOSPC", result.stderr)
        self.assertEqual(self.warp_file_snapshot(), original)
        self.assertEqual(self.path.read_bytes(), edited)
        self.assertFalse(list(self.box.paths.warp_dir.glob(".wgcf-*")))
        self.assertFalse(self.restarts)

    def test_force_create_cancellation_after_replacing_both_files_restores_pair(self):
        location = self.box.paths
        location.wgcf_account.write_bytes(b"old account")
        before = self.warp_file_snapshot()
        config = self.path.read_bytes()
        self.script_force_registration()
        replace = os.replace

        def cancel_after_profile(source, destination):
            replace(source, destination)
            if destination == location.wgcf_profile and Path(source).name == destination.name:
                raise KeyboardInterrupt

        with mock.patch.object(os, "replace", side_effect=cancel_after_profile):
            result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 130)
        self.assertEqual(self.warp_file_snapshot(), before)
        self.assertEqual(self.path.read_bytes(), config)
        self.assertEqual(self.restarts, [])
        self.assertFalse(list(location.warp_dir.glob(".wgcf-*")))

    def test_force_create_preserves_originals_when_config_rollback_cannot_be_confirmed(self):
        location = self.box.paths
        original = self.path.read_bytes()
        location.wgcf_account.write_bytes(b"old account")
        location.wgcf_account.chmod(0o400)
        before = self.warp_file_snapshot()
        new_profile = self.script_force_registration()
        replace = os.replace

        def fail_config_rollback(source, destination):
            if destination == self.path and Path(source).read_bytes() == original:
                raise OSError("config rollback failed")
            return replace(source, destination)

        self.box.processes.script({"systemctl restart xray": self.box.processes.result(1)})
        with mock.patch.object(os, "replace", side_effect=fail_config_rollback):
            result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 1)
        recovery, = location.warp_dir.glob(".wgcf-*")
        self.assertIn(str(recovery), result.stderr)
        self.assertIn("config rollback failed", result.stderr)
        self.assertEqual(recovery.stat().st_mode & 0o777, 0o700)
        for path, snapshot in zip((location.wgcf_account, location.wgcf_profile), before, strict=True):
            saved = recovery / (path.name + ".original")
            self.assertEqual(saved.read_bytes(), snapshot[0])
            self.assertEqual(saved.stat().st_ino, snapshot[-1])
        self.assertEqual(location.wgcf_profile.read_bytes(), new_profile)
        self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
        self.assertNotEqual(self.path.read_bytes(), original)

    def test_failed_restart_of_restored_config_keeps_both_warp_credential_sets(self):
        location = self.box.paths
        original = self.path.read_bytes()
        location.wgcf_account.write_bytes(b"old account")
        before = self.warp_file_snapshot()
        new_profile = self.script_force_registration()
        self.box.processes.script({"systemctl restart xray": self.box.processes.result(1)})
        result = self.box.run_cli("warp", "create", "--force")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(self.path.read_bytes(), original)
        recovery, = location.warp_dir.glob(".wgcf-*")
        self.assertIn(str(recovery), result.stderr)
        self.assertTrue((recovery / warp.PROFILE_ORIGINALS).is_file())
        for path, snapshot in zip((location.wgcf_account, location.wgcf_profile), before, strict=True):
            self.assertEqual((recovery / (path.name + ".original")).read_bytes(), snapshot[0])
        self.assertEqual(location.wgcf_account.read_bytes(), b"new account")
        self.assertEqual(location.wgcf_profile.read_bytes(), new_profile)

    def test_warp_test_waits_eight_seconds_without_working_file_changes(self):
        """XR-REV-028: таймаут временного SOCKS не требует восстановления Xray."""
        original = self.path.read_bytes()
        with mock.patch("xray_vps_manager.core.process.tcp_endpoint_open", return_value=False), \
                mock.patch("time.monotonic", side_effect=(100.0, 100.0, 107.999, 108.0)), \
                mock.patch("time.sleep"):
            result = self.box.run_cli("warp", "test")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("Temporary SOCKS inbound did not become ready", result.stderr)
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(any(cmd[0] == 'curl' for cmd in self.box.processes.calls))

    def test_warp_enable_and_disable(self):
        """XR-REV-028: пробы изолированы; enable и disable применяют только чистый итог."""
        original = self.path.read_bytes().rstrip() + b"\n\n"
        self.path.write_bytes(original)
        self.cli("warp", "enable")
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        enabled = self.path.read_bytes()
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        applied, = self.restarts
        self.assert_probe(temporary, "warp-test-1-socks", 10809, "warp-test-1")
        self.assertEqual(current_catchall_tag(json.loads(temporary)), "")
        self.assertEqual(applied, enabled)
        self.assert_clean_config(enabled)
        self.assertEqual(list(self.backups().values()), [original])
        self.assertEqual(current_catchall_tag(json.loads(enabled)), "warp-out")

        self.restarts.clear()
        start = len(self.box.processes.calls)
        output = self.cli("warp", "disable")
        disabled = self.path.read_bytes()
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        applied, = self.restarts
        self.assertEqual(applied, disabled)
        self.assert_probe(temporary, "warp-verify-disabled-socks", 10819)
        restart = ("systemctl", "restart", "xray")
        trace = curl(10819, TRACE)
        probe_calls = [cmd for cmd in self.box.processes.calls[start:] if cmd in (restart, trace)]
        self.assertEqual(probe_calls, [trace, restart])
        self.assertIn("warp=off", output)
        self.assert_clean_config(disabled)
        self.assertCountEqual(self.backups().values(), [original, enabled])
        for snapshot in (temporary, disabled):
            config = json.loads(snapshot)
            self.assertEqual(current_catchall_tag(config), "")
            self.assertEqual(config["outbounds"][0]["tag"], "direct")

    def test_warp_enable_four_ipv4_candidates(self):
        """Каждый из пяти кандидатов получает свой временный процесс, итоговый рестарт один."""
        candidates = [f"192.0.2.{n}:2408" for n in range(1, 5)]
        processes = self.box.processes
        for port in range(10809, 10813):
            processes.script({curl(port, TRACE): processes.result(1)})
        processes.script({curl(10813, TRACE): processes.ok("warp=on")})
        addresses = [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", (endpoint.split(":")[0], 2408))
                     for endpoint in candidates]
        original = self.path.read_bytes()
        with mock.patch("socket.getaddrinfo", return_value=addresses):
            self.cli("warp", "enable")

        applied, = self.restarts
        for port, (probe, endpoint) in enumerate(
            zip(processes.probes, [PROFILE_ENDPOINT, *candidates], strict=True), 10809,
        ):
            outbound, = [item for item in probe["outbounds"] if item["protocol"] == "wireguard"]
            self.assertEqual(outbound["settings"]["peers"][0]["endpoint"], endpoint)
            self.assert_probe(json.dumps(probe).encode(), "warp-test-1-socks", port, outbound["tag"])
        calls = [cmd for cmd in processes.calls if cmd[0] == "curl"]
        self.assertEqual(calls, [curl(port, TRACE) for port in range(10809, 10813) for _ in range(2)]
                         + [curl(10813, TRACE)])
        self.assertEqual(applied, self.path.read_bytes())
        self.assert_clean_config(applied)
        config = self.box.config()
        outbound = next(item for item in config["outbounds"] if item["tag"] == "warp-out")
        self.assertEqual(outbound["settings"]["peers"][0]["endpoint"], candidates[-1])
        self.assertEqual(current_catchall_tag(config), "warp-out")
        self.assertEqual(list(self.backups().values()), [original])

    def test_create_keeps_profile_when_no_probe_works_and_does_not_enable_warp(self):
        binary = self.box.paths.xray_bin.with_name("wgcf")
        binary.parent.mkdir(exist_ok=True)
        binary.touch()
        binary.chmod(0o755)
        self.path.parent.joinpath("warp/wgcf-account.toml").touch()
        self.box.processes.script({
            (str(binary), "generate"): self.box.processes.ok(),
            curl(10809, TRACE): self.box.processes.ok("warp=off"),
        })
        original = self.path.read_bytes()
        with mock.patch("ssl.create_default_context"):
            output = self.cli("warp", "create", "--no-pin-hosts")
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        applied, = self.restarts
        self.assert_probe(temporary, "warp-test-1-socks", 10809, "warp-test-1")
        self.assert_clean_config(applied)
        self.assertIn("No working WARP endpoint found", output)
        config = self.box.config()
        self.assertEqual(current_catchall_tag(config), "")
        outbound = next(item for item in config["outbounds"] if item["tag"] == "warp-out")
        self.assertEqual(outbound["settings"]["peers"][0]["endpoint"], PROFILE_ENDPOINT)
        self.assertEqual(list(self.backups().values()), [original])

    def test_separate_warp_probes_skip_occupied_port_and_try_profile_first(self):
        self.port_in_use.side_effect = lambda port, _host: port == 10810
        processes = self.box.processes
        processes.script({curl(10809, TRACE): processes.result(1), curl(10811, TRACE): processes.ok("warp=on")})
        fallback = [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", ("192.0.2.1", 2408))]
        with mock.patch("socket.getaddrinfo", return_value=fallback):
            self.cli("warp", "enable")
        profile_probe, fallback_probe = [json.dumps(probe).encode() for probe in processes.probes]
        applied, = self.restarts
        self.assert_probe(profile_probe, "warp-test-1-socks", 10809, "warp-test-1")
        self.assert_probe(fallback_probe, "warp-test-1-socks", 10811, "warp-test-1")
        self.assertEqual([cmd for cmd in processes.calls if cmd[0] == "curl"],
                         [curl(10809, TRACE), curl(10809, TRACE), curl(10811, TRACE)])
        self.assertIn(b"192.0.2.1:2408", applied)
        self.assert_clean_config(applied)

    def test_enable_cleans_interrupted_batch_without_removing_foreign_tag(self):
        original = self.box.config()
        original["outbounds"].append({"tag": "warp-test-7", "protocol": "freedom"})
        outbound = {"tag": "warp-out", "protocol": "wireguard", "settings": {"peers": [{}]}}
        stale = endpoint_probe_config(original, outbound, [PROFILE_ENDPOINT], [10812])
        self.path.write_text(json.dumps(stale))
        stale_bytes = self.path.read_bytes()
        self.cli("warp", "enable")
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        applied, = self.restarts
        self.assert_probe(temporary, "warp-test-1-socks", 10809, "warp-test-1")
        self.assertNotIn(b"warp-test-1", applied)
        self.assertIn(b"warp-test-7", applied)
        self.assertEqual(list(self.backups().values()), [stale_bytes])

    def test_batch_preserves_old_tag_used_by_custom_balancer_and_avoids_its_selector(self):
        original = self.box.config()
        outbound = {"tag": "warp-out", "protocol": "wireguard", "settings": {"peers": [{}]}}
        referenced = endpoint_probe_config(original, outbound, [PROFILE_ENDPOINT], [10812])
        referenced["routing"]["balancers"] = [{"tag": "custom-path", "selector": ["warp-test-1"]}]
        referenced["routing"]["rules"].append({
            "type": "field", "domain": ["example.org"], "balancerTag": "custom-path",
        })
        self.path.write_text(json.dumps(referenced))
        self.cli("warp", "enable")
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        applied, = self.restarts
        self.assert_probe(temporary, "warp-test-2-socks", 10809, "warp-test-2")
        self.assertIn(b"warp-test-1", applied)
        self.assertNotIn(b"warp-test-2", applied)
        self.assertEqual(self.box.config()["routing"]["balancers"], referenced["routing"]["balancers"])

    def test_enable_with_same_active_profile_does_not_probe_or_create_second_backup(self):
        """158-R01: повторный enable не открывает второй туннель с активным ключом."""
        self.cli("warp", "enable")
        self.assertEqual(self.box.processes.calls.count(STOPPED_QUERY), 1)
        script_xray_state(self.box, ActiveState='active', SubState='running', MainPID='4321')
        enabled = self.path.read_bytes()
        backups = self.backups()
        probes = len(self.box.processes.probes)
        self.restarts.clear()
        result = self.box.run_cli("warp", "enable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("requires xray.service to be confirmed stopped", result.stderr)
        self.assertEqual(len(self.box.processes.probes), probes)
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.path.read_bytes(), enabled)
        self.assertEqual(self.backups(), backups)

    def test_enable_failure_and_cancel_restore_original_without_backup(self):
        def interrupt(*args, **kwargs):
            raise KeyboardInterrupt()

        original = self.path.read_bytes()
        for response, code in ((self.box.processes.ok("warp=off"), 1), (interrupt, 130)):
            with self.subTest(code=code):
                self.restarts.clear()
                self.box.processes.script({curl(10809, TRACE): response})
                result = self.box.run_cli("warp", "enable")
                self.assertEqual(result.exit_code, code, result.stderr)
                temporary = json.dumps(self.box.processes.probes[-1]).encode()
                restored = self.path.read_bytes()
                self.assertEqual(self.restarts, [])
                self.assert_probe(temporary, "warp-test-1-socks", 10809, "warp-test-1")
                self.assertEqual(restored, original)
                self.assertEqual(self.path.read_bytes(), original)
                self.assertEqual(self.backups(), {})

    def test_disable_failed_trace_keeps_disabled_config_even_when_repeated(self):
        self.cli("warp", "enable")
        enabled = self.path.read_bytes()
        self.box.processes.script({curl(10819, TRACE): self.box.processes.ok("warp=unknown")})
        self.restarts.clear()
        result = self.box.run_cli("warp", "disable")
        self.assertEqual(result.exit_code, 1)
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        disabled, = self.restarts
        self.assert_probe(temporary, "warp-verify-disabled-socks", 10819)
        self.assert_clean_config(disabled)
        self.assertEqual(current_catchall_tag(json.loads(disabled)), "")
        backups = self.backups()
        self.assertEqual(len(backups), 2)
        self.assertIn(enabled, backups.values())

        self.restarts.clear()
        result = self.box.run_cli("warp", "disable")
        self.assertEqual(result.exit_code, 1)
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        restored = self.path.read_bytes()
        self.assertEqual(self.restarts, [])
        self.assert_probe(temporary, "warp-verify-disabled-socks", 10819)
        self.assertEqual(restored, disabled)
        self.assertEqual(self.path.read_bytes(), disabled)
        self.assertEqual(self.backups(), backups)

    def test_disable_normalizes_legacy_default_outbound_without_catchall(self):
        for old_default in ("bypass-ru", "warp-out"):
            with self.subTest(old_default=old_default):
                self.restarts.clear()
                legacy = legacy_config(cascade=False)
                if old_default == "warp-out":
                    legacy["outbounds"].insert(0, warp.read_profile_outbound())
                self.assertEqual(legacy["outbounds"][0]["tag"], old_default)
                self.assertEqual(current_catchall_tag(legacy), "")
                self.path.write_text(json.dumps(legacy))
                original = self.path.read_bytes()
                backups = self.backups()

                self.cli("warp", "disable")

                temporary = json.dumps(self.box.processes.probes[-1]).encode()
                applied, = self.restarts
                self.assert_probe(temporary, "warp-verify-disabled-socks", 10819)
                for snapshot in self.restarts:
                    self.assertEqual(json.loads(snapshot)["outbounds"][0]["tag"], "direct")
                self.assert_clean_config(applied)
                self.assertEqual(self.path.read_bytes(), applied)
                self.assertEqual([data for name, data in self.backups().items() if name not in backups], [original])

    def test_final_start_failure_restores_original_once(self):
        processes = self.box.processes

        def status(*args, **kwargs):
            state = "ActiveState=failed\nSubState=failed" if len(self.restarts) == 1 else "ActiveState=active\nSubState=running"
            return processes.ok(f"{state}\nNRestarts=0\n")

        processes.script({"systemctl show --property=ActiveState,SubState,NRestarts xray": status})
        original = self.path.read_bytes()
        result = self.box.run_cli("warp", "enable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("did not start", result.stderr)
        temporary = json.dumps(self.box.processes.probes[-1]).encode()
        failed_final, restored = self.restarts
        self.assert_probe(temporary, "warp-test-1-socks", 10809, "warp-test-1")
        self.assert_clean_config(failed_final)
        self.assertEqual(restored, original)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.backups().values()), [original])

    def test_disable_applies_clean_config_if_diagnostic_start_fails(self):
        self.cli("warp", "enable")
        self.restarts.clear()
        from tests.support.sandbox import FakeBackground
        script_probe(self.box, lambda *_a, **_k: FakeBackground(returncode=1))
        result = self.box.run_cli("warp", "disable")
        self.assertEqual(result.exit_code, 1)
        self.assertIn("Temporary Xray did not start", result.stderr)
        self.assertEqual(self.restarts, [self.path.read_bytes()])
        self.assert_clean_config(self.path.read_bytes())
        self.assertEqual(current_catchall_tag(self.box.config()), "")

    def test_disable_applies_clean_route_when_temporary_preparation_fails(self):
        """158-R05: недоступный tmp-каталог не блокирует постоянное отключение WARP."""
        for operation in ('directory', 'candidate'):
            with self.subTest(operation=operation):
                self.cli('warp', 'enable')
                enabled = self.path.read_bytes()
                self.restarts.clear()
                children = len(self.box.processes.children)
                created = []
                def temporary(*args, **kwargs):
                    if operation == 'directory':
                        raise OSError('fixture tmp volume full')
                    result = TemporaryDirectory(*args, **kwargs)
                    created.append(Path(result.name))
                    return result
                write_text = Path.write_text
                def write(path, *args, **kwargs):
                    if path.name == 'config.json' and path.parent.name.startswith('xray-route-probe-'):
                        raise OSError('fixture temporary candidate write failed')
                    return write_text(path, *args, **kwargs)
                with mock.patch('xray_vps_manager.xray.apply.TemporaryDirectory', side_effect=temporary), \
                        mock.patch.object(Path, 'write_text', write):
                    result = self.box.run_cli('warp', 'disable')
                self.assertEqual(result.exit_code, 1)
                self.assertIn('fixture tmp volume full' if operation == 'directory' else 'fixture temporary candidate write failed', result.stderr)
                self.assertEqual(current_catchall_tag(self.box.config()), '')
                self.assertEqual(self.restarts, [self.path.read_bytes()])
                self.assertIn(enabled, self.backups().values())
                self.assert_clean_config(self.path.read_bytes())
                self.assertEqual(len(self.box.processes.children), children)
                self.assertTrue(all(not path.exists() for path in created))

    def test_route_probes_leave_original_without_restarts(self):
        """XR-REV-028 исправлен: отдельный Xray; вместо двух рестартов живого — ноль."""
        self.path.write_text(json.dumps(legacy_config()))
        for argv, tag, port, target in (
            (("warp", "test"), "warp-test-socks", 10809, "warp-out"),
            (("cascade", "test", "de"), "cascade-test-socks", 10808, "cascade-de"),
            (("bypass", "test", "ru"), "bypass-test-socks", 10809, "bypass-ru"),
        ):
            with self.subTest(argv=argv):
                self.restarts.clear()
                original = self.path.read_bytes()
                self.cli(*argv)
                self.assertEqual(self.restarts, [])
                temporary = json.dumps(self.box.processes.probes[-1]).encode()
                self.assert_probe(temporary, tag, port, target)
                if argv[0] == "bypass":
                    self.assert_probe(temporary, "bypass-route-test-socks", 18109)
                self.assertEqual(self.path.read_bytes(), original)

    def test_bypass_probe_failure_needs_no_live_restore(self):
        self.path.write_text(json.dumps(legacy_config()))
        original = self.path.read_bytes()
        processes = self.box.processes
        processes.script({curl(10809, url, bypass=True): processes.result(1, stderr="probe failed")
                          for url in ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com")})
        result = self.box.run_cli("bypass", "test", "ru")
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.stderr, "ERROR: GeoIP bypass test failed.\n")
        self.assertEqual(self.restarts, [])
        self.assertEqual(self.path.read_bytes(), original)

    def test_routing_commands_persist_direct_first(self):
        for argv in (
            ("bypass", "add", "eu", "--region", "DE"),
            ("cascade", "--disable"),
            ("cascade", "remove", "de"),
        ):
            with self.subTest(argv=argv):
                has_cascade = argv[0] == "cascade"
                config = legacy_config(cascade=has_cascade)
                if has_cascade:
                    config["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "cascade-de"})
                self.path.write_text(json.dumps(config))
                self.cli(*argv, stdin=VLESS_LINK + "\n")
                stored = self.box.config()
                tags = [outbound["tag"] for outbound in stored["outbounds"]]
                self.assertEqual(tags[0], "direct")
                self.assertEqual(current_catchall_tag(stored), "")
                if has_cascade:
                    self.assertEqual("cascade-de" in tags, argv[1] == "--disable")
                else:
                    self.assertIn("bypass-eu", tags)
