"""Регрессия XR-REV-055 и XR-REV-019 (a): правила `client-route-*` существуют только при каскадном catch-all.

Клиентское правило стоит выше catch-all и отправляет клиента в каскад его страны (`selectedCascadeTag`).
При catch-all `warp-out` оно уводит клиента мимо WARP (репро P2_019, часть 1), без catch-all после
`xray-set-cascade --disable` — мимо direct (решение пользователя 2026-10-12). Запись client-DB таких правил
не возвращает; выбранные страны остаются в manager.db, и правила восстанавливаются, когда общим маршрутом
снова становится каскад: `xray-warp disable`, `xray-warp remove`, `xray-set-cascade use`.
"""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import base64
import json
from itertools import count
import signal
import subprocess
import sys
import uuid
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tests.support.sandbox import Sandbox
from tests.support.route_probe import script_probe
from tests.test_apply_characterization import running_xray
from tests.test_routing_apply_characterization import curl, TRACE
from tests import test_routing_manager_lock as routing_lock_tests
from xray_vps_manager.routing import cascade as cascade_routing
from xray_vps_manager.clients import routes as client_route_service
from xray_vps_manager.clients import credentials as client_credentials
from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.commands import client as client_command
from xray_vps_manager.commands import set_cascade
from xray_vps_manager.commands import warp
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import settings as sqlite_settings
from xray_vps_manager.routing import warp as warp_routing
from xray_vps_manager.xray import warp as warp_config
from xray_vps_manager.db.storage import SQLiteReadUnavailable
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import client_routes
from xray_vps_manager.xray import outbound_links

VLESS_LINK = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=none&type=tcp#Example"
WARP_STALE_RULES_WARN = (
    "WARN: WARP включён, но в config.json остались клиентские правила client-route-* ({count}): "
    "трафик этих клиентов идёт мимо warp-out. Сними их командой xray-client sync-routes."
)
ROUTE_REFUSED_ERROR = (
    "ERROR: Выбор страны недоступен: общий маршрут сейчас не каскад "
    "(включён WARP или каскадный маршрут отключён). Выбери страну после возврата каскадного маршрута."
)


def base_config() -> dict:
    return {
        "inbounds": [{"tag": "vless-reality", "protocol": "vless", "settings": {"clients": []}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"},
            ],
        },
    }


def add_cascade(config: dict, name: str) -> None:
    tag = cascade_config.cascade_tag(name)
    cascade_routing.configure_cascade(config, outbound_links.parse_vless_outbound(VLESS_LINK, tag)[0])


def client_entry(digit: str, name: str) -> dict:
    uuid = f"{digit * 8}-{digit * 4}-4{digit * 3}-8{digit * 3}-{digit * 12}"
    return {
        "id": uuid,
        "enabled": True,
        "connection": "vless-reality",
        "client": {"id": uuid, "email": f"{name}|created=2026-06-12T07:01:00Z"},
    }


def client_db(*names: str) -> dict:
    clients = {name: client_entry(str(index), name) for index, name in enumerate(names, start=1)}
    return {"clients": clients, "cascadeRoutes": {}}


def warp_outbound(endpoint_override=None) -> dict:
    return {"tag": warp_config.WARP_OUTBOUND_TAG, "protocol": "wireguard", "settings": {}}


def write_warp_profile(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    private = base64.b64encode(bytes(range(32))).decode("ascii")
    public = base64.b64encode(bytes(range(32, 64))).decode("ascii")
    path.write_text(f"[Interface]\nPrivateKey={private}\nAddress=192.0.2.1/32\n"
                    f"[Peer]\nPublicKey={public}\nEndpoint=profile.example:2408\n")


def enable_warp(config: dict) -> None:
    """Реальное построение WARP-маршрута с профилем временного сервера."""
    with Sandbox(db=None) as box:
        write_warp_profile(box.paths.wgcf_profile)
        warp_config.enable_warp_route(config, warp_routing.read_profile_outbound())


def client_outbound(config: dict, email: str) -> str:
    """Куда Xray отправит обычный tcp/udp-трафик клиента: первое совпавшее правило, иначе первый outbound."""
    balancers = {item["tag"]: item for item in config["routing"].get("balancers", [])}
    for rule in config["routing"]["rules"]:
        if email in rule.get("user", []):
            if rule.get("balancerTag"):
                return balancers[rule["balancerTag"]]["selector"][0]
            return rule["outboundTag"]
        if cascade_config.is_xray_catchall_rule(rule):
            return rule["outboundTag"]
    return config["outbounds"][0]["tag"]


def client_outbounds(config: dict, db: dict) -> dict:
    return {
        name: client_outbound(config, client_credentials.client_emails(name, entry)[0])
        for name, entry in db["clients"].items()
    }


def client_rule_tags(config: dict) -> list:
    return [
        rule["balancerTag"]
        for rule in config["routing"]["rules"]
        if client_routes.is_client_balancer_tag(rule.get("balancerTag"))
    ]


def selected_countries(db: dict) -> dict:
    return {name: entry.get("selectedCascadeTag") for name, entry in db["clients"].items()}


def clients_on_cascades() -> tuple:
    """Каскады de и nl, общий маршрут — nl (`xray-set-cascade use nl`), alice выбрала Германию."""
    config = base_config()
    db = client_db("alice", "bob")
    add_cascade(config, "de")
    add_cascade(config, "nl")
    cascade_routing.set_active_cascade(config, "cascade-nl")
    client_route_service.ensure_all_client_route_config(config, db)
    db["clients"]["alice"].update(selectedCascadeTag="cascade-de", cascadeSelectionMode="manual")
    client_route_service.ensure_all_client_route_config(config, db)
    return config, db


def warp_status_lines(root: Path) -> list:
    """`xray-warp status` по config.json из root, без профиля wgcf."""
    stdout = StringIO()
    with Sandbox(config=root / "config.json", db=None), redirect_stdout(stdout):
        warp.print_status()
    return stdout.getvalue().splitlines()


def warp_config_with_stale_client_rules() -> tuple:
    """Конфиг прежней версии: после `xray-warp enable` запись client-DB вернула правила перед catch-all warp-out."""
    config, db = clients_on_cascades()
    config["outbounds"].append(warp_outbound())
    cascade_config.remove_managed_catchall_routes(config)
    cascade_config.append_catchall_route(config, warp_config.WARP_OUTBOUND_TAG)
    return config, db


class ClientRoutesUnderWarpTests(unittest.TestCase):
    def test_clients_start_on_selected_cascades(self) -> None:
        config, db = clients_on_cascades()

        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-nl"})
        self.assertEqual(len(client_rule_tags(config)), 2)

    def test_client_db_write_after_warp_enable_keeps_clients_on_warp(self) -> None:
        """Репро P2_019, часть 1: запись client-DB после `xray-warp enable` не возвращает клиентские правила."""
        config, db = clients_on_cascades()
        enable_warp(config)
        self.assertEqual(client_outbounds(config, db), {"alice": "warp-out", "bob": "warp-out"})

        # То же делает save_config_restart_xray_and_db при каждой записи client-DB (таймер, xray-client, xray-set-cascade add).
        changed = client_route_service.ensure_all_client_route_config(config, db)

        self.assertFalse(changed)
        self.assertEqual(client_outbounds(config, db), {"alice": "warp-out", "bob": "warp-out"})
        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(config["routing"]["balancers"], [])
        self.assertEqual(selected_countries(db), {"alice": "cascade-de", "bob": "cascade-nl"})

    def test_client_db_write_removes_client_rules_left_under_warp(self) -> None:
        config, db = warp_config_with_stale_client_rules()
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-nl"})

        self.assertTrue(client_route_service.ensure_all_client_route_config(config, db))

        self.assertEqual(client_outbounds(config, db), {"alice": "warp-out", "bob": "warp-out"})
        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(config["routing"]["balancers"], [])
        self.assertEqual(selected_countries(db), {"alice": "cascade-de", "bob": "cascade-nl"})

    def test_country_choice_under_warp_does_not_route_client_past_warp(self) -> None:
        """`xray-client route` при WARP: правило клиента не создаётся, оставшееся от прежней версии снимается."""
        config, db = warp_config_with_stale_client_rules()
        alice = dict(db["clients"]["alice"], selectedCascadeTag="cascade-nl")

        self.assertTrue(client_route_service.ensure_client_route_config(config, "alice", alice, "cascade-nl"))

        self.assertEqual(client_outbound(config, client_credentials.client_emails("alice", alice)[0]), "warp-out")
        self.assertNotIn(client_routes.client_balancer_tag("alice", alice), client_rule_tags(config))
        self.assertEqual(client_outbounds(config, db)["bob"], "cascade-nl")
        self.assertEqual(alice["selectedCascadeTag"], "cascade-nl")

    def test_warp_disable_restores_client_routes_by_selected_country(self) -> None:
        """Репро P2_019, часть 2: `xray-warp disable` возвращает клиентов в каскады их стран."""
        config, db = clients_on_cascades()
        previous = cascade_config.effective_cascade_tag(config)
        enable_warp(config)
        client_route_service.ensure_all_client_route_config(config, db)

        self.assertTrue(warp_routing.disable_warp_route(config, db, previous))

        self.assertEqual(cascade_config.current_catchall_tag(config), "cascade-nl")
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-nl"})

    def test_warp_remove_restores_client_routes_by_selected_country(self) -> None:
        config, db = clients_on_cascades()
        previous = cascade_config.effective_cascade_tag(config)
        enable_warp(config)

        self.assertTrue(warp_routing.remove_warp(config, db, previous))

        self.assertNotIn(warp_config.WARP_OUTBOUND_TAG, [item["tag"] for item in config["outbounds"]])
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-nl"})

    def test_client_added_under_warp_gets_active_cascade_after_disable(self) -> None:
        config, db = clients_on_cascades()
        previous = cascade_config.effective_cascade_tag(config)
        enable_warp(config)
        db["clients"]["carol"] = client_entry("3", "carol")
        client_route_service.ensure_all_client_route_config(config, db)
        self.assertEqual(db["clients"]["carol"].get("selectedCascadeTag", ""), "")

        warp_routing.disable_warp_route(config, db, previous)

        self.assertEqual(db["clients"]["carol"]["selectedCascadeTag"], "cascade-nl")
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-nl", "carol": "cascade-nl"})

    def test_warp_disable_without_cascades_adds_no_client_rules(self) -> None:
        config = base_config()
        db = client_db("alice")
        enable_warp(config)

        warp_routing.disable_warp_route(config, db)

        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(client_outbounds(config, db), {"alice": "direct"})


class ClientRoutesWithoutCatchallTests(unittest.TestCase):
    """Тот же механизм после `xray-set-cascade --disable`: каскадные outbounds остаются, catch-all нет."""

    def test_client_db_write_after_cascade_disable_keeps_default_direct(self) -> None:
        config, db = clients_on_cascades()
        cascade_routing.disable_cascade(config)

        changed = client_route_service.ensure_all_client_route_config(config, db)

        self.assertFalse(changed)
        self.assertEqual(client_outbounds(config, db), {"alice": "direct", "bob": "direct"})
        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(selected_countries(db), {"alice": "cascade-de", "bob": "cascade-nl"})

    def test_cascade_use_restores_client_routes_after_disable(self) -> None:
        """VIREI-235: после use клиент bob в авто следует за новым общим маршрутом."""
        config, db = clients_on_cascades()
        cascade_routing.disable_cascade(config)
        client_route_service.ensure_all_client_route_config(config, db)

        # Изменения config.json и client-DB из `xray-set-cascade use de`.
        cascade_routing.set_active_cascade(config, "cascade-de")
        client_route_service.ensure_all_client_route_config(config, db)

        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-de", "bob": "cascade-de"})


class WarpStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def status_lines(self, config: dict) -> list:
        (self.root / "config.json").write_text(json.dumps(config))
        return warp_status_lines(self.root)

    def test_status_warns_about_client_rules_under_warp(self) -> None:
        config, _db = warp_config_with_stale_client_rules()

        lines = self.status_lines(config)

        self.assertIn("enabled", [line.split(" : ", 1)[1] for line in lines if line.startswith("route ")])
        self.assertEqual(lines[-1], WARP_STALE_RULES_WARN.format(count=2))

    def test_status_has_no_warning_without_stale_client_rules(self) -> None:
        cases = {
            "WARP без клиентских правил": lambda config, db: (enable_warp(config), client_route_service.ensure_all_client_route_config(config, db)),
            "каскад с клиентскими правилами": lambda config, db: None,
        }
        for title, prepare in cases.items():
            with self.subTest(title):
                config, db = clients_on_cascades()
                prepare(config, db)

                lines = self.status_lines(config)

                self.assertFalse([line for line in lines if line.startswith("WARN:")], lines)


class ClientDbWriteCommandTests(unittest.TestCase):
    """Те же сценарии командами: xray-warp, xray-set-cascade и запись client-DB командой xray-client."""

    def setUp(self) -> None:
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        fixture = Path(tmp)
        routing_lock_tests.make_routing_sandbox(fixture)
        self.box = self.enterContext(Sandbox(config=fixture / "config.json", db=None))
        script_probe(self.box)
        self.root = self.box.paths.config_dir
        self.box.paths.manager_db.write_bytes((fixture / "manager.db").read_bytes())
        write_warp_profile(self.root / "warp/wgcf-profile.conf")
        processes = self.box.processes
        ok = processes.ok()
        test_args = ("run", "-test", "-config", str(self.box.paths.config))
        identifiers = count(1)
        processes.script({
            ("/usr/local/bin/xray", *test_args): ok,
            (str(self.box.paths.xray_bin), *test_args): ok,
            (str(self.box.paths.xray_bin), "run", "-test", "-format", "json", "-config", str(self.box.paths.config.with_suffix(".tmp.json"))): ok,
            "systemctl restart xray": ok,
            "systemctl stop xray": ok,
            "systemctl reset-failed xray": ok,
            ("/usr/local/bin/xray", "uuid"): lambda *_a, **_kw: processes.ok(str(uuid.UUID(int=next(identifiers) << 96))),
            ("/usr/local/bin/xray", "x25519", "-i", "test-private-key"): processes.ok("Public key: " + "A" * 43),
            curl(10809, TRACE): processes.ok("ip=192.0.2.1\nwarp=on\n"),
            curl(10819, TRACE): processes.ok("ip=192.0.2.1\nwarp=off\n"),
        })
        self.enterContext(running_xray(self.box))
        self.enterContext(mock.patch("socket.getaddrinfo", return_value=[]))
        self.enterContext(mock.patch("xray_vps_manager.core.process.tcp_port_in_use", return_value=False))

    @contextmanager
    def commands(self):
        with redirect_stdout(StringIO()):
            yield

    def add_client(self, name: str) -> None:
        client_command.cmd_add(name, prompt_for_access=False, connection_tag="vless-reality")

    def choose_country(self, name: str, tag: str) -> None:
        db = client_repository.load_db_sql()
        db["clients"][name].update(selectedCascadeTag=tag, cascadeSelectionMode="manual")
        client_repository.save_db(db)
        client_command.cmd_sync_routes()

    def stored(self) -> tuple:
        config = routing_lock_tests.stored_config(self.root)
        db = client_repository.load_db_sql(db_path=self.root / "manager.db")
        return config, db

    def test_use_moves_only_auto_after_reload_and_repeated_sync(self):
        """VIREI-235: у старого и нового закрепления тот же исходный тег, что и у авто."""
        with self.commands():
            for name in ("alice", "bob", "legacy", "stale"):
                self.add_client(name)
        with database.write_session() as conn:
            conn.execute("UPDATE clients SET extra_json = '{}' WHERE name = 'legacy'")
            conn.execute("UPDATE clients SET extra_json = '{}', selected_cascade_tag = 'cascade-gone' WHERE name = 'stale'")
            conn.execute("UPDATE cascade_routes SET country = 'Германия' WHERE tag = 'cascade-main'")
            conn.execute("UPDATE cascade_routes SET country = 'Нидерланды' WHERE tag = 'cascade-backup'")
        original = self.box.paths.config.read_bytes()
        before = self.box.db_rows("clients", "cascade_routes")
        stats = (str(self.box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
        self.box.processes.script({stats: self.box.processes.ok('{"stat": []}')})
        result = self.box.run_cli("client", "list")
        self.assertEqual(result.exit_code, 0, result.stderr)
        table = result.stdout.partition("Credentials")[0]
        countries = {row.split("|")[1].strip(): row.split("|")[4].strip()
                     for row in table.splitlines() if row.startswith("| ") and not row.startswith("| NAME ")}
        self.assertEqual(countries, {"bob": "Авто (Германия)", "alice": "Авто (Германия)",
                                     "legacy": "Германия", "stale": "Авто (Германия)"})
        self.assertEqual(self.box.db_rows("clients", "cascade_routes"), before)
        result = self.box.run_cli("client", "route", "alice", "Германия")
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(self.box.paths.config.read_bytes(), original)
        self.assertEqual(self.stored()[1]["clients"]["stale"]["selectedCascadeTag"], "cascade-gone")
        with self.commands():
            set_cascade.cmd_use(["backup"])
        expected = {"alice": "cascade-main", "bob": "cascade-backup", "legacy": "cascade-main", "stale": "cascade-backup"}
        for _ in range(2):
            config, db = self.stored()
            self.assertEqual(client_outbounds(config, db), expected)
            self.assertEqual(selected_countries(db), expected)
            self.assertEqual({name: entry.get("cascadeSelectionMode") for name, entry in db["clients"].items()},
                             {"alice": "manual", "bob": "auto", "legacy": None, "stale": "auto"})
            with self.commands():
                client_command.cmd_sync_routes()
            self.assertEqual(self.stored(), (config, db))

    def test_removed_pin_during_warp_is_auto_even_after_readding_the_tag(self):
        with self.commands():
            self.add_client("alice")
            self.choose_country("alice", "cascade-backup")
            warp.cmd_enable()
        before = self.box.db_rows("clients", "cascade_routes")
        for choice in ("auto", "cascade-backup"):
            self.assertEqual(self.choose_country_refused("alice", choice), (1, [ROUTE_REFUSED_ERROR], []))
        self.assertEqual(self.box.db_rows("clients", "cascade_routes"), before)
        result = self.box.run_cli("cascade", "remove", "backup")
        self.assertEqual(result.exit_code, 0, result.stderr)
        config, db = self.stored()
        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(db["clients"]["alice"]["cascadeSelectionMode"], "auto")
        self.assertEqual(selected_countries(db), {"alice": ""})
        result = self.box.run_cli("cascade", "add", "backup", stdin=VLESS_LINK + "\n")
        self.assertEqual(result.exit_code, 0, result.stderr)
        with self.commands():
            warp.cmd_disable()
        self.assertEqual(client_outbounds(*self.stored()), {"alice": "cascade-main"})
        with self.commands():
            set_cascade.cmd_use(["backup"])
        self.assertEqual(client_outbounds(*self.stored()), {"alice": "cascade-backup"})

    def test_imported_tag_keeps_pin_across_direct_warp_sync_and_restore(self):
        with self.commands():
            self.add_client("alice")
            self.add_client("bob")
            self.choose_country("alice", "cascade-backup")
            set_cascade.cmd_disable()
        config, _ = self.stored()
        for outbound in config["outbounds"]:
            if cascade_config.is_cascade_tag(outbound.get("tag")):
                outbound["Tag"] = outbound.pop("tag")
                outbound["TAG"] = None
        self.box.paths.config.write_text(json.dumps(config))
        for warp_enabled in (False, True):
            with self.subTest(warp_enabled=warp_enabled), self.commands():
                if warp_enabled:
                    warp.cmd_enable()
                before = self.box.paths.config.read_bytes()
                for _ in range(2):
                    client_command.cmd_sync_routes()
                    config, db = self.stored()
                    self.assertEqual(selected_countries(db)["alice"], "cascade-backup")
                    self.assertEqual(db["clients"]["alice"]["cascadeSelectionMode"], "manual")
                    self.assertEqual(client_rule_tags(config), [])
                    self.assertEqual(self.box.paths.config.read_bytes(), before)
                if warp_enabled:
                    warp.cmd_disable()
                else:
                    set_cascade.cmd_use(["main"])
                self.assertEqual(client_outbounds(*self.stored()), {"alice": "cascade-backup", "bob": "cascade-main"})

        result = self.box.run_cli("cascade", "remove", "backup")
        self.assertEqual(result.exit_code, 0, result.stderr)
        config, db = self.stored()
        self.assertFalse(any(item.get("Tag") == "cascade-backup" for item in config["outbounds"]))
        self.assertEqual(db["clients"]["alice"]["cascadeSelectionMode"], "auto")
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-main", "bob": "cascade-main"})

    def test_remove_cascade_drops_only_its_fallback_and_keeps_other_clients_routes(self):
        with self.commands():
            self.add_client("alice")
            self.add_client("bob")
            self.choose_country("alice", "cascade-backup")
        config, db = self.stored()
        for name in ("spare", "extra"):
            add_cascade(config, name)
        managed = {item["tag"]: item for item in config["routing"]["balancers"]}
        alice = client_routes.client_balancer_tag("alice", db["clients"]["alice"])
        bob = client_routes.client_balancer_tag("bob", db["clients"]["bob"])
        managed[alice]["fallbackTag"] = "cascade-spare"
        managed[bob]["fallbackTag"] = "cascade-backup"
        self.box.paths.config.write_text(json.dumps(config))
        expected = {"alice": "cascade-backup", "bob": "cascade-main"}
        for obsolete in ("spare", "extra"):
            result = self.box.run_cli("cascade", "remove", obsolete)
            self.assertEqual(result.exit_code, 0, result.stderr)
            applied, db = self.stored()
            balancers = {item["tag"]: item for item in applied["routing"]["balancers"]}
            self.assertNotIn("cascade-" + obsolete, cascade_config.cascade_tags(applied))
            self.assertNotIn("fallbackTag", balancers[alice])
            self.assertEqual(balancers[bob], managed[bob])
            self.assertEqual(applied["routing"]["rules"], config["routing"]["rules"])
            self.assertEqual(client_outbounds(applied, db), expected)
            self.assertEqual(selected_countries(db), expected)

    def test_warp_keeps_clients_on_warp_and_disable_restores_their_countries(self) -> None:
        with self.commands():
            self.add_client("alice")
            self.add_client("bob")
            self.choose_country("bob", "cascade-backup")
            warp.cmd_enable()
            # Запись client-DB при включённом WARP: новый клиент (минутный таймер пишет так же).
            self.add_client("carol")

        config, db = self.stored()
        self.assertEqual(config["outbounds"][0]["tag"], "direct")
        self.assertIn("carol", db["clients"])
        self.assertEqual(client_outbounds(config, db), {"alice": "warp-out", "bob": "warp-out", "carol": "warp-out"})
        self.assertEqual(client_rule_tags(config), [])

        with self.commands():
            warp.cmd_disable()

        config, db = self.stored()
        self.assertEqual(cascade_config.current_catchall_tag(config), "cascade-main")
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-main", "bob": "cascade-backup", "carol": "cascade-main"})
        self.assertEqual(selected_countries(db), {"alice": "cascade-main", "bob": "cascade-backup", "carol": "cascade-main"})

    def test_warp_restores_client_routes_with_later_user_catchall(self):
        with self.commands():
            self.add_client("alice")
            self.choose_country("alice", "cascade-backup")
            config, db = self.stored()
            config["outbounds"].append({"tag": "office-egress", "protocol": "freedom"})
            cascade_config.append_catchall_route(config, "office-egress")
            self.box.paths.config.write_text(json.dumps(config))
            self.assertEqual(client_outbounds(config, db), {"alice": "cascade-backup"})
            warp.cmd_enable()
            config, db = self.stored()
            self.assertEqual(client_outbounds(config, db), {"alice": "warp-out"})
            warp.cmd_disable()

        config, db = self.stored()
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-backup"})
        self.assertEqual(config["routing"]["rules"][-1]["outboundTag"], "office-egress")
        original_common_rules = [rule for rule in config["routing"]["rules"]
                                 if not client_routes.is_client_balancer_tag(rule.get("balancerTag"))]

        result = self.box.run_cli("client", "add", "bob", "0", "--connection", "vless-reality")

        self.assertEqual(result.exit_code, 0, result.stderr)
        added, db = self.stored()
        expected_cascades = {"alice": "cascade-backup", "bob": "cascade-main"}
        self.assertEqual(client_outbounds(added, db), expected_cascades)
        self.assertEqual(selected_countries(db), expected_cascades)
        self.assertEqual([rule for rule in added["routing"]["rules"]
                          if not client_routes.is_client_balancer_tag(rule.get("balancerTag"))], original_common_rules)

        result = self.box.run_cli("client", "sync-routes")

        self.assertEqual(result.exit_code, 0, result.stderr)
        synced, db = self.stored()
        self.assertEqual(synced["routing"], added["routing"])
        self.assertEqual(client_outbounds(synced, db), expected_cascades)

        client_routes.remove_all_client_route_config(synced)
        self.box.paths.config.write_text(json.dumps(synced))
        result = self.box.run_cli("client", "sync-routes")
        self.assertEqual(result.exit_code, 0, result.stderr)
        repaired, db = self.stored()
        self.assertEqual(repaired["routing"], added["routing"])
        self.assertEqual(client_outbounds(repaired, db), expected_cascades)

    def test_warp_preserves_conditional_tcp_udp_rule_for_one_client(self):
        with self.commands():
            self.add_client("alice")
            self.add_client("bob")
            set_cascade.cmd_disable()
            config, db = self.stored()
            user_rule = {
                "type": "field", "network": "tcp,udp", "outboundTag": "direct",
                "user": client_credentials.client_emails("alice", db["clients"]["alice"]),
                "ruleTag": "alice-direct",
            }
            config["routing"]["rules"].append(user_rule)
            self.box.paths.config.write_text(json.dumps(config))
            initial_rules = config["routing"]["rules"]
            warp.cmd_enable()

        config, db = self.stored()
        self.assertEqual(config["routing"]["rules"][:-1], initial_rules)
        self.assertTrue(cascade_config.is_xray_catchall_rule(config["routing"]["rules"][-1], "warp-out"))
        self.assertEqual(client_outbounds(config, db), {"alice": "direct", "bob": "warp-out"})

        with self.commands():
            warp.cmd_disable()

        config, db = self.stored()
        self.assertEqual(config["routing"]["rules"], initial_rules)
        self.assertEqual(client_outbounds(config, db), {"alice": "direct", "bob": "direct"})

    def assert_warp_disable_compensates(self, interrupt, exit_code, *, after_commit):
        with self.commands():
            self.add_client("alice")
            self.choose_country("alice", "cascade-backup")
            warp.cmd_enable()
            self.add_client("carol")
        with database.write_session() as connection:
            sqlite_settings.set_metadata(connection, "fixture.unrelated", "keep")
            connection.execute(
                "UPDATE manager_metadata SET updated_at = ? WHERE key = ?",
                ("2000-01-01T00:00:00Z", warp_routing.PREVIOUS_CATCHALL_KEY),
            )
        config_path = self.box.paths.config
        original = config_path.read_bytes().rstrip() + b"\n\n"
        config_path.write_bytes(original)
        tables = ("manager_metadata", "clients", "client_credentials", "cascade_routes", "reality_connections")
        original_rows = self.box.db_rows(*tables)
        write_session = database.write_session
        interrupted = False

        def interrupt_once():
            nonlocal interrupted
            if interrupted:
                return
            interrupted = True
            config, db = self.stored()
            self.assertEqual(cascade_config.current_catchall_tag(config), "cascade-main")
            stored = "cascade-main" if after_commit else ""
            self.assertEqual(db["clients"]["carol"].get("selectedCascadeTag", ""), stored)
            with database.session() as connection:
                history = sqlite_settings.get_metadata(connection, warp_routing.PREVIOUS_CATCHALL_KEY)
            self.assertEqual(history, "" if after_commit else '"cascade-main"')
            interrupt()

        @contextmanager
        def interrupt_write(*args, **kwargs):
            if not after_commit:
                interrupt_once()
            with write_session(*args, **kwargs) as connection:
                yield connection
            if after_commit:
                interrupt_once()

        with mock.patch.object(database, "write_session", side_effect=interrupt_write):
            result = self.box.run_cli("warp", "disable")

        self.assertTrue(interrupted)
        self.assertEqual(result.exit_code, exit_code, result.stderr)
        self.assertEqual(config_path.read_bytes(), original)
        self.assertEqual(self.box.db_rows(*tables), original_rows)

        result = self.box.run_cli("warp", "disable")
        self.assertEqual(result.exit_code, 0, result.stderr)
        config, db = self.stored()
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-backup", "carol": "cascade-main"})
        with database.session() as connection:
            self.assertEqual(sqlite_settings.get_metadata(connection, "fixture.unrelated"), "keep")
            self.assertIsNone(sqlite_settings.get_metadata_record(connection, warp_routing.PREVIOUS_CATCHALL_KEY))

    def test_warp_disable_compensates_keyboard_interrupt_after_commit(self):
        def cancel():
            raise KeyboardInterrupt

        self.assert_warp_disable_compensates(cancel, 130, after_commit=True)

    def test_cascade_disable_keeps_clients_direct_until_cascade_is_used_again(self) -> None:
        """VIREI-235: alice и carol в авто получают backup при возврате каскада."""
        with self.commands():
            self.add_client("alice")
            self.add_client("bob")
            self.choose_country("bob", "cascade-backup")
            set_cascade.cmd_disable()
            self.add_client("carol")

        config, db = self.stored()
        self.assertEqual(client_outbounds(config, db), {"alice": "direct", "bob": "direct", "carol": "direct"})
        self.assertEqual(client_rule_tags(config), [])

        with self.commands():
            set_cascade.cmd_use(["backup"])

        config, db = self.stored()
        self.assertEqual(client_outbounds(config, db), {"alice": "cascade-backup", "bob": "cascade-backup", "carol": "cascade-backup"})

    def test_warp_disable_without_client_db_preserves_enabled_config(self) -> None:
        """VIREI-125: необходимая БД недоступна — отказ до записи, без WARN-успеха."""
        with self.commands():
            self.add_client("alice")
            warp.cmd_enable()
        before = (self.root / "config.json").read_bytes()
        missing = SQLiteReadUnavailable("SQLite manager database is missing.")
        with self.commands(), mock.patch.object(client_repository, "load_db_sql", side_effect=missing):
            with self.assertRaises(SQLiteReadUnavailable):
                warp.cmd_disable()
        self.assertEqual((self.root / "config.json").read_bytes(), before)
        config, db = self.stored()
        self.assertEqual(cascade_config.current_catchall_tag(config), "warp-out")

    def leave_client_rule_under_warp(self) -> None:
        """config.json прежней версии: WARP включён, а правило клиента осталось перед catch-all warp-out."""
        config = routing_lock_tests.stored_config(self.root)
        cascade_config.remove_managed_catchall_routes(config)
        cascade_config.append_catchall_route(config, warp_config.WARP_OUTBOUND_TAG)
        (self.root / "config.json").write_text(json.dumps(config))

    def choose_country_refused(self, name: str, tag: str) -> tuple:
        """`xray-client route`, когда работающий Xray ещё держит balancer клиента: `api bo` прошёл бы успешно."""
        start = len(self.box.processes.calls)
        stderr = StringIO()
        with self.commands(), redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                client_command.cmd_route(name, tag)
        commands = [" ".join(command[1:3]) for command in self.box.processes.calls[start:]]
        return raised.exception.code, stderr.getvalue().splitlines(), commands

    def test_country_choice_under_warp_keeps_leftover_rule_for_sync_routes(self) -> None:
        """65-R01: `xray-client route` при WARP не трогает config.json, client-DB и работающий Xray.

        Правило прежней версии остаётся в config.json: `xray-warp status` о нём предупреждает,
        а `xray-client sync-routes` снимает его с перезапуском Xray.
        """
        with self.commands():
            self.add_client("alice")
        self.leave_client_rule_under_warp()
        before = (self.root / "config.json").read_text()

        code, stderr, commands = self.choose_country_refused("alice", "cascade-backup")

        self.assertEqual((code, stderr, commands), (1, [ROUTE_REFUSED_ERROR], []))
        self.assertEqual((self.root / "config.json").read_text(), before)
        self.assertEqual(selected_countries(self.stored()[1]), {"alice": "cascade-main"})
        self.assertEqual(warp_status_lines(self.root)[-1], WARP_STALE_RULES_WARN.format(count=1))

        restarts = []
        self.box.processes.script({"systemctl restart xray": lambda *_a, **_kw: (
            restarts.append("restart") or self.box.processes.ok()
        )})
        with self.commands():
            client_command.cmd_sync_routes()

        config, db = self.stored()
        self.assertEqual(client_rule_tags(config), [])
        self.assertEqual(client_outbounds(config, db), {"alice": "warp-out"})
        self.assertEqual(restarts, ["restart"])

    def test_country_choice_after_cascade_disable_changes_nothing(self) -> None:
        with self.commands():
            self.add_client("alice")
            set_cascade.cmd_disable()
        before = (self.root / "config.json").read_text()

        code, stderr, commands = self.choose_country_refused("alice", "cascade-backup")

        self.assertEqual((code, stderr, commands), (1, [ROUTE_REFUSED_ERROR], []))
        self.assertEqual((self.root / "config.json").read_text(), before)
        self.assertEqual(selected_countries(self.stored()[1]), {"alice": "cascade-main"})


class WarpCancellationSignalTests(unittest.TestCase):
    def test_warp_disable_compensates_signals_at_sqlite_boundary(self):
        child = """
import signal
import sys
import unittest
from tests.test_client_routes_catchall import ClientDbWriteCommandTests

class SignalCase(ClientDbWriteCommandTests):
    def runTest(self):
        signum = signal.Signals(int(sys.argv[1]))
        prior = signal.getsignal(signum)
        after_commit = sys.argv[2] == 'after'
        self.assert_warp_disable_compensates(lambda: signal.raise_signal(signum), 128 + signum,
                                            after_commit=after_commit)
        self.assertEqual(signal.getsignal(signum), prior)

result = unittest.TextTestRunner().run(unittest.TestSuite((SignalCase(),)))
raise SystemExit(not result.wasSuccessful())
"""
        for signum, stage in ((signal.SIGTERM, "before"), (signal.SIGHUP, "after")):
            with self.subTest(signum=signum, stage=stage):
                result = subprocess.run([sys.executable, "-c", child, str(signum), stage],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
