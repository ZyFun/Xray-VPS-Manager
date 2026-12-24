import hashlib
import json
import subprocess
import sys
from contextlib import contextmanager
from copy import deepcopy
from unittest import TestCase, mock
import sqlite3

from tests.support.sandbox import ProcessResult, Sandbox
from tests.test_routing_apply_compensation import free_lock, runtime
from xray_vps_manager.activity import blocklist as activity
from xray_vps_manager.commands import manager_update
from xray_vps_manager.routing import blocklist as current_rules, blocklist_history as history, blocklist_rollback as rollback
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import settings
from xray_vps_manager.core.locks import manager_update_lock
from xray_vps_manager.core.errors import ApplyConfigError, ConflictError, StateError
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.apply import ApplyResult

ITEMS = [{"value": "blocked.example", "kind": "domain"}, {"value": "192.0.2.21", "kind": "ip"}]
DOMAIN = {"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "blocked"}
IP = {"type": "field", "ip": ["192.0.2.21"], "outboundTag": "blocked"}
CUSTOM = {"type": "field", "inboundTag": ["office"], "domain": ["domain:allowed.example"], "outboundTag": "direct"}
CATCHALL = {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}


def scoped(rule, selector):
    field = "ip" if "ip" in rule else "domain"
    if selector == "user":
        return {**rule, "user": ["regexp:.+"], "ruleTag": f"manager-blocklist-user-{field}"}
    return {**rule, "inboundTag": ["office"], "ruleTag": f"manager-blocklist-inbound-{field}"}


def save_owned(rules):
    with database.write_session() as connection:
        settings.set_metadata(connection, history.KEY, json.dumps({"version": 1, "rules": rules}))
        return settings.get_metadata_record(connection, history.KEY)


def certify(box, version):
    digest = hashlib.sha256(box.paths.config.read_bytes()).hexdigest()
    return history.certify_source(box.paths.config, box.paths.manager_db, version, digest)


def current_owned(box):
    with database.session() as connection:
        return history.read(connection, box.paths.config.read_bytes(), allow_return=True)[1]


BACKUP_ID = {"name": "original-335", "sha256": "a" * 64}


def recover_writer(target, restore, *, backup_id=BACKUP_ID, writer_version="3.3.5", **kwargs):
    rollback.recover_interrupted_writer(target, restore, backup_id=backup_id, writer_version=writer_version, **kwargs)


class BlocklistRollbackTests(TestCase):
    def test_recovering_335_cancels_only_the_proven_interrupted_handoff(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            written = current_owned(box)
            original = box.paths.config.read_bytes()
            record = save_owned(written)
            handoff = history.settle(record, handoff="3.3.4", rollback_proof=history.proof_for(original, written))
            for target, content in (("3.3.3", original), ("3.3.4", original + b"\n")):
                box.paths.config.write_bytes(content)
                with self.assertRaisesRegex(ConflictError, "прерванного перехода"):
                    recover_writer(target, lambda: self.fail("Конфликт пропустил замену пакета"))
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), handoff)
            box.paths.config.write_bytes(original)
            def restore():
                self.assertEqual(current_owned(box), written)
            recover_writer("3.3.4", restore)
            self.assertIsNone(current_rules.reconcile_xray_config())
            item, _ = current_rules.add_block("192.0.2.21")
            current_rules.delete_block(item["id"])
            self.assertEqual(current_owned(box), written)

    def test_failed_file_restore_retains_handoff_for_retry_after_operator_edit(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            written = current_owned(box)
            original = box.paths.config.read_bytes()
            handoff = history.settle(save_owned(written), handoff="3.3.4",
                                     rollback_proof=history.proof_for(original, written))
            def disk_full():
                raise OSError("disk full")
            with self.assertRaises(StateError) as failure:
                recover_writer("3.3.4", disk_full)
            self.assertIsInstance(failure.exception.__cause__, OSError)
            with database.session() as db:
                saved = json.loads(settings.get_metadata_record(db, history.KEY)[0])
                self.assertEqual(saved.pop("return335")["backup"], BACKUP_ID)
                self.assertEqual(saved, json.loads(handoff[0]))
            box.paths.config.write_bytes(original + b"\n")
            for live_version in (None, "3.3.5"):
                with self.assertRaises(ConflictError):
                    recover_writer("3.3.4", self.fail, live_version=live_version)

    def test_named_return_after_crash_between_before_marker_and_copy(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            owned = current_owned(box)
            original = box.paths.config.read_bytes()
            proof = history.proof_for(original, owned)
            record = history.settle(save_owned(owned), handoff="3.3.4", rollback_proof=proof)
            with database.write_session() as db:
                settings.set_metadata(db, history.KEY, json.dumps({**json.loads(record[0]), "before": proof["sha256"]}))
            copy = mock.Mock()
            recover_writer("3.3.4", copy)
            copy.assert_called_once_with()
            self.assertEqual(current_owned(box), owned)
            self.assertIsNone(current_rules.reconcile_xray_config())

    def test_partial_new_directory_keeps_confirmed_handoff_for_named_restore(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            owned = current_owned(box)
            original = box.paths.config.read_bytes()
            history.settle(save_owned(owned), handoff="3.3.4", rollback_proof=history.proof_for(original, owned))
            with self.assertRaisesRegex(ConflictError, "--rollback"):
                rollback.require_reinstall_without_handoff()
            box.paths.config.write_bytes(original + b"\n")
            with self.assertRaises(ConflictError):
                recover_writer("", self.fail, previous_writer=True)
            box.paths.config.write_bytes(original)
            restored = mock.Mock()
            recover_writer("", restored, previous_writer=True)
            restored.assert_called_once_with()
            self.assertEqual(current_owned(box), owned)
            rollback.require_reinstall_without_handoff()

    def test_named_return_checks_xray_before_installing_files_with_live_335(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            command = (str(box.paths.xray_bin), "run", "-test", "-config", str(box.paths.config))
            box.processes.script({command: ProcessResult(returncode=1, stderr="отклонён Xray")})
            copy = mock.Mock()
            with self.assertRaises(rollback.process.ProcessCommandError):
                recover_writer("", copy, live_version="3.3.5")
            copy.assert_not_called()

    def test_next_release_return_requires_version_from_the_current_update(self):
        with Sandbox() as box, runtime(box):
            original = box.paths.config.read_bytes()
            for attempted in (None, "3.3.7"):
                with self.subTest(attempted=attempted), self.assertRaises(ConflictError):
                    recover_writer("", self.fail, live_version="3.3.6", attempted_version=attempted)
            self.assertEqual(box.paths.config.read_bytes(), original)

    def test_interrupted_same_version_reinstall_preserves_source_until_first_sync(self):
        for writer in ("3.3.5", "3.3.6", "3.4.0"):
            with self.subTest(writer=writer), Sandbox() as box, runtime(box):
                _, marker = certify(box, "3.3.4")
                restored = mock.Mock()
                recover_writer(writer, restored, writer_version=writer)
                restored.assert_called_once_with()
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), marker)
                recover_writer("", restored, previous_writer=True, writer_version=writer)
                self.assertEqual(restored.call_count, 2)
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), marker)

    def test_source_does_not_confirm_unknown_old_or_interrupted_legacy_downgrade(self):
        with Sandbox() as box, runtime(box):
            _, marker = certify(box, "3.3.4")
            for target, previous_writer in (("3.3.6", False), ("3.3.4", True), ("3.3.3", True)):
                with self.subTest(target=target), self.assertRaisesRegex(ConflictError, "прерванного перехода"):
                    recover_writer(target, self.fail, previous_writer=previous_writer)
            with database.session() as db:
                self.assertEqual(settings.get_metadata_record(db, history.KEY), marker)

    def test_corrupt_proof_cannot_claim_operator_rule_by_index(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            confirmed = history.proof_for(original, [])
            for kind in ("rollback", "source"):
                for legacy in (True, False):
                    with self.subTest(kind=kind, legacy=legacy):
                        proof = {**confirmed, "indices": [len(config["routing"]["rules"]) - 1]}
                        if legacy:
                            del proof["selectionSha256"]
                        with database.write_session() as db:
                            settings.set_metadata(db, history.KEY, json.dumps({
                                "version": 1, "rules": [], "handoff": "3.3.4", kind: proof}))
                        with self.assertRaisesRegex(ConflictError, "привязка"):
                            recover_writer("", self.fail, previous_writer=True)
                        self.assertEqual(box.paths.config.read_bytes(), original)

    def test_obsolete_saved_rule_does_not_certify_legacy_index_even_on_recheck(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("active.example")
            operator = {**DOMAIN, "domain": ["domain:former.example"]}
            active = {**DOMAIN, "domain": ["domain:active.example"]}
            config = box.config()
            rules = config["routing"]["rules"]
            rules.extend([operator, active])
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            old = {"sha256": hashlib.sha256(original).hexdigest(), "indices": [rules.index(operator)]}
            for kind in ("source", "rollback"):
                with self.subTest(kind=kind), database.write_session() as db:
                    settings.set_metadata(db, history.KEY, json.dumps({
                        "version": 1, "rules": [operator], "handoff": "3.3.3", kind: old}))
                with self.assertRaises(ConflictError):
                    recover_writer("", self.fail, previous_writer=True)
                with self.assertRaises(ConflictError):
                    certify(box, "3.3.3")
                self.assertEqual(box.paths.config.read_bytes(), original)

    def test_legacy_empty_source_survives_partial_reinstall_until_first_sync(self):
        for version in ("3.3.3", "3.3.4"):
            with self.subTest(version=version), Sandbox() as box, runtime(box):
                original = box.paths.config.read_bytes()
                source = {"sha256": hashlib.sha256(original).hexdigest(), "indices": []}
                with database.write_session() as db:
                    settings.set_metadata(db, history.KEY, json.dumps({
                        "version": 1, "rules": None, "handoff": version, "source": source}))
                    marker = settings.get_metadata_record(db, history.KEY)
                restored = mock.Mock()
                recover_writer("", restored, previous_writer=True)
                restored.assert_called_once_with()
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), marker)
                current_rules.reconcile_xray_config()
                self.assertEqual(current_owned(box), [])

    def test_original_335_policy_is_applied_as_part_of_named_restore(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            initial = current_owned(box)
            config = box.config()
            bypass = {**CUSTOM, "domain": DOMAIN["domain"]}
            config["routing"]["rules"].insert(1, bypass)
            legacy = []
            blocklist.prepare_legacy_rules(config, ITEMS[:1], ITEMS[:1], owned=initial, written=legacy)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            history.settle(save_owned(legacy), handoff="3.3.3", rollback_proof=history.proof_for(original, legacy))
            def restore():
                self.assertEqual(box.paths.config.read_bytes(), original)
            recover_writer("3.3.3", restore)
            active = current_owned(box)
            self.assertTrue(active)
            self.assertLess(box.config()["routing"]["rules"].index(active[0]), box.config()["routing"]["rules"].index(bypass))
            self.assertIsNone(current_rules.reconcile_xray_config())

    def test_restart_failure_can_only_resume_with_same_backup_config_and_ownership(self):
        with Sandbox() as box, runtime(box):
            for item in ITEMS:
                current_rules.add_block(item["value"])
            config = box.config()
            bypass = {**CUSTOM, "domain": DOMAIN["domain"]}
            config["routing"]["rules"].insert(1, bypass)
            legacy = []
            blocklist.prepare_legacy_rules(config, ITEMS, ITEMS, owned=current_owned(box), written=legacy)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            handoff = history.settle(save_owned(legacy), handoff="3.3.3",
                                     rollback_proof=history.proof_for(original, legacy))
            copy = mock.Mock()
            with mock.patch("xray_vps_manager.xray.apply._restart_checked",
                            side_effect=[subprocess.CalledProcessError(1, "systemctl"), None]):
                with self.assertRaises(ApplyConfigError):
                    recover_writer("", copy, live_version="3.3.3", protected_handoff=("3.3.3", handoff))
            copy.assert_called_once_with()
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(rollback.pending_return(), ("3.3.3", BACKUP_ID))
            with self.assertRaises(ConflictError):
                current_rules.reconcile_xray_config()
            for wrong in ({**BACKUP_ID, "name": "other"}, {**BACKUP_ID, "sha256": "b" * 64}):
                with self.assertRaises(ConflictError):
                    recover_writer("", self.fail, live_version="3.3.5", backup_id=wrong)
            box.paths.config.write_bytes(original + b"\n")
            with self.assertRaises(ConflictError):
                recover_writer("", self.fail, live_version="3.3.5")
            box.paths.config.write_bytes(original)
            with database.write_session() as db:
                saved = settings.get_metadata_record(db, history.KEY)
                data = json.loads(saved[0])
                settings.set_metadata(db, history.KEY, json.dumps({**data, "rules": []}))
            with self.assertRaises(ConflictError):
                recover_writer("", self.fail, live_version="3.3.5")
            with database.write_session() as db:
                settings.restore_metadata_record(db, history.KEY, saved)
            recover_writer("", copy, live_version="3.3.5")
            self.assertEqual(copy.call_count, 2)
            self.assertIsNone(rollback.pending_return())
            self.assertIsNone(current_rules.reconcile_xray_config())
            rules = box.config()["routing"]["rules"]
            self.assertTrue(any("ip" in rule for rule in current_owned(box)))
            self.assertLess(next(i for i, rule in enumerate(rules) if rule in current_owned(box) and "domain" in rule),
                            rules.index(bypass))

    def test_cancel_either_side_of_sqlite_confirmation_keeps_installed_config(self):
        for committed in (False, True):
            with self.subTest(committed=committed), Sandbox() as box, runtime(box):
                current_rules.add_block("blocked.example")
                config = box.config()
                config["routing"]["rules"].insert(1, {**CUSTOM, "domain": DOMAIN["domain"]})
                legacy = []
                blocklist.prepare_legacy_rules(config, ITEMS[:1], ITEMS[:1], owned=current_owned(box), written=legacy)
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes()
                history.settle(save_owned(legacy), handoff="3.3.3", rollback_proof=history.proof_for(original, legacy))
                finish = history.finish_return
                def interrupt(*args):
                    if committed:
                        finish(*args)
                    raise KeyboardInterrupt
                with mock.patch.object(history, "finish_return", interrupt), self.assertRaises(KeyboardInterrupt):
                    recover_writer("3.3.3", mock.Mock())
                self.assertNotEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(rollback.pending_return() is None, committed)
                if not committed:
                    recover_writer("", mock.Mock(), live_version="3.3.5")
                self.assertIsNone(current_rules.reconcile_xray_config())

    def test_external_config_edit_during_sqlite_prepare_stops_before_file_restore(self):
        with Sandbox() as box, runtime(box):
            original = box.paths.config.read_bytes()
            history.settle(save_owned([]), handoff="3.3.4", rollback_proof=history.proof_for(original, []))
            prepare = history.prepare_return
            def edit(*args):
                record = prepare(*args)
                box.paths.config.write_bytes(original + b"\n")
                return record
            with mock.patch.object(history, "prepare_return", edit), self.assertRaises(ConflictError):
                recover_writer("3.3.4", self.fail)
            self.assertEqual(box.paths.config.read_bytes(), original + b"\n")

    def test_prebound_backup_survives_aborted_return_and_is_removed_on_downgrade_success(self):
        for version in ("3.3.3", "3.3.4"):
            with self.subTest(version=version), Sandbox() as box, runtime(box):
                original = box.paths.config.read_bytes()
                bound = history.settle(save_owned([]), handoff=version, rollback_proof=history.proof_for(original, []),
                                       backup_id=BACKUP_ID)
                self.assertEqual(rollback.pending_return(), (version, BACKUP_ID))
                def cancel(db, key, value):
                    self.assertIsNotNone(json.loads(value)["return335"]["after"])
                    raise KeyboardInterrupt
                with mock.patch.object(settings, "set_metadata", cancel), self.assertRaises(KeyboardInterrupt):
                    recover_writer("", self.fail, live_version=version, protected_handoff=(version, bound))
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), bound)
                with self.assertRaises(ConflictError):
                    recover_writer("", self.fail, live_version=version, retry_version=version,
                                   backup_id={**BACKUP_ID, "name": "другая"})
                copy = mock.Mock()
                recover_writer("", copy, live_version=version, retry_version=version)
                copy.assert_called_once()
                self.assertIsNone(rollback.pending_return())
                original = box.paths.config.read_bytes()
                bound = history.settle(save_owned([]), handoff=version, rollback_proof=history.proof_for(original, []),
                                       backup_id=BACKUP_ID)
                rollback.complete_downgrade((version, bound))
                self.assertIsNone(rollback.pending_return())
                with database.session() as db:
                    self.assertEqual(json.loads(settings.get_metadata_record(db, history.KEY)[0])["handoff"], version)

    def test_final_record_survives_edit_or_storage_failure_inside_confirmation(self):
        for failure in ("edit", "full"):
            with self.subTest(failure=failure), Sandbox() as box, runtime(box):
                original = box.paths.config.read_bytes()
                history.settle(save_owned([]), handoff="3.3.4", rollback_proof=history.proof_for(original, []))
                store = settings.set_metadata
                def interrupt(db, key, value):
                    store(db, key, value)
                    if "return335" not in json.loads(value):
                        if failure == "edit":
                            box.paths.config.write_bytes(original + b"\n")
                        else:
                            raise sqlite3.OperationalError("database or disk is full")
                with mock.patch.object(settings, "set_metadata", interrupt), self.assertRaises(
                        ConflictError if failure == "edit" else StateError) as error:
                    recover_writer("3.3.4", mock.Mock())
                if failure == "full":
                    self.assertIn("database or disk is full", str(error.exception))
                with database.session() as db:
                    self.assertIn("return335", json.loads(settings.get_metadata_record(db, history.KEY)[0]))
                box.paths.config.write_bytes(original)
                recover_writer("", mock.Mock(), live_version="3.3.5")
                self.assertIsNone(rollback.pending_return())

    def test_successful_334_downgrade_clears_binding_after_client_expiry(self):
        from tests.test_client_access import client_item, reality_config
        from xray_vps_manager.clients.status import expire_due_clients
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            owned = current_owned(box)
            config = box.config()
            item = client_item("alice")
            config["inbounds"].extend(reality_config([dict(item)])["inbounds"])
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            bound = history.settle(save_owned(owned), handoff="3.3.4",
                                   rollback_proof=history.proof_for(original, owned), backup_id=BACKUP_ID)
            entry = {"id": item["id"], "enabled": True, "connection": "vless-reality",
                     "client": dict(item), "expiresAt": "2000-01-01T00:00:00Z"}
            self.assertEqual(expire_due_clients(config, {"clients": {"alice": entry}}).due_names, ["alice"])
            box.paths.config.write_text(json.dumps(config))
            expired = box.paths.config.read_bytes()
            self.assertNotEqual(original, expired)
            rollback.complete_downgrade(("3.3.4", bound))
            self.assertIsNone(rollback.pending_return())
            self.assertEqual(box.paths.config.read_bytes(), expired)
            self.assertEqual(current_owned(box), owned)

    def test_interrupt_after_binding_commit_preserves_verified_config(self):
        with Sandbox() as box, runtime(box):
            original = box.paths.config.read_bytes()
            candidate = box.config()
            candidate["log"] = {"loglevel": "warning"}
            write = history._write
            def cancel_after_commit(expected, value, path, **kwargs):
                record = write(expected, value, path, **kwargs)
                if isinstance(value, dict) and "return335" in value:
                    raise KeyboardInterrupt
                return record
            with mock.patch.object(history, "_write", cancel_after_commit), self.assertRaises(KeyboardInterrupt):
                history.apply(original, (save_owned([]), []), [],
                              lambda: rollback.apply_config(candidate, durable=True, expected_original=original),
                              handoff="3.3.3", backup_id=BACKUP_ID)
            self.assertEqual(rollback.pending_return(), ("3.3.3", BACKUP_ID))
            self.assertEqual(box.config(), candidate)
            recover_writer("", mock.Mock(), live_version="3.3.5")
            self.assertIsNone(rollback.pending_return())

    def test_edit_inside_or_after_binding_commit_stops_before_installation(self):
        for when in ("inside", "after"):
            with self.subTest(when=when), Sandbox() as box, runtime(box):
                original = box.paths.config.read_bytes()
                saved = save_owned([])
                command = (sys.executable, "-I", "-B", "-c", rollback._CHECK_334, str(box.root.parent))
                box.processes.script({command: box.processes.ok()})
                store = settings.set_metadata
                def edit(*args):
                    box.paths.config.write_bytes(original + b"\n")
                def write(db, key, value):
                    store(db, key, value)
                    if when == "inside" and "return335" in json.loads(value):
                        edit()
                with mock.patch.object(settings, "set_metadata", write), self.assertRaises(ConflictError):
                    with rollback.compatible_rollback(box.root, box.root, "3.3.4", backup_id=BACKUP_ID,
                            capture_handoff=edit if when == "after" else mock.Mock()):
                        self.fail("Изменённый конфиг пропустил установку пакета")
                self.assertEqual(box.paths.config.read_bytes(), original + b"\n")
                with database.session() as db:
                    self.assertEqual(settings.get_metadata_record(db, history.KEY), saved)

    def test_333_prepare_preserves_operator_edit_and_allows_next_sync(self):
        for when in ("before", "confirm"):
            with self.subTest(when=when), Sandbox() as box, runtime(box):
                current_rules.add_block("blocked.example")
                owned = current_owned(box)
                command = (sys.executable, "-I", "-B", "-c", rollback._CHECK_333, str(box.root.parent))
                box.processes.script({command: box.processes.ok()})
                store = settings.set_metadata
                def edit(db, key, value):
                    store(db, key, value)
                    data = json.loads(value)
                    if (when == "before" and "before" in data) or (when == "confirm" and "return335" in data):
                        cfg = box.config()
                        cfg.setdefault("log", {})["loglevel"] = "debug"
                        box.paths.config.write_text(json.dumps(cfg))
                with mock.patch.object(settings, "set_metadata", edit), self.assertRaises((ConflictError, ApplyConfigError)):
                    with rollback.compatible_rollback(box.root, box.root, "3.3.3", backup_id=BACKUP_ID,
                                                      capture_handoff=mock.Mock()):
                        self.fail("Внешняя правка пропустила установку 3.3.3")
                self.assertEqual(box.config()["log"]["loglevel"], "debug")
                self.assertIsNone(rollback.pending_return())
                self.assertIsNone(current_rules.reconcile_xray_config())
                self.assertEqual(current_owned(box), owned)

    def test_delete_cancelled_after_commit_restores_address_rules_and_config(self):
        with Sandbox() as box, runtime(box):
            item, _ = current_rules.add_block("blocked.example")
            owned = current_owned(box)
            original = box.paths.config.read_bytes()
            write = history._write
            def cancel(expected, value, path, **kwargs):
                installed = write(expected, value, path, **kwargs)
                if isinstance(value, dict) and value == {"version": 1, "rules": []}:
                    raise KeyboardInterrupt
                return installed
            with mock.patch.object(history, "_write", cancel), self.assertRaises(StateError) as cancelled:
                current_rules.delete_block(item["id"])
            self.assertEqual(cancelled.exception.exit_code, 130)
            self.assertEqual([entry["value"] for entry in activity.active_block_items()], ["blocked.example"])
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(current_owned(box), owned)

    def test_cancellation_on_update_lock_exit_keeps_completed_delete(self):
        from xray_vps_manager.xray import apply
        for edit in (False, True):
            with self.subTest(edit=edit), Sandbox() as box, runtime(box):
                item, _ = current_rules.add_block("blocked.example")
                @contextmanager
                def cancel_on_exit(**kwargs):
                    with manager_update_lock(**kwargs):
                        yield
                    raise KeyboardInterrupt
                store = settings.set_metadata
                def write(db, key, value):
                    store(db, key, value)
                    if edit and json.loads(value) == {"version": 1, "rules": []}:
                        box.paths.config.write_bytes(box.paths.config.read_bytes() + b"\n")
                with mock.patch.object(current_rules, "manager_update_lock", cancel_on_exit), \
                     mock.patch.object(settings, "set_metadata", write), \
                     mock.patch.object(apply, "_restart_checked", wraps=apply._restart_checked) as restart, \
                     self.assertRaises(KeyboardInterrupt):
                    current_rules.delete_block(item["id"])
                self.assertEqual(activity.active_block_items(), [])
                self.assertEqual(current_owned(box), [])
                self.assertEqual(json.loads(restart.call_args.args[0]), box.config())
                self.assertFalse(any("domain:blocked.example" in rule.get("domain", [])
                                     for rule in box.config()["routing"]["rules"]))

    def test_compensation_reloads_original_config_restored_by_operator(self):
        from xray_vps_manager.xray import apply
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            original = box.paths.config.read_bytes()
            owned = current_owned(box)
            store = settings.set_metadata
            def revert_file(db, key, value):
                store(db, key, value)
                if "return335" in json.loads(value):
                    box.paths.config.write_bytes(original)
            command = (sys.executable, "-I", "-B", "-c", rollback._CHECK_333, str(box.root.parent))
            box.processes.script({command: box.processes.ok()})
            with mock.patch.object(settings, "set_metadata", revert_file), \
                 mock.patch.object(apply, "_restart_checked", wraps=apply._restart_checked) as restart, \
                 self.assertRaises(ConflictError):
                with rollback.compatible_rollback(box.root, box.root, "3.3.3", backup_id=BACKUP_ID,
                                                  capture_handoff=mock.Mock()):
                    self.fail("Пакет установлен поверх изменившегося конфига")
            started = [call.args[0] for call in restart.call_args_list]
            self.assertEqual(len(started), 2)
            self.assertNotEqual(started[0], original)
            self.assertEqual(started[1], original)
            self.assertEqual(current_owned(box), owned)

    def test_changed_legacy_config_recovers_exec_stop_after_validation_before_restart(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            box.processes.script({(sys.executable, "-I", "-B", "-c", rollback._CHECK_333, str(box.root.parent)):
                                  box.processes.result()})
            original = box.paths.config.read_bytes()
            calls = []
            def recover():
                self.assertEqual(box.paths.config.read_bytes(), original)
                calls.append("recover")
            with mock.patch.object(rollback, "apply_config", wraps=rollback.apply_config) as apply:
                with rollback.compatible_rollback(box.root, box.root, "3.3.3", before_restart=recover):
                    self.assertEqual(calls, ["recover"])
                    self.assertEqual(apply.call_args.kwargs["before_install"], recover)
            self.assertNotEqual(box.paths.config.read_bytes(), original)

    def test_only_managed_rules_change_and_second_pass_preserves_result(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "outboundTag": "direct"}
        other = {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}
        for service_route in (service, {**service, "port": "443"}):
            with self.subTest(service=service_route):
                foreign = [CUSTOM, service_route, other, CATCHALL]
                config = {"inbounds": [{"tag": "telegram-bot-socks"}, {"tag": "office"}],
                          "routing": {"rules": list(foreign)}, "stats": {}, "newOption": True}
                blocklist.sync_blocklist_rules(config, ITEMS)
                expected = deepcopy(config)
                expected["routing"]["rules"] = [*foreign[:-1], DOMAIN, IP, CATCHALL]
                self.assertTrue(blocklist.prepare_legacy_rules(config, ITEMS, ITEMS))
                self.assertEqual(config, expected)
                self.assertFalse(blocklist.prepare_legacy_rules(config, ITEMS, ITEMS))

    def test_removed_or_expired_values_are_not_reinstalled(self):
        config = {"routing": {"rules": [scoped(DOMAIN, "user"), scoped(IP, "user"), CATCHALL]}}
        blocklist.prepare_legacy_rules(config, ITEMS, [ITEMS[1]], owned=list(config["routing"]["rules"][:-1]))
        self.assertEqual(config["routing"]["rules"], [IP, CATCHALL])

    def test_unknown_ownership_or_condition_refuses_without_editing(self):
        for user_rule in ({**scoped(DOMAIN, "user"), "port": "443"}, {**DOMAIN, "inboundTag": ["office"]},
                          {**DOMAIN, "domain": ["domain:blocked.example", "domain:custom.example"]},
                          {"type": "field", "localPort": "1234", "outboundTag": "blocked"}):
            with self.subTest(rule=user_rule):
                config = {"routing": {"rules": [scoped(IP, "user"), user_rule, CATCHALL]}}
                original = deepcopy(config)
                with self.assertRaises(ConflictError):
                    blocklist.prepare_legacy_rules(config, ITEMS, ITEMS)
                self.assertEqual(config, original)

    def test_unmarked_expired_domain_could_be_an_independent_operator_block(self):
        config = {"routing": {"rules": [CUSTOM, DOMAIN, CATCHALL]}}
        before = deepcopy(config)
        with self.assertRaises(ConflictError):
            blocklist.prepare_legacy_rules(config, ITEMS, [])
        self.assertEqual(config, before)
        config["routing"]["rules"][1] = {**DOMAIN, "ruleTag": "manager-blocklist-inbound-domain"}
        self.assertTrue(blocklist.prepare_legacy_rules(config, ITEMS, [], owned=[config["routing"]["rules"][1]]))
        self.assertEqual(config["routing"]["rules"], [CUSTOM, CATCHALL])

    def test_operator_plain_block_is_preserved_when_conditional_service_requires_only_scoped_rules(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"}
        config = {"inbounds": [{"tag": "telegram-bot-socks"}],
                  "routing": {"rules": [DOMAIN, scoped(DOMAIN, "user"), service, CATCHALL]}}
        before = deepcopy(config)
        with self.assertRaises(ConflictError):
            blocklist.prepare_legacy_rules(config, ITEMS, ITEMS)
        self.assertEqual(config, before)

    def test_normal_sync_preserves_an_independent_block_and_an_edited_reserved_tag(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"}
        for rules, active in (([CUSTOM, DOMAIN, CATCHALL], []),
                              ([DOMAIN, scoped(DOMAIN, "user"), service, CATCHALL], ITEMS),
                              ([{**scoped(DOMAIN, "user"), "port": "22"}, CATCHALL], ITEMS)):
            with self.subTest(rules=rules):
                config = {"inbounds": [{"tag": "telegram-bot-socks"}], "routing": {"rules": rules}}
                before = deepcopy(config)
                with self.assertRaises(ConflictError):
                    blocklist.sync_blocklist_rules(config, active, known_items=ITEMS)
                self.assertEqual(config, before)

    def test_legacy_keeps_comma_scalar_and_orders_managed_keys_as_333_does(self):
        manual = {**DOMAIN, "domain": "domain:blocked.example,domain:custom.example", "port": "443"}
        config = json.loads(json.dumps({"routing": {"rules": [manual, DOMAIN, IP, CATCHALL]}}, sort_keys=True))
        self.assertTrue(blocklist.prepare_legacy_rules(config, ITEMS, ITEMS))
        self.assertEqual(config["routing"]["rules"], [manual, DOMAIN, IP, CATCHALL])
        self.assertFalse(blocklist.prepare_legacy_rules(config, ITEMS, ITEMS))

    def test_archive_restore_is_excluded_through_package_replacement(self):
        with Sandbox() as box, runtime(box), mock.patch.object(rollback, "_prepare"):
            with rollback.compatible_rollback(box.root, box.root, "3.3.3") as release:
                self.assertFalse(free_lock(box.paths.manager_lock))
                release()
                self.assertTrue(free_lock(box.paths.manager_lock))

    def test_new_temporary_block_cannot_adopt_operator_rule(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            config["routing"]["rules"].insert(-1, DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            with self.assertRaisesRegex(ConflictError, "пользовательским правилом"):
                current_rules.add_block("blocked.example", duration="1h")
            self.assertEqual(activity.active_block_items(), [])
            self.assertIsNone(current_rules.reconcile_xray_config())
            self.assertEqual(box.paths.config.read_bytes(), original)

    def test_edited_inbound_filter_stops_sync_and_rollback(self):
        config = {"inbounds": [{"tag": "office"}, {"tag": "mobile"}],
                  "routing": {"rules": [CUSTOM, CATCHALL]}}
        blocklist.sync_blocklist_rules(config, ITEMS)
        rule = next(r for r in config["routing"]["rules"] if r.get("ruleTag") == "manager-blocklist-inbound-domain")
        rule["inboundTag"] = ["office"]
        snapshot = deepcopy(config)
        for check in (lambda: blocklist.sync_blocklist_rules(config, ITEMS),
                      lambda: blocklist.prepare_legacy_rules(config, ITEMS, ITEMS)):
            with self.assertRaises(ConflictError):
                check()
            self.assertEqual(config, snapshot)

    def test_first_delete_of_active_legacy_block_uses_database_before_deletion(self):
        with Sandbox() as box, runtime(box):
            item = activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            certify(box, "3.3.3")
            current_rules.delete_block(item["id"])
            self.assertEqual(activity.active_block_items(), [])
            self.assertNotIn(DOMAIN, box.config()["routing"]["rules"])

    def test_first_change_applies_only_the_final_rules_and_keeps_the_legacy_proof(self):
        for version in ("3.3.3", "3.3.4"):
            with self.subTest(version=version), Sandbox() as box, runtime(box):
                item = activity.add_block("blocked.example")
                config = box.config()
                config["routing"]["rules"].append(DOMAIN)
                original = json.dumps(config).encode()
                box.paths.config.write_bytes(original)
                certify(box, version)
                with mock.patch.object(current_rules, "apply_xray_config", wraps=current_rules.apply_xray_config) as apply:
                    _, backup = current_rules.delete_block(item["id"])
                    self.assertEqual(backup.read_bytes(), original)
                    self.assertNotIn(DOMAIN, apply.call_args.args[0]["routing"]["rules"])
                    self.assertEqual(current_owned(box), [])
                    apply.assert_called_once()
                    box.assert_restarted(1)
                    again, _ = current_rules.add_block("blocked.example")
                    current_rules.delete_block(again["id"])
                    self.assertIsNone(current_rules.reconcile_xray_config())
                    self.assertEqual(apply.call_count, 3)
                    box.assert_restarted(3)

    def test_interrupted_first_delete_can_be_completed_from_verified_source(self):
        for version in ("3.3.3", "3.3.4"):
            with self.subTest(version=version), Sandbox() as box, runtime(box):
                item = activity.add_block("blocked.example")
                config = box.config()
                config["routing"]["rules"].append(DOMAIN)
                box.paths.config.write_text(json.dumps(config))
                certify(box, version)
                reconcile = current_rules.reconcile_xray_config

                def stop_after_commit(**kwargs):
                    return reconcile(**kwargs) if kwargs.get("prepare_only") else None

                with mock.patch.object(current_rules, "reconcile_xray_config", side_effect=stop_after_commit):
                    current_rules.delete_block(item["id"])
                self.assertEqual(current_owned(box), [DOMAIN])
                self.assertEqual(activity.active_block_items(), [])
                box.assert_restarted(0)
                reconcile(periodic=True)
                self.assertNotIn(DOMAIN, box.config()["routing"]["rules"])
                self.assertEqual(current_owned(box), [])
                box.assert_restarted(1)

    def test_operator_write_after_block_precheck_keeps_his_config_and_compensates_database(self):
        with Sandbox() as box, runtime(box):
            original_add = activity.add_block

            def add_then_edit(*args, **kwargs):
                result = original_add(*args, **kwargs)
                config = box.config()
                config["routing"]["rules"].insert(-1, DOMAIN)
                box.paths.config.write_text(json.dumps(config))
                return result

            with mock.patch.object(activity, "add_block", side_effect=add_then_edit):
                with self.assertRaisesRegex(ConflictError, "изменилась"):
                    current_rules.add_block("blocked.example")
            self.assertEqual(activity.active_block_items(), [])
            self.assertIn(DOMAIN, box.config()["routing"]["rules"])
            box.assert_restarted(0)

    def test_permanent_operator_rule_survives_deleting_temporary_manager_rule(self):
        with Sandbox() as box, runtime(box):
            item, _ = current_rules.add_block("blocked.example")
            own = current_owned(box)
            self.assertTrue(own)
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            with self.assertRaises(ConflictError):
                blocklist.prepare_legacy_rules(config, ITEMS[:1], ITEMS[:1], owned=own)
            current_rules.delete_block(item["id"])
            self.assertIn(DOMAIN, box.config()["routing"]["rules"])
            self.assertEqual(current_owned(box), [])
            self.assertIsNone(current_rules.reconcile_xray_config())

    def test_changed_managed_rule_and_duplicate_refuse_even_after_topology_changes(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            own = current_owned(box)
            base = box.config()
            for duplicate in (False, True):
                config = deepcopy(base)
                rules = config["routing"]["rules"]
                if duplicate:
                    rules.append(deepcopy(own[0]))
                else:
                    rules[rules.index(own[0])]["inboundTag"] = ["office"]
                    rules.insert(1, {"type": "field", "inboundTag": ["telegram-bot-socks"],
                                     "port": "443", "outboundTag": "direct"})
                box.paths.config.write_text(json.dumps(config))
                original = box.paths.config.read_bytes()
                with self.assertRaises(ConflictError):
                    current_rules.reconcile_xray_config()
                with self.assertRaises(ConflictError):
                    blocklist.prepare_legacy_rules(config, ITEMS[:1], ITEMS[:1], owned=own)
                self.assertEqual(box.paths.config.read_bytes(), original)
                self.assertEqual(current_owned(box), own)

    def test_updated_topology_regenerates_owned_rules_and_records_only_generated_objects(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"}
        config = {"inbounds": [{"tag": "telegram-bot-socks"}, {"tag": "office"}],
                  "routing": {"rules": [CUSTOM, service, CATCHALL]}}
        previous = []
        blocklist.sync_blocklist_rules(config, ITEMS, written=previous)
        config["inbounds"].append({"tag": "mobile"})
        written = []
        blocklist.sync_blocklist_rules(config, ITEMS, owned=previous, written=written)
        self.assertNotIn(CUSTOM, written)
        self.assertIn(["mobile", "office"], [rule.get("inboundTag") for rule in written])
        self.assertTrue(all(rule in config["routing"]["rules"] for rule in written))

    def test_rejected_apply_preserves_confirmed_record_and_ambiguous_interruption_stops(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            with database.session() as connection:
                initial = settings.get_metadata_record(connection, history.KEY)
            original = box.paths.config.read_bytes()
            with mock.patch.object(current_rules, "apply_xray_config", side_effect=ConflictError("test")):
                with self.assertRaises(ConflictError):
                    current_rules.add_block("192.0.2.21")
            with database.session() as connection:
                self.assertEqual(settings.get_metadata_record(connection, history.KEY), initial)
            self.assertEqual(original, box.paths.config.read_bytes())
            interrupted = json.loads(initial[0])
            interrupted["before"] = "interrupted"
            with database.write_session() as connection:
                settings.set_metadata(connection, history.KEY, json.dumps(interrupted))
            with self.assertRaisesRegex(ConflictError, "прервано"):
                rollback._prepare(box.root)
            self.assertEqual(original, box.paths.config.read_bytes())

    def test_failed_copy_rebuilds_owned_rules_around_later_operator_edit(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            api = config["routing"]["rules"][0]
            config["routing"]["rules"] = [api, DOMAIN, IP, CUSTOM, CATCHALL]
            box.paths.config.write_text(json.dumps(config))
            for item in ITEMS:
                activity.add_block(item["value"])
            installed = save_owned([DOMAIN, IP])
            rollback._undo((ApplyResult(True, installed_bytes=b"previous bytes"), [DOMAIN, IP], None, installed))
            result = box.config()["routing"]["rules"]
            self.assertEqual([rule for rule in result if rule.get("outboundTag") != "blocked"],
                             [api, CUSTOM, CATCHALL])
            self.assertTrue(any(rule.get("ruleTag") for rule in result))
            box.assert_restarted(1)

    def test_failure_to_confirm_after_xray_restart_restores_both_stores(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            original = box.paths.config.read_bytes()
            with database.session() as connection:
                prior = settings.get_metadata_record(connection, history.KEY)
            write = history._write

            def fail_confirmation(expected, value, db_path, **kwargs):
                if isinstance(value, dict) and "before" not in value:
                    raise OSError("ошибка подтверждения SQLite")
                return write(expected, value, db_path, **kwargs)

            with mock.patch.object(history, "_write", side_effect=fail_confirmation):
                from xray_vps_manager.core.errors import StateError
                with self.assertRaises(StateError) as caught:
                    current_rules.add_block("192.0.2.21")
            self.assertIn("ошибка подтверждения SQLite", caught.exception.detail)
            self.assertEqual(box.paths.config.read_bytes(), original)
            with database.session() as connection:
                self.assertEqual(settings.get_metadata_record(connection, history.KEY), prior)
            self.assertEqual([item["value"] for item in activity.active_block_items()], ["blocked.example"])

    def test_retry_after_interruption_before_file_replacement_confirms_new_rules(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            owned = current_owned(box)
            original = box.paths.config.read_bytes()
            with database.write_session() as connection:
                settings.set_metadata(connection, history.KEY, json.dumps({
                    "version": 1, "rules": owned, "before": hashlib.sha256(original).hexdigest()}))
            current_rules.add_block("192.0.2.21")
            with database.session() as connection:
                record, confirmed = history.read(connection, box.paths.config.read_bytes())
            self.assertNotIn("before", json.loads(record[0]))
            self.assertEqual(len(confirmed), 2)
            self.assertTrue(all(rule in box.config()["routing"]["rules"] for rule in confirmed))

    def test_partial_legacy_rules_cannot_claim_operator_block_in_old_slot(self):
        config = {"routing": {"rules": [CUSTOM, DOMAIN, CATCHALL]}}
        before = deepcopy(config)
        with self.assertRaises(ConflictError):
            blocklist.prepare_legacy_rules(config, ITEMS, ITEMS)
        self.assertEqual(config, before)

    def test_unchanged_old_rules_are_written_once_before_tracking_topology(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            rules = config["routing"]["rules"]
            rules.insert(1, {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"})
            activity.add_block("blocked.example")
            blocklist.sync_blocklist_rules(config, ITEMS[:1])
            box.paths.config.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n")
            certify(box, "3.3.4")
            self.assertIsNotNone(current_rules.reconcile_xray_config())
            prior = current_owned(box)
            self.assertTrue(prior)
            self.assertIsNone(current_rules.reconcile_xray_config())
            from xray_vps_manager.xray.config import read_config_snapshot
            _, config = read_config_snapshot(box.paths.config)
            config["inbounds"].append({"tag": "mobile", "protocol": "socks", "listen": "127.0.0.1", "port": 11080})
            box.paths.config.write_text(json.dumps(config))
            current_rules.reconcile_xray_config()
            self.assertTrue(any("mobile" in rule.get("inboundTag", []) for rule in current_owned(box)))

    def test_reconcile_finishes_interrupted_record_before_unrelated_edit(self):
        with Sandbox() as box, runtime(box):
            current_rules.add_block("blocked.example")
            original = box.paths.config.read_bytes()
            rules = current_owned(box)
            with database.write_session() as connection:
                settings.set_metadata(connection, history.KEY, json.dumps({
                    "version": 1, "rules": rules, "before": hashlib.sha256(original).hexdigest()}))
            self.assertIsNone(current_rules.reconcile_xray_config())
            config = box.config()
            config.setdefault("log", {})["loglevel"] = "debug"
            box.paths.config.write_text(json.dumps(config))
            self.assertEqual(current_owned(box), rules)

    def test_return_from_old_writer_with_empty_saved_list_recognizes_old_domain(self):
        with Sandbox() as box, runtime(box):
            initial = save_owned([])
            history.settle(initial, handoff="3.3.3")
            item = activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            with self.assertRaisesRegex(ConflictError, "исходной версии"):
                current_rules.delete_block(item["id"])
            certify(box, "3.3.3")
            current_rules.delete_block(item["id"])
            self.assertEqual(current_owned(box), [])
            self.assertNotIn(DOMAIN, box.config()["routing"]["rules"])

    def test_first_delete_records_old_rules_before_deleting_sqlite_row(self):
        with Sandbox() as box, runtime(box):
            item = activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            certify(box, "3.3.3")
            delete = activity.delete_block
            def observe(*args, **kwargs):
                self.assertTrue(current_owned(box))
                return delete(*args, **kwargs)
            with mock.patch.object(activity, "delete_block", side_effect=observe):
                current_rules.delete_block(item["id"])
            self.assertEqual(current_owned(box), [])

    def test_334_handoff_refuses_simple_operator_rule_in_333_position(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"}
        config = {"inbounds": [{"tag": "telegram-bot-socks"}, {"tag": "office"}],
                  "routing": {"rules": [CUSTOM, service, CATCHALL]}}
        saved = []
        blocklist.sync_blocklist_rules(config, ITEMS[:1], written=saved)
        config["routing"]["rules"] = [CUSTOM, service, DOMAIN, CATCHALL]
        before = deepcopy(config)
        with self.assertRaises(ConflictError):
            blocklist.after_handoff(config, saved, "3.3.4", ITEMS[:1], ITEMS[:1])
        self.assertEqual(config, before)
        self.assertEqual(blocklist.after_handoff(config, [], "3.3.3", ITEMS[:1], ITEMS[:1]), [DOMAIN])

    def test_certification_refuses_reordering_independent_api_policy(self):
        with Sandbox() as box, runtime(box):
            config = box.config()
            rules = config["routing"]["rules"]
            api = next(r for r in rules if r.get("outboundTag") == "api")
            index = rules.index(api)
            rules[index:index] = [{**api, "port": "10085"}, {**api, "port": "9000", "outboundTag": "blocked"}]
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            with self.assertRaisesRegex(ConflictError, "API"):
                certify(box, "3.3.3")
            self.assertIsNone(current_owned(box))
            self.assertEqual(box.paths.config.read_bytes(), original)

    def test_repeated_334_accepts_api_restored_to_its_original_position(self):
        from xray_vps_manager.xray.config import ensure_api_rule_first
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            config = box.config()
            api = config["routing"]["rules"][0]
            api["InboundTag"] = api.pop("inboundTag")
            written = []
            blocklist.sync_blocklist_rules(config, ITEMS[:1], owned=[], written=written)
            self.assertTrue(ensure_api_rule_first(config))
            history.settle(save_owned(written), handoff="3.3.4")
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            certify(box, "3.3.4")
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(current_owned(box), written)

    def test_first_sync_collision_on_repeated_334_prevents_certification(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            config = {"inbounds": [{"tag": "telegram-bot-socks"}, {"tag": "office"}], "routing": {"rules": [
                {"type": "field", "user": ["alice"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["telegram-bot-socks"], "outboundTag": "direct"}, CATCHALL]}}
            written = []
            blocklist.sync_blocklist_rules(config, ITEMS[:1], owned=[], written=written)
            self.assertEqual(len(written), 3)
            self.assertEqual(written[-1], DOMAIN)
            prior = save_owned(written[:2])
            history.settle(prior, handoff="3.3.4")
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            with self.assertRaises(ConflictError):
                certify(box, "3.3.4")
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(current_owned(box), written[:2])

    def test_handoff_keeps_confirmed_filters_after_topology_changes(self):
        service = {"type": "field", "inboundTag": ["telegram-bot-socks"], "port": "443", "outboundTag": "direct"}
        config = {"inbounds": [{"tag": "telegram-bot-socks"}, {"tag": "office"}],
                  "routing": {"rules": [CUSTOM, service, CATCHALL]}}
        saved = []
        blocklist.sync_blocklist_rules(config, ITEMS, written=saved)
        config["inbounds"].append({"tag": "mobile"})
        self.assertEqual(blocklist.after_handoff(config, saved, "3.3.4", ITEMS, ITEMS), saved)

    def test_uncertified_old_rules_refuse_before_sync_delete_or_package_rollback(self):
        with Sandbox() as box, runtime(box):
            entries = [activity.add_block(item["value"]) for item in ITEMS]
            config = box.config()
            config["routing"]["rules"].extend([DOMAIN, IP])
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            for operation in (current_rules.reconcile_xray_config, lambda: current_rules.delete_block(entries[0]["id"]),
                              lambda: rollback._prepare(box.root, "3.3.3"),
                              lambda: recover_writer("", self.fail, live_version="3.3.5"),
                              lambda: recover_writer("3.3.3", self.fail)):
                with self.assertRaisesRegex(ConflictError, "исходной версии"):
                    operation()
            self.assertEqual(box.paths.config.read_bytes(), original)
            self.assertEqual(len(activity.active_block_items()), 2)
            self.assertIsNone(current_owned(box))
            box.assert_restarted(0)

    def test_source_proof_requires_exact_file_until_successful_application(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            _, marker = certify(box, "3.3.3")
            self.assertIsNone(json.loads(marker[0])["rules"])
            edited = json.loads(original)
            edited["routing"]["rules"].insert(0, CUSTOM)
            changed = json.dumps(edited).encode()
            box.paths.config.write_bytes(changed)
            with self.assertRaisesRegex(ConflictError, "после проверки"):
                current_rules.reconcile_xray_config()
            self.assertEqual(box.paths.config.read_bytes(), changed)
            box.paths.config.write_bytes(original)
            current_rules.reconcile_xray_config()
            with database.session() as connection:
                record, rules = history.read(connection, box.paths.config.read_bytes())
            self.assertEqual(set(json.loads(record[0])), {"version", "rules"})
            self.assertEqual(rules, [r for r in box.config()["routing"]["rules"] if r.get("ruleTag") in blocklist.CLIENT_BLOCK_TAGS])

    def test_retry_on_running_source_and_client_expiry_after_switch(self):
        with Sandbox() as box, runtime(box):
            item = activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            _, first = certify(box, "3.3.3")
            config["log"] = {"loglevel": "warning"}
            box.paths.config.write_text(json.dumps(config))
            _, fresh = certify(box, "3.3.3")
            self.assertNotEqual(first, fresh)
            config["inbounds"][0]["settings"] = {}
            box.paths.config.write_text(json.dumps(config))
            current_rules.delete_block(item["id"])
            self.assertEqual(box.config()["inbounds"][0]["settings"], {})
            self.assertNotIn(DOMAIN, box.config()["routing"]["rules"])

    def test_first_rollback_without_history_retains_the_actual_version(self):
        with Sandbox() as box, runtime(box):
            original = box.paths.config.read_bytes()
            box.processes.script({(sys.executable, "-I", "-B", "-c", rollback._CHECK_334, str(box.root.parent)):
                                  box.processes.ok()})
            with rollback.compatible_rollback(box.root, box.root, "3.3.4"):
                pass
            with rollback.compatible_rollback(box.root, box.root, "3.3.4"):
                pass
            with database.session() as connection:
                record, rules = history.read(connection, original)
            self.assertEqual(json.loads(record[0]), {"version": 1, "rules": None, "handoff": "3.3.4",
                                                   "rollback": history.proof_for(original, [])})
            self.assertIsNone(rules)

    def test_handoff_refuses_mixed_new_ip_and_operator_overlap(self):
        extra = {**DOMAIN, "domain": ["domain:blocked.example", "domain:another.example"]}
        config = {"routing": {"rules": [extra, DOMAIN, IP, CATCHALL]}}
        original = deepcopy(config)
        with self.assertRaises(ConflictError):
            blocklist.after_handoff(config, [DOMAIN], "3.3.3", ITEMS, ITEMS)
        self.assertEqual(original, config)

    def test_failed_delete_restores_hit_recorded_after_legacy_rules_were_acquired(self):
        from xray_vps_manager.db.repositories import activity_blocklist as repository
        with Sandbox() as box, runtime(box):
            item = activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            certify(box, "3.3.3")
            first, last = "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z"
            with database.write_session() as connection:
                repository.record_hit(connection, item["id"], "alice", first)
            reconcile = current_rules.reconcile_xray_config
            def after_check(**kwargs):
                if "removed_items" in kwargs:
                    raise ConflictError("отказ Xray")
                result = reconcile(**kwargs)
                with database.write_session() as connection:
                    repository.record_hit(connection, item["id"], "alice", last)
                return result
            with mock.patch.object(current_rules, "reconcile_xray_config", side_effect=after_check):
                with self.assertRaises(ConflictError):
                    current_rules.delete_block(item["id"])
            with database.session() as connection:
                _, hits = repository.snapshot_block(connection, item["id"])
                self.assertEqual((hits[0]["hits"], hits[0]["last_seen_at"]), (2, last))

    def test_timer_completes_addition_after_first_sqlite_commit_on_old_installation(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            certify(box, "3.3.3")
            reconcile = current_rules.reconcile_xray_config
            def defer_after_commit(**kwargs):
                if "removed_items" in kwargs:
                    return None
                return reconcile(**kwargs)
            with mock.patch.object(current_rules, "reconcile_xray_config", side_effect=defer_after_commit):
                current_rules.add_block("192.0.2.21")
            self.assertTrue(current_owned(box))
            self.assertFalse(any(r.get("ip") == IP["ip"] for r in box.config()["routing"]["rules"]))
            reconcile()
            self.assertTrue(any(r.get("ip") == IP["ip"] for r in current_owned(box)))

    def test_database_blocks_are_installed_when_config_has_no_blocked_rules(self):
        config = {"routing": {"rules": [CUSTOM, CATCHALL]}}
        self.assertTrue(blocklist.prepare_legacy_rules(config, ITEMS, ITEMS))
        self.assertEqual(config["routing"]["rules"], [CUSTOM, DOMAIN, IP, CATCHALL])

    def test_timer_defers_plain_rules_during_update_and_stale_process_refuses_after_replacement(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            original = box.paths.config.read_bytes()
            with manager_update_lock(purpose="rollback"):
                self.assertIsNone(current_rules.reconcile_xray_config(periodic=True))
            self.assertEqual(box.paths.config.read_bytes(), original)
            with mock.patch.object(rollback, "writer_installed", return_value=False):
                with self.assertRaises(ConflictError):
                    current_rules.reconcile_xray_config()
            self.assertEqual(box.paths.config.read_bytes(), original)
            box.assert_restarted(0)

    def test_rollback_refuses_old_package_that_would_change_current_routing_settings(self):
        with Sandbox() as box, runtime(box):
            original = box.paths.config.read_bytes()
            package = box.root / "backup/package/xray_vps_manager"
            box.processes.script({(sys.executable, "-I", "-B", "-c", rollback._CHECK_333, str(package.parent)):
                                  box.processes.result(1, stderr="domainStrategy")})
            with self.assertRaisesRegex(rollback.ValidationError, "несовместима") as failure:
                with rollback.compatible_rollback(package, package, "3.3.3"):
                    self.fail("замена пакета до проверки обратной совместимости")
            self.assertEqual(failure.exception.detail, "domainStrategy")
            self.assertEqual(box.paths.config.read_bytes(), original)
            box.assert_restarted(0)

    def test_334_checks_operator_rule_with_native_code_before_package_switch(self):
        with Sandbox() as box, runtime(box):
            activity.add_block("blocked.example")
            config = box.config()
            config["routing"]["rules"].append(DOMAIN)
            box.paths.config.write_text(json.dumps(config))
            save_owned([])
            package = box.root / "backup/package/xray_vps_manager"
            def reject(args, *, input_text, timeout):
                self.assertEqual(args[-2:], [rollback._CHECK_334, str(package.parent)])
                _, known, _, kept = json.loads(input_text)
                self.assertEqual(known[0]["value"], "blocked.example")
                self.assertIn(DOMAIN, kept)
                return box.processes.result(1, stderr="независимое правило")
            with mock.patch.object(rollback.process, "run", side_effect=reject):
                with self.assertRaisesRegex(rollback.ValidationError, "3.3.4"):
                    with rollback.compatible_rollback(package, package, "3.3.4"):
                        self.fail("замена до проверки старой синхронизации")
            self.assertEqual(current_owned(box), [])

    def test_xray_rejection_precedes_restoring_package_bundle_and_wrappers_even_with_no_test(self):
        with Sandbox() as box, runtime(box):
            for item in ITEMS:
                activity.add_block(item["value"])
            config = box.config()
            config["routing"]["rules"][1:1] = [scoped(DOMAIN, "user"), scoped(IP, "user")]
            box.paths.config.write_text(json.dumps(config))
            original = box.paths.config.read_bytes()
            package = box.root / "backup/package/xray_vps_manager"
            package.mkdir(parents=True)
            (package / "runner.py").touch()
            (package / "__init__.py").write_text('__version__ = "3.3.3"\n')
            (box.root / "backup/source").mkdir()
            (box.root / "backup/sbin").mkdir()
            save_owned([scoped(DOMAIN, "user"), scoped(IP, "user")])
            candidate = box.paths.config.with_suffix(".tmp.json")
            box.processes.script({(sys.executable, "-I", "-B", "-c", rollback._CHECK_333, str(package.parent)):
                                      box.processes.ok(),
                                  (str(box.paths.xray_bin), "run", "-test", "-format", "json", "-config",
                                   str(candidate)): box.processes.result(23, stderr="rejected")})
            with mock.patch.object(manager_update, "check_backup_package"), \
                 mock.patch.object(manager_update, "choose_backup", return_value=box.root / "backup"), \
                 mock.patch.object(manager_update, "copy_known_items") as copy_bundle, \
                 mock.patch.object(manager_update, "restore_wrappers") as wrappers, \
                 mock.patch.object(manager_update, "replace_directory") as replace_package:
                with self.assertRaises(ApplyConfigError) as failure:
                    manager_update.rollback_locked(None, run_xray_test=False)
            self.assertEqual(failure.exception.stage, "test")
            self.assertEqual(box.paths.config.read_bytes(), original)
            for operation in (copy_bundle, wrappers, replace_package):
                operation.assert_not_called()
            box.assert_restarted(0)
