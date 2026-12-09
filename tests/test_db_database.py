from contextlib import closing, nullcontext
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from xray_vps_manager.core.errors import StateError
from xray_vps_manager.db import database, schema


class SQLiteDatabaseInfrastructureTests(unittest.TestCase):
    def test_runtime_open_never_creates_manager_database(self):
        """B2.1 (XR-REV-021): только явная инициализация создаёт файл и его каталог."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing" / "manager?#.db"
            for initialize in (True, False):
                with self.subTest(initialize=initialize), self.assertRaisesRegex(StateError, "database is missing"):
                    database.open_database(path, initialize=initialize)
                self.assertFalse(path.parent.exists())

    def test_initialize_creates_file_and_initializes_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            connection = database.initialize(db_path)
            try:
                self.assertTrue(db_path.exists())
                self.assertEqual(schema.schema_version(connection), schema.CURRENT_SCHEMA_VERSION)
                row = connection.execute("SELECT 1 AS value").fetchone()
                self.assertEqual(row["value"], 1)
                self.assertEqual(database.quick_check(connection), "ok")
            finally:
                connection.close()

    def test_runtime_open_reports_inaccessible_parent_as_state_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manager.db"
            denied = PermissionError(13, "Permission denied", str(path))
            for opener in (database.connect, database.open_database):
                with self.subTest(opener=opener.__name__), mock.patch.object(Path, "stat", side_effect=denied):
                    with self.assertRaisesRegex(StateError, "Permission denied") as error:
                        opener(path)
                    self.assertFalse(error.exception.hint)
            self.assertFalse(path.exists())

    def test_initialized_connection_uses_full_busy_timeout(self) -> None:
        connection = database.initialize(":memory:")
        try:
            row = connection.execute("PRAGMA busy_timeout").fetchone()
            self.assertEqual(row[0], database.DEFAULT_BUSY_TIMEOUT_MS)
            self.assertEqual(database.DEFAULT_BUSY_TIMEOUT_MS, 30000)
        finally:
            connection.close()

    def test_transaction_commits_and_rolls_back(self) -> None:
        connection = database.initialize(":memory:")
        try:
            connection.execute("CREATE TABLE sample(value TEXT NOT NULL)")

            with database.transaction(connection):
                connection.execute("INSERT INTO sample(value) VALUES ('committed')")

            self.assertEqual(
                [row["value"] for row in connection.execute("SELECT value FROM sample")],
                ["committed"],
            )

            with self.assertRaisesRegex(RuntimeError, "boom"):
                with database.transaction(connection):
                    connection.execute("INSERT INTO sample(value) VALUES ('rolled-back')")
                    raise RuntimeError("boom")

            self.assertEqual(
                [row["value"] for row in connection.execute("SELECT value FROM sample")],
                ["committed"],
            )
        finally:
            connection.close()

    def test_nested_transaction_uses_savepoint(self) -> None:
        connection = database.initialize(":memory:")
        try:
            connection.execute("CREATE TABLE sample(value TEXT NOT NULL)")
            with database.transaction(connection):
                connection.execute("INSERT INTO sample(value) VALUES ('outer')")
                with self.assertRaisesRegex(RuntimeError, "nested"):
                    with database.transaction(connection):
                        connection.execute("INSERT INTO sample(value) VALUES ('inner')")
                        raise RuntimeError("nested")
                connection.execute("INSERT INTO sample(value) VALUES ('after')")

            self.assertEqual(
                [row["value"] for row in connection.execute("SELECT value FROM sample")],
                ["outer", "after"],
            )
        finally:
            connection.close()

    def test_full_database_preserves_original_error_when_sqlite_releases_savepoints(self):
        with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
            db.execute("CREATE TABLE items(value BLOB)")
            db.execute("PRAGMA max_page_count = 3")
            with self.assertRaises(sqlite3.OperationalError) as raised:
                with database.transaction(db), database.transaction(db):
                    db.execute("INSERT INTO items VALUES(zeroblob(131072))")
            self.assertEqual(raised.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertFalse(db.in_transaction)

    def test_backup_database_copies_existing_database(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            backup_dir = Path(tmp_dir) / "backups"
            connection = database.initialize(db_path)
            try:
                connection.execute(
                    "INSERT INTO manager_metadata(key, value) VALUES ('server-name', 'demo')"
                )
                connection.commit()
            finally:
                connection.close()

            backup_path = database.backup_database(db_path, backup_dir=backup_dir, label="pre migration")

            self.assertIsNotNone(backup_path)
            self.assertTrue(backup_path.exists())
            with sqlite3.connect(str(backup_path)) as backup:
                row = backup.execute("SELECT value FROM manager_metadata WHERE key = 'server-name'").fetchone()
            self.assertEqual(row[0], "demo")

    def test_initialize_database_backs_up_before_destructive_pending_migration(self) -> None:
        destructive = schema.Migration(
            version=schema.CURRENT_SCHEMA_VERSION + 1,
            name="destructive_test",
            statements=("CREATE TABLE destructive_test(value TEXT)",),
            requires_backup=True,
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            connection = database.initialize(db_path)
            connection.close()

            with mock.patch.object(schema, "CURRENT_SCHEMA_VERSION", destructive.version), mock.patch.object(
                schema, "MIGRATIONS", schema.MIGRATIONS + (destructive,)
            ):
                migrated = database.initialize_database(db_path, backup_dir=Path(tmp_dir) / "backups")
                try:
                    self.assertEqual(schema.schema_version(migrated), destructive.version)
                finally:
                    migrated.close()

            backups = list((Path(tmp_dir) / "backups").glob("*.db"))
            self.assertEqual(len(backups), 1)

    def test_backup_database_returns_none_when_source_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.assertIsNone(database.backup_database(Path(tmp_dir) / "missing.db"))


def open_with_pending_wal_frames(db_path: Path, value: str) -> sqlite3.Connection:
    """Открытое соединение, последняя запись которого лежит только в `-wal` (без checkpoint)."""
    connection = sqlite3.connect(str(db_path))
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA wal_autocheckpoint = 0")
    connection.execute("INSERT OR REPLACE INTO manager_metadata(key, value) VALUES ('sample', ?)", (value,))
    connection.commit()
    return connection


def journal_mode_of(db_path: Path) -> str:
    connection = sqlite3.connect(str(db_path))
    try:
        return connection.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        connection.close()


class SQLiteWalModeTests(unittest.TestCase):
    """VIREI-245: manager.db работает в WAL с synchronous=NORMAL."""

    def test_durable_write_uses_extra_when_reader_prevents_switch_from_delete_to_wal(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manager.db"
            with closing(database.initialize(path)) as reader:
                self.assertEqual(reader.execute("PRAGMA journal_mode = DELETE").fetchone()[0], "delete")
                reader.execute("BEGIN")
                reader.execute("SELECT COUNT(*) FROM manager_metadata").fetchone()
                with mock.patch.object(database, "DEFAULT_BUSY_TIMEOUT_MS", 50), \
                        database.write_session(path, durable=True) as writer:
                    self.assertEqual(database.journal_mode(writer), "delete")
                    self.assertEqual(writer.execute("PRAGMA synchronous").fetchone()[0], 3)
                    writer.execute("INSERT INTO manager_metadata(key, value) VALUES ('sample', 'saved')")
                    reader.execute("ROLLBACK")
            with closing(database.connect(path)) as connection:
                self.assertEqual(connection.execute("SELECT value FROM manager_metadata WHERE key='sample'").fetchone()[0], "saved")
                self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 1)

    def test_durable_write_refuses_an_in_memory_journal_before_changing_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manager.db"
            with closing(database.initialize(path)) as connection:
                self.assertEqual(connection.execute("PRAGMA journal_mode = MEMORY").fetchone()[0], "memory")
                with mock.patch.object(database, "session", return_value=nullcontext(connection)), \
                        self.assertRaisesRegex(StateError, "durable commits: memory"):
                    with database.write_session(path, durable=True):
                        self.fail("An in-memory journal cannot protect the history on power loss")

    def test_initialized_database_uses_wal_with_normal_sync_on_every_connection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            database.initialize(db_path).close()

            for connection in (database.open_database(db_path), database.open_database(db_path, initialize=False)):
                try:
                    self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "wal")
                    self.assertEqual(connection.execute("PRAGMA synchronous").fetchone()[0], 1)
                    self.assertEqual(
                        connection.execute("PRAGMA journal_size_limit").fetchone()[0],
                        128 * 1024 * 1024,
                    )
                finally:
                    connection.close()

    def test_existing_delete_mode_database_switches_only_on_initialize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            database.initialize(db_path).close()
            raw = sqlite3.connect(str(db_path))
            raw.execute("PRAGMA journal_mode = DELETE")
            raw.close()

            # Read-пути (xray-test, sqlite status) открывают базу без инициализации и не пишут её.
            database.open_database(db_path, initialize=False).close()
            self.assertEqual(journal_mode_of(db_path), "delete")

            database.open_database(db_path).close()
            self.assertEqual(journal_mode_of(db_path), "wal")

    def test_busy_database_keeps_previous_mode_without_failing_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            database.initialize(db_path).close()
            raw = sqlite3.connect(str(db_path))
            raw.execute("PRAGMA journal_mode = DELETE")
            raw.execute("BEGIN")
            raw.execute("SELECT COUNT(*) FROM manager_metadata").fetchall()

            with mock.patch.object(database, "DEFAULT_BUSY_TIMEOUT_MS", 50):
                connection = database.open_database(db_path)
            connection.close()
            raw.rollback()
            raw.close()

            self.assertEqual(journal_mode_of(db_path), "delete")
            database.open_database(db_path).close()
            self.assertEqual(journal_mode_of(db_path), "wal")

    def test_exclusive_write_lock_does_not_block_reader(self) -> None:
        """Фиксация записи держит EXCLUSIVE: в режиме delete читатель получал `database is locked` (VIREI-237)."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            writer = database.initialize(db_path)
            reader = database.open_database(db_path, initialize=False)
            try:
                writer.execute("BEGIN EXCLUSIVE")
                writer.execute("INSERT INTO manager_metadata(key, value) VALUES ('pending', 'value')")
                reader.execute("PRAGMA busy_timeout = 100")

                rows = reader.execute("SELECT value FROM manager_metadata WHERE key = 'pending'").fetchall()

                self.assertEqual(rows, [])
                writer.commit()
            finally:
                reader.close()
                writer.close()

    def test_ensure_database_permissions_covers_wal_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            database.initialize(db_path).close()
            holder = open_with_pending_wal_frames(db_path, "value")
            try:
                sidecars = [Path(f"{db_path}-wal"), Path(f"{db_path}-shm")]
                for path in (db_path, *sidecars):
                    path.chmod(0o600)

                with mock.patch.object(database, "chown_xray") as chown:
                    database.ensure_database_permissions(db_path)

                for path in (db_path, *sidecars):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o640, path.name)
                self.assertEqual([call.args[0] for call in chown.call_args_list], [db_path, *sidecars])
            finally:
                holder.close()

    def test_backup_database_copies_pending_wal_into_single_delete_mode_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            db_path = root / "manager.db"
            database.initialize(db_path).close()
            holder = open_with_pending_wal_frames(db_path, "from-wal")
            try:
                backup_path = database.backup_database(db_path, backup_dir=root / "backups", label="pre-restore")
            finally:
                holder.close()

            # Формат копии как до WAL: один файл в режиме delete, без соседних `-wal`/`-shm`.
            self.assertEqual(backup_path.read_bytes()[18:20], b"\x01\x01")
            alone = root / "alone" / "manager.db"
            alone.parent.mkdir()
            alone.write_bytes(backup_path.read_bytes())
            connection = sqlite3.connect(str(alone))
            try:
                row = connection.execute("SELECT value FROM manager_metadata WHERE key = 'sample'").fetchone()
                self.assertEqual(row[0], "from-wal")
                self.assertEqual(connection.execute("PRAGMA quick_check").fetchone()[0], "ok")
            finally:
                connection.close()

    def test_remove_journal_files_keeps_database_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            db_path.write_text("db")
            for suffix in ("-wal", "-shm", "-journal"):
                Path(f"{db_path}{suffix}").write_text("stale")

            removed = database.remove_journal_files(db_path)

            self.assertEqual(
                removed,
                (Path(f"{db_path}-wal"), Path(f"{db_path}-shm"), Path(f"{db_path}-journal")),
            )
            self.assertEqual(sorted(path.name for path in Path(tmp_dir).iterdir()), ["manager.db"])
            self.assertEqual(database.remove_journal_files(db_path), ())

    def test_ensure_free_space_counts_wal_and_rejects_short_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            db_path.write_bytes(b"x" * 1000)
            Path(f"{db_path}-wal").write_bytes(b"x" * 24)
            self.assertEqual(database.database_disk_bytes(db_path), 1024)

            with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=3071)):
                with self.assertRaises(StateError) as caught:
                    database.ensure_free_space(db_path, 3072, purpose="activity cleanup")
            self.assertIn("activity cleanup", caught.exception.message)
            self.assertIn("not changed", caught.exception.hint)

            with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=3072)):
                database.ensure_free_space(db_path, 3072, purpose="activity cleanup")

    def test_database_disk_bytes_tolerates_wal_removed_between_checks(self) -> None:
        """245-R03: `exists()` видит `-wal`, а к `stat()` его уже удалило закрытие чужого соединения."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "manager.db"
            db_path.write_bytes(b"x" * 1000)
            wal_path = Path(f"{db_path}-wal")
            original_exists = Path.exists

            def wal_seen_then_gone(self, *args, **kwargs):
                return True if self == wal_path else original_exists(self, *args, **kwargs)

            with mock.patch.object(Path, "exists", wal_seen_then_gone):
                self.assertEqual(database.database_disk_bytes(db_path), 1000)


if __name__ == "__main__":
    unittest.main()
