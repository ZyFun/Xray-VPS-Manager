"""Согласование blocklist с Xray вне activity.lock."""

from contextlib import ExitStack

from xray_vps_manager.activity import blocklist
from xray_vps_manager.core.clock import utc_stamp
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError, LockTimeout
from xray_vps_manager.core.locks import activity_lock, manager_lock, manager_update_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity_blocklist as repository
from xray_vps_manager.routing import blocklist_history, blocklist_rollback, geoip_warning
from xray_vps_manager.xray import blocklist as config_rules
from xray_vps_manager.xray.apply import apply_config as apply_xray_config
from xray_vps_manager.xray.config import ensure_api_rule_first, read_config_snapshot


def apply_config(config):
    with manager_lock(purpose="blocklist config"):
        ensure_api_rule_first(config)
        return apply_xray_config(config).backup


def _routing_context(config):
    # Порядок полей важен для Xray при разных написаниях одного JSON-ключа.
    return repr([(key, value) for key, value in config.items() if key.casefold() in {"api", "inbounds", "routing"}])


def reconcile_xray_config(*, removed_items=None, db_path=None, periodic=False,
                          expected_context=None, previous_active=None, receipt=None, prepare_only=False):
    with manager_lock(purpose="blocklist reconcile"):
        original, config = read_config_snapshot(paths().config)
        if expected_context is not None and _routing_context(config) != expected_context:
            raise ConflictError("Конфигурация изменилась после проверки. Повторите команду.")
        with activity_lock(), database.session(database.database_path(db_path)) as connection:
            known = repository.list_blocks(connection)
            active = repository.active_blocks(connection, utc_stamp())
            prior = blocklist_history.read(connection, original)
            pending = geoip_warning.pending_update(connection) if periodic else None
        written = []
        previously_active = active if previous_active is None else previous_active
        owned = blocklist_history.owned_for_sync(prior, config, [*known, *(removed_items or [])], previously_active)
        changed = config_rules.sync_blocklist_rules(config, active, known_items=known,
                                                    removed_items=removed_items, previous_active=previous_active,
                                                    owned=owned, written=written)
        changed = ensure_api_rule_first(config) or changed
        acquire = blocklist_history.needs_acquisition(prior) and bool(written or prior[1])
        if not pending and not changed and not acquire and not blocklist_history.interrupted(prior[0]):
            return None
        with ExitStack() as guard:
            try:
                guard.enter_context(manager_update_lock(purpose="blocklist config"))
            except LockTimeout:
                if periodic:
                    return None
                raise
            if not blocklist_rollback.writer_installed():
                raise ConflictError("Версия менеджера изменилась. Повторите команду.")
            if pending:
                changed = geoip_warning.prepare_updated_routes(config, pending, db_path) or changed
            if prepare_only:
                blocklist_history.remember_source(prior, owned, original, db_path=db_path)
                return None
            if not changed and not acquire:
                blocklist_history.settle(prior[0], db_path=db_path)
                return None
            if receipt is not None:
                receipt.previous, receipt.rules = prior[0], written
            applied, _ = blocklist_history.apply(original, prior, written,
                lambda: apply_xray_config(config, expected_original=original, durable=True,
                                          rewrite_identical=acquire), db_path=db_path)
            if receipt is not None:
                receipt.completed = True
            return applied.backup


def _restore(snapshot, value, db_path, deleted):
    with activity_lock(), database.write_session(database.database_path(db_path)) as connection:
        repository.restore_block(connection, snapshot, value, restore_hits=deleted)


def _check_state(connection, original, config, new_item):
    known = repository.list_blocks(connection)
    active = repository.active_blocks(connection, utc_stamp())
    prior = blocklist_history.read(connection, original)
    owned = blocklist_history.owned_for_sync(prior, config, known, active)
    if new_item is not None:
        config_rules.check_new_block(config, new_item, known, active, owned=owned)
    return known, active, prior


def _change(value, *, delete=False, db_path=None, **kwargs):
    with manager_lock(purpose="blocklist change"):
        new_item = None
        if delete:
            key = value
        else:
            key, kind = blocklist.classify_block_value(value)
            new_item = {"kind": kind, "value": key}
        mutation_started = False
        receipt = blocklist_history.ChangeReceipt()
        try:
            original, config = read_config_snapshot(paths().config)
            expected_context = _routing_context(config)
            with activity_lock(), database.write_session(db_path) as connection:
                known, previous_active, prior = _check_state(connection, original, config, new_item)
                if delete and repository.get_block(connection, key) is None:
                    raise KeyError(value)
                acquire = bool(known) and blocklist_history.needs_acquisition(prior)
                if acquire and not delete:
                    # Проверяем также ограничения SQLite до первого применения прежнего комплекта.
                    connection.execute("SAVEPOINT validate_old_blocklist_add")
                    blocklist.add_block(value, connection=connection, **kwargs)
                    connection.execute("ROLLBACK TO validate_old_blocklist_add")
                    connection.execute("RELEASE validate_old_blocklist_add")
            if acquire:
                # До изменения записи закрепляем только проверенную копию старых правил.
                # Единственный кандидат Xray строится по итоговому списку.
                reconcile_xray_config(db_path=db_path, expected_context=expected_context, prepare_only=True)
                original, config = read_config_snapshot(paths().config)
                expected_context = _routing_context(config)
            with activity_lock(), database.write_session(db_path) as connection:
                if acquire:
                    _, previous_active, _ = _check_state(connection, original, config, new_item)
                previous = repository.snapshot_block(connection, key, by_value=not delete)
                item = (blocklist.delete_block(key, connection=connection) if delete else
                        blocklist.add_block(value, connection=connection, **kwargs))
            mutation_started = True
            backup = reconcile_xray_config(removed_items=[item] if delete else None, db_path=db_path,
                                           expected_context=expected_context, previous_active=previous_active,
                                           receipt=receipt)
        except BaseException as error:
            if not mutation_started:
                raise
            if receipt.is_applied(db_path):
                # Запрос уже применён. Отмена при освобождении lock не возвращает один адрес в SQLite.
                raise
            # apply владеет конфигом при собственном отказе; здесь только БД.
            compensate(error, [("Запись blocklist", lambda: _restore(previous, key, db_path, delete))])
        return item, backup


def add_block(value, **kwargs):
    return _change(value, **kwargs)


def delete_block(value, **kwargs):
    return _change(value, delete=True, **kwargs)
