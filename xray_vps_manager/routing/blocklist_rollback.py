"""Подготовка активных запретов к штатной синхронизации менеджера 3.3.3."""

from contextlib import ExitStack, closing, contextmanager
import json
from pathlib import Path
import sys

from xray_vps_manager.core import process
from xray_vps_manager.core.clock import utc_stamp
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError, ValidationError
from xray_vps_manager.core.locks import activity_lock, manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity_blocklist as repository
from xray_vps_manager.routing import blocklist_history
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.apply import apply_config, restore_config_backup, test_config_file
from xray_vps_manager.xray.config import read_config_snapshot


def writer_installed() -> bool:
    # Под блокировкой обновления проверяется уже установленное поколение.
    package = paths().lib_dir / "xray_vps_manager"
    if package.is_dir():
        return (package / "routing" / "blocklist_rollback.py").is_file()
    return Path(__file__).is_file()


# Изолированный интерпретатор проверяет конфиг кодом фактического целевого
# пакета. Функции 3.3.3 работают только с переданным объектом в памяти.
_CHECK_333 = """
import json, sys
sys.path.insert(0, sys.argv[1])
from xray_vps_manager import __version__
from xray_vps_manager.xray.blocklist import sync_blocklist_rules
from xray_vps_manager.xray.invariants import validate
from xray_vps_manager.xray.config import ensure_api_rule_first
config, known, active = json.load(sys.stdin)
if __version__ != '3.3.3':
    sys.exit('Версия проверяемого пакета расходится с 3.3.3.')
try:
    validate(config)
    before = repr(config)
    sync_blocklist_rules(config, active, known_items=known)
    ensure_api_rule_first(config)
    if repr(config) != before:
        sys.exit('Следующая синхронизация 3.3.3 изменит подготовленный конфиг. Проверьте routing.rules и domainStrategy.')
except Exception as error:
    sys.exit(str(error))
"""

_CHECK_334 = """
import json, sys
sys.path.insert(0, sys.argv[1])
from xray_vps_manager import __version__
from copy import deepcopy
from xray_vps_manager.xray.blocklist import remove_values_from_blocked_rules, sync_blocklist_rules
from xray_vps_manager.xray.config import effective_routing_field, ensure_api_rule_first
config, known, active, kept = json.load(sys.stdin)
if __version__ != '3.3.4':
    sys.exit('Версия проверяемого пакета расходится с 3.3.4.')
independent = deepcopy(config)
rules = effective_routing_field(independent, 'rules', [])
rules[:] = kept
pruned = deepcopy(config)
remove_values_from_blocked_rules(pruned, known)
sync_blocklist_rules(config, active, known_items=known)
ensure_api_rule_first(config)
remove_values_from_blocked_rules(config, known)
if repr(pruned) != repr(independent) or repr(config) != repr(independent):
    sys.exit('Синхронизация 3.3.4 изменит независимое правило блокировки или настройки маршрутизации.')
"""


def _entries(original):
    with activity_lock(), closing(database.connect(read_only=True)) as connection, database.transaction(connection):
        return repository.list_blocks(connection), repository.active_blocks(connection, utc_stamp()), blocklist_history.read(connection, original)


def _prepare(package, version="3.3.3"):
    original, config = read_config_snapshot(paths().config)
    known, active, prior = _entries(original)
    owned = []
    previous = blocklist_history.owned_for_rollback(prior, original, config, known, active, version)
    if version == "3.3.3":
        changed = blocklist.prepare_legacy_rules(config, known, active, owned=previous, written=owned)
        script, payload = _CHECK_333, [config, known, active]
    else:
        changed = False
        kept = blocklist.unmanaged_rules(config, known, active, previous)
        script, payload = _CHECK_334, [config, known, active, kept]
    result = process.run([sys.executable, "-I", "-B", "-c", script, str(package.parent)],
                         input_text=json.dumps(payload), timeout=30)
    if result.returncode:
        raise ValidationError(f"Конфигурация несовместима с менеджером {version}.", detail=result.stderr.strip())
    if changed:
        applied, installed_record = blocklist_history.apply(original, prior, owned,
            lambda: apply_config(config, durable=True, expected_original=original), handoff=version)
        return applied, owned, prior[0], installed_record
    test_config_file()
    installed_record = blocklist_history.settle(prior[0], handoff=version, rollback_proof=blocklist_history.proof_for(original, previous))
    if installed_record != prior[0]:
        return None, None, prior[0], installed_record
    return None


def _undo(preparation):
    applied, owned, prior_record, installed_record = preparation
    with manager_lock(purpose="blocklist rollback compensation"):
        if applied is None:
            blocklist_history.restore_handoff(installed_record, prior_record)
            return
        original, config = read_config_snapshot(paths().config)
        if original == applied.installed_bytes:
            blocklist_history.undo(original, prior_record, installed_record,
                                   lambda: restore_config_backup(applied, durable=True))
            return
        # Сторонняя запись произошла после подготовки. Откатываем только
        # согласованную часть и сохраняем новые настройки и правила оператора.
        known, active, prior = _entries(original)
        if prior[0] != installed_record or prior[1] != owned:
            raise ConflictError("Копия правил изменилась после подготовки отката.")
        written = []
        blocklist.sync_blocklist_rules(config, active, known_items=known, owned=owned, written=written)
        blocklist_history.apply(original, prior, written,
            lambda: apply_config(config, expected_original=original, durable=True))


@contextmanager
def compatible_rollback(package, installed, version):
    """Под manager-update.lock проверяем цель до первого копирования; при отказе возвращаем маршруты."""
    with ExitStack() as switch:
        preparation = None
        if version in ("3.3.3", "3.3.4"):
            switch.enter_context(manager_lock(purpose=f"blocklist rollback {version}"))
            preparation = _prepare(package, version)
        try:
            yield switch.close
        except BaseException as error:
            if preparation and (installed / "routing" / "blocklist_rollback.py").is_file():
                compensate(error, [("Правила блокировки прежней версии", lambda: _undo(preparation))])
            raise
