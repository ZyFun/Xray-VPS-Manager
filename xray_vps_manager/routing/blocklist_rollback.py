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


def _prepare(package, version="3.3.3", *, before_restart=None):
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
            lambda: apply_config(config, durable=True, expected_original=original, before_install=before_restart), handoff=version)
        return applied, owned, prior[0], installed_record
    test_config_file()
    installed_record = blocklist_history.settle(prior[0], handoff=version, rollback_proof=blocklist_history.proof_for(original, previous))
    return None, None, prior[0], installed_record


def _undo(preparation):
    applied, owned, prior_record, installed_record = preparation
    with manager_lock(purpose="blocklist rollback compensation"):
        if applied is None:
            if installed_record != prior_record:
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


def require_reinstall_without_handoff():
    """Вернуть один прежний пакет можно лишь при отсутствии незавершённого понижения."""
    with manager_lock(purpose="проверка прерванной замены менеджера"):
        original = paths().config.read_bytes()
        with closing(database.connect(read_only=True)) as connection:
            record, _ = blocklist_history.read(connection, original)
        data = json.loads(record[0]) if record is not None else {}
        if "handoff" in data and "source" not in data:
            raise ConflictError("Правила переданы прежней версии. Выполните --rollback с именем исходной копии.")


def recover_interrupted_writer(interrupted_target, restore_files, *, live_version=None, protected_handoff=None,
                               previous_writer=False, attempted_version=None):
    """Проверить итоговый маршрут до копирования и удерживать блокировку до его применения."""
    with manager_lock(purpose="восстановление подтверждённых правил 3.3.5"):
        if not paths().manager_db.is_file():
            raise ConflictError("Для проверки правил перед восстановлением нужна исходная manager.db.")
        original, config = read_config_snapshot(paths().config)
        known, active, prior = _entries(original)
        if protected_handoff is not None:
            target, expected = protected_handoff
            if live_version not in (None, "3.3.5", target) or prior[0] != expected:
                raise ConflictError("Поколение пакета или запись передачи изменились в окне понижения.")
            interrupted_target = target
        elif previous_writer and not interrupted_target and prior[0]:
            # .old подтверждает прерванную замену 3.3.5; .new мог быть частично очищен.
            # Позиции правил и точные байты проверяет interrupted_handoff_rules.
            data = json.loads(prior[0][0])
            if "rollback" in data:
                interrupted_target = data["handoff"]
            elif "source" in data:
                interrupted_target = "3.3.5"
        elif live_version is not None:
            # Если пакет уже установлен, каталоги перестали доказывать направление
            # предыдущего обмена. Сохранённая проверка source допускает переустановку.
            if live_version != "3.3.5" and live_version != attempted_version:
                if attempted_version is not None:
                    raise ConflictError(f"Ожидался установленный пакет {attempted_version}, обнаружен {live_version or 'неизвестный'}.")
                raise ConflictError("Для перехода со старой версии проверьте работающий менеджер программой обновления на 3.3.5.")
            interrupted_target = "3.3.5"
        owned = blocklist_history.interrupted_handoff_rules(prior[0], original, config, interrupted_target)
        if owned is None:
            confirmed = blocklist_history.owned_for_sync(prior, config, known, active)
            blocklist_history.preview_sync(config, active, known, confirmed)
            test_config_file()
            if paths().config.read_bytes() != original:
                raise ConflictError("Конфигурация изменилась при проверке аварийного возврата.")
            restore_files()
            return
        candidate, written = blocklist_history.preview_sync(config, active, known, owned)
        blocklist_history.apply(original, prior, written,
            lambda: apply_config(candidate, durable=True, expected_original=original, before_install=restore_files,
                                 rewrite_identical=True, restart=repr(config) != repr(candidate)))


@contextmanager
def compatible_rollback(package, installed, version, *, before_restart=None, capture_handoff=None):
    """Под manager-update.lock проверяем цель до первого копирования; при отказе возвращаем маршруты."""
    with ExitStack() as switch:
        preparation = None
        if version in ("3.3.3", "3.3.4"):
            switch.enter_context(manager_lock(purpose=f"blocklist rollback {version}"))
            preparation = _prepare(package, version, before_restart=before_restart)
            if capture_handoff is not None:
                capture_handoff((version, preparation[3]))
        try:
            yield switch.close
        except BaseException as error:
            if capture_handoff is None and preparation and (installed / "routing" / "blocklist_rollback.py").is_file():
                compensate(error, [("Правила блокировки прежней версии", lambda: _undo(preparation))])
            raise
