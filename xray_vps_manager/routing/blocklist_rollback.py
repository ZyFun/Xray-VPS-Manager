"""Подготовка активных запретов к штатной синхронизации менеджера 3.3.3."""

from contextlib import ExitStack, closing, contextmanager
import hashlib
import json
from pathlib import Path
import sys

from xray_vps_manager.core import process, transition_window
from xray_vps_manager.core.clock import utc_stamp
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError, StateError, ValidationError
from xray_vps_manager.core.locks import activity_lock, manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity_blocklist as repository
from xray_vps_manager.routing import blocklist_history, geoip_warning
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.apply import apply_config, restore_config_backup, test_config_file
from xray_vps_manager.xray.config import config_bytes, parse_config, read_config_snapshot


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


def _entries(original, *, allow_return=False):
    with activity_lock(), closing(database.connect(read_only=True)) as connection, database.transaction(connection):
        return (repository.list_blocks(connection), repository.active_blocks(connection, utc_stamp()),
                blocklist_history.read(connection, original, allow_return=allow_return))


def _restore_owned(original, config, owned, record, known, active):
    candidate, written = blocklist_history.preview_sync(config, active, known, owned)
    blocklist_history.apply(original, (record, owned), written, lambda: apply_config(
        candidate, expected_original=original, durable=True, rewrite_identical=True, restart=candidate != config))


def _prepare(package, version="3.3.3", *, before_restart=None, backup_id=None):
    original, config = read_config_snapshot(paths().config)
    geoip_warning.require_compatible_markers(package, config)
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
            lambda: apply_config(config, durable=True, expected_original=original, before_install=before_restart),
            handoff=version, backup_id=backup_id, restore_changed=lambda current, pending:
                _restore_owned(current, parse_config(current), owned, pending, known, active))
        return applied, owned, prior[0], installed_record
    test_config_file()
    installed_record = blocklist_history.settle(prior[0], handoff=version,
        rollback_proof=blocklist_history.proof_for(original, previous), backup_id=backup_id,
        expected_config=original if backup_id else None)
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
        _restore_owned(original, config, owned, prior[0], known, active)


def require_reinstall_without_handoff():
    """Вернуть один прежний пакет можно лишь при отсутствии незавершённого понижения."""
    with manager_lock(purpose="проверка прерванной замены менеджера"):
        original = paths().config.read_bytes()
        with closing(database.connect(read_only=True)) as connection:
            record, _ = blocklist_history.read(connection, original)
        data = json.loads(record[0]) if record is not None else {}
        if "handoff" in data and "source" not in data:
            raise ConflictError("Правила переданы прежней версии. Выполните --rollback с именем исходной копии.")


def pending_return():
    if not paths().manager_db.is_file():
        return None
    with closing(database.connect(read_only=True)) as connection, database.transaction(connection):
        return blocklist_history.pending_return(connection)


def complete_downgrade(handoff):
    with manager_lock(purpose="завершение передачи правил прежней версии"):
        blocklist_history.complete_downgrade(handoff[1])


def recover_interrupted_writer(interrupted_target, restore_files, *, backup_id, writer_version, package=None, live_version=None,
                               protected_handoff=None,
                               previous_writer=False, attempted_version=None, retry_version=None):
    """Проверить итоговый маршрут до копирования и удерживать блокировку до его применения."""
    with manager_lock(purpose=f"восстановление подтверждённых правил {writer_version}"):
        if not paths().manager_db.is_file():
            raise ConflictError("Для проверки правил перед восстановлением нужна исходная manager.db.")
        original, config = read_config_snapshot(paths().config)
        geoip_warning.require_compatible_markers(package, config)
        known, active, prior = _entries(original, allow_return=True)
        data = json.loads(prior[0][0]) if prior[0] else {}
        attempt = data.get("return335")
        if attempt and attempt["backup"] != backup_id:
            raise ConflictError("Для повтора требуется та же неизменённая резервная копия менеджера.")
        if protected_handoff is not None:
            target, expected = protected_handoff
            if live_version not in (None, writer_version, target) or prior[0] != expected:
                raise ConflictError("Поколение пакета или запись передачи изменились в окне понижения.")
            interrupted_target = target
        elif attempt:
            if live_version not in (None, writer_version) and not (live_version == retry_version == data["handoff"]):
                raise ConflictError("Поколение пакета не подтверждено для повтора возврата.")
            interrupted_target = data["handoff"]
        elif previous_writer and live_version is None:
            if "rollback" in data and not interrupted_target:
                # .new мог быть частично очищен. Позиции и байты проверяет interrupted_handoff_rules.
                interrupted_target = data["handoff"]
            elif "source" in data and interrupted_target not in transition_window.WINDOW_JOBS:
                # До первой синхронизации source относится к подтверждённому пакету в .old.
                # В .new может быть следующий выпуск, который ещё не установлен.
                interrupted_target = writer_version
        elif live_version is not None:
            # Если пакет уже установлен, каталоги перестали доказывать направление
            # предыдущего обмена. Сохранённая проверка source допускает переустановку.
            if live_version != writer_version and live_version != attempted_version:
                if attempted_version is not None:
                    raise ConflictError(f"Ожидался установленный пакет {attempted_version}, обнаружен {live_version or 'неизвестный'}.")
                raise ConflictError("Для перехода со старой версии проверьте работающий менеджер программой обновления на 3.3.5.")
            interrupted_target = writer_version
        prepared_policy = attempt["after"] if attempt else None
        already_written = bool(prepared_policy and prepared_policy["sha256"] == hashlib.sha256(original).hexdigest())
        if already_written:
            owned = blocklist_history.rules_at(config, attempt["after"])
        else:
            owned = blocklist_history.interrupted_handoff_rules(prior[0], original, config, interrupted_target, writer_version)
        if owned is None:
            confirmed = blocklist_history.owned_for_sync(prior, config, known, active)
            blocklist_history.preview_sync(config, active, known, confirmed)
            test_config_file()
            if paths().config.read_bytes() != original:
                raise ConflictError("Конфигурация изменилась при проверке аварийного возврата.")
            restore_files()
            return
        candidate, written = blocklist_history.preview_sync(config, active, known, owned)
        after = blocklist_history.proof_for(config_bytes(candidate), written)
        if prepared_policy is not None and after != prepared_policy:
            raise ConflictError("Подготовленные правила изменились после начала возврата. Сверьте конфигурацию.")
        pending = None
        def restore_verified_files():
            nonlocal pending
            pending = blocklist_history.prepare_return(prior[0], backup_id, after)
            if paths().config.read_bytes() != original:
                raise ConflictError("Конфигурация изменилась перед возвратом файлов менеджера.")
            restore_files()
        try:
            result = apply_config(candidate, durable=True, expected_original=original, before_install=restore_verified_files,
                                  rewrite_identical=True, restart=prepared_policy is not None or repr(config) != repr(candidate))
        except OSError as error:
            raise StateError("Не удалось вернуть файлы менеджера. Повторите откат из исходной копии.",
                             detail=str(error)) from error
        # После подтверждения SQLite никакой обработчик apply_config уже не откатит рабочий файл.
        blocklist_history.finish_return(pending, written, result.installed_bytes)


@contextmanager
def compatible_rollback(package, installed, version, *, before_restart=None, capture_handoff=None, backup_id=None):
    """Под manager-update.lock проверяем цель до первого копирования; при отказе возвращаем маршруты."""
    with ExitStack() as switch:
        preparation = None
        if version in ("3.3.3", "3.3.4"):
            switch.enter_context(manager_lock(purpose=f"blocklist rollback {version}"))
            preparation = _prepare(package, version, before_restart=before_restart, backup_id=backup_id)
            if capture_handoff is not None:
                capture_handoff((version, preparation[3]))
            if backup_id:
                applied, owned, previous, bound = preparation
                digest = json.loads(bound[0])["rollback"]["sha256"]
                if hashlib.sha256(paths().config.read_bytes()).hexdigest() != digest:
                    if applied is None:
                        blocklist_history.restore_handoff(bound, previous)
                    else:
                        unbound = blocklist_history.remove_backup_binding(bound)
                        _undo((applied, owned, previous, unbound))
                    raise ConflictError("Конфигурация изменилась до установки прежнего пакета.")
        elif paths().config.exists():
            switch.enter_context(manager_lock(purpose="проверка маршрутов перед заменой менеджера"))
            original, config = read_config_snapshot(paths().config)
            geoip_warning.require_compatible_markers(package, config)
            if paths().config.read_bytes() != original:
                raise ConflictError("Конфигурация изменилась перед заменой менеджера.")
        try:
            yield switch.close
        except BaseException as error:
            if capture_handoff is None and preparation and (installed / "routing" / "blocklist_rollback.py").is_file():
                compensate(error, [("Правила блокировки прежней версии", lambda: _undo(preparation))])
            raise
