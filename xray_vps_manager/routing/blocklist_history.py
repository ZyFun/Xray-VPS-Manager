"""Подтверждённые правила блокировки и защита промежутка между SQLite и Xray."""
from copy import deepcopy
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import re

from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity_blocklist
from xray_vps_manager.db.repositories import settings
from xray_vps_manager.xray import blocklist
from xray_vps_manager.xray.config import effective_routing_field, ensure_api_rule_first, parse_config
from xray_vps_manager.core.clock import utc_stamp
from xray_vps_manager.xray.apply import restart_installed_config, restore_config_backup


KEY = "activity.blocklist.appliedRules"


def rules_digest(config):
    rules = effective_routing_field(config, "rules", [])
    return hashlib.sha256(json.dumps(rules, ensure_ascii=False).encode()).hexdigest()


def valid_positions(indices):
    return isinstance(indices, list) and all(type(i) is int and i >= 0 for i in indices) and indices == sorted(set(indices))


def selection_digest(indices, selected):
    value = json.dumps([indices, selected], ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode()).hexdigest()


def proof_for(original, owned):
    rules = effective_routing_field(parse_config(original), "rules", [])
    indices = [i for i, rule in enumerate(rules) if rule in owned]
    selected = [rules[i] for i in indices]
    if len(selected) != len(owned) or any(selected.count(rule) != 1 for rule in owned):
        raise ConflictError("Не подтверждено единственное положение каждого правила менеджера.")
    return {"sha256": hashlib.sha256(original).hexdigest(), "indices": indices,
            "selectionSha256": selection_digest(indices, selected)}


def rules_at(config, proof):
    try:
        rules = effective_routing_field(config, "rules", [])
        selected = [rules[i] for i in proof["indices"]]
        if not all(blocklist.is_written_rule(rule) for rule in selected):
            raise ValueError
        if "selectionSha256" in proof:
            if proof["selectionSha256"] != selection_digest(proof["indices"], selected):
                raise ValueError
        # Список rules мог устареть на прежней версии. Старые индексы без
        # отпечатка доказывают лишь пустой набор при отсутствии подходящих правил.
        elif selected or any(blocklist.is_written_rule(rule) for rule in rules):
            raise ValueError
        return selected
    except (IndexError, TypeError, ValueError) as error:
        raise ConflictError("Повреждена привязка правил к проверенной конфигурации.") from error


def read(connection, original, *, rechecking_version=None, allow_return=False):
    record = settings.get_metadata_record(connection, KEY)
    if record is None:
        return None, None
    try:
        data = json.loads(record[0])
        rules = data["rules"]
        if type(data.get("version")) is not int or data["version"] != 1 or data.keys() - {"version", "rules", "before", "handoff", "source", "rollback", "return335"}:
            raise ValueError
        if "return335" in data:
            if not allow_return:
                raise ConflictError("Не завершён возврат менеджера. Повторите именованный откат из исходной копии.")
            attempt = data["return335"]
            if ("rollback" not in data or "before" in data or not isinstance(attempt, dict)
                    or set(attempt) != {"backup", "after", "seal"}
                    or attempt["seal"] != return_seal(data, attempt["backup"], attempt["after"])):
                raise ConflictError("Изменилась запись попытки возврата менеджера.")
            after_digest = attempt["after"]["sha256"] if attempt["after"] is not None else None
            if hashlib.sha256(original).hexdigest() not in (data["rollback"]["sha256"], after_digest):
                raise ConflictError("Конфигурация изменилась после начала возврата менеджера.")
        if "handoff" in data and data["handoff"] not in ("3.3.3", "3.3.4"):
            raise ValueError
        if rules is None and not ({"before", "handoff"} & data.keys()):
            raise ValueError
        if rules is not None and (not isinstance(rules, list) or not all(blocklist.is_written_rule(r) for r in rules)):
            raise ValueError
        if "rollback" in data:
            proof = data["rollback"]
            if ("handoff" not in data or "source" in data or set(proof) - {"sha256", "indices", "selectionSha256"}
                    or not re.fullmatch(r"[0-9a-f]{64}", proof["sha256"])
                    or not valid_positions(proof["indices"])):
                raise ValueError
            if "selectionSha256" not in proof:
                rules_at(parse_config(original), proof)
        if "source" in data:
            source = data["source"]
            indices = source["indices"]
            if ("handoff" not in data or set(source) - {"sha256", "indices", "routingSha256", "selectionSha256"} or not isinstance(indices, list)
                    or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
                    or ("routingSha256" in source and not re.fullmatch(r"[0-9a-f]{64}", source["routingSha256"]))
                    or not valid_positions(indices)):
                raise ValueError
            verified_again = data["handoff"] == rechecking_version and "before" not in data
            matches_routes = "routingSha256" in source and source["routingSha256"] == rules_digest(parse_config(original))
            if not verified_again and not matches_routes and source["sha256"] != hashlib.sha256(original).hexdigest():
                raise ConflictError("Конфигурация изменилась после проверки исходной версии. Сверьте правила до продолжения.")
            if "selectionSha256" not in source or matches_routes or source["sha256"] == hashlib.sha256(original).hexdigest():
                rules_at(parse_config(original), source)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ConflictError("В manager.db повреждена копия управляемых правил блокировки.") from error
    if "before" in data and data["before"] != hashlib.sha256(original).hexdigest():
        raise ConflictError("Применение правил блокировки было прервано. Сверьте конфигурацию и резервную копию.")
    return record, rules


def _write(expected, value, db_path, *, expected_config=None):
    with database.write_session(db_path, durable=True) as connection:
        if settings.get_metadata_record(connection, KEY) != expected:
            raise ConflictError("Сохранённая копия блокировок изменилась. Запись остановлена.")
        if isinstance(value, dict):
            settings.set_metadata(connection, KEY, json.dumps(value, ensure_ascii=False))
        else:
            settings.restore_metadata_record(connection, KEY, value)
        result = settings.get_metadata_record(connection, KEY)
        if expected_config is not None and paths().config.read_bytes() != expected_config:
            raise ConflictError("Рабочий конфиг изменился перед подтверждением возврата. Запись о попытке сохранена.")
        return result


def _confirmed(record):
    data = json.loads(record[0]) if record else {"version": 1, "rules": None}
    data.pop("before", None)
    return data


def return_seal(data, backup, after):
    previous = {key: value for key, value in data.items() if key not in ("return335", "before")}
    return hashlib.sha256(json.dumps([previous, backup, after], ensure_ascii=False,
                                     sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def bind_return(data, backup, after=None):
    if backup is None:
        return data
    return {**data, "return335": {"backup": backup, "after": after, "seal": return_seal(data, backup, after)}}


def complete_downgrade(record):
    data = json.loads(record[0])
    attempt = data.pop("return335")
    if attempt["after"] is not None or attempt["seal"] != return_seal(data, attempt["backup"], None):
        raise ConflictError("Запись передачи правил изменилась до завершения понижения.")
    original = paths().config.read_bytes()
    # Диагностика уже подтвердила установленную прежнюю версию. В 3.3.4
    # служба срока доступа могла штатно изменить клиентов, сохранив маршруты.
    rules_at(parse_config(original), data["rollback"])
    with database.report_errors(message="Не удалось завершить понижение в SQLite"):
        _write(record, data, None, expected_config=original)


def pending_return(connection):
    record = settings.get_metadata_record(connection, KEY)
    if record is None:
        return None
    try:
        data = json.loads(record[0])
        if not isinstance(data, dict):
            raise ValueError
    except ValueError as error:
        raise ConflictError("В manager.db повреждена копия управляемых правил блокировки.") from error
    if "return335" in data:
        read(connection, paths().config.read_bytes(), allow_return=True)
        return data["handoff"], data["return335"]["backup"]
    return None


def prepare_return(record, backup, after):
    data = _confirmed(record)
    prepared = bind_return(data, backup, after)
    if "return335" in data:
        previous = data["return335"]
        if previous["backup"] != backup or previous["after"] not in (None, after):
            raise ConflictError("Бэкап или проверенные правила не совпадают с начатым возвратом менеджера.")
        if data == prepared:
            with closing(database.connect(read_only=True)) as connection:
                if settings.get_metadata_record(connection, KEY) != record:
                    raise ConflictError("Запись начатого возврата изменилась перед копированием.")
            return record
    with database.report_errors(message="Не удалось сохранить попытку возврата до замены файлов"):
        return _write(record, prepared, None)


def finish_return(record, written, installed):
    with database.report_errors(message="Конфиг применён. Устраните ошибку SQLite и повторите именованный возврат"):
        _write(record, {"version": 1, "rules": written}, None, expected_config=installed)


@dataclass
class ChangeReceipt:
    """Подтверждение применения набора правил для одной команды добавления или снятия адреса."""
    previous: tuple | None = None
    rules: list | None = None
    completed: bool = False

    def is_applied(self, db_path):
        if self.completed or self.rules is None:
            return self.completed
        # Отмена могла опередить возврат управления после успешного COMMIT.
        with closing(database.connect(db_path, read_only=True)) as connection:
            record = settings.get_metadata_record(connection, KEY)
        return (record is not None and record != self.previous
                and json.loads(record[0]) == {"version": 1, "rules": self.rules})


def needs_acquisition(prior):
    return prior[1] is None or "handoff" in _confirmed(prior[0])


def remember_source(prior, owned, original, *, db_path=None):
    """Зафиксировать проверенную принадлежность до изменения списка в SQLite.

    Сохраняем handoff и привязку source до фактического применения. Если
    процесс прервётся, таймер проверит их и применит актуальный список.
    """
    record, _ = prior
    data = _confirmed(record)
    if "source" in data:
        data["rules"] = owned
        _write(record, data, db_path, expected_config=original)


def owned_for_sync(prior, config, known, active):
    data = _confirmed(prior[0])
    if "source" in data:
        return rules_at(config, data["source"])
    if "handoff" in data:
        raise ConflictError("Нет проверки исходной версии после возврата. Сверьте правила до изменения конфига.")
    if prior[1] is None:
        blocklist.require_unowned(config, known)
    return prior[1] or []


def owned_for_rollback(prior, original, config, known, active, target):
    data = _confirmed(prior[0])
    if data.get("handoff") == target and data.get("rollback", {}).get("sha256") == hashlib.sha256(original).hexdigest():
        return rules_at(config, data["rollback"])
    return owned_for_sync(prior, config, known, active)


def interrupted(record):
    return record is not None and bool(json.loads(record[0]).keys() & {"before", "source"})



def settle(record, *, handoff=None, rollback_proof=None, db_path=None, backup_id=None, expected_config=None):
    if record is None and not handoff:
        return None
    data = _confirmed(record)
    if "source" in data and not handoff:
        # Пустой исходный комплект проверен; рабочий файл менять не требовалось.
        data = {"version": 1, "rules": []}
    else:
        data.pop("source", None)
    if handoff:
        data["handoff"] = handoff
        if rollback_proof:
            data["rollback"] = rollback_proof
        data = bind_return(data, backup_id)
    if record and data == json.loads(record[0]):
        return record
    return _write(record, data if data["rules"] is not None or "handoff" in data else None, db_path,
                  expected_config=expected_config)


def restore_handoff(installed, prior):
    _write(installed, prior, None)


def remove_backup_binding(record):
    data = json.loads(record[0])
    del data["return335"]
    return _write(record, data, None)


def interrupted_handoff_rules(record, original, config, interrupted_target, writer_version):
    """Проверить происхождение правил без изменения записи до успешного возврата."""
    if record is None:
        return
    data = json.loads(record[0])
    if "handoff" not in data:
        return
    if "source" in data and interrupted_target == writer_version:
        # До первой синхронизации сохраняется проверка исходной версии.
        return
    proof = data.get("rollback", {})
    if interrupted_target != data["handoff"] or proof.get("sha256") != hashlib.sha256(original).hexdigest():
        raise ConflictError("Не подтверждены правила прерванного перехода. Сверьте конфигурацию до замены пакета.")
    return rules_at(config, proof)


def preview_sync(config, active, known, owned):
    preview = deepcopy(config)
    generated = []
    blocklist.sync_blocklist_rules(preview, active, known_items=known, owned=owned, written=generated)
    ensure_api_rule_first(preview)
    independent = [rule for rule in effective_routing_field(config, "rules", []) if rule not in owned]
    after = [rule for rule in effective_routing_field(preview, "rules", []) if rule not in generated]
    if repr(independent) != repr(after):
        raise ConflictError("Синхронизация менеджера изменит приоритет правила API. Сверьте маршруты до продолжения.")
    return preview, generated


def certify_source(config_path, db_path, version, digest):
    """Вызывается под блокировками установленного менеджера до замены его пакета."""
    original = config_path.read_bytes()
    if version not in ("3.3.3", "3.3.4") or hashlib.sha256(original).hexdigest() != digest:
        raise ConflictError("Исходная версия или проверенный конфиг изменились до обновления.")
    config = parse_config(original)
    with database.session(db_path, read_snapshot=True) as connection:
        prior = read(connection, original, rechecking_version=version)
        known = activity_blocklist.list_blocks(connection)
        active = activity_blocklist.active_blocks(connection, utc_stamp())
    owned = blocklist.after_handoff(config, prior[1] or [], version, known, active)
    preview_sync(config, active, known, owned)
    data = _confirmed(prior[0])
    data.pop("rollback", None)
    data.update(handoff=version, source={**proof_for(original, owned), "routingSha256": rules_digest(config)})
    if config_path.read_bytes() != original:
        raise ConflictError("Конфигурация изменилась до записи результата проверки исходной версии.")
    installed = _write(prior[0], data, db_path)
    return prior[0], installed


def apply(original, prior, written, operation, *, db_path=None, handoff=None, backup_id=None, restore_changed=None):
    """Храним прежнюю копию до успеха Xray. Транзакции SQLite заканчиваются до перезапуска."""
    record, _ = prior
    pending = _write(record, {**_confirmed(record), "before": hashlib.sha256(original).hexdigest()}, db_path)
    applied = None
    confirmed = None
    try:
        applied = operation()
        confirmed = {"version": 1, "rules": written} if applied.changed else record
        if applied.changed and handoff:
            confirmed["handoff"] = handoff
            confirmed["rollback"] = proof_for(applied.installed_bytes, written)
            confirmed = bind_return(confirmed, backup_id)
        return applied, _write(pending, confirmed, db_path,
                               expected_config=applied.installed_bytes if backup_id and applied.changed else None)
    except BaseException as error:
        expected_record = pending
        if applied is not None and applied.changed and isinstance(confirmed, dict):
            with closing(database.connect(db_path, read_only=True)) as connection:
                current = settings.get_metadata_record(connection, KEY)
            if current is not None and json.loads(current[0]) == confirmed:
                if backup_id:
                    # Именованный возврат продолжится с подтверждённым конфигом передачи.
                    raise
                # Для обычной операции вызывающий сценарий также откатывает запись адреса.
                expected_record = current
        def restore():
            current_bytes = paths().config.read_bytes()
            if applied is None and getattr(error, "installation_not_started", False):
                _write(expected_record, record, db_path)
                return
            if restore_changed and applied is not None and current_bytes not in (original, applied.installed_bytes):
                restore_changed(current_bytes, expected_record)
                return
            if applied is not None and applied.changed and current_bytes != original:
                restore_config_backup(applied, durable=True)
            elif applied is not None and applied.restarted and applied.installed_bytes != original:
                restart_installed_config(expected=original)
            # При посторонней записи или неудаче восстановления сохраняем запрет
            # на автоматическое распознавание правил по неподтверждённому состоянию.
            if paths().config.read_bytes() == original:
                _write(expected_record, record, db_path)
        compensate(error, [("Копия правил блокировки", restore)])


def undo(original, prior, installed_record, action, *, db_path=None):
    """Возвратить предыдущую копию только после восстановления соответствующего файла."""
    pending = _write(installed_record, {**_confirmed(installed_record), "before": hashlib.sha256(original).hexdigest()}, db_path)
    try:
        action()
        _write(pending, prior, db_path)
    except BaseException as error:
        def restore_record():
            if paths().config.read_bytes() == original:
                _write(pending, installed_record, db_path)
        compensate(error, [("Копия правил блокировки", restore_record)])
