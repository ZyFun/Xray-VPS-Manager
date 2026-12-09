"""Подтверждённые правила блокировки и защита промежутка между SQLite и Xray."""
from copy import deepcopy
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
from xray_vps_manager.xray.apply import restore_config_backup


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


def read(connection, original, *, rechecking_version=None):
    record = settings.get_metadata_record(connection, KEY)
    if record is None:
        return None, None
    try:
        data = json.loads(record[0])
        rules = data["rules"]
        if type(data.get("version")) is not int or data["version"] != 1 or data.keys() - {"version", "rules", "before", "handoff", "source", "rollback"}:
            raise ValueError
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


def _write(expected, value, db_path):
    with database.write_session(db_path, durable=True) as connection:
        if settings.get_metadata_record(connection, KEY) != expected:
            raise ConflictError("Сохранённая копия блокировок изменилась. Запись остановлена.")
        if isinstance(value, dict):
            settings.set_metadata(connection, KEY, json.dumps(value, ensure_ascii=False))
        else:
            settings.restore_metadata_record(connection, KEY, value)
        return settings.get_metadata_record(connection, KEY)


def _confirmed(record):
    data = json.loads(record[0]) if record else {"version": 1, "rules": None}
    data.pop("before", None)
    return data


def needs_acquisition(prior):
    return prior[1] is None or "handoff" in _confirmed(prior[0])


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



def settle(record, *, handoff=None, rollback_proof=None, db_path=None):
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
    if record and data == json.loads(record[0]):
        return record
    return _write(record, data if data["rules"] is not None or "handoff" in data else None, db_path)


def restore_handoff(installed, prior):
    _write(installed, prior, None)


def interrupted_handoff_rules(record, original, config, interrupted_target):
    """Проверить происхождение правил без изменения записи до успешного возврата."""
    if record is None:
        return
    data = json.loads(record[0])
    if "handoff" not in data:
        return
    if "source" in data and interrupted_target == "3.3.5":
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
        raise ConflictError("Синхронизация 3.3.5 изменит приоритет правила API. Сверьте маршруты до продолжения.")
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


def apply(original, prior, written, operation, *, db_path=None, handoff=None):
    """Храним прежнюю копию до успеха Xray. Транзакции SQLite заканчиваются до перезапуска."""
    record, _ = prior
    pending = _write(record, {**_confirmed(record), "before": hashlib.sha256(original).hexdigest()}, db_path)
    applied = None
    try:
        applied = operation()
        confirmed = {"version": 1, "rules": written} if applied.changed else record
        if applied.changed and handoff:
            confirmed["handoff"] = handoff
            confirmed["rollback"] = proof_for(applied.installed_bytes, written)
        return applied, _write(pending, confirmed, db_path)
    except BaseException as error:
        def restore():
            if applied is not None and applied.changed:
                restore_config_backup(applied, durable=True)
            # При посторонней записи или неудаче восстановления сохраняем запрет
            # на автоматическое распознавание правил по неподтверждённому состоянию.
            if paths().config.read_bytes() == original:
                _write(pending, record, db_path)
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
