#!/usr/bin/env python3
"""Build the evidence inventory of a Case and record its completeness. Standard library only.

  evidence_inventory.py evidence.json [--source-count N [--source-basis source|reproduction]]
                        [--alert-devices devices.json] [--json]

Extraction is a step, not a side effect of reading: before the ledger is started, every entity the
source attaches to the Case's alerts is listed once, joined to its device, with the alerts that cite it,
and the number of distinct entities is compared with the number the source itself shows (N: its list of
unique evidence items, not the per-alert rows). A mismatch is printed and recorded, so a ledger is never
silently built from part of the evidence.

The comparison is only as good as N. --source-basis says where it came from: "source" (the default) when
the source itself showed it, "reproduction" when a tool rebuilt it from the same alerts' evidence, as a
client library can to stand in for a figure the source shows only in its console. A reproduction made with
the same identity rule always matches, so a match against one is recorded as unverified: it cannot show an
entity the extraction missed. A mismatch against one is still a fault, and is reported.

evidence.json: a list of rows {"type": "process|file|device|user|ip|url|registry|mailbox|...", "name"|"value",
"device"?, "alert_ids": [...], ...any attributes (pid, created, sha256, path, command_line, verdict)}.
Rows the source leaves without a device are attached through the device row of the same alert;
devices.json ({"<alert id>": "<device name>"}) settles the alerts that cite several devices.
Record the printed "evidence_inventory" object in ledger.json; the decision scripts surface it.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # the shared scripts sit beside this one

IDENTITY = ("sha256", "sha1", "pid", "created", "path", "key", "process_uid", "object_id", "aad_object_id", "user_sid",
            "sid", "upn", "mde_device_id", "device_id", "resource_id", "app_id")
"""What tells two evidence items apart besides their type and label: rows that differ on one are two items,
so two accounts or two devices that share a name are never merged."""


SCOPED = ("process", "file", "registry")  # the same name on two devices is two entities


def _type(row):
    return str(row.get("type", "")).strip().lower()


def _label(row):
    return row.get("name") or row.get("value")


def _identity(row):
    return (_type(row), str(_label(row) or "").strip().lower()) + tuple(str(row.get(k, "")).strip().lower() for k in IDENTITY)


def _same_place(entity, row, device):
    """Unscoped types match on identity alone; scoped ones unless both devices are known and differ."""
    if _type(row) not in SCOPED or not entity.get("device") or not device:
        return True
    return str(entity["device"]).lower() == str(device).lower()


def _ids(row):
    ids = row.get("alert_ids") or []
    return [ids] if isinstance(ids, str) else list(ids)


def _devices_by_alert(rows):
    """Alert id -> device, from the device rows themselves; an alert citing several devices joins nothing."""
    seen = {}
    for row in rows:
        if _type(row) == "device" and _label(row):
            for alert_id in _ids(row):
                seen.setdefault(alert_id, set()).add(_label(row))
    return {alert_id: next(iter(names)) for alert_id, names in seen.items() if len(names) == 1}


def build(rows, alert_devices=None):
    """De-duplicated entities, each joined to its device and listing the alerts that cite it."""
    alert_devices = dict(_devices_by_alert(rows), **(alert_devices or {}))
    by_identity, entities = {}, []
    for row in rows:
        ids = _ids(row)
        device = row.get("device") or next((alert_devices[i] for i in ids if i in alert_devices), None)
        if _type(row) == "device":
            device = _label(row) or device
        candidates = by_identity.setdefault(_identity(row), [])
        entity = next((e for e in candidates if _same_place(e, row, device)), None)
        if entity is None:
            entity = dict(row, device=device, alert_ids=[])
            candidates.append(entity)
            entities.append(entity)
        entity["device"] = entity.get("device") or device
        entity["alert_ids"] = sorted(set(entity["alert_ids"]) | set(ids))
        for k, v in row.items():
            entity.setdefault(k, v)
    _key_entities(entities)
    return {"count": len(entities), "rows": len(rows), "entities": entities}


def _key_entities(entities):
    """Each evidence item with the entity it is (coverage.py): its "entity_key", its short "handle" (F1, P2,
    U1, D1, ...) and whether the key is an "identifier", a "fallback" or only a "name". Copies of one content
    are several items of one entity; the count stays the count of items."""
    try:
        from coverage import Inventory  # the shared scripts sit beside this one (copied by build_references)
    except ImportError:
        return
    inventory = Inventory(entities)
    for e in entities:
        key = inventory.key(e)
        e.update(entity_key=key, handle=inventory.entities[key]["handle"], keyed_by=inventory.entities[key]["keyed_by"])


BASES = ("source", "reproduction")


def completeness(inventory, source_count, basis="source"):
    """The object to record in the ledger: extracted vs the count compared with, and where that came from."""
    if basis not in BASES:
        raise ValueError(f"unknown source count basis {basis!r}: one of {', '.join(BASES)}")
    complete = None if source_count is None else inventory["count"] == source_count
    return {"extracted": inventory["count"], "rows_read": inventory.get("rows"), "source_count": source_count,
            "source_count_basis": None if source_count is None else basis, "complete": complete}


def note(record):
    """One line for a decision script to print, or None when the inventory is complete and verified.

    A record written before the basis existed counts as "source", which is what its source_count meant."""
    if not record:
        return "evidence inventory not recorded: run scripts/evidence_inventory.py before starting the ledger"
    extracted, shown = record.get("extracted"), record.get("source_count")
    if record.get("complete") is None:
        return f"evidence inventory unverified: {extracted} entities extracted, the source count was not recorded"
    basis = record.get("source_count_basis")
    if basis not in (None, *BASES):
        return f"evidence inventory unverified: {extracted} entities extracted, against a count of unknown basis {basis!r}"
    reproduced = basis == "reproduction"
    if not record.get("complete"):
        against = "a count reproduced from the same evidence holds" if reproduced else "the source shows"
        if isinstance(extracted, int) and isinstance(shown, int) and extracted > shown:
            return f"evidence inventory mismatch: {extracted} entities extracted, {against} {shown}; check for entities listed twice under different names"
        return (f"evidence inventory incomplete: {extracted} of {shown} entities extracted"
                + (" (the count was reproduced from the same evidence)" if reproduced else "")
                + "; extract the rest before deciding")
    if reproduced:
        return (f"evidence inventory unverified: {extracted} entities extracted, matching a count reproduced from"
                " the same evidence, which cannot show an entity the extraction missed; the source's own count"
                " was not available")
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("evidence")
    ap.add_argument("--source-count", type=int)
    ap.add_argument("--source-basis", choices=BASES, default="source",
                    help="where --source-count came from: the source itself, or a reproduction from the same evidence")
    ap.add_argument("--alert-devices")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    devices = json.load(open(a.alert_devices, encoding="utf-8")) if a.alert_devices else None
    inventory = build(json.load(open(a.evidence, encoding="utf-8")), devices)
    record = completeness(inventory, a.source_count, a.source_basis)
    if a.json:
        print(json.dumps({"evidence_inventory": record, **inventory}, indent=2, ensure_ascii=False))
    else:
        from source_profile import shown  # the shared scripts sit beside this one (copied by build_references)
        for e in inventory["entities"]:
            attrs = " ".join(f"{k}={shown(e[k])}" for k in ("pid", "parent_pid", "created", "sha256", "sha1", "path", "command_line", "verdict", "remediation_status") if e.get(k) not in (None, ""))
            print(f"{e.get('handle') or '-'}\t{e.get('type')}\t{shown(_label(e))}\t{shown(e.get('device')) or '-'}\t{','.join(e['alert_ids'])}\t{attrs}")
        print(f"evidence_inventory: {json.dumps(record)}")
        if note(record):
            print(note(record).upper() if record.get("complete") is False else note(record))
    sys.exit(4 if record["complete"] is False else 0)


if __name__ == "__main__":
    main()
