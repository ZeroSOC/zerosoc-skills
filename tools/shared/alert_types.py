#!/usr/bin/env python3
"""Build the ledger's alerts from the alert types the executor chose. Standard library only.

  alert_types.py alerts.json [--json]

The same alert type on the same entity counts once, and so do the alerts the source holds as one (its
update of an alert, which may not name the entity yet). The executor chooses
each alert's type from the Alert Catalogs of the triage playbooks (select_playbook.py --catalogs), by
what the detection fires on: its description, its evidence, its techniques and what detected it. The
title is the source's name for the detection and decides nothing. This script checks each choice
against the framework's alert types and collapses each of these to the strongest alert, listing what it
merged; the collapsed alert keeps the entity one of them names.

alerts.json: a list of {"id", "title", "entity", "alert_type"?, "no_type_reason"?, "severity"?,
"confidence"?, "threat_family"?, "technique"?, "detector_id"?, "source_alert"?}. "source_alert" is the
source's own id of the alert it belongs to: the alerts sharing one are one alert. "alert_type" is a row of the framework's alert types;
an alert no row fits carries "no_type_reason" in its place, keeps its title as its type, and is
flagged "unmapped" with that reason: the taxonomy is not bent to cover what it does not describe (a
source's correlation, attribution or containment record states a conclusion, not a behaviour). An
alert type the framework does not hold, or an alert with neither field, is refused: exit 2.

Output: the "alerts" array of ledger.json (format in triage_decide.py). Each entry also carries
"alert_type" and "side": "Malicious", so the same entries seed the observations of resolve.py, where
one type on one entity again counts once.
"""
import argparse, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "references", "framework"))
TAXONOMY = os.path.join("02-Taxonomy", "alert_types.md")

sys.path.insert(0, HERE)  # the shared scripts sit beside this one (copied by build_references)
from confidence import W, alert_confidence  # noqa: E402


def framework_alert_types(markdown):
    """Alert type -> telemetry domain, read from the framework's alert_types.md tables."""
    out, domain = {}, None
    for line in markdown.splitlines():
        h = re.match(r"^##\s+(.+?)\s*$", line)
        if h:
            domain = h.group(1)
            continue
        row = re.match(r"^\|\s*([^|]+?)\s*\|", line)
        if row and domain and row.group(1) not in ("Alert Type",) and not set(row.group(1)) <= set("-: "):
            out[row.group(1)] = domain
    return out


def known_types(root=ROOT):
    with open(os.path.join(root, TAXONOMY), encoding="utf-8") as handle:
        return framework_alert_types(handle.read())


def typed(alert, known):
    """The alert as the ledger carries it: {"type", "domain", "unmapped", ...}.

    The type is the executor's choice, held to the framework's names: its domain is the one the
    taxonomy gives the type. An alert no type fits keeps its own title, with the reason.
    """
    title = re.sub(r"\s+", " ", str(alert.get("title") or "")).strip()
    chosen = str(alert.get("alert_type") or "").strip()
    reason = str(alert.get("no_type_reason") or "").strip()
    if chosen:
        domain = next((d for t, d in known.items() if t.casefold() == chosen.casefold()), None)
        if domain is None:
            raise ValueError(f"alert {alert.get('id')}: '{chosen}' is not an alert type of the framework;"
                             " choose a row of an Alert Catalog, or give no_type_reason")
        chosen = next(t for t in known if t.casefold() == chosen.casefold())
    elif not reason:
        raise ValueError(f"alert {alert.get('id')}: neither an alert_type nor a no_type_reason")
    out = {"id": alert.get("id"), "type": chosen or title, "alert_type": chosen or title, "side": "Malicious",
           "domain": domain if chosen else None, "entity": str(alert.get("entity") or ""),
           "confidence": alert_confidence(alert), "source_title": title, "unmapped": not chosen}
    if not chosen:
        out["unmapped_reason"] = reason
    for key in ("severity", "technique", "detector_id", "source_alert"):
        if alert.get(key):
            out[key] = alert[key]
    return out


def build_alerts(alerts, known):
    """Typed alerts, in first-seen order, each set of one alert collapsed to the strongest: the same type on
    the same entity, or the same "source_alert"."""
    groups, keys = [], {}
    for alert in alerts:
        c = typed(alert, known)
        own = [("type", c["type"].strip().lower(), str(c["entity"]).strip().lower())]
        if str(alert.get("source_alert") or "").strip():
            own.append(("source", str(alert["source_alert"]).strip().lower()))
        found = sorted({keys[k] for k in own if k in keys})
        if not found:
            groups.append([c])
            n = len(groups) - 1
        else:
            n = found[0]
            for other in found[1:]:  # an alert joining two sets makes them one
                groups[n] += groups[other]
                groups[other] = []
                keys.update({k: n for k, g in keys.items() if g == other})
            groups[n].append(c)
        keys.update({k: n for k in own})
    out = []
    for group in filter(None, groups):
        kept = dict(max(group, key=lambda x: W[x["confidence"]]))  # the first of the strongest
        kept["entity"] = kept["entity"] or next((x["entity"] for x in group if x["entity"]), "")
        kept["merged_ids"] = [x["id"] for x in group]
        out.append(kept)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("alerts")
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        out = build_alerts(json.load(open(a.alerts, encoding="utf-8")), known_types(a.root))
    except ValueError as refused:
        print(refused, file=sys.stderr)
        sys.exit(2)
    if a.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return
    from source_profile import shown
    for x in out:
        flag = f"  no alert type fits: {x['unmapped_reason']}" if x["unmapped"] else ""
        merged = f"  (counts once for {', '.join(x['merged_ids'])})" if len(x["merged_ids"]) > 1 else ""
        print(f"{x['id']}\t{x['type']}\t{shown(x['entity'])}\t{x['confidence']}{merged}{flag}")


if __name__ == "__main__":
    main()
