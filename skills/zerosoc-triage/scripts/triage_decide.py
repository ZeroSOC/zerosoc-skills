#!/usr/bin/env python3
"""Apply the triage decision rule of Detection & Analysis §1.5 to an observations ledger. Standard library only.

  triage_decide.py ledger.json [--close-as fp|benign] [--json]

Ledger (JSON):
{
  "case_uid": "CASE-1",
  "playbook": "04-Playbooks/01-Triage/endpoint.md", "playbook_version": "2026-09-16", "domain": "Endpoint",
  "alerts":   [{"id": "DF-1", "type": "Credential dumping", "entity": "host-1", "confidence": "High"|null,
                "severity": "High", "technique": "T1003"}],
  "detection_metadata": {...},   the output of scripts/alert_metadata.py: what each Alert's detection
                                 asserts (§1.1), the remediation the source already performed, and the
                                 assertions it did not supply
  "observations": [{"id": "O1", "alert": "DF-1"|absent, "desc": "...", "side": "Malicious"|"Benign"|null, "confidence": "Low|Medium|High",
                "about": ["<entity name or hash>"], "covers": ["DF-1"],
                "not_covering": [{"alert": "DF-2", "reason": "..."}],
                "condition": "false_positive"|"benign"|null, "artifact": "hash:...",
                "retracted": false, "event_refs": ["<event id or link>"], "first_seen": "2026-09-14T14:55:41Z",
                "timeline": false, "attacks": ["T1053.005"]}],
  "evidence_inventory": {"extracted": 31, "source_count": 31, "source_count_basis": "source", "complete": true},
  "entities": [{"type": "file", "name": "...", "sha256": "...", "alert_ids": ["DF-1"], ...}],
                                 the inventory's entities, as scripts/evidence_inventory.py --json lists them
  "no_information_refs": ["<event id>"], "scoped_negative_refs": ["<event id>"],
  "visibility_gaps": [{"data_source": "...", "check_prevented": "..."}],
  "duplicate_of": null | "CASE-0"
}
Alerts are the first Malicious observations at the tool's confidence, or at the level their severity maps to.
"attacks" on a Malicious observation are the techniques it shows. The rule does not read them, and the triage
ledger holds none for the Case: the Incident's techniques are assessed at confirmation (§2.5).
The observations may list them too, numbered O1, O2, ... as the Note numbers them, each naming its alert in
"alert": the rule reads an alert once, from "alerts". An "alert" that names no alert of "alerts" is ignored.
The confidence leaving triage rises on independent alerts of different types **or techniques**, which are
the techniques the detections named. The coverage rule itself is unchanged: what the source already
neutralized is reported with the decision and never weighed into it — a block is a response, not an
explanation. What a source recommends is indicative (§1.5): a recommendation the run made nothing of
holds nothing up.
"event_refs" are the events an observation rests on: a Malicious observation that cites nothing but one alert
of the ledger (its own id and the ids merged into it) says of that alert what its detection asserted — it
**restates** it (§1.5), is set aside however it is tagged, and is reported under "restated_alerts". One that
cites a check's result, an item of the alert's own evidence it read further, or two or more alerts it
relates, stands beyond the alerts. "no_information_refs" are the results that carried no information (a
lookup that knows nothing of the indicator, a search that finds no approval, a lookup not answered) and
"scoped_negative_refs" the checks that covered the question and found nothing, which are cited like any
other result (§2.4). An observation is read without the first kind, on either side: one that rests on them
alone carries no weight, Benign or Malicious, covers nothing and is reported under "no_information", and a
Malicious one that rests on them and an alert restates the alert. A reference is one kind or the other,
never both. A ledger with no "scoped_negative_refs" key is read the same way, and "no_information_note" says
so (scripts/no_information.py). "first_seen" is when the thing it reports
happened (not when the observation was made) and "timeline" flags it for the Case Timeline: this rule reads
neither, and note_elements.py and timeline.py read them from this same ledger.
"condition" on a Benign observation is the kind of the playbook condition it named, read off the list the
condition belongs to (Playbook Architecture §4.1) — never a kind the executor labelled itself. The verdict a
Close carries is the rule's (§1.5): Benign (5) when the covering observation of the highest confidence names a
Benign condition, False Positive (1) otherwise — both kinds at that confidence, or no condition named at all.
--close-as is read only for a ledger whose observations carry no "condition" key, written before it existed.
A Close states "severity_id" 1 (Informational), whichever verdict it carries: every closing verdict other
than an Incident sets the Case's severity to it (Definitions §7), so that a closed Case is never read as a
live one, and the source's own severity stays in the Case's `vendor_attributes`. A Promote states none: the
severity of an open Case is the one triage validated (§1.4).
Observations with side null are context and do not score.
Which alerts a Benign observation covers is read off the evidence, not chosen: "about" (and "artifact") name
the entities of "entities" it rests on, by any value the inventory holds for them (a name, a hash, a sign-in
name; case and a type prefix such as "sha256:" aside), and it covers every alert citing one of them, besides
any alert "covers" names. An alert it does not explain is left out only through "not_covering" with a reason.
An observation naming neither entity nor alert covers none. A ledger with no "entities", written before them,
reads one naming no alert as covering every alert. "coverage_note" reports each of these readings.
Prints the decision, the coverage per alert, the confidence leaving triage and the verdict to record.
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import no_information  # copied next to this script by tools/build_references.py
try:
    from evidence_inventory import note as inventory_note
except ImportError:  # the shared script is copied next to this one by tools/build_references.py
    inventory_note = None
try:
    from alert_metadata import decision_notes, neutralized, techniques_of
except ImportError:
    decision_notes = neutralized = techniques_of = None
from confidence import LEVELS, W, alert_confidence  # the shared confidence derivation (§1.5)


def _key(a):
    """Same type on the same entity is one alert to the rule (§1.5)."""
    return (a.get("type", "").strip().lower(), a.get("entity", "").strip().lower())


def dedupe_alerts(alerts):
    best = {}
    for a in alerts:
        key = _key(a)
        c = alert_confidence(a)
        if key not in best or W[c] > W[alert_confidence(best[key])]:
            best[key] = dict(a, confidence=c)
    return list(best.values())


def alert_ids(ledger):
    """Which alert of the ledger each id belongs to: its own id and the ones merged into it."""
    out = {}
    for n, a in enumerate(ledger.get("alerts", [])):
        for i in [a.get("id"), *(a.get("merged_ids") or [])]:
            if i:
                out[str(i)] = n
    return out


def restates_alerts(f, ids, empty=frozenset()):
    """A Malicious observation that cites one alert and nothing else says of it what its detection already
    asserted: the alert is weighed by the coverage rule and is not counted twice as evidence beyond itself.
    One that cites two alerts relates them, and one that cites an evidence item or a check's result read
    something the detection did not state — both stand beyond the alerts (§1.5)."""
    refs = no_information.informative(f, empty)
    return bool(refs) and all(r in ids for r in refs) and len({ids[r] for r in refs}) == 1


def close_verdict(covering):
    """§1.5: the verdict a Close carries, from the conditions the covering Benign observations named.

    The covering observation of the highest confidence decides: Benign (5) when it names a Benign
    condition and no False Positive one is named at that confidence; False Positive (1) otherwise —
    including when no covering observation names a condition of either list. None when the ledger
    predates the field: no observation carries a "condition" key at all."""
    if not any("condition" in f for f in covering):
        return None, None
    top = max((W[f["confidence"]] for f in covering), default=0)
    kinds = {f.get("condition") for f in covering if W[f["confidence"]] == top}
    if "benign" in kinds and "false_positive" not in kinds:
        return 5, "Benign Positive"
    return 1, "False Positive"


CLOSED = 1
"""The severity a Close states: Informational, at every closing verdict other than an Incident (Definitions §7)."""

EMIT = {1: "tuning ticket to Phase 1", 5: "exception ticket: the Knowledge Base entry proposed for a person to confirm, unless the Knowledge Base already holds it"}


NAMES = ("name", "value", "sha256", "sha1", "md5", "upn", "account", "address")
"""The values an inventory entity can be named by in an observation's "about"."""

PREFIXES = ("sha256:", "sha1:", "md5:", "hash:", "file:", "process:", "device:", "host:", "user:", "account:",
            "upn:", "ip:", "url:", "mailbox:")
"""Type prefixes an executor may write before a value; the value is what names the entity."""


def _named(value):
    value = "" if value is None else str(value).strip().lower()
    prefix = next((p for p in PREFIXES if value.startswith(p)), "")
    return value[len(prefix):].strip()


def alerts_citing(ledger):
    """Each value an entity of the inventory is named by -> the alerts whose evidence cites that entity."""
    out = {}
    for entity in ledger.get("entities") or []:
        cited = {str(i) for i in entity.get("alert_ids") or []}
        for field in NAMES:
            if entity.get(field) not in (None, ""):
                out.setdefault(_named(entity[field]), set()).update(cited)
    return out


def alert_groups(ledger):
    """Each alert id of the ledger -> every id that counts as the same alert: the alerts of one type on one
    entity, which the rule counts once, and the ids merged into them."""
    by_key = {}
    for a in ledger.get("alerts", []):
        by_key.setdefault(_key(a), set()).update(str(i) for i in [a.get("id"), *(a.get("merged_ids") or [])] if i)
    return {i: ids for ids in by_key.values() for i in ids}


def covered_alerts(b, ledger, citing, groups, notes):
    """The alert ids a Benign observation covers, and the ones it leaves out with a reason. The first is
    None, meaning every alert, only for a ledger written before "entities", where an observation that
    named no alert covered them all."""
    named = {str(a) for a in b.get("covers") or []}
    for value in b.get("about") or []:
        found = citing.get(_named(value))
        if found is None:
            notes.append(f"{b['id']}: '{value}' names no entity of the evidence inventory")
        named |= found or set()
    if b.get("artifact"):  # what it counts once by is what it rests on, where the inventory names it
        named |= citing.get(_named(b["artifact"]), set())
    excluded = set()
    for exclusion in b.get("not_covering") or []:
        alert = exclusion.get("alert") if isinstance(exclusion, dict) else exclusion
        reason = exclusion.get("reason") if isinstance(exclusion, dict) else None
        if not alert:
            notes.append(f"{b['id']}: an exclusion names no alert, and is ignored")
        elif not str(reason or "").strip():
            notes.append(f"{b['id']} leaves out {alert} without a reason, and the exclusion is ignored")
        else:
            excluded |= groups.get(str(alert), {str(alert)})
    legacy = "entities" not in ledger and not b.get("covers") and not b.get("about")
    return (None if legacy else named - excluded), excluded


def explained_at(covering):
    """How sure the explanation of one alert is (§1.5): the strongest Benign observation covering it, one
    level higher when two or more independent ones at Medium or High cover it."""
    if not covering:
        return 0
    level = max(W[b["confidence"]] for b in covering)
    if len({b.get("artifact") or b["id"] for b in covering if W[b["confidence"]] >= 2}) >= 2:
        level += 1
    return min(3, level)


def _decide(ledger):
    alerts = dedupe_alerts(ledger.get("alerts", []))
    ids = alert_ids(ledger)
    # an observation naming an alert of the ledger in `alert` is that alert (O1, O2, ...): read once,
    # from `alerts`; one naming no alert of the ledger is read like any other
    active = [f for f in ledger.get("observations", [])
              if (f.get("alert") is None or str(f["alert"]) not in ids) and not f.get("retracted") and f.get("side") in ("Malicious", "Benign")]
    empty, empty_note = no_information.refs(ledger)
    weightless = [f for f in active if no_information.carries_nothing(f, empty)]
    restated = [f for f in active if f["side"] == "Malicious" and f not in weightless and restates_alerts(f, ids, empty)]
    mal = [f for f in active if f["side"] == "Malicious" and f not in restated and f not in weightless]
    ben = [f for f in active if f["side"] == "Benign" and f not in weightless]
    coverage, notes = [], []
    citing, groups = alerts_citing(ledger), alert_groups(ledger)
    reach = {b["id"]: covered_alerts(b, ledger, citing, groups, notes) for b in ben}

    def explains(b, same):
        covered, excluded = reach[b["id"]]
        return not (same & excluded) if covered is None else bool(same & covered)

    for a in alerts:
        same = groups.get(str(a["id"]), {str(a["id"])})
        covering = [b for b in ben if explains(b, same)]
        if a["confidence"] == "High":
            covered = any(b["confidence"] == "High" for b in covering)
            rule = "High alert: needs a Benign (High) observation"
        else:
            total = sum(W[b["confidence"]] for b in covering)
            covered = total > W[a["confidence"]]
            rule = f"Benign weights {total} vs alert weight {W[a['confidence']]} (needs more)"
        coverage.append({"alert": a["id"], "confidence": a["confidence"], "covered": covered, "covering": [b["id"] for b in covering], "rule": rule,
                         "explained_at": explained_at(covering)})
    all_covered = bool(alerts) and all(c["covered"] for c in coverage)
    close_ok = not mal and all_covered
    result = {"case_uid": ledger.get("case_uid"), "alerts_considered": [a["id"] for a in alerts], "coverage": coverage,
              "malicious_beyond_alerts": [f["id"] for f in mal], "restated_alerts": [f["id"] for f in restated],
              "no_information": [f["id"] for f in weightless],
              "benign_observations": [f["id"] for f in ben]}
    if empty_note:
        result["no_information_note"] = empty_note
    if any(reach[b["id"]][0] is None for b in ben):
        notes.append("the ledger names no entities: a Benign observation that names no alert is read as covering"
                     " every alert, as ledgers written before them were")
    if notes:
        result["coverage_note"] = "; ".join(notes)
    if ledger.get("duplicate_of"):
        result.update(decision="Close", verdict_id=10, verdict="Duplicate", severity_id=CLOSED, master_case_uid=ledger["duplicate_of"],
                      reminder="Duplicate only if all four §1.5 criteria were validated: matching core entities, overlapping timeline, active assignment, evidence merged.")
    elif close_ok:
        covering_ids = {i for c in coverage for i in c["covering"]}
        verdict_id, verdict = close_verdict([b for b in ben if b["id"] in covering_ids])
        if verdict_id is None:
            result.update(decision="Close", verdict_id=None, severity_id=CLOSED, verdict="False Positive (1) if a False Positive condition explains the alerts; Benign (5) if a Benign condition does (use --close-as)")
        else:
            result.update(decision="Close", verdict_id=verdict_id, verdict=verdict, severity_id=CLOSED, emit=EMIT[verdict_id],
                          verdict_rule="the covering observation of the highest confidence names a Benign condition" if verdict_id == 5
                          else "no Benign condition named by a covering observation of the highest confidence")
    else:
        why = []
        if mal: why.append("Malicious observations exist beyond the alerts: " + ", ".join(f["id"] for f in mal))
        if not all_covered: why.append("not every alert is covered: " + ", ".join(c["alert"] for c in coverage if not c["covered"]))
        if not alerts: why.append("no alert in the Case")
        result.update(decision="Promote", verdict_id=0, verdict="none (promoted Cases carry no verdict)", why=why)
    # confidence (§1.5): on a Close, the least explained alert; on a Promote, the confidence leaving triage
    if alerts and close_ok and not ledger.get("duplicate_of"):
        weakest = min(coverage, key=lambda c: c["explained_at"])
        level = weakest["explained_at"]
        notes = [f"close: as sure as its least explained alert, {weakest['alert']}: the strongest Benign observation covering it,"
                 " one level higher when two or more independent ones at Medium or High cover it"]
        result.update(confidence_id=level, confidence=LEVELS[level - 1], confidence_notes=notes)
    elif alerts:
        level = max(W[a["confidence"]] for a in alerts)
        named = techniques_of(ledger.get("detection_metadata")) if techniques_of else {}
        kinds = set()
        for a in alerts:
            ids = [i for i in [a["id"], *(a.get("merged_ids") or [])] if named.get(i)]
            asserted = frozenset(str(t).strip().upper() for i in ids for t in named[i])
            # one shape for a kind, so the same kind named twice counts once: the techniques the
            # detection named, or, where it named none, the alert type itself
            kinds.add(asserted or frozenset({(a.get("technique") or a.get("type", "")).strip().lower()}))
        artifacts = {f.get("artifact") or f["id"] for f in mal if W[f["confidence"]] >= 2}
        raised = len(kinds) >= 2 or len(artifacts) >= 2
        if raised: level += 1
        lowered = bool(ben) and not close_ok
        if lowered: level -= 1
        level = max(1, min(3, level))
        notes = []
        if raised: notes.append("+1: independent alerts of different types/techniques or two or more independent Malicious observations at Medium or High")
        if lowered: notes.append("-1: Benign observations exist but do not close the Case")
        result.update(confidence_id=level, confidence=LEVELS[level - 1], confidence_notes=notes)
    return result


def decide(ledger):
    """The §1.5 decision, with the evidence inventory and what the detection asserts read at the gate.

    The coverage rule is untouched by either: an incomplete inventory is reported beside the
    decision, and what the source recommends is indicative and holds nothing up.
    """
    r = _decide(ledger)
    inventory = inventory_note(ledger.get("evidence_inventory")) if inventory_note else None
    if inventory:
        r["evidence_inventory_note"] = inventory
    record = ledger.get("detection_metadata")
    if decision_notes:
        r["detection_notes"] = decision_notes(record)
    if record:
        r["neutralized_entities"] = neutralized(record)
        if record.get("candidate_incident_categories"):
            r["candidate_incident_categories"] = record["candidate_incident_categories"]
    return r


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    if not args:
        print(__doc__); sys.exit(2)
    ledger = json.load(open(args[0]))
    try:
        r = decide(ledger)
    except ValueError as exc:
        sys.exit(f"invalid ledger: {exc}")
    if "--close-as" in sys.argv and r["decision"] == "Close" and r.get("verdict_id") is None:
        # a ledger written before observations carried their condition: the caller says which kind
        kind = sys.argv[sys.argv.index("--close-as") + 1].lower()
        r["verdict_id"], r["verdict"] = (1, "False Positive") if kind == "fp" else (5, "Benign Positive")
        r["emit"] = EMIT[r["verdict_id"]]
    if "--json" in sys.argv:
        print(json.dumps(r, indent=2)); return
    print(f"Decision: {r['decision']}  verdict: {r.get('verdict')}")
    if r.get("severity_id"): print(f"Severity at the close: Informational ({r['severity_id']}); the source's own stays in vendor_attributes")
    for c in r["coverage"]:
        print(f"  alert {c['alert']} ({c['confidence']}): {'covered' if c['covered'] else 'NOT covered'} by {c['covering'] or '-'} — {c['rule']}")
    if r.get("why"): print("  why: " + "; ".join(r["why"]))
    if "confidence" in r:
        print(f"Confidence leaving triage: {r['confidence']} ({r['confidence_id']})" + (" — " + "; ".join(r["confidence_notes"]) if r["confidence_notes"] else ""))
    if r.get("emit"): print("Emit: " + r["emit"])
    if r.get("reminder"): print(r["reminder"])
    if r.get("candidate_incident_categories"):
        print("Candidate Incident Categories from the techniques the detections named: " + ", ".join(r["candidate_incident_categories"]))
    if r.get("no_information"): print("Carry no information (not counted): " + ", ".join(r["no_information"]))
    for key in ("evidence_inventory_note", "no_information_note", "coverage_note"):
        if r.get(key): print("Note: " + r[key])
    for note in r.get("detection_notes", []): print("Note: " + note)


if __name__ == "__main__":
    main()
