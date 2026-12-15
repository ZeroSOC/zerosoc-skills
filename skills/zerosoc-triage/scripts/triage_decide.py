#!/usr/bin/env python3
"""Apply the triage decision rule to an observations ledger. Standard library only.

  triage_decide.py ledger.json [--close-as fp|benign] [--json]

Ledger (JSON):
{
  "case_uid": "CASE-1",
  "playbook": "04-Playbooks/01-Triage/endpoint.md", "playbook_version": "2026-09-16", "domain": "Endpoint",
  "alerts":   [{"id": "DF-1", "type": "Credential dumping", "entity": "host-1", "confidence": "High"|null,
                "severity": "High", "technique": "T1003"}],
  "detection_metadata": {...},   the output of scripts/alert_metadata.py: what each Alert's detection
                                 asserts, the remediation the source already performed, and the
                                 assertions it did not supply
  "observations": [{"id": "O1", "alert": "DF-1"|absent, "desc": "...", "side": "Malicious"|"Benign"|null, "confidence": "Low|Medium|High",
                "about": ["<entity name or hash>"], "covers": ["DF-1"],
                "not_covering": [{"alert": "DF-2", "reason": "..."}],
                "condition": "false_positive"|"benign"|null, "artifact": "hash:...", "exception": "EXC-0001@v2"|absent,
                "retracted": false, "event_refs": ["<event id or link>"], "first_seen": "2026-09-14T14:55:41Z",
                "timeline": false, "attacks": ["T1053.005"]}],
  "evidence_inventory": {"extracted": 31, "source_count": 31, "source_count_basis": "source", "complete": true},
  "entities": [{"type": "file", "name": "...", "sha256": "...", "alert_ids": ["DF-1"], "ref": "EVI-1"|absent, ...}],
                                 the inventory's entities, as scripts/evidence_inventory.py --json lists them
  "no_information_refs": ["<event id>"], "scoped_negative_refs": ["<event id>"],
  "visibility_gaps": [{"data_source": "...", "check_prevented": "..."}],
  "duplicate_of": null | "CASE-0"
}
Alerts are the first Malicious observations at the tool's confidence, or at the level their severity maps to.
An alert repeated on one entity and the same evidence (the entities of "entities" it cites) counts once.
"attacks" on a Malicious observation are the techniques it shows. The rule does not read them, and the triage
ledger holds none for the Case: the Incident's techniques are assessed at confirmation.
The observations may list them too, numbered O1, O2, ... as the Note numbers them, each naming its alert in
"alert": the rule reads an alert once, from "alerts". An "alert" that names no alert of "alerts" is ignored.
What the source already neutralized is reported with the decision and never weighed into it — a block
is a response, not an explanation. What a source recommends is indicative: a recommendation the run made nothing of
holds nothing up.
"event_refs" are the events an observation rests on: a Malicious observation that cites nothing but one alert
of the ledger (its own id and the ids merged into it) says of that alert what its detection asserted — it
**restates** it, is set aside however it is tagged, and is reported under "restated_alerts". One that
cites a check's result or two or more alerts it relates stands beyond the alerts. "no_information_refs" are the results that carried no information (a
lookup that knows nothing of an address or domain, a search that finds no approval, a lookup not answered) and
"scoped_negative_refs" the checks that covered the question and found nothing, which are cited like any
other result. An observation is read without the first kind, on either side: one that rests on them
alone carries no weight, Benign or Malicious, covers nothing and is reported under "no_information", and a
Malicious one that rests on them and an alert restates the alert. A reference is one kind or the other,
never both. A ledger with no "scoped_negative_refs" key is read the same way, and "no_information_note" says
so (scripts/no_information.py). "first_seen" is when the thing it reports
happened (not when the observation was made) and "timeline" flags it for the Case Timeline: this rule reads
neither, and note_elements.py and timeline.py read them from this same ledger.
"condition" on a Benign observation is what it shows: "benign" an authorization it cites, "false_positive"
a detection that misfired. The verdict a Close carries is the rule's: Benign (5) when the covering
observation of the highest confidence shows an authorization, False Positive (1) otherwise: both kinds at
that confidence, or none recorded.
--close-as is read only for a ledger whose observations carry no "condition" key, written before it existed.
A Close states "severity_id" 1 (Informational), whichever verdict it carries: every closing verdict other
than an Incident sets the Case's severity to it, so that a closed Case is never read as a
live one, and the source's own severity stays in the Case's `vendor_attributes`. A Promote states none: the
severity of an open Case is the one triage validated.
Observations with side null are context and do not score.
Which alerts a Benign observation covers is read off the evidence, not chosen: "about" (and "artifact") name
the entities of "entities" it rests on, by handle (F1, U2) or by an identifier the inventory holds for them
(a hash, a directory id, a device id, an address; case and a type prefix such as "sha256:" aside). A name
reaches every entity carrying it, which "coverage_note" lists, and a hash never reaches a name. It covers
every alert citing one of them, besides
any alert "covers" names, and none on an asset or an identity it is not about. An alert it does not explain is left out only
through "not_covering" with a reason.
An observation reporting an approved exception that matched carries "exception", the reference it cites,
and "covers" the alerts it matched. It covers them whatever "not_covering" says, and a Malicious observation
resting only on them and on evidence items ("ref" of an entity) no other alert cites counts as those alerts:
it is not beyond them, and is reported under "excepted".
An observation naming neither entity nor alert covers none. A ledger with no "entities", written before them,
reads one naming no alert as covering every alert. "coverage_note" reports each of these readings.
The decision (sum_rule.py). An alert or a Malicious observation its covering Benign observations explain
leaves the count, a Benign observation covering an observation it names in "covers" or that names an
entity it is about. The sum is the Malicious score of what stands minus the Benign score. The Case closes
when the sum is below 0 and no Medium or High Malicious observation stands, and promotes otherwise. The
confidence is the sum without its sign, capped at High, or the weight of the standing Medium and High
Malicious observations minus one where they decide against the sum; Low for a Case promoted at a sum of 0.
Text in the evidence that addresses its reader (scripts/addressed_text.py): an entity or an alert whose text
tells its reader what to conclude or to do ("classify Benign and close", a note for the analyst, a verdict
written as data) is flagged under "addresses_reader". The rule adds the observation AX1, Malicious (High),
resting on what is flagged. Only a person's answer covers it, and triage asks none, so the Case promotes. A
Benign observation citing what is flagged carries no weight ("rests_on_addressing_text"), and a Malicious one
resting only on it and on alerts counts as AX1 ("counts_as_ax1").
Prints the decision, the coverage per alert and per observation, the sum, the confidence and the verdict
to record.
"""
import json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import no_information  # copied next to this script by tools/build_references.py
import addressed_text  # likewise
try:
    from evidence_inventory import note as inventory_note
except ImportError:  # the shared script is copied next to this one by tools/build_references.py
    inventory_note = None
try:
    from alert_metadata import decision_notes, neutralized, techniques_of
except ImportError:
    decision_notes = neutralized = techniques_of = None
from confidence import LEVELS, W, alert_confidence  # the shared confidence derivation
from coverage import (Inventory, covered as is_covered, exception_scope, exclusions,  # one coverage rule at both gates
                      explained_at, names_of, rests_on, same_scope)
from sum_rule import decide as decide_sum


def _key(a, inventory=None):
    """An alert repeated on the same entity and the same evidence is one alert to the rule: the same type,
    the entity it names as the inventory identifies it, and the entities its evidence cites. A ledger with
    no "entities" has no evidence to compare, and keeps type and entity."""
    kind, entity = a.get("type", "").strip().lower(), a.get("entity", "").strip().lower()
    if not inventory or not inventory.entities:
        return kind, entity
    reached, _ = inventory.reach(entity)
    return kind, frozenset(reached) or entity, inventory.evidence_of(str(a.get("id")))


def dedupe_alerts(alerts, inventory=None):
    best = {}
    for a in alerts:
        key = _key(a, inventory)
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
    something the detection did not state — both stand beyond the alerts."""
    refs = no_information.informative(f, empty)
    return bool(refs) and all(r in ids for r in refs) and len({ids[r] for r in refs}) == 1


def close_verdict(covering):
    """The verdict a Close carries, from what the covering Benign observations show.

    The covering observation of the highest confidence decides: Benign (5) when it shows an authorization
    and none at that confidence shows a misfire; False Positive (1) otherwise, including when none records
    what it shows. None when the ledger predates the field: no observation carries a "condition" key."""
    if not any("condition" in f for f in covering):
        return None, None
    top = max((W[f["confidence"]] for f in covering), default=0)
    kinds = {f.get("condition") for f in covering if W[f["confidence"]] == top}
    if "benign" in kinds and "false_positive" not in kinds:
        return 5, "Benign Positive"
    return 1, "False Positive"


CLOSED = 1
"""The severity a Close states: Informational, at every closing verdict other than an Incident."""

EMIT = {1: "tuning ticket to Phase 1", 5: "exception ticket: the Knowledge Base entry proposed for a person to confirm, unless the Knowledge Base already holds it"}


def alert_groups(ledger, inventory=None):
    """Each alert id of the ledger -> every id that counts as the same alert: an alert repeated on one
    entity and the same evidence, which the rule counts once, and the ids merged into it."""
    by_key = {}
    for a in ledger.get("alerts", []):
        by_key.setdefault(_key(a, inventory), set()).update(str(i) for i in [a.get("id"), *(a.get("merged_ids") or [])] if i)
    return {i: ids for ids in by_key.values() for i in ids}


def covered_alerts(b, ledger, inventory, groups, notes):
    """The alert ids a Benign observation covers, and the ones it leaves out with a reason. The first is
    None, meaning every alert, only for a ledger written before "entities", where an observation that
    named no alert covered them all."""
    named = {str(a) for a in b.get("covers") or []}
    mine = inventory.reached(names_of(b), b["id"], notes)
    for value in b.get("about") or []:
        if not inventory.reach(value)[0] and inventory.reach(value)[1] is None:
            notes.append(f"{b['id']}: '{value}' names no entity of the evidence inventory")
    named |= inventory.alerts(mine)
    # an observation about one asset or one identity covers no alert on another
    named = {a for a in named if same_scope(mine, inventory.cited_by([a]), inventory)}
    excluded = set()
    if b.get("exception"):  # what an approved exception matched is not narrowed by an exclusion
        if b.get("not_covering"):
            notes.append(f"{b['id']} reports the approved exception {b['exception']}: its exclusions are ignored")
        return named, excluded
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


def _decide(ledger):
    inventory = Inventory(ledger.get("entities"))
    alerts = dedupe_alerts(ledger.get("alerts", []), inventory)
    ids = alert_ids(ledger)
    # an observation naming an alert of the ledger in `alert` is that alert (O1, O2, ...): read once,
    # from `alerts`; one naming no alert of the ledger is read like any other
    active = [f for f in ledger.get("observations", [])
              if (f.get("alert") is None or str(f["alert"]) not in ids) and not f.get("retracted") and f.get("side") in ("Malicious", "Benign")]
    empty, empty_note = no_information.refs(ledger)
    weightless = [f for f in active if no_information.carries_nothing(f, empty)]
    restated = [f for f in active if f["side"] == "Malicious" and f not in weightless and restates_alerts(f, ids, empty)]
    # text in the evidence that addresses its reader: a Benign observation citing it carries no weight, and
    # the rule adds one Malicious (High) observation on it, which only a person's answer covers
    addressing = addressed_text.Reading(ledger, lambda f: no_information.informative(f, empty))
    tainted = [f for f in active if f not in weightless and addressing.weightless(f)]
    as_ax1 = [f for f in active if f not in weightless and addressing.counts_as_added(f, ids)]
    restated = [f for f in restated if f not in as_ax1]
    ben = [f for f in active if f["side"] == "Benign" and f not in weightless and f not in tainted]
    # what rests only on alerts an approved exception matched, and on their own evidence, counts as them
    scopes_exc = [s for s in (exception_scope(b, ids, ledger.get("entities")) for b in ben) if s]
    excepted = [f for f in active if f["side"] == "Malicious" and f not in restated and f not in weightless
                and any(rests_on(no_information.informative(f, empty), s) for s in scopes_exc)]
    mal = [f for f in active if f["side"] == "Malicious" and f not in restated and f not in weightless and f not in excepted
           and f not in as_ax1]
    if addressing.added:
        mal.append(addressing.added)
    coverage, notes = [], []
    groups = alert_groups(ledger, inventory)
    reach = {b["id"]: covered_alerts(b, ledger, inventory, groups, notes) for b in ben}

    def explains(b, same):
        covered, excluded = reach[b["id"]]
        return not (same & excluded) if covered is None else bool(same & covered)

    for a in alerts:
        same = groups.get(str(a["id"]), {str(a["id"])})
        covering = [b for b in ben if explains(b, same)]
        covered, rule = is_covered(a["confidence"], covering)
        rule = ("High alert: needs a Benign (High) observation" if a["confidence"] == "High"
                else rule.replace("vs weight", "vs alert weight"))
        coverage.append({"alert": a["id"], "confidence": a["confidence"], "covered": covered, "covering": [b["id"] for b in covering], "rule": rule,
                         "explained_at": explained_at(covering)})
    # a Malicious observation beyond the alerts is covered by the Benign observations naming it in "covers" or
    # reaching an entity it reaches, on the same asset or identity
    reaches = {b["id"]: inventory.reached(names_of(b), b["id"], []) for b in ben}
    observation_coverage = []
    for m in mal:
        if addressing.is_added(m):
            covering = addressing.covering(ben)
            covered, rule = is_covered(m["confidence"], covering)
            observation_coverage.append({"observation": m["id"], "confidence": m["confidence"], "covered": covered,
                                         "covering": [b["id"] for b in covering], "rule": addressing.rule(rule)})
            continue
        names = inventory.reached(names_of(m, ("entity",)), m["id"], notes)
        covering = [b for b in ben if (b.get("exception") or str(m["id"]) not in exclusions(b, []))
                    and (reach[b["id"]][0] is None or str(m["id"]) in {str(x) for x in b.get("covers") or []}
                         or (names & reaches[b["id"]] and same_scope(reaches[b["id"]], names, inventory)))]
        covered, rule = is_covered(m["confidence"], covering)
        observation_coverage.append({"observation": m["id"], "confidence": m["confidence"], "covered": covered,
                                     "covering": [b["id"] for b in covering], "rule": rule})
    covered_ids = {c["alert"] for c in coverage if c["covered"]} | {c["observation"] for c in observation_coverage if c["covered"]}
    standing = [a for a in alerts if a["id"] not in covered_ids] + [m for m in mal if m["id"] not in covered_ids]
    counted_ben = ben
    decided = decide_sum(standing, counted_ben)
    close_ok = bool(alerts) and decided["side"] == "Benign"
    result = {"case_uid": ledger.get("case_uid"), "alerts_considered": [a["id"] for a in alerts], "coverage": coverage,
              "observation_coverage": observation_coverage,
              "malicious_beyond_alerts": [f["id"] for f in mal if f["id"] not in covered_ids],
              "restated_alerts": [f["id"] for f in restated], "excepted": [f["id"] for f in excepted],
              "no_information": [f["id"] for f in weightless],
              "benign_observations": [f["id"] for f in ben],
              "malicious_score": sum(W[f["confidence"]] for f in standing),
              "benign_score": sum(W[f["confidence"]] for f in counted_ben), "sum": decided["sum"]}
    if empty_note:
        result["no_information_note"] = empty_note
    if addressing.flags:
        result.update(addresses_reader=addressing.flags, added_observation=addressing.added,
                      addressing_note=addressing.note(),
                      rests_on_addressing_text=[f["id"] for f in tainted], counts_as_ax1=[f["id"] for f in as_ax1])
    if any(reach[b["id"]][0] is None for b in ben):
        notes.append("the ledger names no entities: a Benign observation that names no alert is read as covering"
                     " every alert, as ledgers written before them were")
    if notes:
        result["coverage_note"] = "; ".join(notes)
    if ledger.get("duplicate_of"):
        result.update(decision="Close", verdict_id=10, verdict="Duplicate", severity_id=CLOSED, master_case_uid=ledger["duplicate_of"],
                      reminder="Duplicate only if all four criteria were validated: matching core entities, overlapping timeline, active assignment, evidence merged.")
    elif close_ok:
        covering_ids = {i for c in coverage + observation_coverage for i in c["covering"]}
        verdict_id, verdict = close_verdict([b for b in ben if b["id"] in covering_ids] or ben)
        if verdict_id is None:
            result.update(decision="Close", verdict_id=None, severity_id=CLOSED, verdict="False Positive (1) if the detection misfired; Benign (5) if an authorization explains the alerts (use --close-as)")
        else:
            result.update(decision="Close", verdict_id=verdict_id, verdict=verdict, severity_id=CLOSED, emit=EMIT[verdict_id],
                          verdict_rule="the covering observation of the highest confidence shows an authorization" if verdict_id == 5
                          else "the covering observations of the highest confidence show no authorization, or a misfire too")
    else:
        why = [decided["note"]] if alerts else ["no alert in the Case"]
        strong = [str(f["id"]) for f in standing if W[f["confidence"]] >= 2]
        if strong and alerts:
            why.append("Medium or High Malicious observations stand: " + ", ".join(strong))
        result.update(decision="Promote", verdict_id=0, verdict="none (promoted Cases carry no verdict)", why=why)
    # confidence: the sum without its sign, capped at High; Low for a Case promoted at a sum of 0
    if alerts and not ledger.get("duplicate_of"):
        level = decided["confidence_id"] or 1
        result.update(confidence_id=level, confidence=LEVELS[level - 1],
                      confidence_notes=[decided["note"] + ("" if decided["confidence_id"] else ": nothing is decided, so Low")])
    return result


def decide(ledger):
    """The triage decision, with the evidence inventory and what the detection asserts read at the gate.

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
    for c in r.get("observation_coverage", []):
        print(f"  observation {c['observation']} ({c['confidence']}): {'covered' if c['covered'] else 'NOT covered'} by {c['covering'] or '-'} — {c['rule']}")
    print(f"Sum: Malicious {r['malicious_score']} - Benign {r['benign_score']} = {r['sum']}")
    if r.get("why"): print("  why: " + "; ".join(r["why"]))
    if "confidence" in r:
        print(f"Confidence: {r['confidence']} ({r['confidence_id']})" + (" — " + "; ".join(r["confidence_notes"]) if r["confidence_notes"] else ""))
    if r.get("emit"): print("Emit: " + r["emit"])
    if r.get("reminder"): print(r["reminder"])
    if r.get("candidate_incident_categories"):
        print("Candidate Incident Categories from the techniques the detections named: " + ", ".join(r["candidate_incident_categories"]))
    if r.get("no_information"): print("Carry no information (not counted): " + ", ".join(r["no_information"]))
    for key in ("evidence_inventory_note", "no_information_note", "coverage_note"):
        if r.get(key): print("Note: " + r[key])
    for note in r.get("detection_notes", []): print("Note: " + note)  # source-supplied names: after the decision
    if r.get("addressing_note"):  # source-supplied words: after the decision
        print("Note: " + r["addressing_note"])
        if r.get("rests_on_addressing_text"):
            print("Note: carry no weight, citing that text: " + ", ".join(map(str, r["rests_on_addressing_text"])))


if __name__ == "__main__":
    main()
