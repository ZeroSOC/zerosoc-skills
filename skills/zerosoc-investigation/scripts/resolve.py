#!/usr/bin/env python3
"""Apply the hypothesis resolution rule of the investigation to an observations ledger. Standard library only.

  resolve.py ledger.json [--benign-kind fp|benign] [--json]

Ledger (JSON):
{
  "case_uid": "CASE-1", "severity": "High" (or "severity_id": 4),
  "playbook": "04-Playbooks/02-Investigation/02-malware.md", "playbook_version": "2026-09-16",
  "incident_category": "IC-02",
  "alerts": [{"id": "<alert id>", "confidence": "Low|Medium|High", "ids": ["<merged source alert ids>"]}],
  "observations": [{"id": "O1", "desc": "...", "side": "Malicious"|"Benign"|null, "confidence": "Low|Medium|High",
                "condition": "false_positive"|"benign"|null, "exception": "EXC-0001@v2"|absent,
                "at": "2026-09-14T15:03:10Z", "artifact": "hash:...", "alert_type": "...", "entity": "...",
                "about": ["<entity name or hash>"], "covers": ["DF-1", "O3"],
                "not_covering": [{"observation": "O5", "reason": "..."}],
                "retracted": false, "retraction_reason": "", "covered": false,
                "event_refs": ["<event id or link>"], "first_seen": "2026-09-14T14:55:41Z", "timeline": false,
                "attacks": ["T1003.001"]}],
  "attacks": ["T1003.001"],     the Incident's techniques, recorded at confirmation
  "reach": {"observations": [{"id": "O1", "shows": "none of these", "what": ""},
                             {"id": "O2", "shows": "where the activity was held", "what": "the gateway's quarantine"}],
            "desc": "..."},
                                what each observation shows of the activity reaching the environment
  "evidence_inventory": {"extracted": 31, "source_count": 31, "complete": true},
  "entities": [{"type": "file", "name": "...", "sha256": "...", "alert_ids": ["DF-1"], "ref": "EVI-1"|absent, ...}],
                                the inventory's entities, as scripts/evidence_inventory.py --json lists them
  "detection_metadata": {...},  what the detections asserted, carried from triage and refreshed at
                                this gate: the remediation state as it now stands, and the disposition of
                                the source's recommended actions,
  "no_information_refs": ["<event id>"], "scoped_negative_refs": ["<event id>"],
  "visibility_gaps": [], "duplicate_of": null,
  "no_query_left": false, "budget_exhausted": false,
  "questions": [{"id": "Q1", "question": "...", "asked_of": "<who can answer>", "asked_at": "2026-09-14T15:20:00Z",
                 "answer": null | "observation" | "does not exist" | "cannot be reached",
                 "observation": "O7", "reason": "...", "answered_by": "...", "answered_at": "..."}]
}
"at" is when the observation was made; "first_seen" is when the thing it reports happened, "event_refs" the
events it rests on and "timeline" whether the Case Timeline shows it; note_elements.py and timeline.py read
them from this same ledger. This rule reads "event_refs" with "alerts" (the Case's alerts and each one's own
confidence): a Malicious observation that cites one alert and nothing else counts as that alert, whatever it
is tagged — once, never above the alert's own confidence, in the score as in the proof — and Malicious is
proven at 3 only when an alert's own confidence is High or a Malicious observation stands beyond the alerts. A ledger that names no alerts is resolved by the score alone, and says so.
"no_information_refs" are the references whose result carried no information: a lookup that knows nothing
of an address or domain, a search that finds no approval, a query that was not answered. "scoped_negative_refs" are
the references whose query covered the question and found nothing, such as no child process on a covered
host in the window: something was learned, so they are cited like any other result. An observation
is read without the first kind, on either side, and one resting on them alone carries no weight
("no_information"); on the Malicious side, one resting on them and one alert counts as that alert. A
reference is one kind or the other, never both. A ledger with no "scoped_negative_refs" key is read the same
way, and "no_information_note" says so (scripts/no_information.py).
"condition" on a Benign observation is what it shows: "benign" an authorization it cites, "false_positive"
a detection that misfired; on Benign proven the verdict is Benign (5) when the Benign observation of the
highest confidence shows an authorization and none at that confidence a misfire, False Positive (1)
otherwise.
--benign-kind is read only for a
ledger whose observations carry no "condition" key, written before it existed.
A covered Malicious observation leaves the count, like a retracted one: it adds nothing to the Malicious
score, does not prove Malicious, and does not set a True Positive's confidence; "covered_malicious" lists
them. Coverage is read off the evidence
(coverage.py): a Benign observation covers a Malicious one that is, or restates, an alert whose evidence
cites an entity the Benign one is "about" (or rests on as its "artifact"), one that names such an entity
itself in "about", "artifact" or "entity", and one its "covers" names by the observation's id or its
alert's; it leaves one out only through "not_covering" with a reason. One reporting an approved exception
("exception") covers the alerts its "covers" names and every Malicious observation resting only on them and
on evidence items ("ref" of an entity) no other alert cites, whatever "not_covering" says. An entity is named by any value
"entities" holds for it (an account names a user, never the process that ran as it). A Benign observation
about one asset or one identity covers nothing on another of its kind. A High one is covered only by a covering Benign observation at High, a Medium or
Low one by covering Benign weights that add up to more than its own. "coverage" gives, for each Malicious
observation that stands, what covers it and the rule as it applied. A "covered" mark the executor set is
not read; one the evidence does not bear out is listed in "covered_unpaid" and "coverage_note". A ledger
with no "entities", written before them, is read the old way and "coverage_note" says so: each mark holds
where the whole Benign side could pay for it.
A verdict's confidence starts from what decides it and moves one level each way, never past Low or High
("confidence_notes" says why). A True Positive starts from the highest standing Malicious observation, rises
for standing alerts of different types or techniques or for two or more independent Malicious observations
at Medium or High beyond the alerts, and drops while Benign observations stand. A Benign close is as sure as its least explained Medium or High Malicious observation:
the strongest Benign observation covering it, one level higher when two or more
independent ones at Medium or High cover it; with none, the highest on the Benign side. Residual Low
Malicious observations lower it one level. A ledger with no "entities" reads the whole Benign side as the
explanation, raised for two or more independent Benign observations at Medium or High. Observations
that share an "artifact" on the same side count once, and so do alert observations of the same "alert_type"
on the same "entity", and those of one alert of the source ("source_alert", from alert_types.py).
No clock closes a Case. When neither side is proven, the outcome is "Neither proven" while the
executor still has a discriminating query it can run. "no_query_left" says it has none, and
"budget_exhausted" that the Case's budget allows none: the rule is then applied to the evidence at hand,
and an undecided Case is held. "questions" are the questions whose answers could prove a side, each asked
of whoever can answer it ("asked_of", "asked_at"). An "answer" of "observation" names in "observation"
the Observation the answer produced, which is in "observations" with its side and confidence and is
scored like any check; the question is then closed. An "answer" of "does not exist" or "cannot be
reached" says the evidence cannot be obtained, with the "reason" and who said so ("answered_by"); it adds
no Observation, and one without a reason is read as not answered. A question with no answer is open.
With no query left the outcome is "On Hold", verdict Unknown (0) and "status_id" 3, while a question
waits for its answer, or while none that is still open is named; "questions" in the output lists the open
ones, each "to ask" (nobody is named to answer it) or "waiting". The outcome is "Insufficient Data" (7),
closed at "severity_id" 1 with a monitoring watch ("watch"), only when every question no Observation
answered has been answered that the evidence does not exist or cannot be reached, and there is at least
one such question.
Prints the score
of each side, which side is proven, the verdict and confidence to record, the residual observations, the
questions of a held Case, and the next step; with --json also "counted": per side, the ids of the observations standing (not
retracted) and of those the score counts, once the ones that carry no information are set aside and one alert
type on one entity, or one artifact, counts once; a Note quotes it rather than recounting. "scoring" says how
each standing observation entered its side's score, in ledger order: "weight" and "confidence" where it is
counted (the weights of a side add up to its score; "capped_by_alert" where the alert it restates capped it,
"counts_for" the observations counted as this one), else "reason": "covered", "no-information", "same-evidence" or
"restates-alert", with "same_as" the observation it counts as and, for a restatement, its "alert".
"reach" is assessed once Malicious is proven, before anything else at confirmation: the activity
reached the environment when something landed on a device, ran, persisted, was delivered to a person, or
was gained; activity held in a gateway's quarantine, a sandbox or a decoy did not (Definitions, Security
Incident). Its "observations" say, for each observation of the ledger by "id", what it "shows", with
"what" the thing is: that something reached the environment ("landed on a device", "ran", "persisted",
"delivered to a person", "gained"), that nothing did ("covered the rest of the activity and found
nothing", "where the activity was held"), or "none of these"; "desc" is the answer in words. The answer
is computed from them. Where an observation that stands shows one of the first five, the activity
reached the environment, and Malicious proven is a confirmed Incident: verdict 2, its severity the
executor's, Low (2) to Critical (5). So it is with no "reach" at all. It is a near miss, outcome "Near
miss", verdict 2, "severity_id" 1, closed without response, only when every observation that stands is
marked, none shows any of the five, and at least one that stands beyond the alerts, on a result that
carried information, shows that nothing did: a control's action on one alert does not make a Case a
near miss (Definitions, Near miss). Otherwise the outcome is the Incident, and "reach_note" says what
is missing. "reach" in the output is "reached", "not reached", "not recorded" or "not shown";
"reach_observations" are the observations that show what reached the environment, or on a near miss
those that show nothing did; and "incident" says which of the two the True Positive is.
Every close states "severity_id" 1 (Informational): Duplicate, False Positive, Benign Positive,
Insufficient Data and the near miss. The source's own severity stays in the Case's
`vendor_attributes`. A confirmed Incident states none: its severity is re-assessed at confirmation, and a
ledger that records it as Informational is told so in "severity_note".
"attacks" on an observation are the techniques it shows, as identifiers (`T1003.001`, or `T1003.001 (Name)`):
an alert's are the ones its detection asserted, and a Malicious observation's the ones it establishes. The
ledger's own "attacks" are the Incident's, recorded at confirmation from the observations that stand.
On Malicious proven the script lists, under "attacks", the techniques the standing Malicious observations
show, each with the observations showing it, and names the recorded ones no standing observation shows
("untraced"); a technique is shown when an observation shows it or one of its sub-techniques. A retracted
observation shows nothing, so a retraction takes its techniques with it.
"""
import argparse, json, os, re, sys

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

from coverage import (W, aliases, alerts_citing, cited as cited_by, covered as is_covered, exception_scope, exclusions,  # one rule at both gates
                      explained_at, names_of, rests_on, same_scope, scopes_of)

LEVELS = ["Low", "Medium", "High"]


SEVERITY = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}

TECHNIQUE = re.compile(r"\b((?:AML\.)?T\d{4}(?:\.\d{3})?)\b")


def _ids(value, where):
    """The technique identifiers of an "attacks" list, each written bare or as `ID (Name)`."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f'{where}: "attacks" is a list of technique identifiers')
    out = []
    for entry in value:
        m = TECHNIQUE.search(str(entry))
        tid = m.group(1) if m else str(entry).strip()
        if tid and tid not in out:
            out.append(tid)
    return out


def techniques(ledger, standing):
    """The Incident's techniques as the observations that stand show them, and the recorded ones none shows."""
    shown = {}
    for f in standing:
        if f["side"] == "Malicious":
            for tid in _ids(f.get("attacks"), f"observation {f.get('id')}"):
                shown.setdefault(tid, []).append(f["id"])
    recorded = _ids(ledger.get("attacks"), "ledger")
    untraced = [t for t in recorded if t not in shown and not any(s.startswith(t + ".") for s in shown)]
    return {"shown": shown, "recorded": recorded, "untraced": untraced}


def _once_keys(f):
    """What makes two observations the same observation: one alert type on one entity, one alert of the
    source ("source_alert"), or one artifact."""
    keys = []
    if f.get("alert_type") and f.get("entity"):
        keys.append((f["side"], "alert", str(f["alert_type"]).strip().lower(), str(f["entity"]).strip().lower()))
    if f.get("alert_type") and str(f.get("source_alert") or "").strip():
        keys.append((f["side"], "source", str(f["source_alert"]).strip().lower()))
    if not keys and f.get("artifact"):
        keys.append((f["side"], "artifact", f["artifact"]))
    return keys


def dedupe(observations, folded=None):
    """One observation per once-key, at the highest confidence of those it stands for; `folded`, when
    given, is filled with each observation set aside and the one it counts as."""
    seen, out = {}, []
    for f in observations:
        keys = _once_keys(f)
        held = next((seen[k] for k in keys if k in seen), None)
        if held is not None:
            if W[f["confidence"]] > W[held["confidence"]]:
                held.update(confidence=f["confidence"])
            if not held.get("entity") and f.get("entity"):
                held.update(entity=f["entity"])  # the one that names it keeps the entity
            if folded is not None:
                folded[f["id"]] = held["id"]
            seen.update({k: held for k in keys})
            continue
        g = dict(f); out.append(g)
        seen.update({k: g for k in keys})
    return out


UNOBTAINABLE = ("does not exist", "cannot be reached")
"""The answers that say the evidence a question asks for cannot be obtained."""


def questions(ledger):
    """The questions whose answers could prove a side, as the ledger records them: (the open ones,
    each "to ask", "waiting" or "unobtainable"; notes). A question an Observation answered is closed."""
    held = {str(f.get("id")) for f in ledger.get("observations", [])}
    out, notes = [], []
    listed = ledger.get("questions") or []
    if not isinstance(listed, list) or any(not isinstance(q, dict) for q in listed):
        raise ValueError('"questions" is a list of objects')
    for n, q in enumerate(listed, 1):
        label = str(q.get("id") or f"Q{n}")
        answer = str(q.get("answer") or "").strip().lower()
        if answer == "observation" and str(q.get("observation")) in held:
            continue
        state = "waiting" if q.get("asked_of") else "to ask"
        if answer == "observation":
            notes.append(f"{label} is answered by {q.get('observation')!r}, which is no observation of the ledger: it is read as not answered")
        elif answer in UNOBTAINABLE:
            if str(q.get("reason") or "").strip():
                state = "unobtainable"
            else:
                notes.append(f"{label} says the evidence {answer} and gives no reason: it is read as not answered")
        elif answer:
            raise ValueError(f'question {label}: "answer" is "observation", "does not exist" or "cannot be reached"')
        out.append({"id": label, "question": q.get("question"), "asked_of": q.get("asked_of"), "state": state,
                    **({"answer": answer, "reason": q.get("reason")} if state == "unobtainable" else {})})
    return out, notes


CLOSED = 1
"""The severity every close states: Informational, at every closing verdict other than an Incident."""


def severity_of(ledger):
    """The Case's severity as the ledger records it, as a word, or None."""
    word = ledger.get("severity") or SEVERITY.get(ledger.get("severity_id"))
    return str(word).strip().capitalize() if word else None


REACHED = ("landed on a device", "ran", "persisted", "delivered to a person", "gained")
HELD_BACK = ("covered the rest of the activity and found nothing", "where the activity was held")
NOT_REACHED = "none of these"


def reach(ledger, empty):
    """Whether the proven Malicious activity reached the environment, computed from what the
    ledger says each observation shows: (state, the observations the answer rests on, a note or None).
    One observation that stands and shows something of REACHED is enough for "reached". "not reached"
    is taken only when it is shown (Definitions, Near miss): every observation that stands is marked,
    none shows any of them, and one that stands beyond the alerts shows something of HELD_BACK."""
    held = ledger.get("reach")
    if held is None:
        return "not recorded", [], ('the ledger records no "reach": the Case is taken as an Incident. Assess first whether the '
                                    "activity reached the environment and record what each observation shows")
    marks = held.get("observations") if isinstance(held, dict) else None
    if not isinstance(marks, list) or not all(isinstance(m, dict) and m.get("shows") in REACHED + HELD_BACK + (NOT_REACHED,) for m in marks):
        raise ValueError('"reach" is an object whose "observations" give each observation\'s "id" and what it "shows": '
                         + ", ".join(f'"{s}"' for s in REACHED + HELD_BACK) + f' or "{NOT_REACHED}"')
    shows = {str(m.get("id")): m["shows"] for m in marks}
    standing = [f for f in ledger.get("observations", []) if not f.get("retracted")]
    reached = [str(f.get("id")) for f in standing if shows.get(str(f.get("id"))) in REACHED]
    if reached:
        return "reached", reached, None
    known = {str(f.get("id")) for f in ledger.get("observations", [])}
    owner, _ = alert_index(ledger)
    beyond = [str(f.get("id")) for f in standing if shows.get(str(f.get("id"))) in HELD_BACK
              and no_information.informative(f, empty) and alert_bound(f, owner, empty) is None]
    missing = [f"{i} is no observation of the ledger" for i in shows if i not in known]
    missing += [f"{f.get('id')} is not marked" for f in standing if str(f.get("id")) not in shows]
    if not beyond:
        missing.append("no observation beyond the alerts, on a result that carried information, shows a query that "
                       "covered the rest of the activity and found nothing, or where the activity was held")
    if missing:
        return "not shown", [], ('"reach" marks nothing as having reached the environment and does not show that nothing did: '
                                 + "; ".join(missing) + ". A control's action on one alert does not make a Case a near "
                                 "miss, so the Case is taken as an Incident until every observation is marked and one beyond "
                                 "the alerts shows that nothing else in the same activity succeeded")
    return "not reached", beyond, None


EMIT = {1: "tuning ticket to Phase 1", 5: "exception ticket: the Knowledge Base entry proposed for a person to confirm, unless the Knowledge Base already holds it"}


def benign_verdict(ben):
    """The verdict a Benign proof carries, from what the Benign observations show: Benign (5) when the one of
    the highest confidence shows an authorization and none at that confidence a misfire, False Positive (1)
    otherwise. None for a ledger that predates the field."""
    if not any("condition" in f for f in ben):
        return None, None
    top = max((W[f["confidence"]] for f in ben), default=0)
    kinds = {f.get("condition") for f in ben if W[f["confidence"]] == top}
    if "benign" in kinds and "false_positive" not in kinds:
        return 5, "Benign Positive"
    return 1, "False Positive"


def alert_bound(f, owner, empty=frozenset()):
    """The alert a Malicious observation only restates: the one alert all its references belong to, or None
    when it cites anything else, two alerts, or nothing at all. A reference whose result carried no
    information is not read."""
    refs = no_information.informative(f, empty)
    if f.get("alert_type"):
        return refs[0] if refs else f.get("id")
    alerts = {owner[r] for r in refs if r in owner}
    if refs and len(alerts) == 1 and all(r in owner for r in refs):
        return alerts.pop()
    return None


def alert_index(ledger):
    """Each alert id, merged source ids included, to the alert it belongs to; and each alert's own confidence."""
    alerts = ledger.get("alerts") or []
    # an alert that stands for several merged source alerts is one alert under each of its ids
    owner = {str(i): str(a["id"]) for a in alerts if a.get("id") for i in [a["id"], *(a.get("ids") or [])]}
    return owner, {str(a["id"]): a.get("confidence") for a in alerts if a.get("id")}


def as_alerts(observations, ledger, empty):
    """An observation that only restates an alert counts as that alert, in the score as in the proof:
    the restatements of one alert are one observation, weighed no higher than the alert's own confidence however
    they are tagged, and the same one as the alert's typed observation where the ledger has one. The
    cap never raises a tag: a High alert read at Low stays Low."""
    owner, own = alert_index(ledger)
    bound = {f["id"]: alert_bound(f, owner, empty) for f in observations if f["side"] == "Malicious"}
    typed = {}
    for f in observations:
        if bound.get(f["id"]) and f.get("alert_type") and f.get("entity"):
            typed.setdefault(bound[f["id"]], f)
    out = []
    for f in observations:
        alert = bound.get(f["id"])
        if alert not in own or f.get("alert_type"):
            out.append(f); continue
        cap = own[alert] if own[alert] in W else f["confidence"]
        # "_alert" names the alert it counts as, for the scoring record; nothing else reads it
        g = dict(f, confidence=min(f["confidence"], cap, key=W.__getitem__), _alert=alert)
        if alert in typed:
            g.update(alert_type=typed[alert]["alert_type"], entity=typed[alert]["entity"])
        else:
            g["artifact"] = "alert:" + alert
        out.append(g)
    return out


def proof_beyond(mal, ledger):
    """Why a Malicious score of 3 does not prove Malicious, or None when it does. The alerts at Medium
    or Low confidence, and every restatement of them, never prove it alone."""
    alerts = ledger.get("alerts")
    if not alerts:
        return None
    owner, own = alert_index(ledger)
    empty, _ = no_information.refs(ledger)
    bound = {f["id"]: alert_bound(f, owner, empty) for f in mal}
    if any(alert is None for alert in bound.values()):
        return None
    if any(own.get(alert) == "High" for alert in bound.values()):
        return None
    return ("the score rests on the alerts alone, none at High confidence: nothing stands beyond the alerts"
            "")


def scoring(standing, weightless, aligned, active, folded, covered=()):
    """How each standing observation entered its side's score, in ledger order: its weight where it is
    counted, else why not. The weights of one side add up to its score. A counted one carries the
    confidence it was weighed at, which an alert it restates can cap and an observation counted as
    the same one can raise; one set aside names the observation it counts as, or the alert."""
    by_id = {g["id"]: g for g in aligned}
    kept = {g["id"]: g for g in active}
    aside = {f["id"] for f in weightless}
    explained = {f["id"] for f in covered}
    out = []
    for f in standing:
        rec = {"id": f["id"], "side": f["side"]}
        g = by_id.get(f["id"])
        if f["id"] in explained:
            rec.update(weight=0, counted=False, reason="covered")
        elif f["id"] in aside or g is None:
            rec.update(weight=0, counted=False, reason="no-information")
        elif f["id"] in folded:
            rec.update(weight=0, counted=False, same_as=folded[f["id"]],
                       reason="restates-alert" if g.get("_alert") else "same-evidence")
            if g.get("_alert"):
                rec["alert"] = g["_alert"]
        else:
            held = kept[f["id"]]
            rec.update(weight=W[held["confidence"]], counted=True, confidence=held["confidence"])
            if W[g["confidence"]] < W[f["confidence"]]:
                rec["capped_by_alert"] = g["_alert"]
            others = [x for x, into in folded.items() if into == f["id"]]
            if others:
                rec["counts_for"] = others
        out.append(rec)
    return out


def explained(active, ben):
    """With the coverage arithmetic: the Malicious observations a "covered" mark takes out of the count, and
    the marks the Benign side cannot pay for. A High one is explained only where a Benign observation at High
    stands; a Medium or Low one only where the Benign weights add up to more than its own."""
    high = any(f["confidence"] == "High" for f in ben)
    total = sum(W[f["confidence"]] for f in ben)
    covered, unpaid = [], []
    for f in active:
        if f["side"] != "Malicious" or not f.get("covered"):
            continue
        paid = high if f["confidence"] == "High" else total > W[f["confidence"]]
        (covered if paid else unpaid).append(f)
    return covered, unpaid


def links(active, ledger, empty, folded, notes):
    """Each Malicious observation that stands, with the
    Benign observations that cover it, read off the evidence (coverage.py). A Benign
    observation covers a Malicious one that is or restates an alert whose evidence cites an entity it is
    about, one that names such an entity itself, and one its "covers" names, by the observation's id or
    its alert's; it leaves one out only through "not_covering", with a reason, and covers nothing on an asset
    or an identity it is not about. The arithmetic is the coverage arithmetic, per observation."""
    entities = ledger.get("entities") or []
    citing, alias = alerts_citing(entities), aliases(entities)
    scopes = scopes_of(entities)
    owner, _ = alert_index(ledger)
    ids_of = {}
    for i, a in owner.items():
        ids_of.setdefault(a, set()).add(i)

    def expand(values):
        return set().union(*(alias.get(v, {v}) for v in values)) if values else set()

    ben = [f for f in active if f["side"] == "Benign"]
    reach = {}
    for b in ben:
        names = expand(names_of(b))
        cited = set().union(*(citing.get(v, set()) for v in names)) if names else set()
        excluded = exclusions(b, notes)
        if b.get("exception") and excluded:  # what an approved exception matched is not narrowed
            notes.append(f"{b['id']} reports the approved exception {b['exception']}: its exclusions are ignored")
            excluded = set()
        reach[b["id"]] = (names, cited | {str(x) for x in b.get("covers") or []}, excluded)
    excepting = {b["id"]: s for b in ben if (s := exception_scope(b, owner, entities))}
    out = {}
    for m in active:
        if m["side"] != "Malicious":
            continue
        # the alert it is or restates, if any: what that alert's evidence cites is what it names
        alert = m.get("_alert") or (owner.get(str(alert_bound(m, owner, empty))) if owner else None)
        ids = {str(m["id"]), *(x for x, into in folded.items() if into == m["id"]), *ids_of.get(alert, ())}
        names = expand(names_of(m, ("entity",)))
        # an observation about one asset or one identity covers nothing on another
        scope = cited_by(scopes, ids) | names
        refs = no_information.informative(m, empty)
        covering = [b for b in ben if not ids & reach[b["id"]][2]
                    and (ids & reach[b["id"]][1] or names & reach[b["id"]][0]
                         or (b["id"] in excepting and rests_on(refs, excepting[b["id"]])))
                    and same_scope(reach[b["id"]][0], scope, scopes)]
        ok, rule = is_covered(m["confidence"], covering)
        out[m["id"]] = {"observation": m["id"], "confidence": m["confidence"], "covered": ok,
                        "covering": [b["id"] for b in covering], "rule": rule, "explained_at": explained_at(covering)}
    return out


def stepped(level, up, down):
    """A confidence moved one level for agreement and one for the other side, kept within Low and High."""
    return max(1, min(3, level + bool(up) - bool(down)))


def malicious_steps(mal, ledger, empty):
    """Up one level for standing alerts of different types or
    techniques, or for two or more independent Malicious observations at Medium or High beyond the alerts."""
    alerts = ledger.get("alerts") or []
    owner, _ = alert_index(ledger)
    bound = {f["id"]: alert_bound(f, owner, empty) if alerts else None for f in mal}
    named = techniques_of(ledger.get("detection_metadata")) if techniques_of else {}
    kinds = set()
    for a in alerts:
        held = [f for f in mal if bound[f["id"]] == str(a.get("id"))]
        if not held:
            continue
        asserted = frozenset(str(t).strip().upper() for i in [a.get("id"), *(a.get("ids") or [])] for t in named.get(i) or [])
        kind = asserted or frozenset(str(f.get("alert_type") or "").strip().lower() for f in held) - {""}
        if kind:
            kinds.add(kind)
    beyond = {f.get("artifact") or f["id"] for f in mal if bound[f["id"]] is None and W[f["confidence"]] >= 2}
    return len(kinds) >= 2 or len(beyond) >= 2


def resolve(ledger):
    standing = [f for f in ledger.get("observations", []) if not f.get("retracted") and f.get("side") in ("Malicious", "Benign")]
    attacks = techniques(ledger, standing)
    empty, empty_note = no_information.refs(ledger)
    # an observation resting on nothing but results that carried no information is none; it is set
    # aside before the count-once rule, so it can neither stand in for a real observation nor lend it weight
    weightless = [f for f in standing if no_information.carries_nothing(f, empty)]
    aligned = as_alerts([f for f in standing if f not in weightless], ledger, empty)
    folded = {}
    active = dedupe(aligned, folded)
    # a Malicious observation the Benign explanation accounts for leaves the count: the score, the proof
    # and a True Positive's confidence rest on what the explanation leaves standing
    ben = [f for f in active if f["side"] == "Benign"]
    notes = []
    linked = links(active, ledger, empty, folded, notes) if "entities" in ledger else None
    if linked is None:
        # a ledger written before the links: the executor's marks, paid for by the whole Benign side
        covered, unpaid = explained(active, ben)
        if covered or unpaid:
            notes.append("the ledger names no entities: each \"covered\" mark was read against the whole Benign side,"
                         " as ledgers written before the links were; give the ledger its \"entities\" and each"
                         " Benign observation what it is \"about\", and coverage is read off the evidence")
    else:
        covered = [f for f in active if f["side"] == "Malicious" and linked[f["id"]]["covered"]]
        unpaid = [f for f in active if f["side"] == "Malicious" and f.get("covered") and not linked[f["id"]]["covered"]]
        if unpaid:
            notes.append("marked covered, but no Benign observation that covers it pays for it, so it stands: "
                         + ", ".join(f["id"] for f in unpaid))
    mal = [f for f in active if f["side"] == "Malicious" and f not in covered]
    mal_score = sum(W[f["confidence"]] for f in mal)
    ben_score = sum(W[f["confidence"]] for f in ben)
    uncovered_mh = [f for f in mal if f["confidence"] in ("Medium", "High")]
    residual_low = [f for f in mal if f["confidence"] == "Low"]
    unproven = proof_beyond(mal, ledger) if mal_score >= 3 else None
    malicious_proven = mal_score >= 3 and unproven is None
    benign_proven = ben_score >= 3 and not uncovered_mh
    r = {"case_uid": ledger.get("case_uid"), "malicious_score": mal_score, "benign_score": ben_score,
         "malicious_observations": [f["id"] for f in mal], "benign_observations": [f["id"] for f in ben],
         "retracted": [f["id"] for f in ledger.get("observations", []) if f.get("retracted")],
         "covered_malicious": [f["id"] for f in covered],
         "covered_unpaid": [f["id"] for f in unpaid],
         "uncovered_medium_high_malicious": [f["id"] for f in uncovered_mh], "residual_low_malicious": [f["id"] for f in residual_low],
         "counted": {side: {"standing": [f["id"] for f in standing if f["side"] == side], "counted": [f["id"] for f in kept]}
                     for side, kept in (("Malicious", mal), ("Benign", ben))},
         "scoring": scoring(standing, weightless, aligned, active, folded, covered)}
    if linked is not None:
        r["coverage"] = list(linked.values())
    if notes:
        r["coverage_note"] = "; ".join(notes)
    if unproven:
        r["malicious_not_proven"] = unproven
    if weightless:
        r["no_information"] = [f["id"] for f in weightless]
    if empty_note:
        r["no_information_note"] = empty_note
    if not ledger.get("alerts"):
        r["alerts_note"] = "the ledger names no alerts: Malicious is resolved by the score alone, without the test of what stands beyond the alerts"
    inventory = inventory_note(ledger.get("evidence_inventory")) if inventory_note else None
    if inventory: r["evidence_inventory_note"] = inventory
    record = ledger.get("detection_metadata")
    if decision_notes: r["detection_notes"] = decision_notes(record)
    if record:
        r["neutralized_entities"] = neutralized(record)
    if ledger.get("duplicate_of"):
        r.update(outcome="Duplicate", verdict_id=10, confidence_id=None, severity_id=CLOSED, master_case_uid=ledger["duplicate_of"], next="close; merge evidence into the master Case")
    elif benign_proven:
        explained_mh = [linked[f["id"]] for f in active if f["side"] == "Malicious" and f["confidence"] in ("Medium", "High")] \
            if linked is not None else []
        if explained_mh:
            # as sure as the least explained Medium or High observation
            weakest = min(explained_mh, key=lambda c: c["explained_at"])
            conf = stepped(weakest["explained_at"], False, residual_low)
            r["confidence_notes"] = [f"as sure as its least explained observation, {weakest['observation']}: the strongest Benign"
                                     " observation covering it, one level higher when two or more independent ones at Medium or High cover it"]
        elif linked is not None:
            conf = stepped(max(W[f["confidence"]] for f in ben), False, residual_low)
            r["confidence_notes"] = ["no Medium or High Malicious observation to explain: the highest on the Benign side"]
        else:
            # a ledger with no links: the explanation is read off the whole Benign side, as coverage is
            up = len({f.get("artifact") or f["id"] for f in ben if W[f["confidence"]] >= 2}) >= 2
            conf = stepped(max(W[f["confidence"]] for f in ben), up, residual_low)
            r["confidence_notes"] = ["+1: two or more independent Benign observations at Medium or High"] if up else []
        if residual_low:
            r["confidence_notes"].append("-1: residual Low-confidence Malicious observations")
        verdict_id, verdict = benign_verdict(ben)
        r.update(outcome="Benign proven", verdict_id=verdict_id, confidence_id=conf, confidence=LEVELS[conf - 1], severity_id=CLOSED,
                 verdict=verdict or "False Positive (1) if the detection was wrong, Benign Positive (5) if the activity was authorized (use --benign-kind)",
                 next="close" + ("; Low-confidence close carries a monitoring watch and is flagged for QA sampling" if conf == 1 else ""))
        if verdict_id: r["emit"] = EMIT[verdict_id]
    elif malicious_proven:
        up = malicious_steps(mal, ledger, empty)
        conf = stepped(max(W[f["confidence"]] for f in mal), up, ben)
        r["confidence_notes"] = (["+1: standing alerts of different types or techniques, or two or more independent Malicious observations at Medium or High beyond the alerts"] if up else []) + \
                                (["-1: Benign observations stand"] if ben else [])
        state, shown_by, reach_note = reach(ledger, empty)
        r.update(verdict_id=2, verdict="True Positive", confidence_id=conf, confidence=LEVELS[conf - 1],
                 reach=state, reach_observations=shown_by, incident=state != "not reached")
        if reach_note: r["reach_note"] = reach_note
        if state == "not reached":
            r.update(outcome="Near miss", severity_id=CLOSED,
                     next="close the Case as a near miss, without response: verdict_id 2 at severity_id 1, and the Investigation Note says what shows that nothing reached the environment; the Incident's techniques, T0 and the Investigation → Response contract belong to a confirmed Incident and are not recorded")
        else:
            if severity_of(ledger) == "Informational":
                r["severity_note"] = "the ledger records the severity as Informational: a confirmed Incident keeps Low (2) to Critical (5), so re-assess it"
            first = {"reached": "the activity reached the environment: ",
                     "not recorded": "assess first whether the activity reached the environment and record what each observation shows in \"reach\"; where it did, ",
                     "not shown": "show that nothing in the activity reached the environment, or take it that something did; then "}[state]
            r.update(outcome="Malicious proven", attacks=attacks,
                     next=first + "confirm the Incident: re-assess severity (Low to Critical) and category, keep the confidence this rule prints on the observations that stand, estimate the impact, plan the initial response actions; then the definitive category, the Incident's techniques in \"attacks\" from the observations that stand, start_time carrying T0, the retrospective entity sweep and the Investigation → Response contract")
    elif not (ledger.get("no_query_left") or ledger.get("budget_exhausted")):
        r.update(outcome="Neither proven", verdict_id=None, next="run the remaining discriminating queries (listed or added); seek evidence against the favoured side. When none is left that you can run, record \"no_query_left\" and the questions whose answers could prove a side")
    else:
        open_questions, notes = questions(ledger)
        if notes: r["questions_note"] = "; ".join(notes)
        r["questions"] = open_questions
        if open_questions and all(q["state"] == "unobtainable" for q in open_questions):
            active = severity_of(ledger) in ("High", "Critical")
            r.update(outcome="Insufficient Data", verdict_id=7, verdict="Insufficient Data", confidence_id=None, severity_id=CLOSED,
                     watch="active monitoring of the entities for the retention window" if active else "re-open on recurrence of the entities",
                     next="close as Insufficient Data: no evidence that could prove either side can be obtained. Set the monitoring watch (watch_until), emit a visibility or tuning ticket, and name in the Note each question and why its evidence does not exist or cannot be reached")
        else:
            if not open_questions:
                r["questions_note"] = "; ".join(notes + ["no open question is named: name the questions whose answers could prove a side, and who can answer each"])
            r.update(outcome="On Hold", verdict_id=0, verdict="Unknown", confidence_id=None, status_id=3,
                     next="hold the Case (status_id 3, On Hold) with verdict Unknown: ask each question of whoever can answer it. Each answer is an Observation, tagged with a side and a confidence like any check, and the Case returns to In Progress to be resolved again; an answer that the evidence does not exist or cannot be reached is recorded on the question. No clock closes the Case")
    if attacks["recorded"] and not r.get("incident"):
        r["attacks_note"] = "the ledger records the Incident's techniques, but no Incident is confirmed: the Case's \"attacks\" stay empty"
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ledger")
    ap.add_argument("--benign-kind", choices=["fp", "benign"], type=str.lower)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        r = resolve(json.load(open(a.ledger, encoding="utf-8")))
    except ValueError as exc:
        sys.exit(f"invalid ledger: {exc}")
    if a.benign_kind and r.get("outcome") == "Benign proven" and r.get("verdict_id") is None:
        # a ledger written before observations carried their condition: the caller says which kind
        r["verdict_id"], r["verdict"] = (1, "False Positive") if a.benign_kind == "fp" else (5, "Benign Positive")
        r["emit"] = EMIT[r["verdict_id"]]
    if a.json:
        print(json.dumps(r, indent=2)); return
    print(f"Malicious {r['malicious_score']} ({', '.join(r['malicious_observations']) or '-'})  |  Benign {r['benign_score']} ({', '.join(r['benign_observations']) or '-'})")
    if r["retracted"]: print("Retracted: " + ", ".join(r["retracted"]))
    print(f"Outcome: {r['outcome']}  verdict: {r.get('verdict', '-')} ({r.get('verdict_id')})  confidence: {r.get('confidence', '-')}")
    if r.get("severity_id"): print(f"Severity at the close: Informational ({r['severity_id']}); the source's own stays in vendor_attributes")
    if r.get("reach"): print(f"Reach: {r['reach']}" + (f" ({', '.join(r['reach_observations'])})" if r["reach_observations"] else ""))
    for c in r.get("coverage", []):
        print(f"  {c['observation']} ({c['confidence']}): {'covered' if c['covered'] else 'NOT covered'} by {c['covering'] or '-'} — {c['rule']}")
    if r["uncovered_medium_high_malicious"]: print("Uncovered Medium/High Malicious observations (block a Benign verdict): " + ", ".join(r["uncovered_medium_high_malicious"]))
    if r["residual_low_malicious"]: print("Residual Low Malicious observations (listed in the Note, monitoring watch): " + ", ".join(r["residual_low_malicious"]))
    for note in r.get("confidence_notes", []): print("Confidence " + note)
    if r.get("attacks"):
        shown = r["attacks"]["shown"]
        print("Techniques the standing Malicious observations show: "
              + (", ".join(f"{t} ({', '.join(ids)})" for t, ids in shown.items()) or "none recorded on them"))
        print("Recorded as the Incident's: " + (", ".join(r["attacks"]["recorded"]) or "none yet"))
        if r["attacks"]["untraced"]:
            print("Shown by no standing observation (record it on the observation that shows it, or leave it out): "
                  + ", ".join(r["attacks"]["untraced"]))
    for q in r.get("questions", []):
        print(f"Question {q['id']} ({q['state']}" + (f", {q['asked_of']}" if q.get("asked_of") else "") + f"): {q.get('question') or ''}"
              + (f" — the evidence {q['answer']}: {q['reason']}" if q["state"] == "unobtainable" else ""))
    if r.get("watch"): print("Watch: " + r["watch"])
    if r.get("no_information"): print("Carry no information (not counted): " + ", ".join(r["no_information"]))
    for side in ("Malicious", "Benign"):
        held = [x for x in r["scoring"] if x["side"] == side]
        if held:
            print(f"{side} {r['malicious_score' if side == 'Malicious' else 'benign_score']} = "
                  + " + ".join(f"{x['id']} {x['weight']}" for x in held if x["counted"])
                  + "".join(f"; {x['id']} counts as {x['same_as']}" for x in held if x.get("same_as"))
                  + "".join(f"; {x['id']} carries no information" for x in held if x.get("reason") == "no-information"))
    for key in ("reach_note", "severity_note", "questions_note", "evidence_inventory_note", "no_information_note", "attacks_note", "coverage_note"):
        if r.get(key): print("Note: " + r[key])
    for note in r.get("detection_notes", []): print("Note: " + note)
    print("Next: " + r["next"])
    if r.get("emit"): print("Emit: " + r["emit"])


if __name__ == "__main__":
    main()
