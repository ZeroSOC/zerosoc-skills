#!/usr/bin/env python3
"""Read what the detection asserts about an Alert, before any enrichment. Standard library only.

  alert_metadata.py alerts.json --bindings zerosoc.capabilities.json [--evidence evidence.json] [--json]
  alert_metadata.py alerts.json --profile <source_profile.json> [--evidence evidence.json] [--json]

An Alert carries more than its entities and its type, and six of the things
it carries are read before enrichment and recorded on the Case — the
technique identifiers, the threat name and family, the detection source and detector, the remediation
state of each entity, the source's description of the detection, and its recommended actions. This
script extracts them, ledger-ready, and names what the source did not supply.

The script knows no source. The technology's **source profile** — the file the deployment's binding
names under `source_profiles`, validated against `capabilities/source_profile.schema.json` — says
where each assertion lives on this source's records, which OCSF analytic type each of its detection
sources is, and what its remediation states mean:

  "fields": {"alert": {"techniques": "...", "threat_name": "...", "threat_family": "...",
                       "detection_source": "...", "detector_id": "...", "description": "...",
                       "recommended_actions": "..."},
             "evidence": {"remediation_status": "...", "remediation_status_details": "..."}},
  "vocabularies": {
    "analytic_types": {"<the source's detection source>": {"type_id": <OCSF analytic type>, "type": "<its name>"}},
    "remediation_states": {"<the source's state>": {"neutralized": true, "status": "Success", "activity": "Evict"}}
  }

A detection source the profile does not list is OCSF analytic type Other (99), never guessed; a remediation
state it does not list is recorded as reported and treated as **not** neutralized, because a state
nobody declared is not evidence that anything was stopped.

Output (`--json`, or the same content printed): one object per alert under "alerts", the techniques
the alerts assert together with the candidate Incident Categories they point at, and the per-entity
remediation the evidence reports. The alerts' techniques are provisional and stay the alerts': the
Incident's own are assessed at confirmation, from the observations that stand. Each
alert lists under "absent" what it does not carry. Record it in ledger.json: the decision scripts read the
alerts' assertions from there, and the Note renders them.

A remediation the source performed is **not** an explanation of the Alert. It is recorded, it
carries no side and no confidence, and the questions the block does not answer — how the entity
arrived, what ran before it was stopped, whether the same thing is elsewhere — stay open.
"""
import argparse, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import source_profile

try:
    from select_playbook import ROOT as FRAMEWORK, candidates, technique_index
except ImportError:  # the shared scripts are copied next to each other by tools/build_references.py
    FRAMEWORK, candidates, technique_index = None, None, None

FIELDS = {"techniques": "techniques", "threat_name": "threat name", "threat_family": "threat family",
          "detection_source": "detection source", "detector_id": "detector id", "description": "description",
          "recommended_actions": "recommended actions"}
OTHER = {"type_id": 99, "type": "Other"}


def spec_of(profile):
    """Where this source's assertions live and what its words mean, out of the source profile."""
    return source_profile.detection_spec(profile or {})


def field(record, spec, name, group="fields"):
    """The canonical field, or the source's own name for it as the profile declares it."""
    value = record.get(name)
    if value not in (None, "", [], {}):
        return value
    alias = (spec.get(group) or {}).get(name)
    return record.get(alias) if alias else None


def _list(value):
    if value in (None, "", [], {}):
        return []
    if isinstance(value, str):
        return [line.strip(" -\t") for line in re.split(r"[\r\n]+|(?<=[.!?])\s{2,}", value) if line.strip(" -\t")]
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value)]


def _actions(value):
    """The source's recommended actions, as it published them, each with an id to cite it by.

    They are part of what the detection asserts and nothing more. The executor reads them with the
    rest of the Case and uses the ones that bear on it; what it runs is an Observation like any other,
    naming the recommendation in the Observation's `analytic`.
    """
    out = []
    for n, item in enumerate(_list(value), start=1):
        if isinstance(item, dict):
            out.append(dict({"id": f"RA{n}"}, **item))
        else:
            out.append({"id": f"RA{n}", "action": item})
    return out


def actions_of(record):
    """Every recommended action the Case's detections published, across its alerts.

    An action's id is numbered per alert, so RA1 of one alert is another action than RA1 of the
    next: each entry names its alert, and the pair is what cites it in the Case-wide list.
    """
    return [dict(a, alert=alert.get("id")) for alert in (record or {}).get("alerts", [])
            for a in alert.get("recommended_actions", [])]


def neutralized(record):
    """The entities the source reports it blocked, quarantined or removed."""
    return [r.get("entity") for r in (record or {}).get("remediation", []) if r.get("neutralized")]


def assertions(alert, profile, index=None):
    """What one Alert asserts: its techniques, threat name and family, detection source and detector, remediation state, description
    and recommended actions, plus what the source did not supply."""
    spec = spec_of(profile)
    techniques = [str(t).strip() for t in _list(field(alert, spec, "techniques"))]
    found = candidates(techniques, index) if (index is not None and candidates) else None
    name = field(alert, spec, "threat_name")
    family = field(alert, spec, "threat_family")
    source = field(alert, spec, "detection_source")
    analytic = (spec.get("analytic_types") or {}).get(str(source)) or OTHER if source else OTHER
    actions = _actions(field(alert, spec, "recommended_actions"))
    out = {
        "id": field(alert, spec, "uid") or field(alert, spec, "id"),
        "techniques": found["techniques"] if found else [{"id": t, "name": None, "rendered": t, "matched": None,
                                                          "categories": [], "alert_types": [], "domains": []}
                                                         for t in techniques],
        "candidate_incident_categories": found["categories"] if found else [],
        "techniques_not_in_the_catalog": found["unknown"] if found else techniques,
        "threat": {"name": str(name), "family": str(family) if family else None} if name or family else None,
        "detection": {"source": str(source) if source else None,
                      "detector_id": str(field(alert, spec, "detector_id") or "") or None,
                      "analytic_type_id": analytic["type_id"], "analytic_type": analytic["type"]},
        "description": str(field(alert, spec, "description") or "") or None,
        "recommended_actions": actions,
    }
    if out["threat"] and not out["threat"]["name"]:
        out["threat"]["name"] = out["threat"]["family"]
    out["absent"] = absent(out)
    return out


def absent(assertion):
    """The assertions this Alert does not carry, named as the method names them."""
    missing = []
    if not assertion["techniques"]:
        missing.append(FIELDS["techniques"])
    if not assertion["threat"]:
        missing.append(FIELDS["threat_name"])
    if not assertion["detection"]["source"]:
        missing.append(FIELDS["detection_source"])
    if not assertion["description"]:
        missing.append(FIELDS["description"])
    if not assertion["recommended_actions"]:
        missing.append(FIELDS["recommended_actions"])
    return sorted(missing)


def remediation(rows, profile):
    """The remediation state the source reports per entity, one entry per entity it acted on.

    An entity the source left active carries no entry: it is the live part of the Case, and the
    absence of a remediation is not a state. A state the profile does not declare is recorded as reported
    and is not treated as neutralized.
    """
    spec = spec_of(profile)
    states = spec.get("remediation_states") or {}
    out = []
    for row in rows or []:
        state = field(row, spec, "remediation_status", group="entity_fields")
        if state in (None, "", "unknown"):
            continue
        known = states.get(str(state)) or {}
        ids = row.get("alert_ids") or []
        out.append({
            "entity": row.get("name") or row.get("value"),
            "type": row.get("type"),
            "device": row.get("device"),
            "state": str(state),
            "neutralized": bool(known.get("neutralized")),
            "status": known.get("status", "Unknown"),
            "activity": known.get("activity"),
            "details": str(field(row, spec, "remediation_status_details", group="entity_fields") or "") or None,
            "alert_ids": [ids] if isinstance(ids, str) else list(ids),
            "declared": bool(known),
        })
    return out



def build(alerts, profile, evidence=None, index=None):
    """The alerts' assertions, ledger-ready: per alert, then what they add up to across the Case's alerts."""
    built = {"alerts": [assertions(a, profile, index) for a in alerts],
             "remediation": remediation(evidence, profile)}
    seen, techniques = set(), []
    for alert in built["alerts"]:
        for t in alert["techniques"]:
            if t["id"] not in seen:
                seen.add(t["id"])
                techniques.append(t["id"])
    built["techniques"] = techniques
    built["candidate_incident_categories"] = sorted({c for a in built["alerts"] for c in a["candidate_incident_categories"]})
    built["recommended_actions"] = actions_of(built)
    built["neutralized_entities"] = neutralized(built)
    return built


def techniques_of(record):
    """Alert id -> the technique identifiers its detection named, for the decision rules."""
    out = {}
    for alert in (record or {}).get("alerts", []):
        out[str(alert.get("id"))] = [str(t.get("id")) for t in alert.get("techniques", []) if t.get("id")]
    return out


def decision_notes(record):
    """What a decision script says about the assertions: the lines a reader of the run must see.

    A Case decided without them is decided on less than the source supplied, and a remediated
    entity is recorded without ever explaining anything.
    """
    if not record:
        return ["what the detection asserts was not extracted: run scripts/alert_metadata.py on the Case's "
                "alerts before deciding"]
    out = []
    neutralized = [r for r in record.get("remediation", []) if r.get("neutralized")]
    if neutralized:
        out.append("the source already neutralized " + ", ".join(source_profile.shown(r.get("entity")) for r in neutralized) +
                   ": recorded as an action of the Case and not an explanation of it — what remains open is how it "
                   "arrived, what ran before it was stopped, and whether the same thing is elsewhere")
    undeclared = sorted({str(r.get("state")) for r in record.get("remediation", []) if not r.get("declared")})
    if undeclared:
        out.append("remediation states the source profile does not declare: " + ", ".join(undeclared) +
                   " — add them to vocabularies.remediation_states; until then they count as not neutralized")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("alerts")
    source_profile.add_arguments(ap)
    ap.add_argument("--evidence", help="the evidence rows, for the remediation state the source reports per entity")
    ap.add_argument("--root", default=FRAMEWORK)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    profile = source_profile.from_arguments(ap, a)
    evidence = json.load(open(a.evidence, encoding="utf-8")) if a.evidence else None
    if isinstance(evidence, dict):  # the output of evidence_inventory.py
        evidence = evidence.get("entities") or evidence.get("rows") or []
    index = technique_index(a.root) if (technique_index and a.root and os.path.isdir(a.root)) else None
    built = build(json.load(open(a.alerts, encoding="utf-8")), profile, evidence, index)
    if a.json:
        print(json.dumps(built, indent=2, ensure_ascii=False))
        return 0
    shown = source_profile.shown
    for alert in built["alerts"]:
        print(f"{alert['id']}")
        print("  techniques: " + (", ".join(t["rendered"] for t in alert["techniques"]) or "none asserted"))
        threat = alert["threat"]
        print("  threat: " + (shown(threat["name"]) + (f" (family {shown(threat['family'])})" if threat["family"] else "") if threat else "none named"))
        print(f"  detected by: {shown(alert['detection']['source']) or 'not stated'}"
              f" (OCSF analytic type {alert['detection']['analytic_type_id']} {alert['detection']['analytic_type']})"
              + (f", detector {shown(alert['detection']['detector_id'])}" if alert["detection"]["detector_id"] else ""))
        for action in alert["recommended_actions"]:
            print(f"  recommended: {shown(action['action'])} — a check that bears on the Case may be run; a response "
                  "action is never applied before Response: it is planned at confirmation, under the autonomy matrix")
        if alert["absent"]:
            print("  not supplied: " + ", ".join(alert["absent"]))
    if built["remediation"]:
        print("\nremediation the source already performed (an action of the Case, not an explanation of it):")
        for r in built["remediation"]:
            print(f"  {shown(r['type'])}\t{shown(r['entity'])}\t{shown(r['state'])}\t{'neutralized' if r['neutralized'] else 'still to be treated as live'}"
                  + ("" if r["declared"] else "\t(state not declared in the source profile: add it)"))
    print("\ncandidate_incident_categories: " + (", ".join(built["candidate_incident_categories"]) or "none from the techniques"))
    if built["techniques"]:
        unknown = sorted({t for a in built["alerts"] for t in a["techniques_not_in_the_catalog"]})
        if unknown:
            print("techniques the framework's tables do not hold; record them and name them in the Note: " + ", ".join(unknown))
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
