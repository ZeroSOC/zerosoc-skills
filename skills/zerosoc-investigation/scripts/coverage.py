#!/usr/bin/env python3
"""Which Benign observations cover which Malicious ones, for the decision scripts of both gates.
Standard library only.

Detection & Analysis §1.5 covers an alert, and §2.4 a Malicious observation "as §1.5 covers an alert":
a High one only by a `Benign (High)` observation that covers it, a Medium or Low one only by Benign
observations that cover it whose weights sum to more than its own. Which Benign observation covers
what is read off the evidence, not chosen: "about" (and "artifact") name the entities a Benign
observation rests on, by any value the evidence inventory holds for them, and it covers every alert
whose evidence cites one of them, and every Malicious observation that names one of them, besides what
its "covers" names. It leaves one out only through "not_covering", with a reason.

triage_decide.py and resolve.py read this module from their own scripts/ directory, where
tools/build_references.py copies it, so the two gates apply one rule.
"""

W = {"Low": 1, "Medium": 2, "High": 3}

NAMES = ("name", "value", "sha256", "sha1", "md5", "upn", "account", "address")
"""The values an inventory entity can be named by in an observation's "about"."""

PREFIXES = ("sha256:", "sha1:", "md5:", "hash:", "file:", "process:", "device:", "host:", "user:", "account:",
            "upn:", "ip:", "url:", "mailbox:")
"""Type prefixes an executor may write before a value; the value is what names the entity."""


def named(value):
    """A value as it names an entity: case and a type prefix aside."""
    value = "" if value is None else str(value).strip().lower()
    prefix = next((p for p in PREFIXES if value.startswith(p)), "")
    return value[len(prefix):].strip()


def alerts_citing(entities):
    """Each value an entity of the inventory is named by -> the alerts whose evidence cites that entity."""
    out = {}
    for entity in entities or []:
        cited = {str(i) for i in entity.get("alert_ids") or []}
        for field in NAMES:
            if entity.get(field) not in (None, ""):
                out.setdefault(named(entity[field]), set()).update(cited)
    return out


def aliases(entities):
    """Each value an entity of the inventory is named by -> every value it is named by: a file named by
    its hash is the same file named by its name."""
    out = {}
    for entity in entities or []:
        values = {named(entity[f]) for f in NAMES if entity.get(f) not in (None, "")}
        for v in values:
            out.setdefault(v, set()).update(values)
    return out


def names_of(f, also=()):
    """The values an observation names in "about" and "artifact" (and any field in `also`), as they name
    an entity."""
    values = [*(f.get("about") or []), f.get("artifact"), *(f.get(k) for k in also)]
    return {named(v) for v in values if v not in (None, "")} - {""}


def exclusions(b, notes):
    """The ids a Benign observation leaves out of what it covers, each with a reason ("alert" or
    "observation"); one without a reason is reported and ignored."""
    out = set()
    for exclusion in b.get("not_covering") or []:
        if isinstance(exclusion, dict):
            what, reason = exclusion.get("alert") or exclusion.get("observation"), exclusion.get("reason")
        else:
            what, reason = exclusion, None
        if not what:
            notes.append(f"{b['id']}: an exclusion names nothing, and is ignored")
        elif not str(reason or "").strip():
            notes.append(f"{b['id']} leaves out {what} without a reason, and the exclusion is ignored")
        else:
            out.add(str(what))
    return out


def covered(confidence, covering):
    """§1.5's arithmetic for one alert or Malicious observation: (covered, the rule as it applied)."""
    if confidence == "High":
        return any(b["confidence"] == "High" for b in covering), "High: needs a Benign (High) observation"
    total = sum(W[b["confidence"]] for b in covering)
    return total > W[confidence], f"Benign weights {total} vs weight {W[confidence]} (needs more)"


def explained_at(covering):
    """How sure the explanation of one alert or observation is (§1.5): the strongest Benign observation
    covering it, one level higher when two or more independent ones at Medium or High cover it."""
    if not covering:
        return 0
    level = max(W[b["confidence"]] for b in covering)
    if len({b.get("artifact") or b["id"] for b in covering if W[b["confidence"]] >= 2}) >= 2:
        level += 1
    return min(3, level)
