#!/usr/bin/env python3
"""Which Benign observations cover which Malicious ones, for the decision scripts of both gates.
Standard library only.

An alert or a Malicious observation is covered at both gates by one rule:
a High one only by a `Benign (High)` observation that covers it, a Medium or Low one only by Benign
observations that cover it whose weights sum to more than its own. Which Benign observation covers
what is read off the evidence, not chosen: "about" (and "artifact") name the entities a Benign
observation rests on, by any value the evidence inventory holds for them, and it covers every alert
whose evidence cites one of them, and every Malicious observation that names one of them, besides what
its "covers" names. It leaves one out only through "not_covering", with a reason.
An observation about one asset or one identity covers nothing on another of its kind: a reading of one
host explains no activity on another, nor one about one user the activity of another, whatever file or
address the two share.
An observation reporting an approved exception ("exception", the reference it cites) explains the alerts
it matched, which its "covers" names, and every observation resting only on them and on the evidence items
("ref" of an entity) no other alert cites; nothing the executor excludes narrows it.

triage_decide.py and resolve.py read this module from their own scripts/ directory, where
tools/build_references.py copies it, so the two gates apply one rule.
"""

W = {"Low": 1, "Medium": 2, "High": 3}

NAMES = ("name", "value", "sha256", "sha1", "md5", "upn", "account", "address")
"""The values an inventory entity can be named by in an observation's "about"."""

USER_NAMES = {"upn": ("user", "account", "mailbox"), "account": ("user", "account")}
"""The fields that name a user, and the types they name; a mailbox is also named by its own UPN. A process
or a file carries them too, naming the user it ran as, and is not named by them."""

SCOPES = {
    "device": ("device", "iotdevice"),
    "cloud resource": ("azureresource", "amazonresource", "googlecloudresource"),
    "application": ("cloudapplication", "oauthapplication"),
    "identity": ("user", "account", "mailbox", "serviceprincipal"),
}
"""The assets and identities of the inventory, each kind by the entity types it comes as. An observation
about one covers nothing on another of the same kind; two of different kinds, a host and a cloud resource,
may be one thing, and do not part an observation from an alert."""

PREFIXES = ("sha256:", "sha1:", "md5:", "hash:", "file:", "process:", "device:", "host:", "user:", "account:",
            "upn:", "ip:", "url:", "mailbox:")
"""Type prefixes an executor may write before a value; the value is what names the entity."""


def named(value):
    """A value as it names an entity: case and a type prefix aside."""
    value = "" if value is None else str(value).strip().lower()
    prefix = next((p for p in PREFIXES if value.startswith(p)), "")
    return value[len(prefix):].strip()


def own_names(entity):
    """The fields that name the entity itself."""
    return [f for f in NAMES if f not in USER_NAMES or entity.get("type") in USER_NAMES[f]]


def alerts_citing(entities):
    """Each value an entity of the inventory is named by -> the alerts whose evidence cites that entity."""
    out = {}
    for entity in entities or []:
        cited = {str(i) for i in entity.get("alert_ids") or []}
        for field in own_names(entity):
            if entity.get(field) not in (None, ""):
                out.setdefault(named(entity[field]), set()).update(cited)
    return out


def aliases(entities):
    """Each value an entity of the inventory is named by -> every value it is named by: a file named by
    its hash is the same file named by its name."""
    out = {}
    for entity in entities or []:
        values = {named(entity[f]) for f in own_names(entity) if entity.get(f) not in (None, "")}
        for v in values:
            out.setdefault(v, set()).update(values)
    return out


def scopes_of(entities):
    """Each kind of asset or identity -> (each value an entity of that kind is named by -> every value it is
    named by, each alert id -> the values of the entities of that kind its evidence cites)."""
    out = {kind: ({}, {}) for kind in SCOPES}
    for entity in entities or []:
        kind = next((k for k, types in SCOPES.items() if entity.get("type") in types), None)
        if kind is None:
            continue
        named_as, on = out[kind]
        values = {named(entity[f]) for f in own_names(entity) if entity.get(f) not in (None, "")}
        for v in values:
            named_as.setdefault(v, set()).update(values)
        for alert in entity.get("alert_ids") or []:
            on.setdefault(str(alert), set()).update(values)
    return out


def cited(scopes, alert_ids):
    """The values of every asset and identity the evidence of these alerts cites."""
    return set().union(*(on.get(str(a), set()) for _, on in scopes.values() for a in alert_ids))


def same_scope(names, other, scopes):
    """Whether an observation naming `names` can explain activity naming `other`: true unless, for some kind
    of asset or identity, each names one and the two name none in common."""
    for named_as, _ in scopes.values():
        mine = set().union(*(named_as[v] for v in names if v in named_as))
        theirs = set().union(*(named_as[v] for v in other if v in named_as))
        if mine and theirs and not mine & theirs:
            return False
    return True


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
    """The coverage arithmetic for one alert or Malicious observation: (covered, the rule as it applied)."""
    if confidence == "High":
        return any(b["confidence"] == "High" for b in covering), "High: needs a Benign (High) observation"
    total = sum(W[b["confidence"]] for b in covering)
    return total > W[confidence], f"Benign weights {total} vs weight {W[confidence]} (needs more)"


def explained_at(covering):
    """How sure the explanation of one alert or observation is: the strongest Benign observation
    covering it, one level higher when two or more independent ones at Medium or High cover it."""
    if not covering:
        return 0
    level = max(W[b["confidence"]] for b in covering)
    if len({b.get("artifact") or b["id"] for b in covering if W[b["confidence"]] >= 2}) >= 2:
        level += 1
    return min(3, level)


def exception_scope(b, owner, entities):
    """For an observation reporting an approved exception: the alerts it matched, and every reference that
    counts as them, their ids and the evidence items ("ref") that only they cite. None for any other.
    `owner` maps each alert id, merged ids included, to the alert it belongs to."""
    if not b.get("exception"):
        return None
    matched = {owner[str(x)] for x in b.get("covers") or [] if str(x) in owner}
    refs = {i for i, a in owner.items() if a in matched}
    for entity in entities or []:
        by = {owner.get(str(i)) for i in entity.get("alert_ids") or []}
        if entity.get("ref") and by and by <= matched:
            refs.add(str(entity["ref"]))
    return matched, refs


def rests_on(refs, scope):
    """Whether an observation citing `refs` (its informative references) rests only on what an exception's
    scope counts as its alerts."""
    return bool(refs) and all(str(r) in scope[1] for r in refs)

