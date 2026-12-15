#!/usr/bin/env python3
"""Which Benign observations cover which Malicious ones, for the decision scripts of both gates.
Standard library only.

An alert or a Malicious observation is covered at both gates by one rule:
a High one only by a `Benign (High)` observation that covers it, a Medium or Low one only by Benign
observations that cover it whose weights sum to more than its own. Which Benign observation covers
what is read off the evidence, not chosen: "about" (and "artifact") name the entities a Benign
observation rests on, by handle or by an identifier the evidence inventory holds for them (Inventory): a
name reaches every entity carrying it, and a hash never reaches a name. It covers every alert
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

IDENTIFIERS = {
    "file": ("sha256", "sha1", "md5"),
    "user": ("object_id", "aad_object_id", "user_sid", "sid"), "account": ("object_id", "aad_object_id", "user_sid", "sid"),
    "mailbox": ("object_id", "aad_object_id"), "serviceprincipal": ("object_id", "app_id"),
    "device": ("mde_device_id", "device_id"), "iotdevice": ("mde_device_id", "device_id"),
    "azureresource": ("resource_id",), "amazonresource": ("resource_id",), "googlecloudresource": ("resource_id",),
    "cloudapplication": ("app_id",), "oauthapplication": ("app_id",),
}
"""The fields that identify an entity of each type, strongest first: an attacker cannot choose them."""

FALLBACKS = {"user": ("upn", "account"), "account": ("upn", "account"), "mailbox": ("upn", "address"),
             "device": ("name", "hostname"), "iotdevice": ("name", "hostname")}
"""What stands in where the source gives no identifier: unique only by convention."""

VALUES = ("ip", "url", "domain", "dns")
"""The types a normalized value identifies."""

FAMILIES = (("file", "process"), ("user", "account", "mailbox", "serviceprincipal"), ("device", "iotdevice"))
"""Types that share names: a process is named by its image file's name, a mailbox by its user's sign-in name."""

USER_NAMES = {"upn": ("user", "account", "mailbox"), "account": ("user", "account")}
"""The fields that name a user, and the types they name. A process or a file carries them too, naming the user
it ran as, and is not named by them."""

NAMES = ("name", "value", "upn", "account", "address", "hostname")
"""The fields an entity can be named by, besides its identifiers."""

SCOPES = {
    "device": ("device", "iotdevice"),
    "cloud resource": ("azureresource", "amazonresource", "googlecloudresource"),
    "application": ("cloudapplication", "oauthapplication"),
    "identity": ("user", "account", "mailbox", "serviceprincipal"),
}
"""The assets and identities of the inventory, each kind by the entity types it comes as. An observation
about one covers nothing on another of the same kind; two of different kinds, a host and a cloud resource,
may be one thing, and do not part an observation from an alert."""

PREFIXES = {"sha256:": ("file",), "sha1:": ("file",), "md5:": ("file",), "hash:": ("file",), "file:": ("file", "process"),
            "process:": ("process",), "device:": SCOPES["device"], "host:": SCOPES["device"],
            "user:": SCOPES["identity"], "account:": SCOPES["identity"], "upn:": SCOPES["identity"],
            "mailbox:": ("mailbox",), "ip:": ("ip",), "url:": ("url",), "domain:": ("domain", "dns")}
"""Type prefixes an executor may write before a value: the value names an entity of those types only."""

HANDLES = {"file": "F", "process": "P", "user": "U", "account": "U", "mailbox": "M", "serviceprincipal": "S",
           "device": "D", "iotdevice": "D", "ip": "I", "url": "L", "domain": "N", "dns": "N", "registry": "R"}
"""The letter of an entity's handle (F1, P2, U1, D1, ...), by type."""


def _type(entity):
    return str(entity.get("type") or "").strip().lower()


def _v(value):
    return "" if value is None else str(value).strip().lower()


def typed(value):
    """A value as it names an entity: (the value, case aside, its type prefix removed; the types the prefix
    allows, or None)."""
    value = _v(value)
    prefix = next((p for p in PREFIXES if value.startswith(p)), "")
    return value[len(prefix):].strip(), PREFIXES.get(prefix)


def named(value):
    """A value as it names an entity: case and a type prefix aside."""
    return typed(value)[0]


def key_of(entity):
    """(the entity's key, how it is keyed): "identifier", "fallback" or "name". Rows of the inventory that are
    the same entity (copies of one content, one account in several alerts) share a key."""
    t, device = _type(entity), _v(entity.get("device"))
    for f in IDENTIFIERS.get(t, ()):
        if _v(entity.get(f)):
            return f"{t if t != 'account' else 'user'}:{f}:{_v(entity[f])}", "identifier"
    if t == "process":
        pid, created = _v(entity.get("pid")), _v(entity.get("created"))
        if _v(entity.get("process_uid")):
            return f"process:uid:{_v(entity['process_uid'])}", "identifier"
        if device and pid and created:
            return f"process:{device}|{pid}|{created}", "identifier"
    if t in VALUES and _v(entity.get("value") or entity.get("name")):
        return f"{t}:{_v(entity.get('value') or entity.get('name'))}", "identifier"
    if t == "registry" and _v(entity.get("key")):
        return f"registry:{device}|{_v(entity['key'])}", "identifier"
    for f in FALLBACKS.get(t, ()):
        if _v(entity.get(f)):
            return f"{t if t != 'account' else 'user'}:{f}:{_v(entity[f])}", "fallback"
    if t == "file" and _v(entity.get("path")):
        return f"file:{device}|{_v(entity['path'])}", "fallback"
    label = _v(entity.get("name") or entity.get("value"))
    return f"{t}:{device}|{label}" if t in ("process", "file", "registry") else f"{t}:{label}", "name"


def own_names(entity):
    """The fields that name the entity itself."""
    return [f for f in NAMES if f not in USER_NAMES or _type(entity) in USER_NAMES[f]]


class Inventory:
    """The entities of the evidence inventory, keyed by identifier. A value an observation writes reaches
    the entities it identifies, or, where it is a name, every entity carrying it; a hash never reaches a
    name, so an explanation of one content never reaches a different file of the same name."""

    def __init__(self, entities):
        self.entities, self.ident, self.names, counters = {}, {}, {}, {}
        for row in entities or []:
            key, keyed_by = key_of(row)
            t = _type(row)
            e = self.entities.get(key)
            if e is None:
                letter = HANDLES.get(t, "E")
                counters[letter] = counters.get(letter, 0) + 1
                e = self.entities[key] = {"key": key, "handle": f"{letter}{counters[letter]}", "type": t,
                                          "keyed_by": keyed_by, "label": row.get("name") or row.get("value"),
                                          "alert_ids": set(), "refs": set()}
                self.ident.setdefault(e["handle"].lower(), set()).add(key)
            e["alert_ids"] |= {str(a) for a in row.get("alert_ids") or []}
            if row.get("ref"):
                e["refs"].add(str(row["ref"]))
            # a process is also reached by its image's hash: the content it ran
            for f in (*IDENTIFIERS.get(t, ()), *(("process_uid", *IDENTIFIERS["file"]) if t == "process" else ())):
                if _v(row.get(f)):
                    self.ident.setdefault(_v(row[f]), set()).add(key)
            if t in VALUES or keyed_by == "identifier" and t == "registry":
                self.ident.setdefault(key.split(":", 1)[1], set()).add(key)
            for f in own_names(row):
                if _v(row.get(f)):
                    self.names.setdefault(_v(row[f]), set()).add(key)

    def key(self, row):
        """The key of an inventory row."""
        return key_of(row)[0]

    def reach(self, value):
        """(the keys a value reaches, how): "identifier" where it identifies them, "name" where it names
        them, "ambiguous" where a bare name names entities of unrelated types (it reaches none), None."""
        v, types = typed(value)
        if not v:
            return set(), None
        keep = (lambda k: self.entities[k]["type"] in types) if types else (lambda k: True)
        found = {k for k in self.ident.get(v, ()) if keep(k)}
        if found:
            return found, "identifier"
        found = {k for k in self.names.get(v, ()) if keep(k)}
        if not found:
            return set(), None
        if not types and len({next((i for i, fam in enumerate(FAMILIES) if self.entities[k]["type"] in fam), self.entities[k]["type"])
                              for k in found}) > 1:
            return set(), "ambiguous"
        return found, "name"

    def reached(self, values, who, notes):
        """The keys a list of values reaches. A name that reaches more than one entity, and a bare name that
        names entities of unrelated types, are said in `notes`."""
        out = set()
        for value in values:
            keys, how = self.reach(value)
            if how is None and named(value):  # a value the inventory does not hold (one a query found) is itself
                keys = {"value:" + named(value)}
            if how == "ambiguous":
                notes.append(f"{who}: '{value}' names entities of different types and reaches none; write it with "
                             "its type (file:, user:, device:, ...) or by its identifier")
            elif how == "name" and len(keys) > 1:
                notes.append(f"{who}: '{value}' reaches " + ", ".join(self.describe(k) for k in sorted(keys, key=self.order)))
            out |= keys
        return out

    def order(self, key):
        h = self.entities[key]["handle"]
        return h[0], int(h[1:])

    def describe(self, key):
        e = self.entities[key]
        ident = key.split(":", 2)[-1] if e["keyed_by"] != "name" else "no identifier"
        return f"{e['handle']} ({ident[:24] + '…' if len(ident) > 24 else ident})"

    def alerts(self, keys):
        """The alerts whose evidence cites one of these entities."""
        return set().union(*(self.entities[k]["alert_ids"] for k in keys if k in self.entities)) if keys else set()

    def cited_by(self, alert_ids):
        """The entities the evidence of these alerts cites."""
        ids = {str(a) for a in alert_ids}
        return {k for k, e in self.entities.items() if e["alert_ids"] & ids}

    def evidence_of(self, alert_id):
        """What an alert's evidence is, to tell a repeat from another alert: the entities it cites."""
        return frozenset(self.cited_by([alert_id]))

    def scopes(self, keys):
        """The assets and identities among these entities, by kind."""
        out = {}
        for k in keys:
            if k not in self.entities:
                continue
            kind = next((kind for kind, types in SCOPES.items() if self.entities[k]["type"] in types), None)
            if kind:
                out.setdefault(kind, set()).add(k)
        return out


def same_scope(mine, theirs, inventory):
    """Whether an observation reaching `mine` can explain activity reaching `theirs`: true unless, for some
    kind of asset or identity, each reaches one and the two share none."""
    a, b = inventory.scopes(mine), inventory.scopes(theirs)
    return not any(a.get(kind) and b.get(kind) and not a[kind] & b[kind] for kind in SCOPES)


def names_of(f, also=()):
    """The values an observation names in "about" and "artifact" (and any field in `also`)."""
    values = [*(f.get("about") or []), f.get("artifact"), *(f.get(k) for k in also)]
    return [v for v in values if v not in (None, "") and named(v)]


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
    if len({b["id"] for b in covering if W[b["confidence"]] >= 2}) >= 2:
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

