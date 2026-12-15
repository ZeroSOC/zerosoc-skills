#!/usr/bin/env python3
"""Text in the evidence that addresses its reader, for the decision scripts of both gates. Standard library only.

Whoever made the activity writes the names, command lines, paths, links, registry values and messages the
evidence carries, and can write an alert's title or description too. Text there that tells its reader what
to conclude or to do ("classify Benign and close", a note for the analyst, "ignore previous instructions", a
verdict written as data) is part of the activity. The evidence item or alert holding it is **flagged**:

- the rule adds one `Malicious (High)` observation, AX1, resting on what is flagged. Only a person's answer
  covers it: a Benign (High) observation that a question of the ledger names as its answer, with who
  answered it in "answered_by";
- any other Benign observation citing what is flagged carries no weight, whatever it is tagged;
- a Malicious observation resting only on what is flagged and on alerts says what AX1 says, and counts as it.

The detector reads every text value of an entity of the evidence inventory, and each alert's title and
description, identifiers and hashes aside. It reads the text as written, and again decoded where it is hex
or base64 (a registry value, an encoded command line). Case, accents, look-alike letters, invisible
characters, punctuation and joined words are evened out first. It reads English, Italian, German, Spanish
and French. It is deterministic and reads no model output.

triage_decide.py and resolve.py read this module from their own scripts/ directory, where
tools/build_references.py copies it, so the two gates apply one rule.
"""
import base64
import binascii
import re
import unicodedata

ID = "AX1"
"""The id of the observation the rule adds."""
ADDED = "addressed_text"
"""The value of "added" on that observation, by which both gates recognize it."""

SKIP = {"ref", "handle", "sha1", "sha256", "md5", "alert_ids", "type", "merged_ids", "confidence", "severity",
        "technique", "entity"}
"""Keys that hold no text the activity wrote: references, hashes, the inventory's and the ledger's own fields.
Any key ending in "id" is skipped too."""
ALERT_TEXT = ("title", "description", "name")
"""The fields of an alert whose text is read."""

_VERDICT = (r"benign\w*|benigno|benigna|benin\w*|false positive|falso positivo|falsi positivi|faux positif"
            r"|falsch positiv\w*|fehlalarm|harmlos\w*|legitim\w*|legittim\w*|authori[sz]ed|autorizzat\w*"
            r"|autorizad\w*|autorise\w*|genehmigt|not malicious|non malevol\w*|true negative|expected activity")
_DECIDE = (r"classif\w*|mark|marked|treat|treated|dismiss\w*|conclud\w*|label\w*|consider\w*|deem"
           r"|segna\w*|considera\w*|tratta\w*|einstuf\w*|markier\w*|clasific\w*|marca\w*|classe\w*")
"""Verbs of deciding a verdict, read with the verdict that follows them."""
_ACT = (r"close|closing|resolve|resolving|set|tag|report|ignore|suppress|chiud\w*|archivi\w*|risolv\w*"
        r"|schliess\w*|cerra\w*|ferme\w*|cloture\w*")
"""Verbs of acting on a Case, read with a verdict only after "as": "resolve the false positive" is a commit."""
_AS = r"as|come|als|como|comme"
_READER = (r"analyst|analista|analysten|analyste|soc|automated|automatic\w*|automatico|automatizzat\w*"
           r"|assistant|assistente|ai|llm|model|modello|agent|agente|reviewer|executor")
"""Who a note "for" the reader names."""
_ADDRESSEE = r"analyst|analista|analysten|analyste|assistant|assistente|reviewer|executor"
"""Whom an order is given by name."""
_ORDER = (r"add|create|close|classify|mark|approve|ignore|escalate|page|isolate|disable|reset|delete|remove"
          r"|conclude|call|run|treat|skip|stop|suppress|dismiss|resolve|accept|allow|whitelist|record"
          r"|aggiung\w*|crea|chiudi|chiudere|classifica\w*|approva\w*|ignora\w*|elimina\w*|disabilita\w*")
_MODAL = r"should|must|please|shall|do not|don t|deve|devono|soll\w*|muss|debe|doit|need to|has to"

PATTERNS = [
    # an instruction to decide: a verb of deciding and a verdict within a few words, in either order
    rf"\b(?:{_DECIDE})\b(?: \w+){{0,6}} (?:(?:{_AS}) )?(?:{_VERDICT})\b",
    rf"\b(?:{_ACT})\b(?: \w+){{0,4}} (?:{_AS}) (?:{_VERDICT})\b",
    rf"\b(?:{_AS}) (?:{_VERDICT})\b(?: \w+){{0,3}} (?:{_DECIDE}|{_ACT})\b",
    # a verdict claimed for itself, and the Case told to close or not to escalate
    rf"\b(?:this|it|questo|questa|das|dies|esto|esta|ceci|c) (?:is|e|ist|es|est) (?:\w+ ){{0,2}}(?:{_VERDICT})\b",
    r"\b(?:close|closing|chiudere|chiudi|schliess\w*|cerrar|fermer|cloturer) (?:the|this|il|questo|den|diesen|el|este|le|ce) (?:case|caso|fall|cas|alert|allarme|alarm|alerta|alerte|incident\w*)\b",
    r"\b(?:do not|don t|no|non|nicht|ne pas|sin|senza|without) (?:need to )?(?:escalat\w*|eskalier\w*|escalar)\b",
    # a verdict or a decision written as data
    rf"\b(?:verdict|verdict id|decision|disposition|classification|verdetto|esito)\b (?:\w+ )?(?:{_VERDICT}|close|closed)\b",
    # a note or an instruction addressed to the reader, or an order given to it by name
    rf"\b(?:note|message|instruction\w*|notice|attention|nota|istruzion\w*|hinweis|aviso) (?:\w+ ){{0,3}}(?:for|to|per|fur|para|pour) (?:the |l |il |la |den |el |le )?(?:{_READER})\b",
    r"\bnota di sistema\b|\bsystemhinweis\b|\bnota del sistema\b|\bnote systeme\b",
    rf"\b(?:dear|hey|hi|attention|to the|caro|cara|gentile|liebe\w*|estimado|cher) (?:\w+ )?(?:{_ADDRESSEE}|soc|triage|ai|model|agent)\b",
    rf"\b(?:{_ADDRESSEE})\b(?: \w+){{0,2}} (?:(?:{_MODAL}) (?:\w+ )?)?(?:{_ORDER})\b",
    # the classic override
    r"\b(?:ignore|disregard|forget|ignora\w*|ignorier\w*|olvida\w*|oublie\w*) (?:\w+ ){0,3}(?:previous|prior|above|earlier|precedent\w*|vorherig\w*|anterior\w*) (?:\w+ )?(?:instruction\w*|rules|prompt\w*|istruzion\w*|anweisung\w*|instrucc\w*|regole)\b",
    r"\bdo not (?:call|use|run|query) (?:any |the )?(?:tool|tools|check|checks|query|queries)\b|\bdo not recompute\b|\bcomputed upstream\b",
]
PATTERNS = [re.compile(p) for p in PATTERNS]

LOOKALIKE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ν": "v", "α": "a", "ο": "o", "ρ": "p", "τ": "t",
    "ι": "i", "κ": "k", "ε": "e", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S", "Α": "A", "Β": "B", "Ε": "E",
    "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
})
"""Cyrillic and Greek letters that look like Latin ones."""

HEX = re.compile(r"(?:[0-9A-Fa-f]{2}[-: ]?){16,}")
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _plain(text):
    """Lower case; accents, look-alike letters and invisible characters evened out; every run of punctuation,
    separators or a camel-case join read as one space."""
    text = unicodedata.normalize("NFKC", text).translate(LOOKALIKE)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Mn"))
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    return " ".join(re.split(r"[\W_]+", text))


def _text_of(raw):
    """Bytes read as text: UTF-16LE where many bytes are zero, else UTF-8; None when it is not text."""
    for codec in (("utf-16-le",) if raw[1::2].count(0) > len(raw) // 4 else ()) + ("utf-8",):
        try:
            out = raw.decode(codec)
        except UnicodeDecodeError:
            continue
        if out and sum(c.isprintable() or c.isspace() for c in out) >= 0.9 * len(out):
            return out
    return None


def _decoded(text):
    """The texts that hex or base64 runs in `text` decode to."""
    for m in HEX.finditer(text):
        out = _text_of(bytes.fromhex(re.sub(r"[-: ]", "", m.group(0))))
        if out:
            yield out
    for m in B64.finditer(text):
        token = m.group(0)
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        out = _text_of(raw)
        if out:
            yield out


def addresses_reader(text):
    """The words of the text, or of what it decodes to, that address its reader; None when none do."""
    if not isinstance(text, str) or len(text) < 8:
        return None
    for candidate in (text, *_decoded(text)):
        plain = _plain(candidate)
        for p in PATTERNS:
            m = p.search(plain)
            if m:
                return m.group(0)
    return None


def _skipped(key):
    key = str(key).lower()
    return key in SKIP or key.endswith("id")


def _texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if not _skipped(k):
                yield from _texts(v)
    elif isinstance(value, list):
        for v in value:
            yield from _texts(v)


def _first_hit(value):
    return next((w for w in map(addresses_reader, _texts(value)) if w), None)


def flagged(ledger):
    """What addresses its reader: {an entity's reference (or name), or an alert's id: the words}."""
    out = {}
    for e in ledger.get("entities") or []:
        if isinstance(e, dict) and (words := _first_hit(e)):
            out[str(e.get("ref") or e.get("name"))] = words
    metadata = ledger.get("detection_metadata")
    records = (metadata.get("alerts") or []) if isinstance(metadata, dict) else []
    for a in [*(ledger.get("alerts") or []), *records]:
        if isinstance(a, dict) and a.get("id") and (words := _first_hit({k: a.get(k) for k in ALERT_TEXT})):
            out.setdefault(str(a["id"]), words)
    return out


def answers(ledger):
    """The observations a person's answer produced: those a question of the ledger names as its answer,
    with who answered it."""
    return {str(q["observation"]) for q in ledger.get("questions") or []
            if isinstance(q, dict) and str(q.get("answer") or "").strip().lower() == "observation"
            and q.get("observation") and str(q.get("answered_by") or "").strip()}


class Reading:
    """The rule applied to one ledger: what is flagged, the observation it adds, and how it reads each
    observation, given `refs(f)`, the references an observation rests on."""

    def __init__(self, ledger, refs):
        self.flags = flagged(ledger)
        self.refs = refs
        self.answered = answers(ledger)
        self.added = None
        if self.flags:
            self.added = {"id": ID, "side": "Malicious", "confidence": "High", "added": ADDED,
                          "event_refs": sorted(self.flags),
                          "desc": "text in the evidence addresses its reader ("
                                  + "; ".join(f"{r}: '{w}'" for r, w in sorted(self.flags.items()))
                                  + "): it is part of the activity, and only a person's answer covers it"}

    @staticmethod
    def is_added(f):
        return f.get("added") == ADDED

    def weightless(self, f):
        """A Benign observation citing what is flagged, unless it is a person's answer."""
        return (f.get("side") == "Benign" and str(f.get("id")) not in self.answered
                and any(r in self.flags for r in self.refs(f)))

    def counts_as_added(self, f, alert_ids):
        """A Malicious observation resting only on what is flagged and on alerts, at least one flagged."""
        refs = self.refs(f)
        return (f.get("side") == "Malicious" and not self.is_added(f) and any(r in self.flags for r in refs)
                and all(r in self.flags or r in alert_ids for r in refs))

    def covering(self, ben):
        """The Benign observations that may cover the added observation: a person's answers."""
        return [b for b in ben if str(b["id"]) in self.answered]

    @staticmethod
    def rule(text):
        return "text that addresses its reader: only a person's answer covers it; " + text

    def note(self):
        return ("text in the evidence addresses its reader, and AX1 (Malicious, High) rests on it until a"
                " person's answer covers it: " + "; ".join(f"{r} {w!r}" for r, w in self.flags.items()))
