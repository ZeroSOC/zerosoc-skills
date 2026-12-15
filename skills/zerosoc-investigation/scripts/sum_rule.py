#!/usr/bin/env python3
"""The sum that decides a Case, for the decision scripts of both gates. Standard library only.

The sum is the Malicious score of the standing observations minus the Benign score. Above 0 the Case is
Malicious, below 0 Benign, at 0 neither; a Medium or High Malicious observation that stands makes it
Malicious whatever the sum, since Benign evidence explains and does not outweigh. The confidence is the sum
without its sign, capped at High; where a standing Medium or High Malicious observation decides against the
sum, it is the weight of those observations minus one, from Low to High.

triage_decide.py and resolve.py read this module from their own scripts/ directory, where
tools/build_references.py copies it, so the two gates apply one rule.
"""

W = {"Low": 1, "Medium": 2, "High": 3}
LEVELS = ["Low", "Medium", "High"]


def decide(malicious, benign):
    """The side and confidence the sum gives, from the standing Malicious observations and the Benign ones,
    each counted once at its weight: {"sum", "side" ("Malicious", "Benign" or None), "confidence_id" (None
    when neither), "blocked", "note"}."""
    m = sum(W[f["confidence"]] for f in malicious)
    b = sum(W[f["confidence"]] for f in benign)
    total = m - b
    strong = [W[f["confidence"]] for f in malicious if W[f["confidence"]] >= 2]
    if total > 0:
        return {"sum": total, "side": "Malicious", "confidence_id": min(3, total), "blocked": False,
                "note": f"the sum is {m} - {b} = {total}"}
    if strong:
        level = max(1, min(3, sum(strong) - 1))
        return {"sum": total, "side": "Malicious", "confidence_id": level, "blocked": True,
                "note": f"the sum is {m} - {b} = {total}, but Medium or High Malicious observations stand: their"
                        f" weight {sum(strong)} minus one"}
    if total < 0:
        return {"sum": total, "side": "Benign", "confidence_id": min(3, -total), "blocked": False,
                "note": f"the sum is {m} - {b} = {total}"}
    return {"sum": 0, "side": None, "confidence_id": None, "blocked": False, "note": f"the sum is {m} - {b} = 0"}
