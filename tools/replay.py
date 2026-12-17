#!/usr/bin/env python3
"""Replay sample log events against the Sigma rules in this repository.

This implements a *subset* of Sigma semantics, enough to replay the rules
in this pack against flat JSON sample events:

  * field value modifiers: ``contains``, ``endswith``, ``startswith``
    (no modifier means exact match)
  * a list of values for one field means OR
  * several fields in one selection means AND
  * conditions built from selection names with ``and`` / ``or`` / ``not``,
    parentheses, and ``1 of <glob>`` / ``all of <glob>`` / ``all of them``
  * string matching is case-insensitive, numbers compare by value

It is NOT a full Sigma backend: it does not implement pipes, aggregations,
field mappings, log-source routing, regular expressions (``|re``), base64
or other value modifiers, correlations, or conversion to any SIEM query
language. Use sigma-cli (pySigma) for real conversion and validation.

Usage:
    python3 tools/replay.py [--rules DIR] [--samples DIR] [--verbose]
Exit code is 0 when every attack sample fires its rule and no benign
sample does, 1 otherwise.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# Rule loading
# --------------------------------------------------------------------------

def load_rules(rules_dir: Path) -> list[dict]:
    rules = []
    for path in sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml")):
        with path.open(encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        rule["_path"] = path
        rule["_stem"] = path.stem
        rules.append(rule)
    return rules


def load_samples(samples_dir: Path, stem: str, kind: str) -> list[dict]:
    path = samples_dir / stem / f"{kind}.jsonl"
    if not path.exists():
        return []
    events = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


# --------------------------------------------------------------------------
# Field matching
# --------------------------------------------------------------------------

def _match_value(actual, expected, modifiers: list[str]) -> bool:
    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return False
    if actual is None:
        return False
    a, e = str(actual).lower(), str(expected).lower()
    if "contains" in modifiers:
        return e in a
    if "endswith" in modifiers:
        return a.endswith(e)
    if "startswith" in modifiers:
        return a.startswith(e)
    return a == e


def match_selection(selection, event: dict) -> bool:
    """One selection: dict = AND of fields, list of dicts = OR of dicts."""
    if isinstance(selection, list):
        return any(match_selection(item, event) for item in selection)
    if not isinstance(selection, dict):
        raise ValueError(f"Unsupported selection type: {type(selection)}")
    for field_expr, expected in selection.items():
        parts = field_expr.split("|")
        field, modifiers = parts[0], parts[1:]
        if field not in event:
            return False
        values = expected if isinstance(expected, list) else [expected]
        if not any(_match_value(event[field], v, modifiers) for v in values):
            return False
    return True


# --------------------------------------------------------------------------
# Condition parsing: or / and / not / parentheses / "1 of x_*" / "all of them"
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+|\d+")


class _Parser:
    def __init__(self, tokens, selection_results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.results = selection_results

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self):
        tok = self.peek()
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"Trailing tokens in condition: {self.tokens[self.pos:]}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while (self.peek() or "").lower() == "or":
            self.next()
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while (self.peek() or "").lower() == "and":
            self.next()
            value = self.parse_not() and value
        return value

    def parse_not(self) -> bool:
        if (self.peek() or "").lower() == "not":
            self.next()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        tok = self.next()
        if tok is None:
            raise ValueError("Unexpected end of condition")
        if tok == "(":
            value = self.parse_or()
            if self.next() != ")":
                raise ValueError("Unbalanced parenthesis in condition")
            return value
        if tok in ("1", "all"):
            if (self.next() or "").lower() != "of":
                raise ValueError("Expected 'of' in condition")
            pattern = self.next()
            if pattern is None:
                raise ValueError("Missing pattern after 'of'")
            if pattern == "them":
                matched = list(self.results.values())
            else:
                matched = [v for k, v in self.results.items() if fnmatch.fnmatch(k, pattern)]
            if not matched:
                raise ValueError(f"No selections match '{pattern}'")
            return all(matched) if tok == "all" else any(matched)
        if tok not in self.results:
            raise ValueError(f"Unknown selection '{tok}' in condition")
        return self.results[tok]


def evaluate_condition(condition: str, selection_results: dict[str, bool]) -> bool:
    tokens = _TOKEN_RE.findall(condition)
    return _Parser(tokens, selection_results).parse()


def rule_matches(rule: dict, event: dict) -> bool:
    detection = rule["detection"]
    results = {
        name: match_selection(sel, event)
        for name, sel in detection.items()
        if name != "condition"
    }
    return evaluate_condition(str(detection["condition"]), results)


# --------------------------------------------------------------------------
# Replay
# --------------------------------------------------------------------------

def replay(rules_dir: Path, samples_dir: Path, verbose: bool = False) -> bool:
    rules = load_rules(rules_dir)
    all_ok = True
    print(f"{'Rule':58} {'Attack':>8} {'Benign FP':>10}  Verdict")
    print("-" * 88)
    for rule in rules:
        stem = rule["_stem"]
        attacks = load_samples(samples_dir, stem, "attack")
        benigns = load_samples(samples_dir, stem, "benign")
        fired = sum(1 for e in attacks if rule_matches(rule, e))
        false_pos = sum(1 for e in benigns if rule_matches(rule, e))
        ok = bool(attacks) and fired == len(attacks) and false_pos == 0
        all_ok = all_ok and ok
        print(f"{stem:58} {fired}/{len(attacks):<6} {false_pos}/{len(benigns):<8}  "
              f"{'PASS' if ok else 'FAIL'}")
        if verbose or not ok:
            for e in attacks:
                if not rule_matches(rule, e):
                    print(f"    attack sample did not fire: {e}")
            for e in benigns:
                if rule_matches(rule, e):
                    print(f"    benign sample fired (false positive): {e}")
    print("-" * 88)
    print(f"{len(rules)} rules replayed: {'ALL PASS' if all_ok else 'FAILURES PRESENT'}")
    return all_ok


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rules", type=Path, default=ROOT / "rules")
    ap.add_argument("--samples", type=Path, default=ROOT / "samples")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)
    return 0 if replay(args.rules, args.samples, args.verbose) else 1


if __name__ == "__main__":
    sys.exit(main())
