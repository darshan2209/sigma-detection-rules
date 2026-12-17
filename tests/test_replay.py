"""Replay tests: attack samples must fire their rule, benign samples must not."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from replay import load_rules, load_samples, rule_matches  # noqa: E402

RULES = load_rules(ROOT / "rules")
SAMPLES_DIR = ROOT / "samples"


@pytest.mark.parametrize("rule", RULES, ids=[r["_stem"] for r in RULES])
def test_attack_samples_fire(rule):
    events = load_samples(SAMPLES_DIR, rule["_stem"], "attack")
    assert events, f"no attack samples for {rule['_stem']}"
    for event in events:
        assert rule_matches(rule, event), \
            f"{rule['title']}: attack sample did not fire: {event}"


@pytest.mark.parametrize("rule", RULES, ids=[r["_stem"] for r in RULES])
def test_benign_samples_do_not_fire(rule):
    events = load_samples(SAMPLES_DIR, rule["_stem"], "benign")
    assert events, f"no benign samples for {rule['_stem']}"
    for event in events:
        assert not rule_matches(rule, event), \
            f"{rule['title']}: benign sample fired (false positive): {event}"


def test_matcher_modifiers():
    rule = {
        "detection": {
            "sel_contains": {"CommandLine|contains": "sekurlsa::"},
            "sel_ends": {"Image|endswith": "\\whoami.exe"},
            "sel_exact": {"EventID": 1},
            "condition": "sel_contains or (sel_ends and sel_exact)",
        }
    }
    assert rule_matches(rule, {"EventID": 1, "Image": "x.exe",
                               "CommandLine": "run sekurlsa::logonpasswords"})
    assert rule_matches(rule, {"EventID": 1, "Image": "C:\\Windows\\whoami.exe",
                               "CommandLine": "whoami"})
    assert not rule_matches(rule, {"EventID": 1, "Image": "C:\\Windows\\cmd.exe",
                                   "CommandLine": "whoami"})
    assert not rule_matches(rule, {"EventID": 5, "Image": "C:\\Windows\\whoami.exe",
                                   "CommandLine": "whoami"})
