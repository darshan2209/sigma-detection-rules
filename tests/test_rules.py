"""Validate the structure of every Sigma rule in the pack."""
import re
import sys
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

RULE_FILES = sorted((ROOT / "rules").rglob("*.yml"))
REQUIRED_FIELDS = ["title", "id", "status", "description", "references",
                   "author", "date", "logsource", "detection",
                   "falsepositives", "level", "tags"]
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
TACTIC_TAG = re.compile(r"^attack\.[a-z_]+$")


def load(path):
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


RULES = [(p, load(p)) for p in RULE_FILES]


def test_rule_count_in_range():
    assert 10 <= len(RULE_FILES) <= 14, f"expected 10-14 rules, found {len(RULE_FILES)}"


@pytest.mark.parametrize("path,rule", RULES, ids=[p.stem for p, _ in RULES])
def test_rule_parses_and_has_required_fields(path, rule):
    assert isinstance(rule, dict)
    for field in REQUIRED_FIELDS:
        assert field in rule and rule[field] not in (None, "", []), \
            f"{path.name}: missing or empty field '{field}'"


@pytest.mark.parametrize("path,rule", RULES, ids=[p.stem for p, _ in RULES])
def test_rule_metadata(path, rule):
    uuid.UUID(str(rule["id"]))  # raises unless a valid UUID
    assert rule["status"] == "test"
    assert rule["author"] == "darshan2209"
    assert rule["level"] in VALID_LEVELS
    assert rule["logsource"].get("product") == "windows"
    refs = rule["references"]
    assert any("attack.mitre.org/techniques/" in str(r) for r in refs), \
        f"{path.name}: no ATT&CK technique reference"


@pytest.mark.parametrize("path,rule", RULES, ids=[p.stem for p, _ in RULES])
def test_rule_tags(path, rule):
    tags = [str(t) for t in rule["tags"]]
    technique_tags = [t for t in tags if TECHNIQUE_TAG.match(t)]
    assert technique_tags, f"{path.name}: no attack.tXXXX technique tag in {tags}"
    for tag in tags:
        assert TACTIC_TAG.match(tag) or TECHNIQUE_TAG.match(tag), \
            f"{path.name}: malformed tag '{tag}'"
    # technique tag must agree with the ATT&CK reference URL
    ref = next(str(r) for r in rule["references"]
               if "attack.mitre.org/techniques/" in str(r))
    ref_technique = ref.rstrip("/").split("/")[-2:][0].lower().replace("/", ".")
    ref_id = "attack." + ref.rstrip("/").split("techniques/")[-1].lower().replace("/", ".")
    assert ref_id in tags, f"{path.name}: reference {ref_id} not present in tags {tags}"


@pytest.mark.parametrize("path,rule", RULES, ids=[p.stem for p, _ in RULES])
def test_detection_shape(path, rule):
    detection = rule["detection"]
    assert "condition" in detection
    selections = [k for k in detection if k != "condition"]
    assert selections, f"{path.name}: no selections"
    for name in selections:
        assert isinstance(detection[name], (dict, list))
    for name in selections:
        assert name in str(detection["condition"]), \
            f"{path.name}: selection '{name}' not used in condition"


def test_unique_ids_and_titles():
    ids = [str(r["id"]) for _, r in RULES]
    titles = [str(r["title"]) for _, r in RULES]
    assert len(ids) == len(set(ids)), "duplicate rule ids"
    assert len(titles) == len(set(titles)), "duplicate rule titles"


def test_every_rule_has_samples():
    for path, _ in RULES:
        for kind in ("attack", "benign"):
            sample = ROOT / "samples" / path.stem / f"{kind}.jsonl"
            assert sample.exists() and sample.read_text().strip(), \
                f"missing {kind} samples for {path.stem}"
