# /// script
# requires-python = ">=3.10"
# dependencies = ["jsonschema==4.26.0", "pyyaml==6.0.5"]
# [tool.uv]
# exclude-newer = "2026-12-20T00:00:00Z" # also for what these two need
# ///
"""Every file in examples/ and tests/rules-corpus/valid/ must validate against the rules schema; every file in
tests/rules-corpus/invalid/ must not, and cases.yaml says which each case is. tests/engine.rs holds the Rust parser to
the same corpus, so the two agree."""
import json, pathlib, sys
import yaml
from jsonschema import Draft202012Validator

root = pathlib.Path(__file__).resolve().parent.parent
schema = json.loads((root / "schema/rules.schema.json").read_text())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
failed = False
for path in sorted((root / "examples").glob("*.yaml")) + sorted((root / "tests/rules-corpus/valid").glob("*.yaml")):
    errors = list(validator.iter_errors(yaml.safe_load(path.read_text())))
    for e in errors:
        print(f"{path.name}: {'/'.join(map(str, e.path))}: {e.message}")
    failed |= bool(errors)
for path in sorted((root / "tests/rules-corpus/invalid").glob("*.yaml")):
    if validator.is_valid(yaml.safe_load(path.read_text())):
        print(f"{path.name}: should be rejected but validated")
        failed = True
cases = yaml.safe_load((root / "tests/rules-corpus/cases.yaml").read_text())
for kind, wanted in (("valid", True), ("invalid", False)):
    for case in cases[kind]:
        doc = case.get("doc") or {"version": 1, "rules": [case["rule"]]}
        if validator.is_valid(doc) != wanted:
            print(f"cases.yaml: should be {kind}: {json.dumps(doc)}")
            failed = True
print("schema check:", "FAILED" if failed else "ok")
sys.exit(1 if failed else 0)
