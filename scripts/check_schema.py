"""Every file in examples/ must validate against the rules schema; every file in tests/schema-invalid/ must not."""
import json, pathlib, sys
import yaml
from jsonschema import Draft202012Validator

root = pathlib.Path(__file__).resolve().parent.parent
schema = json.loads((root / "schema/rules.schema.json").read_text())
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
failed = False
for path in sorted((root / "examples").glob("*.yaml")):
    errors = list(validator.iter_errors(yaml.safe_load(path.read_text())))
    for e in errors:
        print(f"{path.name}: {'/'.join(map(str, e.path))}: {e.message}")
    failed |= bool(errors)
for path in sorted((root / "tests/schema-invalid").glob("*.yaml")):
    if validator.is_valid(yaml.safe_load(path.read_text())):
        print(f"{path.name}: should be rejected but validated")
        failed = True
print("schema check:", "FAILED" if failed else "ok")
sys.exit(1 if failed else 0)
