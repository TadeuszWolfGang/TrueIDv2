"""Optional independent offline schema check of Windows CycloneDX inventories.

Use an isolated Python 3.12 environment with jsonschema 4.25.1 and referencing.
Supply the three unmodified files below from this release of the specification
https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/

python -IB scripts/release/windows_schema.py --schemas DIR --sbom FILE [FILE ...]

This command checks the official schema separately from windows.py verify,
which always checks TrueID package, receipt and lock graph consistency.
No network retrieval, Cargo, archive extraction or executable launch occurs.
"""

import argparse
from pathlib import Path
import sys

if __package__:
    from . import windows as w
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import windows as w

PINS = {
    "bom-1.6.schema.json": "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
}


def validate(schema_dir, paths):
    schemas = {}
    for name, digest in PINS.items():
        data = w.regular(schema_dir / name, 1 << 20)
        w.require(w.sha(data) == digest, "unexpected CycloneDX schema " + name)
        schemas[name] = w.sbom.loads(data)

    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    offline = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
    validator = Draft7Validator(schemas["bom-1.6.schema.json"], registry=offline)
    for file in paths:
        data = w.regular(file, 8 << 20)
        bill = w.sbom.loads(data)
        w.require(
            bill.get("specVersion") == "1.6" and validator.is_valid(bill),
            "invalid CycloneDX 1.6 SBOM " + file.name,
        )
        print(file.name, "CycloneDX 1.6 schema OK", w.sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--schemas", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, nargs="+", required=True)
    params = parser.parse_args()
    try:
        validate(params.schemas, params.sbom)
    except (OSError, ValueError, ImportError) as error:
        sys.exit(f"Schema validation stopped ({type(error).__name__}): {error}")
