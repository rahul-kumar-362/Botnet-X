from pathlib import Path
import json, hashlib


def get(s):
    return json.loads(Path(s).read_text(encoding="utf8"))


a = get("assets07/improved_audit.json")
gen = get("assets07/generation.json")
ref = get("assets07/external_report.json")
coverage = dict(
    source=sum(d["counts"]["rows"] for d in a["days"].values()),
    unique=a["uncapped_unique"],
    conflicts=a["conflicting_rows_removed"],
    duplicates=a["duplicates_removed"],
    classes={
        k: [
            v["train"],
            v["synthetic"],
            a["partition"]["calibration"][k],
            a["partition"]["known"][k],
        ]
        for k, v in gen["classes"].items()
    },
    transfer=ref["transfer"],
)
doc = get("shadow-v07/report.json")
stress = get("shadow-v07/stress-report.json")
assert (
    hashlib.sha256(Path("shadow-v07/report.json").read_bytes()).hexdigest()[:16]
    == stress["model_id"]
)
Path("web/src/release07.ts").write_text(
    "export const release:unknown = "
    + json.dumps(
        dict(training=doc, stress=stress, coverage=coverage),
        separators=(",", ":"),
        allow_nan=False,
    )
    + ";\n"
)
