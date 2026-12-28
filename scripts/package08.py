"""Package allowlisted sources and public results from the release root. Omit runtime state."""

import hashlib, json, zipfile
from pathlib import Path


def files():
    for name in """.gitignore .dockerignore Dockerfile compose.yaml compose.postgres.yaml bootstrap.py capture.py manage.py replay_cic.py train.py run.py service.py start.sh requirements.txt README.md START-HERE.txt examples/connections.ndjson web/index.html web/package.json web/package-lock.json web/tsconfig.json web/vite.config.ts colab/Botnet-X-v07-Data.zip colab/Botnet-X-v07-T4.ipynb colab/Botnet-X-T4.ipynb colab/CIC2017-v06.npz""".split():
        yield name, Path(name)
    for k in "start monitor check-baseline diagnostics compare-v06 train-v06 compare-v07 train-v07 export-v07 launch-v11".split():
        yield k + ".cmd", Path(k + ".cmd")
    for folder, types in [
        ("web/src", [".tsx", ".ts", ".css"]),
        ("web/dist", [".html", ".css", ".js", ".woff2"]),
        ("core", [".py"]),
        ("scripts", [".py"]),
        ("docs", [".md", ".txt"]),
        ("eval", [".py"]),
        ("tests", [".py"]),
        ("training", [".py"]),
        ("lab11", [".py", ".json"]),
        ("lab10", [".py", ".json"]),
        ("lab09", [".py", ".json"]),
        ("lab08", [".py", ".json"]),
        ("lab07", [".py", ".md", ".json"]),
        ("assets07", [".json"]),
        ("shadow-v06", [".json", ".npz", ".ubj"]),
        ("shadow-v07", [".json", ".npz", ".ubj"]),
    ]:
        for f in Path(folder).rglob("*"):
            if (
                f.is_file()
                and f.suffix in types
                and f.name != "comparison.json"
                and not f.is_symlink()
            ):
                yield f.as_posix(), f
    demo = Path("web/dist-demo/Botnet-X-Demo.html")
    yield "Preview.html", demo if demo.exists() else Path("Preview.html")


def bundle(target):
    base = "Botnet-X-v0.11.0/"
    version = base.removeprefix("Botnet-X-v").rstrip("/")
    content = dict(files())
    for k in [
        "docs/v11.md",
        "lab11/results.json",
        "docs/v10.md",
        "lab10/results.json",
        "docs/v09.md",
        "core/triage.py",
        "scripts/check09.py",
        "web/src/protocol.tsx",
        "lab09/results.json",
        "docs/v08.md",
        "docs/v07.md",
        "lab08/transfer.json",
        "scripts/preflight08.py",
        "core/windows_checks.py",
        "core/session08.py",
        "web/src/release08.ts",
        "web/dist/index.html",
        "shadow-v07/report.json",
        "shadow-v07/stress-report.json",
        "assets07/validation.json",
        "web/src/release07.ts",
        "shadow-v07/support.npz",
    ]:
        if k not in content:
            raise ValueError(k)
    if (
        json.loads(Path("web/package.json").read_text())["version"] != version
        or f'VERSION = "{version}"' not in Path("core/launcher.py").read_text()
        or f"Botnet-X {version} - launch" not in Path("launch-v11.cmd").read_text()
        or not any(
            version in p.read_text(encoding="utf8")
            for p in Path("web/dist/assets").glob("index-*.js")
        )
    ):
        raise ValueError("Rebuild the dashboard and check version numbers")
    behaviour = json.loads(Path("lab11/results.json").read_text())
    if (
        json.dumps(behaviour, separators=(",", ":"))
        not in content["web/src/release11.ts"].read_text()
    ):
        raise ValueError("Refresh the behaviour audit")
    direction = json.loads(Path("lab10/results.json").read_text())
    if (
        direction["deployment"] is not False
        or json.dumps(direction, separators=(",", ":"))
        not in content["web/src/release09.ts"].read_text()
    ):
        raise ValueError("Check UDP study and regenerate fixtures")
    protocol = json.loads(Path("lab09/results.json").read_text())
    if (
        json.dumps(protocol, separators=(",", ":"))
        not in content["web/src/release09.ts"].read_text()
    ):
        raise ValueError("Regenerate protocol fixtures")
    study = json.loads(Path("lab08/transfer.json").read_text())
    if (
        json.dumps(study, separators=(",", ":"))
        not in content["web/src/release08.ts"].read_text()
    ):
        raise ValueError("Regenerate the study and desk fixtures")
    for built in (content["Preview.html"], *Path("web/dist/assets").glob("index-*.js")):
        if (
            "bx11-behaviour-v1" not in built.read_text(encoding="utf8")
            or "bx10-direction-v1" not in built.read_text(encoding="utf8")
            or "bx09-protocol-v1" not in built.read_text(encoding="utf8")
            or "bx08-transfer-v1" not in built.read_text(encoding="utf8")
            or "bx08-desk-counts" not in built.read_text(encoding="utf8")
        ):
            raise ValueError("Rebuild the 0.11 dashboard")
    run = json.loads(Path("shadow-v07/report.json").read_text())
    validation = json.loads(Path("assets07/validation.json").read_text())
    if any(h != validation["sha256"][k] for k, h in run["files"].items()):
        raise ValueError("Mismatched data and report")
    if "bx07-training" not in content[
        "web/src/release07.ts"
    ].read_text() or "bx07-training" not in content["Preview.html"].read_text(
        encoding="utf8"
    ):
        raise ValueError("Rebuild the dashboard")
    kit = Path("colab/Botnet-X-v07-Data.zip")
    if (
        hashlib.sha256(kit.read_bytes()).hexdigest()
        != json.loads(Path("lab07/kit.json").read_text())["sha256"]
    ):
        raise ValueError("Stale kit")
    target.parent.mkdir(exist_ok=True, parents=True)
    lines = []
    with zipfile.ZipFile(
        target, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=5
    ) as z:
        for name, f in sorted(content.items()):
            if (
                not f.is_file()
                or f.is_symlink()
                or not f.resolve().is_relative_to(Path.cwd())
            ):
                raise ValueError(name)
            if any(
                k in name.lower()
                for k in [
                    ".jsonl",
                    ".pcap",
                    "access.json",
                    "baseline-20",
                    "comparison-20",
                    ".env",
                    ".pkl",
                    "local-v07",
                    "__pycache__",
                ]
            ):
                raise ValueError(name)
            data = f.read_bytes()
            if (
                name != "scripts/package08.py"
                and f.suffix
                in (
                    ".py",
                    ".json",
                    ".md",
                    ".txt",
                    ".html",
                    ".tsx",
                    ".ts",
                    ".js",
                    ".css",
                )
                and any(
                    k in data
                    for k in (b"/workspace/scratch/", b"/tmp/bxpkgs", b"../recovery/")
                )
            ):
                raise ValueError("Local reference " + name)
            lines.append(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
            z.writestr(
                base + name,
                data,
                compress_type=(
                    zipfile.ZIP_STORED
                    if f.suffix in (".npz", ".woff2", ".zip")
                    else zipfile.ZIP_DEFLATED
                ),
            )
        z.writestr(base + "SHA256SUMS.txt", "".join(lines))
    with zipfile.ZipFile(target) as z:
        if z.testzip():
            raise ValueError("Archive failed CRC check")
    with target.open("rb") as f:
        print(
            target,
            len(content) + 1,
            "files",
            target.stat().st_size,
            "bytes",
            hashlib.file_digest(f, "sha256").hexdigest(),
        )


if __name__ == "__main__":
    bundle(Path("research-runs/Botnet-X-v0.11.0.zip"))
