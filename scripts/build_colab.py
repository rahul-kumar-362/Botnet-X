"""Build a reviewable, self-contained Colab trainer with the exact release code."""

import hashlib
import json
from pathlib import Path
import sys
from textwrap import dedent

ROOT = Path(__file__).resolve().parents[1]
MODULES = [
    "core/__init__.py",
    "core/model.py",
    "core/schema.py",
    "core/loader.py",
    "core/compat.py",
    "training/__init__.py",
    "training/dataset.py",
    "training/run.py",
    "training/portable.py",
    "core/pipeline.py",
    "core/attribution.py",
    "capture.py",
    "training/pcap.py",
    "training/shadow.py",
]


def build(path):
    sha = hashlib.file_digest(path.open("rb"), "sha256").hexdigest()
    cells = []

    def add(kind, title, source, **metadata):
        cell = {
            "cell_type": kind,
            "id": title,
            "metadata": metadata,
            "source": dedent(source).strip().splitlines(keepends=True),
        }
        if kind == "code":
            cell.update(execution_count=None, outputs=[])
        cells.append(cell)

    def md(title, source):
        add("markdown", title, source)

    def code(title, source, **metadata):
        add("code", title, source, **metadata)

    md(
        "start",
        """
    # Botnet-X 0.6  /  Train three offline models on a T4
    Select **Runtime → Change runtime type → T4 GPU** on a free session, then **Run all**.
    If a T4 is unavailable, use the models in the Windows package. No paid runtime is required.

    When prompted, select only **CIC2017-v06.npz** from the extracted **colab** folder. Leave your live collector running.
    Keep your private baselines, keys, local models and databases on your computer. No Drive mount is used.

    The notebook trains the XGBoost classifiers on GPU. The CPU handles preparation, calibration, out-of-distribution checks and evaluation.
    It verifies CPU reloads before offering a ZIP for local comparison. It cannot activate a model or change your live rules.
    """,
    )
    code(
        "check-t4",
        """
    from pathlib import Path
    from datetime import datetime, timezone
    import hashlib, json, os, shutil, subprocess, sys, tempfile, zipfile
    if not ((3,11) <= sys.version_info[:2] <= (3,13)):
        raise RuntimeError("Choose a Python 3.11–3.13 Colab runtime.")
    try:
        gpu = subprocess.check_output(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], text=True, timeout=15).splitlines()[0].strip()
    except (IndexError, OSError, subprocess.SubprocessError):
        raise RuntimeError("No GPU found. Select a free T4 or use the supplied CPU models.") from None
    if "T4" not in gpu.split():
        raise RuntimeError(f"Found {gpu}. This run requires a T4 GPU.")
    print("GPU detected", gpu)
    root = Path(tempfile.mkdtemp(prefix="botnetx-06-"))
    deps = root / "deps"
    env = {**os.environ, "PYTHONPATH":str(deps), "PYTHONNOUSERSITE":"1",
           "CUDA_VISIBLE_DEVICES":"0", "OMP_NUM_THREADS":"2", "OPENBLAS_NUM_THREADS":"2"}
    def run(*args, **kw):
        return subprocess.run([sys.executable, "-u", *args], cwd=root, env=env, check=True, **kw)
    """,
    )
    md(
        "input-notes",
        """
    ## 1   Load the labelled sample
    Select the supplied numeric file. SHA-256 verification catches a wrong or damaged file. Re-run the upload cell if you selected the wrong one.
    """,
    )
    code(
        "upload",
        """
    from google.colab import files
    expected = "DIGEST"
    with tempfile.TemporaryDirectory() as scratch:
        cwd = os.getcwd()
        try:
            os.chdir(scratch)
            uploaded = files.upload()
        finally:
            os.chdir(cwd)
    if len(uploaded) != 1 or hashlib.sha256(next(iter(uploaded.values()))).hexdigest() != expected:
        raise ValueError("Choose exactly the CIC2017-v06.npz supplied with this notebook.")
    data = root / "CIC2017-v06.npz"
    data.write_bytes(next(iter(uploaded.values())))
    del uploaded
    print("Sample verified", data.stat().st_size, "bytes")
    """.replace("DIGEST", sha),
    )
    md(
        "setup-notes",
        """
    ## 2   Prepare the trainer
    Packages go into the temporary job directory. The full XGBoost wheel supports CUDA. The next cell writes the same Python modules supplied with the Windows package into this directory. They are embedded as text for inspection.
    """,
    )
    code(
        "setup",
        """
    packages = ["xgboost==3.4.1", "numpy==2.3.5", "pandas==2.2.3", "scipy==1.17.0",
                "scikit-learn==1.8.0", "joblib==1.5.3", "dpkt==1.9.8",
                "pydantic==2.13.4", "httpx==0.28.1"]
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check",
                    "--no-cache-dir", "--only-binary=:all:", "--target", str(deps), "--upgrade",
                    *packages], cwd=root, check=True)
    print("Temporary dependencies ready")
    """,
    )
    sources = {k: (ROOT / k).read_text(encoding="utf8") for k in MODULES}
    code(
        "sources",
        "#@title Write the offline modules\nsources = "
        + json.dumps(sources, ensure_ascii=False, indent=2)
        + '\nfor name, text in sources.items():\n    p = root / name\n    p.parent.mkdir(exist_ok=True, parents=True)\n    p.write_text(text, encoding="utf8")\nprint("Ready", len(sources), "modules")',
        cellView="form",
    )
    md(
        "fit-notes",
        """
    ## 3   Fit and evaluate
    Compare 34 original features, 21 shared features, then 23 features including initial TCP windows. All three use the same partitions.
    Each classifier runs 220 boosting rounds. A requested GPU fit that falls back to CPU fails verification.
    The protocol keeps Monday and seven attack families out of fitting and calibration. The known-class test shares source captures with training.
    """,
    )
    code(
        "fit",
        """
    run("-c", "from training.run import hardware; print(hardware('t4'))")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    out = root / ("Botnet-X-T4-" + stamp)
    run("-m", "training.run", "--dataset", str(data), "--device", "t4", "--out", str(out))
    report = json.loads((out / "report.json").read_text())
    if (report["dataset_sha256"] != expected or report["hardware"].get("requested") != "t4"
        or report["hardware"].get("gpu") != gpu or len(report["profiles"]) != 3
        or any(v["train_device"] not in {"cuda", "cuda:0"} for v in report["profiles"].values())):
        raise RuntimeError("GPU or dataset verification failed. Do not use this output.")
    print("Verified all three GPU fits on", gpu)
    """,
    )
    code(
        "metrics",
        """
    print(f"{'Model':15} {'Macro F1':>10} {'Bot recall':>12} {'Bot precision':>15} {'Monday attacks':>16} {'Unseen abstain':>16}")
    def rate(a,b):
        return f"{a/b:.2%}" if b else "n/a"
    for name, result in report["profiles"].items():
        gate = result["gate"]
        bot, mon, unk = (gate[k] for k in ("bot", "monday", "unseen"))
        f1 = result["classifier"]["macro_f1"]
        print(f"{name:15} {f1:10.2%} {rate(bot['correct'],bot['rows']):>12} {rate(bot['correct'],bot['predicted']):>15} {rate(mon['class'],mon['rows']):>16} {rate(unk['unfamiliar'],unk['rows']):>16}")
    for name, result in report["profiles"].items():
        print(name, "held-out families with benign predictions")
        for family, stats in result["gate"]["unseen_by_family"].items():
            print(" ", family, stats["benign"], "of", stats["rows"])
    """,
    )
    md(
        "save-notes",
        """
    ## 4   Download the verified run
    Unzip the downloaded file into its own folder on Windows. Drag your existing installation folder onto **compare-v06.cmd** in the update.
    At the candidate prompt, paste the folder containing the extracted **report.json**. Choose the saved local sample by its exact filename.
    In version 0.6, **Model lab → Offline model comparison → Open report** displays either report. These models stay separate from live monitoring.
    """,
    )
    code(
        "download",
        """
    archive = Path(shutil.make_archive(str(out), "zip", root_dir=out))
    with zipfile.ZipFile(archive) as z:
        if z.testzip() or "report.json" not in z.namelist():
            raise RuntimeError("Archive check failed")
    print(archive.name, archive.stat().st_size, "bytes")
    files.download(str(archive))
    """,
    )
    md(
        "optional-notes",
        """
    ## Optional   Audit a small public PCAP prefix
    Skip this for the main experiment. The training data is already included. If you have an authorized direct HTTPS link for an uncompressed Ethernet PCAP from CIC, set the switch below and run this cell. Use only a public research capture. Keep private captures on your own machine. This step uses the CPU collector for up to 100,000 records, 128 MiB or 5,000 windows, whichever comes first. A short prefix can miss entire classes. Output is an unlabelled comparison. The link stays out of the report. This step does not train on unlabelled packets.
    """,
    )
    code(
        "optional",
        '''
    RUN_PCAP = False #@param {type:"boolean"}
    if RUN_PCAP:
        from getpass import getpass
        import uuid
        audit = root / ("pcap-comparison-" + uuid.uuid4().hex + ".json")
        program = """import json,sys
    from pathlib import Path
    from training.pcap import audit
    result=audit(sys.stdin.readline().strip(),Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result,indent=2,allow_nan=False))
    print(result["capture"])"""
        run("-c", program, str(out), str(audit), input=getpass("Official CIC direct PCAP link: ") + "\\n", text=True)
        files.download(str(audit))
    ''',
    )
    md(
        "limitations",
        """
    ### Reading the results
    Macro F1 measures the raw classifier. Bot precision and recall use decisions after confidence and unfamiliarity checks. An abstention means the model could not decide. Benign predictions on unanswered connections require independent review. A high score on one dataset does not establish live reliability.

    **Source** — Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018. [CIC-IDS-2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html). See the included methodology for sampling and limitations.
    """,
    )
    return dict(
        nbformat=4,
        nbformat_minor=5,
        metadata={
            "kernelspec": dict(
                display_name="Python 3", language="python", name="python3"
            ),
            "accelerator": "GPU",
            "colab": {"gpuType": "T4"},
        },
        cells=cells,
    )


if __name__ == "__main__":
    source = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else ROOT / "research-runs/CIC2017-v06.npz"
    )
    notebook = ROOT / "colab/Botnet-X-T4.ipynb"
    notebook.parent.mkdir(exist_ok=True)
    notebook.write_text(
        json.dumps(build(source), ensure_ascii=False, indent=1) + "\n", encoding="utf8"
    )
    print(notebook)
