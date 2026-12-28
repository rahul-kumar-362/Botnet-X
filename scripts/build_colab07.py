"""Create the public data kit and its hash-pinned Colab notebook from the project root."""

from pathlib import Path
import json, zipfile, hashlib, ast

kit = Path("colab/Botnet-X-v07-Data.zip")
files = ["assets07/" + k + ".npz" for k in ("real", "synthetic", "stress")]
for folder, names in [
    (
        "lab07",
        "__init__ audit prepare fit generate benchmark compare summary probes check",
    ),
    ("core", "__init__ model compat schema loader"),
    ("training", "__init__ dataset portable run"),
]:
    files.extend(folder + "/" + k + ".py" for k in names.split())
validation = json.loads(Path("assets07/validation.json").read_text())
with zipfile.ZipFile(kit, "w") as z:
    for k in files:
        b = Path(k).read_bytes()
        if (
            k.endswith(".npz")
            and hashlib.sha256(b).hexdigest() != validation["sha256"][Path(k).name]
        ):
            raise ValueError("Data changed")
        z.writestr(
            k,
            b,
            compress_type=(
                zipfile.ZIP_STORED if k.endswith(".npz") else zipfile.ZIP_DEFLATED
            ),
        )
digest = hashlib.sha256(kit.read_bytes()).hexdigest()
Path("lab07/kit.json").write_text(
    json.dumps({"sha256": digest, "files": files}, indent=2)
)
cells = []


def add(s, kind="code"):
    cell = dict(cell_type=kind, metadata={}, source=s.splitlines(keepends=True))
    if kind == "code":
        ast.parse(s)
        cell.update(outputs=[], execution_count=None)
    cells.append(cell)


add(
    """# Botnet-X 0.7 · Train two XGBoost models and an Extra Trees reference

This optional experiment uses a temporary folder. Select **Runtime → Change runtime type → T4 GPU** if available and **Run all**. Select only the included **Botnet-X-v07-Data.zip** when prompted. No Drive connection is required. Keep monitoring files private.

XGBoost uses a T4 when detected. Other operations use the CPU. The included CPU models work without a new training run. Nothing here activates a model.""",
    "markdown",
)
add("""from pathlib import Path
from google.colab import files
from io import BytesIO
import os,sys,shutil,hashlib,tempfile,zipfile,subprocess,json
root=Path(tempfile.mkdtemp(prefix='bx07-'))
os.chdir(root)
print("Choose Botnet-X-v07-Data.zip")
uploaded=files.upload()
if len(uploaded)!=1:raise ValueError("Choose one training kit.")
blob=next(iter(uploaded.values()))
if hashlib.sha256(blob).hexdigest()!='DIGEST':raise ValueError("Kit mismatch. Use the ZIP that came with this notebook.")
with zipfile.ZipFile(BytesIO(blob)) as z:
    if sorted(z.namelist())!=sorted(MEMBERS):raise ValueError("Unexpected contents")
    z.extractall(root)
del blob,uploaded
""".replace("DIGEST", digest).replace("MEMBERS", repr(files)))
add("""gpu=''
if shutil.which('nvidia-smi'):
    gpu=subprocess.run(['nvidia-smi','--query-gpu=name','--format=csv,noheader'],capture_output=True,text=True).stdout
device='t4' if 'T4' in gpu.partition(chr(10))[0].split() else 'cpu'
print("Training device",device)
deps=['numpy==2.3.5','scikit-learn==1.8.0','scipy==1.17.0','pandas==2.2.3','joblib==1.5.3','threadpoolctl==3.6.0',('xgboost' if device=='t4' else 'xgboost-cpu')+'==3.4.1']
subprocess.run([sys.executable,'-m','pip','install','--quiet','--target',str(root/'packages'),*deps],check=True)
env=dict(os.environ,PYTHONPATH=str(root/'packages'),OMP_NUM_THREADS='2',OPENBLAS_NUM_THREADS='1',MKL_NUM_THREADS='1')
def run(*args):
    subprocess.run([sys.executable,'-u','-m',*args],env=env,cwd=root,check=True)
run('lab07.fit','--data','assets07','--out','results','--device',device)
run('lab07.check','--data','assets07','--models','results')
""")
add("""report=json.loads((root/'results/report.json').read_text())
for name,model in report['results'].items():
    print(name,model['device'],'Macro F1',round(model['classifier']['macro_f1'],5),'Bot recall',round(model['gate']['bot']['recall'],5))
print("Held-out families with review guard",report['guard']['unseen'])
archive=shutil.make_archive(str(root/'Botnet-X-v07-results'),'zip',root/'results')
files.download(archive)""")
add(
    """Extract results into a new folder. Open **report.json** in **Model lab → Open v0.7 report** or paste its parent folder at **Candidate folder** when running **compare-v07.cmd**. Compare independent labelled captures before considering any changes to live detection.""",
    "markdown",
)
Path("colab/Botnet-X-v07-T4.ipynb").write_text(
    json.dumps(
        dict(
            nbformat=4,
            nbformat_minor=4,
            metadata=dict(
                accelerator="GPU",
                colab={"gpuType": "T4"},
                kernelspec={"name": "python3", "display_name": "Python 3"},
            ),
            cells=cells,
        ),
        indent=1,
    )
)
