"""Optional provenance check. Re-download only published summary files, to a new location."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import tempfile


def get(entry, dest):
    u = entry["url"]
    url = urlparse(u)
    if (
        url.scheme != "https"
        or url.hostname
        not in [
            "huggingface.co",
            "mcfp.felk.cvut.cz",
            "intrusion-detection.distrinet-research.be",
        ]
        or not url.path.endswith(
            (".csv", ".binetflow", "/conn.log.labeled", "/CICIDS2017_improved.zip")
        )
    ):
        raise ValueError("Unrecognized source")
    n = entry["bytes"]
    path = dest / entry["name"]
    if not path.resolve().is_relative_to(dest.resolve()) or not 0 < n < 380000000:
        raise ValueError("Invalid manifest")
    if path.exists():
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() == entry["sha256"]:
                return
        raise ValueError("Existing file differs. Keep it and use a new directory.")
    # Request bounded ranges and resume interrupted transfers inside a private temporary file.
    h = hashlib.sha256()
    with tempfile.TemporaryFile() as buf:
        stalls = 0
        while buf.tell() < n:
            start = buf.tell()
            end = min(n - 1, start + 2097151)
            q = Request(u, headers={"Range": f"bytes={start}-{end}"})
            try:
                with urlopen(q, timeout=120) as stream:
                    if urlparse(stream.url).scheme != "https":
                        raise ValueError("HTTPS required")
                    if stream.status == 206 and stream.headers.get(
                        "Content-Range", ""
                    ).startswith(f"bytes {start}-"):
                        stop = end + 1
                    elif stream.status == 200 and start == 0:
                        stop = n
                    else:
                        raise ValueError(
                            "Source does not support resuming. Obtain the file from its publisher."
                        )
                    while buf.tell() < stop:
                        b = stream.read(min(65536, stop - buf.tell()))
                        if not b:
                            break
                        buf.write(b)
                        h.update(b)
            except OSError:
                pass
            if start == buf.tell():
                stalls += 1
                if stalls > 3:
                    raise ValueError(
                        "Source unavailable. Check the URL in the source notes."
                    )
            else:
                stalls = 0
        if h.hexdigest() != entry["sha256"]:
            raise ValueError("Unexpected bytes. Check the source version.")
        buf.seek(0)
        with path.open("xb") as f:
            while b := buf.read(262144):
                f.write(b)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("output", type=Path)
    p.add_argument("--include-external", action="store_true")
    a = p.parse_args()
    root = Path(__file__).resolve().parent
    a.output.mkdir(exist_ok=True, parents=True)
    d = json.loads((root / "archive.json").read_text())
    items = [
        dict(url=d["source"], name="improved.zip", bytes=343549013, sha256=d["sha256"])
    ]
    if a.include_external:
        items.extend(json.loads((root / "flow_sources.json").read_text()))
    for entry in items:
        print(entry["name"], flush=True)
        get(entry, a.output)
