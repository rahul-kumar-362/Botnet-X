"""Read-only checks on the original CSVs and the improved CIC-IDS-2017 archive."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd


def sha(p):
    with open(p, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(p, d):
    Path(p).write_text(
        json.dumps(d, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
