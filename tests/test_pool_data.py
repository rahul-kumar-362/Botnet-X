"""Reproducibility checks for the common measurement crosswalk."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import pandas as pd

from training import dataset, portable
from training import pool_data as pool


class PoolDataTest(TestCase):
    def test_missing_inputs_named_and_final_source_excluded(self):
        names = {x["name"] for x in pool.manifest()}
        self.assertEqual(len(names), 37)
        self.assertNotIn("cic23.csv", names)
        self.assertNotIn(pool.RESERVED, pool.SOURCES)
        self.assertNotIn("flows4", dataset.PROFILES)
        self.assertEqual(portable.PROFILES["flows4"], pool.FIELDS)
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with self.assertRaisesRegex(
                FileNotFoundError, "improved.zip.*ctu-01.txt.*ton.csv"
            ):
                pool.acquire(
                    folder / "out", archive=folder / "improved.zip", sources=folder
                )

    def test_zeek_missing_duration_and_loss_are_excluded(self):
        head = "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents label detailed-label"
        rows = [head]
        for duration, missed, label in [
            ("-", "0", "Benign -"),
            (".3", "1", "Malicious DDoS"),
            (".2", "0", "Malicious C&C"),
            (".4", "0", "Malicious DDoS"),
            (".6", "0", "Benign -"),
        ]:
            rows.append(
                f"1 u local 12 peer 443 tcp - {duration} 0 0 S - - {missed} S 1 44 0 0 - {label}"
            )
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "iot-1-1.txt"
            path.write_text("\n".join(rows), encoding="utf8")
            source, counts, x = pool.read_external(path)
        self.assertEqual(source, "IoT-23")
        self.assertEqual(sum(counts.values()), 5)
        self.assertEqual(x.seconds.tolist(), [0.4, 0.6])
        self.assertEqual(x.y.tolist(), [2, 0])
        self.assertEqual(x.packets.tolist(), [1, 1])

    def test_only_explicit_ctu_originators(self):
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "ctu-01.txt"
            p.write_text(
                "Dur,Proto,Dport,TotPkts,Label,Dir\n"
                + "\n".join(
                    f"1,tcp,443,3,flow={tag},{direction}"
                    for tag, direction in [
                        ("To-Normal", "->"),
                        ("From-Botnet", "<?>"),
                        ("Background", "->"),
                        ("From-Normal", "<->"),
                        ("From-Botnet", "->"),
                    ]
                ),
                encoding="utf8",
            )
            _, _, x = pool.read_external(p)
        self.assertEqual(x.y.tolist(), [0, 1])

    def test_overlap_removes_earlier_rows_without_moving_them(self):
        x = pd.DataFrame(
            [[6, 80, 2.0, 3, 0, pool.BASE, i] for i in range(4)]
            + [[17, 53, 0.15, 2, 0, "IoT-23", -1], [17, 53, 0.15, 2, 0, "ToN-IoT", -1]],
            columns=pool.FIELDS + ["y", "source", "part"],
        )
        real, excluded = pool.assign(x)
        self.assertEqual(list(real.index), [3, 4, 5])
        self.assertEqual(excluded[pool.BASE]["BENIGN"], 3)
        self.assertEqual(real.loc[4, "part"], real.loc[5, "part"])
        x.loc[3, "part"] = 0
        x.loc[3, "y"] = len(pool.KNOWN)
        with self.assertRaisesRegex(ValueError, "leaked"):
            pool.assign(x)

    def test_reject_nonfit_parent_collision_and_changed_class(self):
        real = pd.DataFrame(
            [
                [6, 80, 2.0, 3, 0, pool.BASE, 0, 11],
                [6, 80, 4.0, 3, 0, pool.BASE, 3, 22],
            ],
            columns=pool.FIELDS + ["y", "source", "part", "key"],
        )
        real["key"] = pool.ids(real)
        variant = real.iloc[:1].copy().assign(parent=0, seconds=2.1)
        variant["key"] = pool.ids(variant)
        pool.verify_parents(real, variant)
        for bad in (
            variant.assign(parent=1),
            variant.assign(parent=-1),
            variant.assign(key=22),
            real.iloc[:1].assign(parent=0),
            variant.assign(y=1),
            variant.assign(port=53),
            pd.concat([variant, variant]),
        ):
            with self.assertRaises(ValueError):
                pool.verify_parents(real, bad)
