"""Create the offline Review desk example and package public study counts."""

from pathlib import Path
import json
from core.review_desk import group
from core.live import CAPTURE_POLICY


def demo():
    now = 1800000000
    rows, prior = [], []
    for index, (app, port, state, n, status, alert, prev) in enumerate(
        [
            ("sync.exe", 443, "unanswered", 18, "unfamiliar", False, 30),
            (None, 443, "datagram", 47, "unfamiliar", False, 0),
            ("browser.exe", 443, "responded", 51, "benign", False, 79),
            ("backup.exe", 8443, "partial", 6, "class", False, 0),
            ("sync.exe", 443, "unanswered", 12, "unfamiliar", False, 0),
            (None, 53, "datagram", 42, "benign", False, 10),
            ("service.exe", 443, "unanswered", 3, "unfamiliar", True, 0),
            ("client.exe", 80, "partial", 8, "unfamiliar", False, 4),
        ]
    ):
        for j in range(n):
            t = now - 20 - index * 8 - (j * 57)
            row = dict(
                ts=t,
                src="192.0.2.2",
                dst=f"198.51.100.{10 + index}",
                port=port,
                bytes=0 if state == "unanswered" else j * 155,
                identity=dict(
                    address="192.0.2.2",
                    lookup="matched" if app else "datagram",
                    app=app,
                ),
                alert=alert,
                proto="UDP" if state == "datagram" else "TCP",
                capture_state=state,
                collector="scapy",
                policy=CAPTURE_POLICY,
                model="example",
                model_mode="shadow",
                shadow_status="unknown_suspect" if status == "unfamiliar" else "known",
                prediction_set=["BENIGN" if status == "benign" else "Bot"],
                capture_gap=index == 7,
                reverse_packets=int(
                    state in ("responded", "datagram") and j % 4 != 0 and index != 1
                ),
            )
            rows.append((len(rows) + 1, row, None))
        prior.extend([row] * prev)
    return group(rows, prior, now)


if __name__ == "__main__":
    transfer = json.loads(Path("lab08/transfer.json").read_text())
    Path("web/src/release08.ts").write_text(
        "export const study = "
        + json.dumps(transfer, separators=(",", ":"))
        + ";\nexport const deskDemo:unknown = "
        + json.dumps(demo(), separators=(",", ":"))
        + ";\n"
    )

    protocol = json.loads(Path("lab09/results.json").read_text())
    Path("web/src/release09.ts").write_text(
        "export const report = " + json.dumps(protocol, separators=(",", ":")) + ";\n"
    )
    with Path("web/src/release09.ts").open("a") as out:
        out.write(
            "export const direction = "
            + json.dumps(
                json.loads(Path("lab10/results.json").read_text()),
                separators=(",", ":"),
            )
            + ";\n"
        )

    Path("web/src/release11.ts").write_text(
        "export const behaviour = "
        + json.dumps(
            json.loads(Path("lab11/results.json").read_text()), separators=(",", ":")
        )
        + ";\n"
    )
