"""Run an isolated packet-to-desk smoke test before the Windows adapter is opened.
Start with python -m scripts.check09. No live adapter, keys, model or stored events needed.
"""

from socket import inet_aton


def exercise():
    import dpkt
    import capture
    from core.detector import Flow, Detector
    from core.review_desk import desk
    from core.store import Store

    if capture.flows or capture.pipeline is not None or capture.buffered:
        raise RuntimeError("Run the check in a fresh process.")
    store = Store("sqlite:///:memory:")
    actor = Detector(watch={"198.51.100.8"}, live=True)

    def require(value, step):
        if not value:
            raise RuntimeError("Failed local test at " + step)

    def frame(a, b, transport, reverse=False):
        src, dst = "192.0.2.1", b
        sport, dport = 51000 + a, 443
        if reverse:
            src, dst, sport, dport = dst, src, dport, sport
        if transport == 6:
            seg = dpkt.tcp.TCP(sport=sport, dport=dport, flags=18 if reverse else 2)
        else:
            seg = dpkt.udp.UDP(sport=sport, dport=dport, ulen=11, data=b"abc")
        ip = dpkt.ip.IP(p=transport, src=inet_aton(src), dst=inet_aton(dst), data=seg)
        capture.on_packet(
            1700000000 + a + int(reverse) * 0.1, bytes(dpkt.ethernet.Ethernet(data=ip))
        )

    try:
        for i in range(3):
            frame(i, "198.51.100.1", 6)
        frame(3, "198.51.100.2", 6)
        frame(3, "198.51.100.2", 6, True)
        frame(4, "198.51.100.3", 17)
        frame(5, "198.51.100.8", 17)
        frame(5, "198.51.100.8", 17, True)
        require(len(capture.flows) == 6, "frame parser")
        for i, window in enumerate(capture.flows.values()):
            flow = Flow(
                **capture.summarize(window, "idle"), uid="diagnostic-test-" + str(i)
            )
            result = store.ingest("live", flow, actor)
            require(bool(result["case_id"]) == (i == 5), "watch rule")
            require(
                store.ingest("live", flow, actor)["duplicate"], "duplicate handling"
            )
        snapshot = desk(store.db, 1700000020)
        states = snapshot["states"]
        require(
            snapshot["totals"]["rows"] == 6 and snapshot["totals"]["alerts"] == 1,
            "counts",
        )
        require(
            states["unanswered"]["rows"] == 3 and states["responded"]["rows"] == 1,
            "TCP state",
        )
        require(
            states["datagram"]["one_way"] == 1 and states["datagram"]["reverse"] == 1,
            "UDP direction",
        )
        require(
            {l["name"] for l in snapshot["lanes"]}
            == {"alert", "retries", "one_way", "other"},
            "review priorities",
        )
        capture.flows.clear()
        capture.buffered = 0
        actor = Detector(live=True)
        for i in range(20):
            frame(i + 20, "203.0.113." + str(i + 1), 17)
        for i, window in enumerate(capture.flows.values()):
            flow = Flow(
                **capture.summarize(window, "idle"), uid="v11-udp-check-" + str(i)
            )
            result = store.ingest("live", flow, actor)
            require(bool(result["case_id"]) == (i == 19), "UDP fan-out")
        require(
            desk(store.db, 1700000060)["alert_scope"]["total"] == 2,
            "full-hour findings",
        )
        store.review(flow.uid, "threat", 0, "analyst")
        require(
            desk(store.db, 1700000060)["rule_reviews"]["threat"]["alerts"] == 1,
            "rule review without AI",
        )
    finally:
        capture.flows.clear()
        capture.buffered = 0
        store.db.dispose()
    print(
        "[PASS] Local sensor check (synthetic TCP and UDP spread, watch rule, duplicate handling and rule review)"
    )


if __name__ == "__main__":
    exercise()
