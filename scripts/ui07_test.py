"""Browser tests for a disposable local instance. Never use a personal data folder."""

import json, os, sys
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
if os.environ.get("BX_DISPOSABLE") != "1":
    raise SystemExit("Use a fresh disposable test instance with BX_DISPOSABLE=1")
tokens = json.loads(Path("data/access.json").read_text())
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("BX_CHROME"))
    page = browser.new_page(
        viewport={"width": 1366, "height": 900}, accept_downloads=True
    )
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(20000)

    def button(name):
        page.get_by_role("button", name=name, exact=True).first.click()

    def see(text):
        expect(page.locator(".x07")).to_contain_text(text, timeout=55000)

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    demo = root / "web/dist-demo/Botnet-X-Demo.html"
    if not demo.exists():
        demo = root / "Preview.html"
    page.goto(demo.as_uri())
    button("Model lab")
    see("1,000,000")
    if os.getenv("BX_UI_SHOTS"):
        page.locator(".x07").screenshot(path="/tmp/bx07.png")
    button("Unseen families")
    see("Heartbleed")
    button("Stress test")
    see("100,000")
    button("Real only")
    see("No reply seen")
    button("Data coverage")
    see("Calibration")
    see("CTU-13")
    button("My sample")
    see("Compare saved observations")
    page.set_viewport_size({"width": 390, "height": 844})
    for name in (
        "Benchmark",
        "Unseen families",
        "Stress test",
        "Data coverage",
        "My sample",
    ):
        button(name)
        fits()
    field = page.locator(".x07 input").first
    field.set_input_files(
        {
            "name": "invalid.json",
            "mimeType": "application/json",
            "buffer": b'{"format":"bx07-sample"}',
        }
    )
    see("Choose a v0.7")
    field.set_input_files(root / "shadow-v07/report.json")
    see("Imported run")
    button("Reset")
    see("Included run")
    page.set_viewport_size({"width": 1366, "height": 900})
    url = "http://127.0.0.1:8765/"
    page.goto(url)
    button("Demo mode")
    page.get_by_label("Access key").fill(tokens["analyst"])
    button("Live sensor")
    expect(page.get_by_role("button", name="Live workspace").first).to_be_visible(
        timeout=12000
    )
    button("Model lab")
    button("My sample")
    see("0 / 2,000")
    name = "live-baseline-20261226-113456-543210.jsonl"
    from core.schema import FEATURES

    row = {
        "features": {
            **dict.fromkeys(FEATURES, 0),
            "dst_port": 443,
            "duration": 1,
            "fwd_pkts": 1,
            "syn_cnt": 1,
            "pkt_rate": 1,
            "init_win_bwd": -1,
            "init_win_fwd": 64240,
        },
        "proto": "TCP",
        "capture_state": "unanswered",
        "first_flags": 2,
    }
    path = Path("data") / name
    with path.open("x") as f:
        f.write((json.dumps(row) + "\n") * 2000)
    try:
        d = dict.fromkeys(
            "seconds packets packet_queue packet_peak packet_drops flow_queue flow_peak flow_drops unconfirmed delivered early_flushes max_lag_ms".split(),
            0,
        )
        d.update(
            session="9" * 32,
            phase="running",
            diagnostic_file=name,
            diagnostic_error=False,
            diagnostics=2000,
        )
        r = page.request.post(
            url + "api/collector/health",
            headers={"Authorization": "Bearer " + tokens["sensor"]},
            data=d,
        )
        assert r.ok, r.status
        see("2,000 / 2,000")
        button("Compare this session")
        see("Last comparison")
        with page.expect_download() as download:
            button("Save counts")
        data = download.value.path().read_bytes()
        doc = json.loads(data)
        assert doc["profiles"]["guard"]["by_state"]["unanswered"]["benign"] == 0
        assert "features" not in str(doc) and name not in str(doc)
        field.set_input_files(
            {"name": "counts.json", "mimeType": "application/json", "buffer": data}
        )
        see("Imported diagnostic")
        fits()
        assert not errors, errors
        print(
            "PASS standalone, desktop, mobile, malformed report, import, local scoring, counts export and reload"
        )
    finally:
        path.unlink()
        browser.close()
