"""Run against a disposable local test instance with examples/connections.ndjson imported."""

import json
import os
import sys
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.schema import FEATURES  # noqa: E402
if os.environ.get("BX_DISPOSABLE") != "1":
    raise SystemExit("Use a disposable local instance with BX_DISPOSABLE=1")

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("BX_CHROME"))
    page = browser.new_page(viewport={"width": 1366, "height": 900})
    page.set_default_timeout(4500)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "console", lambda m: errors.append(m.text[:120]) if m.type == "error" else None
    )

    def button(name):
        page.get_by_role("button", name=name, exact=True).first.click()

    def contains(s):
        expect(page.locator("body")).to_contain_text(s)

    page.goto("http://127.0.0.1:8765/", wait_until="networkidle")
    contains("Network overview")
    button("Periodic connections")
    button("Investigate")
    page.get_by_label("Note", exact=True).fill("Review scheduled jobs")
    button("Save note")
    contains("Review scheduled jobs")
    button("Propose quarantine")
    button("Approve simulation")
    contains("Quarantine simulation · Simulated")
    button("Withdraw")
    button("Resolve")
    button("Close")
    button("View all")
    page.get_by_label("Severity", exact=True).select_option("Critical")
    expect(page.locator("tbody tr")).to_have_count(1)
    page.keyboard.press("Control+k")
    page.get_by_placeholder("Incident, device or page…").fill("Network map")
    page.locator("dialog button.item").first.click()
    contains("Related flows")
    button("Switch theme")
    page.set_viewport_size({"width": 390, "height": 844})
    for i in range(10):
        button("Open menu")
        page.locator("nav button").nth(i).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), i
    button("Demo mode")
    tokens = json.loads(Path("data/access.json").read_text())
    page.get_by_label("Access key").fill(tokens["viewer"])
    button("Live sensor")
    contains("Coverage unknown")
    button("No signal")
    button("Replay")
    contains("Coordinated periodic traffic")
    button("Coordinated periodic traffic")
    contains("Read-only access")
    button("Close")
    button("Replay")
    page.get_by_label("Access key").fill(tokens["analyst"])
    page.locator("dialog").get_by_text("Replay", exact=True).click()
    expect(page.locator("dialog")).to_have_count(0)
    button("Coordinated periodic traffic")
    page.get_by_label("Note", exact=True).fill("Replay triage")
    button("Save note")
    contains("Replay triage")
    button("Close")
    button("Open menu")
    button("Audit log")
    contains("Replay triage")
    # Only the disposable test console receives these synthetic heartbeats.
    health = dict.fromkeys(
        (
            "seconds packets packet_queue packet_peak packet_drops flow_queue flow_peak "
            "flow_drops unconfirmed delivered early_flushes max_lag_ms"
        ).split(),
        0,
    )
    health.update(
        session="a" * 32,
        phase="running",
        diagnostics=1,
        diagnostic_file="live-baseline-20261222-172000-123456.jsonl",
        diagnostic_error=False,
        packet_drops=1,
    )

    def heartbeat(phase):
        response = page.request.post(
            "http://127.0.0.1:8765/api/collector/health",
            headers={"Authorization": "Bearer " + tokens["sensor"]},
            data=dict(health, phase=phase),
        )
        assert response.ok, response.status

    heartbeat("running")
    features = dict.fromkeys(FEATURES, 0)
    features.update(dst_port=443, duration=1, fwd_pkts=1, syn_cnt=1)
    for i in (0, 5, 31, 36, 65, 70):
        response = page.request.post(
            "http://127.0.0.1:8765/api/flows/live",
            headers={"Authorization": "Bearer " + tokens["sensor"]},
            data=dict(
                uid=f"synthetic-{i}",
                ts=time.time() - 85 + i,
                src="192.0.2.1",
                dst="198.51.100.4",
                proto="TCP",
                features=features,
                first_flags=2,
                collector="scapy",
                capture_state="unanswered",
                identity=dict(
                    address="192.0.2.1",
                    platform="Windows",
                    lookup="matched",
                    app="sample.exe",
                ),
            ),
        )
        assert response.ok, response.status
    button("Replay")
    button("Live sensor")
    contains("Capture gaps")
    page.locator(".sessionHealth summary").click()
    contains("Packet queue drops")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    contains("live-baseline-20261222-172000-123456.jsonl")
    page.locator(".patternLink").click()
    contains("Connection patterns")
    page.locator(".rhythms summary").first.click()
    contains("3 groups of attempts")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if os.getenv("BX_UI_MODEL"):
        button("Open menu")
        button("Model lab")
        contains("Sample standard deviation test")
        contains("Still unfamiliar")
        if os.getenv("BX_UI_SHOTS"):
            page.set_viewport_size({"width": 1366, "height": 900})
            page.locator(".bxExplain").first.scroll_into_view_if_needed()
            page.screenshot(path="/tmp/bx-lab.png")
            page.set_viewport_size({"width": 390, "height": 844})
        with page.expect_download() as download:
            button("Export counts")
        body = download.value.path().read_text()
        counts = json.loads(body)
        assert counts["pattern_counts_30min"]["retry"] == 1
        assert counts["spread_experiment"]["tcp_windows"] == 6
        assert counts["capture_states"][0]["paired"] == 6
        assert not any(
            item in body
            for item in ("192.0.", "sample.exe", "live-baseline-", "198.51.")
        )
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    button("Open menu")
    button("Settings")
    contains("0.10.0")
    page.locator(".pair").filter(has_text="Presentation mode").get_by_role(
        "button"
    ).click()
    button("Open menu")
    button("Traffic")
    contains("App hidden")
    assert not any(
        term in page.locator("body").inner_text()
        for term in ("192.0.2.1", "198.51.100.4", "sample.exe")
    )
    button("Open menu")
    button("Overview")
    page.locator(".sessionHealth summary").click()
    assert "live-baseline-" not in page.locator("body").inner_text()
    # Synthetic metadata only. No connection to the example destination.
    response = page.request.post(
        "http://127.0.0.1:8765/api/flows/live",
        headers={"Authorization": "Bearer " + tokens["sensor"]},
        data=dict(
            uid="synthetic-scope",
            src="192.0.2.1",
            dst="8.8.8.8",
            proto="TCP",
            ts=time.time(),
            features=dict(features, syn_cnt=301, pkt_rate=301, fwd_pkts=301),
            collector="scapy",
            first_flags=2,
            capture_state="unanswered",
            identity=dict(
                address="192.0.2.1",
                gateway="192.0.2.254",
                platform="Windows",
                lookup="off",
            ),
        ),
    )
    assert response.ok
    expect(page.locator("button.case").filter(has_text="High SYN rate")).to_be_visible(
        timeout=12500
    )
    button("High SYN rate")
    contains("Impact preview")
    contains("Leave presentation mode")
    assert "8.8.8.8" not in page.locator("dialog").inner_text()
    expect(page.get_by_role("button", name="Propose quarantine")).to_be_disabled()
    button("Close")
    button("Open menu")
    button("Settings")
    page.locator(".pair").filter(has_text="Presentation mode").get_by_role(
        "button"
    ).click()
    button("Open menu")
    button("Overview")
    button("High SYN rate")
    contains("1 of 7 sampled flows")
    button("Propose quarantine")
    contains("Expires at")
    if os.getenv("BX_UI_SHOTS"):
        page.locator(".bxExplain").last.scroll_into_view_if_needed()
        page.screenshot(path="/tmp/bx-preview.png")
    button("Withdraw")
    contains("Quarantine simulation · None")
    button("Close")
    heartbeat("stopped")
    expect(page.locator("body")).to_contain_text("Collection stopped.", timeout=12500)
    assert not errors, errors
    print(
        "PASS: demo review, search, map, ten mobile views, live no-data, replay, roles, persisted audit, collector state, pattern review and privacy masking"
    )
    browser.close()
