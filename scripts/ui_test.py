"""Run against a disposable local test instance with examples/connections.ndjson imported."""

import os
from pathlib import Path
import json
from playwright.sync_api import sync_playwright, expect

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
    for i in range(9):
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
    assert not errors, errors
    print(
        "PASS: demo review, search, map, nine mobile views, live no-data, replay, roles and persisted audit"
    )
    browser.close()
