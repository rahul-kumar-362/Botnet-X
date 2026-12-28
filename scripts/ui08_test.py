"""Run only against a fresh, disposable service. No network capture."""

import json, os, time, sys
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
sys.path.insert(1, str(root / "tests"))
if os.getenv("BX_DISPOSABLE") != "1":
    raise SystemExit("Use a disposable local instance with BX_DISPOSABLE=1")
from test_live_policy import observation

tokens = json.loads(Path("data/access.json").read_text())
url = "http://127.0.0.1:8765/"
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("BX_CHROME"))
    page = browser.new_page(
        viewport={"width": 1440, "height": 960}, accept_downloads=True
    )
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(12000)

    def click(name):
        page.get_by_role("button", name=name, exact=True).first.click()

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

    def see(s):
        expect(page.locator("body")).to_contain_text(s)

    demo = root / "web/dist-demo/Botnet-X-Demo.html"
    if not demo.exists():
        demo = root / "Preview.html"
    page.goto(demo.as_uri())
    click("Review desk")
    see("Example snapshot")
    expect(page.locator(".group8")).to_have_count(8)
    if os.getenv("BX_UI_SHOTS"):
        page.screenshot(path="/tmp/desk08.png")
    page.locator(".break8 summary").click()
    page.locator("button.row8").filter(has_text="No reply seen").click()
    expect(page.locator(".group8")).to_have_count(3)
    page.get_by_label("Group filter").select_option("UDP")
    expect(page.locator(".group8")).to_have_count(2)
    page.get_by_label("Search connection groups").fill("53")
    expect(page.locator(".group8")).to_have_count(1)
    page.get_by_label("Search connection groups").fill("")
    page.get_by_label("Sort groups").select_option("count")
    page.locator(".group8").last.click()
    fits()
    page.set_viewport_size({"width": 360, "height": 800})
    fits()
    with page.expect_download() as download:
        click("Save totals")
    data = download.value.path().read_text()
    assert (
        json.loads(data)["group_count"] == 8
        and "192.0.2." not in data
        and ".exe" not in data
    )
    click("Open menu")
    click("Model lab")
    click("Cross-dataset")
    click("UDP")
    click("All eligible rows")
    see("0 / 6,414")
    fits()
    page.set_viewport_size({"width": 1440, "height": 960})
    if os.getenv("BX_REFERENCE"):
        f = Path(os.environ["BX_REFERENCE"])
        page.locator(".x07 input").first.set_input_files(f)
        see("Imported diagnostic")
        page.get_by_label("Reference counts").set_input_files(f)
        see("0.00 percentage points")
        payload = dict(json.loads(f.read_text()), model_id="0000000000000000")
        page.get_by_label("Reference counts").set_input_files(
            dict(
                name="bad.json",
                mimeType="application/json",
                buffer=json.dumps(payload).encode(),
            )
        )
        see("Choose a saved sample from the same model report.")
    for i in range(4):
        row = observation(i, state="unanswered").model_dump(mode="json")
        row["ts"] = time.time() - 6 + i
        r = page.request.post(
            url + "api/flows/live",
            headers={"Authorization": "Bearer " + tokens["sensor"]},
            data=row,
        )
        assert r.ok, r.status
    page.goto(url)
    click("Demo mode")
    page.get_by_label("Access key").fill(tokens["analyst"])
    click("Live sensor")
    expect(page.get_by_role("button", name="Live workspace").first).to_be_visible()
    click("Review groups")
    see("Hourly snapshot")
    expect(page.locator(".group8")).to_have_count(1)
    expect(page.locator(".member8")).to_have_count(4)
    page.locator(".member8").first.click()
    see("Flow details")
    expect(page.locator("dialog")).to_contain_text("198.51.100.1")
    if os.getenv("BX_UI_MODEL"):
        click("Expected activity")
        see("Marked expected")
        click("Clear label")
        see("Unreviewed")
        click("Close")
        click("Audit log")
        see("Observation review")
        click("Review desk")
        see("Hourly snapshot")
    else:
        click("Close")
    for i in range(10, 21):
        row = observation(i, dst=f"198.51.100.{i}", state="unanswered").model_dump(
            mode="json"
        )
        row["ts"] = time.time() - 1
        assert page.request.post(
            url + "api/flows/live",
            headers={"Authorization": "Bearer " + tokens["sensor"]},
            data=row,
        ).ok
    click("Refresh snapshot")
    click("View hourly alerts")
    page.locator(".alert10").first.click()
    see("Flow details")
    click("Close")
    click("Hide hourly alerts")
    click("Settings")
    see("MiB free")
    page.locator(".pair").filter(has_text="Presentation mode").get_by_role(
        "button"
    ).click()
    click("Review desk")
    see("Private connection groups are hidden")
    assert "198.51.100." not in page.locator("body").inner_text()
    assert not errors, errors
    browser.close()
    print(
        "PASS v0.8 static demo, filters, mobile, count export, transfer table, live desk, exact flow, privacy and storage"
    )
