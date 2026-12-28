"""Check the packaged, self-contained demo in Chromium. No connection to a live sensor."""

import os, json
from pathlib import Path
from playwright.sync_api import expect, sync_playwright


def test():
    root = Path(__file__).resolve().parents[1]
    preview = root / "web/dist-demo/Botnet-X-Demo.html"
    if not preview.exists():
        preview = root / "Preview.html"
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.getenv("BX_CHROME"))
        page = b.new_page(viewport=dict(width=1390, height=900), accept_downloads=True)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "request",
            lambda r: (
                errors.append("network")
                if r.url.startswith(("http:", "https:"))
                else None
            ),
        )
        page.set_default_timeout(6500)

        def click(s):
            page.get_by_role("button", name=s, exact=True).first.click()

        def fits():
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")

        def see(s):
            expect(page.locator("body")).to_contain_text(s)

        page.goto(preview.as_uri())
        click("Review desk")
        see("8 connection groups · 7 review items")
        page.locator(".lanes9 button").filter(
            has_text="Repeated unanswered TCP"
        ).click()
        expect(page.locator(".group8")).to_have_count(2)
        see("2 destinations")
        page.locator(".bundles9 button").first.click()
        see("30 flows")
        see("Previous 5 min")
        click("View rule alerts (3)")
        expect(page.locator(".group8")).to_have_count(1)
        page.locator(".lanes9 button").filter(
            has_text="Repeated unanswered TCP"
        ).click()
        if os.getenv("BX_UI_SHOTS"):
            page.locator(".triage9").screenshot(path="/tmp/patterns09.png")
        click("Show all groups")
        expect(page.locator(".group8")).to_have_count(8)
        page.locator(".lanes9 button").filter(has_text="One-way UDP").click()
        expect(page.locator(".group8")).to_have_count(1)
        with page.expect_download() as download:
            click("Save pattern counts")
        raw = download.value.path().read_text()
        counts = json.loads(raw)
        assert counts["format"] == "bx09-pattern-counts" and counts["source"] == "demo"
        assert sum(l["rows"] for l in counts["lanes"]) == counts["rows"]
        assert counts["items"] == 7 and ".exe" not in raw and "198.51." not in raw
        page.set_viewport_size(dict(width=360, height=830))
        fits()
        click("Open menu")
        click("Model lab")
        click("Protocol study")
        see("8 / 4,513")
        see("Native detection validation")
        see("43,610 / 47,859")
        native = page.get_by_label("Native validation counts")
        native.set_input_files(
            dict(name="invalid.json", mimeType="application/json", buffer=b"{}")
        )
        see("Choose a valid capture-v3 native validation JSON file.")
        native.set_input_files(
            dict(
                name="native.json",
                mimeType="application/json",
                buffer=json.dumps(
                    dict(
                        format="bx11-native-v1",
                        policy="capture-v3",
                        totals=dict(
                            expected=dict(observations=10, alerts=0),
                            threat=dict(observations=20, alerts=1),
                            unknown={},
                        ),
                    )
                ).encode(),
            )
        )
        see("1 / 20")
        fits()
        page.get_by_text("v0.10 UDP direction study", exact=False).click()
        see("11,324 / 14,465")
        fits()
        fits()
        click("TCP")
        see("v0.9 TCP")
        click("All eligible rows")
        fits()
        page.set_viewport_size(dict(width=1390, height=900))
        if os.getenv("BX_UI_SHOTS"):
            page.locator(".x07").screenshot(path="/tmp/protocol09.png")
        if os.getenv("BX_SAMPLE") and os.getenv("BX_REFERENCE"):
            f = Path(os.environ["BX_SAMPLE"])
            doc = json.loads(f.read_text())
            upload = page.locator(
                '.x07 input:not([aria-label="Native validation counts"])'
            ).first
            upload.set_input_files(f)
            see("Which flows were unfamiliar?")

            def other(d):
                t = d["profiles"]["guard"]["total"]
                u = d["profiles"]["guard"]["by_state"].get(
                    "unanswered", dict(rows=0, unfamiliar=0)
                )
                return "{:,} / {:,}".format(
                    t["unfamiliar"] - u["unfamiliar"], t["rows"] - u["rows"]
                )

            see(other(doc))
            earlier = Path(os.environ["BX_REFERENCE"])
            page.get_by_label("Reference counts").set_input_files(earlier)
            see("Reference " + other(json.loads(earlier.read_text())))
            see("Selected " + other(doc))
            click("With synthetic data")
            click("Real only")
            click("With review guard")
            page.set_viewport_size(dict(width=360, height=830))
            fits()
            doc["profiles"]["guard"]["total"]["benign"] += 1
            upload.set_input_files(
                dict(
                    name="invalid.json",
                    mimeType="application/json",
                    buffer=json.dumps(doc).encode(),
                )
            )
            see("An incompatible or incomplete file")
        assert not errors, errors
        b.close()
        print(
            "PASS bundled demo, retry sets, drill-down, UDP, count privacy, protocol study, widths and network isolation"
        )


if __name__ == "__main__":
    test()
