"""Drive the real UI with a headless browser: register, run a demo incident, approve remediation, capture screenshots.

python scripts/ui_screenshots.py --base http://localhost:8000 --chrome /usr/bin/google-chrome
"""

import argparse
import asyncio
import secrets

from playwright.async_api import async_playwright


async def main(base: str, chrome: str | None, out: str) -> None:
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=chrome) if chrome else await p.chromium.launch()
        page = await browser.new_page(viewport={"width": 1440, "height": 950})
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        await page.goto(base)
        await page.get_by_text("New here? Create an organisation").click()
        await page.get_by_label("Email").fill(f"demo-{secrets.token_hex(3)}@nexus-demo.io")
        await page.get_by_label("Password").fill("Demo-Password-" + secrets.token_hex(4))
        await page.get_by_label("Organisation").fill("Nexus Demo")
        await page.get_by_role("button", name="Create organisation").click()
        await page.get_by_text("Ops terminal").first.wait_for()
        await page.goto(f"{base}/knowledge")
        await page.get_by_role("button", name="Load sample knowledge").click()
        await page.wait_for_timeout(1500)
        await page.get_by_role("button", name="Search", exact=True).click()
        await page.wait_for_timeout(1500)
        await page.screenshot(path=f"{out}/historical-search.png", full_page=True)
        await page.goto(f"{base}/overview")
        await page.get_by_role("button", name="Start demo incident").click()
        await page.wait_for_url("**/incidents/**")
        await page.wait_for_timeout(2500)
        await page.screenshot(path=f"{out}/investigation-progress.png", full_page=True)
        await page.get_by_role("button", name="Hypotheses").wait_for(timeout=120_000)
        await page.screenshot(path=f"{out}/incident-overview.png", full_page=True)
        for tab, name in (
            ("Hypotheses", "hypotheses"),
            ("Evidence", "evidence-explorer"),
            ("Timeline", "timeline"),
            ("Topology", "topology"),
        ):
            await page.get_by_role("button", name=tab, exact=True).click()
            await page.wait_for_timeout(1200)
            await page.screenshot(path=f"{out}/{name}.png", full_page=True)
        await page.get_by_role("button", name="Remediation", exact=True).click()
        await page.wait_for_timeout(800)
        await page.screenshot(path=f"{out}/remediation-approval.png", full_page=True)
        await page.get_by_role("button", name="Approve").first.click()
        for _ in range(30):
            await page.wait_for_timeout(5000)
            await page.reload()
            await page.get_by_role("button", name="Remediation", exact=True).click()
            if await page.get_by_text("Verification:").count():
                break
        await page.screenshot(path=f"{out}/remediation-verified.png", full_page=True)
        # once the investigation has resumed/finished no action can be decided any more
        if (
            await page.get_by_role("button", name="Approve").count()
            or await page.get_by_role("button", name="Reject").count()
        ):
            raise SystemExit("approve/reject buttons still shown after the investigation resumed")
        await page.get_by_text("Investigation history (1)").wait_for()
        if await page.get_by_test_id("investigation-row").count() != 1:
            raise SystemExit("investigation history list missing")
        await page.goto(f"{base}/")
        await page.get_by_text("Root-cause candidate from investigation").wait_for(timeout=30_000)
        await page.wait_for_timeout(2500)
        await page.screenshot(path=f"{out}/ops-terminal.png")
        await page.keyboard.press("Control+k")
        await page.keyboard.type("demo")
        await page.wait_for_timeout(600)
        await page.screenshot(path=f"{out}/command-palette.png")
        await page.keyboard.press("Escape")
        for path, name in (
            ("/overview", "dashboard"),
            ("/incidents", "incidents"),
            ("/integrations", "integrations"),
            ("/approvals", "approvals"),
        ):
            await page.goto(base + path)
            await page.wait_for_timeout(1200)
            await page.screenshot(path=f"{out}/{name}.png", full_page=True)
        await browser.close()
        if errors:
            raise SystemExit(f"page errors: {errors}")
        print("screenshots written to", out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--chrome")
    ap.add_argument("--out", default="docs/screenshots")
    a = ap.parse_args()
    asyncio.run(main(a.base, a.chrome, a.out))
