"""End-to-end UI check: every page, every demo scenario, the network analyser, knowledge search, approvals.

    python scripts/ui_check.py --base https://your-deployment.example [--chrome /usr/bin/google-chrome]

Fails (exit 1) on any error banner rendered by the UI, uncaught page error, console error, or API
response >= 400 (other than the expected 401 before sign-in). Prints a per-step report.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import secrets
import sys
import time
from typing import Any

from playwright.async_api import Page, Response, async_playwright

PAGES = [
    "/",
    "/overview",
    "/incidents",
    "/approvals",
    "/network",
    "/knowledge",
    "/integrations",
    "/evaluations",
    "/settings",
]


class Collector:
    def __init__(self) -> None:
        self.problems: list[str] = []
        self.step = "start"
        self.signed_in = False

    def add(self, what: str) -> None:
        self.problems.append(f"[{self.step}] {what}")

    def on_response(self, r: Response) -> None:
        if "/api/" not in r.url or r.status < 400:
            return
        if r.status == 401 and not self.signed_in:
            return
        self.add(f"HTTP {r.status} {r.request.method} {r.url.split('?')[0]}")

    def on_console(self, msg: Any) -> None:
        if msg.type == "error" and "Failed to load resource" not in msg.text:
            self.add(f"console: {msg.text[:200]}")


async def banners(page: Page, col: Collector) -> None:
    for el in await page.locator(".error").all():
        if await el.is_visible():
            col.add(f"error banner: {(await el.inner_text())[:200]}")


async def settle(page: Page, ms: int = 1500) -> None:
    with contextlib.suppress(Exception):  # long-polling pages never go fully idle; the fixed wait covers it
        await page.wait_for_load_state("networkidle", timeout=15_000)
    await page.wait_for_timeout(ms)


async def main(base: str, chrome: str | None, scenarios_limit: int | None) -> int:
    col = Collector()
    t0 = time.monotonic()
    async with async_playwright() as p:
        browser = await (p.chromium.launch(executable_path=chrome) if chrome else p.chromium.launch())
        page = await browser.new_page(viewport={"width": 1440, "height": 950})
        page.on("pageerror", lambda e: col.add(f"pageerror: {e}"))
        page.on("console", col.on_console)
        page.on("response", col.on_response)

        col.step = "register"
        await page.goto(base)
        await page.get_by_text("New here? Create an organisation").click()
        await page.get_by_label("Email").fill(f"uicheck-{secrets.token_hex(4)}@nexus-demo.io")
        await page.get_by_label("Password").fill("Ui-Check-" + secrets.token_hex(6))
        await page.get_by_label("Organisation").fill("UI check")
        await page.get_by_role("button", name="Create organisation").click()
        await page.get_by_text("Ops terminal").first.wait_for()
        col.signed_in = True

        for path in PAGES:
            col.step = f"page {path} (empty tenant)"
            await page.goto(base + path)
            await settle(page)
            await banners(page, col)

        col.step = "knowledge"
        await page.goto(f"{base}/knowledge")
        await page.get_by_role("button", name="Load sample knowledge").click()
        await settle(page)
        await page.get_by_role("button", name="Search", exact=True).click()
        await settle(page)
        await banners(page, col)

        col.step = "scenario list"
        await page.goto(f"{base}/overview")
        await settle(page, 500)
        demo_select = page.locator("select", has=page.locator("option", has_text="service_crash"))
        options = await demo_select.locator("option").all_inner_texts()
        if scenarios_limit:
            options = options[:scenarios_limit]
        print(f"scenarios: {options}")
        for sc in options:
            col.step = f"demo {sc}"
            started = time.monotonic()
            await page.goto(f"{base}/overview")
            await settle(page, 300)
            await demo_select.select_option(sc)
            await page.get_by_role("button", name="Start demo incident").click()
            await page.wait_for_url("**/incidents/**", timeout=150_000)
            try:
                await page.get_by_role("button", name="Hypotheses").wait_for(timeout=150_000)
            except Exception:
                col.add("report tabs never appeared")
            for tab in ("Hypotheses", "Evidence", "Timeline", "Topology", "Remediation"):
                btn = page.get_by_role("button", name=tab, exact=True)
                if await btn.count():
                    await btn.click()
                    await page.wait_for_timeout(500)
                    await banners(page, col)
            print(f"  {sc}: {time.monotonic() - started:.1f}s")

        col.step = "approve remediation"
        await page.get_by_role("button", name="Remediation", exact=True).click()
        approve = page.get_by_role("button", name="Approve")
        if await approve.count():
            await approve.first.click()
            for _ in range(24):
                await page.wait_for_timeout(5000)
                await page.reload()
                await page.get_by_role("button", name="Remediation", exact=True).click()
                if await page.get_by_text("Verification:").count():
                    break
            else:
                col.add("verification never shown after approval")
        await banners(page, col)

        col.step = "network analyser"
        await page.goto(f"{base}/network")
        await settle(page, 500)
        win = page.locator("select", has=page.locator("option", has_text="last 1h"))
        if await win.count():
            await win.select_option(label="last 1h")
        await page.get_by_role("button", name="Analyse").click()
        await settle(page, 2500)
        await banners(page, col)

        for path in PAGES:
            col.step = f"page {path} (with data)"
            await page.goto(base + path)
            await settle(page)
            await banners(page, col)

        col.step = "command palette"
        await page.goto(base + "/")
        await settle(page, 500)
        await page.keyboard.press("Control+k")
        await page.keyboard.type("payment")
        await page.wait_for_timeout(500)
        await page.keyboard.press("Escape")
        await browser.close()

    print(f"\nchecked {len(PAGES)} pages x2, {len(options)} scenarios in {time.monotonic() - t0:.0f}s")
    if col.problems:
        print(f"{len(col.problems)} problem(s):")
        for prob in col.problems:
            print("  -", prob)
        return 1
    print("UI check passed: no error banners, page errors, console errors or failed API calls")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--chrome")
    ap.add_argument("--scenarios", type=int, help="only the first N demo scenarios")
    a = ap.parse_args()
    sys.exit(asyncio.run(main(a.base.rstrip("/"), a.chrome, a.scenarios)))
