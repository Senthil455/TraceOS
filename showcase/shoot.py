import asyncio, pathlib
from playwright.async_api import async_playwright

PAGES = ["overview", "events", "inv", "files", "svc", "sec", "reports", "settings"]
OUT = pathlib.Path(__file__).parent / "shots"
OUT.mkdir(exist_ok=True)
URL = (pathlib.Path(__file__).parent / "traceos-showcase.html").resolve().as_uri()

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="msedge")
        page = await browser.new_page(viewport={"width": 1600, "height": 1000}, device_scale_factor=2)
        for name in PAGES:
            await page.goto(f"{URL}?page={name}")
            await page.wait_for_timeout(350)
            await page.screenshot(path=str(OUT / f"traceos-{name}.png"))
            print("saved", name)
        await browser.close()

asyncio.run(main())
