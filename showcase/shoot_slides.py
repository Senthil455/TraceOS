import asyncio, pathlib
from playwright.async_api import async_playwright

OUT = pathlib.Path(__file__).parent / "shots"
OUT.mkdir(exist_ok=True)
SLIDES = pathlib.Path(__file__).parent / "slides"

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(channel="msedge")
        page = await browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
        for f in SLIDES.glob("*.html"):
            await page.goto(f.resolve().as_uri())
            await page.wait_for_timeout(300)
            out = OUT / f"slide-{f.stem}.png"
            await page.screenshot(path=str(out))
            print("saved", out.name)
        await browser.close()

asyncio.run(main())
