import asyncio, json
from playwright.async_api import async_playwright

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        ctx = await browser.new_context(viewport={"width": 1280, "height": 800})
        page = await ctx.new_page()
        popups = []
        ctx.on("page", lambda pg: popups.append(pg))
        await page.goto("http://localhost:8080/?page_id=17", wait_until="domcontentloaded", timeout=60000)
        await page.wait_for_timeout(9000)

        search = await page.query_selector("#cgSearchInput1")
        await search.click()
        await search.type("javascript", delay=80)
        await page.wait_for_timeout(8000)

        figures = await page.query_selector_all("figure")
        print("FIGURES (3 payload entries expected):", len(figures))

        # Dump every figcaption + any links
        caps = await page.query_selector_all(".cg_gallery_info_title")
        for i, c in enumerate(caps):
            html = await c.evaluate("el => el.outerHTML")
            print(f"CAPTION[{i}]:", html[:400].replace("\n", " "))
            print()

        links = await page.query_selector_all("a.cg_gallery_info_href")
        print("INFO_LINKS:", len(links))
        for l in links:
            print("  href:", repr(await l.get_attribute("href")))

        # Click each link and record canary values
        for idx, l in enumerate(await page.query_selector_all("a.cg_gallery_info_href")):
            href = await l.get_attribute("href")
            print(f"CLICKING link[{idx}] href={href!r}")
            try:
                await l.click(timeout=6000)
            except Exception as e:
                print("  CLICK_ERR:", str(e)[:120])
            await page.wait_for_timeout(2500)
            print("  canary __cgxss:", await page.evaluate("() => window.__cgxss || null"))
            # reset canary for next iteration
            await page.evaluate("() => { window.__cgxss = null; }")
        await browser.close()

asyncio.run(main())
