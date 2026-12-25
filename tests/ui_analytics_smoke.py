"""Optional graphical browser test (requires Playwright and working Chromium).
Exercises actual UI interactions on a temporary inert project, not native OS dialogs.
"""
from pathlib import Path
import sys
import tempfile
import os
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from souie.desktop import DesktopAPI
from souie.transport import DesktopServer
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp)
    root=base/"project";root.mkdir()
    source=root/"app.py";source.write_text("app.run(debug=True)\n")
    server=DesktopServer(DesktopAPI(backups=base/"backups",history_dir=base/"history")).start()
    try:
        with sync_playwright() as p:
            args={"headless":True}
            if os.environ.get("SOUIE_CHROMIUM"):args["executable_path"]=os.environ["SOUIE_CHROMIUM"]
            browser=p.chromium.launch(**args)
            page=browser.new_page(viewport={"width":1366,"height":768})
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(server.origin)
            page.wait_for_function("document.querySelector('#connection').textContent==='Engine online'")
            page.locator(".welcome-hero").hover()
            page.wait_for_function("document.querySelector('.welcome-hero').classList.contains('pointer-active')")
            page.locator("#motion-toggle").click()
            assert page.locator("html").get_attribute("data-motion")=="off"
            page.locator("#motion-toggle").click()
            def run():
                page.locator("#manual-path").fill(str(root))
                page.locator("#use-path").click()
                page.wait_for_function("!document.querySelector('#start').disabled")
                page.locator("#keep-history").check()
                page.locator("#start").click()
                page.locator("#result").wait_for(state="visible")
            run()
            score=page.locator("#score-number").inner_text()
            page.locator('[data-page="findings"]').click()
            page.locator(".finding summary").first.click()
            page.locator(".review-form select").first.select_option("needs_fix")
            page.locator(".review-form input").first.fill("Review fixture")
            page.get_by_role("button",name="Save annotation").first.click()
            page.wait_for_function("document.querySelector('#toast').textContent.includes('Review annotation updated')")
            page.locator('[data-page="analytics"]').click()
            page.wait_for_function("document.querySelector('#analytic-reviewed').textContent.includes('1 annotated')")
            assert page.locator("#analytic-score").inner_text()==score if score!="N/A" else True
            page.locator("#history-save").click()
            page.wait_for_function("document.querySelector('#toast').textContent==='Local snapshot saved.'")
            page.locator("#new-project").click()
            source.write_text("app.run(debug=False)\n")
            run()
            page.locator('[data-page="analytics"]').click()
            page.wait_for_function("document.querySelectorAll('.chart-column').length===2")
            assert page.locator("#delta-removed").inner_text()=="1"
            page.locator(".chart-column").first.click()
            assert page.locator(".chart-column").first.get_attribute("class").endswith("selected")
            for width in (1366,800,390):
                page.set_viewport_size({"width":width,"height":780})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),width
            page.set_viewport_size({"width":1366,"height":768})
            page.locator('[data-page="reports"]').click()
            page.locator("#manual-format").select_option("pdf")
            out=base/"summary.pdf"
            page.locator("#manual-export-path").fill(str(out))
            page.locator("#save-path").click()
            page.wait_for_function("document.querySelector('#toast').textContent.startsWith('Saved ')")
            assert out.read_bytes().startswith(b"%PDF")
            page.locator('[data-page="analytics"]').click()
            page.locator("#history-clear").click()
            page.locator("#history-remove-confirm").click()
            page.wait_for_function("document.querySelector('#history-clear').disabled")
            assert not errors,errors
            browser.close()
            print("Graphical analytics smoke test passed.")
    finally:
        server.close()
