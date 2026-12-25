"""Optional real-browser smoke test of private loopback transport and actual engine.
Native dialog is deliberately not needed. This is not an OS-level picker test.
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
    (root/"app.py").write_text("app.run(debug=True)",encoding="utf-8")
    (root/"framework_info.py").write_text("from flask import Flask\nfixture.config.update(SESSION_COOKIE_SECURE=False)\n",encoding="utf-8")
    api=DesktopAPI(backups=base/"backups")
    server=DesktopServer(api).start()
    try:
        with sync_playwright() as p:
            args={"headless":True}
            if os.environ.get("SOUIE_CHROMIUM"):args["executable_path"]=os.environ["SOUIE_CHROMIUM"]
            b=p.chromium.launch(**args)
            page=b.new_page(viewport={"width":1280,"height":780})
            errors=[]
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(server.origin)
            page.wait_for_function("document.querySelector('#connection').textContent==='Engine online'")
            assert page.locator("#manual-path").is_enabled()
            page.locator("#manual-path").fill(str(root))
            page.locator("#use-path").click()
            page.wait_for_function("!document.querySelector('#start').disabled")
            page.locator("#start").click()
            page.locator("#result").wait_for(state="visible")
            assert page.locator("#result-project").inner_text()==root.name
            page.locator('[data-page="frameworks"]').click()
            assert page.locator("#fw-profile-count").inner_text()=="1"
            assert page.locator("#fw-review-count").inner_text()=="1"
            assert page.locator(".framework-observation").count()==1
            page.locator('[data-page="findings"]').click()
            page.locator("#find-search").fill("debug")
            assert page.locator(".finding").count()==1
            page.locator(".finding summary").click()
            assert page.locator(".finding-detail").is_visible()
            page.locator(".finding-repair button").click()
            page.locator("#repair-editor-area").wait_for(state="visible")
            page.locator("#use-suggestion").click()
            page.locator("#repair-preview").click()
            page.locator("#repair-diff-section").wait_for(state="visible")
            assert not page.locator("#repair-apply").is_enabled()
            page.locator("#repair-approve").check()
            page.locator("#repair-apply").click()
            page.wait_for_function("document.querySelector('#result-alert').textContent.startsWith('Change saved and rescanned')")
            assert "debug=False" in (root/"app.py").read_text()
            page.locator('[data-page="repair"]').click()
            page.get_by_role("button",name="Restore original",exact=True).click()
            page.locator("#restore-confirm").click()
            page.wait_for_function("document.querySelector('#result-alert').textContent.startsWith('Backup restored and rescanned')")
            assert "debug=True" in (root/"app.py").read_text()
            page.locator('[data-page="controls"]').click()
            assert page.locator("#control-body tr").count()==32
            page.locator('[data-page="reports"]').click()
            page.locator("#manual-format").select_option("json")
            out=base/"new.json"
            page.locator("#manual-export-path").fill(str(out))
            page.locator("#save-path").click()
            page.wait_for_function("document.querySelector('#toast').textContent.startsWith('Saved ')")
            assert out.exists()
            page.locator("#theme-toggle").click()
            assert page.locator("html").get_attribute("data-theme")=="light"
            page.locator("#new-project").click()
            page.locator("#welcome").wait_for(state="visible")
            page.locator("#demo").click()
            page.locator("#result").wait_for(state="visible")
            assert page.locator("#score-number").inner_text()=="88"
            page.locator("#new-project").click()
            page.set_viewport_size({"width":800,"height":700})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors, errors
            b.close()
            print("Real-browser loopback smoke test passed.")
    finally:
        server.close()
