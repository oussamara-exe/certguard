"""Optional real-browser smoke test (requires Playwright + Chromium)."""
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    subprocess.run([sys.executable, "examples/generate_demo.py", str(root)], check=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen([sys.executable, "-m", "certguard", "serve", str(root/"config.toml"),
                                "--port", str(port)])
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(url+"/api/overview", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("CertGuard server failed to start")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width":1440,"height":900})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url)
            page.get_by_text("11", exact=True).first.wait_for(timeout=15000)
            # Only capture real, populated results from the disposable demo fixture.
            page.wait_for_function("""() => {
                const el = document.querySelector('#kpis .kpi.ok strong');
                return el && el.textContent === '6';
            }""", timeout=15000)
            if os.environ.get("CERTGUARD_SCREENSHOT"):
                page.screenshot(path=os.environ["CERTGUARD_SCREENSHOT"], full_page=True)
            page.get_by_role("button", name="View inventory").click()
            page.get_by_role("searchbox").fill("identity")
            assert page.locator("#inventory-table tbody tr").count() == 2
            page.locator("#inventory-table .target-button").first.click()
            page.get_by_text("Public certificate details").wait_for()
            page.get_by_role("button", name="Close details").click()
            page.get_by_role("button",name="Alert delivery").click()
            page.get_by_text("Notification log").wait_for()
            page.get_by_role("button",name="Overview").click()
            page.get_by_role("button",name="Run scan").click(timeout=15000)
            assert not errors, errors
            mobile = browser.new_page(viewport={"width":390,"height":844},is_mobile=True)
            mobile.goto(url)
            mobile.get_by_text("11",exact=True).first.wait_for(timeout=15000)
            assert mobile.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
