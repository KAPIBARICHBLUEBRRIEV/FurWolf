"""Optional local check: python3 tests/portal.py ./furwolf"""
import os
import signal
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright


# RU: Запускаем изолированное демо и не допускаем реального выхода в интернет.
# EN: Run the isolated demo and intercept internet navigation before any live request.
def check(browser, address):
    page = browser.new_page(viewport={"width": 390, "height": 844})
    external = []

    # RU: Разрешаем обращения только к адресу локального интерфейса.
    # EN: Permit requests to the local portal origin only.
    def route(request):
        url = request.request.url
        if url.startswith(address):
            request.continue_()
        else:
            external.append(url)
            request.fulfill(status=200, content_type="text/html", body="test")

    page.route("**/*", route)
    page.goto(address)
    page.wait_for_selector("#feeds input")
    page.click("#example")
    assert page.is_checked("#deep")
    page.uncheck("#deep")
    page.fill("#phrase", "")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.fill("#query", "https://archive.example/lighthouse")
    page.click("#submit")
    page.locator("article").nth(1).wait_for()
    page.locator(".versions").first.click()
    assert page.is_checked("#deep")
    page.check("#deep")
    page.fill("#phrase", "зелёный огонь")
    page.click("#submit")
    page.wait_for_selector("text=В тумане капитан")
    assert page.locator("article").count() == 1
    page.check("#remote")
    page.fill("#phrase", "в апреле")
    page.click("#submit")
    page.wait_for_selector("text=Навигация возобновилась")
    page.uncheck("#feeds input")
    page.click("#submit")
    page.wait_for_selector("text=Найдено версий — 0")
    assert not external
    page.click("#web")
    assert page.input_value("#query") == ""
    page.fill("#query", "тест & поиск")
    page.click("#submit")
    page.wait_for_url("https://duckduckgo.com/**")
    assert len(external) == 1
    assert parse_qs(urlsplit(external[0]).query) == {"q": ["тест & поиск"]}
    print("portal: mobile, history, verified content, remote, topics, internet OK")


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve())
    with subprocess.Popen([binary, "portal", "-demo"], stdout=subprocess.PIPE, text=True) as proc:
        try:
            url = proc.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:")
            with sync_playwright() as pw:
                chrome = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
                check(chrome, url)
                chrome.close()
        finally:
            if proc.poll() is None:
                if sys.platform == "win32":
                    proc.terminate()
                else:
                    proc.send_signal(signal.SIGINT)
