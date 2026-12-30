"""Optional local check: python3 tests/portal.py ./furwolf"""
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright


# RU: Запускаем изолированное демо и не допускаем реального выхода в интернет.
# EN: Run the isolated demo and intercept internet navigation before any live request.
def check(browser, address):
    page = browser.new_page(viewport={"width": 390, "height": 844})
    page.set_default_timeout(6000)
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
    with page.expect_response(address + "search") as search:
        page.click("#submit")
    assert "В тумане капитан" not in search.value.text()
    page.click(".preview")
    page.wait_for_selector("text=В тумане капитан")
    page.wait_for_selector("text=Антивирусная проверка отключена")
    page.click(".preview")
    assert page.locator("article section pre").count() == 0
    assert page.locator("article").count() == 1
    page.check("#remote")
    page.fill("#phrase", "в апреле")
    page.click("#submit")
    page.click(".preview")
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


# RU: Проверяем локальный активный документ в отдельном профиле с учётом всех запросов.
# EN: Exercise an active local document in a fresh profile while tracking every request.
def active_page(browser, binary):
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "fixture.html"
        source.write_text(
            '<script>window.testRan=true</script><p>Тихая гавань</p>'
            '<img src="https://invalid.example/image"><iframe src="/frame"></iframe>'
            '<style>body{background:url(/leak)}</style><form>hidden-form</form>'
            '&lt;img src="/escaped"&gt;', encoding="utf-8")
        url = "https://archive.example/test"
        subprocess.run([binary, "capture", url, source, directory], check=True, stdout=subprocess.PIPE)
        with subprocess.Popen([binary, "portal", "-dir", directory], stdout=subprocess.PIPE, text=True) as proc:
            try:
                address = proc.stdout.readline().strip()
                page = browser.new_page()
                page.set_default_timeout(5000)
                requests = []

                # RU: Все обращения вне портала блокируются и учитываются.
                # EN: Block and record any requests outside the portal.
                def track(route):
                    requests.append(route.request.url)
                    if route.request.url.startswith(address):
                        route.continue_()
                    else:
                        route.abort()

                page.route("**/*", track)
                page.goto(address)
                page.wait_for_selector("text=Локальный профиль")
                page.fill("#query", url)
                page.click("#submit")
                page.click(".preview")
                page.wait_for_selector("article section pre")
                text = page.locator("article section pre").inner_text()
                assert "Тихая гавань" in text and '<img src="/escaped">' in text
                assert "testRan" not in text and "hidden-form" not in text
                assert page.evaluate("window.testRan === undefined")
                assert not page.locator("article img,article iframe,article script,article form").count()
                assert set(requests) == {address + path for path in ("", "portal.css", "portal.js", "topics", "search", "preview")}, requests
                page.close()
                print("preview: no active DOM or additional requests")
            finally:
                proc.terminate()


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve())
    with subprocess.Popen([binary, "portal", "-demo"], stdout=subprocess.PIPE, text=True) as proc:
        try:
            url = proc.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:")
            with sync_playwright() as pw:
                chrome = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
                check(chrome, url)
                active_page(chrome, binary)
                chrome.close()
        finally:
            if proc.poll() is None:
                if sys.platform == "win32":
                    proc.terminate()
                else:
                    proc.send_signal(signal.SIGINT)
