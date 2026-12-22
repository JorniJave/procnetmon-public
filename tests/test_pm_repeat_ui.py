from playwright.sync_api import sync_playwright


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto("http://127.0.0.1:5177", wait_until="domcontentloaded")
        page.wait_for_timeout(1000)
        page.locator('#appNav button[data-page="postman"]').click()
        page.wait_for_timeout(200)
        assert page.locator("#pmCount").count() == 1
        assert page.locator("#pmDelay").count() == 1
        assert page.locator("#btnPmStop").count() == 1
        assert page.locator("#pmResponse.pm-console").count() == 1
        page.locator("#pmCount").fill("5")
        page.locator("#pmDelay").fill("50")
        page.evaluate("() => window.pnmHttpClient.appendConsole('test-line')")
        assert "test-line" in page.locator("#pmResponse").inner_text()
        page.locator("#btnPmConsoleClear").click()
        assert page.locator("#pmResponse").inner_text() == ""
        page.screenshot(path="tests/ui_artifacts/api_client_repeat.png")
        print("ok", page.locator("#pmCount").input_value(), page.locator("#pmDelay").input_value())
        browser.close()


if __name__ == "__main__":
    main()
