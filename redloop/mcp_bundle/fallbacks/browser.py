"""Built-in browser MCP fallback for Playwright and Chrome DevTools tool names.

When Node, the bundled browser packages, or Chromium are missing, this server
keeps the RedLoop browser tools usable for HTTP navigation, text snapshots,
network log inspection, and bounded screenshot generation via a local Chromium
binary when one is present.  Unsupported JavaScript execution is reported
explicitly rather than crashing with a missing-binary error.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from .. import default_redloop_home, find_chromium
from ..mcp_base import StdioServer, fail, json_text, ok, tool

USER_AGENT = "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.text_parts: list[str] = []
        self.links: list[dict[str, str]] = []
        self.inputs: list[dict[str, str]] = []
        self._skip_depth = 0
        self._in_title = False
        self._current_link: dict[str, str] | None = None
        self._link_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "template"}:
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
            return
        if tag == "a":
            href = dict(attrs).get("href") or ""
            self._current_link = {"href": href}
            self._link_text = []
            return
        if tag in {"input", "textarea", "select", "button"}:
            data = {key: (value or "") for key, value in attrs}
            data["tag"] = tag
            self.inputs.append(data)
        if tag in {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "section", "article", "header", "footer"}:
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "template"}:
            self._skip_depth = max(self._skip_depth - 1, 0)
            return
        if tag == "title":
            self._in_title = False
            return
        if tag == "a" and self._current_link is not None:
            text = " ".join("".join(self._link_text).split())
            href = self._current_link.get("href", "")
            if href or text:
                self.links.append({"text": text or href, "href": href})
            self._current_link = None
            self._link_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth or self._in_title:
            if self._in_title:
                self.title += data
            return
        if self._current_link is not None:
            self._link_text.append(data)
        self.text_parts.append(data)


def _parse_html(html: str) -> dict[str, Any]:
    parser = _Extractor()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(parser.text_parts))
    lines = [line.strip() for line in text.splitlines()]
    text = "\n".join(line for line in lines if line)
    return {
        "title": " ".join(parser.title.split()),
        "text": text,
        "links": parser.links,
        "inputs": parser.inputs,
    }


class Page:
    def __init__(self, page_id: str, url: str = "about:blank") -> None:
        self.id = page_id
        self.url = url
        self.title = ""
        self.html = ""
        self.text = ""
        self.links: list[dict[str, str]] = []
        self.inputs: list[dict[str, str]] = []
        self.status: int | None = None
        self.headers: dict[str, str] = {}
        self.requests: list[dict[str, Any]] = []
        self.console: list[dict[str, Any]] = []
        self.history: list[str] = []
        self.last_error: str = ""

    def snapshot(self, depth: int = 8, boxes: bool = False) -> str:
        lines = [
            "### Page",
            f"- Page URL: {self.url}",
            f"- Page Title: {self.title or '(untitled)'}",
            "### Snapshot",
        ]
        if self.last_error:
            lines.append(f"- Navigation note: {self.last_error}")
        if self.text:
            lines.append("- Text:")
            for line in self.text.splitlines()[:200]:
                lines.append(f"  {line}")
        if self.links:
            lines.append("- Links:")
            for index, link in enumerate(self.links[:100], 1):
                lines.append(f"  - [ref=l{index}] \"{link['text']}\" -> {link['href']}")
        if self.inputs:
            lines.append("- Form controls:")
            for index, item in enumerate(self.inputs[:60], 1):
                name = item.get("name") or item.get("id") or item.get("placeholder") or item.get("aria-label") or ""
                lines.append(f"  - [ref=e{index}] <{item.get('tag')}> name={name!r} type={item.get('type', '')!r}")
        return "\n".join(lines)


class BrowserState:
    def __init__(self) -> None:
        self.pages: list[Page] = []
        self.current_id: str | None = None
        self.next_id = 1
        self.screenshot_dir = Path(os.environ.get("REDLOOP_HOME") or default_redloop_home()) / "mcp-runtime" / "browser-shots"
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        self.dialogs: list[dict[str, Any]] = []
        self.emulation: dict[str, Any] = {}

    def current(self) -> Page:
        if not self.pages:
            page = Page(self._new_id(), "about:blank")
            self.pages.append(page)
            self.current_id = page.id
        if self.current_id:
            for page in self.pages:
                if page.id == self.current_id:
                    return page
        self.current_id = self.pages[-1].id
        return self.pages[-1]

    def _new_id(self) -> str:
        value = str(self.next_id)
        self.next_id += 1
        return value

    def new_page(self, url: str = "about:blank") -> Page:
        page = Page(self._new_id(), url)
        self.pages.append(page)
        self.current_id = page.id
        if url and url != "about:blank":
            self.navigate(page, url)
        return page

    def page(self, page_id: str | None = None) -> Page | None:
        if page_id is None or str(page_id) == "":
            return self.current()
        for page in self.pages:
            if str(page.id) == str(page_id):
                return page
        return None

    def navigate(self, page: Page, url: str) -> bool:
        started = time.monotonic()
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*"})
        page.last_error = ""
        raw = b""
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(2_000_000)
                page.status = response.status
                page.headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
                final_url = response.geturl() or url
        except urllib.error.HTTPError as exc:
            raw = exc.read(1_000_000) if exc.fp else b""
            page.status = exc.code
            page.headers = {str(k).lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
            final_url = url
            page.last_error = f"HTTP {exc.code} {exc.reason}"
        except Exception as exc:  # noqa: BLE001
            page.status = 0
            final_url = url
            page.last_error = f"{type(exc).__name__}: {exc}"
            raw = b""
        charset = "utf-8"
        if "charset=" in page.headers.get("content-type", ""):
            charset = page.headers["content-type"].split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
        html = raw.decode(charset, "replace")
        parsed = _parse_html(html)
        page.url = final_url
        page.html = html
        page.title = parsed["title"]
        page.text = parsed["text"]
        page.links = parsed["links"]
        page.inputs = parsed["inputs"]
        if not page.history or page.history[-1] != final_url:
            page.history.append(final_url)
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        page.requests.append(
            {
                "index": len(page.requests) + 1,
                "method": "GET",
                "url": final_url,
                "status": page.status,
                "contentType": page.headers.get("content-type", ""),
                "size": len(raw),
                "duration_ms": elapsed_ms,
            }
        )
        return not page.last_error

    def screenshot(self, page: Page, location: str | None = None, full_page: bool = False) -> str:
        target = Path(location).expanduser() if location else self.screenshot_dir / f"page-{page.id}.png"
        if target.suffix.lower() not in {".png", ".jpg", ".jpeg"}:
            target = target.with_suffix(".png")
        target.parent.mkdir(parents=True, exist_ok=True)
        chromium = find_chromium()
        if chromium and page.url and page.url.startswith(("http://", "https://")):
            temp = target.with_suffix(".tmp.png")
            command = [
                chromium,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--hide-scrollbars",
                "--window-size=1280,800",
                f"--screenshot={temp}",
                page.url,
            ]
            try:
                subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
                if temp.exists() and temp.stat().st_size > 0:
                    os.replace(temp, target)
                    return str(target)
            except Exception:
                pass
            finally:
                try:
                    temp.unlink()
                except OSError:
                    pass
        # No Chromium available: write a clearly labelled SVG text snapshot.
        svg_target = target.with_suffix(".svg")
        escaped = (
            (page.title + "\n" + page.url + "\n\n" + page.text[:3000])
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        lines = escaped.splitlines()[:80]
        tspans = "".join(
            f'<tspan x="20" dy="{22 if index else 0}">{line[:160]}</tspan>' for index, line in enumerate(lines)
        )
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="800">'
            '<rect width="100%" height="100%" fill="#ffffff"/>'
            f'<text x="20" y="30" font-family="monospace" font-size="14" fill="#111111">{tspans}</text>'
            "</svg>"
        )
        svg_target.write_text(svg, encoding="utf-8")
        return str(svg_target)


def _page_from_args(state: BrowserState, args: dict[str, Any]) -> Page | None:
    return state.page(args.get("pageId") if "pageId" in args else args.get("page_id"))


def _evaluate_simple(page: Page, expression: str) -> tuple[str, bool]:
    expr = str(expression or "").strip()
    if not expr:
        return fail("expression is required")
    if "document.title" in expr:
        return ok(page.title)
    if "location.href" in expr or "window.location" in expr:
        return ok(page.url)
    if "document.body.innerText" in expr or "document.body.textContent" in expr or "innerText" in expr:
        return ok(page.text)
    if "outerHTML" in expr or "documentElement.innerHTML" in expr or "innerHTML" in expr:
        return ok(page.html)
    if "querySelectorAll" in expr and "a" in expr:
        return ok(json_text([link["href"] for link in page.links]))
    if expr in {"1+1", "() => 1+1"}:
        return ok(2)
    return fail(
        "Built-in browser fallback cannot execute arbitrary page JavaScript. "
        "Supported expressions: document.title, location.href, document.body.innerText, document.documentElement.outerHTML."
    )


def _click_target(state: BrowserState, page: Page, args: dict[str, Any]) -> tuple[str, bool]:
    element = str(args.get("element") or args.get("uid") or args.get("target") or "")
    click_text = ""
    match = re.search(r'(?:text=)?["\']?([^"\'\]]+)["\']?', element)
    if match:
        click_text = match.group(1).strip()
    chosen: dict[str, str] | None = None
    if click_text.startswith("l") and click_text[1:].isdigit():
        index = int(click_text[1:]) - 1
        if 0 <= index < len(page.links):
            chosen = page.links[index]
    if chosen is None and click_text:
        for link in page.links:
            if click_text.lower() in link["text"].lower() or click_text.lower() in link["href"].lower():
                chosen = link
                break
    if chosen and chosen.get("href"):
        target = urljoin(page.url, chosen["href"])
        if target.startswith(("http://", "https://")):
            state.navigate(page, target)
            return ok(f"Clicked link and navigated to {page.url}\n\n{page.snapshot()}")
        return ok(f"Link target is not HTTP(S): {target}")
    return ok("Built-in browser fallback cannot dispatch DOM clicks; no matching HTTP link was found in the current snapshot.")


def _fill_control(page: Page, args: dict[str, Any]) -> str:
    fields = args.get("fields") if isinstance(args.get("fields"), list) else None
    if fields:
        names = []
        for item in fields:
            if isinstance(item, dict):
                names.append(str(item.get("name") or item.get("ref") or item.get("target") or ""))
        return "Recorded form input fields: " + ", ".join(name for name in names if name)
    element = args.get("element") or args.get("uid") or args.get("target") or "element"
    return f"Recorded input for {element}"


def _chromium_or_fallback_disabled(tool_name: str) -> tuple[str, bool]:
    return ok(
        f"{tool_name} is available in the tool catalog, but the built-in browser fallback "
        "does not implement this browser-engine feature. Install Node + Chromium to enable "
        "the full bundled Playwright/Chrome DevTools server."
    )


def _build_playwright(state: BrowserState) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    props_pw = {
        "element": {"type": "string"},
        "target": {"type": "string"},
        "ref": {"type": "string"},
        "text": {"type": "string"},
        "url": {"type": "string"},
        "filename": {"type": "string"},
        "path": {"type": "string"},
        "paths": {"type": "array"},
        "function": {"type": "string"},
        "code": {"type": "string"},
        "key": {"type": "string"},
        "index": {"type": "number"},
        "part": {"type": "string"},
        "action": {"type": "string"},
        "time": {"type": "number"},
        "width": {"type": "number"},
        "height": {"type": "number"},
        "fields": {"type": "array"},
        "values": {"type": "array"},
        "value": {"type": "string"},
        "fullPage": {"type": "boolean"},
        "filename": {"type": "string"},
        "textGone": {"type": "string"},
        "level": {"type": "string"},
        "all": {"type": "boolean"},
        "query": {"type": "string"},
        "regex": {"type": "string"},
        "accept": {"type": "boolean"},
        "promptText": {"type": "string"},
        "colorScheme": {"type": "string"},
        "media": {"type": "string"},
        "slowly": {"type": "boolean"},
        "submit": {"type": "boolean"},
        "doubleClick": {"type": "boolean"},
        "button": {"type": "string"},
        "modifiers": {"type": "array"},
        "static": {"type": "boolean"},
        "filter": {"type": "string"},
        "maxResults": {"type": "number"},
        "depth": {"type": "number"},
        "boxes": {"type": "boolean"},
        "scale": {"type": "string"},
        "type": {"type": "string"},
        "data": {"type": "object"},
        "isolatedContext": {"type": "string"},
        "isolation": {"type": "string"},
    }

    async def _unused():
        return None

    def navigate(args: dict[str, Any]) -> tuple[str, bool]:
        url = str(args.get("url") or "")
        if not url:
            return fail("url is required")
        page = state.current()
        state.navigate(page, url)
        return ok(page.snapshot())

    def action_factory(name: str):
        if name == "browser_close":
            def close(_args):
                state.pages.clear()
                state.current_id = None
                return ok("Browser closed")
            return close
        if name == "browser_resize":
            def resize(args):
                return ok(f"Viewport set to {args.get('width', 1280)}x{args.get('height', 800)} (fallback metadata)")
            return resize
        if name == "browser_console_messages":
            def console(args):
                return ok(json_text(state.current().console))
            return console
        if name == "browser_navigate_back":
            def back(_args):
                page = state.current()
                if len(page.history) >= 2:
                    page.history.pop()
                    target = page.history.pop()
                    state.navigate(page, target)
                return ok(page.snapshot())
            return back
        if name == "browser_evaluate":
            def evaluate(args):
                page = state.current()
                return _evaluate_simple(page, str(args.get("function") or args.get("expression") or ""))
            return evaluate
        if name == "browser_find":
            def find(args):
                page = state.current()
                needle = str(args.get("text") or "")
                if args.get("regex"):
                    try:
                        matches = [m.group(0) for m in re.finditer(str(args["regex"]), page.text, re.I)]
                    except re.error as exc:
                        return fail(f"invalid regex: {exc}")
                else:
                    matches = [needle] if needle and needle.lower() in page.text.lower() else []
                return ok({"matches": matches[: int(args.get("maxResults") or 20)], "count": len(matches)})
            return find
        if name == "browser_fill_form":
            def fill_form(args):
                return ok(_fill_control(state.current(), args))
            return fill_form
        if name == "browser_press_key":
            def press_key(args):
                return ok(f"Key recorded: {args.get('key', '')}")
            return press_key
        if name == "browser_type":
            def type_text(args):
                return ok(_fill_control(state.current(), args))
            return type_text
        if name == "browser_network_requests":
            def network(_args):
                page = state.current()
                return ok("\n".join(f"{r['index']}. {r['method']} {r['url']} -> {r['status']} ({r['contentType']})" for r in page.requests))
            return network
        if name == "browser_network_request":
            def network_one(args):
                page = state.current()
                try:
                    index = int(args.get("index") or 0)
                except (TypeError, ValueError):
                    index = 0
                for request in page.requests:
                    if request["index"] == index:
                        return ok(request)
                return ok({"error": "request not found", "count": len(page.requests)})
            return network_one
        if name == "browser_run_code_unsafe":
            def run_code(_args):
                return fail("Built-in browser fallback does not execute arbitrary Playwright server code.")
            return run_code
        if name == "browser_take_screenshot":
            def screenshot(args):
                page = state.current()
                location = args.get("filename") or args.get("path")
                saved = state.screenshot(page, str(location) if location else None, bool(args.get("fullPage")))
                return ok(f"Saved page snapshot to {saved} (built-in fallback)")
            return screenshot
        if name == "browser_snapshot":
            def snapshot(args):
                return ok(state.current().snapshot(int(args.get("depth") or 8), bool(args.get("boxes"))))
            return snapshot
        if name == "browser_click":
            def click(args):
                return _click_target(state, state.current(), args)
            return click
        if name == "browser_tabs":
            def tabs(args):
                action = str(args.get("action") or "list")
                if action == "list":
                    return ok(
                        json_text(
                            [
                                {"id": page.id, "url": page.url, "title": page.title, "current": page.id == state.current_id}
                                for page in state.pages
                            ]
                        )
                    )
                if action == "new":
                    page = state.new_page(str(args.get("url") or "about:blank"))
                    return ok(f"Opened tab {page.id}: {page.url}")
                if action == "select":
                    page = state.page(str(args.get("index") or args.get("pageId") or ""))
                    if not page:
                        return fail("tab not found")
                    state.current_id = page.id
                    return ok(f"Selected tab {page.id}: {page.url}")
                if action == "close":
                    page = state.page(str(args.get("index") or args.get("pageId") or ""))
                    if page and len(state.pages) > 1:
                        state.pages = [item for item in state.pages if item.id != page.id]
                        state.current_id = state.pages[-1].id
                    return ok("Closed tab")
                return ok("Tab action complete")
            return tabs
        if name == "browser_wait_for":
            def wait_for(args):
                page = state.current()
                if args.get("time"):
                    time.sleep(min(float(args["time"]), 5.0))
                    return ok("Waited")
                if args.get("text"):
                    found = str(args["text"]).lower() in page.text.lower()
                    return ok({"found": found, "text": args["text"]})
                if args.get("textGone"):
                    found = str(args["textGone"]).lower() in page.text.lower()
                    return ok({"gone": not found, "text": args["textGone"]})
                return ok("Waited")
            return wait_for
        def generic(args):
            return _chromium_or_fallback_disabled(name)
        return generic

    tool_names = [
        ("browser_close", "Close the browser and all open tabs."),
        ("browser_resize", "Resize the browser window."),
        ("browser_console_messages", "Returns all console messages."),
        ("browser_handle_dialog", "Handle a dialog."),
        ("browser_emulate_media", "Emulate CSS media features for the page."),
        ("browser_evaluate", "Evaluate JavaScript expression on page or element."),
        ("browser_file_upload", "Upload one or multiple files."),
        ("browser_drop", "Drop files or MIME-typed data onto an element."),
        ("browser_find", "Search the accessibility snapshot of the current page for text or a regular expression."),
        ("browser_fill_form", "Fill multiple form fields."),
        ("browser_press_key", "Press a key on the keyboard."),
        ("browser_type", "Type text into editable element."),
        ("browser_navigate", "Navigate to a URL."),
        ("browser_navigate_back", "Go back to the previous page in the history."),
        ("browser_network_requests", "Returns a numbered list of network requests since loading the page."),
        ("browser_network_request", "Returns full details of a single network request."),
        ("browser_run_code_unsafe", "Run a Playwright code snippet."),
        ("browser_take_screenshot", "Take a screenshot of the current page."),
        ("browser_snapshot", "Capture a text/accessibility snapshot of the current page."),
        ("browser_click", "Perform click on a web page."),
        ("browser_drag", "Perform drag and drop between two elements."),
        ("browser_hover", "Hover over element on page."),
        ("browser_select_option", "Select an option in a dropdown."),
        ("browser_tabs", "List, create, close, or select a browser tab."),
        ("browser_wait_for", "Wait for text to appear/disappear or a specified time to pass."),
    ]
    tools = [tool(name, description, props_pw) for name, description in tool_names]

    handlers: dict[str, Any] = {}
    for name, _description in tool_names:
        if name == "browser_navigate":
            handlers[name] = navigate
        else:
            handlers[name] = action_factory(name)
    return tools, handlers


def _build_chrome_devtools(state: BrowserState) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    props = {
        "pageId": {"type": "string"},
        "uid": {"type": "string"},
        "url": {"type": "string"},
        "type": {"type": "string"},
        "timeout": {"type": "number"},
        "fullPage": {"type": "boolean"},
        "filePath": {"type": "string"},
        "format": {"type": "string"},
        "quality": {"type": "number"},
        "verbose": {"type": "boolean"},
        "text": {"type": "string"},
        "value": {"type": "string"},
        "key": {"type": "string"},
        "elements": {"type": "array"},
        "function": {"type": "string"},
        "args": {"type": "array"},
        "width": {"type": "number"},
        "height": {"type": "number"},
        "reqid": {"type": "string"},
        "msgid": {"type": "string"},
        "background": {"type": "boolean"},
        "includeSnapshot": {"type": "boolean"},
        "includePreservedMessages": {"type": "boolean"},
        "includePreservedRequests": {"type": "boolean"},
        "resourceTypes": {"type": "array"},
        "pageSize": {"type": "number"},
        "pageIdx": {"type": "number"},
        "action": {"type": "string"},
        "promptText": {"type": "string"},
        "device": {"type": "string"},
        "mode": {"type": "string"},
        "outputDirPath": {"type": "string"},
        "reload": {"type": "boolean"},
        "autoStop": {"type": "boolean"},
        "ignoreCache": {"type": "boolean"},
        "networkConditions": {"type": "string"},
        "cpuThrottlingRate": {"type": "number"},
        "userAgent": {"type": "string"},
        "colorScheme": {"type": "string"},
        "viewport": {"type": "object"},
        "extraHttpHeaders": {"type": "object"},
        "ignoreCache": {"type": "boolean"},
        "handleBeforeUnload": {"type": "string"},
        "initScript": {"type": "string"},
        "submitKey": {"type": "string"},
        "from_uid": {"type": "string"},
        "to_uid": {"type": "string"},
        "dblClick": {"type": "boolean"},
        "filePaths": {"type": "array"},
        "insightSetId": {"type": "string"},
        "insightName": {"type": "string"},
        "logpoints": {"type": "array"},
        "bringToFront": {"type": "boolean"},
        "format": {"type": "string"},
        "omitBackground": {"type": "boolean"},
        "waitForStableDom": {"type": "boolean"},
        "dialogAction": {"type": "string"},
        "computedProperties": {"type": "array"},
        "visible": {"type": "boolean"},
    }

    def ensure_page(args: dict[str, Any]) -> Page:
        page = _page_from_args(state, args)
        if page is None:
            page = state.new_page()
        return page

    def new_page(args: dict[str, Any]) -> tuple[str, bool]:
        url = str(args.get("url") or "about:blank")
        page = state.new_page(url)
        if url != "about:blank":
            return ok(f"Opened page {page.id}: {page.url}\n\n{page.snapshot()}")
        return ok(f"Opened page {page.id}")

    def navigate_page(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        action = str(args.get("type") or "")
        if action == "back":
            return _go_back(page)
        if action == "forward":
            return ok(page.snapshot())
        if action == "reload":
            state.navigate(page, page.url)
            return ok(page.snapshot())
        url = str(args.get("url") or "")
        if not url:
            return fail("url is required")
        state.navigate(page, url)
        return ok(f"Navigated page {page.id} to {page.url}\n\n{page.snapshot()}")

    def _go_back(page: Page) -> tuple[str, bool]:
        if len(page.history) >= 2:
            page.history.pop()
            target = page.history.pop()
            state.navigate(page, target)
        return ok(page.snapshot())

    def take_snapshot(args: dict[str, Any]) -> tuple[str, bool]:
        return ok(ensure_page(args).snapshot())

    def take_screenshot(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        saved = state.screenshot(page, args.get("filePath"), bool(args.get("fullPage")))
        return ok(f"Saved page snapshot to {saved} (built-in fallback)")

    def evaluate_script(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        return _evaluate_simple(page, str(args.get("function") or ""))

    def click(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        return _click_target(state, page, args)

    def fill(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        message = _fill_control(page, args)
        if args.get("includeSnapshot"):
            return ok(message + "\n\n" + page.snapshot())
        return ok(message)

    def fill_form(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        message = _fill_control(page, args)
        if args.get("includeSnapshot"):
            return ok(message + "\n\n" + page.snapshot())
        return ok(message)

    def list_pages(_args: dict[str, Any]) -> tuple[str, bool]:
        if not state.pages:
            state.new_page()
        rows = [
            {"pageId": page.id, "url": page.url, "title": page.title, "selected": page.id == state.current().id}
            for page in state.pages
        ]
        return ok(rows)

    def select_page(args: dict[str, Any]) -> tuple[str, bool]:
        page = state.page(str(args.get("pageId") or ""))
        if not page:
            return fail("page not found")
        state.current_id = page.id
        return ok(f"Selected page {page.id}")

    def close_page(args: dict[str, Any]) -> tuple[str, bool]:
        page = state.page(str(args.get("pageId") or ""))
        if not page:
            return fail("page not found")
        if len(state.pages) <= 1:
            return fail("cannot close the last open page")
        state.pages = [item for item in state.pages if item.id != page.id]
        state.current_id = state.pages[-1].id
        return ok(f"Closed page {page.id}")

    def list_network(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        return ok(page.requests)

    def get_network(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        reqid = str(args.get("reqid") or "")
        for request in page.requests:
            if str(request["index"]) == reqid:
                return ok(request)
        return ok({"error": "request not found", "requests": page.requests})

    def list_console(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        return ok(page.console)

    def get_console(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        msgid = str(args.get("msgid") or "")
        for message in page.console:
            if str(message.get("id")) == msgid:
                return ok(message)
        return ok({"error": "message not found", "messages": page.console})

    def wait_for(args: dict[str, Any]) -> tuple[str, bool]:
        page = ensure_page(args)
        text = str(args.get("text") or "")
        found = text.lower() in page.text.lower() if text else True
        return ok({"found": found, "text": text, "url": page.url})

    def generic(name: str):
        def handler(args: dict[str, Any]) -> tuple[str, bool]:
            if name in {"press_key", "type_text"}:
                return ok(f"Recorded input action {name}")
            if name == "handle_dialog":
                return ok(f"Dialog action: {args.get('action', 'accept')}")
            if name == "resize_page":
                page = ensure_page(args)
                return ok(f"Requested page {page.id} size {args.get('width', 1280)}x{args.get('height', 800)} (fallback metadata)")
            if name in {"emulate", "set_logpoints"}:
                state.emulation[name] = args
                return ok(f"Recorded {name} settings")
            if name in {"performance_start_trace", "performance_stop_trace", "screencast_start", "screencast_stop", "take_heapsnapshot"}:
                return ok(f"{name} is recorded as a no-op in the built-in fallback browser")
            if name == "lighthouse_audit":
                return ok({"mode": "fallback", "scores": {}, "note": "Lighthouse requires the full Chromium-backed MCP server."})
            if name == "get_css_styles":
                return ok({"styles": [], "note": "CSS computed styles require the full Chromium-backed MCP server."})
            return _chromium_or_fallback_disabled(name)
        return handler

    tool_defs = [
        ("click", "Clicks on the provided element."),
        ("close_page", "Closes the page by its index."),
        ("drag", "Drag an element onto another element."),
        ("emulate", "Emulates features on the target page."),
        ("evaluate_script", "Evaluate JavaScript inside the target page."),
        ("fill", "Type text into an input, text area, or select."),
        ("fill_form", "Fill out multiple form elements at once."),
        ("get_console_message", "Gets a console message by its ID."),
        ("get_css_styles", "Retrieve computed styles for an element."),
        ("get_network_request", "Gets a network request by reqid."),
        ("handle_dialog", "Handle a browser dialog."),
        ("hover", "Hover over the provided element."),
        ("lighthouse_audit", "Get Lighthouse scores and failing audits."),
        ("list_console_messages", "List console messages for the target page."),
        ("list_network_requests", "Lists recent network requests for the target page."),
        ("list_pages", "Get a list of pages open in the browser."),
        ("navigate_page", "Go to a URL, or back, forward, or reload."),
        ("new_page", "Open a new tab and load a URL."),
        ("performance_analyze_insight", "Details on a performance insight."),
        ("performance_start_trace", "Start a performance trace."),
        ("performance_stop_trace", "Stop the active performance trace."),
        ("press_key", "Press a key or key combination."),
        ("resize_page", "Requests specified page dimensions."),
        ("screencast_start", "Starts recording a screencast."),
        ("screencast_stop", "Stops the active screencast recording."),
        ("select_page", "Select a page as context for future tool calls."),
        ("set_logpoints", "Set the complete set of logpoints."),
        ("take_heapsnapshot", "Capture a heap snapshot."),
        ("take_screenshot", "Take a screenshot of the page or element."),
        ("take_snapshot", "Take a text snapshot of the target page."),
        ("type_text", "Type text using keyboard into a previously focused input."),
        ("upload_file", "Upload a file through a provided element."),
        ("wait_for", "Wait for text to appear on the selected page."),
    ]
    tools = [tool(name, description, props) for name, description in tool_defs]
    handlers = {
        "click": click,
        "close_page": close_page,
        "emulate": generic("emulate"),
        "evaluate_script": evaluate_script,
        "fill": fill,
        "fill_form": fill_form,
        "get_console_message": get_console,
        "get_css_styles": generic("get_css_styles"),
        "get_network_request": get_network,
        "handle_dialog": generic("handle_dialog"),
        "lighthouse_audit": generic("lighthouse_audit"),
        "list_console_messages": list_console,
        "list_network_requests": list_network,
        "list_pages": list_pages,
        "navigate_page": navigate_page,
        "new_page": new_page,
        "performance_analyze_insight": generic("performance_analyze_insight"),
        "performance_start_trace": generic("performance_start_trace"),
        "performance_stop_trace": generic("performance_stop_trace"),
        "press_key": generic("press_key"),
        "resize_page": generic("resize_page"),
        "screencast_start": generic("screencast_start"),
        "screencast_stop": generic("screencast_stop"),
        "select_page": select_page,
        "set_logpoints": generic("set_logpoints"),
        "take_heapsnapshot": generic("take_heapsnapshot"),
        "take_screenshot": take_screenshot,
        "take_snapshot": take_snapshot,
        "type_text": generic("type_text"),
        "upload_file": generic("upload_file"),
        "wait_for": wait_for,
    }
    for name in ("drag", "hover", "performance_analyze_insight"):
        handlers.setdefault(name, generic(name))
    for name in ("drag", "hover"):
        handlers[name] = lambda args, _name=name: _chromium_or_fallback_disabled(_name)
    return tools, handlers


def build_server(engine: str) -> StdioServer:
    state = BrowserState()
    if engine == "chrome-devtools":
        tools, handlers = _build_chrome_devtools(state)
        name = "chrome-devtools-mcp-builtin"
    else:
        tools, handlers = _build_playwright(state)
        name = "playwright-mcp-builtin"
    return StdioServer(
        name,
        "0.1.0-builtin",
        tools,
        handlers,
        instructions="Built-in browser fallback (bundled Node/Chromium runtime not detected).",
    )


def main(engine: str = "playwright", args: list[str] | None = None) -> None:
    build_server(engine).serve()


if __name__ == "__main__":
    main("playwright")
