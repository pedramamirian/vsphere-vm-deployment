"""A web that exists only in memory: urllib's own machinery (redirects, errors, conditional answers) without a
connection. Only the step that would open one is replaced, so the handlers the application installs really run."""

from __future__ import annotations

import email.message
import io
import urllib.request
import urllib.response


class FakeWeb:
    def __init__(self):
        self.pages: dict[str, dict] = {}
        self.requests: list[urllib.request.Request] = []

    def serve(self, url: str, body: bytes = b"", code: int = 200, **headers: str) -> None:
        """`headers`: Location="...", ETag="...", Last_Modified="..."."""
        self.pages[url] = {"body": body, "code": code,
                           "headers": {k.replace("_", "-"): v for k, v in headers.items()}}

    @property
    def urls(self) -> list[str]:
        return [r.full_url for r in self.requests]

    def open(self, opener, request, data=None, timeout=None):
        req = request if isinstance(request, urllib.request.Request) else urllib.request.Request(request, data)
        req.timeout = timeout
        self.requests.append(req)
        page = self.pages.get(req.full_url, {"body": b"", "code": 404, "headers": {}})
        if isinstance(page.get("raises"), Exception):
            raise page["raises"]
        body, code = page["body"], page["code"]
        etag = page["headers"].get("ETag")
        asked = {k.lower(): v for k, v in req.header_items()}
        unchanged = asked["if-none-match"] == etag if "if-none-match" in asked else (
            "if-modified-since" in asked and asked["if-modified-since"] == page["headers"].get("Last-Modified"))
        if code == 200 and unchanged and not page.get("ignores_conditions"):
            body, code = b"", 304
        headers = email.message.Message()
        for k, v in page["headers"].items():
            headers[k] = v
        if code == 200:
            headers["Content-Length"] = str(page.get("length", len(body)))
        resp = urllib.response.addinfourl(io.BytesIO(body), headers, req.full_url, code)
        if 200 <= code < 300:
            return resp
        return opener.error("http", req, resp, code, "said the server", headers)


def install(monkeypatch) -> FakeWeb:
    web = FakeWeb()
    monkeypatch.setattr(urllib.request.OpenerDirector, "open",
                        lambda self, request, data=None, timeout=None: web.open(self, request, data, timeout))
    return web
