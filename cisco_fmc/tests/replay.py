"""`ReplayWire`: serve one synthetic recording and refuse any other request.

The recording holds the fixed marker wherever a secret travelled. The wire
checks that each request carried the secret the test expects in that
place (the Basic header, the access token issued so far), and issues a new
fake token where a recorded answer delivers one.
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

from support import BASE_URL, FAKE_PASSWORD, FAKE_USER, MARKER, RECORDINGS, refuse

from cisco_fmc.transport import WireFailure, WireOutcome, WireResponse

BASIC = "Basic " + base64.b64encode(
    f"{FAKE_USER}:{FAKE_PASSWORD}".encode("utf-8")
).decode("ascii")


class ReplayWire:
    """Serve one recorded exchange file, request by request."""

    def __init__(self, name: str) -> None:
        """Load the recording; nothing is sent yet."""
        path = RECORDINGS / f"{name}.json"
        self.recording: Dict[str, Any] = json.loads(path.read_text(encoding="ascii"))
        self.exchanges: List[Dict[str, Any]] = list(self.recording["exchanges"])
        self.position = 0
        self.issued = 0
        self.access: Optional[str] = None
        self.refresh: Optional[str] = None

    def send(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> WireOutcome:
        """Compare the request with the recording and return its answer."""
        try:
            return self._compare(url, method, headers, body)
        except AssertionError as error:
            raise refuse(str(error)) from None

    def _compare(
        self, url: str, method: str, headers: Dict[str, str], body: Optional[bytes]
    ) -> WireOutcome:
        """Check one request against the recording; return its answer."""
        where = f"request {self.position + 1}"
        assert self.position < len(self.exchanges), f"{where}: not in the recording"
        exchange = self.exchanges[self.position]
        self.position += 1
        expected = exchange["request"]
        parts = urlsplit(url)
        assert f"{parts.scheme}://{parts.netloc}" == BASE_URL, where
        assert method == expected["method"], f"{where}: method {method}"
        assert parts.path == expected["path"], f"{where}: path {parts.path}"
        query = [list(pair) for pair in parse_qsl(parts.query, keep_blank_values=True)]
        assert query == expected.get("query", []), f"{where}: query {query}"
        wanted = expected.get("headers", {})
        if "Authorization" in wanted:
            assert headers.get("Authorization") == BASIC, f"{where}: Basic header"
        if "X-auth-access-token" in wanted:
            sent = headers.get("X-auth-access-token")
            assert sent == self.access, f"{where}: access token"
        else:
            assert "X-auth-access-token" not in headers, f"{where}: token sent"
        assert headers.get("Content-Type") == wanted.get("Content-Type"), where
        if "json" in expected:
            assert body is not None and json.loads(body) == expected["json"], where
        else:
            assert body is None, f"{where}: unexpected body"
        return self._answer(exchange["response"])

    def _answer(self, response: Dict[str, Any]) -> WireOutcome:
        """Build the recorded answer, issuing fake tokens where they are due."""
        if "failure" in response:
            return WireFailure(response["failure"], "recorded failure")
        headers = dict(response.get("headers", {}))
        if headers.get("x-auth-access-token") == MARKER:
            self.issued += 1
            self.access = f"FAKE-REPLAY-ACCESS-{self.issued}"
            self.refresh = f"FAKE-REPLAY-REFRESH-{self.issued}"
            headers["x-auth-access-token"] = self.access
            headers["x-auth-refresh-token"] = self.refresh
        body = (
            json.dumps(response["json"]).encode("utf-8") if "json" in response else b""
        )
        return WireResponse(response["status"], headers, body)

    def finished(self) -> bool:
        """Tell whether every recorded exchange was used."""
        return self.position == len(self.exchanges)
