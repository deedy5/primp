"""
Comprehensive tests for all exception types in primp.

Tests each exception type with real scenarios that trigger them,
using the local test server to raise real exceptions.
"""
import json

import pytest

import primp
from primp import (
    PrimpError,
    BuilderError,
    RequestError,
    ConnectError,
    TimeoutError,
    DNSError,
    DNSTimeoutError,
    StatusError,
    RedirectError,
    BodyError,
    DecodeError,
    UpgradeError,
)


class TestExceptionHierarchy:
    """Test that the exception hierarchy is correct."""

    def test_primp_error_is_base(self):
        """PrimpError should be the base exception for all primp exceptions."""
        assert issubclass(BuilderError, PrimpError)
        assert issubclass(RequestError, PrimpError)
        assert issubclass(StatusError, PrimpError)
        assert issubclass(RedirectError, PrimpError)
        assert issubclass(BodyError, PrimpError)
        assert issubclass(DecodeError, PrimpError)
        assert issubclass(UpgradeError, PrimpError)

    def test_request_error_children(self):
        """RequestError should have ConnectError, TimeoutError and DNSError as children."""
        assert issubclass(ConnectError, RequestError)
        assert issubclass(TimeoutError, RequestError)
        assert issubclass(DNSError, RequestError)

    def test_dnstimeout_error_children(self):
        """DNSTimeoutError should inherit from both DNSError and TimeoutError."""
        assert issubclass(DNSTimeoutError, DNSError)
        assert issubclass(DNSTimeoutError, TimeoutError)
        assert issubclass(DNSTimeoutError, RequestError)


class TestBuilderError:
    """Test BuilderError exception with real scenarios.

    BuilderError is raised for URL and header errors, providing a descriptive
    message explaining the specific error.
    """

    def test_missing_scheme(self):
        """URL without scheme should raise BuilderError."""
        client = primp.Client()
        with pytest.raises(BuilderError):
            client.get("example.com")

    def test_empty_url(self):
        """Empty URL should raise BuilderError."""
        client = primp.Client()
        with pytest.raises(BuilderError):
            client.get("")

    def test_invalid_url_format(self):
        """Invalid URL format should raise BuilderError."""
        client = primp.Client()
        with pytest.raises(BuilderError):
            client.get("://invalid")

    def test_can_catch_as_primp_error(self):
        """BuilderError should be catchable as PrimpError."""
        client = primp.Client()
        with pytest.raises(PrimpError):
            client.get("example.com")

    def test_invalid_header_with_newline(self, test_server):
        """Header with newline character should raise BuilderError."""
        client = primp.Client()
        # Header values with newlines are invalid
        with pytest.raises(BuilderError):
            client.get(f"{test_server}/get", headers={"X-Test": "value\nwith-newline"})

    def test_invalid_header_with_carriage_return(self, test_server):
        """Header with carriage return should raise BuilderError."""
        client = primp.Client()
        with pytest.raises(BuilderError):
            client.get(f"{test_server}/get", headers={"X-Test": "value\rwith-cr"})

    def test_invalid_header_name(self, test_server):
        """Invalid header name should raise BuilderError."""
        client = primp.Client()
        # Header names with special characters are invalid
        with pytest.raises(BuilderError):
            client.get(f"{test_server}/get", headers={"Invalid:Name": "value"})

    def test_data_and_files_combine_as_multipart(self, test_server, tmp_path):
        """`data`+`files` combine as multipart."""
        client = primp.Client()
        probe = tmp_path / "probe.txt"
        probe.write_text("hello")
        resp = client.post(
            f"{test_server}/post",
            data={"a": "1"},
            files={"f": str(probe)},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["form"] == {"a": "1"}
        assert "f" in body["files"]

    def test_content_wins_over_json(self, test_server):
        """`content` wins like httpx (json ignored)."""
        client = primp.Client()
        resp = client.post(
            f"{test_server}/post",
            content=b"raw-bytes",
            json={"a": 1},
        )
        assert resp.status_code == 200
        assert resp.json()["data"] == "raw-bytes"

    def test_unknown_impersonate_is_builder_error(self):
        """Unknown profile raises BuilderError."""
        with pytest.raises(BuilderError):
            primp.Client(impersonate="bogus_browser_1.0")

    def test_unknown_impersonate_os_is_builder_error(self):
        """Unknown impersonate_os raises BuilderError."""
        with pytest.raises(BuilderError):
            primp.Client(impersonate="chrome_144", impersonate_os="plan9")

    def test_bad_ca_cert_file_is_builder_error(self):
        """Unreadable CA bundle raises BuilderError."""
        with pytest.raises(BuilderError):
            primp.Client(ca_cert_file="/nonexistent/path/ca-bundle.crt")

    def test_zero_read_timeout_is_builder_error(self):
        """Zero read_timeout raises BuilderError."""
        with pytest.raises(BuilderError):
            primp.Client(read_timeout=0)

    def test_empty_body_containers_do_not_conflict(self, test_server):
        """Empty body values count as absent."""
        client = primp.Client()
        # Two empties: no body at all, must not raise mutual exclusion.
        resp = client.post(f"{test_server}/post", data={}, files={})
        assert resp.status_code == 200
        # Empty content + real json: only json counts.
        resp = client.post(f"{test_server}/post", content=b"", json={"a": 1})
        assert resp.status_code == 200


class TestConnectError:
    """Test ConnectError exception with real scenarios."""

    def test_connection_refused(self):
        """Connection to non-listening port should raise ConnectError."""
        client = primp.Client()
        with pytest.raises(ConnectError):
            client.get("http://localhost:1", timeout=5)

    def test_can_catch_as_request_error(self):
        """ConnectError should be catchable as RequestError."""
        client = primp.Client()
        with pytest.raises(RequestError):
            client.get("http://localhost:1", timeout=0.5)

    def test_can_catch_as_primp_error(self):
        """ConnectError should be catchable as PrimpError."""
        client = primp.Client()
        with pytest.raises(PrimpError):
            client.get("http://localhost:1", timeout=0.5)


class TestTimeoutError:
    """Test TimeoutError exception with real scenarios."""

    def test_request_timeout(self, test_server):
        """Request that exceeds timeout should raise TimeoutError."""
        client = primp.Client()
        # Request a 5 second delay with a 0.5 second timeout
        with pytest.raises(TimeoutError):
            client.get(f"{test_server}/delay/5", timeout=0.5)

    def test_can_catch_as_request_error(self, test_server):
        """TimeoutError should be catchable as RequestError."""
        client = primp.Client()
        with pytest.raises(RequestError):
            client.get(f"{test_server}/delay/5", timeout=0.5)

    def test_can_catch_as_primp_error(self, test_server):
        """TimeoutError should be catchable as PrimpError."""
        client = primp.Client()
        with pytest.raises(PrimpError):
            client.get(f"{test_server}/delay/5", timeout=0.5)


class TestDNSError:
    """Test DNSError exception with real scenarios."""

    def test_nxdomain(self, monkeypatch):
        """Non-resolvable hostname should raise DNSError."""
        monkeypatch.setenv("NO_PROXY", "no-such-host.invalid")
        client = primp.Client()
        with pytest.raises(DNSError):
            # .invalid is a reserved TLD (RFC 6761) guaranteed not to resolve
            client.get("https://no-such-host.invalid", timeout=5)

    def test_can_catch_as_request_error(self):
        """DNSError should be catchable as RequestError."""
        client = primp.Client()
        with pytest.raises(RequestError):
            client.get("https://no-such-host.invalid", timeout=5)

    def test_can_catch_as_primp_error(self):
        """DNSError should be catchable as PrimpError."""
        client = primp.Client()
        with pytest.raises(PrimpError):
            client.get("https://no-such-host.invalid", timeout=5)


class TestDNSTimeoutError:
    """Test DNSTimeoutError, the combined DNSError + TimeoutError exception.

    No live trigger exists (only the 30s cache deadline classifies as both),
    so catchability through both parents and non-shadowing are pinned.
    """

    def test_can_catch_as_dns_error(self):
        """DNSTimeoutError should be catchable as DNSError."""
        with pytest.raises(DNSError):
            raise DNSTimeoutError("dns lookup timed out")

    def test_can_catch_as_timeout_error(self):
        """DNSTimeoutError should be catchable as TimeoutError."""
        with pytest.raises(TimeoutError):
            raise DNSTimeoutError("dns lookup timed out")

    def test_can_catch_as_request_error(self):
        """DNSTimeoutError should be catchable as RequestError."""
        with pytest.raises(RequestError):
            raise DNSTimeoutError("dns lookup timed out")

    def test_can_catch_as_primp_error(self):
        """DNSTimeoutError should be catchable as PrimpError."""
        with pytest.raises(PrimpError):
            raise DNSTimeoutError("dns lookup timed out")

    def test_nxdomain_is_not_dnstimeout(self, monkeypatch):
        """Plain NXDOMAIN should raise DNSError, not DNSTimeoutError."""
        monkeypatch.setenv("NO_PROXY", "no-such-host.invalid")
        client = primp.Client()
        with pytest.raises(DNSError) as exc_info:
            client.get("https://no-such-host.invalid", timeout=5)
        assert not isinstance(exc_info.value, DNSTimeoutError)

    def test_request_timeout_is_not_dnstimeout(self, test_server):
        """A plain request timeout should raise TimeoutError, not DNSTimeoutError."""
        client = primp.Client()
        with pytest.raises(TimeoutError) as exc_info:
            client.get(f"{test_server}/delay/5", timeout=0.5)
        assert not isinstance(exc_info.value, DNSTimeoutError)


class TestStatusError:
    """Test StatusError exception with real scenarios."""

    def test_404_status(self, test_server):
        """HTTP 404 should raise StatusError when raise_for_status is called."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/404")
        with pytest.raises(StatusError):
            response.raise_for_status()

    def test_500_status(self, test_server):
        """HTTP 500 should raise StatusError when raise_for_status is called."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/500")
        with pytest.raises(StatusError):
            response.raise_for_status()

    def test_403_status(self, test_server):
        """HTTP 403 should raise StatusError when raise_for_status is called."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/403")
        with pytest.raises(StatusError):
            response.raise_for_status()

    def test_status_error_has_status_code(self, test_server):
        """StatusError args should contain status code."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/404")
        with pytest.raises(StatusError) as exc_info:
            response.raise_for_status()
        # StatusError args: (status_code, message, url)
        assert exc_info.value.args[0] == 404

    def test_status_error_status_code_500(self, test_server):
        """StatusError args should contain status code for 500."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/500")
        with pytest.raises(StatusError) as exc_info:
            response.raise_for_status()
        assert exc_info.value.args[0] == 500

    def test_can_catch_as_primp_error(self, test_server):
        """StatusError should be catchable as PrimpError."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/404")
        with pytest.raises(PrimpError):
            response.raise_for_status()

    def test_successful_status_no_error(self, test_server):
        """Successful status codes should not raise StatusError."""
        client = primp.Client()
        response = client.get(f"{test_server}/status/200")
        # Should not raise
        response.raise_for_status()


class TestRedirectError:
    """Test RedirectError exception with real scenarios."""

    def test_max_redirects_exceeded(self, test_server):
        """Exceeding max_redirects should raise RedirectError."""
        client = primp.Client(follow_redirects=True, max_redirects=2)
        # Request 10 redirects with max_redirects=2
        with pytest.raises(RedirectError):
            client.get(f"{test_server}/redirect/10")

    def test_can_catch_as_primp_error(self, test_server):
        """RedirectError should be catchable as PrimpError."""
        client = primp.Client(follow_redirects=True, max_redirects=2)
        with pytest.raises(PrimpError):
            client.get(f"{test_server}/redirect/10")

    def test_per_request_follow_redirects_respects_max_redirects(self, test_server):
        """Per-request follow_redirects=True must honor client max_redirects.

        Regression: previously per-request follow_redirects=True silently
        overrode the client's max_redirects with a hard-coded value (20).
        """
        client = primp.Client(follow_redirects=False, max_redirects=2)
        with pytest.raises(RedirectError):
            client.get(f"{test_server}/redirect/10", follow_redirects=True)

    @pytest.mark.asyncio
    async def test_per_request_follow_redirects_respects_max_redirects_async(self, test_server):
        """Per-request follow_redirects=True must honor client max_redirects (async)."""
        client = primp.AsyncClient(follow_redirects=False, max_redirects=2)
        with pytest.raises(RedirectError):
            await client.get(f"{test_server}/redirect/10", follow_redirects=True)


class TestDecodeError:
    """Test DecodeError exception with real scenarios.

    DecodeError is raised when the server returns content with a
    Content-Encoding header (like gzip or deflate) but the actual
    content is not properly encoded. The client automatically decompresses
    based on the Content-Encoding header.
    """

    def test_invalid_gzip_content(self, test_server):
        """Invalid gzip content should raise DecodeError when decompressing."""
        client = primp.Client()
        # The server returns invalid gzip data with Content-Encoding: gzip
        # This should trigger DecodeError when the client tries to decompress
        # The error is raised when accessing the content, not during the request
        response = client.get(f"{test_server}/invalid-gzip")
        with pytest.raises(DecodeError):
            _ = response.content

    def test_invalid_deflate_content(self, test_server):
        """Invalid deflate content should raise DecodeError when decompressing."""
        client = primp.Client()
        # The server returns invalid deflate data with Content-Encoding: deflate
        response = client.get(f"{test_server}/invalid-deflate")
        with pytest.raises(DecodeError):
            _ = response.content

    def test_can_catch_as_primp_error(self, test_server):
        """DecodeError should be catchable as PrimpError."""
        client = primp.Client()
        response = client.get(f"{test_server}/invalid-gzip")
        with pytest.raises(PrimpError):
            _ = response.content

    def test_invalid_json_raises_decode_error(self, test_server):
        """Malformed JSON must raise DecodeError (a PrimpError subclass).

        This guards against regressions where the JSON parser surfaced a
        stdlib `json.JSONDecodeError` (a `ValueError`), which escapes the
        `PrimpError` hierarchy and silently breaks `except PrimpError`.
        """
        client = primp.Client()
        response = client.get(f"{test_server}/invalid-json")
        with pytest.raises(DecodeError):
            _ = response.json()

    def test_invalid_json_catchable_as_primp_error(self, test_server):
        """A JSON parse failure must still be catchable via `except PrimpError`."""
        client = primp.Client()
        response = client.get(f"{test_server}/invalid-json")
        with pytest.raises(PrimpError):
            _ = response.json()

    def test_invalid_json_catchable_as_json_decode_error(self, test_server):
        """A JSON parse failure must also be catchable via `except json.JSONDecodeError`.

        The combined JSONDecodeError inherits from both DecodeError and
        json.JSONDecodeError, so stdlib-style catching still works.
        """
        client = primp.Client()
        response = client.get(f"{test_server}/invalid-json")
        with pytest.raises(json.JSONDecodeError):
            _ = response.json()

    def test_invalid_json_preserves_position_info(self, test_server):
        """A JSON parse failure must preserve .doc, .pos, .lineno, .colno."""
        client = primp.Client()
        response = client.get(f"{test_server}/invalid-json")
        with pytest.raises(DecodeError) as excinfo:
            _ = response.json()
        err = excinfo.value
        assert hasattr(err, "doc"), "JSONDecodeError must have .doc"
        assert hasattr(err, "pos"), "JSONDecodeError must have .pos"
        assert hasattr(err, "lineno"), "JSONDecodeError must have .lineno"
        assert hasattr(err, "colno"), "JSONDecodeError must have .colno"
        # The doc should contain the raw response body
        assert "{not valid json" in err.doc


class TestBodyError:
    """Test BodyError exception.

    BodyError is raised when there's an error with the request or response body,
    such as when streaming a request body that encounters an error, or when
    there's a connection error while reading/writing the body.

    BodyError can be triggered by:
    1. Timeout while reading/writing body
    2. Connection errors while streaming body
    3. Request body stream errors

    Note: DecodeError is raised for transfer encoding errors (like broken chunked encoding),
    not BodyError. BodyError is for lower-level body I/O issues.
    """

    def test_request_body_error_on_closed_connection(self, test_server):
        """Sending a large request body to a server that closes early may trigger BodyError.

        This test attempts to trigger BodyError by sending a large request body to a server
        that closes the connection immediately. Depending on timing, this may result in
        BodyError, RequestError, or no error if the server responds before the body is sent.
        """
        client = primp.Client(timeout=2)
        # Create a large body that will take time to send
        large_body = b"x" * 10_000_000  # 10MB of data
        # The server may close the connection while we're still sending
        # This could trigger either BodyError or RequestError depending on timing
        try:
            response = client.post(f"{test_server}/broken-body", content=large_body)
            # If we get here, the request completed - try to read the response
            _ = response.content
        except BodyError as e:
            assert isinstance(e, PrimpError)


class TestUpgradeError:
    """Test UpgradeError exception.

    UpgradeError is raised when there's an error during HTTP protocol upgrade
    (e.g., WebSocket upgrade). This occurs when calling response.upgrade() on a
    response that indicated a protocol upgrade (101 Switching Protocols) but
    the upgrade handshake failed.

    Note: The upgrade() method is not currently exposed in the Python bindings,
    so UpgradeError cannot be reliably triggered with real HTTP requests.
    Therefore, no real tests are available for this exception type.
    """

    # No tests available - upgrade() is not exposed in Python bindings
    # UpgradeError cannot be reliably triggered with real HTTP requests
    pass


class TestAsyncExceptions:
    """Test exceptions with async client."""

    @pytest.mark.asyncio
    async def test_invalid_url_async(self):
        """Invalid URL should raise BuilderError with async client."""
        client = primp.AsyncClient()
        with pytest.raises(BuilderError):
            await client.get("example.com")

    @pytest.mark.asyncio
    async def test_invalid_header_async(self, test_server):
        """Invalid header should raise BuilderError with async client."""
        client = primp.AsyncClient()
        with pytest.raises(BuilderError):
            await client.get(f"{test_server}/get", headers={"X-Test": "value\nwith-newline"})

    @pytest.mark.asyncio
    async def test_connect_error_async(self):
        """Connection error should raise ConnectError with async client."""
        client = primp.AsyncClient()
        with pytest.raises(ConnectError):
            await client.get("http://localhost:1", timeout=5)

    @pytest.mark.asyncio
    async def test_timeout_error_async(self, test_server):
        """Timeout should raise TimeoutError with async client."""
        client = primp.AsyncClient()
        with pytest.raises(TimeoutError):
            await client.get(f"{test_server}/delay/5", timeout=0.5)

    @pytest.mark.asyncio
    async def test_dns_error_async(self, monkeypatch):
        """Non-resolvable hostname should raise DNSError with async client."""
        monkeypatch.setenv("NO_PROXY", "no-such-host.invalid")
        client = primp.AsyncClient()
        with pytest.raises(DNSError):
            # .invalid is a reserved TLD (RFC 6761) guaranteed not to resolve
            await client.get("https://no-such-host.invalid", timeout=5)

    @pytest.mark.asyncio
    async def test_status_error_async(self, test_server):
        """HTTP error status should raise StatusError with async client."""
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/status/404")
        with pytest.raises(StatusError):
            response.raise_for_status()

    @pytest.mark.asyncio
    async def test_status_error_async_500(self, test_server):
        """HTTP 500 should raise StatusError with async client."""
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/status/500")
        with pytest.raises(StatusError) as exc_info:
            response.raise_for_status()
        assert exc_info.value.args[0] == 500

    @pytest.mark.asyncio
    async def test_redirect_error_async(self, test_server):
        """Exceeding max_redirects should raise RedirectError with async client."""
        client = primp.AsyncClient(follow_redirects=True, max_redirects=2)
        with pytest.raises(RedirectError):
            await client.get(f"{test_server}/redirect/10")

    @pytest.mark.asyncio
    async def test_decode_error_async(self, test_server):
        """Invalid gzip content should raise DecodeError with async client."""
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/invalid-gzip")
        with pytest.raises(DecodeError):
            _ = response.content

    @pytest.mark.asyncio
    async def test_can_catch_as_primp_error_async(self):
        """Exceptions should be catchable as PrimpError with async client."""
        client = primp.AsyncClient()
        with pytest.raises(PrimpError):
            await client.get("example.com")

    @pytest.mark.asyncio
    async def test_body_error_async(self, test_server):
        """Sending a large request body to a server that closes early may trigger BodyError with async client.

        This test attempts to trigger BodyError by sending a large request body to a server
        that closes the connection immediately. Depending on timing, this may result in
        BodyError, RequestError, or no error if the server responds before the body is sent.
        """
        client = primp.AsyncClient(timeout=2)
        # Create a large body that will take time to send
        large_body = b"x" * 10_000_000  # 10MB of data
        # The server may close the connection while we're still sending
        try:
            response = await client.post(f"{test_server}/broken-body", content=large_body)
            _ = response.content
        except (BodyError, RequestError, ConnectError) as e:
            # Any of these errors is acceptable - the server closed the connection
            assert isinstance(e, PrimpError)
