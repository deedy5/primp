"""
Tests for streaming response methods.

This module tests:
- read(): Read all content
- iter_bytes(): Iterate by bytes
- iter_text(): Iterate by text
- iter_lines(): Iterate by lines
- Context manager for streaming
- Manual close for streaming
- Both sync and async streaming
"""

import asyncio
import json
from urllib.parse import urlencode

import pytest

import primp


class TestSyncStreamingRead:
    """Tests for streaming read() method on sync Client."""
    
    def test_sync_client_streaming_read(self, test_server: str) -> None:
        """Test streaming with read() method on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            content = response.read()
            
            assert content is not None
            assert isinstance(content, bytes)
            assert len(content) > 0


class TestSyncStreamingIterBytes:
    """Tests for streaming iter_bytes() method on sync Client."""
    
    def test_sync_client_streaming_iter_bytes(self, test_server: str) -> None:
        """Test streaming with iter_bytes() method on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            chunks = []
            for chunk in response.iter_bytes():
                chunks.append(chunk)
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
    
    def test_sync_client_streaming_iter_bytes_chunk_size(self, test_server: str) -> None:
        """Test streaming with iter_bytes() with custom chunk_size."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            chunks = list(response.iter_bytes(chunk_size=10))
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
                assert len(chunk) <= 10

    def test_sync_iter_bytes_stopiteration_is_idempotent(self, test_server: str) -> None:
        """Regression: calling next() on an iter_bytes iterator repeatedly after
        exhaustion must raise StopIteration every time (not PrimpError).

        The underlying Response is exhausted after the first full drain; a
        BytesIterator without a terminal guard would re-poll the exhausted
        Response and surface a stream_exhausted -> PrimpError instead of a
        clean StopIteration.
        """
        base_url = test_server

        client = primp.Client()

        with client.get(f"{base_url}/stream/3", stream=True) as response:
            it = response.iter_bytes()
            # Drain fully.
            for _ in it:
                pass
            # Every subsequent next() must raise StopIteration, idempotently.
            for _ in range(3):
                with pytest.raises(StopIteration):
                    next(it)

    def test_sync_iter_bytes_partial_buffer_at_eof_is_flushed_and_then_stops(
        self, test_server: str
    ) -> None:
        """A final partial chunk (body not a multiple of chunk_size) must be
        flushed, then StopIteration — not stream_exhausted."""
        base_url = test_server

        client = primp.Client()
        reference = client.get(f"{base_url}/ip")
        body = reference.content
        assert len(body) > 10

        # Guarantee a partial buffer at EOF: body length not a multiple of
        # chunk_size.
        chunk_size = len(body) - 3
        with client.get(f"{base_url}/ip", stream=True) as response:
            chunks = list(response.iter_bytes(chunk_size=chunk_size))

        assert b"".join(chunks) == body

    def test_sync_iterators_after_iterator_consumed_body_raise_stop_iteration(
        self, test_server: str
    ) -> None:
        """A new iterator after a full iterator drain must stop on first
        next() — the exhausted flag is shared with iterators."""
        base_url = test_server

        client = primp.Client()
        with client.get(f"{base_url}/ip", stream=True) as response:
            assert list(response.iter_bytes(chunk_size=4)) != []
            # The body is gone; every fresh iterator must end quietly.
            assert list(response.iter_bytes()) == []
            assert list(response.iter_text()) == []
            assert list(response.iter_lines()) == []

    def test_sync_iter_bytes_partial_buffer_is_flushed_after_external_drain(
        self, test_server: str
    ) -> None:
        """Buffered tail is flushed, not dropped, when an external drain exhausts the body."""
        base_url = test_server

        client = primp.Client()
        reference = client.get(f"{base_url}/ip")
        body = reference.content
        assert len(body) > 10

        chunk_size = len(body) - 3
        with client.get(f"{base_url}/ip", stream=True) as response:
            it = response.iter_bytes(chunk_size=chunk_size)
            first = next(it)
            assert len(first) == chunk_size
            # External drain by a sibling iterator: the core was already
            # polled to the end by `it`, so the sibling hits EOF and sets
            # the shared exhausted flag.
            assert list(response.iter_bytes()) == []
            # The tail buffered in the iterator must be flushed, not dropped.
            tail = next(it)
            assert tail == body[chunk_size:]
            with pytest.raises(StopIteration):
                next(it)

    def test_sync_iter_text_partial_buffer_at_eof(self, test_server: str) -> None:
        """iter_text() with chunk_size larger than the body must flush the
        final partial chunk and then stop cleanly."""
        base_url = test_server

        client = primp.Client()
        with client.get(f"{base_url}/ip", stream=True) as response:
            chunks = list(response.iter_text(chunk_size=100))
        assert "".join(chunks) == client.get(f"{base_url}/ip").text


class TestSyncStreamingIterText:
    """Tests for streaming iter_text() method on sync Client."""
    
    def test_sync_client_streaming_iter_text(self, test_server: str) -> None:
        """Test streaming with iter_text() method on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            text_chunks = []
            for chunk in response.iter_text():
                text_chunks.append(chunk)
            
            assert len(text_chunks) > 0
            for chunk in text_chunks:
                assert isinstance(chunk, str)
    
    def test_sync_client_streaming_iter_text_chunk_size(self, test_server: str) -> None:
        """Test streaming with iter_text() with custom chunk_size."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            chunks = list(response.iter_text(chunk_size=10))
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, str)


class TestSyncStreamingIterTextUtf8Boundary:
    """iter_text() must respect multi-byte UTF-8 boundaries across chunks."""

    def test_sync_iter_text_multibyte_boundary(self, test_server: str) -> None:
        """Sub-character HTTP chunking must not produce U+FFFD."""
        base_url = test_server
        client = primp.Client()
        text = "中文测试abc"

        with client.get(f"{base_url}/utf8-stream?bpc=2", stream=True) as response:
            assert response.status_code == 200
            chunks = list(response.iter_text())

        joined = "".join(chunks)
        assert "\ufffd" not in joined, f"replacement chars emitted: {chunks!r}"
        assert joined == text

    def test_sync_iter_text_multibyte_single_char(self, test_server: str) -> None:
        """A single CJK character split byte-by-byte must decode."""
        base_url = test_server
        client = primp.Client()
        text = "中"

        with client.get(f"{base_url}/utf8-stream?text=%E4%B8%AD&bpc=1", stream=True) as response:
            assert response.status_code == 200
            chunks = list(response.iter_text())

        joined = "".join(chunks)
        assert "\ufffd" not in joined
        assert joined == text


class TestAsyncStreamingIterTextUtf8Boundary:
    """aiter_text() must respect multi-byte UTF-8 boundaries across chunks."""

    @pytest.mark.asyncio
    async def test_async_aiter_text_multibyte_boundary(self, test_server: str) -> None:
        """Async version of the multi-byte boundary regression test."""
        base_url = test_server
        client = primp.AsyncClient()
        text = "中文测试abc"

        async with await client.get(f"{base_url}/utf8-stream?bpc=2", stream=True) as response:
            assert response.status_code == 200
            chunks = []
            async for chunk in response.aiter_text():
                chunks.append(chunk)

        joined = "".join(chunks)
        assert "\ufffd" not in joined, f"replacement chars emitted: {chunks!r}"
        assert joined == text


class TestSyncStreamingIterLines:
    """Tests for streaming iter_lines() method on sync Client."""

    def test_sync_client_streaming_iter_lines(self, test_server: str) -> None:
        """Test streaming with iter_lines() method on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            lines = []
            for line in response.iter_lines():
                lines.append(line)
            
            assert len(lines) == 3
            for i, line in enumerate(lines):
                data = json.loads(line)
                assert data["id"] == i
                assert "message" in data
    
    def test_sync_client_streaming_iter_lines_partial(self, test_server: str) -> None:
        """Test streaming with iter_lines() reading partial data."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            lines = []
            for line in response.iter_lines():
                lines.append(line)
                if len(lines) >= 2:
                    break  # Only read 2 of 5 lines
            
            assert len(lines) == 2


class TestSyncStreamingContextManager:
    """Tests for streaming context manager on sync Client."""
    
    def test_sync_client_streaming_context_manager(self, test_server: str) -> None:
        """Test streaming with context manager on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        # Using context manager
        with client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            lines = list(response.iter_lines())
            assert len(lines) == 3


class TestSyncStreamingManualClose:
    """Tests for streaming with manual close on sync Client."""
    
    def test_sync_client_streaming_manual_close(self, test_server: str) -> None:
        """Test streaming with manual close on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        response = client.get(f"{base_url}/stream/3", stream=True)
        
        try:
            assert response.status_code == 200
            
            lines = []
            for line in response.iter_lines():
                lines.append(line)
                if len(lines) >= 2:
                    break  # Only read 2 of 3 lines
            
            assert len(lines) == 2
        finally:
            response.close()
    
    def test_sync_client_streaming_manual_close_after_full_read(self, test_server: str) -> None:
        """Test manual close after reading all content."""
        base_url = test_server
        
        client = primp.Client()
        
        response = client.get(f"{base_url}/stream/2", stream=True)
        
        try:
            assert response.status_code == 200
            lines = list(response.iter_lines())
            assert len(lines) == 2
        finally:
            response.close()


class TestSyncStreamingNext:
    """Tests for streaming next() method on sync Client."""

    def test_sync_client_streaming_next(self, test_server: str) -> None:
        """Test streaming with next() method on sync Client."""
        base_url = test_server

        client = primp.Client()

        response = client.get(f"{base_url}/stream/3", stream=True)

        try:
            assert response.status_code == 200

            chunks = []
            while True:
                chunk = response.next()
                if chunk is None:
                    break
                chunks.append(chunk)

            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
        finally:
            response.close()

    def test_sync_client_streaming_next_after_exhaustion(self, test_server: str) -> None:
        """Regression: next() must keep returning None after EOF, not raise.

        primp's underlying stream returns a ``stream_exhausted`` error on any
        read after the first end-of-stream, so the binding must remember that
        the body is exhausted and return ``None`` instead of surfacing an error.
        """
        base_url = test_server

        client = primp.Client()
        response = client.get(f"{base_url}/stream/2", stream=True)
        try:
            assert response.status_code == 200

            # Drain the stream.
            while response.next() is not None:
                pass

            # Calls after exhaustion must keep returning None, not raise.
            assert response.next() is None
            assert response.next() is None
        finally:
            response.close()


class TestAsyncStreamingRead:
    """Tests for streaming read() method on AsyncClient."""
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_read(self, test_server: str) -> None:
        """Test streaming with aread() method on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            content = await response.aread()
            
            assert content is not None
            assert isinstance(content, bytes)
            assert len(content) > 0


class TestAsyncStreamingIterBytes:
    """Tests for streaming aiter_bytes() method on AsyncClient."""
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_bytes(self, test_server: str) -> None:
        """Test streaming with aiter_bytes() method on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            chunks = []
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_bytes_chunk_size(self, test_server: str) -> None:
        """Test streaming with aiter_bytes() with custom chunk_size."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            chunks = []
            async for chunk in response.aiter_bytes(chunk_size=10):
                chunks.append(chunk)
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
                assert len(chunk) <= 10

    @pytest.mark.asyncio
    async def test_async_aiter_bytes_stopasynciteration_is_idempotent(
        self, test_server: str
    ) -> None:
        """Regression: repeated __anext__ after exhaustion must raise
        StopAsyncIteration every time (not PrimpError)."""
        base_url = test_server

        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            it = response.aiter_bytes()
            async for _ in it:
                pass
            for _ in range(3):
                with pytest.raises(StopAsyncIteration):
                    await it.__anext__()

    @pytest.mark.asyncio
    async def test_async_aiter_bytes_partial_buffer_at_eof_is_flushed_and_then_stops(
        self, test_server: str
    ) -> None:
        """Async mirror: a final partial chunk must be flushed, then
        StopAsyncIteration."""
        base_url = test_server

        client = primp.AsyncClient()
        reference = await client.get(f"{base_url}/ip")
        body = await reference.aread()
        assert len(body) > 10

        chunk_size = len(body) - 3
        async with await client.get(f"{base_url}/ip", stream=True) as response:
            chunks = [c async for c in response.aiter_bytes(chunk_size=chunk_size)]

        assert b"".join(chunks) == body

    @pytest.mark.asyncio
    async def test_async_aiter_bytes_partial_buffer_is_flushed_after_external_drain(
        self, test_server: str
    ) -> None:
        """Buffered tail is flushed, not dropped, when an external drain exhausts the body."""
        base_url = test_server

        client = primp.AsyncClient()
        reference = await client.get(f"{base_url}/ip")
        body = await reference.aread()
        assert len(body) > 10

        chunk_size = len(body) - 3
        async with await client.get(f"{base_url}/ip", stream=True) as response:
            it = response.aiter_bytes(chunk_size=chunk_size)
            first = await it.__anext__()
            assert len(first) == chunk_size
            # External drain by a sibling iterator: the core was already
            # polled to the end by `it`, so the sibling hits EOF and sets
            # the shared exhausted flag.
            assert [c async for c in response.aiter_bytes()] == []
            # The tail buffered in the iterator must be flushed, not dropped.
            tail = await it.__anext__()
            assert tail == body[chunk_size:]
            with pytest.raises(StopAsyncIteration):
                await it.__anext__()

    @pytest.mark.asyncio
    async def test_async_aiterators_after_iterator_consumed_body_raise_stop_async_iteration(
        self, test_server: str
    ) -> None:
        """A new iterator after a full iterator drain must stop on first
        __anext__ — the exhausted flag is shared with iterators."""
        base_url = test_server

        client = primp.AsyncClient()
        async with await client.get(f"{base_url}/ip", stream=True) as response:
            assert [c async for c in response.aiter_bytes(chunk_size=4)] != []
            assert [c async for c in response.aiter_bytes()] == []
            assert [t async for t in response.aiter_text()] == []
            assert [l async for l in response.aiter_lines()] == []


class TestAsyncStreamingIterText:
    """Tests for streaming aiter_text() method on AsyncClient."""

    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_text(self, test_server: str) -> None:
        """Test streaming with aiter_text() method on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            text_chunks = []
            async for chunk in response.aiter_text():
                text_chunks.append(chunk)
            
            assert len(text_chunks) > 0
            for chunk in text_chunks:
                assert isinstance(chunk, str)
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_text_chunk_size(self, test_server: str) -> None:
        """Test streaming with aiter_text() with custom chunk_size."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            chunks = []
            async for chunk in response.aiter_text(chunk_size=10):
                chunks.append(chunk)
            
            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, str)


class TestAsyncStreamingIterLines:
    """Tests for streaming aiter_lines() method on AsyncClient."""
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_lines(self, test_server: str) -> None:
        """Test streaming with aiter_lines() method on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
            
            assert len(lines) == 3
            for i, line in enumerate(lines):
                data = json.loads(line)
                assert data["id"] == i
                assert "message" in data
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_aiter_lines_partial(self, test_server: str) -> None:
        """Test streaming with aiter_lines() reading partial data."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/5", stream=True) as response:
            assert response.status_code == 200
            
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
                if len(lines) >= 2:
                    break  # Only read 2 of 5 lines
            
            assert len(lines) == 2


class TestIterLinesCharset:
    """iter_lines/aiter_lines must honor the Content-Type charset (finding A2)."""

    def test_sync_iter_lines_honors_charset(self, test_server: str) -> None:
        """iter_lines decodes a latin-1 body with the declared charset."""
        client = primp.Client()
        with client.get(f"{test_server}/latin1", stream=True) as response:
            lines = list(response.iter_lines())
        assert lines == ["café", "naïve line"]

    @pytest.mark.asyncio
    async def test_async_aiter_lines_honors_charset(self, test_server: str) -> None:
        """aiter_lines decodes a latin-1 body with the declared charset."""
        client = primp.AsyncClient()
        async with await client.get(f"{test_server}/latin1", stream=True) as response:
            lines = [line async for line in response.aiter_lines()]
        assert lines == ["café", "naïve line"]


class TestPostDrainIterators:
    """Iterators created after a full-body drain must raise StopIteration on
    the first next(), not PrimpError/stream_exhausted (finding A3)."""

    def test_sync_iterators_after_full_drain_raise_stop_iteration(self, test_server: str) -> None:
        """iter_bytes/iter_text/iter_lines after text() drain end quietly."""
        client = primp.Client()
        response = client.get(f"{test_server}/get")
        response.text
        assert list(response.iter_bytes()) == []
        assert list(response.iter_text()) == []
        assert list(response.iter_lines()) == []

    @pytest.mark.asyncio
    async def test_async_iterators_after_full_drain_raise_stop_async_iteration(
        self, test_server: str
    ) -> None:
        """aiter_bytes/aiter_text/aiter_lines after text() drain end quietly."""
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/get")
        response.text
        assert [c async for c in response.aiter_bytes()] == []
        assert [t async for t in response.aiter_text()] == []
        assert [l async for l in response.aiter_lines()] == []


@pytest.mark.parametrize("kind, expected", [
    ("bytes", [b"caf\xe9\n", b"na\xefve", b" line", b"\n"]),
    ("text", ["café\n", "naïve", " line", "\n"]),
    ("lines", ["café", "naïve line"]),
])
@pytest.mark.parametrize("partial", [False, True])
def test_sync_buffered_iterator_capture(test_server: str, kind: str, expected: list, partial: bool) -> None:
    response = primp.Client().get(f"{test_server}/latin1")
    args = () if kind == "lines" else (5,)
    chunks = getattr(response, f"iter_{kind}")(*args)
    assert [next(chunks)] == expected[:1]
    if not partial:
        assert list(chunks) == expected[1:]
    assert response.content == b"caf\xe9\nna\xefve line\n"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind, expected", [
    ("bytes", [b"caf\xe9\n", b"na\xefve", b" line", b"\n"]),
    ("text", ["café\n", "naïve", " line", "\n"]),
    ("lines", ["café", "naïve line"]),
])
@pytest.mark.parametrize("partial", [False, True])
async def test_async_buffered_iterator_capture(test_server: str, kind: str, expected: list, partial: bool) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/latin1")
    args = () if kind == "lines" else (5,)
    chunks = getattr(response, f"aiter_{kind}")(*args)
    assert [await anext(chunks)] == expected[:1]
    if not partial:
        assert [chunk async for chunk in chunks] == expected[1:]
    assert await response.aread() == b"caf\xe9\nna\xefve line\n"


class TestPreDrainIterators:
    """Iterators created BEFORE a drain must raise Stop* when used AFTER the
    drain by another consumer, never re-poll the exhausted core into a
    PrimpError (finding F8)."""

    def test_sync_bytes_iterator_stale_after_sibling_drain(self, test_server: str) -> None:
        """iter_bytes created first, sibling iterator drains, first stays quiet."""
        client = primp.Client()
        response = client.get(f"{test_server}/stream/3")
        stale = response.iter_bytes()
        other = response.iter_bytes()
        drained = list(other)
        assert len(drained) > 0
        assert list(stale) == []

    def test_sync_text_iterator_stale_after_sibling_drain(self, test_server: str) -> None:
        """iter_text created first, sibling iterator drains, first stays quiet."""
        client = primp.Client()
        response = client.get(f"{test_server}/stream/3")
        stale = response.iter_text()
        other = response.iter_text()
        assert len(list(other)) > 0
        assert list(stale) == []

    def test_sync_bytes_iterator_stale_after_content_drain(self, test_server: str) -> None:
        """iter_bytes created, then content drains, iterator stays quiet."""
        client = primp.Client()
        response = client.get(f"{test_server}/stream/3")
        stale = response.iter_bytes()
        assert response.content
        assert list(stale) == []

    @pytest.mark.asyncio
    async def test_async_bytes_iterator_stale_after_sibling_drain(
        self, test_server: str
    ) -> None:
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/stream/3")
        stale = response.aiter_bytes()
        other = response.aiter_bytes()
        drained = [c async for c in other]
        assert len(drained) > 0
        assert [c async for c in stale] == []

    @pytest.mark.asyncio
    async def test_async_text_iterator_stale_after_sibling_drain(
        self, test_server: str
    ) -> None:
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/stream/3")
        stale = response.aiter_text()
        other = response.aiter_text()
        assert len([t async for t in other]) > 0
        assert [t async for t in stale] == []

    @pytest.mark.asyncio
    async def test_async_bytes_iterator_stale_after_content_drain(
        self, test_server: str
    ) -> None:
        client = primp.AsyncClient()
        response = await client.get(f"{test_server}/stream/3")
        stale = response.aiter_bytes()
        assert response.content
        assert [c async for c in stale] == []

    @pytest.mark.asyncio
    async def test_async_aiter_bit_and_concurrent_aread_does_not_surface_stream_error(
        self, test_server: str
    ) -> None:
        """An iterator created BEFORE a slow drain must not surface
        `stream_exhausted` as a PrimpError when it wakes after the drain
        exhausted the core (TOCTOU: iterator loads the shared flag, then
        polls after the drain set it)."""
        import asyncio

        client = primp.AsyncClient()
        response = await client.get(
            f"{test_server}/stream-delay?text=abcdefghi&bpc=3&delay=0.3",
            stream=True,
        )
        it = response.aiter_bytes(chunk_size=2)
        # Drain stays mid-flight (holding `resp.lock()`, blocked on the slow
        # body) when the iterator's first poll runs.
        drain = asyncio.create_task(response.aread())
        await asyncio.sleep(0.1)
        anext_task = asyncio.create_task(it.__anext__())
        # The drain finishes, exhausting the core and setting the shared
        # ``exhausted`` after the iterator's earlier load.
        await drain
        try:
            result = await asyncio.wait_for(anext_task, timeout=2.0)
            # A partial chunk is fine; never a PrimpError from re-polling.
            assert isinstance(result, bytes)
        except primp.PrimpError:
            raise AssertionError(
                "iterator surfaced PrimpError after concurrent external drain"
                "instead of stopping quietly"
            )
        except StopAsyncIteration:
            pass

    def test_sync_external_drain_keeps_decoder_flush_bounded(self, test_server: str) -> None:
        response = primp.Client().get(f"{test_server}/utf8-stream?text=A%1B%24B&bpc=3", stream=True)
        response.encoding = "iso-2022-jp"
        chunks = response.iter_text(chunk_size=1)
        assert next(chunks) == "A"
        assert response.content == b"B"
        # The iterator saw ESC $ but not B, so flushing emits both � and $.
        assert list(chunks) == ["\ufffd", "$"]


    @pytest.mark.asyncio
    async def test_async_external_drain_keeps_decoder_flush_bounded(self, test_server: str) -> None:
        response = await primp.AsyncClient().get(f"{test_server}/utf8-stream?text=A%1B%24B&bpc=3", stream=True)
        response.encoding = "iso-2022-jp"
        chunks = response.aiter_text(chunk_size=1)
        assert await anext(chunks) == "A"
        assert await response.aread() == b"B"
        assert [chunk async for chunk in chunks] == ["\ufffd", "$"]


    @pytest.mark.parametrize("lines", [False, True])
    def test_sync_external_drain_flushes_incomplete_character(self, test_server: str, lines: bool) -> None:
        response = primp.Client().get(f"{test_server}/utf8-stream?text=a%0A%C3%A9&bpc=3", stream=True)
        chunks = response.iter_lines() if lines else response.iter_text(chunk_size=2)
        assert next(chunks) == ("a" if lines else "a\n")
        assert response.content == b"\xa9"
        assert list(chunks) == ["\ufffd"]


    @pytest.mark.asyncio
    @pytest.mark.parametrize("lines", [False, True])
    async def test_async_external_drain_flushes_incomplete_character(self, test_server: str, lines: bool) -> None:
        response = await primp.AsyncClient().get(f"{test_server}/utf8-stream?text=a%0A%C3%A9&bpc=3", stream=True)
        chunks = response.aiter_lines() if lines else response.aiter_text(chunk_size=2)
        assert await anext(chunks) == ("a" if lines else "a\n")
        assert await response.aread() == b"\xa9"
        assert [chunk async for chunk in chunks] == ["\ufffd"]

    @pytest.mark.asyncio
    async def test_read_ahead_stays_with_original_iterator(self, test_server: str) -> None:
        response = await primp.AsyncClient().get(f"{test_server}/utf8-stream?text=abcdef&bpc=3")
        first = response.aiter_bytes(chunk_size=2)
        assert await anext(first) == b"ab"
        assert b"".join([chunk async for chunk in response.aiter_bytes()]) == b"def"
        assert await anext(first) == b"c"
        assert await response.aread() == b"abcdef"


class TestAsyncStreamingContextManager:
    """Tests for streaming context manager on AsyncClient."""
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_context_manager(self, test_server: str) -> None:
        """Test streaming with context manager on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        # Using async context manager
        async with await client.get(f"{base_url}/stream/3", stream=True) as response:
            assert response.status_code == 200
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
            assert len(lines) == 3


class TestAsyncStreamingManualClose:
    """Tests for streaming with manual close on AsyncClient."""
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_manual_close(self, test_server: str) -> None:
        """Test streaming with manual close on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        response = await client.get(f"{base_url}/stream/3", stream=True)
        
        try:
            assert response.status_code == 200
            
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
                if len(lines) >= 2:
                    break  # Only read 2 of 3 lines
            
            assert len(lines) == 2
        finally:
            await response.aclose()
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_manual_close_after_full_read(self, test_server: str) -> None:
        """Test manual close after reading all content."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        response = await client.get(f"{base_url}/stream/2", stream=True)
        
        try:
            assert response.status_code == 200
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
            assert len(lines) == 2
        finally:
            await response.aclose()

    @pytest.mark.asyncio
    async def test_async_aread_after_aclose_raises_body_error(self, test_server: str) -> None:
        """aread() after aclose() must raise BodyError like sync read() after
        close(), not silently return b''."""
        base_url = test_server

        client = primp.AsyncClient()
        response = await client.get(f"{base_url}/stream/2", stream=True)
        await response.aclose()
        with pytest.raises(primp.BodyError):
            await response.aread()

    def test_sync_read_after_close_raises_body_error(self, test_server: str) -> None:
        """Baseline: sync read() after close() raises BodyError."""
        base_url = test_server

        client = primp.Client()
        response = client.get(f"{base_url}/stream/2", stream=True)
        response.close()
        with pytest.raises(primp.BodyError):
            response.read()


class TestAsyncStreamingAnext:
    """Tests for streaming anext() method on AsyncClient."""

    @pytest.mark.asyncio
    async def test_async_client_streaming_anext(self, test_server: str) -> None:
        """Test streaming with anext() method on AsyncClient."""
        base_url = test_server

        client = primp.AsyncClient()

        response = await client.get(f"{base_url}/stream/3", stream=True)

        try:
            assert response.status_code == 200

            chunks = []
            while True:
                chunk = await response.anext()
                if chunk is None:
                    break
                chunks.append(chunk)

            assert len(chunks) > 0
            for chunk in chunks:
                assert isinstance(chunk, bytes)
        finally:
            await response.aclose()

    @pytest.mark.asyncio
    async def test_async_client_streaming_anext_after_exhaustion(self, test_server: str) -> None:
        """Regression: anext() must keep returning None after EOF, not raise."""
        base_url = test_server

        client = primp.AsyncClient()
        response = await client.get(f"{base_url}/stream/2", stream=True)
        try:
            assert response.status_code == 200

            # Drain the stream.
            while await response.anext() is not None:
                pass

            # Calls after exhaustion must keep returning None, not raise.
            assert await response.anext() is None
            assert await response.anext() is None
        finally:
            await response.aclose()


class TestStreamingLargeResponse:
    """Tests for streaming large responses."""
    
    def test_sync_client_streaming_large(self, test_server: str) -> None:
        """Test streaming a larger response on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        with client.get(f"{base_url}/stream/10", stream=True) as response:
            assert response.status_code == 200
            
            lines = list(response.iter_lines())
            
            assert len(lines) == 10
            for i, line in enumerate(lines):
                data = json.loads(line)
                assert data["id"] == i
    
    @pytest.mark.asyncio
    async def test_async_client_streaming_large(self, test_server: str) -> None:
        """Test streaming a larger response on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        async with await client.get(f"{base_url}/stream/10", stream=True) as response:
            assert response.status_code == 200
            
            lines = []
            async for line in response.aiter_lines():
                lines.append(line)
            
            assert len(lines) == 10
            for i, line in enumerate(lines):
                data = json.loads(line)
                assert data["id"] == i


class TestStreamingNonStreamingFallback:
    """Tests for non-streaming requests (stream=False or default)."""
    
    def test_sync_client_non_streaming(self, test_server: str) -> None:
        """Test non-streaming request on sync Client."""
        base_url = test_server
        
        client = primp.Client()
        
        # Default behavior (no stream parameter)
        response = client.get(f"{base_url}/get")
        
        assert response.status_code == 200
        # Content should be immediately available
        assert response.content is not None
        data = response.json()
        assert data["method"] == "GET"
    
    @pytest.mark.asyncio
    async def test_async_client_non_streaming(self, test_server: str) -> None:
        """Test non-streaming request on AsyncClient."""
        base_url = test_server
        
        client = primp.AsyncClient()
        
        # Default behavior (no stream parameter)
        response = await client.get(f"{base_url}/get")
        
        assert response.status_code == 200
        # Content should be immediately available
        assert response.content is not None
        data = response.json()
        assert data["method"] == "GET"


class TestSyncResponseStreaming:
    """Tests for Response properties on sync Client."""

    def test_stream_response_url(self, test_server: str) -> None:
        """Test Response.url property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.url is not None
            assert "/stream/1" in response.url

    def test_stream_response_status_code(self, test_server: str) -> None:
        """Test Response.status_code property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.status_code == 200

    def test_stream_response_headers(self, test_server: str) -> None:
        """Test Response.headers property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.headers is not None
            assert isinstance(response.headers, dict)

    def test_stream_response_cookies(self, test_server: str) -> None:
        """Test Response.cookies property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/cookies/set?stream_cookie=val", stream=True) as response:
            assert response.cookies is not None
            assert isinstance(response.cookies, dict)

    def test_stream_response_encoding(self, test_server: str) -> None:
        """Test Response.encoding property (getter and setter)."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/1", stream=True) as response:
            if response.encoding is not None:
                assert isinstance(response.encoding, str)
            response.encoding = "utf-8"
            assert response.encoding == "utf-8"

    def test_stream_response_content(self, test_server: str) -> None:
        """Test Response.content property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/2", stream=True) as response:
            content = response.content
            assert content is not None
            assert isinstance(content, bytes)
            assert len(content) > 0

    def test_stream_response_text(self, test_server: str) -> None:
        """Test Response.text property."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/2", stream=True) as response:
            text = response.text
            assert text is not None
            assert isinstance(text, str)
            assert len(text) > 0

    def test_stream_response_raise_for_status_success(self, test_server: str) -> None:
        """Test Response.raise_for_status() for success."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/stream/1", stream=True) as response:
            response.raise_for_status()  # Should not raise

    def test_stream_response_raise_for_status_error(self, test_server: str) -> None:
        """Test Response.raise_for_status() for error status."""
        base_url = test_server
        client = primp.Client()

        with client.get(f"{base_url}/status/404", stream=True) as response:
            with pytest.raises(Exception):
                response.raise_for_status()


class TestAsyncResponseStreaming:
    """Tests for AsyncResponse properties on AsyncClient."""

    @pytest.mark.asyncio
    async def test_async_stream_response_url(self, test_server: str) -> None:
        """Test AsyncResponse.url property."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.url is not None
            assert "/stream/1" in response.url

    @pytest.mark.asyncio
    async def test_async_stream_response_status_code(self, test_server: str) -> None:
        """Test AsyncResponse.status_code property."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_async_stream_response_headers(self, test_server: str) -> None:
        """Test AsyncResponse.headers property."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/1", stream=True) as response:
            assert response.headers is not None
            assert isinstance(response.headers, dict)

    @pytest.mark.asyncio
    async def test_async_stream_response_cookies(self, test_server: str) -> None:
        """Test AsyncResponse.cookies property."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/cookies/set?astream_cookie=val", stream=True) as response:
            assert response.cookies is not None
            assert isinstance(response.cookies, dict)

    @pytest.mark.asyncio
    async def test_async_stream_response_encoding(self, test_server: str) -> None:
        """Test AsyncResponse.encoding property (getter and setter)."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/1", stream=True) as response:
            if response.encoding is not None:
                assert isinstance(response.encoding, str)
            response.encoding = "utf-8"
            assert response.encoding == "utf-8"

    @pytest.mark.asyncio
    async def test_async_stream_response_content(self, test_server: str) -> None:
        """Test AsyncResponse.content property."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/2", stream=True) as response:
            content = await response.aread()
            assert content is not None
            assert isinstance(content, bytes)
            assert len(content) > 0

    @pytest.mark.asyncio
    async def test_async_stream_response_text(self, test_server: str) -> None:
        """Test AsyncResponse.text property via aread()."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/2", stream=True) as response:
            content = await response.aread()
            assert content is not None
            assert isinstance(content, bytes)
            assert len(content) > 0

    @pytest.mark.asyncio
    async def test_async_stream_response_raise_for_status_success(self, test_server: str) -> None:
        """Test AsyncResponse.raise_for_status() for success."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/stream/1", stream=True) as response:
            response.raise_for_status()  # Should not raise

    @pytest.mark.asyncio
    async def test_async_stream_response_raise_for_status_error(self, test_server: str) -> None:
        """Test AsyncResponse.raise_for_status() for error status."""
        base_url = test_server
        client = primp.AsyncClient()

        async with await client.get(f"{base_url}/status/404", stream=True) as response:
            with pytest.raises(Exception):
                response.raise_for_status()


def test_sync_empty_stream_stays_at_eof(test_server: str) -> None:
    response = primp.Client().head(f"{test_server}/get", stream=True)
    assert response.next() is None
    assert response.next() is None


@pytest.mark.asyncio
async def test_async_empty_stream_stays_at_eof(test_server: str) -> None:
    response = await primp.AsyncClient().head(f"{test_server}/get", stream=True)
    assert await response.anext() is None
    assert await response.anext() is None


def test_sync_body_failure_does_not_become_success_on_retry(test_server: str) -> None:
    response = primp.Client().get(f"{test_server}/broken-chunked")
    with pytest.raises(primp.DecodeError):
        _ = response.content
    with pytest.raises(primp.BodyError):
        _ = response.content


@pytest.mark.asyncio
async def test_async_body_failure_does_not_become_success_on_retry(test_server: str) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/broken-chunked")
    with pytest.raises(primp.DecodeError):
        await response.aread()
    with pytest.raises(primp.BodyError):
        await response.aread()


def test_sync_direct_and_iterator_body_failure_stays_error_on_retry(test_server: str) -> None:
    direct = primp.Client().get(f"{test_server}/broken-chunked")
    with pytest.raises(primp.DecodeError):
        while direct.next() is not None:
            pass
    with pytest.raises(primp.BodyError):
        direct.next()

    iterator = primp.Client().get(f"{test_server}/broken-chunked").iter_bytes()
    with pytest.raises(primp.DecodeError):
        list(iterator)
    with pytest.raises(primp.BodyError):
        next(iterator)


@pytest.mark.asyncio
async def test_async_direct_and_iterator_body_failure_stays_error_on_retry(
    test_server: str,
) -> None:
    direct = await primp.AsyncClient().get(f"{test_server}/broken-chunked")
    with pytest.raises(primp.DecodeError):
        while await direct.anext() is not None:
            pass
    with pytest.raises(primp.BodyError):
        await direct.anext()

    iterator = (await primp.AsyncClient().get(f"{test_server}/broken-chunked")).aiter_bytes()
    with pytest.raises(primp.DecodeError):
        [chunk async for chunk in iterator]
    with pytest.raises(primp.BodyError):
        await anext(iterator)


@pytest.mark.parametrize("path", ["latin1", "latin1-opaque-param"])
def test_sync_reset_encoding_after_close(test_server: str, path: str) -> None:
    response = primp.Client().get(f"{test_server}/{path}")
    assert response.text == "café\nnaïve line\n"
    response.encoding = "utf-8"
    response.close()
    response.encoding = None
    assert response.encoding == "windows-1252"
    assert response.text == "café\nnaïve line\n"


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["latin1", "latin1-opaque-param"])
async def test_async_reset_encoding_after_close(test_server: str, path: str) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/{path}")
    await response.aread()
    assert response.text == "café\nnaïve line\n"
    response.encoding = "utf-8"
    await response.aclose()
    response.encoding = None
    assert response.encoding == "windows-1252"
    assert response.text == "café\nnaïve line\n"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["bytes", "text", "lines"])
async def test_cancelled_named_poll_resumes_same_iterator(test_server: str, mode: str) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcd%0Aef&bpc=2&delay=0.5", stream=True
    )
    if mode == "bytes":
        chunks = response.aiter_bytes(chunk_size=2)
        assert await anext(chunks) == b"ab"
        expected = [b"cd", b"\ne", b"f"]
    elif mode == "text":
        chunks = response.aiter_text(chunk_size=4)
        expected = ["abcd", "\nef"]
    else:
        chunks = response.aiter_lines()
        expected = ["abcd", "ef"]
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(anext(chunks), timeout=0.2)
    assert [chunk async for chunk in chunks] == expected


@pytest.mark.parametrize("body", [b'{"count":2}', b'{"count":'])
def test_sync_json_after_partial_iteration(test_server: str, body: bytes) -> None:
    query = urlencode({"text": body, "bpc": 2, "delay": 0})
    response = primp.Client().get(f"{test_server}/stream-delay?{query}")
    assert next(response.iter_bytes(chunk_size=2)) == body[:2]
    if body.endswith(b"}"):
        assert response.json() == {"count": 2}
    else:
        with pytest.raises(primp.JSONDecodeError):
            response.json()
    assert response.content == body


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b'{"count":2}', b'{"count":'])
async def test_async_json_after_partial_iteration(test_server: str, body: bytes) -> None:
    query = urlencode({"text": body, "bpc": 2, "delay": 0})
    response = await primp.AsyncClient().get(f"{test_server}/stream-delay?{query}")
    assert await anext(response.aiter_bytes(chunk_size=2)) == body[:2]
    if body.endswith(b"}"):
        assert response.json() == {"count": 2}
    else:
        with pytest.raises(primp.JSONDecodeError):
            response.json()
    assert response.content == body


def test_sync_direct_live_eof_stays_at_eof(test_server: str) -> None:
    response = primp.Client().get(f"{test_server}/latin1")
    received = bytearray()
    while (chunk := response.next()) is not None:
        received.extend(chunk)
    assert received == b"caf\xe9\nna\xefve line\n"
    assert response.next() is None
    assert response.content == received
    assert response.next() is None
    assert list(response.iter_bytes()) == []


def test_sync_direct_reader_does_not_restart_after_drain(test_server: str) -> None:
    response = primp.Client().get(f"{test_server}/stream-delay?text=abcdef")
    assert response.next() == b"ab"
    assert response.read() == b"abcdef"
    assert response.next() is None
    assert list(response.iter_bytes()) == []


@pytest.mark.asyncio
async def test_async_direct_reader_does_not_restart_after_drain(test_server: str) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/stream-delay?text=abcdef")
    assert await response.anext() == b"ab"
    assert await response.aread() == b"abcdef"
    assert await response.anext() is None
    assert [chunk async for chunk in response.aiter_bytes()] == []


@pytest.mark.asyncio
async def test_async_direct_live_eof_stays_at_eof(test_server: str) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/latin1")
    received = bytearray()
    while (chunk := await response.anext()) is not None:
        received.extend(chunk)
    assert received == b"caf\xe9\nna\xefve line\n"
    assert await response.anext() is None
    assert response.content == received
    assert await response.anext() is None
    assert [chunk async for chunk in response.aiter_bytes()] == []


def test_sync_content_after_empty_live_eof(test_server: str) -> None:
    response = primp.Client().head(f"{test_server}/get")
    assert response.next() is None
    assert response.content == b""


@pytest.mark.asyncio
async def test_async_content_after_empty_live_eof(test_server: str) -> None:
    response = await primp.AsyncClient().head(f"{test_server}/get")
    assert await response.anext() is None
    assert response.content == b""


@pytest.mark.parametrize("kind", ["bytes", "text", "lines"])
def test_sync_content_after_empty_iterator(test_server: str, kind: str) -> None:
    response = primp.Client().head(f"{test_server}/get")
    assert list(getattr(response, f"iter_{kind}")()) == []
    assert response.content == b""


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["bytes", "text", "lines"])
async def test_async_content_after_empty_iterator(test_server: str, kind: str) -> None:
    response = await primp.AsyncClient().head(f"{test_server}/get")
    assert [chunk async for chunk in getattr(response, f"aiter_{kind}")()] == []
    assert response.content == b""


def test_sync_next_after_partial_close_does_not_cache_prefix(test_server: str) -> None:
    response = primp.Client().get(f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.3")
    assert response.next() == b"ab"
    response.close()
    assert response.next() is None
    with pytest.raises(primp.BodyError):
        _ = response.content


@pytest.mark.asyncio
async def test_async_next_after_partial_close_does_not_cache_prefix(test_server: str) -> None:
    response = await primp.AsyncClient().get(f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.3")
    assert await response.anext() == b"ab"
    await response.aclose()
    assert await response.anext() is None
    with pytest.raises(primp.BodyError):
        _ = response.content


@pytest.mark.asyncio
async def test_async_direct_eof_stays_at_eof_after_concurrent_drain(test_server: str) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.3"
    )
    drain = asyncio.create_task(response.aread())
    await asyncio.sleep(0.1)
    pending_next = response.anext()
    assert not drain.done()
    assert await drain == b"abcdef"
    assert await pending_next is None
    assert await response.anext() is None


@pytest.mark.asyncio
async def test_cancelled_streaming_aread_preserves_pulled_bytes(test_server: str) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.5", stream=True
    )
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(response.aread(), timeout=0.2)
    with pytest.raises(primp.BodyError, match="Resume the interrupted body drain"):
        await response.anext()
    for iterator in (response.aiter_bytes(), response.aiter_text(), response.aiter_lines()):
        with pytest.raises(primp.BodyError, match="Resume the interrupted body drain"):
            await anext(iterator)
    assert await response.aread() == b"abcdef"


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True], ids=["deliver", "cancel"])
async def test_streaming_aread_reserved_after_eof_before_delivery(
    test_server: str, monkeypatch: pytest.MonkeyPatch, cancel: bool
) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.01", stream=True
    )
    loop = asyncio.get_running_loop()

    rust_result = loop.create_future()

    class DeferredResult(asyncio.Future):
        def set_result(self, result):
            rust_result.set_result((super().set_result, result))

    # Hold Python delivery after Rust finishes so other readers can try first.
    with monkeypatch.context() as patch:
        patch.setattr(loop, "create_future", lambda: DeferredResult(loop=loop))
        drain = asyncio.create_task(response.aread())

    try:
        deliver, result = await asyncio.wait_for(rust_result, timeout=5)
        assert await response.anext() is None
        with pytest.raises(primp.BodyError):
            await asyncio.wait_for(response.aread(), timeout=5)
        with pytest.raises(primp.BodyError):
            _ = response.content

        deliver(result)
        if cancel:
            # Cancel after the future resolves but before the coroutine resumes.
            drain.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(drain, timeout=5)
            assert await response.aread() == b"abcdef"
        else:
            assert await asyncio.wait_for(drain, timeout=5) == b"abcdef"
    finally:
        if not drain.done():
            drain.cancel()
            with pytest.raises(asyncio.CancelledError):
                await drain

    with pytest.raises(primp.BodyError):
        await response.aread()


@pytest.mark.asyncio
async def test_cancelled_buffered_aread_preserves_pulled_bytes(test_server: str) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.5"
    )
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(response.aread(), timeout=0.2)
    assert await response.aread() == b"abcdef"
    assert response.content == b"abcdef"


@pytest.mark.asyncio
async def test_concurrent_buffered_drains_reuse_complete_body(test_server: str) -> None:
    response = await primp.AsyncClient().get(
        f"{test_server}/stream-delay?text=abcdef&bpc=2&delay=0.05"
    )
    assert await anext(response.aiter_bytes(chunk_size=2)) == b"ab"
    assert await asyncio.gather(response.aread(), response.aread()) == [b"abcdef", b"abcdef"]
    assert response.content == b"abcdef"
