use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pyo3::{
    IntoPyObjectExt,
    prelude::*,
    types::{PyBytes, PyDict, PyString},
};
use tokio::sync::Mutex as TMutex;

use crate::client_builder::IndexMapSSR;
use crate::response_shared::{self, TextDecoder};

/// An HTTP response, supporting buffered (body cached after first read) and
/// streaming (consumed per read, iterable) modes.
#[pyclass]
pub struct Response {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    _content: Option<Py<PyBytes>>,
    encoding: Cow<'static, str>,
    default_encoding: &'static str,
    _headers: Option<IndexMapSSR>,
    _cookies: Option<IndexMapSSR>,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    status_code: u16,
    streaming: bool,
    /// Set once the body is fully consumed (by any drain), so further calls
    /// return `None` instead of re-polling the exhausted stream. Shared with
    /// the iterators so new iterators also end quietly.
    exhausted: Arc<AtomicBool>,
}

impl Response {
    pub fn new(
        resp: ::primp::Response,
        url: String,
        status_code: u16,
        headers: IndexMapSSR,
        cookies: IndexMapSSR,
        encoding: &'static str,
    ) -> Self {
        Response {
            resp: Arc::new(TMutex::new(Some(resp))),
            _content: None,
            encoding: Cow::Borrowed(encoding),
            default_encoding: encoding,
            _headers: Some(headers),
            _cookies: Some(cookies),
            url,
            status_code,
            streaming: false,
            exhausted: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn new_streaming(
        resp: ::primp::Response,
        url: String,
        status_code: u16,
        encoding: &'static str,
        headers: IndexMapSSR,
        cookies: IndexMapSSR,
    ) -> Self {
        Response {
            resp: Arc::new(TMutex::new(Some(resp))),
            _content: None,
            encoding: Cow::Borrowed(encoding),
            default_encoding: encoding,
            _headers: Some(headers),
            _cookies: Some(cookies),
            url,
            status_code,
            streaming: true,
            exhausted: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn next_chunk(&self) -> Result<Option<Vec<u8>>, PyErr> {
        let resp = Arc::clone(&self.resp);
        let mut resp_guard = resp.lock().await;
        // `Response::chunk()` already skips empty HTTP/2 DATA frames.
        response_shared::next_body_chunk(&mut resp_guard, &self.exhausted)
            .await
            .map(|chunk| chunk.map(|data| data.to_vec()))
    }
}

#[pymethods]
impl Response {
    #[getter]
    fn get_content<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyBytes>> {
        let content =
            response_shared::get_content(&self.resp, &mut self._content, self.streaming, py)?;
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(content)
    }

    #[getter]
    fn get_encoding(&self) -> &str {
        &self.encoding
    }

    #[setter]
    fn set_encoding(&mut self, encoding: Option<String>) -> PyResult<()> {
        // Raw bytes are cached; decoded text is not — `text()` re-decodes
        // on every call using the current encoding. Setting this
        // between two `text` calls re-decodes the same bytes with the new
        // encoding, matching the Python `requests` library. `None` falls
        // back to the `Content-Type` encoding on the next read.
        self.encoding = encoding.map_or(Cow::Borrowed(self.default_encoding), Cow::Owned);
        Ok(())
    }

    #[getter]
    fn text<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyString>> {
        let text = response_shared::text(
            &self.resp,
            &mut self._content,
            &self.encoding,
            self.streaming,
            py,
        )?;
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(text)
    }

    fn json<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyAny>> {
        // The body is fully drained by get_content before parsing, so mark
        // exhausted even when the JSON parse fails — a later next() must not
        // re-poll the exhausted core (which would raise stream_exhausted).
        self.exhausted.store(true, Ordering::Relaxed);
        let json = response_shared::json(&self.resp, &mut self._content, self.streaming, py)?;
        Ok(json)
    }

    #[getter]
    fn get_headers<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyDict>> {
        response_shared::get_headers(&self.resp, &mut self._headers, py)
    }

    #[getter]
    fn get_cookies<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyDict>> {
        response_shared::get_cookies(&self.resp, &mut self._cookies, py)
    }

    #[getter]
    fn text_markdown(&mut self, py: Python<'_>) -> PyResult<String> {
        let text =
            response_shared::text_markdown(&self.resp, &mut self._content, self.streaming, py)?;
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(text)
    }

    #[getter]
    fn text_plain(&mut self, py: Python<'_>) -> PyResult<String> {
        let text = response_shared::text_plain(&self.resp, &mut self._content, self.streaming, py)?;
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(text)
    }

    #[getter]
    fn text_rich(&mut self, py: Python<'_>) -> PyResult<String> {
        let text = response_shared::text_rich(&self.resp, &mut self._content, self.streaming, py)?;
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(text)
    }

    fn raise_for_status(&self) -> PyResult<()> {
        response_shared::raise_for_status(self.status_code, &self.url)
    }

    fn read<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyBytes>> {
        let content =
            response_shared::get_content(&self.resp, &mut self._content, self.streaming, py)?;
        // `get_content` drains the underlying stream; mark the response
        // exhausted so a subsequent `next()` returns `None` instead of
        // re-polling the exhausted core (which would surface
        // `stream_exhausted` -> `PrimpError`).
        self.exhausted.store(true, Ordering::Relaxed);
        Ok(content)
    }

    #[pyo3(signature = (chunk_size=None))]
    fn iter_bytes(&self, chunk_size: Option<usize>) -> PyResult<BytesIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        Ok(BytesIterator::new(
            Arc::clone(&self.resp),
            chunk_size,
            Arc::clone(&self.exhausted),
        ))
    }

    #[pyo3(signature = (chunk_size=None))]
    fn iter_text(&self, chunk_size: Option<usize>) -> PyResult<TextIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        Ok(TextIterator::new(
            Arc::clone(&self.resp),
            &self.encoding,
            chunk_size,
            Arc::clone(&self.exhausted),
        ))
    }

    fn iter_lines(&self) -> PyResult<LinesIterator> {
        Ok(LinesIterator::new(
            Arc::clone(&self.resp),
            &self.encoding,
            Arc::clone(&self.exhausted),
        ))
    }

    fn next<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyBytes>>> {
        let runtime = crate::get_runtime(py)?;
        let chunk = py.detach(|| runtime.block_on(self.next_chunk()))?;
        Ok(chunk.map(|data| PyBytes::new(py, &data)))
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        let resp = Arc::clone(&self.resp);
        let runtime = crate::get_runtime(py)?;
        py.detach(|| {
            runtime.block_on(async {
                let mut resp_guard = resp.lock().await;
                resp_guard.take();
            })
        });
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__<'rs>(
        &mut self,
        _exc_type: Option<Bound<'rs, PyAny>>,
        _exc_value: Option<Bound<'rs, PyAny>>,
        _traceback: Option<Bound<'rs, PyAny>>,
        py: Python<'rs>,
    ) -> PyResult<bool> {
        self.close(py)?;
        Ok(false)
    }
}

/// Iterator over byte chunks from a streaming response.
#[pyclass]
pub struct BytesIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    chunk_size: usize,
    buffer: Vec<u8>,
    /// Shared with the Response: set when the stream ends, so a new
    /// iterator created after this one finished also stops quietly.
    exhausted: Arc<AtomicBool>,
    /// Set once the stream ends and the buffer is flushed, so repeated
    /// `__next__` calls after the end raise `StopIteration` idempotently
    /// without re-polling the exhausted `Response`.
    done: bool,
}

impl BytesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        chunk_size: usize,
        exhausted: Arc<AtomicBool>,
    ) -> Self {
        BytesIterator {
            resp,
            chunk_size,
            // Grow lazily; a 2 GiB eager reserve could abort.
            // Catch unwinds before FFI.
            buffer: Vec::new(),
            // An iterator created after the response was fully drained
            // (content/read/text/json, or a previous iterator) must raise
            // StopIteration on the first `__next__`, not re-poll the
            // exhausted core (which would surface `stream_exhausted` ->
            // `PrimpError`).
            done: exhausted.load(Ordering::Relaxed),
            exhausted,
        }
    }
}

#[pymethods]
impl BytesIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyBytes>>> {
        // A drain by another consumer since creation must stop us quietly, not re-poll.
        if self.exhausted.load(Ordering::Relaxed) {
            self.done = true;
        }
        if self.done {
            if !self.buffer.is_empty() {
                let result: Vec<u8> = std::mem::take(&mut self.buffer);
                return Ok(Some(PyBytes::new(py, &result)));
            }
            return Err(pyo3::exceptions::PyStopIteration::new_err(
                "Stream exhausted",
            ));
        }
        if self.buffer.len() >= self.chunk_size {
            let chunk: Vec<u8> = self.buffer.drain(..self.chunk_size).collect();
            return Ok(Some(PyBytes::new(py, &chunk)));
        }

        let resp = Arc::clone(&self.resp);
        let runtime = crate::get_runtime(py)?;
        // `Response::chunk()` already skips empty HTTP/2 DATA frames.
        let chunk: Option<Vec<u8>> = py.detach(|| {
            runtime.block_on(async {
                let mut resp_guard = resp.lock().await;
                response_shared::next_body_chunk(&mut resp_guard, &self.exhausted)
                    .await
                    .map(|chunk| chunk.map(|data| data.to_vec()))
            })
        })?;

        match chunk {
            Some(data) => {
                self.buffer.extend_from_slice(&data);
                if self.buffer.len() >= self.chunk_size {
                    let result: Vec<u8> = self.buffer.drain(..self.chunk_size).collect();
                    Ok(Some(PyBytes::new(py, &result)))
                } else if !self.buffer.is_empty() {
                    let result: Vec<u8> = std::mem::take(&mut self.buffer);
                    Ok(Some(PyBytes::new(py, &result)))
                } else {
                    // Empty DATA-like chunk: treat as end of stream. Use the
                    // same guard as the EOF branch so a fresh iterator also
                    // stops quietly instead of re-polling the stream.
                    self.done = true;
                    self.exhausted.store(true, Ordering::Relaxed);
                    Err(pyo3::exceptions::PyStopIteration::new_err(
                        "Stream exhausted",
                    ))
                }
            }
            None => {
                // EOF: flush the partial buffer, then set the
                // per-iterator guard AND the shared Response flag so any
                // later iterator also stops quietly.
                self.done = true;
                self.exhausted.store(true, Ordering::Relaxed);
                if !self.buffer.is_empty() {
                    let result: Vec<u8> = std::mem::take(&mut self.buffer);
                    Ok(Some(PyBytes::new(py, &result)))
                } else {
                    Err(pyo3::exceptions::PyStopIteration::new_err(
                        "Stream exhausted",
                    ))
                }
            }
        }
    }
}

/// Iterator over text chunks from a streaming response.
#[pyclass]
pub struct TextIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    decoder: TextDecoder,
    exhausted: Arc<AtomicBool>,
}

impl TextIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        chunk_size: usize,
        exhausted: Arc<AtomicBool>,
    ) -> Self {
        TextIterator {
            resp,
            decoder: TextDecoder::new(encoding, Some(chunk_size)),
            exhausted,
        }
    }
}

#[pymethods]
impl TextIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyString>>> {
        next_decoded(
            &mut self.decoder,
            &self.resp,
            &self.exhausted,
            py,
        )
    }
}

/// Iterator over lines from a streaming response.
#[pyclass]
pub struct LinesIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    decoder: TextDecoder,
    exhausted: Arc<AtomicBool>,
}

impl LinesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        exhausted: Arc<AtomicBool>,
    ) -> Self {
        LinesIterator {
            resp,
            decoder: TextDecoder::new(encoding, None),
            exhausted,
        }
    }
}

#[pymethods]
impl LinesIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyString>>> {
        next_decoded(
            &mut self.decoder,
            &self.resp,
            &self.exhausted,
            py,
        )
    }
}

fn next_decoded<'py>(
    decoder: &mut TextDecoder,
    resp: &TMutex<Option<::primp::Response>>,
    exhausted: &AtomicBool,
    py: Python<'py>,
) -> PyResult<Option<Bound<'py, PyString>>> {
    loop {
        if let Some(text) = decoder.next() {
            return Ok(Some(text.into_pyobject_or_pyerr(py)?));
        }
        if decoder.is_finished() {
            return Err(pyo3::exceptions::PyStopIteration::new_err(
                "Stream exhausted",
            ));
        }
        let input = if exhausted.load(Ordering::Relaxed) {
            None
        } else {
            let runtime = crate::get_runtime(py)?;
            py.detach(|| {
                runtime.block_on(async {
                    let mut resp = resp.lock().await;
                    response_shared::next_body_chunk(&mut resp, exhausted).await
                })
            })?
        };
        decoder.set_input(input);
    }
}

#[cfg(test)]
mod tests {
    use encoding_rs::UTF_8;

    /// `iter_bytes(1 << 30)` must not pre-reserve 2 GiB (alloc may panic).
    #[test]
    fn bytes_iterator_reserves_no_memory_at_cap() {
        use super::BytesIterator;
        let resp = std::sync::Arc::new(tokio::sync::Mutex::new(None::<::primp::Response>));
        let exhausted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let it = BytesIterator::new(resp, 1 << 30, exhausted);
        assert!(it.buffer.is_empty());
    }

    /// Backs the 64-byte EOF-flush buffer in the shared `TextDecoder`.
    #[test]
    fn eof_buffer_is_sufficient_for_stuck_state() {
        // Force a stuck state via a truncated UTF-8 sequence.
        let mut dec = UTF_8.new_decoder();
        let mut scratch = [0u8; 4];
        let _ = dec.decode_to_utf8(b"\xE2\x82", &mut scratch, false);

        let mut eof_buf = [0u8; 64];
        let (_result, _read, written, _replaced) = dec.decode_to_utf8(&[], &mut eof_buf, true);
        assert!(written <= eof_buf.len(), "EOF flush wrote {written} bytes");
        assert!(
            written <= 4,
            "EOF flush emitted more than expected: {written}"
        );
        let s = std::str::from_utf8(&eof_buf[..written]).expect("valid utf-8");
        assert!(
            s.chars().any(|c| c == '\u{FFFD}'),
            "expected a U+FFFD in EOF output"
        );
    }
}
