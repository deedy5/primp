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
use crate::response_shared::{self, BodyCapture, TextDecoder};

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
    captured: Arc<std::sync::Mutex<BodyCapture>>,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    status_code: u16,
    streaming: bool,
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
            captured: Arc::default(),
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
            captured: Arc::default(),
            url,
            status_code,
            streaming: true,
            exhausted: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn next_chunk(&self) -> Result<Option<bytes::Bytes>, PyErr> {
        let resp = Arc::clone(&self.resp);
        let mut resp_guard = resp.lock().await;
        // `Response::chunk()` already skips empty HTTP/2 DATA frames.
        response_shared::next_body_chunk(
            &mut resp_guard,
            (!self.streaming).then_some(self.captured.as_ref()),
            &self.exhausted,
        )
        .await
    }
}

#[pymethods]
impl Response {
    #[getter]
    fn get_content<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyBytes>> {
        response_shared::get_content(
            &self.resp,
            &mut self._content,
            &self.captured,
            &self.exhausted,
            self.streaming,
            py,
        )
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
        response_shared::text(
            &self.resp,
            &mut self._content,
            &self.encoding,
            &self.captured,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    fn json<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyAny>> {
        let content = self.get_content(py)?;
        response_shared::parse_json(content.as_bytes(), py)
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
        response_shared::text_markdown(
            &self.resp,
            &mut self._content,
            &self.captured,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    #[getter]
    fn text_plain(&mut self, py: Python<'_>) -> PyResult<String> {
        response_shared::text_plain(
            &self.resp,
            &mut self._content,
            &self.captured,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    #[getter]
    fn text_rich(&mut self, py: Python<'_>) -> PyResult<String> {
        response_shared::text_rich(
            &self.resp,
            &mut self._content,
            &self.captured,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    fn raise_for_status(&self) -> PyResult<()> {
        response_shared::raise_for_status(self.status_code, &self.url)
    }

    fn read<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyBytes>> {
        self.get_content(py)
    }

    #[pyo3(signature = (chunk_size=None))]
    fn iter_bytes(&self, chunk_size: Option<usize>) -> PyResult<BytesIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        Ok(BytesIterator::new(
            Arc::clone(&self.resp),
            chunk_size,
            Arc::clone(&self.exhausted),
            if self.streaming {
                None
            } else {
                Some(Arc::clone(&self.captured))
            },
        ))
    }

    #[pyo3(signature = (chunk_size=None))]
    fn iter_text(&self, chunk_size: Option<usize>) -> PyResult<TextIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let encoding = &self.encoding;
        Ok(TextIterator::new(
            Arc::clone(&self.resp),
            encoding,
            chunk_size,
            Arc::clone(&self.exhausted),
            if self.streaming {
                None
            } else {
                Some(Arc::clone(&self.captured))
            },
        ))
    }

    fn iter_lines(&self) -> PyResult<LinesIterator> {
        let encoding = &self.encoding;
        Ok(LinesIterator::new(
            Arc::clone(&self.resp),
            encoding,
            Arc::clone(&self.exhausted),
            if self.streaming {
                None
            } else {
                Some(Arc::clone(&self.captured))
            },
        ))
    }

    fn next<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyBytes>>> {
        let runtime = crate::get_runtime(py)?;
        let chunk = py.detach(|| runtime.block_on(self.next_chunk()))?;
        Ok(chunk.map(|data| PyBytes::new(py, &data)))
    }

    fn close(&mut self, py: Python<'_>) -> PyResult<()> {
        let runtime = crate::get_runtime(py)?;
        py.detach(|| runtime.block_on(response_shared::close_body(&self.resp, &self.captured)));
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
    exhausted: Arc<AtomicBool>,
    done: bool,
    captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
}

impl BytesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        chunk_size: usize,
        exhausted: Arc<AtomicBool>,
        captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
    ) -> Self {
        BytesIterator {
            resp,
            chunk_size,
            buffer: Vec::new(),
            done: false,
            exhausted,
            captured,
        }
    }
}

#[pymethods]
impl BytesIterator {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'rs>(&mut self, py: Python<'rs>) -> PyResult<Option<Bound<'rs, PyBytes>>> {
        let exhausted = self.exhausted.load(Ordering::Relaxed);
        if self.buffer.is_empty() && !self.done && !exhausted {
            let runtime = crate::get_runtime(py)?;
            self.buffer = py
                .detach(|| {
                    runtime.block_on(async {
                        let mut resp = self.resp.lock().await;
                        response_shared::next_body_chunk(
                            &mut resp,
                            self.captured.as_deref(),
                            &self.exhausted,
                        )
                        .await
                    })
                })?
                .map_or_else(Vec::new, |bytes| bytes.to_vec());
        }
        if self.buffer.is_empty() {
            self.done = true;
            return Ok(None);
        }
        let chunk: Vec<_> = if exhausted {
            std::mem::take(&mut self.buffer)
        } else {
            self.buffer
                .drain(..self.buffer.len().min(self.chunk_size))
                .collect()
        };
        Ok(Some(PyBytes::new(py, &chunk)))
    }
}

/// Iterator over text chunks from a streaming response.
#[pyclass]
pub struct TextIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    decoder: TextDecoder,
    exhausted: Arc<AtomicBool>,
    captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
}

impl TextIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        chunk_size: usize,
        exhausted: Arc<AtomicBool>,
        captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
    ) -> Self {
        TextIterator {
            resp,
            decoder: TextDecoder::new(encoding, Some(chunk_size)),
            exhausted,
            captured,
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
            self.captured.as_deref(),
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
    captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
}

impl LinesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        exhausted: Arc<AtomicBool>,
        captured: Option<Arc<std::sync::Mutex<BodyCapture>>>,
    ) -> Self {
        LinesIterator {
            resp,
            decoder: TextDecoder::new(encoding, None),
            exhausted,
            captured,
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
            self.captured.as_deref(),
            &self.exhausted,
            py,
        )
    }
}

fn next_decoded<'py>(
    decoder: &mut TextDecoder,
    resp: &TMutex<Option<::primp::Response>>,
    captured: Option<&std::sync::Mutex<BodyCapture>>,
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
                    response_shared::next_body_chunk(&mut resp, captured, exhausted).await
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
        let it = BytesIterator::new(resp, 1 << 30, exhausted, None);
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
