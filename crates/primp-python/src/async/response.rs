use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyString},
    PyErr,
};
use tokio::sync::Mutex as TMutex;

use crate::client_builder::IndexMapSSR;
use crate::r#async::bridge::BridgeTaskError;
use crate::response_shared::{self, BodyCapture, TextDecoder};
use crate::traits::HeadersTraits;

#[pyclass]
struct FinishStreamingDrain {
    captured: Arc<Mutex<BodyCapture>>,
    delivery: Arc<()>,
}

#[pymethods]
impl FinishStreamingDrain {
    fn __call__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let body = response_shared::take_streaming_drain(&self.captured, &self.delivery)?;
        Ok(PyBytes::new(py, &body))
    }
}

/// An async HTTP response, supporting buffered and streaming modes.
#[pyclass]
pub struct AsyncResponse {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    _content: Option<Py<PyBytes>>,
    /// Buffered body shared by drains, getters and iterators.
    _drained: Arc<std::sync::Mutex<BodyCapture>>,
    encoding: Cow<'static, str>,
    default_encoding: &'static str,
    _headers: Option<IndexMapSSR>,
    _cookies: Option<IndexMapSSR>,
    #[pyo3(get)]
    pub url: String,
    #[pyo3(get)]
    pub status_code: u16,
    streaming: bool,
    /// Set once the body is fully consumed, so further calls return `None`
    /// instead of re-polling the exhausted stream.
    exhausted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl AsyncResponse {
    pub fn new(resp: ::primp::Response, url: String, status_code: u16) -> Self {
        // Eagerly extract headers, cookies, and encoding from the response
        // (same as the sync path) so property accesses don't need to re-lock.
        let headers = resp.headers().to_indexmap();
        let cookies = crate::extract_cookies_to_indexmap(resp.headers());
        let encoding = crate::utils::extract_encoding(resp.headers()).name();
        AsyncResponse {
            resp: Arc::new(TMutex::new(Some(resp))),
            _content: None,
            _drained: Arc::new(std::sync::Mutex::new(BodyCapture::new(false))),
            encoding: Cow::Borrowed(encoding),
            default_encoding: encoding,
            _headers: Some(headers),
            _cookies: Some(cookies),
            url,
            status_code,
            streaming: false,
            exhausted: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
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
        AsyncResponse {
            resp: Arc::new(TMutex::new(Some(resp))),
            _content: None,
            _drained: Arc::new(std::sync::Mutex::new(BodyCapture::new(true))),
            encoding: Cow::Borrowed(encoding),
            default_encoding: encoding,
            _headers: Some(headers),
            _cookies: Some(cookies),
            url,
            status_code,
            streaming: true,
            exhausted: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

#[pymethods]
impl AsyncResponse {
    /// Get response content as bytes (sync - blocks until content is read)
    #[getter]
    fn get_content<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyBytes>> {
        response_shared::get_content(
            &self.resp,
            &mut self._content,
            &self._drained,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    /// Get character encoding (sync)
    #[getter]
    fn get_encoding(&self) -> &str {
        &self.encoding
    }

    /// Set character encoding
    #[setter]
    fn set_encoding(&mut self, encoding: Option<String>) -> PyResult<()> {
        self.encoding = encoding.map_or(Cow::Borrowed(self.default_encoding), Cow::Owned);
        Ok(())
    }

    /// Get response text (sync - blocks until content is read)
    #[getter]
    fn text<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyString>> {
        response_shared::text(
            &self.resp,
            &mut self._content,
            &self.encoding,
            &self._drained,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    /// Get response headers (sync)
    #[getter]
    fn get_headers<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyDict>> {
        response_shared::get_headers(&self.resp, &mut self._headers, py)
    }

    /// Get response cookies (sync)
    #[getter]
    fn get_cookies<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyDict>> {
        response_shared::get_cookies(&self.resp, &mut self._cookies, py)
    }

    /// Get HTML converted to Markdown (sync)
    #[getter]
    fn text_markdown(&mut self, py: Python<'_>) -> PyResult<String> {
        response_shared::text_markdown(
            &self.resp,
            &mut self._content,
            &self.encoding,
            &self._drained,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    /// Get HTML converted to plain text (sync)
    #[getter]
    fn text_plain(&mut self, py: Python<'_>) -> PyResult<String> {
        response_shared::text_plain(
            &self.resp,
            &mut self._content,
            &self.encoding,
            &self._drained,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    /// Get HTML converted to rich text (sync)
    #[getter]
    fn text_rich(&mut self, py: Python<'_>) -> PyResult<String> {
        response_shared::text_rich(
            &self.resp,
            &mut self._content,
            &self.encoding,
            &self._drained,
            &self.exhausted,
            self.streaming,
            py,
        )
    }

    /// Parse response body as JSON (sync)
    fn json<'rs>(&mut self, py: Python<'rs>) -> PyResult<Bound<'rs, PyAny>> {
        let content = self.get_content(py)?;
        response_shared::parse_json(content.as_bytes(), py)
    }

    /// Raise HTTPError for 4xx/5xx status codes (sync)
    fn raise_for_status(&self) -> PyResult<()> {
        response_shared::raise_for_status(self.status_code, &self.url)
    }

    /// Read remaining content into memory (async)
    fn aread<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::{future_into_coroutine, future_into_coroutine_with_finish};
        let resp = Arc::clone(&self.resp);
        let exhausted = Arc::clone(&self.exhausted);
        let drained = Arc::clone(&self._drained);
        if self.streaming {
            let delivery = Arc::new(());
            let reservation = Arc::downgrade(&delivery);
            let finish = Py::new(
                py,
                FinishStreamingDrain {
                    captured: Arc::clone(&drained),
                    delivery,
                },
            )?
            .into_any();
            return future_into_coroutine_with_finish(
                py,
                async move {
                    response_shared::reserve_streaming_drain(
                        &resp,
                        &drained,
                        &exhausted,
                        reservation,
                    )
                    .await
                },
                Some(finish),
            );
        }
        future_into_coroutine(py, async move {
            response_shared::drain_body(&resp, &drained, false, &exhausted)
                .await
                .map(|bytes| bytes.to_vec())
        })
    }

    #[pyo3(signature = (chunk_size=None))]
    fn aiter_bytes(&self, chunk_size: Option<usize>) -> PyResult<AsyncBytesIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let resp = Arc::clone(&self.resp);
        Ok(AsyncBytesIterator::new(
            resp,
            chunk_size,
            Arc::clone(&self.exhausted),
            Arc::clone(&self._drained),
        ))
    }

    #[pyo3(signature = (chunk_size=None))]
    fn aiter_text(&self, chunk_size: Option<usize>) -> PyResult<AsyncTextIterator> {
        let chunk_size = response_shared::parse_chunk_size(chunk_size)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let resp = Arc::clone(&self.resp);
        let encoding = &self.encoding;
        Ok(AsyncTextIterator::new(
            resp,
            encoding,
            chunk_size,
            Arc::clone(&self.exhausted),
            Arc::clone(&self._drained),
        ))
    }

    fn aiter_lines(&self) -> PyResult<AsyncLinesIterator> {
        let resp = Arc::clone(&self.resp);
        let encoding = &self.encoding;
        Ok(AsyncLinesIterator::new(
            resp,
            encoding,
            Arc::clone(&self.exhausted),
            Arc::clone(&self._drained),
        ))
    }

    fn anext<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;
        let resp = Arc::clone(&self.resp);
        let exhausted = Arc::clone(&self.exhausted);
        let captured = Arc::clone(&self._drained);
        future_into_coroutine(py, async move {
            let mut response = resp.lock().await;
            response_shared::next_body_chunk(&mut response, &captured, &exhausted)
                .await
                .map(|chunk| chunk.map(|bytes| bytes.to_vec()))
        })
    }

    fn aclose<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let resp = Arc::clone(&self.resp);
        let captured = Arc::clone(&self._drained);
        let future = async move {
            response_shared::close_body(&resp, &captured).await;
            Ok::<(), PyErr>(())
        };

        future_into_coroutine(py, future)
    }

    /// Async context manager entry
    fn __aenter__<'py>(slf: PyRef<'_, Self>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let slf_py: Py<AsyncResponse> = Py::from(slf);
        let future = async move { Ok::<Py<AsyncResponse>, PyErr>(slf_py) };
        future_into_coroutine(py, future)
    }

    /// Async context manager exit
    fn __aexit__<'py>(
        &mut self,
        py: Python<'py>,
        _exc_type: Option<Bound<'py, PyAny>>,
        _exc_value: Option<Bound<'py, PyAny>>,
        _traceback: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let resp = Arc::clone(&self.resp);
        let captured = Arc::clone(&self._drained);
        let future = async move {
            response_shared::close_body(&resp, &captured).await;
            Ok::<bool, PyErr>(false)
        };

        future_into_coroutine(py, future)
    }
}

/// Async iterator over byte chunks from a streaming response.
#[pyclass]
pub struct AsyncBytesIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    chunk_size: usize,
    buffer: Arc<TMutex<Vec<u8>>>,
    exhausted: Arc<std::sync::atomic::AtomicBool>,
    done: Arc<TMutex<bool>>,
    captured: Arc<std::sync::Mutex<BodyCapture>>,
}

impl AsyncBytesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        chunk_size: usize,
        exhausted: Arc<std::sync::atomic::AtomicBool>,
        captured: Arc<std::sync::Mutex<BodyCapture>>,
    ) -> Self {
        AsyncBytesIterator {
            resp,
            chunk_size,
            buffer: Arc::new(TMutex::new(Vec::new())),
            done: Arc::new(TMutex::new(false)),
            exhausted,
            captured,
        }
    }
}

#[pymethods]
impl AsyncBytesIterator {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let resp = Arc::clone(&self.resp);
        let chunk_size = self.chunk_size;
        let buffer = Arc::clone(&self.buffer);
        let done = Arc::clone(&self.done);
        let exhausted = Arc::clone(&self.exhausted);
        let captured = self.captured.clone();

        let future = async move {
            let mut buffer = buffer.lock().await;
            let mut done = done.lock().await;
            let at_eof = exhausted.load(Ordering::Relaxed);
            if buffer.is_empty() && !*done && !at_eof {
                let mut resp = resp.lock().await;
                *buffer = response_shared::next_body_chunk(&mut resp, &captured, &exhausted)
                    .await
                    .map_err(BridgeTaskError::Ready)?
                    .map_or_else(Vec::new, |bytes| bytes.to_vec());
            }
            if buffer.is_empty() {
                *done = true;
                return Err(BridgeTaskError::Ready(PyErr::new::<
                    pyo3::exceptions::PyStopAsyncIteration,
                    _,
                >("Stream exhausted")));
            }

            if at_eof {
                Ok(std::mem::take(&mut *buffer))
            } else {
                let len = buffer.len().min(chunk_size);
                Ok(buffer.drain(..len).collect::<Vec<_>>())
            }
        };

        future_into_coroutine(py, future)
    }
}

/// Async iterator over text chunks from a streaming response.
#[pyclass]
pub struct AsyncTextIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    decoder: Arc<TMutex<TextDecoder>>,
    exhausted: Arc<std::sync::atomic::AtomicBool>,
    captured: Arc<std::sync::Mutex<BodyCapture>>,
}

impl AsyncTextIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        chunk_size: usize,
        exhausted: Arc<std::sync::atomic::AtomicBool>,
        captured: Arc<std::sync::Mutex<BodyCapture>>,
    ) -> Self {
        AsyncTextIterator {
            resp,
            decoder: Arc::new(TMutex::new(TextDecoder::new(encoding, Some(chunk_size)))),
            exhausted,
            captured,
        }
    }
}

#[pymethods]
impl AsyncTextIterator {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let resp = Arc::clone(&self.resp);
        let decoder = Arc::clone(&self.decoder);
        let exhausted = Arc::clone(&self.exhausted);
        let captured = self.captured.clone();

        future_into_coroutine(py, async move {
            next_decoded(&decoder, &resp, &captured, &exhausted).await
        })
    }
}

/// Async iterator over lines from a streaming response.
#[pyclass]
pub struct AsyncLinesIterator {
    resp: Arc<TMutex<Option<::primp::Response>>>,
    decoder: Arc<TMutex<TextDecoder>>,
    exhausted: Arc<std::sync::atomic::AtomicBool>,
    captured: Arc<std::sync::Mutex<BodyCapture>>,
}

impl AsyncLinesIterator {
    fn new(
        resp: Arc<TMutex<Option<::primp::Response>>>,
        encoding: &str,
        exhausted: Arc<std::sync::atomic::AtomicBool>,
        captured: Arc<std::sync::Mutex<BodyCapture>>,
    ) -> Self {
        AsyncLinesIterator {
            resp,
            decoder: Arc::new(TMutex::new(TextDecoder::new(encoding, None))),
            exhausted,
            captured,
        }
    }
}

#[pymethods]
impl AsyncLinesIterator {
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __anext__<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        use crate::r#async::bridge::future_into_coroutine;

        let resp = Arc::clone(&self.resp);
        let decoder = Arc::clone(&self.decoder);
        let exhausted = Arc::clone(&self.exhausted);
        let captured = self.captured.clone();

        future_into_coroutine(py, async move {
            next_decoded(&decoder, &resp, &captured, &exhausted).await
        })
    }
}

async fn next_decoded(
    decoder: &TMutex<TextDecoder>,
    resp: &TMutex<Option<::primp::Response>>,
    captured: &std::sync::Mutex<BodyCapture>,
    exhausted: &AtomicBool,
) -> Result<String, BridgeTaskError> {
    let mut decoder = decoder.lock().await;
    loop {
        if let Some(text) = decoder.next() {
            return Ok(text);
        }
        if decoder.is_finished() {
            return Err(BridgeTaskError::Ready(
                pyo3::exceptions::PyStopAsyncIteration::new_err("Stream exhausted"),
            ));
        }
        let input = if exhausted.load(Ordering::Relaxed) {
            None
        } else {
            let mut resp = resp.lock().await;
            response_shared::next_body_chunk(&mut resp, captured, exhausted)
                .await
                .map_err(BridgeTaskError::Ready)?
        };
        decoder.set_input(input);
    }
}
