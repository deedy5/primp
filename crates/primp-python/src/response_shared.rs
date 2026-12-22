use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use bytes::{Buf, Bytes};
use encoding_rs::{CoderResult, Decoder, Encoding, UTF_8};
use pyo3::{
    IntoPyObjectExt,
    prelude::*,
    types::{PyBytes, PyDict, PyString},
};
use tokio::sync::Mutex as TMutex;

use crate::client_builder::IndexMapSSR;
use crate::error::{BodyError, DecodeError, PrimpErrorEnum, primp_body_error_to_pyerr};
use crate::traits::HeadersTraits;

#[derive(Default)]
pub(crate) struct BodyCapture {
    streaming: bool,
    partial: Vec<u8>,
    completed: Option<Bytes>,
    streaming_delivery: Weak<()>,
}

impl BodyCapture {
    pub(crate) fn new(streaming: bool) -> Self {
        Self {
            streaming,
            ..Self::default()
        }
    }
}

pub(crate) fn completed_body(capture: &Mutex<BodyCapture>) -> Option<Bytes> {
    capture
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .completed
        .clone()
}

pub(crate) async fn close_body(
    resp: &TMutex<Option<::primp::Response>>,
    captured: &Mutex<BodyCapture>,
) {
    let mut response = resp.lock().await;
    response.take();
    let mut state = captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.partial = Vec::new();
    if state.streaming {
        state.completed = None;
    }
}

fn clear_partial(captured: &Mutex<BodyCapture>) {
    captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .partial = Vec::new();
}

/// Poll and capture under the caller's response lock. A removed response is not EOF.
pub(crate) async fn next_body_chunk(
    response: &mut Option<::primp::Response>,
    captured: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
) -> PyResult<Option<Bytes>> {
    let Some(response) = response.as_mut() else {
        return Ok(None);
    };
    if exhausted.load(Ordering::Acquire) {
        return Ok(None);
    }
    {
        let state = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.streaming && !state.partial.is_empty() {
            return Err(BodyError::new_err(
                "Resume the interrupted body drain or close the response",
            ));
        }
    }
    let chunk = poll_body_chunk(response, captured).await?;
    capture_chunk(captured, exhausted, chunk.as_deref());
    Ok(chunk)
}

async fn poll_body_chunk(
    response: &mut ::primp::Response,
    captured: &Mutex<BodyCapture>,
) -> PyResult<Option<Bytes>> {
    response.chunk().await.map_err(|error| {
        clear_partial(captured);
        primp_body_error_to_pyerr(error)
    })
}

fn capture_chunk(captured: &Mutex<BodyCapture>, exhausted: &AtomicBool, chunk: Option<&[u8]>) {
    let mut state = captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !state.streaming {
        if let Some(chunk) = chunk {
            state.partial.extend_from_slice(chunk);
        } else {
            state.completed = Some(Bytes::from(std::mem::take(&mut state.partial)));
        }
    }
    if chunk.is_none() {
        exhausted.store(true, Ordering::Release);
    }
}

/// Byte index just past the n-th char of `s`.
///
/// Used by text iterators to split buffered text at exact char boundaries,
/// so multi-byte UTF-8 is never split mid-sequence.
pub fn chars_to_byte_pos(s: &str, n: usize) -> usize {
    s.char_indices().nth(n).map(|(i, _)| i).unwrap_or(s.len())
}

#[derive(Default)]
struct DecodedText {
    text: String,
    consumed: usize,
    line_scanned: usize,
}

impl DecodedText {
    fn remaining(&self) -> &str {
        &self.text[self.consumed..]
    }

    fn push_str(&mut self, text: &str) {
        // Compact only when the consumed prefix pays for moving the tail.
        if self.consumed >= self.remaining().len() {
            self.text.drain(..self.consumed);
            self.consumed = 0;
        }
        self.text.push_str(text);
    }

    fn take_chars(&mut self, count: usize) -> String {
        let end = chars_to_byte_pos(self.remaining(), count);
        let chunk = self.remaining()[..end].to_owned();
        self.advance(end);
        chunk
    }

    fn take_line(&mut self) -> Option<String> {
        let remaining = self.remaining();
        let Some(end) = remaining[self.line_scanned..].find('\n') else {
            self.line_scanned = remaining.len();
            return None;
        };
        let end = self.line_scanned + end;
        let line = remaining[..end].trim_end_matches('\r').to_owned();
        self.advance(end + 1);
        Some(line)
    }

    fn advance(&mut self, count: usize) {
        self.consumed += count;
        self.line_scanned = 0;
        if self.consumed == self.text.len() {
            *self = Self::default();
        }
    }

    fn take_rest(&mut self) -> String {
        self.text.drain(..std::mem::take(&mut self.consumed));
        self.line_scanned = 0;
        std::mem::take(&mut self.text)
    }
}

pub(crate) struct TextDecoder {
    decoder: Decoder,
    input: Bytes,
    decoded: DecodedText,
    chunk_size: Option<usize>,
    char_count: usize,
    finished: bool,
}

impl TextDecoder {
    pub(crate) fn new(encoding: &str, chunk_size: Option<usize>) -> Self {
        let encoding = Encoding::for_label(encoding.as_bytes()).unwrap_or(UTF_8);
        Self {
            decoder: encoding.new_decoder(),
            input: Bytes::new(),
            decoded: DecodedText::default(),
            chunk_size,
            char_count: 0,
            finished: false,
        }
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.finished
    }

    pub(crate) fn set_input(&mut self, input: Option<Bytes>) {
        debug_assert!(self.input.is_empty());
        if let Some(data) = input {
            self.input = data;
        } else {
            let mut out = [0; 64];
            self.decode(&mut out, true);
            self.finished = true;
        }
    }

    pub(crate) fn next(&mut self) -> Option<String> {
        match self.chunk_size {
            Some(chunk_size) => self.next_text(chunk_size),
            None => self.next_line(),
        }
    }

    fn next_text(&mut self, chunk_size: usize) -> Option<String> {
        while self.char_count < chunk_size && !self.input.is_empty() {
            self.decode_next_block();
        }
        if self.char_count >= chunk_size {
            self.char_count -= chunk_size;
            return Some(self.decoded.take_chars(chunk_size));
        }
        if self.finished && self.char_count > 0 {
            self.char_count = 0;
            return Some(self.decoded.take_rest());
        }
        None
    }

    fn next_line(&mut self) -> Option<String> {
        loop {
            if let Some(line) = self.decoded.take_line() {
                return Some(line);
            }
            if self.input.is_empty() {
                return (self.finished && !self.decoded.remaining().is_empty())
                    .then(|| self.decoded.take_rest());
            }
            self.decode_next_block();
        }
    }

    fn decode_next_block(&mut self) {
        let mut out = [0; 8192];
        self.decode(&mut out, false);
    }

    fn decode(&mut self, out: &mut [u8], last: bool) {
        let (result, read, written, _) = self.decoder.decode_to_utf8(&self.input, out, last);
        debug_assert!(!last || result == CoderResult::InputEmpty);
        debug_assert!(last || read > 0);
        if read == self.input.len() {
            self.input = Bytes::new();
        } else {
            self.input.advance(read);
        }
        // encoding_rs always emits valid UTF-8.
        let decoded = unsafe { std::str::from_utf8_unchecked(&out[..written]) };
        if self.chunk_size.is_some() {
            self.char_count += decoded.chars().count();
        }
        self.decoded.push_str(decoded);
    }
}

/// Upper bound for user `chunk_size` (1 GiB).
pub(crate) const MAX_CHUNK_SIZE: usize = 1 << 30; // 1 GiB

/// Validate a user-supplied `chunk_size` (bytes for `iter_bytes`, chars for
/// `iter_text`). Returns a `String` message so callers can build a PyErr
/// without the GIL; the crate never panics on numeric input.
pub(crate) fn parse_chunk_size(chunk_size: Option<usize>) -> Result<usize, String> {
    let size = chunk_size.unwrap_or(8192);
    if size == 0 {
        return Err("chunk_size must be greater than 0".to_string());
    }
    if size > MAX_CHUNK_SIZE {
        return Err(format!("chunk_size must be at most {MAX_CHUNK_SIZE}"));
    }
    Ok(size)
}

/// Raise HTTPError for 4xx/5xx.
pub(crate) fn status_reason(status_code: u16) -> &'static str {
    http::StatusCode::from_u16(status_code)
        .ok()
        .and_then(|c| c.canonical_reason())
        .unwrap_or(if status_code < 600 {
            "Error"
        } else {
            "Unknown Error"
        })
}

/// Raise HTTPError for 4xx/5xx.
pub fn raise_for_status(status_code: u16, url: &str) -> PyResult<()> {
    if status_code >= 400 {
        let reason = status_reason(status_code);
        return Err(PyErr::from(PrimpErrorEnum::HttpStatus(
            status_code,
            reason.to_string(),
            url.to_string(),
        )));
    }
    Ok(())
}

/// Read response body bytes, blocking on the Tokio runtime.
fn read_body_bytes<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    captured: &Mutex<BodyCapture>,
    streaming: bool,
    exhausted: &AtomicBool,
    py: Python<'py>,
) -> PyResult<Bytes> {
    let runtime = crate::get_runtime(py)?;
    py.detach(|| runtime.block_on(drain_body(resp, captured, streaming, exhausted)))
}

pub(crate) async fn drain_body(
    resp: &TMutex<Option<::primp::Response>>,
    captured: &Mutex<BodyCapture>,
    streaming: bool,
    exhausted: &AtomicBool,
) -> PyResult<Bytes> {
    if streaming {
        let mut state = prepare_streaming_drain(resp, captured, exhausted).await?;
        return state.completed.take().ok_or_else(body_unavailable);
    }
    let mut response = resp.lock().await;
    if exhausted.load(Ordering::Acquire) {
        return completed_body(captured).ok_or_else(body_unavailable);
    }
    loop {
        if next_body_chunk(&mut response, captured, exhausted)
            .await?
            .is_none()
        {
            break;
        }
    }
    completed_body(captured).ok_or_else(body_unavailable)
}

/// Reserve the completed bytes while Python is waiting to deliver them.
/// Only the Python continuation keeps the reservation alive.
pub(crate) async fn reserve_streaming_drain(
    resp: &TMutex<Option<::primp::Response>>,
    captured: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    delivery: Weak<()>,
) -> PyResult<()> {
    let mut state = prepare_streaming_drain(resp, captured, exhausted).await?;
    state.streaming_delivery = delivery;
    Ok(())
}

async fn prepare_streaming_drain<'a>(
    resp: &TMutex<Option<::primp::Response>>,
    captured: &'a Mutex<BodyCapture>,
    exhausted: &AtomicBool,
) -> PyResult<MutexGuard<'a, BodyCapture>> {
    let mut response = resp.lock().await;
    let body = response.as_mut().ok_or_else(body_unavailable)?;
    if exhausted.load(Ordering::Acquire) {
        let state = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.completed.is_some() && state.streaming_delivery.strong_count() == 0 {
            return Ok(state);
        }
        return Err(body_unavailable());
    }
    loop {
        let chunk = poll_body_chunk(body, captured).await?;
        let mut state = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match chunk {
            Some(chunk) => state.partial.extend_from_slice(&chunk),
            None => {
                state.completed = Some(std::mem::take(&mut state.partial).into());
                exhausted.store(true, Ordering::Release);
                return Ok(state);
            }
        }
    }
}

pub(crate) fn take_streaming_drain(
    captured: &Mutex<BodyCapture>,
    delivery: &Arc<()>,
) -> PyResult<Bytes> {
    let mut state = captured
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.streaming_delivery.as_ptr() != Arc::as_ptr(delivery) {
        return Err(body_unavailable());
    }
    state.streaming_delivery = Weak::new();
    state.completed.take().ok_or_else(body_unavailable)
}

fn body_unavailable() -> PyErr {
    BodyError::new_err("Response body already consumed or moved")
}

/// Get response content as bytes, using cache for non-streaming.
pub fn get_content<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    content_cache: &mut Option<Py<PyBytes>>,
    captured: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    streaming: bool,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyBytes>> {
    if !streaming {
        if let Some(content) = content_cache {
            return Ok(content.clone_ref(py).into_bound(py));
        }
    }
    let bytes = read_body_bytes(resp, captured, streaming, exhausted, py)?;
    let content = PyBytes::new(py, &bytes);

    if !streaming {
        *content_cache = Some(content.clone().unbind());
    }
    Ok(content)
}

/// Get response text content.
pub fn text<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    content_cache: &mut Option<Py<PyBytes>>,
    encoding_label: &str,
    drained: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    streaming: bool,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyString>> {
    let content = get_content(resp, content_cache, drained, exhausted, streaming, py)?;
    decode_text(content.as_bytes(), encoding_label).into_pyobject_or_pyerr(py)
}

fn decode_text<'a>(bytes: &'a [u8], encoding_label: &str) -> Cow<'a, str> {
    let encoding = Encoding::for_label(encoding_label.as_bytes()).unwrap_or(UTF_8);
    encoding.decode(bytes).0
}

/// Parse response body as JSON.
pub fn parse_json<'py>(raw_bytes: &[u8], py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    jiter::PythonParse::default()
        .python_parse(py, raw_bytes)
        .map_err(|e| {
            // Raise a combined JSONDecodeError (subclass of both DecodeError
            // and json.JSONDecodeError) so JSON parse failures are catchable
            // via both `except PrimpError` and `except json.JSONDecodeError`,
            // matching the `requests` library pattern. Falls back to plain
            // DecodeError if the combined type cannot be retrieved.
            let build = || -> PyResult<PyErr> {
                let primp_mod = py.import("primp")?;
                let err_type = primp_mod.getattr("JSONDecodeError")?;
                let msg = e.to_string();
                let doc = String::from_utf8_lossy(raw_bytes).to_string();
                let char_pos =
                    String::from_utf8_lossy(raw_bytes.get(..e.index).unwrap_or(raw_bytes))
                        .chars()
                        .count();
                let instance = err_type.call1((msg, doc, char_pos))?;
                Ok(PyErr::from_value(instance))
            };
            build().unwrap_or_else(|_| {
                DecodeError::new_err(format!("Invalid JSON: {e} (near byte {})", e.index))
            })
        })
}

/// Get response headers from cache or response.
pub fn get_headers<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    headers_cache: &mut Option<IndexMapSSR>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    if let Some(headers) = headers_cache {
        return headers.clone().into_pyobject(py);
    }

    let r = Arc::clone(resp);
    let runtime = crate::get_runtime(py)?;
    let headers: IndexMapSSR = py.detach(|| {
        runtime.block_on(async {
            let guard = r.lock().await;
            match guard.as_ref() {
                Some(r) => Ok(r.headers().to_indexmap()),
                None => Err(BodyError::new_err(
                    "Response body already consumed or moved",
                )),
            }
        })
    })?;

    let py_dict = headers.clone().into_pyobject(py)?;
    *headers_cache = Some(headers);
    Ok(py_dict)
}

/// Get response cookies from cache or response.
pub fn get_cookies<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    cookies_cache: &mut Option<IndexMapSSR>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    if let Some(cookies) = cookies_cache {
        return cookies.clone().into_pyobject(py);
    }

    let r = Arc::clone(resp);
    let runtime = crate::get_runtime(py)?;
    let cookies: IndexMapSSR = py.detach(|| {
        runtime.block_on(async {
            let guard = r.lock().await;
            match guard.as_ref() {
                Some(r) => Ok(crate::extract_cookies_to_indexmap(r.headers())),
                None => Err(BodyError::new_err(
                    "Response body already consumed or moved",
                )),
            }
        })
    })?;

    let py_dict = cookies.clone().into_pyobject(py)?;
    *cookies_cache = Some(cookies);
    Ok(py_dict)
}

/// Get HTML converted to Markdown.
pub fn text_markdown<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    content_cache: &mut Option<Py<PyBytes>>,
    encoding_label: &str,
    drained: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    streaming: bool,
    py: Python<'py>,
) -> PyResult<String> {
    let content = get_content(resp, content_cache, drained, exhausted, streaming, py)?;
    let decoded = decode_text(content.as_bytes(), encoding_label);
    let text = py.detach(|| {
        html2text::from_read(decoded.as_bytes(), 100)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.to_string()))
    })?;
    Ok(text)
}

/// Get HTML converted to plain text.
pub fn text_plain<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    content_cache: &mut Option<Py<PyBytes>>,
    encoding_label: &str,
    drained: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    streaming: bool,
    py: Python<'py>,
) -> PyResult<String> {
    use html2text::{from_read_with_decorator, render::TrivialDecorator};
    let content = get_content(resp, content_cache, drained, exhausted, streaming, py)?;
    let decoded = decode_text(content.as_bytes(), encoding_label);
    let text = py.detach(|| {
        from_read_with_decorator(decoded.as_bytes(), 100, TrivialDecorator::new())
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.to_string()))
    })?;
    Ok(text)
}

/// Get HTML converted to rich text.
pub fn text_rich<'py>(
    resp: &Arc<TMutex<Option<::primp::Response>>>,
    content_cache: &mut Option<Py<PyBytes>>,
    encoding_label: &str,
    drained: &Mutex<BodyCapture>,
    exhausted: &AtomicBool,
    streaming: bool,
    py: Python<'py>,
) -> PyResult<String> {
    use html2text::{from_read_with_decorator, render::RichDecorator};
    let content = get_content(resp, content_cache, drained, exhausted, streaming, py)?;
    let decoded = decode_text(content.as_bytes(), encoding_label);
    let text = py.detach(|| {
        from_read_with_decorator(decoded.as_bytes(), 100, RichDecorator::new())
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyValueError, _>(e.to_string()))
    })?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::{MAX_CHUNK_SIZE, chars_to_byte_pos, parse_chunk_size};

    #[test]
    fn n_zero_is_zero() {
        assert_eq!(chars_to_byte_pos("hello", 0), 0);
    }

    #[test]
    fn ascii_byte_index_matches_char_index() {
        assert_eq!(chars_to_byte_pos("hello", 1), 1);
        assert_eq!(chars_to_byte_pos("hello", 3), 3);
        assert_eq!(chars_to_byte_pos("hello", 5), 5);
    }

    #[test]
    fn n_beyond_len_returns_str_len() {
        assert_eq!(chars_to_byte_pos("hi", 10), 2);
    }

    #[test]
    fn n_exactly_len_returns_str_len() {
        assert_eq!(chars_to_byte_pos("hi", 2), 2);
    }

    #[test]
    fn multibyte_chars_skip_extra_bytes() {
        // "héllo" — 'é' is 2 bytes in UTF-8, total 6 bytes for 5 chars.
        let s = "héllo";
        assert_eq!(s.len(), 6);
        assert_eq!(chars_to_byte_pos(s, 1), 1);
        assert_eq!(chars_to_byte_pos(s, 2), 3);
        assert_eq!(chars_to_byte_pos(s, 5), 6);
    }

    #[test]
    fn four_byte_chars_skip_three_extra_bytes() {
        // "a😀b" — '😀' is 4 bytes in UTF-8, total 6 bytes for 3 chars.
        let s = "a😀b";
        assert_eq!(s.len(), 6);
        assert_eq!(chars_to_byte_pos(s, 1), 1);
        assert_eq!(chars_to_byte_pos(s, 2), 5);
        assert_eq!(chars_to_byte_pos(s, 3), 6);
    }

    #[test]
    fn empty_string() {
        assert_eq!(chars_to_byte_pos("", 0), 0);
        assert_eq!(chars_to_byte_pos("", 5), 0);
    }

    #[test]
    fn chunk_size_defaults_to_8192() {
        assert_eq!(parse_chunk_size(None).unwrap(), 8192);
    }

    #[test]
    fn chunk_size_zero_rejected() {
        let err = parse_chunk_size(Some(0)).unwrap_err();
        assert!(err.contains("greater than 0"), "unexpected error: {err}");
    }

    #[test]
    fn chunk_size_above_cap_rejected() {
        let err = parse_chunk_size(Some(1 << 40)).unwrap_err();
        assert!(err.contains("at most"), "unexpected error: {err}");
    }

    #[test]
    fn chunk_size_at_cap_accepted() {
        assert_eq!(
            parse_chunk_size(Some(MAX_CHUNK_SIZE)).unwrap(),
            MAX_CHUNK_SIZE
        );
    }

    #[test]
    fn chunk_size_just_below_cap_accepted() {
        assert_eq!(
            parse_chunk_size(Some(MAX_CHUNK_SIZE - 1)).unwrap(),
            MAX_CHUNK_SIZE - 1
        );
    }

    #[test]
    fn status_reasons_come_from_raise_for_status() {
        // Regression for 9-entry table returning "Error" for 429/418/etc.
        // Exercises the production helper used by `raise_for_status`.
        use super::status_reason;
        assert_eq!(status_reason(429), "Too Many Requests");
        assert_eq!(status_reason(418), "I'm a teapot");
        assert_eq!(status_reason(408), "Request Timeout");
        assert_eq!(status_reason(413), "Payload Too Large");
        assert_eq!(status_reason(425), "Too Early");
        assert_eq!(status_reason(431), "Request Header Fields Too Large");
        assert_eq!(status_reason(451), "Unavailable For Legal Reasons");
        assert_eq!(status_reason(404), "Not Found");
        assert_eq!(status_reason(500), "Internal Server Error");
        assert_eq!(status_reason(599), "Error");
        assert_eq!(status_reason(600), "Unknown Error");
    }

    #[test]
    fn body_capture_completes_only_at_eof() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        use super::{BodyCapture, capture_chunk, completed_body};

        let capture = Mutex::new(BodyCapture::default());
        let exhausted = AtomicBool::new(false);
        capture_chunk(&capture, &exhausted, Some(b"ab"));
        assert_eq!(completed_body(&capture), None);
        assert!(!exhausted.load(Ordering::Acquire));
        capture_chunk(&capture, &exhausted, Some(b"cd"));
        capture_chunk(&capture, &exhausted, None);
        assert_eq!(completed_body(&capture).as_deref(), Some(&b"abcd"[..]));
        assert!(exhausted.load(Ordering::Acquire));
    }

    #[test]
    fn decoded_text_takes_chars_lines_and_rest() {
        use super::DecodedText;

        let mut text = DecodedText::default();
        text.push_str("h\u{e9}llo\r\nworld");
        assert_eq!(text.take_chars(2), "h\u{e9}");
        assert_eq!(text.take_line().as_deref(), Some("llo"));
        assert_eq!(text.take_rest(), "world");
    }

    #[tokio::test]
    async fn next_body_chunk_captures_until_clean_eof() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        use super::{BodyCapture, completed_body, next_body_chunk};

        let mut response = Some(::primp::Response::from(http::Response::new(
            "hello".to_string(),
        )));
        let capture = Mutex::new(BodyCapture::default());
        let exhausted = AtomicBool::new(false);
        assert_eq!(
            next_body_chunk(&mut response, &capture, &exhausted)
                .await
                .unwrap()
                .as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(
            next_body_chunk(&mut response, &capture, &exhausted)
                .await
                .unwrap(),
            None
        );
        assert!(exhausted.load(Ordering::Acquire));
        assert_eq!(completed_body(&capture).as_deref(), Some(&b"hello"[..]));
        assert_eq!(
            next_body_chunk(&mut response, &capture, &exhausted)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn close_body_releases_incomplete_capture() {
        use super::{BodyCapture, close_body, completed_body, next_body_chunk};
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;
        use tokio::sync::Mutex as TMutex;

        let response = TMutex::new(Some(::primp::Response::from(http::Response::new(
            "prefix".to_string(),
        ))));
        let captured = Mutex::new(BodyCapture::default());
        let exhausted = AtomicBool::new(false);
        {
            let mut body = response.lock().await;
            next_body_chunk(&mut body, &captured, &exhausted)
                .await
                .unwrap();
        }
        assert_eq!(captured.lock().unwrap().partial, b"prefix");
        close_body(&response, &captured).await;
        assert!(response.lock().await.is_none());
        assert_eq!(captured.lock().unwrap().partial.capacity(), 0);
        assert!(completed_body(&captured).is_none());
    }

    #[tokio::test]
    async fn drain_body_caches_buffered_body() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;

        use tokio::sync::Mutex as TMutex;

        use super::{BodyCapture, drain_body};

        let response = TMutex::new(Some(::primp::Response::from(http::Response::new(
            "hello".to_string(),
        ))));
        let captured = Mutex::new(BodyCapture::default());
        let exhausted = AtomicBool::new(false);
        assert_eq!(
            drain_body(&response, &captured, false, &exhausted)
                .await
                .unwrap()
                .as_ref(),
            b"hello"
        );
        assert_eq!(
            drain_body(&response, &captured, false, &exhausted)
                .await
                .unwrap()
                .as_ref(),
            b"hello"
        );
    }

    #[test]
    fn raise_for_status_propagates_canonical_reason() {
        // `raise_for_status` delegates to production `status_reason`; this
        // exercises the real function (needs interpreter for PyErr).
        pyo3::Python::initialize();
        pyo3::Python::attach(|_| {
            let err = super::raise_for_status(429, "http://example.com/").unwrap_err();
            let msg = format!("{err:?}");
            assert!(
                msg.contains("Too Many Requests"),
                "missing reason in {msg:?}"
            );
            assert!(super::raise_for_status(200, "http://example.com/").is_ok());
        });
    }
}
