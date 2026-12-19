//! WebSocket client (RFC 6455) built on the HTTP upgrade path.
//!
//! The handshake is an ordinary HTTP/1.1 request with `Upgrade: websocket`,
//! so it inherits everything the client already does: TLS and browser
//! impersonation, proxies, cookies, and default headers. Once the server
//! answers `101 Switching Protocols`, the connection is upgraded and spoken
//! to as WebSocket frames.
//!
//! # Example
//!
//! ```no_run
//! # use primp::Error;
//! # async fn run() -> Result<(), Error> {
//! let client = primp::Client::builder().build()?;
//! let mut ws = client.websocket("wss://echo.websocket.org").send().await?;
//!
//! ws.send_text("hello").await?;
//! if let Some(msg) = ws.recv().await? {
//!     println!("{msg:?}");
//! }
//! ws.close().await?;
//! # Ok(())
//! # }
//! ```
//!
//! Incoming pings are answered with a pong automatically and pongs are
//! consumed silently, so [`WebSocket::recv`] only yields data and close
//! messages.
//!
//! # Optional
//!
//! Requires the `websocket` feature.

use std::fmt;
use std::io;

use base64::prelude::BASE64_STANDARD;
use base64::Engine as _;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::{CONNECTION, UPGRADE};
use http::{HeaderMap, HeaderValue, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

use super::client::{Client, HttpVersionPref};
use super::request::RequestBuilder;
use super::response::Response;
use super::upgrade::Upgraded;
use crate::config::{ForceHttp1, RedirectOverride};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default cap on a single (possibly fragmented) incoming message, 64 MiB.
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 64 << 20;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// A message received from the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A UTF-8 text message.
    Text(String),
    /// A binary message.
    Binary(Bytes),
    /// The peer started the closing handshake. Later calls to
    /// [`WebSocket::recv`] return `None`.
    Close(Option<CloseFrame>),
}

/// The payload of a close frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    /// Status code (RFC 6455 §7.4).
    pub code: u16,
    /// UTF-8 reason, possibly empty.
    pub reason: String,
}

/// A WebSocket connection.
pub struct WebSocket {
    io: Upgraded,
    read_buf: BytesMut,
    max_message_size: usize,
    partial: Option<Partial>,
    close_sent: bool,
    closed: bool,
}

struct Partial {
    opcode: u8,
    data: BytesMut,
}

impl fmt::Debug for WebSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("max_message_size", &self.max_message_size)
            .field("close_sent", &self.close_sent)
            .field("closed", &self.closed)
            .finish()
    }
}

impl WebSocket {
    /// Wraps an already-upgraded connection, e.g. one whose handshake was
    /// performed by hand.
    pub fn from_upgraded(io: Upgraded) -> WebSocket {
        WebSocket {
            io,
            read_buf: BytesMut::new(),
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            partial: None,
            close_sent: false,
            closed: false,
        }
    }

    /// Sets the cap on a single incoming message. Frames announcing more
    /// data than this are rejected before the buffer grows.
    pub fn set_max_message_size(&mut self, max: usize) {
        self.max_message_size = max;
    }

    /// Receives the next message.
    ///
    /// Returns `None` once the connection is closed (a close frame was
    /// received and echoed, or the peer dropped the connection).
    pub async fn recv(&mut self) -> crate::Result<Option<Message>> {
        if self.closed {
            return Ok(None);
        }
        loop {
            let Some(frame) =
                read_frame(&mut self.io, &mut self.read_buf, self.max_message_size).await?
            else {
                self.closed = true;
                return Ok(None);
            };

            match frame.opcode {
                OP_PING => {
                    self.write_frame(OP_PONG, &frame.payload).await?;
                }
                OP_PONG => {}
                OP_CLOSE => {
                    let close = parse_close(&frame.payload)?;
                    // Echo the close (RFC 6455 §5.5.1) unless we started it.
                    if !self.close_sent {
                        self.write_frame(OP_CLOSE, &frame.payload).await?;
                        self.close_sent = true;
                    }
                    self.closed = true;
                    return Ok(Some(Message::Close(close)));
                }
                opcode => {
                    if let Some(message) = self.push_data(opcode, frame.fin, frame.payload)? {
                        return Ok(Some(message));
                    }
                }
            }
        }
    }

    /// Sends a message. A `Close` message starts the closing handshake.
    pub async fn send(&mut self, message: Message) -> crate::Result<()> {
        match message {
            Message::Text(text) => self.write_frame(OP_TEXT, text.as_bytes()).await,
            Message::Binary(data) => self.write_frame(OP_BINARY, &data).await,
            Message::Close(frame) => match frame {
                Some(frame) => self.close_with(frame).await,
                None => self.close().await,
            },
        }
    }

    /// Sends a text message.
    pub async fn send_text(&mut self, text: impl Into<String>) -> crate::Result<()> {
        self.send(Message::Text(text.into())).await
    }

    /// Sends a binary message.
    pub async fn send_binary(&mut self, data: impl Into<Bytes>) -> crate::Result<()> {
        self.send(Message::Binary(data.into())).await
    }

    /// Sends a ping; the peer's pong is consumed by [`recv`](WebSocket::recv).
    pub async fn ping(&mut self, payload: impl Into<Bytes>) -> crate::Result<()> {
        let payload = payload.into();
        if payload.len() > 125 {
            return Err(crate::error::request(
                "ping payload must be at most 125 bytes",
            ));
        }
        self.write_frame(OP_PING, &payload).await
    }

    /// Sends a pong.
    pub async fn pong(&mut self, payload: impl Into<Bytes>) -> crate::Result<()> {
        let payload = payload.into();
        if payload.len() > 125 {
            return Err(crate::error::request(
                "pong payload must be at most 125 bytes",
            ));
        }
        self.write_frame(OP_PONG, &payload).await
    }

    /// Sends a close frame with code 1000 (normal closure) and an empty
    /// reason. Idempotent. The peer's close is read with
    /// [`recv`](WebSocket::recv).
    pub async fn close(&mut self) -> crate::Result<()> {
        if self.close_sent {
            return Ok(());
        }
        let payload = 1000u16.to_be_bytes();
        self.write_frame(OP_CLOSE, &payload).await?;
        self.close_sent = true;
        Ok(())
    }

    /// Sends a close frame with an explicit code and reason.
    ///
    /// # Errors
    ///
    /// Fails if the reason is longer than 123 bytes or the code is one a
    /// client must never send (e.g. 1005, 1006, 1015).
    pub async fn close_with(&mut self, frame: CloseFrame) -> crate::Result<()> {
        if !valid_close_code_to_send(frame.code) {
            return Err(crate::error::request(format!(
                "close code {} must not be sent by a client",
                frame.code
            )));
        }
        if frame.reason.len() > 123 {
            return Err(crate::error::request(
                "close reason must be at most 123 bytes",
            ));
        }
        if self.close_sent {
            return Ok(());
        }
        let mut payload = Vec::with_capacity(2 + frame.reason.len());
        payload.extend_from_slice(&frame.code.to_be_bytes());
        payload.extend_from_slice(frame.reason.as_bytes());
        self.write_frame(OP_CLOSE, &payload).await?;
        self.close_sent = true;
        Ok(())
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> crate::Result<()> {
        if self.close_sent && !matches!(opcode, OP_CLOSE | OP_PING | OP_PONG) {
            return Err(crate::error::request("WebSocket is closing"));
        }
        write_frame(&mut self.io, true, opcode, payload).await
    }

    /// Appends a data frame to the current message and returns the message
    /// once it is complete.
    fn push_data(
        &mut self,
        opcode: u8,
        fin: bool,
        payload: Bytes,
    ) -> crate::Result<Option<Message>> {
        let (opcode, data) = match opcode {
            OP_TEXT | OP_BINARY => {
                if self.partial.is_some() {
                    return Err(protocol_error(
                        "new data frame while a fragmented message is in progress",
                    ));
                }
                (opcode, BytesMut::from(&payload[..]))
            }
            OP_CONT => {
                let Some(partial) = self.partial.take() else {
                    return Err(protocol_error("continuation frame without a message"));
                };
                if partial.data.len() + payload.len() > self.max_message_size {
                    return Err(protocol_error("message exceeds the maximum size"));
                }
                let mut data = partial.data;
                data.extend_from_slice(&payload);
                (partial.opcode, data)
            }
            _ => return Err(protocol_error("invalid opcode")),
        };

        if !fin {
            self.partial = Some(Partial { opcode, data });
            return Ok(None);
        }

        match opcode {
            OP_TEXT => {
                let text = String::from_utf8(data.to_vec())
                    .map_err(|_| protocol_error("text message is not valid UTF-8"))?;
                Ok(Some(Message::Text(text)))
            }
            _ => Ok(Some(Message::Binary(data.freeze()))),
        }
    }
}

impl Client {
    /// Starts a WebSocket handshake. `ws://` and `wss://` URLs are accepted
    /// (as well as `http://` and `https://`), and the response's `101` is
    /// validated before the connection is upgraded.
    ///
    /// The handshake is sent over HTTP/1.1; clients configured with HTTP/2
    /// or HTTP/3 prior knowledge return an error.
    ///
    /// When impersonating a browser, the TLS handshake may still negotiate
    /// HTTP/2 (browsers advertise both protocols), which cannot carry a
    /// WebSocket upgrade. Build the client with [`ClientBuilder::http1_only`]
    /// in that case.
    pub fn websocket<U: IntoWebSocketUrl>(&self, url: U) -> WebSocketRequestBuilder {
        let request = url
            .into_websocket_url()
            .and_then(|url| match self.http_version_pref() {
                HttpVersionPref::Http1 | HttpVersionPref::All => Ok(url),
                HttpVersionPref::Http2 => Err(crate::error::builder(
                    "WebSocket handshakes require HTTP/1.1; the client is configured for HTTP/2 only",
                )),
                #[cfg(feature = "http3")]
                HttpVersionPref::Http3 => Err(crate::error::builder(
                    "WebSocket handshakes require HTTP/1.1; the client is configured for HTTP/3 only",
                )),
            })
            .map(|url| self.get(url));

        WebSocketRequestBuilder {
            client: self.clone(),
            request,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
        }
    }
}

/// Builder for a WebSocket handshake, returned by [`Client::websocket`].
#[must_use = "WebSocketRequestBuilder does nothing until you 'send' it"]
pub struct WebSocketRequestBuilder {
    client: Client,
    request: crate::Result<RequestBuilder>,
    max_message_size: usize,
}

impl fmt::Debug for WebSocketRequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketRequestBuilder")
            .field("max_message_size", &self.max_message_size)
            .field(
                "error",
                &self.request.as_ref().err().map(ToString::to_string),
            )
            .finish()
    }
}

impl WebSocketRequestBuilder {
    /// Adds a header to the handshake request, e.g. `Authorization`,
    /// `Cookie`, `Origin`, or `Sec-WebSocket-Protocol`.
    pub fn header<K, V>(mut self, key: K, value: V) -> WebSocketRequestBuilder
    where
        http::HeaderName: TryFrom<K>,
        <http::HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.request = match self.request {
            Ok(builder) => Ok(builder.header(key, value)),
            Err(err) => Err(err),
        };
        self
    }

    /// Sets the cap on a single incoming message (default 64 MiB).
    pub fn max_message_size(mut self, max: usize) -> WebSocketRequestBuilder {
        self.max_message_size = max;
        self
    }

    /// Enables HTTP basic authentication on the handshake request.
    pub fn basic_auth<U, P>(mut self, username: U, password: Option<P>) -> WebSocketRequestBuilder
    where
        U: fmt::Display,
        P: fmt::Display,
    {
        self.request = match self.request {
            Ok(builder) => Ok(builder.basic_auth(username, password)),
            Err(err) => Err(err),
        };
        self
    }

    /// Enables bearer authentication on the handshake request.
    pub fn bearer_auth<T>(mut self, token: T) -> WebSocketRequestBuilder
    where
        T: fmt::Display,
    {
        self.request = match self.request {
            Ok(builder) => Ok(builder.bearer_auth(token)),
            Err(err) => Err(err),
        };
        self
    }

    /// Performs the handshake and returns the upgraded connection.
    pub async fn send(self) -> crate::Result<WebSocket> {
        let builder = self.request?;

        let key = BASE64_STANDARD.encode(rand::random::<[u8; 16]>());
        let request = builder
            .version(Version::HTTP_11)
            .header(CONNECTION, HeaderValue::from_static("Upgrade"))
            .header(UPGRADE, HeaderValue::from_static("websocket"))
            .header("sec-websocket-version", HeaderValue::from_static("13"))
            .header(
                "sec-websocket-key",
                HeaderValue::from_str(&key).map_err(crate::error::builder)?,
            )
            // A redirect is not part of the WebSocket handshake; surface the
            // 3xx instead of replaying the handshake somewhere else.
            .redirect_override(RedirectOverride::Disabled);

        let mut request = request.build()?;
        // A 101 upgrade only exists on HTTP/1.1, so pin the request to the h1
        // path even when the client would otherwise probe h2 first.
        request.extensions_mut().insert(ForceHttp1);

        let requested_protocols: Vec<String> = request
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(',').map(|p| p.trim().to_string()).collect())
            .unwrap_or_default();

        let response = self.client.execute(request).await?;
        let response = validate_handshake(response, &key, &requested_protocols)?;

        let upgraded = response.upgrade().await?;
        let mut ws = WebSocket::from_upgraded(upgraded);
        ws.max_message_size = self.max_message_size;
        Ok(ws)
    }
}

/// Validates the server's handshake response, returning it for the upgrade.
fn validate_handshake(
    response: Response,
    key: &str,
    requested_protocols: &[String],
) -> crate::Result<Response> {
    let status = response.status();
    let headers = response.headers();

    if status != StatusCode::SWITCHING_PROTOCOLS {
        return Err(crate::error::upgrade(HandshakeRejected {
            status,
            upgrade: header_str(headers, "upgrade").map(str::to_owned),
            accept: header_str(headers, "sec-websocket-accept").map(str::to_owned),
            expected_accept: accept_key(key),
        }));
    }

    let upgrade = headers.get(UPGRADE).and_then(|v| v.to_str().ok());
    if !upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
        return Err(crate::error::upgrade(
            "server did not confirm the WebSocket upgrade",
        ));
    }

    let connection = headers.get(CONNECTION).and_then(|v| v.to_str().ok());
    if !connection.is_some_and(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    }) {
        return Err(crate::error::upgrade(
            "server response is missing 'Connection: Upgrade'",
        ));
    }

    if headers.contains_key("sec-websocket-extensions") {
        return Err(crate::error::upgrade(
            "server negotiated a WebSocket extension that was not requested",
        ));
    }

    if let Some(protocol) = header_str(headers, "sec-websocket-protocol") {
        let protocol = protocol.trim();
        if !requested_protocols.iter().any(|p| p == protocol) {
            return Err(crate::error::upgrade(format!(
                "server selected subprotocol {protocol:?}, which was not requested"
            )));
        }
    }

    let accept = headers
        .get("sec-websocket-accept")
        .and_then(|v| v.to_str().ok());
    let expected = accept_key(key);
    if accept != Some(expected.as_str()) {
        return Err(crate::error::upgrade(
            "server returned an invalid Sec-WebSocket-Accept",
        ));
    }

    Ok(response)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Computes `Sec-WebSocket-Accept` from the client's `Sec-WebSocket-Key`
/// (RFC 6455 §4.2.2).
fn accept_key(key: &str) -> String {
    let mut input = String::with_capacity(key.len() + GUID.len());
    input.push_str(key);
    input.push_str(GUID);
    BASE64_STANDARD.encode(sha1(input.as_bytes()))
}

/// Details of a rejected handshake, rendered into the error message.
struct HandshakeRejected {
    status: StatusCode,
    upgrade: Option<String>,
    accept: Option<String>,
    expected_accept: String,
}

impl fmt::Display for HandshakeRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "server answered the WebSocket handshake with {}",
            self.status
        )?;
        if let Some(upgrade) = &self.upgrade {
            write!(f, " (upgrade: {upgrade})")?;
        }
        match &self.accept {
            Some(accept) if accept != &self.expected_accept => {
                write!(f, " (unexpected sec-websocket-accept: {accept})")
            }
            Some(_) => Ok(()),
            None => write!(f, " (missing sec-websocket-accept)"),
        }
    }
}

impl fmt::Debug for HandshakeRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeRejected")
            .field("status", &self.status)
            .field("upgrade", &self.upgrade)
            .field("accept", &self.accept)
            .finish()
    }
}

impl std::error::Error for HandshakeRejected {}

// URLs

/// Types accepted by [`Client::websocket`]: `ws`, `wss`, `http` and `https`
/// URLs, given directly or as a string.
pub trait IntoWebSocketUrl: sealed::Sealed {
    /// Normalizes the URL to `http`/`https` for the handshake.
    fn into_websocket_url(self) -> crate::Result<Url>;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for url::Url {}
    impl Sealed for &url::Url {}
    impl Sealed for String {}
    impl Sealed for &String {}
    impl Sealed for &str {}
}

impl IntoWebSocketUrl for Url {
    fn into_websocket_url(mut self) -> crate::Result<Url> {
        match self.scheme() {
            "ws" => {
                let _ = self.set_scheme("http");
            }
            "wss" => {
                let _ = self.set_scheme("https");
            }
            "http" | "https" => {}
            _ => return Err(crate::error::url_bad_scheme(self)),
        }
        if self.host_str().is_none() {
            return Err(crate::error::url_bad_scheme(self));
        }
        Ok(self)
    }
}

impl IntoWebSocketUrl for &Url {
    fn into_websocket_url(self) -> crate::Result<Url> {
        self.clone().into_websocket_url()
    }
}

impl IntoWebSocketUrl for &str {
    fn into_websocket_url(self) -> crate::Result<Url> {
        let url = Url::parse(self).map_err(crate::error::builder)?;
        url.into_websocket_url()
    }
}

impl IntoWebSocketUrl for &String {
    fn into_websocket_url(self) -> crate::Result<Url> {
        self.as_str().into_websocket_url()
    }
}

impl IntoWebSocketUrl for String {
    fn into_websocket_url(self) -> crate::Result<Url> {
        self.as_str().into_websocket_url()
    }
}

// Frames

struct Frame {
    fin: bool,
    opcode: u8,
    payload: Bytes,
}

/// Reads one frame. `Ok(None)` means the peer closed the connection at a
/// frame boundary.
async fn read_frame<IO: AsyncRead + Unpin>(
    io: &mut IO,
    buf: &mut BytesMut,
    max_message_size: usize,
) -> crate::Result<Option<Frame>> {
    // First two header bytes; a clean EOF is only allowed here.
    while buf.len() < 2 {
        if io.read_buf(buf).await.map_err(crate::error::request)? == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(unexpected_eof());
        }
    }

    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0F;

    if b0 & 0x70 != 0 {
        return Err(protocol_error(
            "reserved bits are set but no extension was negotiated",
        ));
    }
    if !matches!(
        opcode,
        OP_CONT | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    ) {
        return Err(protocol_error("invalid opcode"));
    }
    let is_control = opcode & 0x08 != 0;
    if is_control && !fin {
        return Err(protocol_error("control frames must not be fragmented"));
    }
    if b1 & 0x80 != 0 {
        // Servers never mask; a masked frame is a protocol violation.
        return Err(protocol_error("server sent a masked frame"));
    }

    let (len, header_len) = match b1 & 0x7F {
        126 => {
            fill(io, buf, 4).await?;
            (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4)
        }
        127 => {
            fill(io, buf, 10).await?;
            let len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if len >> 63 != 0 {
                return Err(protocol_error(
                    "frame length has the most significant bit set",
                ));
            }
            (len, 10)
        }
        len => (len as u64, 2),
    };

    if is_control && len > 125 {
        return Err(protocol_error("control frame payload exceeds 125 bytes"));
    }
    if !is_control && len > max_message_size as u64 {
        return Err(protocol_error("frame exceeds the maximum message size"));
    }
    let len = len as usize;

    fill(io, buf, header_len + len).await?;
    buf.advance(header_len);
    let payload = buf.split_to(len).freeze();

    Ok(Some(Frame {
        fin,
        opcode,
        payload,
    }))
}

async fn fill<IO: AsyncRead + Unpin>(
    io: &mut IO,
    buf: &mut BytesMut,
    len: usize,
) -> crate::Result<()> {
    while buf.len() < len {
        if io.read_buf(buf).await.map_err(crate::error::request)? == 0 {
            return Err(unexpected_eof());
        }
    }
    Ok(())
}

/// Writes one frame, masked as the client side requires (RFC 6455 §5.3).
async fn write_frame<IO: AsyncWrite + Unpin>(
    io: &mut IO,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> crate::Result<()> {
    let mut frame = BytesMut::with_capacity(payload.len() + 14);
    frame.put_u8(if fin { 0x80 } else { 0 } | opcode);
    match payload.len() {
        len @ 0..=125 => frame.put_u8(0x80 | len as u8),
        len @ 126..=0xFFFF => {
            frame.put_u8(0x80 | 126);
            frame.put_u16(len as u16);
        }
        len => {
            frame.put_u8(0x80 | 127);
            frame.put_u64(len as u64);
        }
    }
    let mask: [u8; 4] = rand::random();
    frame.put_slice(&mask);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 4]),
    );

    io.write_all(&frame).await.map_err(crate::error::request)?;
    io.flush().await.map_err(crate::error::request)
}

fn parse_close(payload: &[u8]) -> crate::Result<Option<CloseFrame>> {
    match payload.len() {
        0 => Ok(None),
        1 => Err(protocol_error("close frame with a one-byte payload")),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let reason = std::str::from_utf8(&payload[2..])
                .map_err(|_| protocol_error("close reason is not valid UTF-8"))?;
            Ok(Some(CloseFrame {
                code,
                reason: reason.to_string(),
            }))
        }
    }
}

fn valid_close_code_to_send(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

fn protocol_error(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> crate::Error {
    crate::error::decode(message.into())
}

fn unexpected_eof() -> crate::Error {
    crate::error::request(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "WebSocket connection closed mid-frame",
    ))
}

// SHA-1

/// SHA-1, needed only for the handshake accept key. Kept in-crate so the
/// feature adds no dependencies; it is not used for anything security
/// sensitive.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha1_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // Multi-block input (RFC 3174's one-million-'a' vector).
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha1(&million_a)),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn accept_key_rfc_example() {
        // RFC 6455 §1.3.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn ws_urls_normalize() {
        assert_eq!(
            "ws://example.com/socket"
                .into_websocket_url()
                .unwrap()
                .as_str(),
            "http://example.com/socket"
        );
        assert_eq!(
            "wss://example.com:8443/socket"
                .into_websocket_url()
                .unwrap()
                .as_str(),
            "https://example.com:8443/socket"
        );
        assert!("ftp://example.com/x".into_websocket_url().is_err());
        assert!("not a url".into_websocket_url().is_err());
    }

    #[tokio::test]
    async fn write_frame_masks_payload() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        write_frame(&mut tx, true, OP_TEXT, b"Hello").await.unwrap();

        let mut out = [0u8; 11];
        rx.read_exact(&mut out).await.unwrap();
        assert_eq!(out[0], 0x81);
        assert_eq!(out[1], 0x85); // masked, length 5
        let mask = &out[2..6];
        let decoded: Vec<u8> = out[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(decoded, b"Hello");
    }

    #[tokio::test]
    async fn write_frame_lengths() {
        for len in [0usize, 125, 126, 65535, 65536] {
            let (mut tx, mut rx) = tokio::io::duplex(1024 * 1024);
            let payload = vec![0xAB; len];
            write_frame(&mut tx, true, OP_BINARY, &payload)
                .await
                .unwrap();

            let mut header = [0u8; 2];
            rx.read_exact(&mut header).await.unwrap();
            let expected_extra = match len {
                0..=125 => 0,
                126..=0xFFFF => 2,
                _ => 8,
            };
            let mut rest = vec![0u8; expected_extra + 4 + len];
            rx.read_exact(&mut rest).await.unwrap();
            let expected_len_marker = if len <= 125 {
                len as u8
            } else if len <= 0xFFFF {
                126
            } else {
                127
            };
            assert_eq!(header[1] & 0x7F, expected_len_marker);
            let mask = [
                rest[expected_extra],
                rest[expected_extra + 1],
                rest[expected_extra + 2],
                rest[expected_extra + 3],
            ];
            let decoded: Vec<u8> = rest[expected_extra + 4..]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 4])
                .collect();
            assert_eq!(decoded, payload);
        }
    }

    /// Reads `frame` back through `read_frame`, returning fin/opcode/payload.
    async fn read_one(frame: &[u8], max: usize) -> crate::Result<Option<(bool, u8, Bytes)>> {
        // Size the pipe to the frame so `write_all` cannot block before the
        // reader starts.
        let (mut tx, mut rx) = tokio::io::duplex(frame.len() + 64);
        tx.write_all(frame).await.unwrap();
        drop(tx);
        let mut buf = BytesMut::new();
        Ok(read_frame(&mut rx, &mut buf, max)
            .await?
            .map(|f| (f.fin, f.opcode, f.payload)))
    }

    /// Builds an unmasked server frame.
    fn server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            len @ 0..=125 => frame.push(len as u8),
            len @ 126..=0xFFFF => {
                frame.push(126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn read_frame_roundtrip() {
        let (fin, opcode, payload) = read_one(&server_frame(true, OP_TEXT, b"hi"), 1024)
            .await
            .unwrap()
            .unwrap();
        assert!(fin);
        assert_eq!(opcode, OP_TEXT);
        assert_eq!(payload, &b"hi"[..]);

        for len in [126usize, 65536] {
            let data = vec![7u8; len];
            let (_, opcode, payload) = read_one(&server_frame(true, OP_BINARY, &data), len)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(opcode, OP_BINARY);
            assert_eq!(payload.len(), len);
        }
    }

    #[tokio::test]
    async fn read_frame_clean_eof() {
        let (tx, mut rx) = tokio::io::duplex(1024);
        drop(tx);
        let mut buf = BytesMut::new();
        assert!(read_frame(&mut rx, &mut buf, 1024).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn read_frame_truncated_is_error() {
        let mut frame = server_frame(true, OP_TEXT, b"hello");
        frame.truncate(5);
        assert!(read_one(&frame, 1024).await.is_err());
    }

    #[tokio::test]
    async fn read_frame_rejects_masked_server_frame() {
        let mut frame = server_frame(true, OP_TEXT, b"hi");
        frame[1] |= 0x80;
        frame.extend_from_slice(&[0, 0, 0, 0]);
        let err = read_one(&frame, 1024).await.unwrap_err();
        assert!(err.is_decode());
    }

    #[tokio::test]
    async fn read_frame_rejects_oversized_frame() {
        let err = read_one(&server_frame(true, OP_TEXT, &[0; 2048]), 1024)
            .await
            .unwrap_err();
        assert!(err.is_decode());
    }

    #[tokio::test]
    async fn read_frame_rejects_fragmented_control_frame() {
        let err = read_one(&server_frame(false, OP_PING, b""), 1024)
            .await
            .unwrap_err();
        assert!(err.is_decode());
    }

    #[tokio::test]
    async fn read_frame_rejects_reserved_bits() {
        let mut frame = server_frame(true, OP_TEXT, b"hi");
        frame[0] |= 0x40;
        assert!(read_one(&frame, 1024).await.unwrap_err().is_decode());
    }

    #[test]
    fn parse_close_payloads() {
        assert_eq!(parse_close(&[]).unwrap(), None);
        assert!(parse_close(&[0x03]).is_err());
        assert_eq!(
            parse_close(&[0x03, 0xE8, b'b', b'y', b'e']).unwrap(),
            Some(CloseFrame {
                code: 1000,
                reason: "bye".into()
            })
        );
        // Invalid UTF-8 reason.
        assert!(parse_close(&[0x03, 0xE8, 0xFF]).is_err());
    }

    #[test]
    fn close_codes_a_client_must_not_send() {
        for code in [1004, 1005, 1006, 1015, 0, 999, 5000] {
            assert!(!valid_close_code_to_send(code), "{code}");
        }
        for code in [1000, 1001, 1002, 1003, 1007, 1012, 3000, 4999] {
            assert!(valid_close_code_to_send(code), "{code}");
        }
    }

    /// Server-side frame reader: client frames are masked, so unmask them.
    async fn read_client_frame<IO: AsyncRead + Unpin>(io: &mut IO) -> Option<(u8, Vec<u8>)> {
        let mut header = [0u8; 2];
        io.read_exact(&mut header).await.ok()?;
        let opcode = header[0] & 0x0F;
        let len = match header[1] & 0x7F {
            126 => {
                let mut b = [0u8; 2];
                io.read_exact(&mut b).await.unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                io.read_exact(&mut b).await.unwrap();
                u64::from_be_bytes(b) as usize
            }
            len => len as usize,
        };
        let mut mask = [0u8; 4];
        if header[1] & 0x80 != 0 {
            io.read_exact(&mut mask).await.unwrap();
        }
        let mut payload = vec![0u8; len];
        io.read_exact(&mut payload).await.unwrap();
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        Some((opcode, payload))
    }

    /// Minimal WebSocket echo server: completes the handshake, sends a ping,
    /// echoes text messages (the second one fragmented), and echoes the close.
    async fn spawn_echo_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let svc = service_fn(|mut req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.headers()["upgrade"], "websocket");
                assert_eq!(req.headers()["sec-websocket-version"], "13");
                let key = req.headers()["sec-websocket-key"]
                    .to_str()
                    .unwrap()
                    .to_string();

                tokio::spawn(async move {
                    let mut io = TokioIo::new(hyper::upgrade::on(&mut req).await.unwrap());
                    // Server pings first; the client must pong on its own.
                    io.write_all(&server_frame(true, OP_PING, b"ping"))
                        .await
                        .unwrap();
                    let mut echoed = 0;
                    while let Some((opcode, payload)) = read_client_frame(&mut io).await {
                        match opcode {
                            OP_PONG => {}
                            OP_CLOSE => {
                                io.write_all(&server_frame(true, OP_CLOSE, &payload))
                                    .await
                                    .unwrap();
                                break;
                            }
                            OP_TEXT | OP_BINARY => {
                                echoed += 1;
                                if echoed == 2 {
                                    // Fragment the echo across two frames.
                                    let mid = payload.len() / 2;
                                    io.write_all(&server_frame(false, opcode, &payload[..mid]))
                                        .await
                                        .unwrap();
                                    io.write_all(&server_frame(true, OP_CONT, &payload[mid..]))
                                        .await
                                        .unwrap();
                                } else {
                                    io.write_all(&server_frame(true, opcode, &payload))
                                        .await
                                        .unwrap();
                                }
                            }
                            _ => {}
                        }
                    }
                });

                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(101)
                        .header("connection", "Upgrade")
                        .header("upgrade", "websocket")
                        .header("sec-websocket-accept", accept_key(&key))
                        .body(crate::Body::default())
                        .unwrap(),
                )
            });

            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });

        (addr, task)
    }

    #[tokio::test]
    async fn end_to_end_echo() {
        let (addr, server) = spawn_echo_server().await;
        let client = Client::builder().no_proxy().build().unwrap();

        let mut ws = client
            .websocket(format!("ws://{addr}/"))
            .send()
            .await
            .unwrap();

        // The server's ping is answered internally and not surfaced.
        ws.send_text("hello").await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(Message::Text("hello".into()))
        );

        // A fragmented echo is reassembled into one message.
        ws.send_binary(Bytes::from_static(b"fragmented payload"))
            .await
            .unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(Message::Binary(Bytes::from_static(b"fragmented payload")))
        );

        ws.close().await.unwrap();
        assert!(matches!(
            ws.recv().await.unwrap(),
            Some(Message::Close(Some(CloseFrame { code: 1000, .. })))
        ));
        assert_eq!(ws.recv().await.unwrap(), None);

        server.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_non_101() {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let svc = service_fn(|_req: http::Request<hyper::body::Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(403)
                        .body(crate::Body::from("forbidden"))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });

        let client = Client::builder().no_proxy().build().unwrap();
        let err = client
            .websocket(format!("ws://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_upgrade(), "expected upgrade error, got {err:?}");
    }

    #[tokio::test]
    async fn handshake_rejects_wrong_accept() {
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let svc = service_fn(|_req: http::Request<hyper::body::Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(101)
                        .header("connection", "Upgrade")
                        .header("upgrade", "websocket")
                        .header("sec-websocket-accept", "not-the-right-key")
                        .body(crate::Body::default())
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });

        let client = Client::builder().no_proxy().build().unwrap();
        let err = client
            .websocket(format!("ws://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_upgrade(), "expected upgrade error, got {err:?}");
    }

    #[tokio::test]
    async fn h2_prior_knowledge_is_rejected() {
        let client = Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let err = client
            .websocket("ws://127.0.0.1:1/")
            .send()
            .await
            .unwrap_err();
        assert!(err.is_builder(), "expected builder error, got {err:?}");
    }
}
