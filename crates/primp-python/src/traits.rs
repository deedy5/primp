use foldhash::fast::RandomState;

use ::primp::header::{HeaderMap, HeaderName, HeaderValue};

use crate::client_builder::{builder_error_with_source, IndexMapSSR};
use crate::error::PrimpErrorEnum;

pub(crate) fn header_value_to_string(value: &HeaderValue) -> String {
    value.as_bytes().iter().map(|&b| b as char).collect()
}

fn request_header_value_to_string(value: &HeaderValue) -> String {
    std::str::from_utf8(value.as_bytes())
        .map(str::to_owned)
        .unwrap_or_else(|_| header_value_to_string(value))
}

pub(crate) fn insert_single_header(
    headers: &mut HeaderMap,
    name: HeaderName,
    value: HeaderValue,
) -> Result<(), PrimpErrorEnum> {
    // HeaderMap::try_insert reserves for a new name before checking for a match.
    if let Some(existing) = headers.get_mut(&name) {
        *existing = value;
    } else {
        headers
            .try_insert(name, value)
            .map_err(builder_error_with_source)?;
    }
    Ok(())
}

/// Try to convert a key-value pair to header name and value.
/// Returns an error if either conversion fails.
fn try_make_header(key: &str, value: &str) -> Result<(HeaderName, HeaderValue), PrimpErrorEnum> {
    match (
        HeaderName::from_bytes(key.as_bytes()),
        HeaderValue::from_bytes(value.as_bytes()),
    ) {
        (Ok(name), Ok(value)) => Ok((name, value)),
        (Err(_), Ok(_)) => Err(PrimpErrorEnum::InvalidHeaderValue(format!(
            "Invalid header name: {:?}",
            key
        ))),
        (Ok(_), Err(_)) => Err(PrimpErrorEnum::InvalidHeaderValue(format!(
            "Invalid header value for key '{}': {:?}",
            key, value
        ))),
        (Err(_), Err(_)) => Err(PrimpErrorEnum::InvalidHeaderValue(format!(
            "Invalid header (both name and value invalid): key={:?}, value={:?}",
            key, value
        ))),
    }
}

/// Trait for converting between IndexMap and HeaderMap representations.
pub trait HeadersTraits {
    /// Convert to IndexMap representation.
    fn to_indexmap(&self) -> IndexMapSSR;
    /// Convert to HeaderMap representation, returning error on invalid headers.
    fn to_headermap(&self) -> Result<HeaderMap, PrimpErrorEnum>;
}

impl HeadersTraits for IndexMapSSR {
    fn to_indexmap(&self) -> IndexMapSSR {
        self.clone()
    }

    fn to_headermap(&self) -> Result<HeaderMap, PrimpErrorEnum> {
        let mut header_map = HeaderMap::new();
        for (k, v) in self.iter() {
            let (name, value) = try_make_header(k, v)?;
            insert_single_header(&mut header_map, name, value)?;
        }
        Ok(header_map)
    }
}

impl HeadersTraits for HeaderMap {
    fn to_indexmap(&self) -> IndexMapSSR {
        header_map_to_indexmap(self, header_value_to_string)
    }

    fn to_headermap(&self) -> Result<HeaderMap, PrimpErrorEnum> {
        Ok(self.clone())
    }
}

pub(crate) fn request_headers_to_indexmap(headers: &HeaderMap) -> IndexMapSSR {
    header_map_to_indexmap(headers, request_header_value_to_string)
}

fn header_map_to_indexmap(headers: &HeaderMap, convert: fn(&HeaderValue) -> String) -> IndexMapSSR {
    let mut index_map =
        IndexMapSSR::with_capacity_and_hasher(headers.len(), RandomState::default());
    for (key, value) in headers {
        let v = convert(value);
        let key_str = key.as_str().to_string();
        let is_set_cookie = key_str.eq_ignore_ascii_case("set-cookie");
        match index_map.entry(key_str) {
            indexmap::map::Entry::Occupied(mut e) => {
                // Set-Cookie must NOT be joined with ", " (Expires contains ", ").
                // Use "\n" to keep values separable and RFC 6265 compliant.
                if is_set_cookie {
                    e.get_mut().push('\n');
                    e.get_mut().push_str(&v);
                } else {
                    e.get_mut().push_str(", ");
                    e.get_mut().push_str(&v);
                }
            }
            indexmap::map::Entry::Vacant(e) => {
                e.insert(v);
            }
        }
    }
    index_map
}

#[cfg(test)]
mod tests {
    use super::{request_headers_to_indexmap, HeadersTraits};
    use ::primp::header::{HeaderMap, HeaderValue, SET_COOKIE, VARY};

    #[test]
    fn response_headers_and_cookies_preserve_opaque_bytes() {
        let mut headers = HeaderMap::new();
        headers.insert("x-test", HeaderValue::from_bytes(b"\xc3\xa9").unwrap());
        headers.insert("x-opaque", HeaderValue::from_bytes(b"\xff").unwrap());
        headers.insert(
            SET_COOKIE,
            HeaderValue::from_bytes(b"name=\xc3\xa9").unwrap(),
        );

        assert_eq!(headers.to_indexmap()["x-test"], "\u{c3}\u{a9}");
        assert_eq!(headers.to_indexmap()["x-opaque"], "\u{ff}");
        assert_eq!(headers.to_indexmap()["set-cookie"], "name=\u{c3}\u{a9}");
        assert_eq!(
            crate::extract_cookies_to_indexmap(&headers)["name"],
            "\u{c3}\u{a9}"
        );
    }

    #[test]
    fn request_header_strings_round_trip_as_utf8() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-test",
            HeaderValue::from_bytes("café".as_bytes()).unwrap(),
        );
        assert_eq!(request_headers_to_indexmap(&headers)["x-test"], "café");
    }

    #[test]
    fn set_cookie_with_expires_comma_uses_newline_separator() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("b=2; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/"),
        );
        let map = headers.to_indexmap();
        let v = map.get("set-cookie").expect("set-cookie present");
        assert!(
            v.contains('\n'),
            "Set-Cookie must be newline-joined, got {v:?}"
        );
        let parts: Vec<&str> = v.split('\n').collect();
        assert_eq!(parts.len(), 2, "must preserve 2 cookies, got {v:?}");
        for p in &parts {
            assert!(
                p.contains("Expires=Wed, 21 Oct 2015"),
                "Expires comma must survive, got {p:?}"
            );
        }
        // Non-Set-Cookie keeps RFC7230 ", " join.
        let mut other = HeaderMap::new();
        other.append(VARY, HeaderValue::from_static("Accept-Encoding"));
        other.append(VARY, HeaderValue::from_static("Origin"));
        assert_eq!(
            other.to_indexmap().get("vary").map(String::as_str),
            Some("Accept-Encoding, Origin")
        );
    }
}
