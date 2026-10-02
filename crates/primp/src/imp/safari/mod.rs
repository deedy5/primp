//! Safari browser impersonation settings (per-version TLS, HTTP/2, and headers).
//!
//! # Usage
//!
//! ```rust
//! use primp::{Client, Impersonate};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = Client::builder()
//!         .impersonate(Impersonate::SafariV26)
//!         .build()?;
//!
//!     //let response = client.get("https://example.com").send().await?;
//!     Ok(())
//! }
//! ```

use super::{PseudoId, PseudoOrder, SettingId, SettingsOrder};
pub use crate::imp::Impersonate;
use rustls::client::{BrowserEmulator, BrowserEmulatorOS, BrowserType, BrowserVersion};
use rustls::crypto::emulation;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};

/// Per-version Safari data; only macOS and iOS are realistic targets.
struct SafariRow {
    version: &'static str,
    ios_system: &'static str,
    ios_emulator: fn() -> BrowserEmulator,
    macos_emulator: fn() -> BrowserEmulator,
}

macro_rules! safari_row {
    ($v:ident, $version:literal, $ios:literal, $ios_emu:ident, $macos_emu:ident) => {
        (
            Impersonate::$v,
            SafariRow {
                version: $version,
                ios_system: $ios,
                ios_emulator: $ios_emu,
                macos_emulator: $macos_emu,
            },
        )
    };
}

const PROFILES: &[(Impersonate, SafariRow)] = &[
    safari_row!(
        SafariV18_5,
        "18.5",
        "18_5",
        new_safari_18_5_emulator,
        new_safari_18_5_emulator
    ),
    safari_row!(
        SafariV26,
        "26.0",
        "26_0",
        new_safari_26_emulator,
        new_safari_26_emulator
    ),
    safari_row!(
        SafariV26_3,
        "26.3",
        "26_3",
        new_safari_26_3_ios_emulator,
        new_safari_26_3_macos_emulator
    ),
    safari_row!(
        SafariV26_4,
        "26.4",
        "26_4",
        new_safari_26_4_ios_emulator,
        new_safari_26_4_macos_emulator
    ),
];

fn profile(version: Impersonate) -> &'static SafariRow {
    PROFILES
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, row)| row)
        .expect("known Safari version")
}

fn emulator(version: Impersonate, browser_os: BrowserEmulatorOS) -> Arc<BrowserEmulator> {
    static EMULATORS: LazyLock<HashMap<(Impersonate, bool), Arc<BrowserEmulator>>> =
        LazyLock::new(|| {
            PROFILES
                .iter()
                .flat_map(|(v, row)| {
                    [(false, row.macos_emulator), (true, row.ios_emulator)].map(|(is_ios, ctor)| {
                        let mut emu = ctor();
                        if emu.os_type.is_none() {
                            emu.os_type = Some(if is_ios {
                                BrowserEmulatorOS::IOS
                            } else {
                                BrowserEmulatorOS::MacOS
                            });
                        }
                        ((*v, is_ios), Arc::new(emu))
                    })
                })
                .collect()
        });
    EMULATORS[&(version, browser_os == BrowserEmulatorOS::IOS)].clone()
}

/// Builds a User-Agent string for a Safari version and OS.
/// Safari only supports MacOS and iOS; other OSes default to MacOS.
fn user_agent(row: &SafariRow, os: crate::imp::ImpersonateOS) -> String {
    match os {
        crate::imp::ImpersonateOS::IOS => format!(
            "Mozilla/5.0 (iPhone; CPU iPhone OS {} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Mobile/15E148 Safari/604.1",
            row.ios_system, row.version
        ),
        _ => format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Safari/605.1.15",
            row.version
        ),
    }
}

/// Builds browser settings for a specific Safari version and OS.
pub(crate) fn build_safari_settings(
    safari: Impersonate,
    os: crate::imp::ImpersonateOS,
) -> crate::imp::BrowserSettings {
    let os = if matches!(os, crate::imp::ImpersonateOS::Random) {
        crate::imp::random_impersonate_os()
    } else {
        os
    };
    let row = profile(safari);
    let user_agent = user_agent(row, os);
    let mut headers = safari_base_headers().clone();
    headers.insert(
        http::header::USER_AGENT,
        http::HeaderValue::from_str(&user_agent).expect("user-agent is a valid header value"),
    );

    // Convert ImpersonateOS to BrowserEmulatorOS
    let browser_os = match os {
        crate::imp::ImpersonateOS::MacOS => BrowserEmulatorOS::MacOS,
        crate::imp::ImpersonateOS::IOS => BrowserEmulatorOS::IOS,
        _ => BrowserEmulatorOS::MacOS,
    };

    crate::imp::BrowserSettings {
        browser_emulator: emulator(safari, browser_os),
        http2: build_http2_settings(),
        headers,
        gzip: true,
        brotli: true,
        zstd: false,
        deflate: true,
    }
}

/// Builds HTTP/2 settings for Safari.
fn build_http2_settings() -> crate::imp::Http2Data {
    crate::imp::Http2Data {
        initial_stream_window_size: Some(crate::imp::SAFARI_INITIAL_STREAM_WINDOW),
        initial_connection_window_size: Some(crate::imp::SAFARI_INITIAL_CONNECTION_WINDOW),
        max_concurrent_streams: Some(100),
        max_header_list_size: Some(crate::imp::SAFARI_MAX_HEADER_LIST_SIZE),
        no_rfc7540_priorities: Some(true),
        settings_order: Some(safari_settings_order().clone()),
        headers_pseudo_order: Some(safari_pseudo_order().clone()),
        ..Default::default()
    }
}

fn safari_settings_order() -> &'static SettingsOrder {
    static ORDER: OnceLock<SettingsOrder> = OnceLock::new();
    ORDER.get_or_init(|| {
        SettingsOrder::builder()
            .push(SettingId::EnablePush)
            .push(SettingId::MaxConcurrentStreams)
            .push(SettingId::InitialWindowSize)
            .push(SettingId::NoRfc7540Priorities)
            .build_without_extend()
    })
}

fn safari_pseudo_order() -> &'static PseudoOrder {
    static ORDER: OnceLock<PseudoOrder> = OnceLock::new();
    ORDER.get_or_init(|| {
        PseudoOrder::builder()
            .push(PseudoId::Method)
            .push(PseudoId::Scheme)
            .push(PseudoId::Authority)
            .push(PseudoId::Path)
            .build_without_extend()
    })
}

fn new_safari_18_5_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(18, 5, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_18_5);
    emulator.include_padding = true;
    emulator
}

fn new_safari_26_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(26, 0, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI_26.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_26);
    emulator
}

fn new_safari_26_3_ios_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(26, 3, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI_26.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_26);
    emulator.os_type = Some(BrowserEmulatorOS::IOS);
    emulator
}

fn new_safari_26_3_macos_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(26, 3, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_18_5);
    emulator.include_padding = true;
    emulator.os_type = Some(BrowserEmulatorOS::MacOS);
    emulator
}

fn new_safari_26_4_ios_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(26, 4, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI_26.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_26);
    emulator.os_type = Some(BrowserEmulatorOS::IOS);
    emulator
}

fn new_safari_26_4_macos_emulator() -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Safari, BrowserVersion::new(26, 4, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::SAFARI.to_vec());
    emulator.named_groups = Some(emulation::named_groups::SAFARI.to_vec());
    emulator.signature_algorithms = Some(emulation::signature_algorithms::SAFARI.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::SAFARI_18_5);
    emulator.include_padding = true;
    emulator.os_type = Some(BrowserEmulatorOS::MacOS);
    emulator
}

fn safari_base_headers() -> &'static http::HeaderMap {
    static BASE: OnceLock<http::HeaderMap> = OnceLock::new();
    BASE.get_or_init(|| {
        let mut headers = http::HeaderMap::with_capacity(8);
        headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
        headers.insert(
            http::header::ACCEPT_LANGUAGE,
            http::HeaderValue::from_static("en-US,en;q=0.9"),
        );
        headers.insert(
            "accept-encoding",
            http::HeaderValue::from_static("gzip, deflate, br"),
        );
        headers.insert("sec-fetch-dest", http::HeaderValue::from_static("document"));
        headers.insert("sec-fetch-mode", http::HeaderValue::from_static("navigate"));
        headers.insert("sec-fetch-site", http::HeaderValue::from_static("none"));
        headers.insert("priority", http::HeaderValue::from_static("u=0, i"));
        headers
    })
}

#[cfg(test)]
mod tests {
    use crate::imp::{get_browser_settings, Impersonate, ImpersonateOS};

    const SAFARI185_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15";
    const SAFARI185_IOS_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";
    const SAFARI26_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
    const SAFARI26_IOS_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1";
    const SAFARI26_3_MACOS_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Safari/605.1.15";
    const SAFARI26_3_IOS_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Mobile/15E148 Safari/604.1";

    const SAFARI_AKAMAI_TEXT: &str = "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p";
    const SAFARI_AKAMAI_HASH: &str = "c52879e43202aeb92740be6e8c86ea96";

    const SAFARI185_MACOS_JA4: &str = "t13d2014h2_a09f3c656075_e42f34c56612";
    const SAFARI185_MACOS_JA4_RO: &str = "t13d2014h2_1301,1302,1303,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b,0015_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI185_IOS_JA4: &str = "t13d2014h2_a09f3c656075_e42f34c56612";
    const SAFARI185_IOS_JA4_RO: &str = "t13d2014h2_1301,1302,1303,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b,0015_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI26_MACOS_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";
    const SAFARI26_MACOS_JA4_RO: &str = "t13d2013h2_1302,1303,1301,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI26_IOS_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";
    const SAFARI26_IOS_JA4_RO: &str = "t13d2013h2_1302,1303,1301,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI26_3_MACOS_JA4: &str = "t13d2014h2_a09f3c656075_e42f34c56612";
    const SAFARI26_3_MACOS_JA4_RO: &str = "t13d2014h2_1301,1302,1303,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b,0015_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI26_3_IOS_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";
    const SAFARI26_3_IOS_JA4_RO: &str = "t13d2013h2_1302,1303,1301,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";

    #[test]
    fn safari185_macos_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV18_5, Some(ImpersonateOS::MacOS));
        assert_eq!(ja4, SAFARI185_MACOS_JA4, "Safari 18.5 MacOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI185_MACOS_JA4_RO,
            "Safari 18.5 MacOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV18_5, Some(ImpersonateOS::MacOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI185_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 18.5 MacOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 18.5 MacOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari185_ios_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV18_5, Some(ImpersonateOS::IOS));
        assert_eq!(ja4, SAFARI185_IOS_JA4, "Safari 18.5 iOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI185_IOS_JA4_RO,
            "Safari 18.5 iOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV18_5, Some(ImpersonateOS::IOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI185_IOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 18.5 iOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 18.5 iOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari26_macos_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26, Some(ImpersonateOS::MacOS));
        assert_eq!(ja4, SAFARI26_MACOS_JA4, "Safari 26 MacOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI26_MACOS_JA4_RO,
            "Safari 26 MacOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV26, Some(ImpersonateOS::MacOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26 MacOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26 MacOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari26_ios_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26, Some(ImpersonateOS::IOS));
        assert_eq!(ja4, SAFARI26_IOS_JA4, "Safari 26 iOS JA4 mismatch");
        assert_eq!(ja4_ro, SAFARI26_IOS_JA4_RO, "Safari 26 iOS JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::SafariV26, Some(ImpersonateOS::IOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_IOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26 iOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26 iOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari26_3_macos_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26_3, Some(ImpersonateOS::MacOS));
        assert_eq!(ja4, SAFARI26_3_MACOS_JA4, "Safari 26.3 MacOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI26_3_MACOS_JA4_RO,
            "Safari 26.3 MacOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV26_3, Some(ImpersonateOS::MacOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_3_MACOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26.3 MacOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26.3 MacOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari26_3_ios_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26_3, Some(ImpersonateOS::IOS));
        assert_eq!(ja4, SAFARI26_3_IOS_JA4, "Safari 26.3 iOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI26_3_IOS_JA4_RO,
            "Safari 26.3 iOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV26_3, Some(ImpersonateOS::IOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_3_IOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26.3 iOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26.3 iOS akamai_hash mismatch"
        );
    }

    const SAFARI26_4_MACOS_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15";
    const SAFARI26_4_IOS_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Mobile/15E148 Safari/604.1";

    const SAFARI26_4_MACOS_JA4: &str = "t13d2014h2_a09f3c656075_e42f34c56612";
    const SAFARI26_4_MACOS_JA4_RO: &str = "t13d2014h2_1301,1302,1303,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b,0015_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";
    const SAFARI26_4_IOS_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";
    const SAFARI26_4_IOS_JA4_RO: &str = "t13d2013h2_1302,1303,1301,c02c,c02b,cca9,c030,c02f,cca8,c00a,c009,c014,c013,009d,009c,0035,002f,c008,c012,000a_0000,0017,ff01,000a,000b,0010,0005,000d,0012,0033,002d,002b,001b_0403,0804,0401,0503,0805,0805,0501,0806,0601,0201";

    #[test]
    fn safari26_4_macos_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26_4, Some(ImpersonateOS::MacOS));
        assert_eq!(ja4, SAFARI26_4_MACOS_JA4, "Safari 26.4 MacOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI26_4_MACOS_JA4_RO,
            "Safari 26.4 MacOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV26_4, Some(ImpersonateOS::MacOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_4_MACOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26.4 MacOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26.4 MacOS akamai_hash mismatch"
        );
    }

    #[test]
    fn safari26_4_ios_offline() {
        let (ja4, ja4_ro) =
            super::super::extract_ja4_os(Impersonate::SafariV26_4, Some(ImpersonateOS::IOS));
        assert_eq!(ja4, SAFARI26_4_IOS_JA4, "Safari 26.4 iOS JA4 mismatch");
        assert_eq!(
            ja4_ro, SAFARI26_4_IOS_JA4_RO,
            "Safari 26.4 iOS JA4_ro mismatch"
        );
        let settings = get_browser_settings(Impersonate::SafariV26_4, Some(ImpersonateOS::IOS));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            SAFARI26_4_IOS_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(
            text, SAFARI_AKAMAI_TEXT,
            "Safari 26.4 iOS akamai_text mismatch"
        );
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            SAFARI_AKAMAI_HASH,
            "Safari 26.4 iOS akamai_hash mismatch"
        );
    }
}
