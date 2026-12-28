//! Opera browser impersonation settings (Chrome-based TLS/HTTP2, Opera-specific headers).
//!
//! # Usage
//!
//! ```rust
//! use primp::{Client, Impersonate};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = Client::builder()
//!         .impersonate(Impersonate::OperaV126)
//!         .build()?;
//!
//!     //let response = client.get("https://example.com").send().await?;
//!     Ok(())
//! }
//! ```

use super::{ChromiumFamily, ChromiumRow, HeadersKind};
pub use crate::imp::Impersonate;
use rustls::client::{BrowserEmulator, BrowserType, BrowserVersion};
use rustls::crypto::emulation;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

/// Opera version, Chromium base version, captured sec-ch-ua, header quirk.
macro_rules! opera_row {
    ($v:ident, $m:literal, $c:literal, $sec:literal, $kind:ident) => {
        opera_row!($v, $m, $c, $sec, $kind, None)
    };
    ($v:ident, $m:literal, $c:literal, $sec:literal, $kind:ident, $accept:expr) => {
        (
            Impersonate::$v,
            ChromiumRow {
                major: $m,
                browser_full: concat!($m, ".0.0.0"),
                chrome_full: concat!($c, ".0.0.0"),
                sec_ch_ua: $sec,
                kind: HeadersKind::$kind,
                android_device: "SM-G970F",
                ios_system: "17_0",
                macos_desc: "15_7_3",
                accept: $accept,
                emulator: new_opera_emulator,
            },
        )
    };
}

/// Opera 139+ added `image/jxl` to the `Accept` header (Chrome-155 base).
const OPERA_ACCEPT_JXL: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";

// Opera 126 is based on Chrome 142 but uses Chrome 144's fingerprints;
// each subsequent Opera release has tracked one newer Chrome.
const PROFILES: &[(Impersonate, ChromiumRow)] = &[
    opera_row!(
        OperaV126,
        126,
        142,
        r#""Chromium";v="142", "Opera";v="126", "Not_A Brand";v="99""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV127,
        127,
        143,
        r#""Opera";v="127", "Chromium";v="143", "Not A(Brand";v="24""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV128,
        128,
        144,
        r#""Not(A:Brand";v="8", "Chromium";v="144", "Opera";v="128""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV129,
        129,
        145,
        r#""Not:A-Brand";v="99", "Opera";v="129", "Chromium";v="145""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV130,
        130,
        146,
        r#""Chromium";v="146", "Not-A.Brand";v="24", "Opera";v="130""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV131,
        131,
        147,
        r#""Opera";v="131", "Not.A/Brand";v="8", "Chromium";v="147""#,
        CacheControlFirst
    ),
    opera_row!(
        OperaV132,
        132,
        148,
        r#""Chromium";v="148", "Opera";v="132", "Not/A)Brand";v="99""#,
        CacheControlFirst
    ),
    opera_row!(
        OperaV133,
        133,
        149,
        r#""Opera";v="133", "Chromium";v="149", "Not)A;Brand";v="24""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV134,
        134,
        150,
        r#""Not;A=Brand";v="8", "Chromium";v="150", "Opera";v="134""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV135,
        135,
        151,
        r#""Not=A?Brand";v="99", "Opera";v="135", "Chromium";v="151""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV136,
        136,
        152,
        r#""Chromium";v="152", "Not?A_Brand";v="24", "Opera";v="136""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV137,
        137,
        153,
        r#""Opera";v="137", "Not_A Brand";v="8", "Chromium";v="153""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV138,
        138,
        154,
        r#""Chromium";v="154", "Opera";v="138", "Not A(Brand";v="99""#,
        SecChUaFirst
    ),
    opera_row!(
        OperaV139,
        139,
        155,
        r#""Opera";v="139", "Chromium";v="155", "Not(A:Brand";v="24""#,
        SecChUaFirst,
        Some(OPERA_ACCEPT_JXL)
    ),
    opera_row!(
        OperaV140,
        140,
        157,
        r#""Not-A.Brand";v="99", "Opera";v="140", "Chromium";v="157""#,
        SecChUaFirst,
        Some(OPERA_ACCEPT_JXL)
    ),
    opera_row!(
        OperaV141,
        141,
        158,
        r#""Chromium";v="158", "Not.A/Brand";v="24", "Opera";v="141""#,
        SecChUaFirst,
        Some(OPERA_ACCEPT_JXL)
    ),
    opera_row!(
        OperaV142,
        142,
        159,
        r#""Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159""#,
        SecChUaFirst,
        Some(OPERA_ACCEPT_JXL)
    ),
];

fn profile(version: Impersonate) -> &'static ChromiumRow {
    PROFILES
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, row)| row)
        .expect("known Opera version")
}

fn emulator(major: u16) -> Arc<BrowserEmulator> {
    static EMULATORS: LazyLock<HashMap<u16, Arc<BrowserEmulator>>> = LazyLock::new(|| {
        PROFILES
            .iter()
            .map(|(_, row)| (row.major, Arc::new((row.emulator)(row.major))))
            .collect()
    });
    EMULATORS[&major].clone()
}

/// Builds browser settings for a specific Opera version and OS.
pub(crate) fn build_opera_settings(
    opera: Impersonate,
    os: crate::imp::ImpersonateOS,
) -> crate::imp::BrowserSettings {
    let row = profile(opera);
    super::chromium_settings(ChromiumFamily::Opera, os, emulator(row.major), row)
}

fn new_opera_emulator(major: u16) -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Opera, BrowserVersion::new(major, 0, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::CHROME.to_vec());
    // Opera 134+ (Chrome-150-based) advertises ML-DSA post-quantum signature
    // schemes (see the real Opera 134/135 captures); earlier versions do not.
    emulator.signature_algorithms = Some(if major >= 134 {
        emulation::signature_algorithms::CHROME_V150.to_vec()
    } else {
        emulation::signature_algorithms::CHROME.to_vec()
    });
    emulator.named_groups = Some(emulation::named_groups::CHROME.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::CHROME);
    emulator
}

#[cfg(test)]
mod tests {
    use crate::imp::{get_browser_settings, Impersonate, ImpersonateOS};

    const OPERA_AKAMAI_TEXT: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
    const OPERA_AKAMAI_HASH: &str = "52d84b11737d980aef856699f885ca86";

    const OPERA129_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const OPERA129_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_fe0d,0033,ff01,0017,001b,000a,0000,0010,0005,002b,002d,0012,000b,44cd,000d,0023_0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA129_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 OPR/129.0.0.0";

    #[test]
    fn opera129_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV129);
        assert_eq!(ja4, OPERA129_JA4, "Opera 129 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA129_JA4_RO, "Opera 129 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV129, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA129_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 129 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 129 akamai_hash mismatch"
        );
    }

    const OPERA131_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const OPERA131_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_002b,002d,44cd,fe0d,0012,0023,0033,0010,001b,000a,0017,0000,000b,ff01,0005,000d_0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA131_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 OPR/131.0.0.0";

    #[test]
    fn opera131_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV131);
        assert_eq!(ja4, OPERA131_JA4, "Opera 131 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA131_JA4_RO, "Opera 131 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV131, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA131_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 131 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 131 akamai_hash mismatch"
        );
    }

    const OPERA132_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const OPERA132_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,0005,fe0d,000b,002d,000a,002b,0017,001b,0033,0000,0012,0010,44cd,0023,000d_0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA132_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 OPR/132.0.0.0";

    #[test]
    fn opera132_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV132);
        assert_eq!(ja4, OPERA132_JA4, "Opera 132 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA132_JA4_RO, "Opera 132 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV132, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA132_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 132 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 132 akamai_hash mismatch"
        );
    }

    const OPERA133_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const OPERA133_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_002b,0033,0010,000d,0012,ff01,000a,001b,002d,0023,000b,0017,0000,fe0d,44cd,0005_0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA133_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 OPR/133.0.0.0";
    const OPERA133_SEC_CH_UA: &str = r#""Opera";v="133", "Chromium";v="149", "Not)A;Brand";v="24""#;

    #[test]
    fn opera133_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV133);
        assert_eq!(ja4, OPERA133_JA4, "Opera 133 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA133_JA4_RO, "Opera 133 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV133, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA133_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA133_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 133 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 133 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 133 akamai_hash mismatch"
        );
    }

    const OPERA134_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const OPERA134_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0010,0023,0017,000a,000d,0000,fe0d,0005,001b,002d,0033,ff01,0012,002b,000b,44cd_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA134_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 OPR/134.0.0.0";
    const OPERA134_SEC_CH_UA: &str = r#""Not;A=Brand";v="8", "Chromium";v="150", "Opera";v="134""#;

    #[test]
    fn opera134_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV134);
        assert_eq!(ja4, OPERA134_JA4, "Opera 134 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA134_JA4_RO, "Opera 134 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV134, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA134_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA134_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 134 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 134 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 134 akamai_hash mismatch"
        );
    }

    const OPERA135_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const OPERA135_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0005,000d,0033,0012,44cd,0010,000a,002d,002b,0023,ff01,0000,000b,fe0d,001b,0017_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA135_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 OPR/135.0.0.0";
    const OPERA135_SEC_CH_UA: &str = r#""Not=A?Brand";v="99", "Opera";v="135", "Chromium";v="151""#;

    #[test]
    fn opera135_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV135);
        assert_eq!(ja4, OPERA135_JA4, "Opera 135 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA135_JA4_RO, "Opera 135 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV135, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA135_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA135_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 135 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 135 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 135 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/opera_136.txt: Chrome-152-based, 17 exts (+trust_anchors).
    const OPERA136_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA136_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0033,ff01,0005,ca34,0010,001b,0023,fe0d,0012,44cd,002d,000b,0017,000d,0000,002b,000a_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA136_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 OPR/136.0.0.0";
    const OPERA136_SEC_CH_UA: &str = r#""Chromium";v="152", "Not?A_Brand";v="24", "Opera";v="136""#;

    #[test]
    fn opera136_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV136);
        assert_eq!(ja4, OPERA136_JA4, "Opera 136 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA136_JA4_RO, "Opera 136 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV136, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA136_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA136_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 136 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 136 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 136 akamai_hash mismatch"
        );
    }

    const OPERA137_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA137_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000a,ca34,001b,ff01,0012,002d,0023,0017,002b,000d,0033,0005,0000,fe0d,44cd,0010,000b_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA137_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36 OPR/137.0.0.0";
    const OPERA137_SEC_CH_UA: &str = r#""Opera";v="137", "Not_A Brand";v="8", "Chromium";v="153""#;

    #[test]
    fn opera137_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV137);
        assert_eq!(ja4, OPERA137_JA4, "Opera 137 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA137_JA4_RO, "Opera 137 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV137, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA137_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA137_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 137 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 137 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 137 akamai_hash mismatch"
        );
    }

    const OPERA138_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA138_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0017,ca34,ff01,fe0d,000a,000d,001b,0033,0005,002d,0000,44cd,0012,0010,002b,0023,000b_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA138_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36 OPR/138.0.0.0";
    const OPERA138_SEC_CH_UA: &str = r#""Chromium";v="154", "Opera";v="138", "Not A(Brand";v="99""#;

    #[test]
    fn opera138_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV138);
        assert_eq!(ja4, OPERA138_JA4, "Opera 138 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA138_JA4_RO, "Opera 138 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV138, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA138_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA138_SEC_CH_UA
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 138 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 138 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 138 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/opera_139.txt: Chrome-155 base, sec-ch-ua first, JXL accept.
    const OPERA139_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA139_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,0023,000d,000b,44cd,0000,001b,0012,0005,000a,0033,ca34,fe0d,002b,0010,002d,0017_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA139_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 OPR/139.0.0.0";
    const OPERA139_SEC_CH_UA: &str = r#""Opera";v="139", "Chromium";v="155", "Not(A:Brand";v="24""#;

    #[test]
    fn opera139_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV139);
        assert_eq!(ja4, OPERA139_JA4, "Opera 139 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA139_JA4_RO, "Opera 139 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV139, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA139_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA139_SEC_CH_UA
        );
        assert_eq!(
            settings.headers.get("accept").unwrap().to_str().unwrap(),
            super::OPERA_ACCEPT_JXL,
            "Opera 139 must send the JXL accept per capture"
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 139 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 139 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 139 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/opera_140.txt: Chrome-157 base, sec-ch-ua first, JXL accept.
    const OPERA140_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA140_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000b,000a,44cd,0000,0012,0023,fe0d,0017,000d,002d,002b,0005,001b,0010,ff01,0033,ca34_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA140_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 OPR/140.0.0.0";
    const OPERA140_SEC_CH_UA: &str = r#""Not-A.Brand";v="99", "Opera";v="140", "Chromium";v="157""#;

    #[test]
    fn opera140_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV140);
        assert_eq!(ja4, OPERA140_JA4, "Opera 140 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA140_JA4_RO, "Opera 140 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV140, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA140_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA140_SEC_CH_UA
        );
        assert_eq!(
            settings.headers.get("accept").unwrap().to_str().unwrap(),
            super::OPERA_ACCEPT_JXL,
            "Opera 140 must send the JXL accept per capture"
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 140 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 140 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 140 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/opera_141.txt: Chrome-158 base, sec-ch-ua first, JXL accept.
    const OPERA141_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA141_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0010,ca34,000b,0023,002d,000d,0033,0000,0005,44cd,001b,ff01,002b,0012,0017,fe0d,000a_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA141_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 OPR/141.0.0.0";
    const OPERA141_SEC_CH_UA: &str = r#""Chromium";v="158", "Not.A/Brand";v="24", "Opera";v="141""#;

    #[test]
    fn opera141_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV141);
        assert_eq!(ja4, OPERA141_JA4, "Opera 141 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA141_JA4_RO, "Opera 141 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV141, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA141_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA141_SEC_CH_UA
        );
        assert_eq!(
            settings.headers.get("accept").unwrap().to_str().unwrap(),
            super::OPERA_ACCEPT_JXL,
            "Opera 141 must send the JXL accept per capture"
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 141 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 141 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 141 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/opera_142.txt: Chrome-159 base, sec-ch-ua first, JXL accept.
    const OPERA142_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const OPERA142_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,000a,000d,ca34,44cd,0017,0012,0005,0000,002b,001b,002d,0010,fe0d,0033,000b,0023_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const OPERA142_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 OPR/142.0.0.0";
    const OPERA142_SEC_CH_UA: &str = r#""Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159""#;

    #[test]
    fn opera142_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::OperaV142);
        assert_eq!(ja4, OPERA142_JA4, "Opera 142 JA4 mismatch");
        assert_eq!(ja4_ro, OPERA142_JA4_RO, "Opera 142 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::OperaV142, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            OPERA142_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            OPERA142_SEC_CH_UA
        );
        assert_eq!(
            settings.headers.get("accept").unwrap().to_str().unwrap(),
            super::OPERA_ACCEPT_JXL,
            "Opera 142 must send the JXL accept per capture"
        );
        assert!(
            settings.headers.get("cache-control").is_none(),
            "Opera 142 must not send cache-control"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, OPERA_AKAMAI_TEXT, "Opera 142 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            OPERA_AKAMAI_HASH,
            "Opera 142 akamai_hash mismatch"
        );
    }
}
