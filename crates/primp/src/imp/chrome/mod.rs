//! Chrome browser impersonation settings (per-version TLS, HTTP/2, and headers).
//!
//! # Usage
//!
//! ```rust
//! use primp::{Client, Impersonate};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = Client::builder()
//!         .impersonate(Impersonate::ChromeV144)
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

/// One row per Chrome version: captured sec-ch-ua, header ordering, UA quirks.
macro_rules! chrome_row {
    ($v:ident, $m:literal, $sec:literal, $kind:ident) => {
        chrome_row!($v, $m, $sec, $kind, None)
    };
    ($v:ident, $m:literal, $sec:literal, $kind:ident, $accept:expr) => {
        (
            Impersonate::$v,
            ChromiumRow {
                major: $m,
                browser_full: concat!($m, ".0.0.0"),
                chrome_full: concat!($m, ".0.0.0"),
                sec_ch_ua: $sec,
                kind: HeadersKind::$kind,
                android_device: "K",
                ios_system: "18_7",
                macos_desc: "10_15_7",
                accept: $accept,
                emulator: new_chrome_emulator,
            },
        )
    };
}

/// Chrome 155 added `image/jxl` to the `Accept` header.
const CHROME_ACCEPT_JXL: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";

const PROFILES: &[(Impersonate, ChromiumRow)] = &[
    chrome_row!(
        ChromeV144,
        144,
        r#""Not(A:Brand";v="8", "Chromium";v="144", "Google Chrome";v="144""#,
        SecChUaFirst
    ),
    chrome_row!(
        ChromeV145,
        145,
        r#""Not:A-Brand";v="99", "Google Chrome";v="145", "Chromium";v="145""#,
        SecChUaFirst
    ),
    // Two brands only, `Not-A.Brand` first — NOT the usual three-brand Chrome layout.
    chrome_row!(
        ChromeV146,
        146,
        r#""Not-A.Brand";v="24", "Chromium";v="146""#,
        SecChUaFirst
    ),
    chrome_row!(
        ChromeV147,
        147,
        r#""Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147""#,
        SecChUaFirst
    ),
    chrome_row!(
        ChromeV148,
        148,
        r#""Chromium";v="148", "Google Chrome";v="148", "Not/A)Brand";v="99""#,
        UpgradeFirst
    ),
    chrome_row!(
        ChromeV149,
        149,
        r#""Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24""#,
        UpgradeFirst
    ),
    chrome_row!(
        ChromeV150,
        150,
        r#""Not;A=Brand";v="8", "Chromium";v="150", "Google Chrome";v="150""#,
        Chrome150
    ),
    chrome_row!(
        ChromeV151,
        151,
        r#""Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151""#,
        SecChUaFirst
    ),
    chrome_row!(
        ChromeV152,
        152,
        r#""Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152""#,
        UpgradeFirst
    ),
    chrome_row!(
        ChromeV153,
        153,
        r#""Google Chrome";v="153", "Not_A Brand";v="8", "Chromium";v="153""#,
        UpgradeFirst
    ),
    chrome_row!(
        ChromeV154,
        154,
        r#""Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99""#,
        UpgradeFirst
    ),
    chrome_row!(
        ChromeV155,
        155,
        r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
        UpgradeFirst,
        Some(CHROME_ACCEPT_JXL)
    ),
    chrome_row!(
        ChromeV156,
        156,
        r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
        SecChUaFirst,
        Some(CHROME_ACCEPT_JXL)
    ),
    chrome_row!(
        ChromeV157,
        157,
        r#""Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157""#,
        UpgradeFirst,
        Some(CHROME_ACCEPT_JXL)
    ),
    chrome_row!(
        ChromeV158,
        158,
        r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
        UpgradeFirst,
        Some(CHROME_ACCEPT_JXL)
    ),
    chrome_row!(
        ChromeV159,
        159,
        r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
        UpgradeFirst,
        Some(CHROME_ACCEPT_JXL)
    ),
];

fn profile(version: Impersonate) -> &'static ChromiumRow {
    PROFILES
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, row)| row)
        .expect("known Chrome version")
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

/// Builds browser settings for a specific Chrome version and OS.
pub(crate) fn build_chrome_settings(
    chrome: Impersonate,
    os: crate::imp::ImpersonateOS,
) -> crate::imp::BrowserSettings {
    let row = profile(chrome);
    super::chromium_settings(ChromiumFamily::Chrome, os, emulator(row.major), row)
}

fn new_chrome_emulator(major: u16) -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Chrome, BrowserVersion::new(major, 0, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::CHROME.to_vec());
    // Chrome 150+ advertises ML-DSA post-quantum signature schemes; earlier versions do not.
    emulator.signature_algorithms = Some(if major >= 150 {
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

    const CHROME_AKAMAI_TEXT: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
    const CHROME_AKAMAI_HASH: &str = "52d84b11737d980aef856699f885ca86";

    const CHROME146_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const CHROME146_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_fe0d,002b,0012,44cd,000a,ff01,0033,0005,0023,0000,000d,0010,000b,001b,0017,002d_0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME146_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";

    #[test]
    fn chrome146_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV146);
        assert_eq!(ja4, CHROME146_JA4, "Chrome 146 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME146_JA4_RO, "Chrome 146 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV146, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME146_USER_AGENT
        );
        // Two brands, "Not-A.Brand" FIRST — code used to send 3 brands in the reverse order.
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Not-A.Brand\";v=\"24\", \"Chromium\";v=\"146\"",
            "Chrome 146 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 146 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 146 akamai_hash mismatch"
        );
    }

    const CHROME148_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const CHROME148_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0005,fe0d,0033,0023,0010,0000,002b,0017,001b,44cd,ff01,000d,002d,000b,0012,000a_0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME148_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";

    #[test]
    fn chrome148_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV148);
        assert_eq!(ja4, CHROME148_JA4, "Chrome 148 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME148_JA4_RO, "Chrome 148 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV148, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME148_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 148 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 148 akamai_hash mismatch"
        );
    }

    const CHROME149_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const CHROME149_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000d,0005,ff01,0023,0033,0010,0000,000b,fe0d,0017,002b,001b,002d,000a,44cd,0012_0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME149_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

    #[test]
    fn chrome149_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV149);
        assert_eq!(ja4, CHROME149_JA4, "Chrome 149 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME149_JA4_RO, "Chrome 149 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV149, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME149_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 149 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 149 akamai_hash mismatch"
        );
    }

    const CHROME150_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const CHROME150_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,0000,000d,0010,fe0d,0023,000a,000b,0017,0012,0033,002b,001b,0005,44cd,002d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME150_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";

    #[test]
    fn chrome150_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV150);
        assert_eq!(ja4, CHROME150_JA4, "Chrome 150 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME150_JA4_RO, "Chrome 150 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV150, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME150_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 150 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 150 akamai_hash mismatch"
        );
    }

    const CHROME151_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const CHROME151_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_001b,0000,44cd,000b,0033,ff01,000d,002d,0010,002b,fe0d,0023,000a,0012,0017,0005_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME151_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

    #[test]
    fn chrome151_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV151);
        assert_eq!(ja4, CHROME151_JA4, "Chrome 151 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME151_JA4_RO, "Chrome 151 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV151, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME151_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 151 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 151 akamai_hash mismatch"
        );
    }

    const CHROME152_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME152_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,0000,fe0d,001b,000b,0012,0033,002d,ca34,000a,44cd,0017,002b,0005,0023,000d,0010_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME152_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36";

    #[test]
    fn chrome152_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV152);
        assert_eq!(ja4, CHROME152_JA4, "Chrome 152 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME152_JA4_RO, "Chrome 152 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV152, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME152_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
            "Chrome 152 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 152 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 152 akamai_hash mismatch"
        );
    }

    const CHROME153_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME153_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0000,002d,ca34,fe0d,001b,000b,0023,44cd,002b,000a,0005,0033,0010,0017,0012,000d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME153_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36";

    #[test]
    fn chrome153_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV153);
        assert_eq!(ja4, CHROME153_JA4, "Chrome 153 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME153_JA4_RO, "Chrome 153 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV153, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME153_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Google Chrome\";v=\"153\", \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"153\"",
            "Chrome 153 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 153 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 153 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_154.txt: own raw order, real sec-ch-ua.
    const CHROME154_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME154_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0033,002b,002d,0017,ca34,44cd,0023,0005,000d,fe0d,0000,0012,001b,000a,000b,ff01,0010_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME154_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36";

    #[test]
    fn chrome154_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV154);
        assert_eq!(ja4, CHROME154_JA4, "Chrome 154 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME154_JA4_RO, "Chrome 154 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV154, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME154_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\"",
            "Chrome 154 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 154 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 154 akamai_hash mismatch"
        );
    }

    const CHROME155_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME155_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_002b,000a,001b,0000,0017,ff01,44cd,002d,0012,0033,0023,0010,000d,0005,000b,ca34,fe0d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME155_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";

    #[test]
    fn chrome155_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV155);
        assert_eq!(ja4, CHROME155_JA4, "Chrome 155 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME155_JA4_RO, "Chrome 155 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV155, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME155_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Google Chrome";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Chrome 155 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 155 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 155 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_156.txt: sec-ch-ua first, own raw extension order.
    const CHROME156_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME156_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000a,002d,ca34,0012,0010,ff01,0000,0005,000b,fe0d,0023,0033,44cd,0017,001b,002b,000d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME156_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";

    #[test]
    fn chrome156_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV156);
        assert_eq!(ja4, CHROME156_JA4, "Chrome 156 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME156_JA4_RO, "Chrome 156 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV156, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME156_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156""#,
            "Chrome 156 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_sec_ch_ua_first().clone(),
            "Chrome 156 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 156 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 156 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_157.txt: upgrade-first order, own raw extension order.
    const CHROME157_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME157_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0012,0023,001b,000b,44cd,002d,0033,0005,002b,0017,ca34,0010,000d,ff01,0000,000a,fe0d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME157_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";

    #[test]
    fn chrome157_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV157);
        assert_eq!(ja4, CHROME157_JA4, "Chrome 157 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME157_JA4_RO, "Chrome 157 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV157, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME157_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157""#,
            "Chrome 157 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Chrome 157 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 157 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 157 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_158.txt: upgrade-first order, own raw extension order.
    const CHROME158_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME158_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_fe0d,0017,0000,ff01,0023,000a,ca34,0010,002b,44cd,0033,000b,0012,002d,0005,000d,001b_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME158_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

    #[test]
    fn chrome158_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV158);
        assert_eq!(ja4, CHROME158_JA4, "Chrome 158 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME158_JA4_RO, "Chrome 158 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV158, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME158_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158""#,
            "Chrome 158 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Chrome 158 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 158 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 158 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_159.txt: upgrade-first order, own raw extension order.
    const CHROME159_JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";
    const CHROME159_JA4_RO: &str = "t13d1517h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000d,0023,0012,002d,0005,44cd,001b,002b,0033,0000,0017,0010,000b,ff01,ca34,fe0d,000a_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const CHROME159_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

    #[test]
    fn chrome159_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::ChromeV159);
        assert_eq!(ja4, CHROME159_JA4, "Chrome 159 JA4 mismatch");
        assert_eq!(ja4_ro, CHROME159_JA4_RO, "Chrome 159 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::ChromeV159, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            CHROME159_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Chrome 159 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Chrome 159 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, CHROME_AKAMAI_TEXT, "Chrome 159 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            CHROME_AKAMAI_HASH,
            "Chrome 159 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/chrome_150.txt: sec-purpose + sec-ch-ua-first order.
    #[test]
    fn chrome150_sends_sec_purpose() {
        let settings = get_browser_settings(Impersonate::ChromeV150, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("sec-purpose")
                .unwrap()
                .to_str()
                .unwrap(),
            "prefetch;prerender",
            "Chrome 150 must send sec-purpose per capture"
        );
        assert_eq!(
            settings.http2.headers_order.unwrap(),
            super::super::header_order_chrome150().clone(),
            "Chrome 150 header order mismatch vs capture"
        );
    }

    // tls_real_profiles/chrome_151.txt: sec-ch-ua-first order, no `sec-purpose`.
    #[test]
    fn chrome151_has_no_sec_purpose() {
        let settings = get_browser_settings(Impersonate::ChromeV151, Some(ImpersonateOS::Linux));
        assert!(
            settings.headers.get("sec-purpose").is_none(),
            "Chrome 151 must not send sec-purpose per capture"
        );
        assert_eq!(
            settings.http2.headers_order.unwrap(),
            super::super::header_order_sec_ch_ua_first().clone(),
            "Chrome 151 header order mismatch vs capture"
        );
    }

    // tls_real_profiles/chrome_152.txt: upgrade-first order, no `sec-purpose`.
    #[test]
    fn chrome152_has_no_sec_purpose() {
        let settings = get_browser_settings(Impersonate::ChromeV152, Some(ImpersonateOS::Linux));
        assert!(
            settings.headers.get("sec-purpose").is_none(),
            "Chrome 152 must not send sec-purpose per capture"
        );
        assert_eq!(
            settings.http2.headers_order.unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Chrome 152 header order mismatch vs capture"
        );
    }
}
