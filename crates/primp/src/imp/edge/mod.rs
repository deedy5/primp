//! Edge browser impersonation settings (Chrome-based TLS/HTTP2, Edge-specific headers).
//!
//! # Usage
//!
//! ```rust
//! use primp::{Client, Impersonate};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = Client::builder()
//!         .impersonate(Impersonate::EdgeV144)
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

macro_rules! edge_row {
    ($v:ident, $m:literal, $sec:literal, $kind:ident) => {
        (
            Impersonate::$v,
            ChromiumRow {
                major: $m,
                browser_full: concat!($m, ".0.0.0"),
                chrome_full: concat!($m, ".0.0.0"),
                sec_ch_ua: $sec,
                kind: HeadersKind::$kind,
                android_device: "Pixel 3 XL",
                ios_system: "18_7_4",
                macos_desc: "10_15_7",
                accept: None,
                emulator: new_edge_emulator,
            },
        )
    };
}

const PROFILES: &[(Impersonate, ChromiumRow)] = &[
    edge_row!(
        EdgeV144,
        144,
        r#""Not(A:Brand";v="8", "Chromium";v="144", "Microsoft Edge";v="144""#,
        SecChUaFirst
    ),
    edge_row!(
        EdgeV145,
        145,
        r#""Not:A-Brand";v="99", "Microsoft Edge";v="145", "Chromium";v="145""#,
        SecChUaFirst
    ),
    edge_row!(
        EdgeV146,
        146,
        r#""Chromium";v="146", "Not-A.Brand";v="24", "Microsoft Edge";v="146""#,
        UpgradeFirst
    ),
    // Real capture: `Edg/147.0.3912.51`, Android device `SM-G973F`.
    (
        Impersonate::EdgeV147,
        ChromiumRow {
            major: 147,
            browser_full: "147.0.3912.51",
            chrome_full: "147.0.0.0",
            sec_ch_ua: r#""Microsoft Edge";v="147", "Not.A/Brand";v="8", "Chromium";v="147""#,
            kind: HeadersKind::UpgradeFirst,
            android_device: "SM-G973F",
            ios_system: "18_7_4",
            macos_desc: "10_15_7",
            accept: None,
            emulator: new_edge_emulator,
        },
    ),
    edge_row!(
        EdgeV148,
        148,
        r#""Chromium";v="148", "Microsoft Edge";v="148", "Not/A)Brand";v="99""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV149,
        149,
        r#""Microsoft Edge";v="149", "Chromium";v="149", "Not)A;Brand";v="24""#,
        SecChUaFirst
    ),
    edge_row!(
        EdgeV150,
        150,
        r#""Not;A=Brand";v="8", "Chromium";v="150", "Microsoft Edge";v="150""#,
        SecChUaFirst
    ),
    edge_row!(
        EdgeV151,
        151,
        r#""Not=A?Brand";v="99", "Microsoft Edge";v="151", "Chromium";v="151""#,
        SecChUaFirst
    ),
    edge_row!(
        EdgeV152,
        152,
        r#""Chromium";v="152", "Not?A_Brand";v="24", "Microsoft Edge";v="152""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV153,
        153,
        r#""Microsoft Edge";v="153", "Not_A Brand";v="8", "Chromium";v="153""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV154,
        154,
        r#""Chromium";v="154", "Microsoft Edge";v="154", "Not A(Brand";v="99""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV155,
        155,
        r#""Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV156,
        156,
        r#""Not:A-Brand";v="8", "Chromium";v="156", "Microsoft Edge";v="156""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV157,
        157,
        r#""Not-A.Brand";v="99", "Microsoft Edge";v="157", "Chromium";v="157""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV158,
        158,
        r#""Chromium";v="158", "Not.A/Brand";v="24", "Microsoft Edge";v="158""#,
        UpgradeFirst
    ),
    edge_row!(
        EdgeV159,
        159,
        r#""Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
        UpgradeFirst
    ),
];

fn profile(version: Impersonate) -> &'static ChromiumRow {
    PROFILES
        .iter()
        .find(|(v, _)| *v == version)
        .map(|(_, row)| row)
        .expect("known Edge version")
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

/// Builds browser settings for a specific Edge version and OS.
pub(crate) fn build_edge_settings(
    edge: Impersonate,
    os: crate::imp::ImpersonateOS,
) -> crate::imp::BrowserSettings {
    let row = profile(edge);
    super::chromium_settings(ChromiumFamily::Edge, os, emulator(row.major), row)
}

fn new_edge_emulator(major: u16) -> BrowserEmulator {
    let mut emulator = BrowserEmulator::new(BrowserType::Edge, BrowserVersion::new(major, 0, 0));
    emulator.cipher_suites = Some(emulation::cipher_suites::EDGE.to_vec());
    // Edge 150+ advertises ML-DSA post-quantum signature schemes; earlier versions do not.
    emulator.signature_algorithms = Some(if major >= 150 {
        emulation::signature_algorithms::CHROME_V150.to_vec()
    } else {
        emulation::signature_algorithms::EDGE.to_vec()
    });
    emulator.named_groups = Some(emulation::named_groups::EDGE.to_vec());
    emulator.extension_order_seed = Some(emulation::extension_order::EDGE);
    emulator
}

#[cfg(test)]
mod tests {
    use crate::imp::{get_browser_settings, Impersonate, ImpersonateOS};

    const EDGE_AKAMAI_TEXT: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
    const EDGE_AKAMAI_HASH: &str = "52d84b11737d980aef856699f885ca86";

    const EDGE146_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const EDGE146_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,0017,0023,0012,0005,000d,001b,0000,0033,000b,000a,fe0d,0010,44cd,002d,002b_0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE146_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36 Edg/146.0.0.0";

    #[test]
    fn edge146_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV146);
        assert_eq!(ja4, EDGE146_JA4, "Edge 146 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE146_JA4_RO, "Edge 146 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV146, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE146_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 146 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 146 akamai_hash mismatch"
        );
    }

    const EDGE148_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const EDGE148_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0012,0005,0033,002d,0023,ff01,000d,0010,002b,fe0d,0000,0017,000a,44cd,001b,000b_0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE148_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0";

    #[test]
    fn edge148_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV148);
        assert_eq!(ja4, EDGE148_JA4, "Edge 148 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE148_JA4_RO, "Edge 148 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV148, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE148_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 148 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 148 akamai_hash mismatch"
        );
    }

    const EDGE149_JA4: &str = "t13d1516h2_8daaf6152771_d8a2da3f94cd";
    const EDGE149_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_000a,0033,0010,ff01,0000,0012,0005,0017,0023,44cd,001b,002d,002b,fe0d,000d,000b_0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE149_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0";

    #[test]
    fn edge149_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV149);
        assert_eq!(ja4, EDGE149_JA4, "Edge 149 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE149_JA4_RO, "Edge 149 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV149, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE149_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 149 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 149 akamai_hash mismatch"
        );
    }

    const EDGE150_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE150_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0005,ff01,0012,0010,fe0d,0017,0023,000b,000a,001b,0000,002b,44cd,002d,0033,000d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE150_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0";

    #[test]
    fn edge150_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV150);
        assert_eq!(ja4, EDGE150_JA4, "Edge 150 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE150_JA4_RO, "Edge 150 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV150, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE150_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 150 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 150 akamai_hash mismatch"
        );
    }

    const EDGE151_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE151_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0012,000d,0017,44cd,002d,fe0d,ff01,002b,0023,0010,0005,0033,000a,000b,0000,001b_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE151_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 Edg/151.0.0.0";

    #[test]
    fn edge151_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV151);
        assert_eq!(ja4, EDGE151_JA4, "Edge 151 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE151_JA4_RO, "Edge 151 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV151, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE151_USER_AGENT
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 151 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 151 akamai_hash mismatch"
        );
    }

    const EDGE152_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE152_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_44cd,fe0d,0000,0023,000a,000b,002d,0010,ff01,001b,000d,0017,0005,0033,002b,0012_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE152_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 Edg/152.0.0.0";

    #[test]
    fn edge152_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV152);
        assert_eq!(ja4, EDGE152_JA4, "Edge 152 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE152_JA4_RO, "Edge 152 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV152, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE152_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Microsoft Edge\";v=\"152\"",
            "Edge 152 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 152 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 152 akamai_hash mismatch"
        );
    }

    const EDGE153_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE153_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0005,0012,000d,001b,0033,0017,0000,0023,000b,44cd,002b,fe0d,000a,ff01,002d,0010_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE153_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36 Edg/153.0.0.0";

    #[test]
    fn edge153_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV153);
        assert_eq!(ja4, EDGE153_JA4, "Edge 153 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE153_JA4_RO, "Edge 153 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV153, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE153_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Microsoft Edge\";v=\"153\", \"Not_A Brand\";v=\"8\", \"Chromium\";v=\"153\"",
            "Edge 153 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 153 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 153 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/edge_154.txt: 16 exts, still no trust_anchors.
    const EDGE154_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE154_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_44cd,ff01,0010,0017,0005,fe0d,0012,0033,0023,000a,001b,0000,002d,000b,000d,002b_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE154_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36 Edg/154.0.0.0";

    #[test]
    fn edge154_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV154);
        assert_eq!(ja4, EDGE154_JA4, "Edge 154 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE154_JA4_RO, "Edge 154 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV154, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE154_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            "\"Chromium\";v=\"154\", \"Microsoft Edge\";v=\"154\", \"Not A(Brand\";v=\"99\"",
            "Edge 154 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 154 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 154 akamai_hash mismatch"
        );
    }

    const EDGE155_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE155_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0010,fe0d,001b,0000,0033,0017,000a,44cd,0012,000d,ff01,000b,0023,002b,0005,002d_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE155_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";

    #[test]
    fn edge155_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV155);
        assert_eq!(ja4, EDGE155_JA4, "Edge 155 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE155_JA4_RO, "Edge 155 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV155, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE155_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Microsoft Edge";v="155", "Chromium";v="155", "Not(A:Brand";v="24""#,
            "Edge 155 sec-ch-ua mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 155 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 155 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/edge_156.txt: upgrade-first order, own raw extension order.
    const EDGE156_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE156_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_ff01,000b,001b,0005,002b,0010,44cd,0023,0012,000d,0033,fe0d,0017,002d,0000,000a_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE156_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0";

    #[test]
    fn edge156_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV156);
        assert_eq!(ja4, EDGE156_JA4, "Edge 156 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE156_JA4_RO, "Edge 156 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV156, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE156_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Not:A-Brand";v="8", "Chromium";v="156", "Microsoft Edge";v="156""#,
            "Edge 156 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Edge 156 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 156 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 156 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/edge_157.txt: upgrade-first order, own raw extension order.
    const EDGE157_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE157_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_44cd,000a,000d,002d,fe0d,ff01,001b,0017,0000,0005,0012,0033,0010,000b,002b,0023_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE157_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0";

    #[test]
    fn edge157_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV157);
        assert_eq!(ja4, EDGE157_JA4, "Edge 157 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE157_JA4_RO, "Edge 157 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV157, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE157_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Not-A.Brand";v="99", "Microsoft Edge";v="157", "Chromium";v="157""#,
            "Edge 157 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Edge 157 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 157 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 157 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/edge_158.txt: upgrade-first order, own raw extension order.
    const EDGE158_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE158_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0033,0000,0023,000b,001b,ff01,000d,000a,44cd,0017,002d,002b,fe0d,0012,0010,0005_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE158_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0";

    #[test]
    fn edge158_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV158);
        assert_eq!(ja4, EDGE158_JA4, "Edge 158 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE158_JA4_RO, "Edge 158 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV158, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE158_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Chromium";v="158", "Not.A/Brand";v="24", "Microsoft Edge";v="158""#,
            "Edge 158 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Edge 158 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 158 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 158 akamai_hash mismatch"
        );
    }

    // tls_real_profiles/edge_159.txt: upgrade-first order, own raw extension order.
    const EDGE159_JA4: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
    const EDGE159_JA4_RO: &str = "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035_0012,fe0d,002d,000d,000a,0017,0033,0000,002b,ff01,44cd,0010,000b,001b,0005,0023_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
    const EDGE159_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0";

    #[test]
    fn edge159_offline() {
        let (ja4, ja4_ro) = super::super::extract_ja4(Impersonate::EdgeV159);
        assert_eq!(ja4, EDGE159_JA4, "Edge 159 JA4 mismatch");
        assert_eq!(ja4_ro, EDGE159_JA4_RO, "Edge 159 JA4_ro mismatch");
        let settings = get_browser_settings(Impersonate::EdgeV159, Some(ImpersonateOS::Linux));
        assert_eq!(
            settings
                .headers
                .get("user-agent")
                .unwrap()
                .to_str()
                .unwrap(),
            EDGE159_USER_AGENT
        );
        assert_eq!(
            settings.headers.get("sec-ch-ua").unwrap().to_str().unwrap(),
            r#""Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159""#,
            "Edge 159 sec-ch-ua mismatch vs capture"
        );
        assert_eq!(
            settings.http2.headers_order.clone().unwrap(),
            super::super::header_order_upgrade_first_sec_chua_last().clone(),
            "Edge 159 header order mismatch vs capture"
        );
        let text = super::super::compute_akamai_text(&settings.http2);
        assert_eq!(text, EDGE_AKAMAI_TEXT, "Edge 159 akamai_text mismatch");
        assert_eq!(
            super::super::compute_akamai_hash(&text),
            EDGE_AKAMAI_HASH,
            "Edge 159 akamai_hash mismatch"
        );
    }
}
