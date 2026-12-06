//! Browser impersonation logic: applies browser-specific TLS, HTTP/2, and
//! header settings to a client builder.

use std::sync::{Arc, OnceLock};

use crate::imp::{BrowserSettings, Http2Data};

/// TLS options to apply when building an impersonated client. These mirror the
/// `ClientBuilder` TLS settings that impersonation otherwise skips.
pub(crate) struct ImpersonationTls {
    pub(crate) certs_verification: bool,
    pub(crate) hostname_verification: bool,
    pub(crate) tls_certs_only: bool,
    pub(crate) crls: Vec<crate::tls::CertificateRevocationList>,
    pub(crate) identity: Option<crate::Identity>,
    pub(crate) tls_sni: bool,
    pub(crate) tls_sslkeylogfile: bool,
    pub(crate) min_tls_version: Option<crate::tls::Version>,
    pub(crate) max_tls_version: Option<crate::tls::Version>,
}

/// Apply impersonation settings to a primp ClientBuilder.
pub(crate) fn apply_impersonation(
    builder: crate::ClientBuilder,
    settings: BrowserSettings,
    custom_certs: &[crate::Certificate],
    tls: ImpersonationTls,
) -> crate::Result<crate::Client> {
    let tls_config = build_impersonate_tls_config(&settings, custom_certs, &tls)?;
    let mut builder = builder.use_preconfigured_tls(tls_config);
    builder = apply_http2_settings(builder, &settings.http2);
    builder = builder.default_headers(settings.headers);

    if !settings.gzip {
        builder = builder.no_gzip();
    }
    if !settings.brotli {
        builder = builder.no_brotli();
    }
    if !settings.zstd {
        builder = builder.no_zstd();
    }
    if !settings.deflate {
        builder = builder.no_deflate();
    }

    builder.clear_impersonation().build()
}

/// The crypto provider every impersonated client verifies with.
///
/// Pinned to aws-lc-rs: a profile's ClientHello and the provider's verification
/// set must agree, or a conforming server may pick an offered scheme the
/// verifier rejects. Chrome/Edge 150+ and Opera 134+ offer ML-DSA, and only this
/// provider's set is guaranteed to cover it. See [`crate::ClientBuilder::impersonate`]
/// for the user-visible consequence.
fn impersonation_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(build_pinned_provider).clone()
}

/// Uncached pinned provider; lets tests bypass the `OnceLock`.
fn build_pinned_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub(crate) fn build_impersonate_tls_config(
    settings: &BrowserSettings,
    custom_certs: &[crate::Certificate],
    tls: &ImpersonationTls,
) -> crate::Result<rustls::ClientConfig> {
    use crate::tls::{IgnoreHostname, NoVerifier};
    use rustls::client::EchMode;

    static DEFAULT_ROOT_STORE: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();

    let provider = impersonation_crypto_provider();
    // Per build, not in the `OnceLock`: a FIPS default can be installed after
    // the first impersonated client, so the check must still see it.
    if rustls::crypto::CryptoProvider::get_default().is_some_and(|p| p.fips()) {
        log::warn!(
            "impersonation is not FIPS-compatible: using non-FIPS aws-lc-rs \
             despite an installed FIPS default"
        );
    }

    let signature_algorithms = provider.signature_verification_algorithms;

    let root_store = if tls.tls_certs_only {
        Arc::new(crate::tls::rustls_store(custom_certs)?)
    } else if custom_certs.is_empty() {
        DEFAULT_ROOT_STORE
            .get_or_init(|| Arc::new(crate::tls::default_root_store().clone()))
            .clone()
    } else {
        Arc::new(crate::tls::merged_root_store(custom_certs)?)
    };

    let needs_ech_grease =
        settings.browser_emulator.is_chrome_based() || settings.browser_emulator.is_firefox();

    // Build the base config (verifier stage) for this browser.
    // Honor tls_version_min/max even under impersonation (mirrors non-impersonated path).
    // Unknown versions (SSLv2/SSLv3/future) are dropped fail-closed on both
    // filters so min/max behave symmetrically for version pinning.
    let mut versions = rustls::ALL_VERSIONS.to_vec();
    if let Some(min) = tls.min_tls_version {
        versions.retain(|&sv| crate::tls::Version::version_ge_min(sv.version, min));
    }
    if let Some(max) = tls.max_tls_version {
        versions.retain(|&sv| crate::tls::Version::version_le_max(sv.version, max));
    }
    if versions.is_empty() {
        return Err(crate::error::builder("empty supported tls versions"));
    }
    let version_filtered = versions.len() != rustls::ALL_VERSIONS.len();
    if needs_ech_grease && version_filtered {
        log::warn!(
            "ECH GREASE suppressed due to custom TLS version filter (versions={:?}); JA4 fingerprint will differ from browser",
            versions
                .iter()
                .map(|v| format!("{:?}", v.version))
                .collect::<Vec<_>>()
        );
    }
    let verifier_builder = if needs_ech_grease && !version_filtered {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_ech(EchMode::Grease(get_ech_grease_config()))
            .map_err(|e| crate::error::builder(format!("invalid ECH GREASE config: {e}")))?
    } else {
        // When version filtered, build via explicit versions (ECH GREASE is omitted to allow filtering;
        // the user explicitly requested a version range which takes precedence over fingerprint fidelity).
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&versions)
            .map_err(|e| crate::error::builder(format!("invalid TLS versions: {e}")))?
    };

    // Honor `danger_accept_invalid_certs` / `danger_accept_invalid_hostnames`
    // and any custom root certificates, matching the non-impersonation TLS
    // build path (see `ClientBuilder::build`).
    let cert_builder = if !tls.certs_verification {
        verifier_builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
    } else if !tls.hostname_verification {
        // Both the normal and impersonation TLS build paths permit disabling
        // hostname verification without `tls_certs_only()`.
        verifier_builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(IgnoreHostname::new(
                (*root_store).clone(),
                signature_algorithms,
            )))
    } else if tls.tls_certs_only {
        if tls.crls.is_empty() {
            verifier_builder.with_root_certificates(root_store)
        } else {
            let crls = tls
                .crls
                .iter()
                .map(|e| e.as_rustls_crl())
                .collect::<Vec<_>>();
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                root_store,
                provider.clone(),
            )
            .with_crls(crls)
            .build()
            .map_err(|_| crate::error::builder("invalid TLS verification settings"))?;
            verifier_builder.with_webpki_verifier(verifier)
        }
    } else {
        verifier_builder.with_root_certificates(root_store)
    };

    let mut config = if let Some(id) = &tls.identity {
        id.clone().add_to_rustls(cert_builder)?
    } else {
        cert_builder.with_no_client_auth()
    };

    config.enable_sni = tls.tls_sni;
    if tls.tls_sslkeylogfile {
        config.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    config.browser_emulation = Some((*settings.browser_emulator).clone());
    config.alpn_protocols = vec!["h2".into(), "http/1.1".into()];

    if settings.browser_emulator.is_chrome_based() {
        // Real Chrome/Edge/Opera (BoringSSL) advertise ONLY brotli in the
        // `compress_certificate` extension. Advertising zlib as well changes
        // the extension body on the wire and defeats impersonation fidelity
        // (JA4 hashes extension *types*, so this mismatch is invisible to the
        // JA4 tests — see `cert_compression_tests`).
        config.cert_decompressors.retain(|d| {
            matches!(
                d.algorithm(),
                rustls::CertificateCompressionAlgorithm::Brotli
            )
        });
    } else if settings.browser_emulator.is_firefox() {
        config.cert_decompressors.sort_by(|a, b| {
            let a_is_zlib = matches!(a.algorithm(), rustls::CertificateCompressionAlgorithm::Zlib);
            let b_is_zlib = matches!(b.algorithm(), rustls::CertificateCompressionAlgorithm::Zlib);
            b_is_zlib.cmp(&a_is_zlib)
        });
    }

    Ok(config)
}

/// Applies an optional builder method for each `Http2Data` field in one line.
macro_rules! apply_opt {
    ($builder:ident, $http2:ident, $v:ident, $($field:ident => $method:ident = $expr:expr),+ $(,)?) => {
        $(
            if let Some($v) = &$http2.$field {
                $builder = $builder.$method($expr);
            }
        )+
    };
}

fn apply_http2_settings(
    mut builder: crate::ClientBuilder,
    http2: &Http2Data,
) -> crate::ClientBuilder {
    apply_opt!(builder, http2, v,
        initial_stream_window_size => http2_initial_stream_window_size = *v,
        initial_connection_window_size => http2_initial_connection_window_size = *v,
        max_concurrent_streams => http2_max_concurrent_streams = *v,
        max_frame_size => http2_max_frame_size = *v,
        max_header_list_size => http2_max_header_list_size = *v,
        header_table_size => http2_header_table_size = *v,
        enable_push => http2_enable_push = *v,
        settings_order => http2_settings_order = v.clone(),
        headers_pseudo_order => http2_headers_pseudo_order = v.clone(),
        headers_priority => http2_headers_priority = Some(*v),
        headers_order => http2_headers_order = v.clone(),
        no_rfc7540_priorities => http2_no_rfc7540_priorities = *v,
        enable_connect_protocol => http2_enable_connect_protocol = u32::from(*v),
        initial_stream_id => http2_initial_stream_id = *v,
        initial_stream_window_size_increment => http2_initial_stream_window_size_increment = *v,
    );
    builder
}

fn get_ech_grease_config() -> rustls::client::EchGreaseConfig {
    use rustls::client::EchGreaseConfig;
    use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
    use rustls::crypto::hpke::HpkePublicKey;
    use std::sync::OnceLock;

    const GREASE_25519_PUBKEY: &[u8] = &[
        0x67, 0x35, 0xCA, 0x50, 0x21, 0xFC, 0x4F, 0xE6, 0x29, 0x3B, 0x31, 0x2C, 0xB5, 0xE0, 0x97,
        0xD8, 0x55, 0x1A, 0x8F, 0x8B, 0xA4, 0x77, 0xAB, 0xFA, 0xBE, 0xA4, 0x53, 0xA3, 0x82, 0x7C,
        0x8A, 0x4B,
    ];

    static ECH_GREASE_CONFIG: OnceLock<rustls::client::EchGreaseConfig> = OnceLock::new();

    ECH_GREASE_CONFIG
        .get_or_init(|| {
            EchGreaseConfig::new(
                DH_KEM_X25519_HKDF_SHA256_AES_128,
                HpkePublicKey(GREASE_25519_PUBKEY.to_vec()),
            )
        })
        .clone()
}

#[cfg(test)]
mod cert_compression_tests {
    //! Regression tests asserting the advertised `compress_certificate` (extension
    //! 0x1b) algorithm list matches real captures. JA4
    //! hashes extension *types*, not bodies, so the live JA4 tests miss a wrong
    //! algorithm list; these offline tests inspect the built `ClientConfig`.

    use super::ImpersonationTls;
    use super::build_impersonate_tls_config;
    use crate::imp::{ALL_PROFILES, Impersonate, ImpersonateOS, get_browser_settings};
    use rustls::CertificateCompressionAlgorithm as Alg;

    fn advertised_algorithms(imp: Impersonate) -> Vec<Alg> {
        let settings = get_browser_settings(imp, Some(ImpersonateOS::Linux));
        let tls = ImpersonationTls {
            certs_verification: true,
            hostname_verification: true,
            tls_certs_only: false,
            crls: vec![],
            identity: None,
            tls_sni: true,
            tls_sslkeylogfile: false,
            min_tls_version: None,
            max_tls_version: None,
        };
        let config = build_impersonate_tls_config(&settings, &[], &tls)
            .expect("build impersonate tls config");
        config
            .cert_decompressors
            .iter()
            .map(|d| d.algorithm())
            .collect()
    }

    /// Real chrome-based captures advertise `compress_certificate` with a single
    /// algorithm — brotli. Advertising zlib too is a fingerprint mismatch
    /// (invisible to JA4) that defeats impersonation.
    #[test]
    fn chrome_based_advertise_brotli_only() {
        for imp in [
            Impersonate::ChromeV149,
            Impersonate::ChromeV150,
            Impersonate::ChromeV151,
            Impersonate::ChromeV152,
            Impersonate::ChromeV153,
            Impersonate::ChromeV154,
            Impersonate::ChromeV155,
            Impersonate::ChromeV156,
            Impersonate::ChromeV157,
            Impersonate::ChromeV158,
            Impersonate::EdgeV149,
            Impersonate::EdgeV150,
            Impersonate::EdgeV151,
            Impersonate::EdgeV152,
            Impersonate::EdgeV153,
            Impersonate::EdgeV154,
            Impersonate::EdgeV155,
            Impersonate::EdgeV156,
            Impersonate::EdgeV157,
            Impersonate::EdgeV158,
            Impersonate::OperaV132,
            Impersonate::OperaV133,
            Impersonate::OperaV134,
            Impersonate::OperaV135,
            Impersonate::OperaV136,
            Impersonate::OperaV137,
            Impersonate::OperaV138,
            Impersonate::OperaV139,
            Impersonate::OperaV140,
            Impersonate::OperaV141,
        ] {
            let algs = advertised_algorithms(imp);
            assert_eq!(
                algs,
                vec![Alg::Brotli],
                "{imp:?} must advertise brotli-only cert compression (real capture), got {algs:?}",
            );
        }
    }

    /// Firefox captures advertise zlib, brotli and zstd, with zlib first
    /// (`[zlib, brotli, zstd]`).
    #[test]
    fn firefox_advertises_zlib_first() {
        let algs = advertised_algorithms(Impersonate::FirefoxV140);
        assert_eq!(
            algs,
            vec![Alg::Zlib, Alg::Brotli, Alg::Zstd],
            "Firefox must advertise [zlib, brotli, zstd] (zlib first), got {algs:?}",
        );
    }

    fn advertised_signature_schemes(imp: Impersonate) -> Vec<rustls::SignatureScheme> {
        let settings = get_browser_settings(imp, Some(ImpersonateOS::Linux));
        let tls = ImpersonationTls {
            certs_verification: true,
            hostname_verification: true,
            tls_certs_only: false,
            crls: vec![],
            identity: None,
            tls_sni: true,
            tls_sslkeylogfile: false,
            min_tls_version: None,
            max_tls_version: None,
        };
        let config = build_impersonate_tls_config(&settings, &[], &tls)
            .expect("build impersonate tls config");
        config
            .browser_emulation
            .as_ref()
            .unwrap()
            .signature_algorithms
            .clone()
            .unwrap()
    }

    /// Chrome/Edge 150 advertise the three ML-DSA schemes (mldsa44/65/87) first,
    /// then the classic 8; earlier versions (<=149) must NOT advertise ML-DSA.
    /// Opera 134 (Chrome-150-based) advertises them too. JA4's
    /// signature-algorithm hash (`c` field) depends on this.
    #[test]
    fn chrome_edge_150_advertise_mldsa() {
        use rustls::SignatureScheme::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
        let expected = [ML_DSA_44, ML_DSA_65, ML_DSA_87];

        for imp in [
            Impersonate::ChromeV150,
            Impersonate::ChromeV151,
            Impersonate::ChromeV152,
            Impersonate::ChromeV153,
            Impersonate::ChromeV154,
            Impersonate::ChromeV155,
            Impersonate::ChromeV156,
            Impersonate::ChromeV157,
            Impersonate::ChromeV158,
            Impersonate::EdgeV150,
            Impersonate::EdgeV151,
            Impersonate::EdgeV152,
            Impersonate::EdgeV153,
            Impersonate::EdgeV154,
            Impersonate::EdgeV155,
            Impersonate::EdgeV156,
            Impersonate::EdgeV157,
            Impersonate::EdgeV158,
            Impersonate::OperaV134,
            Impersonate::OperaV135,
            Impersonate::OperaV136,
            Impersonate::OperaV137,
            Impersonate::OperaV138,
            Impersonate::OperaV139,
            Impersonate::OperaV140,
            Impersonate::OperaV141,
        ] {
            let schemes = advertised_signature_schemes(imp);
            assert_eq!(
                &schemes[..3],
                &expected,
                "{imp:?} must advertise ML-DSA (mldsa44/65/87) first, got {schemes:?}",
            );
        }

        for imp in [
            Impersonate::ChromeV146,
            Impersonate::ChromeV149,
            Impersonate::EdgeV146,
            Impersonate::EdgeV149,
            Impersonate::OperaV133,
            // The non-Chromium profiles below are also ML-DSA-free per their
            // real captures. They are absent from `ALL_PROFILES`' coverage
            // only in the sense that this loop is the pin: without them, a
            // profile silently gaining ML-DSA would go unnoticed.
            Impersonate::FirefoxV140,
            Impersonate::FirefoxV150,
            Impersonate::FirefoxV153,
            Impersonate::SafariV18_5,
        ] {
            let schemes = advertised_signature_schemes(imp);
            assert!(
                !schemes
                    .iter()
                    .any(|s| matches!(s, ML_DSA_44 | ML_DSA_65 | ML_DSA_87)),
                "{imp:?} must NOT advertise ML-DSA (real capture has none), got {schemes:?}",
            );
        }
    }

    /// Every signature scheme a profile advertises must be verifiable by the
    /// crypto provider primp hands to rustls, with one deliberate exception:
    /// the SHA1 schemes below. If a genuinely selectable scheme were
    /// unverifiable, a conforming server could pick it and the handshake would
    /// fail.
    ///
    /// Since the sync to rustls 0.23.45 the provider's verification set is
    /// upstream's, which carries ML-DSA unconditionally, so it is no longer
    /// coupled to the profile: a profile that does not advertise ML-DSA will
    /// still accept an ML-DSA CertificateVerify. That is upstream's behaviour
    /// and only a weak deviation from RFC 8446 4.4.3, which makes avoiding
    /// unoffered schemes a *server* obligation. What primp controls is the
    /// advertising side, checked here and in `chrome_edge_150_advertise_mldsa`.
    ///
    /// The provider is resolved the way the code resolves it, so this cannot
    /// pass against a provider the code would never use.
    #[test]
    fn advertised_signature_schemes_are_verifiable() {
        /// Advertised for fingerprint fidelity, but unusable in either TLS
        /// version: TLS 1.3 rejects SHA1 via `supported_in_tls13`, and in TLS
        /// 1.2 both are absent from the provider `mapping`, so `convert_scheme`
        /// rejects them. Note `verify_tls12_signature`'s `algorithm().is_none()`
        /// gate does *not* fire — `algorithm()` returns `Some(RSA)` and
        /// `Some(ECDSA)`. Listed in discovery order.
        const FINGERPRINT_ONLY: &[rustls::SignatureScheme] = &[
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
        ];

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifiable = provider
            .signature_verification_algorithms
            .supported_schemes();

        // Collect every advertised scheme the provider cannot verify. Anything
        // genuinely selectable here would let a conforming server pick it and
        // fail the handshake, so the set must stay exactly the known
        // fingerprint-only schemes.
        let mut unverifiable: Vec<rustls::SignatureScheme> = vec![];
        for imp in ALL_PROFILES.iter() {
            for scheme in advertised_signature_schemes(*imp) {
                if !verifiable.contains(&scheme) && !unverifiable.contains(&scheme) {
                    unverifiable.push(scheme);
                }
            }
        }

        assert_eq!(
            unverifiable, FINGERPRINT_ONLY,
            "a profile advertises a scheme the provider cannot verify; if that is \
             intentional, add it to FINGERPRINT_ONLY with a note on why it cannot \
             be selected",
        );
    }

    /// ML-DSA-advertising profiles must be able to verify ML-DSA with the
    /// provider primp actually hands to rustls.
    #[test]
    fn mldsa_advertising_profiles_can_verify_mldsa() {
        use rustls::SignatureScheme::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
        let mldsa = [ML_DSA_44, ML_DSA_65, ML_DSA_87];
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();

        for imp in [
            Impersonate::ChromeV150,
            Impersonate::ChromeV151,
            Impersonate::ChromeV152,
            Impersonate::ChromeV153,
            Impersonate::ChromeV154,
            Impersonate::ChromeV155,
            Impersonate::ChromeV156,
            Impersonate::ChromeV157,
            Impersonate::ChromeV158,
            Impersonate::EdgeV150,
            Impersonate::EdgeV151,
            Impersonate::EdgeV152,
            Impersonate::EdgeV153,
            Impersonate::EdgeV154,
            Impersonate::EdgeV155,
            Impersonate::EdgeV156,
            Impersonate::EdgeV157,
            Impersonate::EdgeV158,
            Impersonate::OperaV134,
            Impersonate::OperaV135,
            Impersonate::OperaV136,
            Impersonate::OperaV137,
            Impersonate::OperaV138,
            Impersonate::OperaV139,
            Impersonate::OperaV140,
            Impersonate::OperaV141,
        ] {
            let advertised = advertised_signature_schemes(imp);
            assert!(
                mldsa.iter().all(|s| advertised.contains(s)),
                "{imp:?} advertises ML-DSA, so it must be offered; got {advertised:?}",
            );
            assert!(
                mldsa.iter().all(|s| schemes.contains(s)),
                "{imp:?} advertises ML-DSA, so its provider must verify it; got {schemes:?}",
            );
        }
    }

    /// aws-lc-rs with ML-DSA verification removed, as an application might install.
    fn provider_without_mldsa() -> rustls::crypto::CryptoProvider {
        use rustls::SignatureScheme::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
        use rustls_pki_types::SignatureVerificationAlgorithm;

        let base = rustls::crypto::aws_lc_rs::default_provider();
        let is_mldsa = |s: rustls::SignatureScheme| matches!(s, ML_DSA_44 | ML_DSA_65 | ML_DSA_87);

        let all: &'static [&'static dyn SignatureVerificationAlgorithm] = Box::leak(
            base.signature_verification_algorithms
                .all
                .to_vec()
                .into_boxed_slice(),
        );
        let mapping: &'static [(
            rustls::SignatureScheme,
            &'static [&'static dyn SignatureVerificationAlgorithm],
        )] = Box::leak(
            base.signature_verification_algorithms
                .mapping
                .iter()
                .filter(|(scheme, _)| !is_mldsa(*scheme))
                .copied()
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );

        rustls::crypto::CryptoProvider {
            signature_verification_algorithms: rustls::crypto::WebPkiSupportedAlgorithms {
                all,
                mapping,
            },
            ..base
        }
    }

    /// The pinned provider must not follow `CryptoProvider::get_default()`.
    ///
    /// Without the pin, an application that installed a provider stripped of
    /// ML-DSA got impersonated clients that could not verify the ML-DSA
    /// `CertificateVerify` a conforming server may send — Chrome/Edge 150+ and
    /// Opera 134+ all advertise it.
    ///
    /// Asserts the uncached constructor first, so the result cannot depend on
    /// whether another test already populated the `OnceLock`.
    #[test]
    fn impersonation_provider_ignores_an_installed_default() {
        use rustls::SignatureScheme::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
        let mldsa = [ML_DSA_44, ML_DSA_65, ML_DSA_87];

        // Installing is what gives this test teeth: with no default installed a
        // reverted pin would fall back to aws-lc-rs and pass. It mutates
        // process-global state, so no other test may install a default or
        // depend on `get_default()`.
        rustls::crypto::CryptoProvider::install_default(provider_without_mldsa())
            .expect("no other test installs a default provider in the lib test binary");

        let schemes = super::build_pinned_provider()
            .signature_verification_algorithms
            .supported_schemes();
        assert!(
            mldsa.iter().all(|s| schemes.contains(s)),
            "impersonation must verify ML-DSA regardless of the installed default \
             provider; got {schemes:?}"
        );
        let cached = super::impersonation_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes();
        assert!(
            mldsa.iter().all(|s| cached.contains(s)),
            "cached impersonation provider must also verify ML-DSA; got {cached:?}"
        );
    }

    fn tls_config_debug_for_versions(
        imp: Impersonate,
        min: Option<crate::tls::Version>,
        max: Option<crate::tls::Version>,
    ) -> String {
        let settings = get_browser_settings(imp, Some(ImpersonateOS::Linux));
        let tls = ImpersonationTls {
            certs_verification: true,
            hostname_verification: true,
            tls_certs_only: false,
            crls: vec![],
            identity: None,
            tls_sni: true,
            tls_sslkeylogfile: false,
            min_tls_version: min,
            max_tls_version: max,
        };
        let config = build_impersonate_tls_config(&settings, &[], &tls)
            .expect("build impersonate tls config");
        format!("{config:?}")
    }

    #[test]
    fn impersonation_max_tls12_excludes_tls13() {
        // Early-return bypass would still advertise 1.3 here.
        let dbg = tls_config_debug_for_versions(
            Impersonate::ChromeV151,
            None,
            Some(crate::tls::Version::TLS_1_2),
        );
        assert!(dbg.contains("TLSv1_2"), "max=1.2 must keep 1.2, got {dbg}");
        assert!(
            !dbg.contains("TLSv1_3"),
            "max=1.2 must exclude 1.3, got {dbg}"
        );
    }

    #[test]
    fn impersonation_min_tls13_excludes_tls12() {
        let dbg = tls_config_debug_for_versions(
            Impersonate::ChromeV151,
            Some(crate::tls::Version::TLS_1_3),
            None,
        );
        assert!(dbg.contains("TLSv1_3"), "min=1.3 must keep 1.3, got {dbg}");
        assert!(
            !dbg.contains("TLSv1_2"),
            "min=1.3 must exclude 1.2, got {dbg}"
        );
    }

    #[test]
    fn impersonation_accepts_crls_with_custom_roots() {
        let cert =
            crate::Certificate::from_der(include_bytes!("../tests/support/server.cert")).unwrap();
        let crl = crate::tls::CertificateRevocationList::from_pem(include_bytes!(
            "../tests/support/crl.pem"
        ))
        .unwrap();
        assert!(
            crate::Client::builder()
                .impersonate(crate::Impersonate::Chrome)
                .tls_certs_only([cert])
                .tls_crls_only([crl])
                .build()
                .is_ok()
        );
    }
}

#[cfg(test)]
mod version_filter_tests {
    use crate::tls::Version;

    #[test]
    fn unknown_versions_are_fail_closed_when_max_set() {
        // Calls the production predicate directly (no mirror).
        let max = Version::TLS_1_2;
        assert!(Version::version_le_max(
            rustls::ProtocolVersion::TLSv1_2,
            max
        ));
        assert!(!Version::version_le_max(
            rustls::ProtocolVersion::TLSv1_3,
            max
        ));
        // Pre-fix `unwrap_or(true)` let these through (fail-open).
        assert_eq!(Version::from_rustls(rustls::ProtocolVersion::SSLv2), None);
        assert!(!Version::version_le_max(
            rustls::ProtocolVersion::SSLv2,
            max
        ));
        assert!(!Version::version_le_max(
            rustls::ProtocolVersion::SSLv3,
            max
        ));
        let future = rustls::ProtocolVersion::from(0x7FFFu16);
        assert_eq!(Version::from_rustls(future), None);
        assert!(!Version::version_le_max(future, max));
        assert!(!Version::version_le_max(future, Version::TLS_1_3));
    }

    #[test]
    fn unknown_versions_are_fail_closed_when_min_set() {
        // `min` is symmetric fail-closed via the shared production predicate.
        let min = Version::TLS_1_2;
        assert!(Version::version_ge_min(
            rustls::ProtocolVersion::TLSv1_2,
            min
        ));
        assert!(Version::version_ge_min(
            rustls::ProtocolVersion::TLSv1_3,
            min
        ));
        assert!(!Version::version_ge_min(
            rustls::ProtocolVersion::TLSv1_1,
            min
        ));
        assert_eq!(Version::from_rustls(rustls::ProtocolVersion::SSLv2), None);
        assert!(!Version::version_ge_min(
            rustls::ProtocolVersion::SSLv2,
            min
        ));
        let future = rustls::ProtocolVersion::from(0x7FFFu16);
        assert_eq!(Version::from_rustls(future), None);
        assert!(!Version::version_ge_min(future, min));
        assert!(!Version::version_ge_min(future, Version::TLS_1_3));
    }
}

#[cfg(test)]
mod provider_feature_tests {
    use rustls::NamedGroup;

    /// The provider primp hands to rustls must offer the hybrid post-quantum
    /// key exchange first.
    ///
    /// The first entry of `default_kx_groups()` is the default key share and
    /// drives the hybrid's second component, so a non-PQ-first order means a
    /// plain client silently negotiates classical X25519 instead.
    ///
    /// This depends on primp's own dependency feature list, not on the fork's
    /// `default` (primp sets `default-features = false`). It only has teeth
    /// under `cargo test -p primp`: a workspace-wide `cargo test` unifies the
    /// fork's defaults back in and would pass even without the feature.
    #[test]
    fn default_provider_prefers_hybrid_key_exchange() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();

        assert_eq!(
            provider.kx_groups[0].name(),
            NamedGroup::X25519MLKEM768,
            "primp must enable primp-rustls' `prefer-post-quantum` feature, \
             otherwise the default key share downgrades to classical X25519",
        );

        // The hybrid stays available either way; it is the ordering that matters.
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == NamedGroup::X25519MLKEM768),
            "X25519MLKEM768 must remain in the provider's kx_groups",
        );
    }
}
