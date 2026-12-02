use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;

use pki_types::ServerName;

#[cfg(feature = "tls12")]
use super::tls12;
use super::{ResolvesClientCert, Tls12Resumption};
use crate::NamedGroup;
use crate::SupportedCipherSuite;
#[cfg(feature = "logging")]
use crate::bs_debug;
use crate::check::inappropriate_handshake_message;
use crate::client::client_conn::ClientConnectionData;
#[cfg(feature = "impersonate")]
use crate::client::client_emulator::{BrowserEmulator, BrowserType};
use crate::client::common::ClientHelloDetails;
use crate::client::ech::EchState;
use crate::client::{ClientConfig, EchMode, EchStatus, tls13};
use crate::common_state::{CommonState, HandshakeKind, KxState, State};
use crate::conn::ConnectionRandoms;
use crate::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm};
#[cfg(feature = "impersonate")]
use crate::enums::SignatureScheme;
use crate::enums::{
    AlertDescription, CertificateType, CipherSuite, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{Error, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHashBuffer;
#[allow(unused_imports)]
use crate::log::{debug, trace, warn};
use crate::msgs::base::Payload;
#[cfg(feature = "impersonate")]
use crate::msgs::base::{PayloadU8, PayloadU16};
use crate::msgs::enums::{Compression, ExtensionType};
use crate::msgs::handshake::{
    CertificateStatusRequest, ClientExtensions, ClientExtensionsInput, ClientHelloPayload,
    ClientSessionTicket, ClientTicketRequest, EncryptedClientHello, HandshakeMessagePayload,
    HandshakePayload, HelloRetryRequest, KeyShareEntry, ProtocolName, PskKeyExchangeModes, Random,
    ServerNamePayload, SessionId, SupportedEcPointFormats, SupportedProtocolVersions,
    TransportParameters,
};
use crate::msgs::message::{Message, MessagePayload};
use crate::msgs::persist;
use crate::sync::Arc;
use crate::tls13::key_schedule::KeyScheduleEarly;
use crate::verify::ServerCertVerifier;

/// Generate 4 distinct GREASE values (0x?A?A) from TLS client_random bytes.
/// Real Chrome uses distinct values per position (RFC 8701).
///
/// There are 15 possible GREASE values (high nibble 1–15, avoids 0x0A0A).
/// A bitmask tracks used values; each pick is O(1) amortized.
///
/// Placeholder for the first/trailing GREASE extension type.
/// Must match the value used in contiguous_extensions and unknown_extensions.
#[cfg(feature = "impersonate")]
const GREASE_EXT_FIRST_PLACEHOLDER: u16 = 0x6a6a;

/// Placeholder for the last GREASE extension type.
/// Must match the value used in contiguous_extensions and unknown_extensions.
#[cfg(feature = "impersonate")]
const GREASE_EXT_LAST_PLACEHOLDER: u16 = 0x0a0a;

/// Exact ordered ClientHello extension list for a browser-emulation profile,
/// taken verbatim from real captures.
///
/// Branched by `version.major`: Chrome 148-156, Edge 148-155 and Opera 131-138
/// each have their own list (Chrome/Edge 147 fall back to 146; Opera 130
/// to 129). Firefox and Safari return `None` for rustls' seed-randomized
/// default ordering.
///
/// Unlisted extensions (e.g. `cookie`, `ticket_request`) take a best-effort
/// seed-sorted slot, since captures are first-hello only. The two GREASE
/// placeholders must stay first and last for `emit_client_hello` substitution.
#[cfg(feature = "impersonate")]
fn emulator_extension_order(be: &BrowserEmulator) -> Option<Vec<ExtensionType>> {
    use ExtensionType::*;
    let grease_first = Unknown(GREASE_EXT_FIRST_PLACEHOLDER);
    let grease_last = Unknown(GREASE_EXT_LAST_PLACEHOLDER);

    match be.browser_type {
        BrowserType::Chrome => {
            if be.version.major >= 158 {
                // Chrome 158 order (tls_real_profiles/chrome_158.txt).
                Some(vec![
                    grease_first,
                    EncryptedClientHello,
                    ExtendedMasterSecret,
                    ServerName,
                    RenegotiationInfo,
                    SessionTicket,
                    EllipticCurves,
                    Unknown(0xCA34),
                    ALProtocolNegotiation,
                    SupportedVersions,
                    Unknown(0x44cd),
                    KeyShare,
                    ECPointFormats,
                    SCT,
                    PSKKeyExchangeModes,
                    StatusRequest,
                    SignatureAlgorithms,
                    CompressCertificate,
                    grease_last,
                ])
            } else if be.version.major >= 157 {
                // Chrome 157 order (tls_real_profiles/chrome_157.txt).
                Some(vec![
                    grease_first,
                    SCT,
                    SessionTicket,
                    CompressCertificate,
                    ECPointFormats,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    KeyShare,
                    StatusRequest,
                    SupportedVersions,
                    ExtendedMasterSecret,
                    Unknown(0xCA34),
                    ALProtocolNegotiation,
                    SignatureAlgorithms,
                    RenegotiationInfo,
                    ServerName,
                    EllipticCurves,
                    EncryptedClientHello,
                    grease_last,
                ])
            } else if be.version.major >= 156 {
                // Chrome 156 order (tls_real_profiles/chrome_156.txt).
                Some(vec![
                    grease_first,
                    EllipticCurves,
                    PSKKeyExchangeModes,
                    Unknown(0xCA34),
                    SCT,
                    ALProtocolNegotiation,
                    RenegotiationInfo,
                    ServerName,
                    StatusRequest,
                    ECPointFormats,
                    EncryptedClientHello,
                    SessionTicket,
                    KeyShare,
                    Unknown(0x44cd),
                    ExtendedMasterSecret,
                    CompressCertificate,
                    SupportedVersions,
                    SignatureAlgorithms,
                    grease_last,
                ])
            } else if be.version.major >= 155 {
                Some(vec![
                    grease_first,
                    SupportedVersions,
                    EllipticCurves,
                    CompressCertificate,
                    ServerName,
                    ExtendedMasterSecret,
                    RenegotiationInfo,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    SCT,
                    KeyShare,
                    SessionTicket,
                    ALProtocolNegotiation,
                    SignatureAlgorithms,
                    StatusRequest,
                    ECPointFormats,
                    Unknown(0xCA34),
                    EncryptedClientHello,
                    grease_last,
                ])
            } else if be.version.major >= 154 {
                // Chrome 154 order (tls_real_profiles/chrome_154.txt).
                Some(vec![
                    grease_first,
                    KeyShare,
                    SupportedVersions,
                    PSKKeyExchangeModes,
                    ExtendedMasterSecret,
                    Unknown(0xCA34),
                    Unknown(0x44cd),
                    SessionTicket,
                    StatusRequest,
                    SignatureAlgorithms,
                    EncryptedClientHello,
                    ServerName,
                    SCT,
                    CompressCertificate,
                    EllipticCurves,
                    ECPointFormats,
                    RenegotiationInfo,
                    ALProtocolNegotiation,
                    grease_last,
                ])
            } else if be.version.major >= 153 {
                // Chrome 153 order.
                Some(vec![
                    grease_first,
                    ServerName,
                    PSKKeyExchangeModes,
                    Unknown(0xCA34),
                    EncryptedClientHello,
                    CompressCertificate,
                    ECPointFormats,
                    SessionTicket,
                    Unknown(0x44cd),
                    SupportedVersions,
                    EllipticCurves,
                    StatusRequest,
                    KeyShare,
                    ALProtocolNegotiation,
                    ExtendedMasterSecret,
                    SCT,
                    SignatureAlgorithms,
                    RenegotiationInfo,
                    grease_last,
                ])
            } else if be.version.major == 152 {
                // Real Chrome 152:
                // GREASE, renegotiation_info, server_name, ECH,
                // compress_certificate, ec_point_formats, SCT,
                // key_share, psk_key_exchange_modes, trust_anchors(0xCA34),
                // supported_groups, ALPS(0x44cd), extended_master_secret,
                // supported_versions, status_request, session_ticket,
                // signature_algorithms, ALPN, GREASE
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    ServerName,
                    EncryptedClientHello,
                    CompressCertificate,
                    ECPointFormats,
                    SCT,
                    KeyShare,
                    PSKKeyExchangeModes,
                    Unknown(0xCA34),
                    EllipticCurves,
                    Unknown(0x44cd),
                    ExtendedMasterSecret,
                    SupportedVersions,
                    StatusRequest,
                    SessionTicket,
                    SignatureAlgorithms,
                    ALProtocolNegotiation,
                    grease_last,
                ])
            } else if be.version.major == 151 {
                // Real Chrome 151:
                // GREASE, compress_certificate, server_name, ALPS(0x44cd),
                // ec_point_formats, key_share, renegotiation_info,
                // signature_algorithms, psk_key_exchange_modes, ALPN,
                // supported_versions, ECH, session_ticket, supported_groups,
                // SCT, extended_master_secret, status_request, GREASE
                Some(vec![
                    grease_first,
                    CompressCertificate,
                    ServerName,
                    Unknown(0x44cd),
                    ECPointFormats,
                    KeyShare,
                    RenegotiationInfo,
                    SignatureAlgorithms,
                    PSKKeyExchangeModes,
                    ALProtocolNegotiation,
                    SupportedVersions,
                    EncryptedClientHello,
                    SessionTicket,
                    EllipticCurves,
                    SCT,
                    ExtendedMasterSecret,
                    StatusRequest,
                    grease_last,
                ])
            } else if be.version.major >= 150 {
                // Real Chrome 150:
                // GREASE, renegotiation_info, server_name, signature_algorithms,
                // ALPN, ECH, session_ticket, supported_groups, ec_point_formats,
                // extended_main_secret, SCT, key_share, supported_versions,
                // compress_certificate, status_request, ALPS(0x44cd),
                // psk_key_exchange_modes, GREASE
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    ServerName,
                    SignatureAlgorithms,
                    ALProtocolNegotiation,
                    EncryptedClientHello,
                    SessionTicket,
                    EllipticCurves,
                    ECPointFormats,
                    ExtendedMasterSecret,
                    SCT,
                    KeyShare,
                    SupportedVersions,
                    CompressCertificate,
                    StatusRequest,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    grease_last,
                ])
            } else if be.version.major == 149 {
                // Real Chrome 149
                Some(vec![
                    grease_first,
                    SignatureAlgorithms,
                    StatusRequest,
                    RenegotiationInfo,
                    SessionTicket,
                    KeyShare,
                    ALProtocolNegotiation,
                    ServerName,
                    ECPointFormats,
                    EncryptedClientHello,
                    ExtendedMasterSecret,
                    SupportedVersions,
                    CompressCertificate,
                    PSKKeyExchangeModes,
                    EllipticCurves,
                    Unknown(0x44cd),
                    SCT,
                    grease_last,
                ])
            } else if be.version.major == 148 {
                // Real Chrome 148
                Some(vec![
                    grease_first,
                    StatusRequest,
                    EncryptedClientHello,
                    KeyShare,
                    SessionTicket,
                    ALProtocolNegotiation,
                    ServerName,
                    SupportedVersions,
                    ExtendedMasterSecret,
                    CompressCertificate,
                    Unknown(0x44cd),
                    RenegotiationInfo,
                    SignatureAlgorithms,
                    PSKKeyExchangeModes,
                    ECPointFormats,
                    SCT,
                    EllipticCurves,
                    grease_last,
                ])
            } else {
                // Chrome 146 (and 147 / earlier) order
                Some(vec![
                    grease_first,
                    EncryptedClientHello,
                    SupportedVersions,
                    SCT,
                    Unknown(0x44cd),
                    EllipticCurves,
                    RenegotiationInfo,
                    KeyShare,
                    StatusRequest,
                    SessionTicket,
                    ServerName,
                    SignatureAlgorithms,
                    ALProtocolNegotiation,
                    ECPointFormats,
                    CompressCertificate,
                    ExtendedMasterSecret,
                    PSKKeyExchangeModes,
                    grease_last,
                ])
            }
        }
        BrowserType::Edge => {
            if be.version.major >= 158 {
                // Edge 158 order (tls_real_profiles/edge_158.txt).
                Some(vec![
                    grease_first,
                    KeyShare,
                    ServerName,
                    SessionTicket,
                    ECPointFormats,
                    CompressCertificate,
                    RenegotiationInfo,
                    SignatureAlgorithms,
                    EllipticCurves,
                    Unknown(0x44cd),
                    ExtendedMasterSecret,
                    PSKKeyExchangeModes,
                    SupportedVersions,
                    EncryptedClientHello,
                    SCT,
                    ALProtocolNegotiation,
                    StatusRequest,
                    grease_last,
                ])
            } else if be.version.major >= 157 {
                // Edge 157 order (tls_real_profiles/edge_157.txt).
                Some(vec![
                    grease_first,
                    Unknown(0x44cd),
                    EllipticCurves,
                    SignatureAlgorithms,
                    PSKKeyExchangeModes,
                    EncryptedClientHello,
                    RenegotiationInfo,
                    CompressCertificate,
                    ExtendedMasterSecret,
                    ServerName,
                    StatusRequest,
                    SCT,
                    KeyShare,
                    ALProtocolNegotiation,
                    ECPointFormats,
                    SupportedVersions,
                    SessionTicket,
                    grease_last,
                ])
            } else if be.version.major >= 156 {
                // Edge 156 order (tls_real_profiles/edge_156.txt).
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    ECPointFormats,
                    CompressCertificate,
                    StatusRequest,
                    SupportedVersions,
                    ALProtocolNegotiation,
                    Unknown(0x44cd),
                    SessionTicket,
                    SCT,
                    SignatureAlgorithms,
                    KeyShare,
                    EncryptedClientHello,
                    ExtendedMasterSecret,
                    PSKKeyExchangeModes,
                    ServerName,
                    EllipticCurves,
                    grease_last,
                ])
            } else if be.version.major >= 155 {
                Some(vec![
                    grease_first,
                    ALProtocolNegotiation,
                    EncryptedClientHello,
                    CompressCertificate,
                    ServerName,
                    KeyShare,
                    ExtendedMasterSecret,
                    EllipticCurves,
                    Unknown(0x44cd),
                    SCT,
                    SignatureAlgorithms,
                    RenegotiationInfo,
                    ECPointFormats,
                    SessionTicket,
                    SupportedVersions,
                    StatusRequest,
                    PSKKeyExchangeModes,
                    grease_last,
                ])
            } else if be.version.major >= 154 {
                // Edge 154 order, still no trust_anchors (tls_real_profiles/edge_154.txt).
                Some(vec![
                    grease_first,
                    Unknown(0x44cd),
                    RenegotiationInfo,
                    ALProtocolNegotiation,
                    ExtendedMasterSecret,
                    StatusRequest,
                    EncryptedClientHello,
                    SCT,
                    KeyShare,
                    SessionTicket,
                    EllipticCurves,
                    CompressCertificate,
                    ServerName,
                    PSKKeyExchangeModes,
                    ECPointFormats,
                    SignatureAlgorithms,
                    SupportedVersions,
                    grease_last,
                ])
            } else if be.version.major >= 153 {
                // Edge 153 order.
                Some(vec![
                    grease_first,
                    StatusRequest,
                    SCT,
                    SignatureAlgorithms,
                    CompressCertificate,
                    KeyShare,
                    ExtendedMasterSecret,
                    ServerName,
                    SessionTicket,
                    ECPointFormats,
                    Unknown(0x44cd),
                    SupportedVersions,
                    EncryptedClientHello,
                    EllipticCurves,
                    RenegotiationInfo,
                    PSKKeyExchangeModes,
                    ALProtocolNegotiation,
                    grease_last,
                ])
            } else if be.version.major == 152 {
                // Edge 152 order (no trust_anchors).
                Some(vec![
                    grease_first,
                    Unknown(0x44cd),
                    EncryptedClientHello,
                    ServerName,
                    SessionTicket,
                    EllipticCurves,
                    ECPointFormats,
                    PSKKeyExchangeModes,
                    ALProtocolNegotiation,
                    RenegotiationInfo,
                    CompressCertificate,
                    SignatureAlgorithms,
                    ExtendedMasterSecret,
                    StatusRequest,
                    KeyShare,
                    SupportedVersions,
                    SCT,
                    grease_last,
                ])
            } else if be.version.major == 151 {
                // Real Edge 151:
                // GREASE, SCT, signature_algorithms, extended_master_secret,
                // ALPS(0x44cd), psk_key_exchange_modes, ECH, renegotiation_info,
                // supported_versions, session_ticket, ALPN, status_request,
                // key_share, supported_groups, ec_point_formats, server_name,
                // compress_certificate, GREASE
                Some(vec![
                    grease_first,
                    SCT,
                    SignatureAlgorithms,
                    ExtendedMasterSecret,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    EncryptedClientHello,
                    RenegotiationInfo,
                    SupportedVersions,
                    SessionTicket,
                    ALProtocolNegotiation,
                    StatusRequest,
                    KeyShare,
                    EllipticCurves,
                    ECPointFormats,
                    ServerName,
                    CompressCertificate,
                    grease_last,
                ])
            } else if be.version.major >= 150 {
                // Real Edge 150:
                // GREASE, status_request, renegotiation_info, SCT, ALPN, ECH,
                // extended_main_secret, session_ticket, ec_point_formats,
                // supported_groups, compress_certificate, server_name,
                // supported_versions, ALPS(0x44cd), psk_key_exchange_modes,
                // key_share, signature_algorithms, GREASE
                Some(vec![
                    grease_first,
                    StatusRequest,
                    RenegotiationInfo,
                    SCT,
                    ALProtocolNegotiation,
                    EncryptedClientHello,
                    ExtendedMasterSecret,
                    SessionTicket,
                    ECPointFormats,
                    EllipticCurves,
                    CompressCertificate,
                    ServerName,
                    SupportedVersions,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    KeyShare,
                    SignatureAlgorithms,
                    grease_last,
                ])
            } else if be.version.major == 149 {
                // Real Edge 149
                Some(vec![
                    grease_first,
                    EllipticCurves,
                    KeyShare,
                    ALProtocolNegotiation,
                    RenegotiationInfo,
                    ServerName,
                    SCT,
                    StatusRequest,
                    ExtendedMasterSecret,
                    SessionTicket,
                    Unknown(0x44cd),
                    CompressCertificate,
                    PSKKeyExchangeModes,
                    SupportedVersions,
                    EncryptedClientHello,
                    SignatureAlgorithms,
                    ECPointFormats,
                    grease_last,
                ])
            } else if be.version.major == 148 {
                // Real Edge 148
                Some(vec![
                    grease_first,
                    SCT,
                    StatusRequest,
                    KeyShare,
                    PSKKeyExchangeModes,
                    SessionTicket,
                    RenegotiationInfo,
                    SignatureAlgorithms,
                    ALProtocolNegotiation,
                    SupportedVersions,
                    EncryptedClientHello,
                    ServerName,
                    ExtendedMasterSecret,
                    EllipticCurves,
                    Unknown(0x44cd),
                    CompressCertificate,
                    ECPointFormats,
                    grease_last,
                ])
            } else {
                // Edge 146 (and 147 / earlier) order
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    ExtendedMasterSecret,
                    SessionTicket,
                    SCT,
                    StatusRequest,
                    SignatureAlgorithms,
                    CompressCertificate,
                    ServerName,
                    KeyShare,
                    ECPointFormats,
                    EllipticCurves,
                    EncryptedClientHello,
                    ALProtocolNegotiation,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    SupportedVersions,
                    grease_last,
                ])
            }
        }
        BrowserType::Opera => {
            if be.version.major >= 141 {
                // Opera 141 order, Chrome-158-based (tls_real_profiles/opera_141.txt).
                Some(vec![
                    grease_first,
                    ALProtocolNegotiation,
                    Unknown(0xCA34),
                    ECPointFormats,
                    SessionTicket,
                    PSKKeyExchangeModes,
                    SignatureAlgorithms,
                    KeyShare,
                    ServerName,
                    StatusRequest,
                    Unknown(0x44cd),
                    CompressCertificate,
                    RenegotiationInfo,
                    SupportedVersions,
                    SCT,
                    ExtendedMasterSecret,
                    EncryptedClientHello,
                    EllipticCurves,
                    grease_last,
                ])
            } else if be.version.major >= 140 {
                // Opera 140 order, Chrome-157-based (tls_real_profiles/opera_140.txt).
                Some(vec![
                    grease_first,
                    ECPointFormats,
                    EllipticCurves,
                    Unknown(0x44cd),
                    ServerName,
                    SCT,
                    SessionTicket,
                    EncryptedClientHello,
                    ExtendedMasterSecret,
                    SignatureAlgorithms,
                    PSKKeyExchangeModes,
                    SupportedVersions,
                    StatusRequest,
                    CompressCertificate,
                    ALProtocolNegotiation,
                    RenegotiationInfo,
                    KeyShare,
                    Unknown(0xCA34),
                    grease_last,
                ])
            } else if be.version.major >= 139 {
                // Opera 139 order, Chrome-155-based (tls_real_profiles/opera_139.txt).
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    SessionTicket,
                    SignatureAlgorithms,
                    ECPointFormats,
                    Unknown(0x44cd),
                    ServerName,
                    CompressCertificate,
                    SCT,
                    StatusRequest,
                    EllipticCurves,
                    KeyShare,
                    Unknown(0xCA34),
                    EncryptedClientHello,
                    SupportedVersions,
                    ALProtocolNegotiation,
                    PSKKeyExchangeModes,
                    ExtendedMasterSecret,
                    grease_last,
                ])
            } else if be.version.major >= 138 {
                // Opera 138 order, Chrome-154-based (tls_real_profiles/opera_138.txt).
                Some(vec![
                    grease_first,
                    ExtendedMasterSecret,
                    Unknown(0xCA34),
                    RenegotiationInfo,
                    EncryptedClientHello,
                    EllipticCurves,
                    SignatureAlgorithms,
                    CompressCertificate,
                    KeyShare,
                    StatusRequest,
                    PSKKeyExchangeModes,
                    ServerName,
                    Unknown(0x44cd),
                    SCT,
                    ALProtocolNegotiation,
                    SupportedVersions,
                    SessionTicket,
                    ECPointFormats,
                    grease_last,
                ])
            } else if be.version.major >= 137 {
                Some(vec![
                    grease_first,
                    EllipticCurves,
                    Unknown(0xCA34),
                    CompressCertificate,
                    RenegotiationInfo,
                    SCT,
                    PSKKeyExchangeModes,
                    SessionTicket,
                    ExtendedMasterSecret,
                    SupportedVersions,
                    SignatureAlgorithms,
                    KeyShare,
                    StatusRequest,
                    ServerName,
                    EncryptedClientHello,
                    Unknown(0x44cd),
                    ALProtocolNegotiation,
                    ECPointFormats,
                    grease_last,
                ])
            } else if be.version.major >= 136 {
                // Opera 136 order, Chrome-152-based (tls_real_profiles/opera_136.txt).
                Some(vec![
                    grease_first,
                    KeyShare,
                    RenegotiationInfo,
                    StatusRequest,
                    Unknown(0xCA34),
                    ALProtocolNegotiation,
                    CompressCertificate,
                    SessionTicket,
                    EncryptedClientHello,
                    SCT,
                    Unknown(0x44cd),
                    PSKKeyExchangeModes,
                    ECPointFormats,
                    ExtendedMasterSecret,
                    SignatureAlgorithms,
                    ServerName,
                    SupportedVersions,
                    EllipticCurves,
                    grease_last,
                ])
            } else if be.version.major == 135 {
                // Real Opera 135 (capture): Chrome-151-based
                // (UA "Chrome/151.0.0.0 ... OPR/135.0.0.0") with its own order:
                // GREASE, status_request, signature_algorithms, key_share, SCT,
                // ALPS(0x44cd), ALPN, supported_groups, psk_key_exchange_modes,
                // supported_versions, session_ticket, renegotiation_info,
                // server_name, ec_point_formats, ECH, compress_certificate,
                // extended_main_secret, GREASE
                Some(vec![
                    grease_first,
                    StatusRequest,
                    SignatureAlgorithms,
                    KeyShare,
                    SCT,
                    Unknown(0x44cd),
                    ALProtocolNegotiation,
                    EllipticCurves,
                    PSKKeyExchangeModes,
                    SupportedVersions,
                    SessionTicket,
                    RenegotiationInfo,
                    ServerName,
                    ECPointFormats,
                    EncryptedClientHello,
                    CompressCertificate,
                    ExtendedMasterSecret,
                    grease_last,
                ])
            } else if be.version.major == 134 {
                // Real Opera 134 (capture): Chrome-150-based
                // (UA "Chrome/150.0.0.0 ... OPR/134.0.0.0") but with its own order:
                // GREASE, ALPN, session_ticket, extended_main_secret,
                // supported_groups, signature_algorithms, server_name, ECH,
                // status_request, compress_certificate, psk_key_exchange_modes,
                // key_share, renegotiation_info, SCT, supported_versions,
                // ec_point_formats, ALPS(0x44cd), GREASE
                Some(vec![
                    grease_first,
                    ALProtocolNegotiation,
                    SessionTicket,
                    ExtendedMasterSecret,
                    EllipticCurves,
                    SignatureAlgorithms,
                    ServerName,
                    EncryptedClientHello,
                    StatusRequest,
                    CompressCertificate,
                    PSKKeyExchangeModes,
                    KeyShare,
                    RenegotiationInfo,
                    SCT,
                    SupportedVersions,
                    ECPointFormats,
                    Unknown(0x44cd),
                    grease_last,
                ])
            } else if be.version.major == 133 {
                // Real Opera 133
                Some(vec![
                    grease_first,
                    SupportedVersions,
                    KeyShare,
                    ALProtocolNegotiation,
                    SignatureAlgorithms,
                    SCT,
                    RenegotiationInfo,
                    EllipticCurves,
                    CompressCertificate,
                    PSKKeyExchangeModes,
                    SessionTicket,
                    ECPointFormats,
                    ExtendedMasterSecret,
                    ServerName,
                    EncryptedClientHello,
                    Unknown(0x44cd),
                    StatusRequest,
                    grease_last,
                ])
            } else if be.version.major == 132 {
                // Real Opera 132
                Some(vec![
                    grease_first,
                    RenegotiationInfo,
                    StatusRequest,
                    EncryptedClientHello,
                    ECPointFormats,
                    PSKKeyExchangeModes,
                    EllipticCurves,
                    SupportedVersions,
                    ExtendedMasterSecret,
                    CompressCertificate,
                    KeyShare,
                    ServerName,
                    SCT,
                    ALProtocolNegotiation,
                    Unknown(0x44cd),
                    SessionTicket,
                    SignatureAlgorithms,
                    grease_last,
                ])
            } else if be.version.major == 131 {
                // Real Opera 131
                Some(vec![
                    grease_first,
                    SupportedVersions,
                    PSKKeyExchangeModes,
                    Unknown(0x44cd),
                    EncryptedClientHello,
                    SCT,
                    SessionTicket,
                    KeyShare,
                    ALProtocolNegotiation,
                    CompressCertificate,
                    EllipticCurves,
                    ExtendedMasterSecret,
                    ServerName,
                    ECPointFormats,
                    RenegotiationInfo,
                    StatusRequest,
                    SignatureAlgorithms,
                    grease_last,
                ])
            } else {
                // Opera 129 (and 130 / earlier) order
                Some(vec![
                    grease_first,
                    EncryptedClientHello,
                    KeyShare,
                    RenegotiationInfo,
                    ExtendedMasterSecret,
                    CompressCertificate,
                    EllipticCurves,
                    ServerName,
                    ALProtocolNegotiation,
                    StatusRequest,
                    SupportedVersions,
                    PSKKeyExchangeModes,
                    SCT,
                    ECPointFormats,
                    Unknown(0x44cd),
                    SignatureAlgorithms,
                    SessionTicket,
                    grease_last,
                ])
            }
        }
        _ => None,
    }
}

#[cfg(feature = "impersonate")]
fn generate_distinct_grease(random: &[u8; 32]) -> (u16, u16, u16, u16, u16) {
    let mut used: u16 = 0; // bit N set means high-nibble N is taken

    let mut pick = |b: u8| -> u16 {
        let mut idx = (b >> 4) as u16;
        if idx == 0 {
            idx = 1;
        }
        while (used >> idx) & 1 != 0 {
            idx = idx % 15 + 1; // wrap 15 → 1
        }
        used |= 1 << idx;
        let v = ((idx as u8) << 4) | 0x0a;
        u16::from_ne_bytes([v, v])
    };

    (
        pick(random[0]),
        pick(random[18]),
        pick(random[2]),
        pick(random[3]),
        pick(random[19]),
    )
}

pub(super) type NextState<'a> = Box<dyn State<ClientConnectionData> + 'a>;
pub(super) type NextStateOrError<'a> = Result<NextState<'a>, Error>;
pub(super) type ClientContext<'a> = crate::common_state::Context<'a, ClientConnectionData>;

struct ExpectServerHello {
    input: ClientHelloInput,
    transcript_buffer: HandshakeHashBuffer,
    // The key schedule for sending early data.
    // If the server accepts the PSK used for early data then
    // this is used to compute the rest of the key schedule.
    // Otherwise, it is thrown away.
    // If this is `None` then we do not support early data.
    early_data_key_schedule: Option<KeyScheduleEarly>,
    offered_key_share: Option<Box<dyn ActiveKeyExchange>>,
    suite: Option<SupportedCipherSuite>,
    ech_state: Option<EchState>,
}

struct ExpectServerHelloOrHelloRetryRequest {
    next: ExpectServerHello,
    extra_exts: ClientExtensionsInput<'static>,
}

pub(super) struct ClientHelloInput {
    pub(super) config: Arc<ClientConfig>,
    pub(super) resuming: Option<persist::Retrieved<ClientSessionValue>>,
    pub(super) random: Random,
    pub(super) sent_tls13_fake_ccs: bool,
    pub(super) hello: ClientHelloDetails,
    pub(super) session_id: SessionId,
    pub(super) server_name: ServerName<'static>,
    pub(super) prev_ech_ext: Option<EncryptedClientHello>,
    /// Extra key exchanges offered in the ClientHello (e.g. for Firefox browser emulation
    /// which sends a third key share beyond primary + hybrid component).
    pub(super) extra_key_exchanges: Vec<Box<dyn ActiveKeyExchange>>,
}

/// Seed controlling the encoded TLS extension order in the ClientHello.
///
/// When emulating, the profile's pinned `extension_order_seed` is used so the
/// JA4 fingerprint matches the real browser; otherwise a random per-connection
/// seed is used, matching real Chrome's per-connection variation.
#[cfg(feature = "impersonate")]
fn choose_extension_order_seed(config: &ClientConfig) -> u16 {
    config
        .browser_emulation
        .as_ref()
        .and_then(|be| be.extension_order_seed)
        .unwrap_or_else(|| {
            crate::rand::random_u16(config.provider.secure_random).unwrap_or_else(|_| {
                warn!(
                    "secure_random failure for extension order seed; using deterministic fallback"
                );
                0
            })
        })
}

/// Non-impersonation builds only have the per-connection random seed.
#[cfg(not(feature = "impersonate"))]
fn choose_extension_order_seed(config: &ClientConfig) -> u16 {
    crate::rand::random_u16(config.provider.secure_random).unwrap_or_else(|_| {
        warn!("secure_random failure for extension order seed; using deterministic fallback");
        0
    })
}

impl ClientHelloInput {
    pub(super) fn new(
        server_name: ServerName<'static>,
        extra_exts: &ClientExtensionsInput<'_>,
        cx: &mut ClientContext<'_>,
        config: Arc<ClientConfig>,
    ) -> Result<Self, Error> {
        let mut resuming = ClientSessionValue::retrieve(&server_name, &config, cx);
        let session_id = match &mut resuming {
            Some(_resuming) => {
                debug!("Resuming session");
                match &mut _resuming.value {
                    #[cfg(feature = "tls12")]
                    ClientSessionValue::Tls12(inner) => {
                        // If we have a ticket, we use the sessionid as a signal that
                        // we're  doing an abbreviated handshake.  See section 3.4 in
                        // RFC5077.
                        if !inner.ticket().0.is_empty() {
                            inner.session_id = SessionId::random(config.provider.secure_random)?;
                        }
                        Some(inner.session_id)
                    }
                    _ => None,
                }
            }
            _ => {
                debug!("Not resuming any session");
                None
            }
        };

        // https://tools.ietf.org/html/rfc8446#appendix-D.4
        // https://tools.ietf.org/html/draft-ietf-quic-tls-34#section-8.4
        let session_id = match session_id {
            Some(session_id) => session_id,
            None if cx.common.is_quic() => SessionId::empty(),
            None if !config.supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol) => {
                SessionId::empty()
            }
            None => SessionId::random(config.provider.secure_random)?,
        };

        // Choose the extension order seed. When a browser is being emulated and
        // that profile pins a deterministic seed, use it so the resulting JA4
        // fingerprint matches the real browser (the seed controls the encoded
        // extension order). Otherwise fall back to a per-connection random seed,
        // which matches real Chrome's behaviour of varying the order per
        // connection when no fixed fingerprint is requested.
        let extension_order_seed = choose_extension_order_seed(&config);

        #[cfg(all(feature = "logging", feature = "impersonate"))]
        {
            debug!("Browser emulation: {:?}", config.browser_emulation);
            debug!("Using extension_order_seed: {}", extension_order_seed);
        }

        #[cfg(all(feature = "logging", not(feature = "impersonate")))]
        {
            debug!("Using extension_order_seed: {}", extension_order_seed);
        }

        let hello = ClientHelloDetails::new(
            extra_exts
                .protocols
                .clone()
                .unwrap_or_default(),
            extension_order_seed,
        );

        Ok(Self {
            resuming,
            random: Random::new(config.provider.secure_random)?,
            sent_tls13_fake_ccs: false,
            hello,
            session_id,
            server_name,
            prev_ech_ext: None,
            config,
            extra_key_exchanges: Vec::new(),
        })
    }

    pub(super) fn start_handshake(
        self,
        extra_exts: ClientExtensionsInput<'static>,
        cx: &mut ClientContext<'_>,
    ) -> NextStateOrError<'static> {
        let mut transcript_buffer = HandshakeHashBuffer::new();
        if self
            .config
            .client_auth_cert_resolver
            .has_certs()
        {
            transcript_buffer.set_client_auth_enabled();
        }

        let key_share = if self.config.needs_key_share() {
            Some(tls13::initial_key_share(
                &self.config,
                &self.server_name,
                &mut cx.common.kx_state,
            )?)
        } else {
            None
        };

        let ech_state = match self.config.ech_mode.as_ref() {
            Some(EchMode::Enable(ech_config)) => {
                Some(ech_config.state(self.server_name.clone(), &self.config)?)
            }
            _ => None,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            None,
            key_share,
            extra_exts,
            None,
            self,
            cx,
            ech_state,
        )
    }
}

/// Keep FIPS schemes; fallback to all approved if empty.
#[cfg(feature = "impersonate")]
fn intersect_sig_schemes_fips(
    schemes: &[SignatureScheme],
    allowed: &[SignatureScheme],
) -> Vec<SignatureScheme> {
    let filtered: Vec<_> = schemes
        .iter()
        .filter(|s| allowed.contains(s))
        .copied()
        .collect();
    if filtered.is_empty() {
        allowed.to_vec()
    } else {
        filtered
    }
}

/// Groups contain only GREASE?
#[cfg(feature = "impersonate")]
fn named_groups_degenerate(groups: &[NamedGroup]) -> bool {
    !groups.is_empty()
        && groups
            .iter()
            .all(|g| *g == NamedGroup::GREASE)
}

/// Needs FIPS fallback (empty/GREASE-only)?
#[cfg(feature = "impersonate")]
fn named_groups_need_fips_fallback(groups: &[NamedGroup]) -> bool {
    groups.is_empty() || named_groups_degenerate(groups)
}

/// Empty `00 00` trust_anchors payload.
///
/// Chrome 152+ and Opera 136+ only. Edge never sends it.
#[cfg(feature = "impersonate")]
fn trust_anchors_payload(be: &BrowserEmulator) -> Option<Payload<'static>> {
    use crate::client::client_emulator::BrowserType;
    match be.browser_type {
        BrowserType::Chrome if be.version.major >= 152 => Some(Payload::new(vec![0, 0])),
        // Opera 136+ is Chrome-152-based (Opera 135 == Chrome 151); future-proof.
        BrowserType::Opera if be.version.major >= 136 => Some(Payload::new(vec![0, 0])),
        _ => None,
    }
}

/// Fallback for unsupported suites (`None` if unadvertised).
#[cfg(feature = "impersonate")]
fn select_cipher_fallback(
    provider_suites: &[SupportedCipherSuite],
    advertised: Option<&[CipherSuite]>,
    selected: CipherSuite,
) -> Option<SupportedCipherSuite> {
    let suites = advertised?;
    if !suites.contains(&selected) {
        return None;
    }
    let fallback = match selected {
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
        | CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256
        | CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
        | CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
        | CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA => provider_suites
            .iter()
            .find(|s| s.suite() == CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
            .copied()
            .or_else(|| {
                provider_suites
                    .iter()
                    .find(|s| s.suite() == CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
                    .copied()
            }),
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
        | CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA
        | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA => provider_suites
            .iter()
            .find(|s| s.suite() == CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
            .copied()
            .or_else(|| {
                provider_suites
                    .iter()
                    .find(|s| s.suite() == CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
                    .copied()
            }),
        _ => provider_suites
            .iter()
            .find(|s| s.version().version == ProtocolVersion::TLSv1_2)
            .copied(),
    };
    fallback.or_else(|| {
        provider_suites
            .iter()
            .find(|s| s.version().version == ProtocolVersion::TLSv1_2)
            .copied()
    })
}

/// Emits the initial ClientHello or a ClientHello in response to
/// a HelloRetryRequest.
///
/// `retryreq` and `suite` are `None` if this is the initial
/// ClientHello.
fn emit_client_hello_for_retry(
    mut transcript_buffer: HandshakeHashBuffer,
    retryreq: Option<&HelloRetryRequest>,
    key_share: Option<Box<dyn ActiveKeyExchange>>,
    extra_exts: ClientExtensionsInput<'static>,
    suite: Option<SupportedCipherSuite>,
    mut input: ClientHelloInput,
    cx: &mut ClientContext<'_>,
    mut ech_state: Option<EchState>,
) -> NextStateOrError<'static> {
    let config = &input.config;
    // Defense in depth: the ECH state should be None if ECH is disabled based on config
    // builder semantics.
    let forbids_tls12 = cx.common.is_quic() || ech_state.is_some();

    #[cfg(not(feature = "impersonate"))]
    let supported_versions = SupportedProtocolVersions {
        tls12: config.supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol)
            && !forbids_tls12,
        tls13: config.supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol),
    };

    #[cfg(feature = "impersonate")]
    let mut supported_versions = SupportedProtocolVersions {
        tls12: config.supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol)
            && !forbids_tls12,
        tls13: config.supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol),
        supported_versions_grease: None,
    };

    // Generate all 5 distinct GREASE values (matching real Chrome behavior:
    // cipher suites, named groups, extension bookends, supported_versions)
    #[cfg(feature = "impersonate")]
    let grease_vals: Option<(u16, u16, u16, u16, u16)> = if config.browser_emulation.is_some() {
        Some(generate_distinct_grease(&input.random.0))
    } else {
        None
    };

    // Add GREASE to supported_versions only for Chrome-based browsers,
    // with a per-connection value derived from the client random.
    // Firefox doesn't send GREASE in supported_versions.
    #[cfg(feature = "impersonate")]
    if let Some(be) = config.browser_emulation.as_ref() {
        if matches!(
            be.browser_type,
            BrowserType::Chrome | BrowserType::Edge | BrowserType::Opera
        ) {
            if let Some((_, _, _, _, sv_grease)) = grease_vals {
                supported_versions.supported_versions_grease =
                    Some(ProtocolVersion::Unknown(sv_grease));
            }
        }
    }

    // should be unreachable thanks to config builder
    assert!(supported_versions.any(|_| true));

    // Compute named groups, adding X25519MLKEM768 for post-quantum compatibility
    #[cfg(feature = "impersonate")]
    let mut named_groups_vec: Vec<NamedGroup> = config
        .browser_emulation
        .as_ref()
        .and_then(|be| be.named_groups.as_ref())
        .map(|groups| {
            groups
                .iter()
                .filter(|ng| {
                    // GREASE placeholder is always kept
                    if **ng == NamedGroup::GREASE {
                        return true;
                    }
                    if let Some(skxg) = config
                        .provider
                        .kx_groups
                        .iter()
                        .find(|kx| kx.name() == **ng)
                    {
                        // Unreachable today (`provider.fips()` needs all
                        // groups FIPS); kept as defense-in-depth.
                        if config.provider.fips() && !skxg.fips() {
                            return false;
                        }
                        supported_versions
                            .clone()
                            .any(|v| skxg.usable_for_version(v))
                    } else {
                        // Unknown group not in provider. GREASE is already
                        // handled above, so in FIPS mode drop unknowns
                        // (fail-closed); otherwise keep for compatibility.
                        if config.provider.fips() {
                            return false;
                        }
                        true
                    }
                })
                .copied()
                .collect()
        })
        .unwrap_or_else(|| {
            config
                .provider
                .kx_groups
                .iter()
                .filter(|skxg| {
                    if config.provider.fips() && !skxg.fips() {
                        return false;
                    }
                    supported_versions
                        .clone()
                        .any(|v| skxg.usable_for_version(v))
                })
                .map(|skxg| skxg.name())
                .collect()
        });

    #[cfg(not(feature = "impersonate"))]
    let named_groups_vec: Vec<NamedGroup> = config
        .provider
        .kx_groups
        .iter()
        .filter(|skxg| supported_versions.any(|v| skxg.usable_for_version(v)))
        .map(|skxg| skxg.name())
        .collect();

    // Replace hardcoded GREASE named group (0x0a0a) with dynamic value from random
    #[cfg(feature = "impersonate")]
    if named_groups_need_fips_fallback(&named_groups_vec) && config.provider.fips() {
        // Empty or GREASE-only would abort; use provider FIPS groups.
        named_groups_vec = config
            .provider
            .kx_groups
            .iter()
            .filter(|skxg| {
                if !skxg.fips() {
                    return false;
                }
                supported_versions
                    .clone()
                    .any(|v| skxg.usable_for_version(v))
            })
            .map(|skxg| skxg.name())
            .collect();
    }
    #[cfg(feature = "impersonate")]
    if let Some((_, grease_ng, _, _, _)) = grease_vals {
        for ng in named_groups_vec.iter_mut() {
            if *ng == NamedGroup::GREASE {
                *ng = NamedGroup::Unknown(grease_ng);
                break;
            }
        }
    }

    let mut exts = Box::new(ClientExtensions {
        named_groups: Some(named_groups_vec),
        supported_versions: Some(supported_versions),
        #[cfg(feature = "impersonate")]
        signature_schemes: Some(
            config
                .browser_emulation
                .as_ref()
                .and_then(|be| be.signature_algorithms.as_ref())
                .map(|schemes| {
                    if config.provider.fips() {
                        // Intersect impersonated list with FIPS-approved verifier
                        // schemes; otherwise we'd advertise ML-DSA etc. that we
                        // then refuse to verify. Never empty (see helper).
                        let allowed = config
                            .verifier
                            .supported_verify_schemes();
                        intersect_sig_schemes_fips(schemes, &allowed)
                    } else {
                        schemes.to_vec()
                    }
                })
                .unwrap_or_else(|| {
                    config
                        .verifier
                        .supported_verify_schemes()
                }),
        ),
        #[cfg(not(feature = "impersonate"))]
        signature_schemes: Some(
            config
                .verifier
                .supported_verify_schemes(),
        ),
        extended_master_secret_request: Some(()),
        certificate_status_request: Some(CertificateStatusRequest::build_ocsp()),
        protocols: extra_exts.protocols.clone(),
        ..Default::default()
    });

    // Add browser-specific extensions for browser emulation
    #[cfg(feature = "impersonate")]
    if let Some(be) = config.browser_emulation.as_ref() {
        match be.browser_type {
            BrowserType::Chrome | BrowserType::Edge | BrowserType::Opera => {
                // Signed certificate timestamp extension for Chrome fingerprinting
                exts.signed_certificate_timestamp = Some(());
                // Session ticket extension for Chrome fingerprinting
                exts.session_ticket = Some(ClientSessionTicket::Request);
                // Renegotiation info extension for Chrome fingerprinting
                exts.renegotiation_info = Some(PayloadU8::empty());
                // ALPS extension (0x44cd) — "һ2" (Cyrillic he + 2) looks like "h2" but bytes differ
                // so servers never negotiate ALPS (rustls can't handle the response)
                let mut v = vec![0, 4, 3]; // u16 total_len=4, u8 proto_len=3
                v.extend_from_slice(b"\xC9\xBB\x32"); // һ2
                exts.unknown_extensions
                    .push((ExtensionType::Unknown(0x44cd), Payload::new(v)));
                // trust_anchors (0xCA34): empty `00 00`.
                if let Some(payload) = trust_anchors_payload(be) {
                    exts.unknown_extensions
                        .push((ExtensionType::Unknown(0xCA34), payload));
                }
                // GREASE extensions for Chrome fingerprinting (RFC 8701)
                // Chrome places GREASE at first and last positions in the extension list
                exts.unknown_extensions.push((
                    ExtensionType::Unknown(GREASE_EXT_FIRST_PLACEHOLDER),
                    Payload::empty(),
                ));
                exts.unknown_extensions.push((
                    ExtensionType::Unknown(GREASE_EXT_LAST_PLACEHOLDER),
                    Payload::empty(),
                ));

                // Note: contiguous_extensions is set after all extensions are added (see below)
            }
            BrowserType::Firefox => {
                // Firefox-specific extensions for JA4 fingerprinting
                // Target JA4: t13d1717h2_5b57614c22b0_3cbfd9057e0d (17 extensions with delegated credentials)
                // Real Firefox extension order: 0, 23, 65281, 10, 11, 35, 16, 5, 34, 18, 51, 43, 13, 45, 28, 27, 65037

                // Session ticket extension
                exts.session_ticket = Some(ClientSessionTicket::Request);
                // Record size limit extension (Firefox uses 0x001c = 16385)
                exts.record_size_limit = Some(16385);
                // Renegotiation info extension
                exts.renegotiation_info = Some(PayloadU8::empty());
                // Signed certificate timestamp extension for Firefox fingerprinting
                exts.signed_certificate_timestamp = Some(());

                // Delegated credentials extension with proper payload (RFC 9347)
                // This is the key fix - we must use the proper field with correct payload
                // Signature algorithms: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
                // ecdsa_secp521r1_sha512, ecdsa_sha1
                let delegated_credentials_signature_algos =
                    PayloadU16::new(vec![0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03]);
                exts.delegated_credentials = Some(delegated_credentials_signature_algos);

                // Set contiguous extensions for Firefox to match REAL Firefox extension order
                // NOT ascending order - Firefox sends in specific fingerprint-matching order:
                exts.contiguous_extensions = vec![
                    ExtensionType::ServerName,            // 0x0000 - SNI
                    ExtensionType::ExtendedMasterSecret,  // 0x0017
                    ExtensionType::RenegotiationInfo,     // 0xff01
                    ExtensionType::EllipticCurves,        // 0x000a
                    ExtensionType::ECPointFormats,        // 0x000b
                    ExtensionType::SessionTicket,         // 0x0023
                    ExtensionType::ALProtocolNegotiation, // 0x0010
                    ExtensionType::StatusRequest,         // 0x0005
                    ExtensionType::DelegatedCredentials,  // 0x0022 - Now using proper field
                    ExtensionType::SCT,                   // 0x0012
                    ExtensionType::KeyShare,              // 0x0033
                    ExtensionType::SupportedVersions,     // 0x002b
                    ExtensionType::SignatureAlgorithms,   // 0x000d
                    ExtensionType::PSKKeyExchangeModes,   // 0x002d
                    ExtensionType::RecordSizeLimit,       // 0x001c
                    ExtensionType::CompressCertificate,   // 0x001b
                                                          // ECH GREASE is added separately via ech_grease_ext function
                ];
            }
            BrowserType::Safari => {
                // Safari-specific extensions for JA4 fingerprinting

                // Signed certificate timestamp extension for Safari fingerprinting
                exts.signed_certificate_timestamp = Some(());
                // Renegotiation info extension
                exts.renegotiation_info = Some(PayloadU8::empty());
                // Note: Safari does NOT enable session ticket
                // Note: Safari doesn't use ECH GREASE
                // Real Safari wire order (thumbprint.me captures), macOS 15
                // and 26 shapes; padding (0x0015) is macOS 15 only.
                exts.contiguous_extensions = vec![
                    ExtensionType::ServerName,            // 0x0000
                    ExtensionType::ExtendedMasterSecret,  // 0x0017
                    ExtensionType::RenegotiationInfo,     // 0xff01
                    ExtensionType::EllipticCurves,        // 0x000a
                    ExtensionType::ECPointFormats,        // 0x000b
                    ExtensionType::ALProtocolNegotiation, // 0x0010
                    ExtensionType::StatusRequest,         // 0x0005
                    ExtensionType::SignatureAlgorithms,   // 0x000d
                    ExtensionType::SCT,                   // 0x0012
                    ExtensionType::KeyShare,              // 0x0033
                    ExtensionType::PSKKeyExchangeModes,   // 0x002d
                    ExtensionType::SupportedVersions,     // 0x002b
                    ExtensionType::CompressCertificate,   // 0x001b
                ];

                // Padding (21), macOS 15 only (JA4 ..._e42f...).
                if be.include_padding {
                    exts.contiguous_extensions
                        .push(ExtensionType::Padding);
                    exts.unknown_extensions
                        .push((ExtensionType::Padding, Payload::empty()));
                }
            }
        }
    }

    if !config
        .crypto_provider()
        .cipher_suites
        .iter()
        .any(|cs| cs.tls13().is_some())
    {
        if let Some(schemes) = &mut exts.signature_schemes {
            schemes.retain(|scheme| scheme.algorithm().is_some());
        }
    }

    match extra_exts.transport_parameters.clone() {
        Some(TransportParameters::Quic(v)) => exts.transport_parameters = Some(v),
        Some(TransportParameters::QuicDraft(v)) => exts.transport_parameters_draft = Some(v),
        None => {}
    };

    if supported_versions.tls13 {
        if let Some(cas_extension) = config.verifier.root_hint_subjects() {
            exts.certificate_authority_names = Some(cas_extension.to_owned());
        }
    }

    // Send the ECPointFormat extension only if we are proposing ECDHE
    // Note: Chrome DOES send this extension even in TLS 1.3 for JA4 fingerprint compatibility
    if config
        .provider
        .kx_groups
        .iter()
        .any(|skxg| skxg.name().key_exchange_algorithm() == KeyExchangeAlgorithm::ECDHE)
    {
        exts.ec_point_formats = Some(SupportedEcPointFormats::default());
    }

    exts.server_name = match (ech_state.as_ref(), config.enable_sni) {
        // If we have ECH state we have a "cover name" to send in the outer hello
        // as the SNI domain name. This happens unconditionally so we ignore the
        // `enable_sni` value. That will be used later to decide what to do for
        // the protected inner hello's SNI.
        (Some(ech_state), _) => Some(ServerNamePayload::from(&ech_state.outer_name)),

        // If we have no ECH state, and SNI is enabled, try to use the input server_name
        // for the SNI domain name.
        (None, true) => match &input.server_name {
            ServerName::DnsName(dns_name) => Some(ServerNamePayload::from(dns_name)),
            _ => None,
        },

        // If we have no ECH state, and SNI is not enabled, there's nothing to do.
        (None, false) => None,
    };

    if let Some(key_share) = &key_share {
        debug_assert!(supported_versions.tls13);
        let mut shares = vec![KeyShareEntry::new(key_share.group(), key_share.pub_key())];

        // Add GREASE key_share entry for browser emulation (Chrome behavior)
        // Real Chrome (BoringSSL) sends GREASE with a fixed 1-byte key of 0 before real entries.
        // See BoringSSL ssl_setup_key_shares: CBB_add_u8(cbb.get(), 0 /* one byte key share */)
        // Skip GREASE in HRR retry - RFC 8446 §4.1.4: second ClientHello key_share
        // must only contain the group requested by the server.
        #[cfg(feature = "impersonate")]
        if config.browser_emulation.is_some()
            && !retryreq
                .map(|rr| rr.key_share.is_some())
                .unwrap_or_default()
        {
            if let Some(ng) = exts
                .named_groups
                .as_ref()
                .and_then(|ngs| ngs.first())
            {
                if let NamedGroup::Unknown(_grease_val) = ng {
                    // BoringSSL uses a fixed key value of 0, not random
                    shares.insert(0, KeyShareEntry::new(*ng, &[0u8][..]));
                }
            }
        }

        if !retryreq
            .map(|rr| rr.key_share.is_some())
            .unwrap_or_default()
        {
            // Only for the initial client hello, or a HRR that does not specify a kx group,
            // see if we can send a second KeyShare for "free".  We only do this if the same
            // algorithm is also supported separately by our provider for this version
            // (`find_kx_group` looks that up).
            #[cfg(feature = "impersonate")]
            let hybrid_group = key_share
                .hybrid_component()
                .map(|(g, _)| g);
            if let Some((component_group, component_share)) =
                key_share
                    .hybrid_component()
                    .filter(|(group, _)| {
                        config
                            .find_kx_group(*group, ProtocolVersion::TLSv1_3)
                            .is_some()
                    })
            {
                shares.push(KeyShareEntry::new(component_group, component_share));
            }

            // For Firefox browser emulation, send one additional key share
            // Real Firefox sends key shares for X25519MLKEM768, x25519, and secp256r1
            // Chrome only sends primary + hybrid component (2 shares)
            #[cfg(feature = "impersonate")]
            if config
                .browser_emulation
                .as_ref()
                .map(|b| b.is_firefox())
                .unwrap_or(false)
            {
                if let Some(named_groups) = exts.named_groups.as_ref() {
                    for ng in named_groups.iter() {
                        // Skip if we already have a key share for this group
                        if shares.iter().any(|s| s.group == *ng) {
                            continue;
                        }
                        // Skip GREASE
                        let is_grease = match *ng {
                            NamedGroup::GREASE => true,
                            NamedGroup::Unknown(v) => {
                                let bytes = v.to_be_bytes();
                                bytes[0] == bytes[1] && (bytes[0] & 0x0f) == 0x0a
                            }
                            _ => false,
                        };
                        if is_grease {
                            continue;
                        }
                        // Skip if this is the hybrid component (already added above)
                        if hybrid_group == Some(*ng) {
                            continue;
                        }
                        // Add the first additional key share we can create
                        if let Some(skxg) = config.find_kx_group(*ng, ProtocolVersion::TLSv1_3) {
                            if let Ok(extra_kx) = skxg.start() {
                                shares
                                    .push(KeyShareEntry::new(extra_kx.group(), extra_kx.pub_key()));
                                input.extra_key_exchanges.push(extra_kx);
                                break; // Only add one extra for Firefox
                            }
                        }
                    }
                }
            }
        }

        exts.key_shares = Some(shares);
    }

    if let Some(cookie) = retryreq.and_then(|hrr| hrr.cookie.as_ref()) {
        exts.cookie = Some(cookie.clone());
    }

    if supported_versions.tls13 {
        // We could support PSK_KE here too. Such connections don't
        // have forward secrecy, and are similar to TLS1.2 resumption.
        exts.preshared_key_modes = Some(PskKeyExchangeModes {
            psk: false,
            psk_dhe: true,
        });

        if let Some(ticket_req) = &config.send_ticket_request {
            exts.ticket_request = Some(ClientTicketRequest {
                new_session_count: ticket_req.new_session_count,
                resumption_count: ticket_req.resumption_count,
            });
        }
    }

    input.hello.offered_cert_compression =
        if supported_versions.tls13 && !config.cert_decompressors.is_empty() {
            exts.certificate_compression_algorithms = Some(
                config
                    .cert_decompressors
                    .iter()
                    .map(|dec| dec.algorithm())
                    .collect(),
            );
            true
        } else {
            false
        };

    if config
        .client_auth_cert_resolver
        .only_raw_public_keys()
    {
        exts.client_certificate_types = Some(vec![CertificateType::RawPublicKey]);
    }

    if config
        .verifier
        .requires_raw_public_keys()
    {
        exts.server_certificate_types = Some(vec![CertificateType::RawPublicKey]);
    }

    // If this is a second client hello we're constructing in response to an HRR, and
    // we've rejected ECH or sent GREASE ECH, then we need to carry forward the
    // exact same ECH extension we used in the first hello.
    if matches!(cx.data.ech_status, EchStatus::Rejected | EchStatus::Grease) & retryreq.is_some() {
        if let Some(prev_ech_ext) = input.prev_ech_ext.take() {
            exts.encrypted_client_hello = Some(prev_ech_ext);
        }
    }

    // Do we have a SessionID or ticket cached for this host?
    let tls13_session = prepare_resumption(&input.resuming, &mut exts, suite, cx, config);

    // Extensions MAY be randomized
    // but they also need to keep the same order as the previous ClientHello
    exts.order_seed = input.hello.extension_order_seed;

    #[cfg(feature = "impersonate")]
    let mut cipher_suites: Vec<_> = config
        .browser_emulation
        .as_ref()
        .and_then(|be| be.cipher_suites.as_ref())
        .map(|suites| suites.to_vec())
        .unwrap_or_else(|| {
            debug!("No browser_emulation cipher_suites, using provider defaults");
            config
                .provider
                .cipher_suites
                .iter()
                .filter_map(|cs| match cs.usable_for_protocol(cx.common.protocol) {
                    true => Some(cs.suite()),
                    false => None,
                })
                .collect()
        });

    #[cfg(not(feature = "impersonate"))]
    let mut cipher_suites: Vec<_> = config
        .provider
        .cipher_suites
        .iter()
        .filter_map(|cs| match cs.usable_for_protocol(cx.common.protocol) {
            true => Some(cs.suite()),
            false => None,
        })
        .collect();

    // Replace hardcoded GREASE cipher suite (0x0a0a) with dynamic value from random
    #[cfg(feature = "impersonate")]
    if let Some((grease_cs, _, _, _, _)) = grease_vals {
        for cs in cipher_suites.iter_mut() {
            if *cs == CipherSuite::TLS_RESERVED_GREASE {
                *cs = CipherSuite::Unknown(grease_cs);
                break;
            }
        }
    }

    // Debug: Print cipher suites being used
    #[cfg(all(feature = "logging", feature = "impersonate"))]
    {
        debug!("Cipher suites count: {}", cipher_suites.len());
        for (i, cs) in cipher_suites.iter().enumerate() {
            debug!("  [{}] {:?}", i, cs);
        }
    }

    #[cfg(all(feature = "logging", not(feature = "impersonate")))]
    {
        debug!("Cipher suites count: {}", cipher_suites.len());
        for (i, cs) in cipher_suites.iter().enumerate() {
            debug!("  [{}] {:?}", i, cs);
        }
    }

    #[cfg(feature = "logging")]
    debug!("Final cipher suites for ClientHello: {:?}", cipher_suites);

    #[cfg(not(feature = "impersonate"))]
    if supported_versions.tls12 {
        // We don't do renegotiation at all, in fact.
        cipher_suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    }

    #[cfg(feature = "impersonate")]
    if supported_versions.tls12 && config.browser_emulation.is_none() {
        // We don't do renegotiation at all, in fact.
        cipher_suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    }

    // Set the final extension order for browser-emulation profiles.
    // This must be done AFTER all extensions are added. The order is selected
    // per browser family and version (see `emulator_extension_order`): Chrome
    // and Edge reorder their extensions starting at version 150.
    #[cfg(feature = "impersonate")]
    if let Some(be) = config.browser_emulation.as_ref() {
        if let Some(order) = emulator_extension_order(be) {
            // The GREASE placeholders are at the first/last positions in the
            // returned order, so no trailing-GREASE splitting is needed.
            exts.contiguous_extensions = order;
        }
    }

    // Replace GREASE extension types with dynamic values from random
    // This must happen AFTER contiguous_extensions is set for Chrome-based browsers
    #[cfg(feature = "impersonate")]
    if let Some((_, _, grease_ext_first, grease_ext_last, _)) = grease_vals {
        // Update contiguous_extensions GREASE entries (first and last positions)
        let contig_len = exts.contiguous_extensions.len();
        if contig_len >= 2 {
            // First GREASE is at position 0
            if matches!(exts.contiguous_extensions[0], ExtensionType::Unknown(v) if (v & 0x0f0f) == 0x0a0a)
            {
                exts.contiguous_extensions[0] = ExtensionType::Unknown(grease_ext_first);
            }
            // Last GREASE is at the last position
            let last = contig_len - 1;
            if matches!(exts.contiguous_extensions[last], ExtensionType::Unknown(v) if (v & 0x0f0f) == 0x0a0a)
            {
                exts.contiguous_extensions[last] = ExtensionType::Unknown(grease_ext_last);
            }
        }

        // Update unknown_extensions GREASE entries to match
        for (ext_type, _) in exts.unknown_extensions.iter_mut() {
            if *ext_type == ExtensionType::Unknown(GREASE_EXT_FIRST_PLACEHOLDER) {
                *ext_type = ExtensionType::Unknown(grease_ext_first);
            } else if *ext_type == ExtensionType::Unknown(GREASE_EXT_LAST_PLACEHOLDER) {
                *ext_type = ExtensionType::Unknown(grease_ext_last);
            }
        }
    }

    let mut chp_payload = ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_2,
        random: input.random,
        session_id: input.session_id,
        cipher_suites,
        compression_methods: vec![Compression::Null],
        extensions: exts,
    };

    let ech_grease_ext = config
        .ech_mode
        .as_ref()
        .and_then(|mode| match mode {
            EchMode::Grease(cfg) => Some(cfg.grease_ext(
                config.provider.secure_random,
                input.server_name.clone(),
                &chp_payload,
            )),
            _ => None,
        });

    match (cx.data.ech_status, &mut ech_state) {
        // If we haven't offered ECH, or have offered ECH but got a non-rejecting HRR, then
        // we need to replace the client hello payload with an ECH client hello payload.
        (EchStatus::NotOffered | EchStatus::Offered, Some(ech_state)) => {
            // Replace the client hello payload with an ECH client hello payload.
            chp_payload = ech_state.ech_hello(chp_payload, retryreq, &tls13_session)?;
            cx.data.ech_status = EchStatus::Offered;
            // Store the ECH extension in case we need to carry it forward in a subsequent hello.
            input.prev_ech_ext = chp_payload
                .encrypted_client_hello
                .clone();
        }
        // If we haven't offered ECH, and have no ECH state, then consider whether to use GREASE
        // ECH.
        (EchStatus::NotOffered, None) => {
            if let Some(grease_ext) = ech_grease_ext {
                // Add the GREASE ECH extension.
                let grease_ext = grease_ext?;
                chp_payload.encrypted_client_hello = Some(grease_ext.clone());
                cx.data.ech_status = EchStatus::Grease;
                // Store the GREASE ECH extension in case we need to carry it forward in a
                // subsequent hello.
                input.prev_ech_ext = Some(grease_ext);
            }
        }
        _ => {}
    }

    // Note what extensions we sent.
    // Include both known extensions and unknown extensions (like ALPS) so the server
    // can respond with them in EncryptedExtensions without triggering an error.
    let mut sent_extensions = chp_payload.collect_used();
    for (ext_type, _) in &chp_payload.unknown_extensions {
        sent_extensions.push(*ext_type);
    }
    input.hello.sent_extensions = sent_extensions;
    input.hello.offered_cipher_suites = chp_payload.cipher_suites.clone();

    let mut chp = HandshakeMessagePayload(HandshakePayload::ClientHello(chp_payload));

    let tls13_early_data_key_schedule = match (ech_state.as_mut(), tls13_session) {
        // If we're performing ECH and resuming, then the PSK binder will have been dealt with
        // separately, and we need to take the early_data_key_schedule computed for the inner hello.
        (Some(ech_state), Some(tls13_session)) => ech_state
            .early_data_key_schedule
            .take()
            .map(|schedule| (tls13_session.suite(), schedule)),

        // When we're not doing ECH and resuming, then the PSK binder need to be filled in as
        // normal.
        (_, Some(tls13_session)) => Some((
            tls13_session.suite(),
            tls13::fill_in_psk_binder(&tls13_session, &transcript_buffer, &mut chp),
        )),

        // No early key schedule in other cases.
        _ => None,
    };

    let ch = Message {
        version: match retryreq {
            // <https://datatracker.ietf.org/doc/html/rfc8446#section-5.1>:
            // "This value MUST be set to 0x0303 for all records generated
            //  by a TLS 1.3 implementation ..."
            Some(_) => ProtocolVersion::TLSv1_2,
            // "... other than an initial ClientHello (i.e., one not
            // generated after a HelloRetryRequest), where it MAY also be
            // 0x0301 for compatibility purposes"
            // (retryreq == None means we're in the "initial ClientHello" case)
            None => ProtocolVersion::TLSv1_0,
        },
        payload: MessagePayload::handshake(chp),
    };

    if retryreq.is_some() {
        // send dummy CCS to fool middleboxes prior
        // to second client hello
        tls13::emit_fake_ccs(&mut input.sent_tls13_fake_ccs, cx.common);
    }

    trace!("Sending ClientHello {ch:#?}");

    transcript_buffer.add_message(&ch);
    cx.common.send_msg(ch, false);

    // Calculate the hash of ClientHello and use it to derive EarlyTrafficSecret
    let early_data_key_schedule =
        tls13_early_data_key_schedule.map(|(resuming_suite, schedule)| {
            if !cx.data.early_data.is_enabled() {
                return schedule;
            }

            let (transcript_buffer, random) = match &ech_state {
                // When using ECH the early data key schedule is derived based on the inner
                // hello transcript and random.
                Some(ech_state) => (
                    &ech_state.inner_hello_transcript,
                    &ech_state.inner_hello_random.0,
                ),
                None => (&transcript_buffer, &input.random.0),
            };

            tls13::derive_early_traffic_secret(
                &*config.key_log,
                cx,
                resuming_suite.common.hash_provider,
                &schedule,
                &mut input.sent_tls13_fake_ccs,
                transcript_buffer,
                random,
            );
            schedule
        });

    let next = ExpectServerHello {
        input,
        transcript_buffer,
        early_data_key_schedule,
        offered_key_share: key_share,
        suite,
        ech_state,
    };

    Ok(if supported_versions.tls13 && retryreq.is_none() {
        Box::new(ExpectServerHelloOrHelloRetryRequest {
            next,
            extra_exts: extra_exts.into_owned(),
        })
    } else {
        Box::new(next)
    })
}

/// Prepares `exts` and `cx` with TLS 1.2 or TLS 1.3 session
/// resumption.
///
/// - `suite` is `None` if this is the initial ClientHello, or
///   `Some` if we're retrying in response to
///   a HelloRetryRequest.
///
/// This function will push onto `exts` to
///
/// (a) request a new ticket if we don't have one,
/// (b) send our TLS 1.2 ticket after retrieving an 1.2 session,
/// (c) send a request for 1.3 early data if allowed and
/// (d) send a 1.3 preshared key if we have one.
///
/// It returns the TLS 1.3 PSKs, if any, for further processing.
fn prepare_resumption<'a>(
    resuming: &'a Option<persist::Retrieved<ClientSessionValue>>,
    exts: &mut ClientExtensions<'_>,
    suite: Option<SupportedCipherSuite>,
    cx: &mut ClientContext<'_>,
    config: &ClientConfig,
) -> Option<persist::Retrieved<&'a persist::Tls13ClientSessionValue>> {
    // Check whether we're resuming with a non-empty ticket.
    let resuming = match resuming {
        Some(resuming) if !resuming.ticket().is_empty() => resuming,
        _ => {
            #[cfg(feature = "impersonate")]
            let is_safari = config
                .browser_emulation
                .as_ref()
                .is_some_and(|be| be.is_safari());

            #[cfg(not(feature = "impersonate"))]
            let is_safari = false;

            if !is_safari
                && config.supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol)
                && config.resumption.tls12_resumption == Tls12Resumption::SessionIdOrTickets
            {
                // If we don't have a ticket, request one.
                exts.session_ticket = Some(ClientSessionTicket::Request);
            }
            return None;
        }
    };

    let Some(tls13) = resuming.map(|csv| csv.tls13()) else {
        // TLS 1.2; send the ticket if we have support this protocol version
        if config.supports_version(ProtocolVersion::TLSv1_2, cx.common.protocol)
            && config.resumption.tls12_resumption == Tls12Resumption::SessionIdOrTickets
        {
            exts.session_ticket = Some(ClientSessionTicket::Offer(Payload::new(resuming.ticket())));
        }
        return None; // TLS 1.2, so nothing to return here
    };

    if !config.supports_version(ProtocolVersion::TLSv1_3, cx.common.protocol) {
        return None;
    }

    // If the server selected TLS 1.2, we can't resume.
    let suite = match suite {
        Some(SupportedCipherSuite::Tls13(suite)) => Some(suite),
        #[cfg(feature = "tls12")]
        Some(SupportedCipherSuite::Tls12(_)) => return None,
        None => None,
    };

    // If the selected cipher suite can't select from the session's, we can't resume.
    if let Some(suite) = suite {
        suite.can_resume_from(tls13.suite())?;
    }

    tls13::prepare_resumption(config, cx, &tls13, exts, suite.is_some());
    Some(tls13)
}

pub(super) fn process_alpn_protocol(
    common: &mut CommonState,
    offered_protocols: &[ProtocolName],
    selected: Option<&ProtocolName>,
    check_selected_offered: bool,
) -> Result<(), Error> {
    common.alpn_protocol = selected.map(ToOwned::to_owned);

    if let Some(alpn_protocol) = &common.alpn_protocol {
        if check_selected_offered && !offered_protocols.contains(alpn_protocol) {
            return Err(common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::SelectedUnofferedApplicationProtocol,
            ));
        }
    }

    // RFC 9001 says: "While ALPN only specifies that servers use this alert, QUIC clients MUST
    // use error 0x0178 to terminate a connection when ALPN negotiation fails." We judge that
    // the user intended to use ALPN (rather than some out-of-band protocol negotiation
    // mechanism) if and only if any ALPN protocols were configured. This defends against badly-behaved
    // servers which accept a connection that requires an application-layer protocol they do not
    // understand.
    if common.is_quic() && common.alpn_protocol.is_none() && !offered_protocols.is_empty() {
        return Err(common.send_fatal_alert(
            AlertDescription::NoApplicationProtocol,
            Error::NoApplicationProtocol,
        ));
    }

    debug!(
        "ALPN protocol is {:?}",
        common
            .alpn_protocol
            .as_ref()
            .map(|v| bs_debug::BsDebug(v.as_ref()))
    );
    Ok(())
}

pub(super) fn process_server_cert_type_extension(
    common: &mut CommonState,
    config: &ClientConfig,
    server_cert_extension: Option<&CertificateType>,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    process_cert_type_extension(
        common,
        config
            .verifier
            .requires_raw_public_keys(),
        server_cert_extension.copied(),
        ExtensionType::ServerCertificateType,
    )
}

pub(super) fn process_client_cert_type_extension(
    common: &mut CommonState,
    config: &ClientConfig,
    client_cert_extension: Option<&CertificateType>,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    process_cert_type_extension(
        common,
        config
            .client_auth_cert_resolver
            .only_raw_public_keys(),
        client_cert_extension.copied(),
        ExtensionType::ClientCertificateType,
    )
}

impl State<ClientConnectionData> for ExpectServerHello {
    fn handle<'m>(
        mut self: Box<Self>,
        cx: &mut ClientContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        let server_hello =
            require_handshake_msg!(m, HandshakeType::ServerHello, HandshakePayload::ServerHello)?;
        trace!("We got ServerHello {server_hello:#?}");

        use crate::ProtocolVersion::{TLSv1_2, TLSv1_3};
        let config = &self.input.config;
        let tls13_supported = config.supports_version(TLSv1_3, cx.common.protocol);

        let server_version = if server_hello.legacy_version == TLSv1_2 {
            server_hello
                .selected_version
                .unwrap_or(server_hello.legacy_version)
        } else {
            server_hello.legacy_version
        };

        let version = match server_version {
            TLSv1_3 if tls13_supported => TLSv1_3,
            TLSv1_2 if config.supports_version(TLSv1_2, cx.common.protocol) => {
                if cx.data.early_data.is_enabled() && cx.common.early_traffic {
                    // The client must fail with a dedicated error code if the server
                    // responds with TLS 1.2 when offering 0-RTT.
                    return Err(PeerMisbehaved::OfferedEarlyDataWithOldProtocolVersion.into());
                }

                if server_hello.selected_version.is_some() {
                    return Err({
                        cx.common.send_fatal_alert(
                            AlertDescription::IllegalParameter,
                            PeerMisbehaved::SelectedTls12UsingTls13VersionExtension,
                        )
                    });
                }

                TLSv1_2
            }
            _ => {
                let reason = match server_version {
                    TLSv1_2 | TLSv1_3 => PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
                    _ => PeerIncompatible::ServerDoesNotSupportTls12Or13,
                };
                return Err(cx
                    .common
                    .send_fatal_alert(AlertDescription::ProtocolVersion, reason));
            }
        };

        if server_hello.compression_method != Compression::Null {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::SelectedUnofferedCompression,
                )
            });
        }

        let allowed_unsolicited = [ExtensionType::RenegotiationInfo];
        if self
            .input
            .hello
            .server_sent_unsolicited_extensions(server_hello, &allowed_unsolicited)
        {
            return Err(cx.common.send_fatal_alert(
                AlertDescription::UnsupportedExtension,
                PeerMisbehaved::UnsolicitedServerHelloExtension,
            ));
        }

        cx.common.negotiated_version = Some(version);

        // Extract ALPN protocol
        if !cx.common.is_tls13() {
            process_alpn_protocol(
                cx.common,
                &self.input.hello.alpn_protocols,
                server_hello
                    .selected_protocol
                    .as_ref()
                    .map(|s| s.as_ref()),
                self.input.config.check_selected_alpn,
            )?;
        }

        // If ECPointFormats extension is supplied by the server, it must contain
        // Uncompressed.  But it's allowed to be omitted.
        if let Some(point_fmts) = &server_hello.ec_point_formats {
            if !point_fmts.uncompressed {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    PeerMisbehaved::ServerHelloMustOfferUncompressedEcPoints,
                ));
            }
        }

        #[allow(clippy::unnecessary_lazy_evaluations)]
        // The server must select a suite from the suites we offered in our
        // ClientHello. Check the offered list first, then resolve it against
        // the provider (which additionally enforces protocol usability, e.g.
        // no TLS 1.2-only suites on QUIC).
        let suite = match self
            .input
            .hello
            .offered_cipher_suites
            .contains(&server_hello.cipher_suite)
        {
            false => None,
            true => config
                .find_cipher_suite(server_hello.cipher_suite, cx.common.protocol)
                .or_else(|| {
                // Impersonation advertises legacy CBC/RSA suites for JA4
                // fidelity that the provider doesn't implement. If the server
                // selects an advertised-but-unsupported suite, treat it as
                // offered and use a fallback supported TLS 1.2 suite to
                // continue the handshake while preserving ja4/ja4_ro.
                #[cfg(feature = "impersonate")]
                if let Some(be) = config.browser_emulation.as_ref() {
                    if let Some(fallback) = select_cipher_fallback(
                        &config.provider.cipher_suites,
                        be.cipher_suites.as_deref(),
                        server_hello.cipher_suite,
                    ) {
                        warn!(
                            "TLS cipher suite fallback: server selected {:?} (advertised for JA4 fidelity but not implemented); falling back to {:?}",
                            server_hello.cipher_suite,
                            fallback.suite()
                        );
                        // Avoid unused_variables warning when `logging` feature is disabled
                        // (warn! expands to nothing, leaving `fallback` unused).
                        let _ = fallback;
                        return Some(fallback);
                    }
                    if be
                        .cipher_suites
                        .as_ref()
                        .is_some_and(|suites| suites.contains(&server_hello.cipher_suite))
                    {
                        // Advertised but no TLS 1.2 fallback available.
                        return None;
                    }
                }
                None
            }),
        }
            .ok_or_else(|| {
                cx.common.send_fatal_alert(
                    AlertDescription::HandshakeFailure,
                    PeerMisbehaved::SelectedUnofferedCipherSuite,
                )
            })?;

        if version != suite.version().version {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::SelectedUnusableCipherSuiteForVersion,
                )
            });
        }

        match self.suite {
            Some(prev_suite) if prev_suite != suite => {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry,
                    )
                });
            }
            _ => {
                debug!("Using ciphersuite {suite:?}");
                self.suite = Some(suite);
                cx.common.suite = Some(suite);
            }
        }

        // Start our handshake hash, and input the server-hello.
        let mut transcript = self
            .transcript_buffer
            .start_hash(suite.hash_provider());
        transcript.add_message(&m);

        let randoms = ConnectionRandoms::new(self.input.random, server_hello.random);
        // For TLS1.3, start message encryption using
        // handshake_traffic_secret.
        match suite {
            SupportedCipherSuite::Tls13(suite) => {
                tls13::handle_server_hello(
                    cx,
                    server_hello,
                    randoms,
                    suite,
                    transcript,
                    self.early_data_key_schedule,
                    // We always send a key share when TLS 1.3 is enabled.
                    self.offered_key_share.unwrap(),
                    &m,
                    self.ech_state,
                    self.input,
                )
            }
            #[cfg(feature = "tls12")]
            SupportedCipherSuite::Tls12(suite) => tls12::CompleteServerHelloHandling {
                randoms,
                transcript,
                input: self.input,
            }
            .handle_server_hello(cx, suite, server_hello, tls13_supported),
        }
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

impl ExpectServerHelloOrHelloRetryRequest {
    fn into_expect_server_hello(self) -> NextState<'static> {
        Box::new(self.next)
    }

    fn handle_hello_retry_request(
        mut self,
        cx: &mut ClientContext<'_>,
        m: Message<'_>,
    ) -> NextStateOrError<'static> {
        let hrr = require_handshake_msg!(
            m,
            HandshakeType::HelloRetryRequest,
            HandshakePayload::HelloRetryRequest
        )?;
        trace!("Got HRR {hrr:?}");

        cx.common.check_aligned_handshake()?;

        // We always send a key share when TLS 1.3 is enabled.
        let offered_key_share = self.next.offered_key_share.unwrap();

        // A retry request is illegal if it contains no cookie and asks for
        // retry of a group we already sent.
        let config = &self.next.input.config;

        if let (None, Some(req_group)) = (&hrr.cookie, hrr.key_share) {
            let offered_hybrid = offered_key_share
                .hybrid_component()
                .and_then(|(group_name, _)| {
                    config.find_kx_group(group_name, ProtocolVersion::TLSv1_3)
                })
                .map(|skxg| skxg.name());

            if req_group == offered_key_share.group() || Some(req_group) == offered_hybrid {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup,
                    )
                });
            }
        }

        // Or has an empty cookie.
        if let Some(cookie) = &hrr.cookie {
            if cookie.0.is_empty() {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithEmptyCookie,
                    )
                });
            }
        }

        // Or asks us to change nothing.
        if hrr.cookie.is_none() && hrr.key_share.is_none() {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithNoChanges,
                )
            });
        }

        // Or does not echo the session_id from our ClientHello:
        // > the HelloRetryRequest has the same format as a ServerHello message,
        // > and the legacy_version, legacy_session_id_echo, cipher_suite, and
        // > legacy_compression_method fields have the same meaning
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4>
        // and
        // > A client which receives a legacy_session_id_echo field that does not
        // > match what it sent in the ClientHello MUST abort the handshake with an
        // > "illegal_parameter" alert.
        // <https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3>
        if hrr.session_id != self.next.input.session_id {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithWrongSessionId,
                )
            });
        }

        // Or asks us to talk a protocol we didn't offer, or doesn't support HRR at all.
        match hrr.supported_versions {
            Some(ProtocolVersion::TLSv1_3) => {
                cx.common.negotiated_version = Some(ProtocolVersion::TLSv1_3);
            }
            _ => {
                return Err({
                    cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithUnsupportedVersion,
                    )
                });
            }
        }

        // Or asks us to use a ciphersuite we didn't offer.
        let Some(cs) = config.find_cipher_suite(hrr.cipher_suite, cx.common.protocol) else {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::IllegalParameter,
                    PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedCipherSuite,
                )
            });
        };

        // Or offers ECH related extensions when we didn't offer ECH.
        if cx.data.ech_status == EchStatus::NotOffered && hrr.encrypted_client_hello.is_some() {
            return Err({
                cx.common.send_fatal_alert(
                    AlertDescription::UnsupportedExtension,
                    PeerMisbehaved::IllegalHelloRetryRequestWithInvalidEch,
                )
            });
        }

        // HRR selects the ciphersuite.
        cx.common.suite = Some(cs);
        cx.common.handshake_kind = Some(HandshakeKind::FullWithHelloRetryRequest);

        // If we offered ECH, we need to confirm that the server accepted it.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            let Some(tls13_cs) = cs.tls13() else {
                unreachable!("ECH state should only be set when TLS 1.3 was negotiated")
            };

            if !ech_state.confirm_hrr_acceptance(hrr, tls13_cs, cx.common)? {
                // If the server did not confirm, then note the new ECH status but
                // continue the handshake. We will abort with an ECH required error
                // at the end.
                cx.data.ech_status = EchStatus::Rejected;
            }
        }

        // This is the draft19 change where the transcript became a tree
        let transcript = self
            .next
            .transcript_buffer
            .start_hash(cs.hash_provider());
        let mut transcript_buffer = transcript.into_hrr_buffer();
        transcript_buffer.add_message(&m);

        // If we offered ECH and the server accepted, we also need to update the separate
        // ECH transcript with the hello retry request message.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            ech_state.transcript_hrr_update(cs.hash_provider(), &m);
        }

        // Early data is not allowed after HelloRetryrequest
        if cx.data.early_data.is_enabled() {
            cx.data.early_data.rejected();
        }

        let key_share = match hrr.key_share {
            Some(group) if group != offered_key_share.group() => {
                let Some(skxg) = config.find_kx_group(group, ProtocolVersion::TLSv1_3) else {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup,
                    ));
                };

                cx.common.kx_state = KxState::Start(skxg);
                skxg.start()?
            }
            _ => offered_key_share,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            Some(hrr),
            Some(key_share),
            self.extra_exts,
            Some(cs),
            self.next.input,
            cx,
            self.next.ech_state,
        )
    }
}

impl State<ClientConnectionData> for ExpectServerHelloOrHelloRetryRequest {
    fn handle<'m>(
        self: Box<Self>,
        cx: &mut ClientContext<'_>,
        m: Message<'m>,
    ) -> NextStateOrError<'m>
    where
        Self: 'm,
    {
        match m.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(..)),
                ..
            } => self
                .into_expect_server_hello()
                .handle(cx, m),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(..)),
                ..
            } => self.handle_hello_retry_request(cx, m),
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[HandshakeType::ServerHello, HandshakeType::HelloRetryRequest],
            )),
        }
    }

    fn into_owned(self: Box<Self>) -> NextState<'static> {
        self
    }
}

fn process_cert_type_extension(
    common: &mut CommonState,
    client_expects: bool,
    server_negotiated: Option<CertificateType>,
    extension_type: ExtensionType,
) -> Result<Option<(ExtensionType, CertificateType)>, Error> {
    match (client_expects, server_negotiated) {
        (true, Some(CertificateType::RawPublicKey)) => {
            Ok(Some((extension_type, CertificateType::RawPublicKey)))
        }
        (true, _) => Err(common.send_fatal_alert(
            AlertDescription::HandshakeFailure,
            Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension),
        )),
        (_, Some(CertificateType::RawPublicKey)) => {
            unreachable!("Caught by `PeerMisbehaved::UnsolicitedEncryptedExtension`")
        }
        (_, _) => Ok(None),
    }
}

pub(super) enum ClientSessionValue {
    Tls13(persist::Tls13ClientSessionValue),
    #[cfg(feature = "tls12")]
    Tls12(persist::Tls12ClientSessionValue),
}

impl ClientSessionValue {
    fn retrieve(
        server_name: &ServerName<'static>,
        config: &ClientConfig,
        cx: &mut ClientContext<'_>,
    ) -> Option<persist::Retrieved<Self>> {
        let found = config
            .resumption
            .store
            .take_tls13_ticket(server_name)
            .map(ClientSessionValue::Tls13)
            .or_else(|| {
                #[cfg(feature = "tls12")]
                {
                    config
                        .resumption
                        .store
                        .tls12_session(server_name)
                        .map(ClientSessionValue::Tls12)
                }

                #[cfg(not(feature = "tls12"))]
                None
            })
            .and_then(|resuming| {
                resuming.compatible_config(&config.verifier, &config.client_auth_cert_resolver)
            })
            .and_then(|resuming| {
                let now = config
                    .current_time()
                    .map_err(|_err| debug!("Could not get current time: {_err}"))
                    .ok()?;

                let retrieved = persist::Retrieved::new(resuming, now);
                match retrieved.has_expired() {
                    false => Some(retrieved),
                    true => None,
                }
            })
            .or_else(|| {
                debug!("No cached session for {server_name:?}");
                None
            });

        if let Some(resuming) = &found {
            if cx.common.is_quic() {
                cx.common.quic.params = resuming
                    .tls13()
                    .map(|v| v.quic_params());
            }
        }

        found
    }

    fn common(&self) -> &persist::ClientSessionCommon {
        match self {
            Self::Tls13(inner) => &inner.common,
            #[cfg(feature = "tls12")]
            Self::Tls12(inner) => &inner.common,
        }
    }

    fn tls13(&self) -> Option<&persist::Tls13ClientSessionValue> {
        match self {
            Self::Tls13(v) => Some(v),
            #[cfg(feature = "tls12")]
            Self::Tls12(_) => None,
        }
    }

    fn compatible_config(
        self,
        server_cert_verifier: &Arc<dyn ServerCertVerifier>,
        client_creds: &Arc<dyn ResolvesClientCert>,
    ) -> Option<Self> {
        match &self {
            Self::Tls13(v) => v
                .compatible_config(server_cert_verifier, client_creds)
                .then_some(self),
            #[cfg(feature = "tls12")]
            Self::Tls12(v) => v
                .compatible_config(server_cert_verifier, client_creds)
                .then_some(self),
        }
    }
}

impl Deref for ClientSessionValue {
    type Target = persist::ClientSessionCommon;

    fn deref(&self) -> &Self::Target {
        self.common()
    }
}

#[cfg(all(test, feature = "impersonate"))]
mod tests {
    use super::BrowserType;
    use super::choose_extension_order_seed;
    use super::named_groups_need_fips_fallback;
    use crate::client::ClientConfig;
    use crate::client::client_emulator::BrowserEmulator;
    use crate::msgs::enums::NamedGroup;
    use crate::verify::{
        DigitallySignedStruct, HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use alloc::vec;
    use alloc::vec::Vec;
    use core::fmt::Debug;
    use pki_types::{CertificateDer, ServerName, UnixTime};

    #[test]
    fn cipher_fallback_selects_tls12_not_first() {
        use super::select_cipher_fallback;
        use crate::CipherSuite;
        use crate::ProtocolVersion;
        use crate::crypto::aws_lc_rs::default_provider;
        let provider = default_provider();
        let suites = &provider.cipher_suites;
        // Provider must offer both TLS 1.3 (first) and TLS 1.2, otherwise
        // the test cannot discriminate first() vs first-TLS1.2.
        assert!(
            suites
                .iter()
                .any(|s| s.version().version == ProtocolVersion::TLSv1_3)
        );
        assert!(
            suites
                .iter()
                .any(|s| s.version().version == ProtocolVersion::TLSv1_2)
        );
        // Unadvertised suite -> None (handshake must abort, not fallback).
        assert!(
            select_cipher_fallback(
                suites,
                None,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            )
            .is_none()
        );
        assert!(
            select_cipher_fallback(
                suites,
                Some(&[]),
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            )
            .is_none()
        );
        // Advertised legacy 128-bit CBC -> GCM 128 fallback (TLS 1.2).
        let advertised = [CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA];
        let fb = select_cipher_fallback(
            suites,
            Some(&advertised),
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        )
        .expect("must fallback");
        assert_eq!(fb.version().version, ProtocolVersion::TLSv1_2);
        assert_eq!(
            fb.suite(),
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        );
        // Generic unknown-but-advertised suite -> first TLS 1.2, never TLS 1.3
        // first() (old code used provider.cipher_suites.first()).
        let advertised = [CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256];
        let fb = select_cipher_fallback(
            suites,
            Some(&advertised),
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        )
        .expect("must fallback");
        assert_eq!(fb.version().version, ProtocolVersion::TLSv1_2);
    }

    #[test]
    fn empty_or_grease_only_groups_need_fips_fallback() {
        // Empty is as illegal as GREASE-only.
        assert!(named_groups_need_fips_fallback(&[]));
        assert!(named_groups_need_fips_fallback(&[NamedGroup::GREASE]));
        // Negative: real groups must NOT trigger fallback (old
        // `named_groups_degenerate`-only check missed empty, and an
        // inverted predicate would force fallback on every handshake).
        assert!(!named_groups_need_fips_fallback(&[NamedGroup::X25519]));
        assert!(!named_groups_need_fips_fallback(&[
            NamedGroup::GREASE,
            NamedGroup::secp256r1
        ]));
    }

    #[test]
    fn trust_anchors_payload_is_00_00_on_152_plus() {
        use super::trust_anchors_payload;
        use crate::client::client_emulator::BrowserVersion;
        // Chrome 152+: present with raw bytes [0x00, 0x00] (empty u16 list),
        // not zero-length (old Payload::empty() sent [] and was rejected).
        for major in [152, 153, 200] {
            let be = BrowserEmulator::new(BrowserType::Chrome, BrowserVersion::new(major, 0, 0));
            let payload = trust_anchors_payload(&be).expect("must be present");
            assert_eq!(payload.bytes(), &[0, 0], "wrong bytes for {major}");
        }
        // Pre-152 Chrome: absent.
        for major in [0, 148, 149, 150, 151] {
            let be = BrowserEmulator::new(BrowserType::Chrome, BrowserVersion::new(major, 0, 0));
            assert!(
                trust_anchors_payload(&be).is_none(),
                "must be absent for {major}"
            );
        }
        // Edge never sends trust_anchors (through 154).
        for major in [150, 151, 152, 153, 154] {
            let be = BrowserEmulator::new(BrowserType::Edge, BrowserVersion::new(major, 0, 0));
            assert!(
                trust_anchors_payload(&be).is_none(),
                "Edge must never send trust_anchors (major={major})"
            );
        }
        // Opera 136+ sends trust_anchors; earlier does not.
        for major in [136, 200] {
            let be = BrowserEmulator::new(BrowserType::Opera, BrowserVersion::new(major, 0, 0));
            let payload = trust_anchors_payload(&be).expect("must be present");
            assert_eq!(payload.bytes(), &[0, 0], "wrong bytes for {major}");
        }
        for major in [129, 134, 135] {
            let be = BrowserEmulator::new(BrowserType::Opera, BrowserVersion::new(major, 0, 0));
            assert!(
                trust_anchors_payload(&be).is_none(),
                "must be absent for Opera {major}"
            );
        }
    }

    /// Regression guard: asserts the per-browser/per-version ClientHello extension
    /// order matches the ground-truth captures verbatim. Every
    /// captured minor version is checked independently; Firefox/Safari return
    /// `None`.
    #[test]
    fn emulator_extension_order_matches_captures() {
        use super::emulator_extension_order;
        use super::{GREASE_EXT_FIRST_PLACEHOLDER, GREASE_EXT_LAST_PLACEHOLDER};
        use crate::client::client_emulator::BrowserVersion;
        use crate::msgs::enums::ExtensionType::*;

        let gf = Unknown(GREASE_EXT_FIRST_PLACEHOLDER);
        let gl = Unknown(GREASE_EXT_LAST_PLACEHOLDER);

        let chrome149 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(149, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome149,
            vec![
                gf,
                SignatureAlgorithms,
                StatusRequest,
                RenegotiationInfo,
                SessionTicket,
                KeyShare,
                ALProtocolNegotiation,
                ServerName,
                ECPointFormats,
                EncryptedClientHello,
                ExtendedMasterSecret,
                SupportedVersions,
                CompressCertificate,
                PSKKeyExchangeModes,
                EllipticCurves,
                Unknown(0x44cd),
                SCT,
                gl,
            ]
        );

        let chrome148 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(148, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome148,
            vec![
                gf,
                StatusRequest,
                EncryptedClientHello,
                KeyShare,
                SessionTicket,
                ALProtocolNegotiation,
                ServerName,
                SupportedVersions,
                ExtendedMasterSecret,
                CompressCertificate,
                Unknown(0x44cd),
                RenegotiationInfo,
                SignatureAlgorithms,
                PSKKeyExchangeModes,
                ECPointFormats,
                SCT,
                EllipticCurves,
                gl,
            ]
        );

        let chrome150 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(150, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome150,
            vec![
                gf,
                RenegotiationInfo,
                ServerName,
                SignatureAlgorithms,
                ALProtocolNegotiation,
                EncryptedClientHello,
                SessionTicket,
                EllipticCurves,
                ECPointFormats,
                ExtendedMasterSecret,
                SCT,
                KeyShare,
                SupportedVersions,
                CompressCertificate,
                StatusRequest,
                Unknown(0x44cd),
                PSKKeyExchangeModes,
                gl,
            ]
        );

        let edge149 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(149, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge149,
            vec![
                gf,
                EllipticCurves,
                KeyShare,
                ALProtocolNegotiation,
                RenegotiationInfo,
                ServerName,
                SCT,
                StatusRequest,
                ExtendedMasterSecret,
                SessionTicket,
                Unknown(0x44cd),
                CompressCertificate,
                PSKKeyExchangeModes,
                SupportedVersions,
                EncryptedClientHello,
                SignatureAlgorithms,
                ECPointFormats,
                gl,
            ]
        );

        let edge148 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(148, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge148,
            vec![
                gf,
                SCT,
                StatusRequest,
                KeyShare,
                PSKKeyExchangeModes,
                SessionTicket,
                RenegotiationInfo,
                SignatureAlgorithms,
                ALProtocolNegotiation,
                SupportedVersions,
                EncryptedClientHello,
                ServerName,
                ExtendedMasterSecret,
                EllipticCurves,
                Unknown(0x44cd),
                CompressCertificate,
                ECPointFormats,
                gl,
            ]
        );

        let edge150 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(150, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge150,
            vec![
                gf,
                StatusRequest,
                RenegotiationInfo,
                SCT,
                ALProtocolNegotiation,
                EncryptedClientHello,
                ExtendedMasterSecret,
                SessionTicket,
                ECPointFormats,
                EllipticCurves,
                CompressCertificate,
                ServerName,
                SupportedVersions,
                Unknown(0x44cd),
                PSKKeyExchangeModes,
                KeyShare,
                SignatureAlgorithms,
                gl,
            ]
        );

        let chrome151 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(151, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome151,
            vec![
                gf,
                CompressCertificate,
                ServerName,
                Unknown(0x44cd),
                ECPointFormats,
                KeyShare,
                RenegotiationInfo,
                SignatureAlgorithms,
                PSKKeyExchangeModes,
                ALProtocolNegotiation,
                SupportedVersions,
                EncryptedClientHello,
                SessionTicket,
                EllipticCurves,
                SCT,
                ExtendedMasterSecret,
                StatusRequest,
                gl,
            ]
        );

        let chrome152 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(152, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome152,
            vec![
                gf,
                RenegotiationInfo,
                ServerName,
                EncryptedClientHello,
                CompressCertificate,
                ECPointFormats,
                SCT,
                KeyShare,
                PSKKeyExchangeModes,
                Unknown(0xCA34),
                EllipticCurves,
                Unknown(0x44cd),
                ExtendedMasterSecret,
                SupportedVersions,
                StatusRequest,
                SessionTicket,
                SignatureAlgorithms,
                ALProtocolNegotiation,
                gl,
            ]
        );

        let edge151 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(151, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge151,
            vec![
                gf,
                SCT,
                SignatureAlgorithms,
                ExtendedMasterSecret,
                Unknown(0x44cd),
                PSKKeyExchangeModes,
                EncryptedClientHello,
                RenegotiationInfo,
                SupportedVersions,
                SessionTicket,
                ALProtocolNegotiation,
                StatusRequest,
                KeyShare,
                EllipticCurves,
                ECPointFormats,
                ServerName,
                CompressCertificate,
                gl,
            ]
        );

        let opera129 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(129, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera129,
            vec![
                gf,
                EncryptedClientHello,
                KeyShare,
                RenegotiationInfo,
                ExtendedMasterSecret,
                CompressCertificate,
                EllipticCurves,
                ServerName,
                ALProtocolNegotiation,
                StatusRequest,
                SupportedVersions,
                PSKKeyExchangeModes,
                SCT,
                ECPointFormats,
                Unknown(0x44cd),
                SignatureAlgorithms,
                SessionTicket,
                gl,
            ]
        );

        let opera131 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(131, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera131,
            vec![
                gf,
                SupportedVersions,
                PSKKeyExchangeModes,
                Unknown(0x44cd),
                EncryptedClientHello,
                SCT,
                SessionTicket,
                KeyShare,
                ALProtocolNegotiation,
                CompressCertificate,
                EllipticCurves,
                ExtendedMasterSecret,
                ServerName,
                ECPointFormats,
                RenegotiationInfo,
                StatusRequest,
                SignatureAlgorithms,
                gl,
            ]
        );

        let opera132 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(132, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera132,
            vec![
                gf,
                RenegotiationInfo,
                StatusRequest,
                EncryptedClientHello,
                ECPointFormats,
                PSKKeyExchangeModes,
                EllipticCurves,
                SupportedVersions,
                ExtendedMasterSecret,
                CompressCertificate,
                KeyShare,
                ServerName,
                SCT,
                ALProtocolNegotiation,
                Unknown(0x44cd),
                SessionTicket,
                SignatureAlgorithms,
                gl,
            ]
        );

        let opera133 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(133, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera133,
            vec![
                gf,
                SupportedVersions,
                KeyShare,
                ALProtocolNegotiation,
                SignatureAlgorithms,
                SCT,
                RenegotiationInfo,
                EllipticCurves,
                CompressCertificate,
                PSKKeyExchangeModes,
                SessionTicket,
                ECPointFormats,
                ExtendedMasterSecret,
                ServerName,
                EncryptedClientHello,
                Unknown(0x44cd),
                StatusRequest,
                gl,
            ]
        );

        let opera134 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(134, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera134,
            vec![
                gf,
                ALProtocolNegotiation,
                SessionTicket,
                ExtendedMasterSecret,
                EllipticCurves,
                SignatureAlgorithms,
                ServerName,
                EncryptedClientHello,
                StatusRequest,
                CompressCertificate,
                PSKKeyExchangeModes,
                KeyShare,
                RenegotiationInfo,
                SCT,
                SupportedVersions,
                ECPointFormats,
                Unknown(0x44cd),
                gl,
            ]
        );

        let opera135 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(135, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera135,
            vec![
                gf,
                StatusRequest,
                SignatureAlgorithms,
                KeyShare,
                SCT,
                Unknown(0x44cd),
                ALProtocolNegotiation,
                EllipticCurves,
                PSKKeyExchangeModes,
                SupportedVersions,
                SessionTicket,
                RenegotiationInfo,
                ServerName,
                ECPointFormats,
                EncryptedClientHello,
                CompressCertificate,
                ExtendedMasterSecret,
                gl,
            ]
        );

        // Firefox / Safari keep rustls' default ordering.
        assert!(
            emulator_extension_order(&BrowserEmulator::new(
                BrowserType::Firefox,
                BrowserVersion::new(140, 0, 0),
            ))
            .is_none()
        );
        assert!(
            emulator_extension_order(&BrowserEmulator::new(
                BrowserType::Safari,
                BrowserVersion::new(18, 5, 0),
            ))
            .is_none()
        );

        let chrome153 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(153, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome153,
            vec![
                gf,
                ServerName,
                PSKKeyExchangeModes,
                Unknown(0xCA34),
                EncryptedClientHello,
                CompressCertificate,
                ECPointFormats,
                SessionTicket,
                Unknown(0x44cd),
                SupportedVersions,
                EllipticCurves,
                StatusRequest,
                KeyShare,
                ALProtocolNegotiation,
                ExtendedMasterSecret,
                SCT,
                SignatureAlgorithms,
                RenegotiationInfo,
                gl,
            ]
        );

        let edge152 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(152, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge152,
            vec![
                gf,
                Unknown(0x44cd),
                EncryptedClientHello,
                ServerName,
                SessionTicket,
                EllipticCurves,
                ECPointFormats,
                PSKKeyExchangeModes,
                ALProtocolNegotiation,
                RenegotiationInfo,
                CompressCertificate,
                SignatureAlgorithms,
                ExtendedMasterSecret,
                StatusRequest,
                KeyShare,
                SupportedVersions,
                SCT,
                gl,
            ]
        );

        let edge153 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(153, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge153,
            vec![
                gf,
                StatusRequest,
                SCT,
                SignatureAlgorithms,
                CompressCertificate,
                KeyShare,
                ExtendedMasterSecret,
                ServerName,
                SessionTicket,
                ECPointFormats,
                Unknown(0x44cd),
                SupportedVersions,
                EncryptedClientHello,
                EllipticCurves,
                RenegotiationInfo,
                PSKKeyExchangeModes,
                ALProtocolNegotiation,
                gl,
            ]
        );

        // tls_real_profiles/chrome_154.txt raw order.
        let chrome154 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Chrome,
            BrowserVersion::new(154, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            chrome154,
            vec![
                gf,
                KeyShare,
                SupportedVersions,
                PSKKeyExchangeModes,
                ExtendedMasterSecret,
                Unknown(0xCA34),
                Unknown(0x44cd),
                SessionTicket,
                StatusRequest,
                SignatureAlgorithms,
                EncryptedClientHello,
                ServerName,
                SCT,
                CompressCertificate,
                EllipticCurves,
                ECPointFormats,
                RenegotiationInfo,
                ALProtocolNegotiation,
                gl,
            ]
        );

        // tls_real_profiles/edge_154.txt raw order (still no trust_anchors).
        let edge154 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Edge,
            BrowserVersion::new(154, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            edge154,
            vec![
                gf,
                Unknown(0x44cd),
                RenegotiationInfo,
                ALProtocolNegotiation,
                ExtendedMasterSecret,
                StatusRequest,
                EncryptedClientHello,
                SCT,
                KeyShare,
                SessionTicket,
                EllipticCurves,
                CompressCertificate,
                ServerName,
                PSKKeyExchangeModes,
                ECPointFormats,
                SignatureAlgorithms,
                SupportedVersions,
                gl,
            ]
        );

        // tls_real_profiles/opera_136.txt raw order (Chrome-152-based).
        let opera136 = emulator_extension_order(&BrowserEmulator::new(
            BrowserType::Opera,
            BrowserVersion::new(136, 0, 0),
        ))
        .unwrap();
        assert_eq!(
            opera136,
            vec![
                gf,
                KeyShare,
                RenegotiationInfo,
                StatusRequest,
                Unknown(0xCA34),
                ALProtocolNegotiation,
                CompressCertificate,
                SessionTicket,
                EncryptedClientHello,
                SCT,
                Unknown(0x44cd),
                PSKKeyExchangeModes,
                ECPointFormats,
                ExtendedMasterSecret,
                SignatureAlgorithms,
                ServerName,
                SupportedVersions,
                EllipticCurves,
                gl,
            ]
        );
    }

    #[derive(Debug)]
    struct AcceptAllVerifier;

    impl ServerCertVerifier for AcceptAllVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, crate::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, crate::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, crate::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<crate::SignatureScheme> {
            vec![crate::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    fn test_config() -> ClientConfig {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(alloc::sync::Arc::new(AcceptAllVerifier))
            .with_no_client_auth()
    }

    #[test]
    fn emulator_seed_is_used_for_extension_order() {
        let mut config = test_config();
        // Without emulation the seed is random (non-deterministic); we only
        // assert it does not panic and defaults to the random path.
        let _ = choose_extension_order_seed(&config);

        // With a pinned emulator seed, the exact seed must be selected so the
        // JA4 extension-order fingerprint matches the profile.
        config.browser_emulation = Some(
            BrowserEmulator::chrome("120.0.0")
                .unwrap()
                .with_extension_order_seed(0x8daa),
        );
        assert_eq!(choose_extension_order_seed(&config), 0x8daa);

        config.browser_emulation = Some(
            BrowserEmulator::safari("18.5")
                .unwrap()
                .with_extension_order_seed(0x9a7c),
        );
        assert_eq!(choose_extension_order_seed(&config), 0x9a7c);
    }

    /// GREASE values must be per-connection (derived from the client random),
    /// valid (0x?A?A), distinct per position, and vary with the random.
    /// The supported_versions GREASE must NOT reuse the cipher-suite GREASE:
    /// real browsers draw them independently (equal in only 1/14 captures).
    #[test]
    fn grease_values_vary_per_random_and_are_distinct() {
        use super::generate_distinct_grease;

        let is_grease = |v: u16| {
            let b = v.to_le_bytes();
            b[0] == b[1] && (b[0] & 0x0f) == 0x0a && (b[0] >> 4) != 0
        };

        let random_a = [0x12u8; 32];
        let random_b = [0xa7u8; 32];

        let (cs, ng, ext_first, ext_last, sv) = generate_distinct_grease(&random_a);
        let (b1, b2, b3, b4, b5) = generate_distinct_grease(&random_b);

        // Deterministic for the same random...
        assert_eq!(
            generate_distinct_grease(&random_a),
            (cs, ng, ext_first, ext_last, sv)
        );

        // ...and a different random yields different values.
        assert_ne!((cs, ng, ext_first, ext_last, sv), (b1, b2, b3, b4, b5));

        // All five are valid GREASE values, distinct from each other.
        let all = [cs, ng, ext_first, ext_last, sv];
        for (i, v) in all.iter().enumerate() {
            assert!(is_grease(*v), "value {i} ({v:#06x}) is not a GREASE value");
            assert!(!all[..i].contains(v), "value {v:#06x} duplicated");
        }

        // Regression: the supported_versions GREASE must not reuse the
        // cipher-suite GREASE (both used to be drawn from random[0]).
        assert_ne!(
            sv, cs,
            "SV GREASE must be independent of the cipher-suite GREASE"
        );
    }

    /// Empty sig schemes fallback to approved.
    #[test]
    fn fips_sig_scheme_filter_never_returns_empty() {
        use super::intersect_sig_schemes_fips;
        use crate::SignatureScheme;

        let allowed = [SignatureScheme::ECDSA_NISTP256_SHA256];
        // Disjoint (ML-DSA-only profile) → fallback to allowed.
        let mldsa = [SignatureScheme::ML_DSA_65];
        assert_eq!(intersect_sig_schemes_fips(&mldsa, &allowed), allowed);
        // Overlap → real intersection.
        let mixed = [
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ];
        assert_eq!(
            intersect_sig_schemes_fips(&mixed, &allowed),
            [SignatureScheme::ECDSA_NISTP256_SHA256]
        );
    }

    /// Detect GREASE-only groups.
    #[test]
    fn fips_named_group_filter_detects_grease_only() {
        use super::named_groups_degenerate;
        use crate::msgs::enums::NamedGroup;

        assert!(!named_groups_degenerate(&[]));
        assert!(!named_groups_degenerate(&[NamedGroup::X25519]));
        assert!(named_groups_degenerate(&[NamedGroup::GREASE]));
        assert!(!named_groups_degenerate(&[
            NamedGroup::GREASE,
            NamedGroup::secp256r1
        ]));
    }
}
