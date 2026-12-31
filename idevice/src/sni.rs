//! Lockdown certificates identify a paired device by its public key. They do not
//! have a DNS name, may use X.509 v1–v3, and may be reissued with the same key.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock},
};

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerMisbehaved, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key},
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
        pem::PemObject,
    },
};

use crate::{IdeviceError, pairing_file::PairingFile};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtractedSpki {
    /// Full DER-encoded SubjectPublicKeyInfo TLV for exact public key comparison.
    spki_der: Vec<u8>,
    /// Inner DER value bytes of SubjectPublicKeyInfo.algorithm (without outer SEQUENCE tag/len).
    algorithm_id_value: Vec<u8>,
    /// Public key BIT STRING contents with the leading 0x00 unused-bits octet stripped.
    public_key_bytes: Vec<u8>,
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Parses a single strict DER TLV.
fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, ()> {
    if input.len() < 2 {
        return Err(());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(());
        }
        // DER requires minimal-length encoding (no leading zero byte, length >= 128).
        if input[2] == 0 {
            return Err(());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return Err(());
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(len).ok_or(())?;
    if input.len() < end {
        return Err(());
    }
    Ok(DerTlv {
        tag,
        full: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

/// Extracts SubjectPublicKeyInfo from a DER-encoded X.509 v1, v2, or v3 certificate.
///
/// Unlike `rustls::server::ParsedCertificate` (webpki), this accepts X.509 v1/v2
/// certificates commonly found in Apple pairing records while still strictly
/// validating DER framing and the certificate structure up to SPKI.
fn extract_spki(cert_der: &[u8]) -> Result<ExtractedSpki, ()> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return Err(());
    }

    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return Err(());
    }
    let sig_alg = read_der_tlv(tbs.rest)?;
    if sig_alg.tag != 0x30 {
        return Err(());
    }
    let sig_val = read_der_tlv(sig_alg.rest)?;
    if sig_val.tag != 0x03 || sig_val.value.is_empty() || !sig_val.rest.is_empty() {
        return Err(());
    }

    let mut cur = tbs.value;
    // Optional explicit [0] version (DEFAULT v1). Accept v1 (0), v2 (1), v3 (2).
    if cur.first() == Some(&0xa0) {
        let ver_wrapper = read_der_tlv(cur)?;
        let ver = read_der_tlv(ver_wrapper.value)?;
        if ver.tag != 0x02 || !ver.rest.is_empty() || ver.value.len() != 1 || ver.value[0] > 2 {
            return Err(());
        }
        cur = ver_wrapper.rest;
    }

    // serialNumber (INTEGER)
    let serial = read_der_tlv(cur)?;
    if serial.tag != 0x02 {
        return Err(());
    }
    cur = serial.rest;

    // signature (AlgorithmIdentifier SEQUENCE)
    let signature = read_der_tlv(cur)?;
    if signature.tag != 0x30 {
        return Err(());
    }
    cur = signature.rest;

    // issuer (Name SEQUENCE)
    let issuer = read_der_tlv(cur)?;
    if issuer.tag != 0x30 {
        return Err(());
    }
    cur = issuer.rest;

    // validity (Validity SEQUENCE)
    let validity = read_der_tlv(cur)?;
    if validity.tag != 0x30 {
        return Err(());
    }
    cur = validity.rest;

    // subject (Name SEQUENCE)
    let subject = read_der_tlv(cur)?;
    if subject.tag != 0x30 {
        return Err(());
    }
    cur = subject.rest;

    // subjectPublicKeyInfo (SEQUENCE)
    let spki = read_der_tlv(cur)?;
    if spki.tag != 0x30 {
        return Err(());
    }

    let alg = read_der_tlv(spki.value)?;
    if alg.tag != 0x30 {
        return Err(());
    }
    let key = read_der_tlv(alg.rest)?;
    if key.tag != 0x03 || !key.rest.is_empty() || key.value.len() < 2 || key.value[0] != 0x00 {
        return Err(());
    }

    Ok(ExtractedSpki {
        spki_der: spki.full.to_vec(),
        algorithm_id_value: alg.value.to_vec(),
        public_key_bytes: key.value[1..].to_vec(),
    })
}

#[derive(Debug)]
struct PairedDeviceVerifier {
    device_key: ExtractedSpki,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PairedDeviceVerifier {
    fn verify_cert_spki(&self, cert: &CertificateDer<'_>) -> Result<ExtractedSpki, Error> {
        let spki = extract_spki(cert.as_ref()).map_err(|_| {
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        if spki.spki_der != self.device_key.spki_der {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(spki)
    }
}

impl ServerCertVerifier for PairedDeviceVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_cert_spki(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let possible_algs = self
            .algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == dss.scheme)
            .map(|(_, algs)| *algs)
            .ok_or(Error::PeerMisbehaved(
                PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ))?;

        let spki = self.verify_cert_spki(cert)?;

        for alg in possible_algs {
            if alg.public_key_alg_id().as_ref() != spki.algorithm_id_value.as_slice() {
                continue;
            }
            if alg
                .verify_signature(&spki.public_key_bytes, message, dss.signature())
                .is_ok()
            {
                return Ok(HandshakeSignatureValid::assertion());
            }
        }

        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let spki = self.verify_cert_spki(cert)?;
        let spki_der = SubjectPublicKeyInfoDer::from(spki.spki_der.as_slice());
        verify_tls13_signature_with_raw_key(message, &spki_der, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Bounded per-device cache of `Arc<ClientConfig>`.
///
/// Keyed by `(device_certificate, host_certificate)` rather than including
/// `host_private_key` or using a global singleton: every lockdown connection
/// presents SNI `"Device"`, so sharing a single `ClientConfig` across different
/// devices would mix their rustls resumption session caches, while omitting
/// `host_private_key` keeps raw private key PEM bytes out of static process
/// memory completely (each host certificate embeds a unique public key, so
/// re-pairing rotates certificates and misses the cache naturally).
const MAX_CACHED_TLS_CONFIGS: usize = 16;

#[derive(Clone, PartialEq, Eq)]
struct TlsConfigKey {
    device_cert: Vec<u8>,
    host_cert: Vec<u8>,
}

impl TlsConfigKey {
    fn from_pairing(pairing: &PairingFile) -> Self {
        Self {
            device_cert: pairing.device_certificate.as_ref().to_vec(),
            host_cert: pairing.host_certificate.as_ref().to_vec(),
        }
    }

    fn matches(&self, pairing: &PairingFile) -> bool {
        self.device_cert.as_slice() == pairing.device_certificate.as_ref()
            && self.host_cert.as_slice() == pairing.host_certificate.as_ref()
    }
}

type TlsConfigCache = Mutex<VecDeque<(TlsConfigKey, Arc<ClientConfig>)>>;

fn tls_config_cache() -> &'static TlsConfigCache {
    static CACHE: OnceLock<TlsConfigCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_CACHED_TLS_CONFIGS)))
}

pub fn cached_client_config(pairing: &PairingFile) -> Result<Arc<ClientConfig>, IdeviceError> {
    let cache = tls_config_cache();
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|(k, _)| k.matches(pairing)) {
            let entry = guard.remove(pos).expect("index came from position()");
            let cfg = Arc::clone(&entry.1);
            guard.push_back(entry);
            return Ok(cfg);
        }
    }

    let built = Arc::new(create_client_config(pairing)?);
    let key = TlsConfigKey::from_pairing(pairing);
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
        let entry = guard.remove(pos).expect("index came from position()");
        let cfg = Arc::clone(&entry.1);
        guard.push_back(entry);
        return Ok(cfg);
    }
    if guard.len() >= MAX_CACHED_TLS_CONFIGS {
        guard.pop_front();
    }
    guard.push_back((key, Arc::clone(&built)));
    Ok(built)
}

pub fn create_client_config(pairing: &PairingFile) -> Result<ClientConfig, IdeviceError> {
    let device_key = extract_spki(pairing.device_certificate.as_ref())
        .map_err(|_| IdeviceError::DeviceIdentityVerification)?;
    let builder = ClientConfig::builder();
    let algorithms = builder.crypto_provider().signature_verification_algorithms;
    let private_key = PrivateKeyDer::from_pem_slice(&pairing.host_private_key)?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PairedDeviceVerifier {
            device_key,
            algorithms,
        }))
        .with_client_auth_cert(vec![pairing.host_certificate.clone()], private_key)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else if value.len() <= 0xff {
            out.push(0x81);
            out.push(value.len() as u8);
        } else {
            out.push(0x82);
            out.push((value.len() >> 8) as u8);
            out.push((value.len() & 0xff) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn synthetic_cert(version_tag: Option<u8>, spki: &[u8]) -> Vec<u8> {
        let mut tbs = Vec::new();
        if let Some(v) = version_tag {
            let ver = der_tlv(0x02, &[v]);
            tbs.extend_from_slice(&der_tlv(0xa0, &ver));
        }
        tbs.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial
        tbs.extend_from_slice(&der_tlv(0x30, &[0x06, 0x01, 0x01])); // sig alg
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // issuer
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // validity
        tbs.extend_from_slice(&der_tlv(0x30, &[])); // subject
        tbs.extend_from_slice(spki);

        let mut cert = Vec::new();
        cert.extend_from_slice(&der_tlv(0x30, &tbs));
        cert.extend_from_slice(&der_tlv(0x30, &[0x06, 0x01, 0x01]));
        cert.extend_from_slice(&der_tlv(0x03, &[0x00, 0xaa]));
        der_tlv(0x30, &cert)
    }

    #[test]
    fn extracts_spki_from_v1_v2_and_v3_certs() {
        let alg = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let key = der_tlv(0x03, &[0x00, 1, 2, 3, 4]);
        let mut spki_body = Vec::new();
        spki_body.extend_from_slice(&alg);
        spki_body.extend_from_slice(&key);
        let spki = der_tlv(0x30, &spki_body);

        for version in [None, Some(0), Some(1), Some(2)] {
            let cert = synthetic_cert(version, &spki);
            let parsed = extract_spki(&cert).expect("valid v1-v3 cert");
            assert_eq!(parsed.spki_der, spki);
            assert_eq!(parsed.algorithm_id_value, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
            assert_eq!(parsed.public_key_bytes, &[1, 2, 3, 4]);
        }

        assert!(extract_spki(&synthetic_cert(Some(3), &spki)).is_err());
        let mut with_trailing = synthetic_cert(None, &spki);
        with_trailing.push(0x00);
        assert!(extract_spki(&with_trailing).is_err());
        assert!(extract_spki(&[]).is_err());
    }

    #[test]
    fn cached_client_config_reuses_same_device_and_isolates_distinct_devices() {
        crate::ensure_default_crypto_provider();

        let make_pairing = |cn: &str| {
            let dev = rcgen::generate_simple_self_signed(vec![cn.to_string()]).unwrap();
            let host = rcgen::generate_simple_self_signed(vec!["host".to_string()]).unwrap();
            PairingFile {
                device_certificate: dev.cert.der().clone(),
                host_private_key: host.signing_key.serialize_pem().into_bytes(),
                host_certificate: host.cert.der().clone(),
                root_private_key: Vec::new(),
                root_certificate: host.cert.der().clone(),
                system_buid: "SYS".into(),
                host_id: "HOST".into(),
                escrow_bag: None,
                wifi_mac_address: Some("00:00:00:00:00:00".into()),
                udid: None,
            }
        };

        let dev_a = make_pairing("device-a");
        let dev_b = make_pairing("device-b");

        let cfg_a1 = cached_client_config(&dev_a).unwrap();
        let cfg_a2 = cached_client_config(&dev_a).unwrap();
        let cfg_b = cached_client_config(&dev_b).unwrap();

        assert!(
            Arc::ptr_eq(&cfg_a1, &cfg_a2),
            "same pairing credentials must hit the per-device TLS config cache"
        );
        assert!(
            !Arc::ptr_eq(&cfg_a1, &cfg_b),
            "distinct devices must never share a rustls ClientConfig"
        );

        // Rotating the host certificate (re-pairing the same device) must miss the cache.
        let rotated_host =
            rcgen::generate_simple_self_signed(vec!["host-rotated".to_string()]).unwrap();
        let dev_a_repaired = PairingFile {
            host_certificate: rotated_host.cert.der().clone(),
            host_private_key: rotated_host.signing_key.serialize_pem().into_bytes(),
            root_certificate: rotated_host.cert.der().clone(),
            ..dev_a.clone()
        };
        let cfg_a_repaired = cached_client_config(&dev_a_repaired).unwrap();
        assert!(
            !Arc::ptr_eq(&cfg_a1, &cfg_a_repaired),
            "re-paired host certificate for the same device must not reuse cached ClientConfig"
        );
    }
}
