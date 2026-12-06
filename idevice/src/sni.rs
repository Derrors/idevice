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
/// Keyed by a domain-separated SHA-256 fingerprint of
/// `(device_certificate, host_certificate, host_private_key)` rather than raw
/// credential bytes or a global singleton: every lockdown connection presents
/// SNI `"Device"`, so sharing a single `ClientConfig` across different devices
/// would mix their rustls resumption session caches, while hashing prevents
/// raw host private key PEM bytes from lingering in static process memory.
const MAX_CACHED_TLS_CONFIGS: usize = 16;

/// Minimal FIPS 180-4 SHA-256 hasher with zero external crate dependencies
/// (so `sni.rs` works under any `rustls` crypto backend without pulling in
/// optional hashing features) that volatile-zeroizes its state and block buffer
/// on drop so fragments of `host_private_key` do not remain on the stack.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (dst, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
            *dst = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&wi, &ki) in w.iter().zip(Self::K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);

        zeroize_u32_slice(&mut w);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            Self::compress(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn update_len_prefixed(&mut self, field: &[u8]) {
        self.update(&(field.len() as u64).to_le_bytes());
        self.update(field);
    }

    fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_u32_slice(&mut self.state);
        zeroize_u8_slice(&mut self.buf);
        self.buf_len = 0;
        self.total_bits = 0;
    }
}

fn zeroize_u8_slice(slice: &mut [u8]) {
    for b in slice {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn zeroize_u32_slice(slice: &mut [u32]) {
    for w in slice {
        // SAFETY: `w` is a valid, aligned mutable reference to a `u32`.
        unsafe { std::ptr::write_volatile(w, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, Copy)]
struct TlsConfigKey([u8; 32]);

impl PartialEq for TlsConfigKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (&a, &b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for TlsConfigKey {}

impl TlsConfigKey {
    fn from_pairing(pairing: &PairingFile) -> Self {
        Self::from_parts(
            pairing.device_certificate.as_ref(),
            pairing.host_certificate.as_ref(),
            &pairing.host_private_key,
        )
    }

    fn from_parts(device_cert: &[u8], host_cert: &[u8], host_key: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"idevice-tls-config-key-v1\0");
        h.update_len_prefixed(device_cert);
        h.update_len_prefixed(host_cert);
        h.update_len_prefixed(host_key);
        Self(h.finalize())
    }
}

type TlsConfigCache = Mutex<VecDeque<(TlsConfigKey, Arc<ClientConfig>)>>;

fn tls_config_cache() -> &'static TlsConfigCache {
    static CACHE: OnceLock<TlsConfigCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_CACHED_TLS_CONFIGS)))
}

pub fn cached_client_config(pairing: &PairingFile) -> Result<Arc<ClientConfig>, IdeviceError> {
    let key = TlsConfigKey::from_pairing(pairing);
    let cache = tls_config_cache();
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
            let entry = guard.remove(pos).expect("index came from position()");
            let cfg = Arc::clone(&entry.1);
            guard.push_back(entry);
            return Ok(cfg);
        }
    }

    let built = Arc::new(create_client_config(pairing)?);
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
                wifi_mac_address: "00:00:00:00:00:00".into(),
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
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        let hex =
            |bytes: [u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let hash = |msg: &[u8]| {
            let mut h = Sha256::new();
            h.update(msg);
            hex(h.finalize())
        };
        assert_eq!(
            hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56 bytes exercises the padding-spans-two-blocks path (`buf_len > 56` after 0x80).
        assert_eq!(
            hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Multi-block streaming update matches single-shot update.
        let long = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let mut streamed = Sha256::new();
        for chunk in long.chunks(7) {
            streamed.update(chunk);
        }
        assert_eq!(
            hex(streamed.finalize()),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn tls_config_key_isolates_fields_and_distinguishes_host_key_rotation() {
        // Length-prefixing prevents concatenation collisions across field boundaries.
        let k1 = TlsConfigKey::from_parts(b"ab", b"c", b"key");
        let k2 = TlsConfigKey::from_parts(b"a", b"bc", b"key");
        assert!(
            k1 != k2,
            "length-prefixed fields must not collide across boundaries"
        );

        // Changing even one byte of the host private key changes the digest.
        let k3 = TlsConfigKey::from_parts(b"ab", b"c", b"kez");
        assert!(
            k1 != k3,
            "host private key change must produce a distinct cache key"
        );
        assert!(k1 == TlsConfigKey::from_parts(b"ab", b"c", b"key"));

        // Rotating the host keypair for the same device must miss the cache.
        crate::ensure_default_crypto_provider();
        let dev = rcgen::generate_simple_self_signed(vec!["rot-dev".to_string()]).unwrap();
        let host1 = rcgen::generate_simple_self_signed(vec!["host-1".to_string()]).unwrap();
        let host2 = rcgen::generate_simple_self_signed(vec!["host-2".to_string()]).unwrap();
        let mk = |host: &rcgen::CertifiedKey<rcgen::KeyPair>| PairingFile {
            device_certificate: dev.cert.der().clone(),
            host_private_key: host.signing_key.serialize_pem().into_bytes(),
            host_certificate: host.cert.der().clone(),
            root_private_key: Vec::new(),
            root_certificate: host.cert.der().clone(),
            system_buid: "SYS".into(),
            host_id: "HOST".into(),
            escrow_bag: None,
            wifi_mac_address: "00:00:00:00:00:00".into(),
            udid: None,
        };
        let cfg1 = cached_client_config(&mk(&host1)).unwrap();
        let cfg2 = cached_client_config(&mk(&host2)).unwrap();
        assert!(
            !Arc::ptr_eq(&cfg1, &cfg2),
            "rotated host credentials for the same device must not reuse cached ClientConfig"
        );
    }
}
