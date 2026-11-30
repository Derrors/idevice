#![cfg(feature = "ring")]
//! Exercise the same paired TLS session used for lockdown and its service sockets.
use std::sync::Arc;

use idevice::network_session::NetworkSession;
use idevice::{Idevice, IdeviceError, pairing_file::PairingFile};
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    ServerConfig, SupportedProtocolVersion,
    crypto::ring,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    version::{TLS12, TLS13},
};
use tokio_rustls::TlsAcceptor;

fn cert(key: &KeyPair, serial: u64) -> CertificateDer<'static> {
    let mut params = CertificateParams::default();
    params.serial_number = Some(serial.into());
    params.self_signed(key).unwrap().der().clone()
}

fn pairing(device_certificate: CertificateDer<'static>) -> PairingFile {
    let host_key = KeyPair::generate().unwrap();
    let host_cert = cert(&host_key, 1);
    PairingFile {
        device_certificate,
        host_private_key: host_key.serialize_pem().into_bytes(),
        host_certificate: host_cert.clone(),
        root_private_key: vec![],
        root_certificate: host_cert,
        system_buid: "test".into(),
        host_id: "test".into(),
        escrow_bag: None,
        wifi_mac_address: String::new(),
        udid: None,
    }
}

fn acceptor(
    version: &'static SupportedProtocolVersion,
    presented: CertificateDer<'static>,
    signing_key: &KeyPair,
) -> TlsAcceptor {
    let provider = Arc::new(ring::default_provider());
    let key = provider
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into())
        .unwrap();
    // A resolver lets the negative test exercise an inconsistent leaf and signing key.
    let resolver = SingleCertAndKey::from(CertifiedKey::new(vec![presented], key));
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    TlsAcceptor::from(Arc::new(config))
}

async fn handshake(
    version: &'static SupportedProtocolVersion,
    record: &PairingFile,
    presented: CertificateDer<'static>,
    signing_key: &KeyPair,
) -> Result<(), IdeviceError> {
    let acceptor = acceptor(version, presented, signing_key);
    let (client, server) = tokio::io::duplex(16384);
    let mut socket = Idevice::new(Box::new(client), "test");
    let failed = NetworkSession::default();
    socket.require_network_tls(failed.clone());
    let (client_result, server_result) =
        tokio::join!(socket.start_session(record, false), acceptor.accept(server));
    if client_result.is_ok() {
        server_result.unwrap();
    }
    assert_eq!(
        failed.identity_failed(),
        matches!(client_result, Err(IdeviceError::DeviceIdentityVerification))
    );
    client_result
}

#[tokio::test]
async fn tls12_and_tls13_verify_the_pairing_key_and_proof_of_possession() {
    let device = KeyPair::generate().unwrap();
    let other = KeyPair::generate().unwrap();
    let record = pairing(cert(&device, 1));
    for version in [&TLS12, &TLS13] {
        // A reissued certificate with no DNS SAN has the same pairing identity.
        handshake(version, &record, cert(&device, 2), &device)
            .await
            .unwrap();
        let wrong_key = handshake(version, &record, cert(&other, 2), &other).await;
        assert!(
            matches!(wrong_key, Err(IdeviceError::DeviceIdentityVerification)),
            "{wrong_key:?}"
        );
        let wrong_signature = handshake(version, &record, cert(&device, 2), &other).await;
        assert!(
            matches!(
                wrong_signature,
                Err(IdeviceError::DeviceIdentityVerification)
            ),
            "{wrong_signature:?}"
        );
    }
}
