//! Exercise paired TLS verification, network TLS guards, and session lifecycle
//! across rustls providers (`aws-lc`, `ring`, `rustcrypto`) and the `openssl` backend.

#[allow(unused_imports)]
use idevice::{
    Idevice, IdeviceError, IdeviceService, lockdown::LockdownClient,
    network_session::NetworkSession,
};

#[cfg(feature = "rustls")]
mod rustls_tests {
    use std::sync::Arc;

    use idevice::{
        Idevice, IdeviceError, lockdown::LockdownClient, network_session::NetworkSession,
        pairing_file::PairingFile,
    };
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
    use rustls::{
        ServerConfig, SupportedProtocolVersion,
        crypto::CryptoProvider,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
        sign::{CertifiedKey, SingleCertAndKey},
        version::{TLS12, TLS13},
    };
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsAcceptor;

    fn server_provider() -> Arc<CryptoProvider> {
        #[cfg(feature = "aws-lc")]
        {
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())
        }
        #[cfg(all(not(feature = "aws-lc"), feature = "ring"))]
        {
            Arc::new(rustls::crypto::ring::default_provider())
        }
        #[cfg(all(not(feature = "aws-lc"), not(feature = "ring"), feature = "rustcrypto"))]
        {
            Arc::new(rustls_rustcrypto::provider())
        }
    }

    fn cert(key: &KeyPair, serial: u64) -> CertificateDer<'static> {
        let mut params = CertificateParams::default();
        params.serial_number = Some(serial.into());
        params.self_signed(key).unwrap().der().clone()
    }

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

    fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = input[0];
        let len_byte = input[1];
        let (header, len) = if len_byte < 0x80 {
            (2usize, usize::from(len_byte))
        } else {
            let n = usize::from(len_byte & 0x7f);
            let mut len = 0usize;
            for &b in &input[2..2 + n] {
                len = (len << 8) | usize::from(b);
            }
            (2 + n, len)
        };
        (tag, &input[header..header + len], &input[header + len..])
    }

    /// Converts a self-signed X.509 v3 DER certificate into X.509 v1 DER by
    /// removing the explicit `[0] v3` version tag from `tbsCertificate`.
    fn downgrade_to_v1_cert(v3: &CertificateDer<'_>) -> CertificateDer<'static> {
        let (cert_tag, cert_val, cert_rest) = read_der_tlv(v3.as_ref());
        assert_eq!(cert_tag, 0x30);
        assert!(cert_rest.is_empty());

        let (tbs_tag, tbs_val, after_tbs) = read_der_tlv(cert_val);
        assert_eq!(tbs_tag, 0x30);
        assert_eq!(tbs_val[0], 0xa0, "expected explicit [0] version in v3 cert");
        let (_, _, tbs_without_version) = read_der_tlv(tbs_val);

        let mut new_cert_val = der_tlv(0x30, tbs_without_version);
        new_cert_val.extend_from_slice(after_tbs);
        CertificateDer::from(der_tlv(0x30, &new_cert_val))
    }

    fn pairing(device_certificate: CertificateDer<'static>) -> PairingFile {
        let host_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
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
        let provider = server_provider();
        let key = provider
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into())
            .unwrap();
        // A resolver lets negative tests present an inconsistent leaf cert and signing key.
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
        let session = NetworkSession::default();
        socket.require_network_tls(session.clone());
        let (client_result, server_result) =
            tokio::join!(socket.start_session(record, false), acceptor.accept(server));
        if client_result.is_ok() {
            server_result.unwrap();
        }
        assert_eq!(
            session.identity_failed(),
            matches!(client_result, Err(IdeviceError::DeviceIdentityVerification))
        );
        client_result
    }

    #[tokio::test]
    async fn tls12_and_tls13_verify_the_pairing_key_and_proof_of_possession() {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other_same_alg = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other_diff_alg = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let record = pairing(cert(&device, 1));

        for version in [&TLS12, &TLS13] {
            // A reissued certificate with no DNS SAN has the same pairing identity.
            handshake(version, &record, cert(&device, 2), &device)
                .await
                .unwrap();

            // Different leaf key must fail identity verification and revoke session.
            let wrong_key =
                handshake(version, &record, cert(&other_same_alg, 2), &other_same_alg).await;
            assert!(
                matches!(wrong_key, Err(IdeviceError::DeviceIdentityVerification)),
                "{wrong_key:?}"
            );

            // Replayed leaf cert signed by another key of the same algorithm.
            let wrong_sig = handshake(version, &record, cert(&device, 2), &other_same_alg).await;
            assert!(
                matches!(wrong_sig, Err(IdeviceError::DeviceIdentityVerification)),
                "{wrong_sig:?}"
            );

            // Replayed P-256 cert signed by a P-384 key (mismatched signature algorithm).
            let mismatched_alg =
                handshake(version, &record, cert(&device, 2), &other_diff_alg).await;
            assert!(
                matches!(
                    mismatched_alg,
                    Err(IdeviceError::DeviceIdentityVerification)
                ),
                "{mismatched_alg:?}"
            );

            // Malformed certificate DER presented by peer.
            let malformed = handshake(
                version,
                &record,
                CertificateDer::from(vec![0x30, 0x03, 0x01, 0x02, 0x03]),
                &device,
            )
            .await;
            assert!(
                matches!(malformed, Err(IdeviceError::DeviceIdentityVerification)),
                "{malformed:?}"
            );
        }
    }

    #[tokio::test]
    async fn tls12_and_tls13_accept_x509_v1_device_certificates() {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let v1_pairing_cert = downgrade_to_v1_cert(&cert(&device, 1));
        let v1_server_cert = downgrade_to_v1_cert(&cert(&device, 2));
        let record = pairing(v1_pairing_cert);

        for version in [&TLS12, &TLS13] {
            handshake(version, &record, v1_server_cert.clone(), &device)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn start_session_without_socket_returns_error_instead_of_panicking() {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let record = pairing(cert(&device, 1));
        let (client, server) = tokio::io::duplex(1024);
        drop(server);
        let mut idevice = Idevice::new(Box::new(client), "test");
        // First start_session fails on closed peer and consumes self.socket.
        let err = idevice.start_session(&record, false).await;
        assert!(err.is_err());

        // Second start_session must return NoEstablishedConnection rather than panic.
        let second = idevice.start_session(&record, false).await;
        assert!(
            matches!(second, Err(IdeviceError::NoEstablishedConnection)),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn lockdown_start_session_handles_device_locked_and_send_errors_cleanly() {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let record = pairing(cert(&device, 1));

        // 1. DeviceLocked response closes the pre-TLS socket without storing
        //    session_id and without setting identity_failed.
        let (client, mut server) = tokio::io::duplex(4096);
        let mut idevice = Idevice::new(Box::new(client), "test");
        let session = NetworkSession::default();
        idevice.require_network_tls(session.clone());
        let mut lockdown = LockdownClient::new(idevice);

        let server_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut len_buf = [0u8; 4];
            server.read_exact(&mut len_buf).await.unwrap();
            let req_len = u32::from_be_bytes(len_buf) as usize;
            let mut req = vec![0u8; req_len];
            server.read_exact(&mut req).await.unwrap();

            let mut resp = plist::Dictionary::new();
            resp.insert("Error".into(), plist::Value::String("DeviceLocked".into()));
            let mut xml = Vec::new();
            plist::Value::Dictionary(resp)
                .to_writer_xml(&mut xml)
                .unwrap();
            server
                .write_all(&(xml.len() as u32).to_be_bytes())
                .await
                .unwrap();
            server.write_all(&xml).await.unwrap();
            server.flush().await.unwrap();
        });

        let err = lockdown.start_session(&record).await;
        server_task.await.unwrap();
        assert!(matches!(err, Err(IdeviceError::DeviceLocked)), "{err:?}");
        assert!(lockdown.session_id.is_none());
        assert!(!session.identity_failed());
        // Pre-TLS socket was closed/taken, so retrying start_session returns NoEstablishedConnection.
        assert!(matches!(
            lockdown.start_session(&record).await,
            Err(IdeviceError::NoEstablishedConnection)
        ));

        // 2. Immediate peer close during StartSession send_plist cleans up socket.
        let (client, server) = tokio::io::duplex(4096);
        drop(server);
        let mut idevice = Idevice::new(Box::new(client), "test");
        let session2 = NetworkSession::default();
        idevice.require_network_tls(session2.clone());
        let mut lockdown = LockdownClient::new(idevice);

        let err = lockdown.start_session(&record).await;
        assert!(matches!(err, Err(IdeviceError::Socket(_))), "{err:?}");
        assert!(matches!(
            lockdown.start_session(&record).await,
            Err(IdeviceError::NoEstablishedConnection)
        ));
    }

    #[cfg(feature = "tcp")]
    #[tokio::test]
    async fn authenticated_session_is_not_frozen_by_transient_tls_error() {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let record = pairing(cert(&device, 1));
        let session = NetworkSession::default();

        // First connection authenticates the NetworkSession.
        let acceptor = acceptor(&TLS13, cert(&device, 2), &device);
        let (client, server) = tokio::io::duplex(16384);
        let mut first = Idevice::new(Box::new(client), "first");
        first.require_network_tls(session.clone());
        let (c_res, s_res) =
            tokio::join!(first.start_session(&record, false), acceptor.accept(server));
        c_res.unwrap();
        s_res.unwrap();

        // Second connection suffers a transient EOF mid-TLS-handshake.
        let (client2, server2) = tokio::io::duplex(1024);
        drop(server2);
        let mut second = Idevice::new(Box::new(client2), "second");
        second.require_network_tls(session.clone());
        let err = second.start_session(&record, false).await;
        assert!(matches!(err, Err(IdeviceError::Socket(_))), "{err:?}");
        assert!(!session.identity_failed());

        // Subsequent TcpProvider dials sharing this session must NOT fail with WouldBlock.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let provider = idevice::provider::TcpProvider {
            addr: addr.ip(),
            scope_id: None,
            pairing_file: record,
            network_session: session,
            label: "test".into(),
        };
        let dial = idevice::provider::IdeviceProvider::connect(&provider, addr.port()).await;
        assert!(
            dial.is_ok(),
            "active session was unexpectedly frozen: {dial:?}"
        );
    }
}

#[cfg(all(feature = "openssl", not(feature = "rustls")))]
mod openssl_tests {
    use idevice::{
        Idevice, IdeviceError, network_session::NetworkSession, pairing_file::PairingFile,
    };
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        rsa::Rsa,
        ssl::{SslAcceptor, SslMethod, SslVersion},
        x509::{X509, X509NameBuilder},
    };
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_openssl::SslStream;

    fn rsa_key(bits: u32) -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap()
    }

    fn ec_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn make_cert(key: &PKey<Private>, serial: u32, x509_version: i32) -> X509 {
        let mut builder = X509::builder().unwrap();
        builder.set_version(x509_version).unwrap();
        let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Device").unwrap();
        let name = name.build();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(key).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();
        builder.sign(key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    fn pairing(device_certificate: X509) -> PairingFile {
        let host_key = ec_key();
        let host_cert = make_cert(&host_key, 1, 2);
        let root_key = ec_key();
        let root_cert = make_cert(&root_key, 1, 2);
        PairingFile {
            device_certificate,
            host_private_key: host_key,
            host_certificate: host_cert,
            root_private_key: root_key,
            root_certificate: root_cert,
            system_buid: "test".into(),
            host_id: "test".into(),
            escrow_bag: None,
            wifi_mac_address: String::new(),
            udid: None,
        }
    }

    /// Rewrites the plaintext TLS 1.2 Certificate handshake message (type 0x0b)
    /// inside a Handshake record (content type 0x16), simulating an active MITM
    /// that replays a pinned certificate while signing with a different key.
    fn rewrite_tls12_cert_record(payload: &[u8], replacement_der: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(payload.len() + replacement_der.len());
        let mut offset = 0usize;
        let mut replaced = false;
        while offset + 4 <= payload.len() {
            let msg_type = payload[offset];
            let msg_len = ((payload[offset + 1] as usize) << 16)
                | ((payload[offset + 2] as usize) << 8)
                | (payload[offset + 3] as usize);
            let msg_end = offset + 4 + msg_len;
            if msg_end > payload.len() {
                return None;
            }
            if msg_type == 0x0b {
                let cert_len = replacement_der.len();
                let list_len = cert_len + 3;
                let body_len = list_len + 3;
                out.push(0x0b);
                out.extend_from_slice(&[
                    ((body_len >> 16) & 0xff) as u8,
                    ((body_len >> 8) & 0xff) as u8,
                    (body_len & 0xff) as u8,
                ]);
                out.extend_from_slice(&[
                    ((list_len >> 16) & 0xff) as u8,
                    ((list_len >> 8) & 0xff) as u8,
                    (list_len & 0xff) as u8,
                ]);
                out.extend_from_slice(&[
                    ((cert_len >> 16) & 0xff) as u8,
                    ((cert_len >> 8) & 0xff) as u8,
                    (cert_len & 0xff) as u8,
                ]);
                out.extend_from_slice(replacement_der);
                replaced = true;
            } else {
                out.extend_from_slice(&payload[offset..msg_end]);
            }
            offset = msg_end;
        }
        replaced.then_some(out)
    }

    async fn handshake(
        version: SslVersion,
        record: &PairingFile,
        server_cert: &X509,
        signing_key: &PKey<Private>,
        cipher_list: Option<&str>,
        mitm_cert_der: Option<Vec<u8>>,
    ) -> Result<(), IdeviceError> {
        let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor_builder
            .set_min_proto_version(Some(version))
            .unwrap();
        acceptor_builder
            .set_max_proto_version(Some(version))
            .unwrap();
        if let Some(ciphers) = cipher_list {
            acceptor_builder.set_cipher_list(ciphers).unwrap();
        }
        acceptor_builder.set_certificate(server_cert).unwrap();
        acceptor_builder.set_private_key(signing_key).unwrap();
        let acceptor = acceptor_builder.build();

        let (client_end, server_io) = if let Some(replacement_der) = mitm_cert_der {
            let (client_io, mitm_client) = tokio::io::duplex(16384);
            let (mitm_server, server_io) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                let (mut c_r, mut c_w) = tokio::io::split(mitm_client);
                let (mut s_r, mut s_w) = tokio::io::split(mitm_server);
                let c_to_s = async move {
                    let _ = tokio::io::copy(&mut c_r, &mut s_w).await;
                    let _ = s_w.shutdown().await;
                };
                let s_to_c = async move {
                    let mut hdr = [0u8; 5];
                    let mut done_replace = false;
                    while s_r.read_exact(&mut hdr).await.is_ok() {
                        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        let mut body = vec![0u8; rec_len];
                        if s_r.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        if !done_replace && hdr[0] == 0x16 {
                            if let Some(rewritten) =
                                rewrite_tls12_cert_record(&body, &replacement_der)
                            {
                                done_replace = true;
                                let len = rewritten.len() as u16;
                                let mut out_hdr = hdr;
                                out_hdr[3..5].copy_from_slice(&len.to_be_bytes());
                                if c_w.write_all(&out_hdr).await.is_err()
                                    || c_w.write_all(&rewritten).await.is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        }
                        if c_w.write_all(&hdr).await.is_err() || c_w.write_all(&body).await.is_err()
                        {
                            break;
                        }
                    }
                    let _ = c_w.shutdown().await;
                };
                tokio::join!(c_to_s, s_to_c);
            });
            (client_io, server_io)
        } else {
            tokio::io::duplex(16384)
        };

        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let mut server_stream = SslStream::new(ssl, server_io).unwrap();

        let mut idevice = Idevice::new(Box::new(client_end), "test");
        let session = NetworkSession::default();
        idevice.require_network_tls(session.clone());

        let (client_result, server_result) = tokio::join!(
            idevice.start_session(record, false),
            Pin::new(&mut server_stream).accept()
        );
        if client_result.is_ok() {
            server_result.unwrap();
        }
        assert_eq!(
            session.identity_failed(),
            matches!(client_result, Err(IdeviceError::DeviceIdentityVerification)),
            "client_result={client_result:?}"
        );
        client_result
    }

    #[tokio::test]
    async fn openssl_verifies_pairing_key_v1_certs_and_mismatched_signatures() {
        let device_rsa = rsa_key(2048);
        let other_rsa_2048 = rsa_key(2048);
        let other_rsa_4096 = rsa_key(4096);
        let other_ec = ec_key();

        let device_v3 = make_cert(&device_rsa, 1, 2);
        let device_v3_reissued = make_cert(&device_rsa, 2, 2);
        let device_v1 = make_cert(&device_rsa, 1, 0);
        let device_v1_reissued = make_cert(&device_rsa, 3, 0);
        let other_rsa_2048_cert = make_cert(&other_rsa_2048, 2, 2);
        let other_rsa_4096_cert = make_cert(&other_rsa_4096, 2, 2);
        let other_ec_cert = make_cert(&other_ec, 2, 2);

        let record_v3 = pairing(device_v3);
        let record_v1 = pairing(device_v1);

        for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
            // Reissued v3 cert with same key succeeds.
            handshake(
                version,
                &record_v3,
                &device_v3_reissued,
                &device_rsa,
                None,
                None,
            )
            .await
            .unwrap();

            // X.509 v1 cert in both pairing file and server succeeds.
            handshake(
                version,
                &record_v1,
                &device_v1_reissued,
                &device_rsa,
                None,
                None,
            )
            .await
            .unwrap();

            // Wrong leaf key -> DeviceIdentityVerification.
            let wrong_key = handshake(
                version,
                &record_v3,
                &other_rsa_2048_cert,
                &other_rsa_2048,
                None,
                None,
            )
            .await;
            assert!(
                matches!(wrong_key, Err(IdeviceError::DeviceIdentityVerification)),
                "{wrong_key:?}"
            );
        }

        let pinned_der = device_v3_reissued.to_der().unwrap();

        // MITM replays pinned RSA-2048 cert while signing TLS 1.2 ServerKeyExchange with
        // another RSA-2048 key -> bad signature -> DeviceIdentityVerification.
        let wrong_sig = handshake(
            SslVersion::TLS1_2,
            &record_v3,
            &other_rsa_2048_cert,
            &other_rsa_2048,
            None,
            Some(pinned_der.clone()),
        )
        .await;
        assert!(
            matches!(wrong_sig, Err(IdeviceError::DeviceIdentityVerification)),
            "{wrong_sig:?}"
        );

        // MITM replays pinned RSA-2048 cert while signing with RSA-4096 key ->
        // wrong signature length/size -> DeviceIdentityVerification.
        let wrong_len = handshake(
            SslVersion::TLS1_2,
            &record_v3,
            &other_rsa_4096_cert,
            &other_rsa_4096,
            None,
            Some(pinned_der.clone()),
        )
        .await;
        assert!(
            matches!(wrong_len, Err(IdeviceError::DeviceIdentityVerification)),
            "{wrong_len:?}"
        );

        // MITM replays pinned RSA-2048 cert while signing with ECDSA key ->
        // wrong signature type -> DeviceIdentityVerification.
        let wrong_type = handshake(
            SslVersion::TLS1_2,
            &record_v3,
            &other_ec_cert,
            &other_ec,
            None,
            Some(pinned_der),
        )
        .await;
        assert!(
            matches!(wrong_type, Err(IdeviceError::DeviceIdentityVerification)),
            "{wrong_type:?}"
        );

        // MITM injects malformed certificate DER -> ASN.1/X.509 error -> DeviceIdentityVerification.
        let malformed = handshake(
            SslVersion::TLS1_2,
            &record_v3,
            &device_v3_reissued,
            &device_rsa,
            None,
            Some(vec![0x30, 0x03, 0x01, 0x02, 0x03]),
        )
        .await;
        assert!(
            matches!(malformed, Err(IdeviceError::DeviceIdentityVerification)),
            "{malformed:?}"
        );

        // Static TLS_RSA_* cipher suite on TLS 1.2 must be rejected (no shared cipher).
        let static_rsa = handshake(
            SslVersion::TLS1_2,
            &record_v3,
            &device_v3_reissued,
            &device_rsa,
            Some("AES128-SHA"),
            None,
        )
        .await;
        assert!(static_rsa.is_err(), "static RSA cipher must be refused");
    }
}

#[tokio::test]
async fn send_raw_empty_slice_succeeds_without_underflow() {
    let (client, _server) = tokio::io::duplex(64);
    let mut idevice = Idevice::new(Box::new(client), "test");
    idevice.send_raw(&[]).await.unwrap();
}

#[tokio::test]
async fn awaiting_network_tls_blocks_direct_socket_access_across_services() {
    let (client, _server) = tokio::io::duplex(64);
    let mut idevice = Idevice::new(Box::new(client), "test");
    idevice.require_network_tls(NetworkSession::default());

    let mut lockdown = LockdownClient::new(idevice);
    assert!(lockdown.get_socket().is_none());

    #[cfg(feature = "core_device_proxy")]
    {
        let (client, _server) = tokio::io::duplex(64);
        let mut idevice = Idevice::new(Box::new(client), "test");
        idevice.require_network_tls(NetworkSession::default());
        let err = idevice::core_device_proxy::CoreDeviceProxy::new(idevice).await;
        assert!(
            matches!(err, Err(IdeviceError::UnencryptedNetworkService)),
            "{err:?}"
        );
    }

    #[cfg(feature = "screenshotr")]
    {
        let (client, _server) = tokio::io::duplex(64);
        let mut idevice = Idevice::new(Box::new(client), "test");
        idevice.require_network_tls(NetworkSession::default());
        let mut svc = idevice::screenshotr::ScreenshotService::new(idevice);
        assert!(svc.get_socket().is_none());
        let err = svc.receive_dl_message().await;
        assert!(
            matches!(err, Err(IdeviceError::UnencryptedNetworkService)),
            "{err:?}"
        );
    }
}

#[cfg(all(feature = "wda", feature = "usbmuxd"))]
#[tokio::test]
async fn wda_bridge_rejects_network_usbmuxd_provider_immediately() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    let provider = Arc::new(idevice::provider::UsbmuxdProvider {
        addr: idevice::usbmuxd::UsbmuxdAddr::UnixSocket("/nonexistent".into()),
        tag: 1,
        udid: "test-udid".into(),
        device_id: 1,
        connection_type: idevice::usbmuxd::Connection::Network(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
        )),
        network_session: NetworkSession::default(),
        label: "test".into(),
    });

    let err = idevice::wda_bridge::WdaBridge::start(provider).await;
    assert!(
        matches!(err, Err(IdeviceError::UnencryptedNetworkService)),
        "{err:?}"
    );
}
