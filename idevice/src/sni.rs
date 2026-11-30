//! Lockdown certificates identify a paired device by its public key. They do not
//! have a DNS name and may be reissued with the same key.
use std::sync::Arc;

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{
        CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
        pem::PemObject,
    },
    server::ParsedCertificate,
};

use crate::{IdeviceError, pairing_file::PairingFile};

#[derive(Debug)]
struct PairedDeviceVerifier {
    device_key: SubjectPublicKeyInfoDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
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
        if ParsedCertificate::try_from(end_entity)?.subject_public_key_info() != self.device_key {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn create_client_config(pairing: &PairingFile) -> Result<ClientConfig, IdeviceError> {
    let device_key = ParsedCertificate::try_from(&pairing.device_certificate)
        .map_err(|_| IdeviceError::DeviceIdentityVerification)?
        .subject_public_key_info();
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
