// Jackson Coxson
// Inspired by pymobiledevice3

use std::str::FromStr;

use rsa::{
    PrivateKey, PublicKey,
    pkcs1::DecodeRsaPublicKey,
    pkcs1v15::{Signature, SigningKey},
    pkcs8::{EncodePrivateKey, LineEnding, SubjectPublicKeyInfo},
};
use sha2_011::Sha256;
use x509_cert::{
    Certificate,
    builder::{Builder, CertificateBuilder, Result as BuilderResult, profile::BuilderProfile},
    certificate::TbsCertificate,
    der::{EncodePem, asn1::GeneralizedTime},
    ext::{
        Extension, ToExtension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    },
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
    time::{Time, Validity},
};

#[derive(Clone)]
pub struct CaReturn {
    pub host_cert: Vec<u8>,
    pub dev_cert: Vec<u8>,
    pub private_key: Vec<u8>,
}

impl std::fmt::Debug for CaReturn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaReturn")
            .field("host_cert_len", &self.host_cert.len())
            .field("dev_cert_len", &self.dev_cert.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Self-signed pairing certificate profile matching iOS `lockdownd` expectations
/// (preserving empty subject names for the host CA and `CN=Device` for the
/// device certificate, which `cabf::Root` rejects).
struct PairingCertProfile {
    subject: Name,
}

impl BuilderProfile for PairingCertProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> BuilderResult<Vec<Extension>> {
        let mut extensions = Vec::with_capacity(3);
        let subject = tbs.subject();
        extensions.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subject, &extensions)?);
        extensions.push(
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_extension(subject, &extensions)?,
        );
        extensions.push(
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
                .to_extension(subject, &extensions)?,
        );
        Ok(extensions)
    }
}

pub fn make_cert(
    signing_key: &PrivateKey,
    public_key: &PublicKey,
    common_name: Option<&str>,
) -> Result<Certificate, Box<dyn std::error::Error>> {
    // Create subject/issuer name
    let name = match common_name {
        Some(name) => Name::from_str(&format!("CN={name}"))?,
        None => Name::default(),
    };

    // Set validity (9 years). We avoid `Validity::from_now` because it
    // calls `std::time::SystemTime::now()`, which panics at runtime on
    // wasm32-unknown-unknown. `web-time` is a zero-cost alias on native
    // and uses `Date.now()` on wasm.
    let lifetime = std::time::Duration::from_secs(
        365 * 9 * 24 * 60 * 60, // idk like 9 years
    );
    let now_unix = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_err(|e| format!("system time before unix epoch: {e}"))?;
    let then_unix = now_unix + lifetime;
    let validity = Validity::new(
        Time::GeneralTime(GeneralizedTime::from_unix_duration(now_unix)?),
        Time::GeneralTime(GeneralizedTime::from_unix_duration(then_unix)?),
    );

    let signing_key = SigningKey::<Sha256>::new(signing_key.clone());
    let public_key = SubjectPublicKeyInfo::from_key(public_key)?;

    // Build certificate
    let cert = CertificateBuilder::new(
        PairingCertProfile { subject: name },
        SerialNumber::new(&[1])?,
        validity,
        public_key,
    )?;

    // Sign the certificate
    let tbs_cert = cert.build::<_, Signature>(&signing_key)?;

    Ok(tbs_cert)
}

// Equivalent to dump_cert
fn dump_cert(cert: &Certificate) -> Result<String, Box<dyn std::error::Error>> {
    let b = cert.to_pem(LineEnding::LF)?;
    Ok(b)
}

pub(crate) fn generate_certificates(
    device_public_key_pem: &[u8],
    private_key: Option<PrivateKey>,
) -> Result<CaReturn, Box<dyn std::error::Error>> {
    // Load device public key
    let device_public_key = PublicKey::from_pkcs1_pem(std::str::from_utf8(device_public_key_pem)?)?;

    // Generate or use provided private key
    let private_key = match private_key {
        Some(p) => p,
        None => {
            let mut rng = rand::rng();
            PrivateKey::new(&mut rng, 2048)?
        }
    };

    // Create CA cert
    let ca_public_key = PublicKey::from(&private_key);
    let ca_cert = make_cert(&private_key, &ca_public_key, None)?;

    // Create device cert
    let dev_cert = make_cert(&private_key, &device_public_key, Some("Device"))?;

    Ok(CaReturn {
        host_cert: dump_cert(&ca_cert)?.into_bytes(),
        dev_cert: dump_cert(&dev_cert)?.into_bytes(),
        private_key: private_key
            .to_pkcs8_pem(LineEnding::LF)?
            .as_bytes()
            .to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use x509_cert::der::DecodePem;

    #[test]
    fn generate_certificates_round_trips_and_redacts_debug() {
        let mut rng = rand::rng();
        let host_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let dev_pub_pem = PublicKey::from(&host_key)
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap();

        let ca = generate_certificates(dev_pub_pem.as_bytes(), Some(host_key)).unwrap();

        // Both certificates must decode cleanly as valid X.509 PEM.
        let host_cert = Certificate::from_pem(&ca.host_cert).unwrap();
        let dev_cert = Certificate::from_pem(&ca.dev_cert).unwrap();
        assert_eq!(host_cert.tbs_certificate().subject().to_string(), "");
        assert_eq!(
            dev_cert.tbs_certificate().subject().to_string(),
            "CN=Device"
        );
        assert!(
            std::str::from_utf8(&ca.private_key)
                .unwrap()
                .contains("BEGIN PRIVATE KEY")
        );

        // Debug output must NEVER leak private key material.
        let dbg = format!("{ca:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    }
}
