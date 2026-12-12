// Jackson Coxson

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use plist::Dictionary;
use plist_macro::plist_to_xml_bytes;
use serde::de::Error;
use tracing::{debug, warn};

use crate::IdeviceError;

#[derive(Clone)]
pub struct RpPairingFile {
    pub e_private_key: SigningKey,
    pub e_public_key: VerifyingKey,
    pub identifier: String,
    pub alt_irk: Option<Vec<u8>>,
    /// Peer device's long-term Ed25519 verifying key captured during Pair-Setup (M5/M6).
    /// Required for mutual authentication during Pair-Verify M2.
    pub peer_public_key: Option<VerifyingKey>,
    /// Peer device's pairing identifier captured during Pair-Setup (M5/M6).
    /// Must match the identifier inside the decrypted Pair-Verify M2 envelope.
    pub peer_identifier: Option<String>,
}

impl RpPairingFile {
    /// Returns the Ed25519 public key bytes (32 bytes).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.e_public_key.to_bytes().to_vec()
    }

    /// Returns the Ed25519 private key bytes (32 bytes).
    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.e_private_key.to_bytes().to_vec()
    }

    /// Returns the identifier string.
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the `alt_irk` bytes (16 bytes).
    pub fn alt_irk(&self) -> Option<&[u8]> {
        self.alt_irk.as_deref()
    }

    /// Returns the pinned peer device Ed25519 public key bytes (32 bytes), if paired.
    pub fn peer_public_key_bytes(&self) -> Option<Vec<u8>> {
        self.peer_public_key.map(|k| k.to_bytes().to_vec())
    }

    /// Returns the pinned peer device pairing identifier, if paired.
    pub fn peer_identifier(&self) -> Option<&str> {
        self.peer_identifier.as_deref()
    }

    pub fn generate(sending_host: &str) -> Self {
        // Ed25519 private key (persistent signing key)
        let ed25519_private_key = SigningKey::generate(&mut rand::rng());
        let ed25519_public_key = VerifyingKey::from(&ed25519_private_key);

        let identifier =
            uuid::Uuid::new_v3(&uuid::Uuid::NAMESPACE_DNS, sending_host.as_bytes()).to_string();

        Self {
            e_private_key: ed25519_private_key,
            e_public_key: ed25519_public_key,
            identifier,
            alt_irk: None,
            peer_public_key: None,
            peer_identifier: None,
        }
    }

    pub(crate) fn recreate_signing_keys(&mut self) {
        let ed25519_private_key = SigningKey::generate(&mut rand::rng());
        let ed25519_public_key = VerifyingKey::from(&ed25519_private_key);
        self.e_public_key = ed25519_public_key;
        self.e_private_key = ed25519_private_key;
        self.alt_irk = None;
        self.peer_public_key = None;
        self.peer_identifier = None;
    }

    /// Serialize to XML plist bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "public_key".into(),
            plist::Value::Data(self.e_public_key.to_bytes().to_vec()),
        );
        dict.insert(
            "private_key".into(),
            plist::Value::Data(self.e_private_key.to_bytes().to_vec()),
        );
        dict.insert(
            "identifier".into(),
            plist::Value::String(self.identifier.clone()),
        );
        if let Some(irk) = &self.alt_irk {
            dict.insert("alt_irk".into(), plist::Value::Data(irk.clone()));
        }
        if let Some(peer_pk) = &self.peer_public_key {
            dict.insert(
                "peer_public_key".into(),
                plist::Value::Data(peer_pk.to_bytes().to_vec()),
            );
        }
        if let Some(peer_id) = &self.peer_identifier {
            dict.insert(
                "peer_identifier".into(),
                plist::Value::String(peer_id.clone()),
            );
        }
        plist_to_xml_bytes(&dict)
    }

    /// Parse from plist bytes (XML or binary).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdeviceError> {
        let mut p: Dictionary = plist::from_bytes(bytes)?;
        debug!("Read rppairingfile dictionary ({} keys)", p.len());

        let public_key = match p
            .remove("public_key")
            .and_then(|x| x.into_data())
            .filter(|x| x.len() == 32)
            .and_then(|x| VerifyingKey::from_bytes(&x[..32].try_into().unwrap()).ok())
        {
            Some(p) => p,
            None => {
                warn!("plist did not contain valid public key bytes");
                return Err(IdeviceError::Plist(plist::Error::missing_field(
                    "public_key",
                )));
            }
        };

        let private_key = match p
            .remove("private_key")
            .and_then(|x| x.into_data())
            .filter(|x| x.len() == 32)
        {
            Some(p) => SigningKey::from_bytes(&p.try_into().unwrap()),
            None => {
                warn!("plist did not contain valid private key bytes");
                return Err(IdeviceError::Plist(plist::Error::missing_field(
                    "private_key",
                )));
            }
        };

        let identifier = match p.remove("identifier").and_then(|x| x.into_string()) {
            Some(i) => i,
            None => {
                warn!("plist did not contain identifier");
                return Err(IdeviceError::Plist(plist::Error::missing_field(
                    "identifier",
                )));
            }
        };

        let alt_irk = match p.remove("alt_irk").and_then(|x| x.into_data()) {
            Some(irk) => Some(irk),
            None => {
                warn!("plist did not contain alt_irk");
                None
            }
        };

        let peer_public_key = match p.remove("peer_public_key") {
            None => None,
            Some(val) => {
                let bytes = val.into_data().filter(|b| b.len() == 32).ok_or_else(|| {
                    IdeviceError::UnexpectedResponse(
                        "invalid peer_public_key length in rppairing file".into(),
                    )
                })?;
                let arr: [u8; 32] = bytes.try_into().unwrap();
                let vk = VerifyingKey::from_bytes(&arr).map_err(|_| {
                    IdeviceError::UnexpectedResponse(
                        "invalid Ed25519 peer_public_key in rppairing file".into(),
                    )
                })?;
                Some(vk)
            }
        };

        let peer_identifier = match p.remove("peer_identifier") {
            None => None,
            Some(val) => {
                let s = val.into_string().filter(|s| !s.is_empty()).ok_or_else(|| {
                    IdeviceError::UnexpectedResponse(
                        "invalid peer_identifier in rppairing file".into(),
                    )
                })?;
                Some(s)
            }
        };

        if peer_public_key.is_some() != peer_identifier.is_some() {
            return Err(IdeviceError::UnexpectedResponse(
                "rppairing file must contain both peer_public_key and peer_identifier, or neither"
                    .into(),
            ));
        }

        Ok(Self {
            e_private_key: private_key,
            e_public_key: public_key,
            identifier,
            alt_irk,
            peer_public_key,
            peer_identifier,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn write_to_file(&self, path: impl AsRef<Path>) -> Result<(), IdeviceError> {
        tokio::fs::write(path, self.to_bytes()).await?;
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn read_from_file(path: impl AsRef<Path>) -> Result<Self, IdeviceError> {
        let bytes = tokio::fs::read(path).await?;
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for RpPairingFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpPairingFile")
            .field("e_private_key", &"<redacted>")
            .field("e_public_key", &self.e_public_key)
            .field("identifier", &self.identifier)
            .field("alt_irk", &self.alt_irk.as_ref().map(|_| "<redacted>"))
            .field("peer_public_key", &self.peer_public_key)
            .field("peer_identifier", &self.peer_identifier)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_pairing_file_debug_redacts_alt_irk() {
        let mut rp = RpPairingFile::generate("test-host");
        rp.alt_irk = Some(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        let dbg = format!("{rp:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("222, 173, 190, 239"));
    }

    #[test]
    fn rp_pairing_file_roundtrips_peer_identity() {
        let mut rp = RpPairingFile::generate("test-host");
        let peer_sk = SigningKey::generate(&mut rand::rng());
        let peer_vk = VerifyingKey::from(&peer_sk);
        rp.alt_irk = Some(vec![0x11; 16]);
        rp.peer_public_key = Some(peer_vk);
        rp.peer_identifier = Some("PEER-UUID-1234".into());

        let parsed = RpPairingFile::from_bytes(&rp.to_bytes()).expect("roundtrip");
        assert_eq!(parsed.peer_public_key, Some(peer_vk));
        assert_eq!(parsed.peer_identifier.as_deref(), Some("PEER-UUID-1234"));
        assert_eq!(parsed.alt_irk(), Some(&[0x11; 16][..]));
    }

    #[test]
    fn rp_pairing_file_rejects_corrupt_peer_public_key() {
        let rp = RpPairingFile::generate("test-host");
        let mut dict: Dictionary = plist::from_bytes(&rp.to_bytes()).unwrap();
        dict.insert("peer_public_key".into(), plist::Value::Data(vec![1, 2, 3]));
        let bytes = plist_to_xml_bytes(&dict);
        assert!(RpPairingFile::from_bytes(&bytes).is_err());
    }

    #[test]
    fn rp_pairing_file_rejects_half_pinned_peer_identity() {
        let peer_sk = SigningKey::generate(&mut rand::rng());
        let peer_vk = VerifyingKey::from(&peer_sk);

        // Legacy unpinned file (neither present) still parses for explicit TOFU migration.
        let legacy = RpPairingFile::generate("test-host");
        let parsed_legacy = RpPairingFile::from_bytes(&legacy.to_bytes()).expect("legacy parses");
        assert!(parsed_legacy.peer_public_key.is_none());
        assert!(parsed_legacy.peer_identifier.is_none());

        // Only peer_public_key present -> rejected
        let mut only_key = RpPairingFile::generate("test-host");
        only_key.peer_public_key = Some(peer_vk);
        assert!(RpPairingFile::from_bytes(&only_key.to_bytes()).is_err());

        // Only peer_identifier present -> rejected
        let mut only_id = RpPairingFile::generate("test-host");
        only_id.peer_identifier = Some("PEER-UUID-1234".into());
        assert!(RpPairingFile::from_bytes(&only_id.to_bytes()).is_err());
    }
}
