//! The phone's key service, whichever kind it keeps. A phone of the newer
//! kind registers a KeyMint with the service directory and is reached over
//! the newer driver; one of the older kind registers a keymaster with the
//! hardware service directory and is reached over the other driver. What
//! the rest of this program asks for is the same either way, so the choice
//! is made once, here, and nothing above has to know which it got.

use crate::keymaster;
use crate::keymint;
use crate::keystore;
use crate::token::Token;
use anyhow::{Context, Result};
use skyward_binder::driver::Binder;
use skyward_binder::service;

/// Which kind of key service the phone keeps, as this program talks to it.
pub enum Keys<'a> {
    /// The newer kind, registered with the service directory.
    Newer(keymint::KeyMint<'a>),
    /// The older kind, registered with the hardware service directory.
    Older(keymaster::Keymaster<'a>),
}

impl<'a> Keys<'a> {
    /// Reach whichever service the phone keeps. The newer kind is taken
    /// where the phone describes one, as Android's own keystore2 does; the
    /// older kind is taken where it does not.
    pub fn open(binder: &'a Binder, hardware: &'a Binder) -> Result<Keys<'a>> {
        if service::declared(binder, keymint::SERVICE)? {
            return Ok(Keys::Newer(keymint::KeyMint::open(binder)?));
        }
        let older = keymaster::Keymaster::open(hardware)
            .with_context(|| format!("neither {} nor {} is running", keymint::SERVICE, keymaster::SERVICE))?;
        Ok(Keys::Older(older))
    }

    /// What the service says a key may be used for: each entry is a tag and
    /// the number or length that came with it.
    pub fn authorizations(&self, key_blob: &[u8], app_id: &[u8]) -> Result<Vec<(i32, i64)>> {
        match self {
            Keys::Newer(service) => service.authorizations(key_blob, app_id),
            Keys::Older(service) => service.authorizations(key_blob, app_id),
        }
    }

    /// Whether the secure world will unwrap the key at all, which reads
    /// nothing and changes nothing.
    pub fn usable(&self, key_blob: &[u8], app_id: &[u8]) -> Result<()> {
        match self {
            Keys::Newer(service) => service.usable(key_blob, app_id),
            Keys::Older(service) => service.usable(key_blob, app_id),
        }
    }

    /// Undo an AES-GCM encryption the key service did with `key_blob`.
    pub fn gcm_decrypt(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], body: &[u8], note: Option<&Token>) -> Result<Vec<u8>> {
        match self {
            Keys::Newer(service) => service.gcm_decrypt(key_blob, app_id, nonce, body, note),
            Keys::Older(service) => service.gcm_decrypt(key_blob, app_id, nonce, body, note),
        }
    }

    /// Turn a key that only the storage hardware can use into the form it
    /// takes for this start of the phone. Only the newer kind keeps keys
    /// this way; a phone of the older kind has none to convert.
    pub fn ephemeral_storage_key(&self, key: &[u8]) -> Result<Vec<u8>> {
        match self {
            Keys::Newer(service) => service.ephemeral_storage_key(key),
            Keys::Older(_) => Ok(key.to_vec()),
        }
    }
}

/// What the phone's own stores ask of a key service: only that it undo an
/// encryption the secure world did, with no note to show for it.
impl keystore::Decryptor for Keys<'_> {
    fn gcm_decrypt(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        Keys::gcm_decrypt(self, key_blob, app_id, nonce, body, None)
    }
}

/// The hardware driver, which the older kind registers over. A phone whose
/// key service is the newer kind has no use for it.
pub fn hardware() -> Result<Binder> {
    Binder::hardware()
}
