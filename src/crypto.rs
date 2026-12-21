//! Secrets at rest.
//!
//! * Windows: encrypted with DPAPI (bound to the current Windows user), stored as "dpapi:" + base64.
//!   The same format as the earlier Python version, so its saved secrets still open.
//! * Linux / Docker: AES-256-GCM, stored as "aes:" + base64(nonce + ciphertext). The key is
//!   `SSHPRO_SECRET_KEY` (32 bytes as 64 hex characters or base64) when set, otherwise a random key
//!   kept in `secret.key` in the data folder (mode 0600). Keep the key apart from the database
//!   (set the variable, or mount the key file elsewhere) if the data folder can be copied.

use base64::Engine;

#[cfg(windows)]
const PREFIX: &str = "dpapi:";
#[cfg(not(windows))]
const PREFIX: &str = "aes:";

pub fn protect(value: Option<&str>) -> anyhow::Result<Option<String>> {
    match value {
        None | Some("") => Ok(None),
        Some(v) => {
            let blob = imp::protect(v.as_bytes())?;
            Ok(Some(format!("{PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(blob))))
        }
    }
}

pub fn unprotect(value: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let Some(encoded) = value.strip_prefix(PREFIX) else {
        if value.starts_with("dpapi:") || value.starts_with("aes:") {
            anyhow::bail!("secret was saved on another operating system and cannot be opened here");
        }
        anyhow::bail!("secret is not protected");
    };
    let blob = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    let plain = imp::unprotect(&blob)?;
    Ok(Some(String::from_utf8_lossy(&plain).into_owned()))
}

/// AES-256-GCM with a random 96-bit nonce in front of the ciphertext. Used on Linux; compiled on
/// every platform so the tests run everywhere.
#[cfg_attr(windows, allow(dead_code))]
mod aes {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Key, Nonce};
    use rand::Rng;

    pub fn seal(key: &[u8; 32], data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let nonce: [u8; 12] = rand::rng().random();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        let mut out = nonce.to_vec();
        out.extend(cipher.encrypt(Nonce::from_slice(&nonce), data).map_err(|_| anyhow::anyhow!("encryption failed"))?);
        Ok(out)
    }

    pub fn open(key: &[u8; 32], blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        if blob.len() < 12 + 16 {
            anyhow::bail!("secret is truncated");
        }
        let (nonce, data) = blob.split_at(12);
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
            .decrypt(Nonce::from_slice(nonce), data)
            .map_err(|_| anyhow::anyhow!("secret cannot be decrypted (wrong SSHPRO_SECRET_KEY or secret.key?)"))
    }

    /// 32 bytes from 64 hex characters or from base64.
    pub fn parse_key(text: &str) -> Option<[u8; 32]> {
        use base64::Engine;
        let text = text.trim();
        let bytes: Vec<u8> = if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..32).filter_map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()).collect()
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text))
                .ok()?
        };
        bytes.try_into().ok()
    }
}

#[cfg(windows)]
mod imp {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let data = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe { LocalFree(out.pbData as HLOCAL) };
        data
    }

    pub fn protect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        let description = wide("SSH-Pro-AI");
        let ok = unsafe { CryptProtectData(&input, description.as_ptr(), null(), null(), null(), 0, &mut out) };
        if ok == 0 {
            anyhow::bail!("DPAPI encrypt failed: {}", std::io::Error::last_os_error());
        }
        Ok(take(out))
    }

    pub fn unprotect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        let ok = unsafe { CryptUnprotectData(&input, null_mut(), null(), null(), null(), 0, &mut out) };
        if ok == 0 {
            anyhow::bail!("DPAPI decrypt failed (secret saved by another Windows user?): {}",
                          std::io::Error::last_os_error());
        }
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::OnceLock;

    use rand::Rng;

    fn key() -> anyhow::Result<&'static [u8; 32]> {
        static KEY: OnceLock<[u8; 32]> = OnceLock::new();
        if let Some(k) = KEY.get() {
            return Ok(k);
        }
        let k = load_key()?;
        Ok(KEY.get_or_init(|| k))
    }

    fn load_key() -> anyhow::Result<[u8; 32]> {
        if let Ok(text) = std::env::var("SSHPRO_SECRET_KEY") {
            if !text.trim().is_empty() {
                return super::aes::parse_key(&text)
                    .ok_or_else(|| anyhow::anyhow!("SSHPRO_SECRET_KEY must be 32 bytes as 64 hex characters or base64 (try: openssl rand -hex 32)"));
            }
        }
        let path = crate::paths::data_dir().join("secret.key");
        if let Ok(text) = std::fs::read_to_string(&path) {
            return super::aes::parse_key(&text).ok_or_else(|| anyhow::anyhow!("{} is damaged", path.display()));
        }
        let key: [u8; 32] = rand::rng().random();
        let text: String = key.iter().map(|b| format!("{b:02x}")).collect();
        write_private(&path, &text)?;
        Ok(key)
    }

    fn write_private(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        file.write_all(text.as_bytes())?;
        Ok(())
    }

    pub fn protect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        super::aes::seal(key()?, data)
    }

    pub fn unprotect(data: &[u8]) -> anyhow::Result<Vec<u8>> {
        super::aes::open(key()?, data)
    }
}

#[cfg(test)]
mod tests {
    use super::aes;

    #[test]
    fn aes_round_trip_and_tamper() {
        let key = [7u8; 32];
        let sealed = aes::seal(&key, b"hunter2").unwrap();
        assert_ne!(&sealed[12..], b"hunter2");
        assert_eq!(aes::open(&key, &sealed).unwrap(), b"hunter2");
        assert!(aes::open(&[8u8; 32], &sealed).is_err());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(aes::open(&key, &bad).is_err());
        assert!(aes::open(&key, &sealed[..20]).is_err());
    }

    #[test]
    fn key_formats() {
        let hex: String = (0..32).map(|i| format!("{:02x}", i)).collect();
        let key = aes::parse_key(&hex).unwrap();
        assert_eq!(key[31], 31);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(aes::parse_key(&b64), Some(key));
        assert!(aes::parse_key("short").is_none());
    }

    #[test]
    fn protect_round_trip() {
        let sealed = super::protect(Some("pw")).unwrap().unwrap();
        assert!(sealed.starts_with(super::PREFIX));
        assert_eq!(super::unprotect(Some(&sealed)).unwrap().as_deref(), Some("pw"));
        assert!(super::protect(Some("")).unwrap().is_none());
    }
}
