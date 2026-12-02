use crate::VaultError;
use data_encoding::{BASE32, BASE32_NOPAD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn decode_totp_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let normalized = Zeroizing::new(
        secret
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'-')
            .map(|byte| byte.to_ascii_uppercase())
            .collect::<Vec<_>>(),
    );
    let codec = if normalized.contains(&b'=') {
        BASE32
    } else {
        BASE32_NOPAD
    };
    let key = Zeroizing::new(
        codec
            .decode(&normalized)
            .map_err(|_| VaultError::InvalidTotpSecret)?,
    );
    if key.len() < 10 {
        return Err(VaultError::InvalidTotpSecret);
    }
    Ok(key)
}

/// Generates a six-digit RFC 6238 code using HMAC-SHA1 and a 30-second step.
pub fn generate_totp_code(base32_secret: &str, unix_secs: u64) -> Result<String, VaultError> {
    let key = decode_totp_secret(base32_secret)?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).map_err(|_| VaultError::InvalidTotpSecret)?;
    mac.update(&(unix_secs / 30).to_be_bytes());
    let mut digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let number = u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    digest.as_mut_slice().zeroize();
    Ok(format!("{:06}", number % 1_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_sha1_vectors_truncated_to_six_digits() {
        let key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for (time, expected) in [
            (59, "287082"),
            (1111111109, "081804"),
            (20000000000, "353130"),
        ] {
            assert_eq!(generate_totp_code(key, time).unwrap(), expected);
        }
        for invalid in ["", "A", "JBSWY3DPEHPK3PXP====", "JBSWY3DPEHPK3PX0"] {
            assert!(decode_totp_secret(invalid).is_err());
        }
    }
}
