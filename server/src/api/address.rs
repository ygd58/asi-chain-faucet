//! Bounded validation for vault addresses received over the public API.

use node_cli::vault::validate_address;

/// A vault address is the base58 encoding of 40 bytes: a 4-byte zero prefix,
/// a 32-byte Keccak-256 key hash and a 4-byte checksum. The prefix encodes as
/// four leading `1` characters and the remaining 36 bytes need at most 50
/// base58 digits, so no valid address is longer than 54 characters.
pub const MAX_ADDRESS_LEN: usize = 54;

const DECODED_LEN: usize = 40;
const ZERO_PREFIX_LEN: usize = 4;

/// Rejects over-length input before any Base58 decoding, then checks the
/// canonical shape of the decoded bytes.
pub fn validate_vault_address(address: &str) -> Result<(), String> {
    if address.len() > MAX_ADDRESS_LEN {
        return Err("vault address is too long".to_string());
    }

    validate_address(address).map_err(|error| error.to_string())?;

    let decoded = bs58::decode(address)
        .into_vec()
        .map_err(|_| "vault address is not base58".to_string())?;

    let well_formed =
        decoded.len() == DECODED_LEN && decoded[..ZERO_PREFIX_LEN].iter().all(|byte| *byte == 0);

    if !well_formed {
        return Err("vault address has an invalid format".to_string());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_ADDRESSES: [&str; 2] = [
        "111122z4QmHQoCDAMYLKBvMtgC3CoQ3k3A4dRYZCPkcyiooBYNc3DU",
        "1111Wwn1tXjtjcZPXeezDaery4bynw7NTv3msUqnYTSsStvthPDvq",
    ];

    #[test]
    fn accepts_generated_addresses() {
        for address in VALID_ADDRESSES {
            assert_eq!(validate_vault_address(address), Ok(()));
        }
    }

    #[test]
    fn rejects_over_length_input_before_decoding() {
        for length in [MAX_ADDRESS_LEN + 1, 1_000, 100_000] {
            let oversized = "1".repeat(length);

            assert_eq!(
                validate_vault_address(&oversized),
                Err("vault address is too long".to_string())
            );
        }
    }

    #[test]
    fn rejects_malformed_addresses() {
        let not_base58 = format!("1111{}", "0OIl".repeat(10));
        let wrong_prefix = format!("2222{}", "2".repeat(40));

        for address in ["", "1111", not_base58.as_str(), wrong_prefix.as_str()] {
            assert!(validate_vault_address(address).is_err(), "{address}");
        }
    }

    #[test]
    fn rejects_wrong_decoded_length() {
        let address = format!("1111{}", "2".repeat(41));

        assert_eq!(
            validate_vault_address(&address),
            Err("vault address has an invalid format".to_string())
        );
    }
}
