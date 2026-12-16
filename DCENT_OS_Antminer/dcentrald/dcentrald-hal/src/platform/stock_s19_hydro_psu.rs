//! Pure stock PSU version framing, not a PSU identity or power capability.
//!
//! Held S19 Hydro bmminer SHA8f584fa9: 4f034 builds the two fixed requests;
//! 4e110 sums response bytes, 4e2c4 sums little-endian response words. Both
//! validate header55aa, length and command02. Native callers invoke separate
//! count1 helpers for every byte; their complete reply is contiguous. This
//! module remains pure framing; the retained-owner worker handles transport.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StockPsuChecksumDialect {
    ByteSum,
    LittleEndianWordSum,
}
impl StockPsuChecksumDialect {
    pub fn version_request(self) -> [u8; 6] {
        match self {
            Self::ByteSum => [0x55, 0xaa, 4, 2, 6, 0],
            Self::LittleEndianWordSum => [0x55, 0xaa, 4, 2, 4, 2],
        }
    }
}

/// Validate a complete supplied response. A decoded integer alone establishes
/// neither endpoint ownership nor a supported PSU model/calibration tuple.
pub fn decode_stock_psu_version(
    dialect: StockPsuChecksumDialect,
    response: &[u8],
) -> Result<u16, String> {
    if response.len() != 8 || response[..4] != [0x55, 0xaa, 6, 2] {
        return Err("stock PSU version response length/header is invalid".into());
    }
    let checksum = match dialect {
        StockPsuChecksumDialect::ByteSum => response[2..6]
            .iter()
            .fold(0_u16, |sum, &byte| sum.wrapping_add(u16::from(byte))),
        StockPsuChecksumDialect::LittleEndianWordSum => {
            response[2..6].chunks_exact(2).fold(0_u16, |sum, bytes| {
                sum.wrapping_add(u16::from_le_bytes([bytes[0], bytes[1]]))
            })
        }
    };
    if response[6..] != checksum.to_le_bytes() {
        return Err("stock PSU version response checksum is invalid".into());
    }
    Ok(u16::from_le_bytes([response[4], response[5]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_native_request_bytes_and_both_checksum_dialects() {
        assert_eq!(
            StockPsuChecksumDialect::ByteSum.version_request(),
            [0x55, 0xaa, 4, 2, 6, 0]
        );
        assert_eq!(
            StockPsuChecksumDialect::LittleEndianWordSum.version_request(),
            [0x55, 0xaa, 4, 2, 4, 2]
        );
        assert_eq!(
            decode_stock_psu_version(
                StockPsuChecksumDialect::ByteSum,
                &[0x55, 0xaa, 6, 2, 0x62, 0, 0x6a, 0]
            ),
            Ok(0x62)
        );
        assert_eq!(
            decode_stock_psu_version(
                StockPsuChecksumDialect::LittleEndianWordSum,
                &[0x55, 0xaa, 6, 2, 0x62, 0, 0x68, 2]
            ),
            Ok(0x62)
        );
        // Actual u16 accumulation wraps rather than saturating or widening.
        assert_eq!(
            decode_stock_psu_version(
                StockPsuChecksumDialect::LittleEndianWordSum,
                &[0x55, 0xaa, 6, 2, 0xff, 0xff, 5, 2]
            ),
            Ok(0xffff)
        );
    }

    #[test]
    fn malformed_prefix_tail_command_and_wrong_dialect_remain_errors() {
        let valid = [0x55, 0xaa, 6, 2, 0x62, 0, 0x6a, 0];
        for len in 0..8 {
            assert!(
                decode_stock_psu_version(StockPsuChecksumDialect::ByteSum, &valid[..len]).is_err()
            );
        }
        let mut extra = valid.to_vec();
        extra.push(0);
        assert!(decode_stock_psu_version(StockPsuChecksumDialect::ByteSum, &extra).is_err());
        for index in 0..8 {
            let mut bad = valid;
            bad[index] ^= 1;
            assert!(decode_stock_psu_version(StockPsuChecksumDialect::ByteSum, &bad).is_err());
        }
        assert!(
            decode_stock_psu_version(StockPsuChecksumDialect::LittleEndianWordSum, &valid).is_err()
        );
    }
}
