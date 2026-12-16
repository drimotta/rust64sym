//! IEEE 802.3 CRC32 implementation matching `n64sym/src/crc32.c`.

const CRC32_TABLE: [u32; 256] = generate_crc32_table();

const fn generate_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// Incremental CRC32 hasher matching `crc32_begin` / `crc32_read` / `crc32_end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Creates a new CRC32 state initialized to `0xFFFFFFFF`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: 0xFFFF_FFFF,
        }
    }

    /// Feeds bytes into the running CRC32 state.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        let mut state = self.state;
        for &byte in bytes {
            let idx = ((state & 0xFF) ^ u32::from(byte)) as usize;
            state = CRC32_TABLE[idx] ^ (state >> 8);
        }
        self.state = state;
    }

    /// Finalizes and returns the CRC32 digest without mutating `self`,
    /// allowing callers to inspect an intermediate digest (like `crcA`) and
    /// keep hashing for a longer digest (`crcB`).
    #[inline]
    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Computes the CRC32 checksum of `bytes`.
#[inline]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut hasher = Crc32::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_matches_original_c_implementation() {
        // Spot-check key entries directly from n64sym/src/crc32.c
        assert_eq!(CRC32_TABLE[0], 0x0000_0000);
        assert_eq!(CRC32_TABLE[1], 0x7707_3096);
        assert_eq!(CRC32_TABLE[128], 0xEDB8_8320);
        assert_eq!(CRC32_TABLE[255], 0x2D02_EF8D);
    }

    #[test]
    fn standard_check_vector_and_empty() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn streaming_matches_one_shot_and_allows_prefix_finalize() {
        let data = b"The quick brown fox jumps over the lazy dog";
        let full = crc32(data);
        let prefix = crc32(&data[..8]);

        let mut hasher = Crc32::new();
        hasher.update(&data[..8]);
        assert_eq!(hasher.finalize(), prefix);

        hasher.update(&data[8..]);
        assert_eq!(hasher.finalize(), full);
    }
}
