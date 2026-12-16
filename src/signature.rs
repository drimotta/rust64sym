//! Parser and matcher for `n64sym` `.sig` signature files.

use std::fs;
use std::path::Path;

use crate::cli::parse_u32_auto;
use crate::crc32::Crc32;

/// Relocation types supported in `.sig` files (matching MIPS ELF relocation IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RelocType {
    /// `.targ26` (`R_MIPS_26`)
    Mips26 = 4,
    /// `.hi16` (`R_MIPS_HI16`)
    MipsHi16 = 5,
    /// `.lo16` (`R_MIPS_LO16`)
    MipsLo16 = 6,
}

impl RelocType {
    /// Parses a `.sig` relocation directive (`.targ26`, `.hi16`, `.lo16`).
    pub fn from_directive(directive: &str) -> Option<Self> {
        match directive {
            ".targ26" => Some(Self::Mips26),
            ".hi16" => Some(Self::MipsHi16),
            ".lo16" => Some(Self::MipsLo16),
            _ => None,
        }
    }
}

/// A single relocation entry within a symbol signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReloc {
    pub name: String,
    pub reloc_type: RelocType,
    pub offset: u32,
}

/// A parsed symbol entry from a `.sig` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSymbol {
    pub name: String,
    pub size: u32,
    pub crc_a: u32,
    pub crc_b: u32,
    pub relocs: Vec<SignatureReloc>,
}

/// Strips relocation-dependent bits from a 4-byte big-endian MIPS instruction,
/// matching `CSignatureFile::ReadStrippedWord`.
#[inline]
pub fn strip_relocated_word(word: [u8; 4], reloc_type: RelocType) -> [u8; 4] {
    match reloc_type {
        RelocType::Mips26 => [word[0] & 0xFC, 0x00, 0x00, 0x00],
        RelocType::MipsHi16 | RelocType::MipsLo16 => [word[0], word[1], 0x00, 0x00],
    }
}

impl SignatureSymbol {
    /// Returns `true` if `crc_a` is simply the raw CRC32 of the first 8 bytes
    /// (i.e. `size >= 8` and no relocation touches `[0..8)`), enabling O(1)
    /// pre-indexed lookup during scanning.
    #[inline]
    pub fn has_raw_crc_a(&self) -> bool {
        self.size >= 8 && self.relocs.iter().all(|r| r.offset >= 8)
    }

    /// Tests whether `buffer` (starting at a candidate symbol offset) matches
    /// this signature's `crc_a` and `crc_b` checksums.
    pub fn matches(&self, buffer: &[u8]) -> bool {
        let size = self.size as usize;
        if buffer.len() < size {
            return false;
        }

        let crc_a_limit = size.min(8);
        let mut hasher = Crc32::new();

        if self.relocs.is_empty() {
            hasher.update(&buffer[..crc_a_limit]);
            if hasher.finalize() != self.crc_a {
                return false;
            }
            if size > crc_a_limit {
                hasher.update(&buffer[crc_a_limit..size]);
            }
            return hasher.finalize() == self.crc_b;
        }

        let mut offset = 0usize;
        let mut reloc_idx = 0usize;

        // First phase: compute crc_a up to min(size, 8)
        while offset < crc_a_limit && reloc_idx < self.relocs.len() {
            let reloc = &self.relocs[reloc_idx];
            let reloc_off = reloc.offset as usize;
            if reloc_off < offset {
                reloc_idx += 1;
                continue;
            }
            if offset < reloc_off {
                let end = reloc_off.min(crc_a_limit);
                hasher.update(&buffer[offset..end]);
                offset = end;
            } else if offset + 4 <= size {
                let word = [
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ];
                let stripped = strip_relocated_word(word, reloc.reloc_type);
                hasher.update(&stripped);
                offset += 4;
                reloc_idx += 1;
            } else {
                break;
            }
        }

        if offset < crc_a_limit {
            hasher.update(&buffer[offset..crc_a_limit]);
            offset = crc_a_limit;
        }

        if hasher.finalize() != self.crc_a {
            return false;
        }

        // Second phase: continue crc_b up to symbol size
        while offset < size && reloc_idx < self.relocs.len() {
            let reloc = &self.relocs[reloc_idx];
            let reloc_off = reloc.offset as usize;
            if reloc_off < offset {
                reloc_idx += 1;
                continue;
            }
            if offset < reloc_off {
                let end = reloc_off.min(size);
                hasher.update(&buffer[offset..end]);
                offset = end;
            } else if offset + 4 <= size {
                let word = [
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ];
                let stripped = strip_relocated_word(word, reloc.reloc_type);
                hasher.update(&stripped);
                offset += 4;
                reloc_idx += 1;
            } else {
                break;
            }
        }

        if offset < size {
            hasher.update(&buffer[offset..size]);
        }

        hasher.finalize() == self.crc_b
    }
}

/// A parsed collection of symbol signatures from a `.sig` file.
#[derive(Debug, Clone, Default)]
pub struct SignatureFile {
    pub symbols: Vec<SignatureSymbol>,
}

struct Tokenizer<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Tokenizer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_whitespace_and_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'#' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn next_token(&mut self) -> Option<&'a str> {
        self.skip_whitespace_and_comments();
        if self.pos >= self.bytes.len() {
            return None;
        }
        let start = self.pos;
        while self.pos < self.bytes.len() && !self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos]).ok()
    }
}

impl SignatureFile {
    /// Parses a `.sig` file from a string slice.
    pub fn parse(contents: &str) -> Result<Self, String> {
        let mut tokenizer = Tokenizer::new(contents);
        let mut symbols: Vec<SignatureSymbol> = Vec::new();
        let mut pending_token: Option<&str> = None;

        loop {
            let token = match pending_token.take() {
                Some(tok) => tok,
                None => match tokenizer.next_token() {
                    Some(tok) => tok,
                    None => break,
                },
            };

            if token.starts_with('.') {
                let reloc_type = RelocType::from_directive(token)
                    .ok_or_else(|| format!("invalid relocation directive '{token}'"))?;

                let current_sym = symbols
                    .last_mut()
                    .ok_or_else(|| "no symbol defined for this relocation directive".to_string())?;

                let rel_name = tokenizer
                    .next_token()
                    .ok_or_else(|| format!("missing relocation name after '{token}'"))?;

                while let Some(next_tok) = tokenizer.next_token() {
                    match parse_u32_auto(next_tok) {
                        Ok(offset) => {
                            current_sym.relocs.push(SignatureReloc {
                                name: rel_name.to_string(),
                                reloc_type,
                                offset,
                            });
                        }
                        Err(_) => {
                            pending_token = Some(next_tok);
                            break;
                        }
                    }
                }
                continue;
            }

            let first = token.as_bytes()[0];
            if !first.is_ascii_alphabetic() && first != b'_' {
                return Err(format!("unexpected '{token}'"));
            }

            let sz_size = tokenizer
                .next_token()
                .ok_or_else(|| format!("missing size for symbol '{token}'"))?;
            let sz_crc_a = tokenizer
                .next_token()
                .ok_or_else(|| format!("missing crcA for symbol '{token}'"))?;
            let sz_crc_b = tokenizer
                .next_token()
                .ok_or_else(|| format!("missing crcB for symbol '{token}'"))?;

            let size = parse_u32_auto(sz_size)
                .map_err(|_| format!("invalid symbol size '{sz_size}' for '{token}'"))?;
            let crc_a = parse_u32_auto(sz_crc_a)
                .map_err(|_| format!("invalid symbol crcA '{sz_crc_a}' for '{token}'"))?;
            let crc_b = parse_u32_auto(sz_crc_b)
                .map_err(|_| format!("invalid symbol crcB '{sz_crc_b}' for '{token}'"))?;

            symbols.push(SignatureSymbol {
                name: token.to_string(),
                size,
                crc_a,
                crc_b,
                relocs: Vec::new(),
            });
        }

        for sym in &mut symbols {
            sym.relocs.sort_by_key(|r| r.offset);
        }

        Ok(Self { symbols })
    }

    /// Loads and parses a `.sig` file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let contents = fs::read_to_string(path)
            .map_err(|err| format!("Failed to read signature file '{}': {err}", path.display()))?;
        Self::parse(&contents)
    }

    /// Returns the number of parsed symbol definitions.
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Returns `true` if there are no symbol definitions.
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc32::crc32;

    #[test]
    fn parses_symbols_comments_and_sorted_relocations() {
        let text = "\
# sig_v1
# another comment

abs 0x0014 0x9938CFDB 0x0059D5E8

acos 0x00AC 0xDD9E564F 0x0A83F5C8
 .targ26 atan2 0x064 0x044
 .hi16   acos_rodata_0000 0x06C
 .lo16   acos_rodata_0000 0x070
";
        let sig = SignatureFile::parse(text).unwrap();
        assert_eq!(sig.len(), 2);

        assert_eq!(sig.symbols[0].name, "abs");
        assert_eq!(sig.symbols[0].size, 0x14);
        assert_eq!(sig.symbols[0].crc_a, 0x9938_CFDB);
        assert_eq!(sig.symbols[0].crc_b, 0x0059_D5E8);
        assert!(sig.symbols[0].relocs.is_empty());

        let acos = &sig.symbols[1];
        assert_eq!(acos.name, "acos");
        assert_eq!(acos.relocs.len(), 4);
        // Relocations must be sorted by offset ascending
        let offsets: Vec<u32> = acos.relocs.iter().map(|r| r.offset).collect();
        assert_eq!(offsets, vec![0x044, 0x064, 0x06C, 0x070]);
        assert_eq!(acos.relocs[0].reloc_type, RelocType::Mips26);
        assert_eq!(acos.relocs[2].reloc_type, RelocType::MipsHi16);
        assert_eq!(acos.relocs[3].reloc_type, RelocType::MipsLo16);
    }

    #[test]
    fn matches_plain_symbol_without_relocations() {
        // Real MIPS abs() instruction sequence (5 instructions = 0x14 bytes)
        let code: [u8; 20] = [
            0x04, 0x80, 0x00, 0x03, // bltz a0, +3
            0x00, 0x80, 0x10, 0x25, // or v0, a0, zero
            0x03, 0xE0, 0x00, 0x08, // jr ra
            0x00, 0x00, 0x00, 0x00, // nop
            0x00, 0x04, 0x10, 0x23, // subu v0, zero, a0
        ];
        let sym = SignatureSymbol {
            name: "test_fn".to_string(),
            size: 20,
            crc_a: crc32(&code[..8]),
            crc_b: crc32(&code),
            relocs: vec![],
        };

        assert!(sym.has_raw_crc_a());
        assert!(sym.matches(&code));
        assert!(!sym.matches(&code[..16])); // too short

        let mut modified = code;
        modified[19] ^= 0xFF;
        assert!(!sym.matches(&modified));
    }

    #[test]
    fn matches_symbol_with_relocations_inside_and_after_first_8_bytes() {
        // 16 bytes:
        // [0..4]:  jal 0x80001234  (targ26 at offset 0)
        // [4..8]:  nop
        // [8..12]: lui a0, 0x8005  (hi16 at offset 8)
        // [12..16]: addiu a0, a0, 0x1234 (lo16 at offset 12)
        let mut stripped_buf = [0u8; 16];
        let w0 = [0x0C, 0x00, 0x04, 0x8D];
        let w1 = [0x00, 0x00, 0x00, 0x00];
        let w2 = [0x3C, 0x04, 0x80, 0x05];
        let w3 = [0x24, 0x84, 0x12, 0x34];

        stripped_buf[0..4].copy_from_slice(&strip_relocated_word(w0, RelocType::Mips26));
        stripped_buf[4..8].copy_from_slice(&w1);
        stripped_buf[8..12].copy_from_slice(&strip_relocated_word(w2, RelocType::MipsHi16));
        stripped_buf[12..16].copy_from_slice(&strip_relocated_word(w3, RelocType::MipsLo16));

        let sym = SignatureSymbol {
            name: "reloc_fn".to_string(),
            size: 16,
            crc_a: crc32(&stripped_buf[..8]),
            crc_b: crc32(&stripped_buf),
            relocs: vec![
                SignatureReloc {
                    name: "callee".to_string(),
                    reloc_type: RelocType::Mips26,
                    offset: 0,
                },
                SignatureReloc {
                    name: "data_sym".to_string(),
                    reloc_type: RelocType::MipsHi16,
                    offset: 8,
                },
                SignatureReloc {
                    name: "data_sym".to_string(),
                    reloc_type: RelocType::MipsLo16,
                    offset: 12,
                },
            ],
        };

        assert!(!sym.has_raw_crc_a());

        // Different linked addresses must still match!
        let mut linked_instance = [0u8; 16];
        linked_instance[0..4].copy_from_slice(&[0x0C, 0x09, 0xAB, 0xCD]); // different JAL target
        linked_instance[4..8].copy_from_slice(&w1);
        linked_instance[8..12].copy_from_slice(&[0x3C, 0x04, 0x80, 0x33]); // different HI16
        linked_instance[12..16].copy_from_slice(&[0x24, 0x84, 0xFE, 0xDC]); // different LO16
        assert!(sym.matches(&linked_instance));

        // Wrong opcode in top 6 bits of JAL must fail!
        let mut wrong_op = linked_instance;
        wrong_op[0] = 0x08; // J instead of JAL
        assert!(!sym.matches(&wrong_op));
    }

    #[test]
    fn rejects_invalid_signature_syntax() {
        assert!(SignatureFile::parse(".unknown foo 0x0").is_err());
        assert!(SignatureFile::parse(".targ26 orphan 0x0").is_err());
        assert!(SignatureFile::parse("123bad 0x10 0x0 0x0").is_err());
        assert!(SignatureFile::parse("good_name 0x10 nothex 0x0").is_err());
    }
}
