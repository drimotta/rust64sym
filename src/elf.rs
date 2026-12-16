//! Basic 32-bit big-endian MIPS ELF object reader (matching `n64sym/src/elfutil.cpp`).

use std::fs;
use std::path::Path;

// ELF constants
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS32: u8 = 1;
pub const ELFDATA2MSB: u8 = 2;

// MIPS relocation types
pub const R_MIPS_NONE: u8 = 0;
pub const R_MIPS_16: u8 = 1;
pub const R_MIPS_32: u8 = 2;
pub const R_MIPS_REL32: u8 = 3;
pub const R_MIPS_26: u8 = 4;
pub const R_MIPS_HI16: u8 = 5;
pub const R_MIPS_LO16: u8 = 6;
pub const R_MIPS_GPREL16: u8 = 7;
pub const R_MIPS_LITERAL: u8 = 8;
pub const R_MIPS_GOT16: u8 = 9;
pub const R_MIPS_CALL16: u8 = 21;

// Special section indices
pub const SHN_UNDEF: u16 = 0x0000;

// Symbol bindings
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

// Symbol types
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_FILE: u8 = 4;

const ELF_HEADER_SIZE: usize = 52;
const ELF_SECTION_HEADER_SIZE: usize = 40;
const ELF_SYMBOL_SIZE: usize = 16;
const ELF_RELOC_SIZE: usize = 8;

/// Parsed section header from a 32-bit big-endian ELF object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfSectionHeader {
    pub name_offset: u32,
    pub sh_type: u32,
    pub flags: u32,
    pub addr: u32,
    pub offset: u32,
    pub size: u32,
    pub link: u32,
    pub info: u32,
    pub addralign: u32,
    pub entsize: u32,
}

/// Parsed symbol entry from `.symtab`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfSymbol {
    pub name_offset: u32,
    pub value: u32,
    pub size: u32,
    pub info: u8,
    pub other: u8,
    pub section_index: u16,
}

impl ElfSymbol {
    #[inline]
    pub fn sym_type(&self) -> u8 {
        self.info & 0x0F
    }

    #[inline]
    pub fn binding(&self) -> u8 {
        self.info >> 4
    }
}

/// Parsed relocation entry from `.rel.text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfRelocation {
    pub offset: u32,
    pub info: u32,
}

impl ElfRelocation {
    #[inline]
    pub fn symbol_index(&self) -> u32 {
        self.info >> 8
    }

    #[inline]
    pub fn reloc_type(&self) -> u8 {
        (self.info & 0xFF) as u8
    }
}

/// Read-only view over a 32-bit big-endian ELF object buffer.
#[derive(Debug, Clone)]
pub struct ElfObject<'a> {
    data: &'a [u8],
    shoff: u32,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let bytes = buf.get(off..off + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let bytes = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_c_str(buf: &[u8], off: usize) -> Option<&str> {
    let tail = buf.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..nul]).ok()
}

impl<'a> ElfObject<'a> {
    /// Parses a 32-bit big-endian ELF object from a byte slice.
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.len() < ELF_HEADER_SIZE {
            return Err("ELF buffer too small".to_string());
        }
        if data[0..4] != ELF_MAGIC {
            return Err("Invalid ELF magic".to_string());
        }
        if data[4] != ELFCLASS32 || data[5] != ELFDATA2MSB {
            return Err("Only 32-bit big-endian ELF objects are supported".to_string());
        }

        let shoff = read_u32_be(data, 32).ok_or("Missing ELF e_shoff")?;
        let shentsize = read_u16_be(data, 46).ok_or("Missing ELF e_shentsize")?;
        let shnum = read_u16_be(data, 48).ok_or("Missing ELF e_shnum")?;
        let shstrndx = read_u16_be(data, 50).ok_or("Missing ELF e_shstrndx")?;

        Ok(Self {
            data,
            shoff,
            shentsize,
            shnum,
            shstrndx,
        })
    }

    /// Reads an ELF file from disk into an owned buffer.
    pub fn load_file_bytes(path: &Path) -> Result<Vec<u8>, String> {
        fs::read(path).map_err(|err| format!("Failed to read ELF file '{}': {err}", path.display()))
    }

    /// Number of section headers in the ELF file.
    pub fn num_sections(&self) -> usize {
        self.shnum as usize
    }

    /// Returns the section header at `index`, if valid and in bounds.
    pub fn section(&self, index: usize) -> Option<ElfSectionHeader> {
        if index >= self.num_sections() || (self.shentsize as usize) < ELF_SECTION_HEADER_SIZE {
            return None;
        }
        let off = (self.shoff as usize).checked_add(index.checked_mul(self.shentsize as usize)?)?;
        if off.checked_add(ELF_SECTION_HEADER_SIZE)? > self.data.len() {
            return None;
        }
        Some(ElfSectionHeader {
            name_offset: read_u32_be(self.data, off)?,
            sh_type: read_u32_be(self.data, off + 4)?,
            flags: read_u32_be(self.data, off + 8)?,
            addr: read_u32_be(self.data, off + 12)?,
            offset: read_u32_be(self.data, off + 16)?,
            size: read_u32_be(self.data, off + 20)?,
            link: read_u32_be(self.data, off + 24)?,
            info: read_u32_be(self.data, off + 28)?,
            addralign: read_u32_be(self.data, off + 32)?,
            entsize: read_u32_be(self.data, off + 36)?,
        })
    }

    /// Returns the raw byte slice of `sec`, if in bounds.
    pub fn section_data(&self, sec: &ElfSectionHeader) -> Option<&'a [u8]> {
        let start = sec.offset as usize;
        let end = start.checked_add(sec.size as usize)?;
        self.data.get(start..end)
    }

    /// Returns the name of `sec` from the section string table.
    pub fn section_name(&self, sec: &ElfSectionHeader) -> Option<&'a str> {
        let shstr = self.section(self.shstrndx as usize)?;
        let shstr_data = self.section_data(&shstr)?;
        read_c_str(shstr_data, sec.name_offset as usize)
    }

    /// Finds a section header by name (e.g. `".text"`, `".symtab"`, `".rel.text"`).
    pub fn section_by_name(&self, name: &str) -> Option<ElfSectionHeader> {
        for idx in 0..self.num_sections() {
            let sec = self.section(idx)?;
            if self.section_name(&sec) == Some(name) {
                return Some(sec);
            }
        }
        None
    }

    /// Returns the `.text` section bytes if present.
    pub fn text_data(&self) -> Option<&'a [u8]> {
        let sec = self.section_by_name(".text")?;
        self.section_data(&sec)
    }

    /// Returns all symbols in `.symtab`.
    pub fn symbols(&self) -> Vec<ElfSymbol> {
        let Some(sym_sec) = self.section_by_name(".symtab") else {
            return Vec::new();
        };
        let Some(bytes) = self.section_data(&sym_sec) else {
            return Vec::new();
        };
        let count = bytes.len() / ELF_SYMBOL_SIZE;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * ELF_SYMBOL_SIZE;
            if let (Some(name_offset), Some(value), Some(size), Some(section_index)) = (
                read_u32_be(bytes, off),
                read_u32_be(bytes, off + 4),
                read_u32_be(bytes, off + 8),
                read_u16_be(bytes, off + 14),
            ) {
                out.push(ElfSymbol {
                    name_offset,
                    value,
                    size,
                    info: bytes[off + 12],
                    other: bytes[off + 13],
                    section_index,
                });
            }
        }
        out
    }

    /// Resolves a symbol's name from `.strtab`.
    pub fn symbol_name(&self, sym: &ElfSymbol) -> Option<&'a str> {
        let str_sec = self.section_by_name(".strtab")?;
        let str_data = self.section_data(&str_sec)?;
        read_c_str(str_data, sym.name_offset as usize)
    }

    /// Returns all relocations in `.rel.text`.
    pub fn text_relocations(&self) -> Vec<ElfRelocation> {
        let Some(rel_sec) = self.section_by_name(".rel.text") else {
            return Vec::new();
        };
        let Some(bytes) = self.section_data(&rel_sec) else {
            return Vec::new();
        };
        let count = bytes.len() / ELF_RELOC_SIZE;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let off = i * ELF_RELOC_SIZE;
            if let (Some(offset), Some(info)) =
                (read_u32_be(bytes, off), read_u32_be(bytes, off + 4))
            {
                out.push(ElfRelocation { offset, info });
            }
        }
        out
    }
}

/// Helper for tests: builds a valid 32-bit big-endian MIPS ELF object in memory.
#[cfg(test)]
pub(crate) fn build_test_mips_elf(
    text: &[u8],
    symbols: &[(&str, u32, u32, u8, u16)],
    relocs: &[(u32, u32, u8)],
) -> Vec<u8> {
    let mut buf = Vec::new();

    // Reserve 52-byte ELF header
    buf.resize(ELF_HEADER_SIZE, 0);

    // Build .shstrtab
    let mut shstrtab = vec![0u8];
    let sh_name_shstrtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let sh_name_text = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let sh_name_strtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let sh_name_symtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let sh_name_reltext = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".rel.text\0");

    // Build .strtab and .symtab
    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    // Symbol 0: null symbol
    symtab.extend_from_slice(&[0u8; ELF_SYMBOL_SIZE]);
    for &(name, value, size, info, shndx) in symbols {
        let name_off = if name.is_empty() {
            0u32
        } else {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            off
        };
        symtab.extend_from_slice(&name_off.to_be_bytes());
        symtab.extend_from_slice(&value.to_be_bytes());
        symtab.extend_from_slice(&size.to_be_bytes());
        symtab.push(info);
        symtab.push(0);
        symtab.extend_from_slice(&shndx.to_be_bytes());
    }

    // Build .rel.text
    let mut reltext = Vec::new();
    for &(offset, sym_idx, r_type) in relocs {
        let info = (sym_idx << 8) | u32::from(r_type);
        reltext.extend_from_slice(&offset.to_be_bytes());
        reltext.extend_from_slice(&info.to_be_bytes());
    }

    let shstrtab_off = buf.len() as u32;
    buf.extend_from_slice(&shstrtab);

    let text_off = buf.len() as u32;
    buf.extend_from_slice(text);

    let strtab_off = buf.len() as u32;
    buf.extend_from_slice(&strtab);

    let symtab_off = buf.len() as u32;
    buf.extend_from_slice(&symtab);

    let reltext_off = buf.len() as u32;
    buf.extend_from_slice(&reltext);

    // Align section header table to 4 bytes
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
    let shoff = buf.len() as u32;

    let write_sh = |out: &mut Vec<u8>, name_off: u32, off: u32, size: u32| {
        out.extend_from_slice(&name_off.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_type
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_flags
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_addr
        out.extend_from_slice(&off.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_link
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_info
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_addralign
        out.extend_from_slice(&0u32.to_be_bytes()); // sh_entsize
    };

    // 0: SHT_NULL
    write_sh(&mut buf, 0, 0, 0);
    // 1: .text
    write_sh(&mut buf, sh_name_text, text_off, text.len() as u32);
    // 2: .strtab
    write_sh(&mut buf, sh_name_strtab, strtab_off, strtab.len() as u32);
    // 3: .symtab
    write_sh(&mut buf, sh_name_symtab, symtab_off, symtab.len() as u32);
    // 4: .rel.text
    write_sh(&mut buf, sh_name_reltext, reltext_off, reltext.len() as u32);
    // 5: .shstrtab
    write_sh(&mut buf, sh_name_shstrtab, shstrtab_off, shstrtab.len() as u32);

    // Fill ELF header
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS32;
    buf[5] = ELFDATA2MSB;
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&1u16.to_be_bytes()); // ET_REL
    buf[18..20].copy_from_slice(&8u16.to_be_bytes()); // EM_MIPS
    buf[32..36].copy_from_slice(&shoff.to_be_bytes());
    buf[46..48].copy_from_slice(&(ELF_SECTION_HEADER_SIZE as u16).to_be_bytes());
    buf[48..50].copy_from_slice(&6u16.to_be_bytes()); // shnum
    buf[50..52].copy_from_slice(&5u16.to_be_bytes()); // shstrndx = 5

    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_mips_elf_sections_symbols_and_relocations() {
        let text = [
            0x27, 0xBD, 0xFF, 0xE8, // addiu sp, sp, -24
            0x0C, 0x00, 0x00, 0x00, // jal 0
            0x00, 0x00, 0x00, 0x00, // nop
            0x03, 0xE0, 0x00, 0x08, // jr ra
        ];
        let elf_bytes = build_test_mips_elf(
            &text,
            &[
                ("my_func", 0, 16, (STB_GLOBAL << 4) | STT_FUNC, 1),
                ("ext_callee", 0, 0, (STB_GLOBAL << 4) | STT_NOTYPE, SHN_UNDEF),
            ],
            &[(4, 2, R_MIPS_26)],
        );

        let elf = ElfObject::parse(&elf_bytes).unwrap();
        assert_eq!(elf.num_sections(), 6);
        assert_eq!(elf.text_data().unwrap(), &text);

        let syms = elf.symbols();
        assert_eq!(syms.len(), 3); // null + 2
        assert_eq!(elf.symbol_name(&syms[1]), Some("my_func"));
        assert_eq!(syms[1].binding(), STB_GLOBAL);
        assert_eq!(syms[1].sym_type(), STT_FUNC);
        assert_eq!(syms[1].size, 16);

        let relocs = elf.text_relocations();
        assert_eq!(relocs.len(), 1);
        assert_eq!(relocs[0].offset, 4);
        assert_eq!(relocs[0].symbol_index(), 2);
        assert_eq!(relocs[0].reloc_type(), R_MIPS_26);
        assert_eq!(elf.symbol_name(&syms[relocs[0].symbol_index() as usize]), Some("ext_callee"));
    }

    #[test]
    fn rejects_invalid_or_little_endian_elf() {
        assert!(ElfObject::parse(b"not an elf").is_err());
        let mut bad = vec![0u8; 64];
        bad[0..4].copy_from_slice(&ELF_MAGIC);
        bad[4] = ELFCLASS32;
        bad[5] = 1; // little endian
        assert!(ElfObject::parse(&bad).is_err());
    }
}
