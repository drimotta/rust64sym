//! Path classification, N64 binary/ROM loading, endianness normalization,
//! and recursive symbol file discovery.

use std::fs;
use std::path::{Path, PathBuf};

use crate::crc32::crc32;

/// Default base virtual address for RAM dumps when `-h` is not specified.
pub const DEFAULT_RAM_HEADER_SIZE: u32 = 0x8000_0000;

/// Minimum byte length required for an N64 ROM image (`0x101000` bytes).
pub const MIN_N64_ROM_SIZE: usize = 0x10_1000;

/// CRC32 of CIC-NUS-6103 IPL3 bootcode (`binary[0x40..0x1000]`).
const CIC_6103_CRC: u32 = 0x0B05_0EE0;

/// CRC32 of CIC-NUS-6106 IPL3 bootcode (`binary[0x40..0x1000]`).
const CIC_6106_CRC: u32 = 0xACC8_580A;

/// Loaded N64 binary image (normalized to big-endian if a ROM image).
#[derive(Debug, Clone)]
pub struct LoadedBinary {
    pub data: Vec<u8>,
    pub header_size: u32,
    pub is_rom: bool,
}

fn path_ends_with_ascii_ignore_case(path: &Path, suffix: &str) -> bool {
    let s = path.to_string_lossy();
    if s.len() <= suffix.len() {
        return false;
    }
    s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Returns `true` if `path` has a `.a` / `.A` static library extension.
pub fn is_static_library(path: &Path) -> bool {
    path_ends_with_ascii_ignore_case(path, ".a")
}

/// Returns `true` if `path` has a `.o` / `.O` ELF object extension.
pub fn is_object_file(path: &Path) -> bool {
    path_ends_with_ascii_ignore_case(path, ".o")
}

/// Returns `true` if `path` has a `.sig` / `.SIG` signature file extension.
pub fn is_signature_file(path: &Path) -> bool {
    path_ends_with_ascii_ignore_case(path, ".sig")
}

/// Returns `true` if `path` has an N64 ROM extension (`.z64`, `.n64`, `.v64`).
pub fn is_n64_rom(path: &Path) -> bool {
    path_ends_with_ascii_ignore_case(path, ".z64")
        || path_ends_with_ascii_ignore_case(path, ".n64")
        || path_ends_with_ascii_ignore_case(path, ".v64")
}

/// Returns `true` if `path` is a `.a`, `.o`, or `.sig` file.
pub fn is_file_with_symbols(path: &Path) -> bool {
    is_static_library(path) || is_object_file(path) || is_signature_file(path)
}

/// Normalizes an N64 ROM buffer to big-endian (`.z64` byte order) in place.
///
/// Recognized magic words at offset 0:
/// - `0x80371240`: Big-endian (`.z64`) — no change
/// - `0x40123780`: Little-endian (`.n64`) — 32-bit word byte-swap
/// - `0x37804012`: Byte-swapped (`.v64`) — 16-bit halfword byte-swap
pub fn normalize_rom_endianness(data: &mut [u8]) {
    if data.len() < 4 {
        return;
    }

    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match magic {
        0x8037_1240 => {}
        0x4012_3780 => {
            for chunk in data.as_chunks_mut::<4>().0 {
                chunk.reverse();
            }
        }
        0x3780_4012 => {
            for chunk in data.as_chunks_mut::<2>().0 {
                chunk.swap(0, 1);
            }
        }
        _ => {}
    }
}

/// Computes the default header size (`entry_point - 0x1000`) from a big-endian
/// N64 ROM buffer, accounting for CIC-6103 and CIC-6106 entry point offsets.
pub fn compute_rom_header_size(data: &[u8]) -> Result<u32, String> {
    if data.len() < MIN_N64_ROM_SIZE {
        return Err(format!(
            "ROM image is too small ({} bytes, minimum {MIN_N64_ROM_SIZE})",
            data.len()
        ));
    }

    let mut entry_point = u32::from_be_bytes([data[0x08], data[0x09], data[0x0A], data[0x0B]]);
    let boot_check = crc32(&data[0x40..0x1000]);

    match boot_check {
        CIC_6103_CRC => entry_point = entry_point.wrapping_sub(0x0010_0000),
        CIC_6106_CRC => entry_point = entry_point.wrapping_sub(0x0020_0000),
        _ => {}
    }

    Ok(entry_point.wrapping_sub(0x1000))
}

/// Loads a binary (RAM dump or N64 ROM image) from `path`.
///
/// If `path` has a ROM extension (`.z64`, `.n64`, `.v64`), endianness is
/// automatically normalized to big-endian and the header size is derived from
/// the ROM entry point unless `header_size_override` is provided.
pub fn load_binary(path: &Path, header_size_override: Option<u32>) -> Result<LoadedBinary, String> {
    let mut data =
        fs::read(path).map_err(|_| format!("Failed to load '{}'", path.display()))?;
    let is_rom = is_n64_rom(path);

    let header_size = if is_rom {
        if data.len() < MIN_N64_ROM_SIZE {
            return Err(format!("Failed to load '{}'", path.display()));
        }
        normalize_rom_endianness(&mut data);
        match header_size_override {
            Some(override_val) => override_val,
            None => compute_rom_header_size(&data)?,
        }
    } else {
        header_size_override.unwrap_or(DEFAULT_RAM_HEADER_SIZE)
    };

    Ok(LoadedBinary {
        data,
        header_size,
        is_rom,
    })
}

/// Collects symbol-bearing files (`.sig`, `.a`, `.o`) from a file or directory
/// tree, skipping hidden directories whose names start with `.`.
pub fn collect_symbol_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if is_file_with_symbols(path) && path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }

    if !path.is_dir() {
        return Err(format!(
            "{} is neither a directory or file with symbols.",
            path.display()
        ));
    }

    let mut files = Vec::new();
    collect_symbol_files_recursive(path, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_symbol_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("Failed to read directory '{}': {err}", dir.display()))?;

    for entry in entries {
        let entry = entry.map_err(|err| format!("Failed to read directory entry: {err}"))?;
        let file_name = entry.file_name();
        let entry_path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("Failed to inspect '{}': {err}", entry_path.display()))?;

        if file_type.is_dir() {
            if file_name.to_string_lossy().starts_with('.') {
                continue;
            }
            collect_symbol_files_recursive(&entry_path, out)?;
        } else if file_type.is_file() && is_file_with_symbols(&entry_path) {
            out.push(entry_path);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rust64sym_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn classifies_extensions_case_insensitively() {
        assert!(is_n64_rom(Path::new("game.z64")));
        assert!(is_n64_rom(Path::new("game.N64")));
        assert!(is_n64_rom(Path::new("game.v64")));
        assert!(!is_n64_rom(Path::new(".z64")));
        assert!(!is_n64_rom(Path::new("ram.bin")));

        assert!(is_static_library(Path::new("libultra.a")));
        assert!(is_static_library(Path::new("LIB.A")));
        assert!(!is_static_library(Path::new(".a")));

        assert!(is_object_file(Path::new("foo.o")));
        assert!(is_object_file(Path::new("FOO.O")));
        assert!(!is_object_file(Path::new(".o")));

        assert!(is_signature_file(Path::new("builtin.sig")));
        assert!(is_signature_file(Path::new("TEST.SIG")));
        assert!(!is_signature_file(Path::new(".sig")));

        assert!(is_file_with_symbols(Path::new("a.sig")));
        assert!(is_file_with_symbols(Path::new("a.o")));
        assert!(is_file_with_symbols(Path::new("a.a")));
        assert!(!is_file_with_symbols(Path::new("a.txt")));
    }

    #[test]
    fn normalizes_z64_v64_and_n64_endianness() {
        let canonical = vec![0x80, 0x37, 0x12, 0x40, 0x11, 0x22, 0x33, 0x44];

        let mut z64 = canonical.clone();
        normalize_rom_endianness(&mut z64);
        assert_eq!(z64, canonical);

        // .n64 (32-bit little-endian word-swapped)
        let mut n64 = vec![0x40, 0x12, 0x37, 0x80, 0x44, 0x33, 0x22, 0x11];
        normalize_rom_endianness(&mut n64);
        assert_eq!(n64, canonical);

        // .v64 (16-bit byte-swapped)
        let mut v64 = vec![0x37, 0x80, 0x40, 0x12, 0x22, 0x11, 0x44, 0x33];
        normalize_rom_endianness(&mut v64);
        assert_eq!(v64, canonical);
    }

    #[test]
    fn loads_ram_dump_with_default_and_overridden_header_size() {
        let dir = unique_temp_dir("ram");
        let ram_path = dir.join("dump.bin");
        fs::write(&ram_path, [0x01, 0x02, 0x03, 0x04]).unwrap();

        let loaded = load_binary(&ram_path, None).unwrap();
        assert!(!loaded.is_rom);
        assert_eq!(loaded.header_size, 0x8000_0000);
        assert_eq!(loaded.data, vec![0x01, 0x02, 0x03, 0x04]);

        let overridden = load_binary(&ram_path, Some(0x8010_0000)).unwrap();
        assert_eq!(overridden.header_size, 0x8010_0000);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn loads_rom_detects_entry_point_and_swaps_v64() {
        let dir = unique_temp_dir("rom");
        let rom_path = dir.join("test.v64");

        // Build a minimal big-endian ROM image, then byte-swap to .v64
        let mut rom = vec![0u8; MIN_N64_ROM_SIZE];
        rom[0..4].copy_from_slice(&0x8037_1240u32.to_be_bytes());
        rom[8..12].copy_from_slice(&0x8024_6000u32.to_be_bytes());
        for chunk in rom.as_chunks_mut::<2>().0 {
            chunk.swap(0, 1);
        }
        fs::write(&rom_path, &rom).unwrap();

        let loaded = load_binary(&rom_path, None).unwrap();
        assert!(loaded.is_rom);
        assert_eq!(&loaded.data[0..4], &0x8037_1240u32.to_be_bytes());
        assert_eq!(loaded.header_size, 0x8024_5000);

        // Even with header size override, ROM endianness must still be normalized
        let overridden = load_binary(&rom_path, Some(0x8000_0000)).unwrap();
        assert_eq!(&overridden.data[0..4], &0x8037_1240u32.to_be_bytes());
        assert_eq!(overridden.header_size, 0x8000_0000);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_undersized_rom() {
        let dir = unique_temp_dir("small_rom");
        let rom_path = dir.join("tiny.z64");
        fs::write(&rom_path, vec![0u8; 64]).unwrap();

        assert!(load_binary(&rom_path, None).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collects_symbol_files_recursively_skipping_dot_dirs() {
        let dir = unique_temp_dir("tree");
        let sub = dir.join("sub");
        let hidden = dir.join(".hidden");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&hidden).unwrap();

        let sig_file = dir.join("a.sig");
        let obj_file = sub.join("b.o");
        let lib_file = sub.join("c.a");
        let ignored = dir.join("readme.md");
        let hidden_sig = hidden.join("secret.sig");

        fs::write(&sig_file, "").unwrap();
        fs::write(&obj_file, "").unwrap();
        fs::write(&lib_file, "").unwrap();
        fs::write(&ignored, "").unwrap();
        fs::write(&hidden_sig, "").unwrap();

        let collected = collect_symbol_files(&dir).unwrap();
        assert_eq!(collected, vec![sig_file.clone(), obj_file, lib_file]);

        let single = collect_symbol_files(&sig_file).unwrap();
        assert_eq!(single, vec![sig_file]);

        assert!(collect_symbol_files(&ignored).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
