//! Core N64 symbol scanning engine matching `n64sym/src/n64sym.cpp`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::IsTerminal;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::ar::ArArchive;
use crate::builtin_signatures::load_builtin_signatures;
use crate::crc32::crc32;
use crate::elf::{
    ElfObject, ElfRelocation, R_MIPS_26, R_MIPS_HI16, R_MIPS_LO16, SHN_UNDEF, STB_GLOBAL,
    STT_NOTYPE,
};
use crate::file_utils::{
    collect_symbol_files, is_object_file, is_signature_file, is_static_library, LoadedBinary,
};
use crate::signature::{RelocType, SignatureFile, SignatureSymbol};

/// MIPS `jr $ra` instruction opcode.
const MIPS_JR_RA: u32 = 0x03E0_0008;

/// Minimum partial match byte length for ELF object matching (matching `n64sym`).
const MIN_ELF_PARTIAL_MATCH_BYTES: usize = 32;

/// A single identified symbol and its resolved virtual address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub address: u32,
    pub size: u32,
    pub name: String,
}

/// Options controlling a scan run.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub use_builtin_signatures: bool,
    pub lib_paths: Vec<std::path::PathBuf>,
    pub thorough_scan: bool,
    pub verbose: bool,
}

/// Accumulates deduplicated search results (first match per non-zero address wins).
#[derive(Debug, Default)]
pub struct ResultCollector {
    seen_addresses: HashSet<u32>,
    results: Vec<SearchResult>,
}

impl ResultCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `result` unless `address == 0` or `address` was already recorded.
    pub fn add(&mut self, result: SearchResult) -> bool {
        if result.address == 0 || !self.seen_addresses.insert(result.address) {
            return false;
        }
        self.results.push(result);
        true
    }

    /// Extends the collector with an iterator of results in order.
    pub fn extend<I: IntoIterator<Item = SearchResult>>(&mut self, iter: I) {
        for r in iter {
            self.add(r);
        }
    }

    /// Consumes the collector and returns results sorted by ascending address.
    pub fn into_sorted_vec(mut self) -> Vec<SearchResult> {
        self.results.sort_by_key(|r| r.address);
        self.results
    }
}

/// Scans `binary` for likely MIPS function entry offsets:
/// - `jr $ra` (`0x03E00008`) followed at `+8` by a non-zero word
/// - `addiu $sp, $sp, -n` (`0x27BDxxxx` where `xxxx` as signed `i16` is `< 0`)
///
/// Returns offsets sorted ascending and deduplicated.
pub fn find_likely_function_offsets(binary: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut i = 0usize;

    while i + 4 <= binary.len() {
        let word = u32::from_be_bytes([binary[i], binary[i + 1], binary[i + 2], binary[i + 3]]);

        // JR RA (+ 8)
        if word == MIPS_JR_RA && i + 12 <= binary.len() {
            let next_fn_word = &binary[i + 8..i + 12];
            if next_fn_word != [0, 0, 0, 0] {
                offsets.push(i + 8);
            }
        }

        // ADDIU SP, SP, -n
        if (word & 0xFFFF_0000) == 0x27BD_0000 && ((word & 0xFFFF) as i16) < 0 {
            offsets.push(i);
        }

        i += 4;
    }

    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// Builds a map `crc32(&binary[off..off+8]) -> sorted Vec<off>` for only those
/// `crcA` digests present in `wanted_crc_a`, across the provided offsets.
fn build_crc_a_index_from_offsets(
    binary: &[u8],
    offsets: &[usize],
    wanted_crc_a: &HashSet<u32>,
) -> HashMap<u32, Vec<usize>> {
    let mut index: HashMap<u32, Vec<usize>> = HashMap::new();
    if wanted_crc_a.is_empty() {
        return index;
    }

    for &off in offsets {
        if off + 8 <= binary.len() {
            let h = crc32(&binary[off..off + 8]);
            if wanted_crc_a.contains(&h) {
                index.entry(h).or_default().push(off);
            }
        }
    }

    index
}

/// Builds a map `crc32(&binary[off..off+8]) -> sorted Vec<off>` over every
/// 4-byte aligned offset in `binary` in parallel, filtering to `wanted_crc_a`.
fn build_thorough_crc_a_index(
    binary: &[u8],
    wanted_crc_a: &HashSet<u32>,
) -> HashMap<u32, Vec<usize>> {
    if wanted_crc_a.is_empty() || binary.len() < 8 {
        return HashMap::new();
    }

    let num_words = (binary.len() - 8) / 4 + 1;
    let num_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(num_words.max(1));

    let chunk_words = num_words.div_ceil(num_threads);

    let partials: Vec<HashMap<u32, Vec<usize>>> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_threads);
        for t in 0..num_threads {
            let start_word = t * chunk_words;
            if start_word >= num_words {
                break;
            }
            let end_word = ((t + 1) * chunk_words).min(num_words);
            handles.push(s.spawn(move || {
                let mut local: HashMap<u32, Vec<usize>> = HashMap::new();
                for w in start_word..end_word {
                    let off = w * 4;
                    let h = crc32(&binary[off..off + 8]);
                    if wanted_crc_a.contains(&h) {
                        local.entry(h).or_default().push(off);
                    }
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Merge chunks in ascending order so every Vec<usize> stays sorted ascending
    let mut merged: HashMap<u32, Vec<usize>> = HashMap::new();
    for partial in partials {
        for (k, mut v) in partial {
            merged.entry(k).or_default().append(&mut v);
        }
    }
    merged
}

/// Extracts the matched symbol result and all resolved relocation results for
/// a confirmed signature match at `offset` in `binary`.
fn extract_signature_match_results(
    binary: &[u8],
    header_size: u32,
    symbol: &SignatureSymbol,
    offset: usize,
) -> Vec<SearchResult> {
    let mut out = Vec::with_capacity(1 + symbol.relocs.len());
    out.push(SearchResult {
        address: header_size.wrapping_add(offset as u32),
        size: symbol.size,
        name: symbol.name.clone(),
    });

    #[derive(Default)]
    struct RelocAccum {
        address: u32,
        have_hi16: bool,
    }

    // Use BTreeMap to match C++ std::map deterministic lexicographical order
    let mut reloc_map: BTreeMap<&str, RelocAccum> = BTreeMap::new();

    for reloc in &symbol.relocs {
        let pos = offset + reloc.offset as usize;
        if pos + 4 > binary.len() {
            continue;
        }
        let opcode =
            u32::from_be_bytes([binary[pos], binary[pos + 1], binary[pos + 2], binary[pos + 3]]);

        match reloc.reloc_type {
            RelocType::MipsHi16 => {
                let entry = reloc_map.entry(reloc.name.as_str()).or_default();
                entry.have_hi16 = true;
                entry.address = (opcode & 0x0000_FFFF) << 16;
            }
            RelocType::MipsLo16 => {
                if let Some(entry) = reloc_map.get_mut(reloc.name.as_str()) {
                    let lo_signed = ((opcode & 0x0000_FFFF) as i16) as i32 as u32;
                    entry.address = entry.address.wrapping_add(lo_signed);
                }
            }
            RelocType::Mips26 => {
                let entry = reloc_map.entry(reloc.name.as_str()).or_default();
                entry.address = (header_size & 0xF000_0000) | ((opcode & 0x03FF_FFFF) << 2);
            }
        }
    }

    for (name, acc) in reloc_map {
        out.push(SearchResult {
            address: acc.address,
            size: 0,
            name: name.to_string(),
        });
    }

    out
}

/// Finds the first matching offset for `symbol`, checking `likely_offsets` first
/// and falling back to all 4-byte aligned offsets when `thorough_scan` is `true`.
fn find_symbol_match(
    binary: &[u8],
    symbol: &SignatureSymbol,
    likely_offsets: &[usize],
    likely_crc_a: &HashMap<u32, Vec<usize>>,
    thorough_crc_a: Option<&HashMap<u32, Vec<usize>>>,
    thorough_scan: bool,
) -> Option<usize> {
    let sym_size = symbol.size as usize;
    if sym_size == 0 || sym_size > binary.len() {
        return None;
    }

    // Phase 1: check likely function offsets
    if symbol.has_raw_crc_a() {
        if let Some(candidates) = likely_crc_a.get(&symbol.crc_a) {
            for &off in candidates {
                if off + sym_size <= binary.len() && symbol.matches(&binary[off..]) {
                    return Some(off);
                }
            }
        }
    } else {
        for &off in likely_offsets {
            if off + sym_size <= binary.len() && symbol.matches(&binary[off..]) {
                return Some(off);
            }
        }
    }

    // Phase 2: thorough scan across all 4-byte aligned offsets
    if thorough_scan {
        if symbol.has_raw_crc_a() {
            if let Some(thorough_idx) = thorough_crc_a {
                if let Some(candidates) = thorough_idx.get(&symbol.crc_a) {
                    for &off in candidates {
                        if off + sym_size <= binary.len() && symbol.matches(&binary[off..]) {
                            return Some(off);
                        }
                    }
                }
            }
        } else {
            let max_off = binary.len() - sym_size;
            let mut off = 0usize;
            while off <= max_off {
                if symbol.matches(&binary[off..]) {
                    return Some(off);
                }
                off += 4;
            }
        }
    }

    None
}

/// Scans `binary` against all symbols in `sig_file`, adding results to `collector`.
pub fn scan_signature_file(
    binary: &[u8],
    header_size: u32,
    likely_offsets: &[usize],
    sig_file: &SignatureFile,
    thorough_scan: bool,
    status_label: Option<&str>,
    collector: &mut ResultCollector,
) {
    if sig_file.is_empty() {
        return;
    }

    let wanted_crc_a: HashSet<u32> = sig_file
        .symbols
        .iter()
        .filter(|s| s.has_raw_crc_a())
        .map(|s| s.crc_a)
        .collect();

    let likely_crc_a = build_crc_a_index_from_offsets(binary, likely_offsets, &wanted_crc_a);
    let thorough_crc_a = if thorough_scan {
        Some(build_thorough_crc_a_index(binary, &wanted_crc_a))
    } else {
        None
    };

    let show_progress = status_label.is_some() && std::io::stderr().is_terminal();
    let total = sig_file.symbols.len();
    let completed = AtomicUsize::new(0);

    let num_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(total.max(1));

    let chunk_size = total.div_ceil(num_threads);

    // Run parallel matching while preserving exact symbol-index ordering of results
    let per_chunk_matches: Vec<Vec<(usize, usize)>> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_threads);
        for chunk_idx in 0..num_threads {
            let start = chunk_idx * chunk_size;
            if start >= total {
                break;
            }
            let end = ((chunk_idx + 1) * chunk_size).min(total);
            let symbols_slice = &sig_file.symbols[start..end];
            let likely_ref = &likely_crc_a;
            let thorough_ref = thorough_crc_a.as_ref();
            let completed_ref = &completed;

            handles.push(s.spawn(move || {
                let mut matches = Vec::new();
                for (local_i, sym) in symbols_slice.iter().enumerate() {
                    if let Some(off) = find_symbol_match(
                        binary,
                        sym,
                        likely_offsets,
                        likely_ref,
                        thorough_ref,
                        thorough_scan,
                    ) {
                        matches.push((start + local_i, off));
                    }
                    if show_progress {
                        let done = completed_ref.fetch_add(1, Ordering::Relaxed) + 1;
                        if done == total || done.is_multiple_of(256) {
                            let pct = (done * 100) / total;
                            if let Some(label) = status_label {
                                eprint!("\r[{pct:3}%] {label}");
                            }
                        }
                    }
                }
                matches
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    if show_progress {
        if let Some(label) = status_label {
            let width = 7 + label.len();
            eprint!("\r{:width$}\r", "", width = width);
        }
    }

    for chunk_matches in per_chunk_matches {
        for (sym_idx, offset) in chunk_matches {
            let sym = &sig_file.symbols[sym_idx];
            let results = extract_signature_match_results(binary, header_size, sym, offset);
            collector.extend(results);
        }
    }
}

/// Tests an ELF `.text` section against `block` at a single candidate location,
/// returning `(is_full_match, bytes_matched)`.
pub fn test_elf_object_text(
    text_data: &[u8],
    relocations: &[ElfRelocation],
    block: &[u8],
) -> (bool, usize) {
    let text_size = text_data.len();
    if block.len() < text_size {
        return (false, 0);
    }

    if relocations.is_empty() {
        return if text_data == &block[..text_size] {
            (true, text_size)
        } else {
            (false, 0)
        };
    }

    let mut cur_rel_idx = 0usize;
    let mut i = 0usize;

    while i + 4 <= text_size {
        while cur_rel_idx < relocations.len() && (relocations[cur_rel_idx].offset as usize) < i {
            cur_rel_idx += 1;
        }

        if cur_rel_idx < relocations.len() && (relocations[cur_rel_idx].offset as usize) == i {
            // Do not count a relocated word whose top byte is 0x00 (e.g. NOP)
            if block[i] == 0x00 {
                return (false, i);
            }
            // Only compare the top 6 opcode bits
            if (text_data[i] & 0xFC) != (block[i] & 0xFC) {
                return (false, i);
            }
            cur_rel_idx += 1;
            i += 4;
            continue;
        }

        if text_data[i..i + 4] != block[i..i + 4] {
            return (false, i);
        }
        i += 4;
    }

    (true, text_size)
}

/// Scans `binary` against a single 32-bit big-endian MIPS ELF object buffer.
pub fn scan_elf_object(
    binary: &[u8],
    header_size: u32,
    elf_bytes: &[u8],
    source_label: &str,
    verbose: bool,
) -> Vec<SearchResult> {
    let Ok(elf) = ElfObject::parse(elf_bytes) else {
        return Vec::new();
    };
    let Some(text_data) = elf.text_data() else {
        return Vec::new();
    };
    let text_size = text_data.len();
    if text_size == 0 || text_size > binary.len() {
        return Vec::new();
    }

    let mut relocations = elf.text_relocations();
    relocations.sort_by_key(|r| r.offset);

    let max_addr = binary.len() - text_size;
    let mut full_match = false;
    let mut matched_addr = 0usize;
    let mut best_partial_len = 0usize;

    let mut addr = 0usize;
    while addr <= max_addr {
        let block = &binary[addr..addr + text_size];
        let (is_full, matched_bytes) = test_elf_object_text(text_data, &relocations, block);
        if is_full {
            full_match = true;
            matched_addr = addr;
            break;
        } else if matched_bytes > best_partial_len {
            best_partial_len = matched_bytes;
            matched_addr = addr;
        }
        addr += 4;
    }

    let max_text_offset = if full_match {
        if verbose {
            eprintln!("{source_label}: complete match");
        }
        None
    } else if best_partial_len >= MIN_ELF_PARTIAL_MATCH_BYTES {
        if verbose {
            eprintln!("{source_label}: partial match (0x{best_partial_len:02X} bytes)");
        }
        Some(best_partial_len)
    } else {
        return Vec::new();
    };

    let mut results = Vec::new();
    let symbols = elf.symbols();

    // Add ELF global symbols in reverse order (matching n64sym.cpp)
    for sym in symbols.iter().rev() {
        if sym.binding() == STB_GLOBAL
            && sym.sym_type() != STT_NOTYPE
            && sym.section_index != SHN_UNDEF
            && sym.size > 0
        {
            if let Some(max_off) = max_text_offset {
                if (sym.value as usize) >= max_off {
                    continue;
                }
            }
            if let Some(name) = elf.symbol_name(sym) {
                results.push(SearchResult {
                    address: header_size
                        .wrapping_add(matched_addr as u32)
                        .wrapping_add(sym.value),
                    size: sym.size,
                    name: name.to_string(),
                });
            }
        }
    }

    // Add relocation results from matched block
    let matched_block = &binary[matched_addr..matched_addr + text_size];
    for (idx, reloc) in relocations.iter().enumerate() {
        let text_off = reloc.offset as usize;
        if let Some(max_off) = max_text_offset {
            if text_off >= max_off {
                continue;
            }
        }
        if text_off + 4 > matched_block.len() {
            continue;
        }

        let opcode = u32::from_be_bytes([
            matched_block[text_off],
            matched_block[text_off + 1],
            matched_block[text_off + 2],
            matched_block[text_off + 3],
        ]);
        let rel_type = reloc.reloc_type();

        // MIPS J (0x02) or JAL (0x03) target relocation
        if rel_type == R_MIPS_26 && ((opcode >> 26) == 0x02 || (opcode >> 26) == 0x03) {
            let target = (header_size & 0xF000_0000) | ((opcode & 0x03FF_FFFF) << 2);
            let name = if reloc.symbol_index() == 1 {
                format!("__{text_off:04X}").replace('.', "_")
            } else {
                symbols
                    .get(reloc.symbol_index() as usize)
                    .and_then(|s| elf.symbol_name(s))
                    .unwrap_or("")
                    .to_string()
            };
            if !name.is_empty() {
                results.push(SearchResult {
                    address: target,
                    size: 0,
                    name,
                });
            }
        } else if rel_type == R_MIPS_LO16 && idx > 0 {
            let prev = &relocations[idx - 1];
            if prev.reloc_type() == R_MIPS_HI16 && verbose {
                let prev_off = prev.offset as usize;
                if prev_off + 4 <= matched_block.len() {
                    let upper = u32::from_be_bytes([
                        matched_block[prev_off],
                        matched_block[prev_off + 1],
                        matched_block[prev_off + 2],
                        matched_block[prev_off + 3],
                    ]);
                    let sym_name = symbols
                        .get(reloc.symbol_index() as usize)
                        .and_then(|s| elf.symbol_name(s))
                        .unwrap_or("");
                    eprintln!(
                        "{:04X}{:04X},data,{sym_name}",
                        upper & 0xFFFF,
                        opcode & 0xFFFF
                    );
                }
            }
        }
    }

    results
}

/// Scans `binary` against all `.o` members inside a GNU `.a` static library
/// using worker threads while preserving deterministic archive member order.
pub fn scan_static_library(
    binary: &[u8],
    header_size: u32,
    archive_path: &Path,
    verbose: bool,
    collector: &mut ResultCollector,
) -> Result<(), String> {
    let archive = ArArchive::load(archive_path)?;
    let obj_members: Vec<_> = archive
        .members()
        .into_iter()
        .filter(|m| is_object_file(Path::new(&m.identifier)))
        .collect();

    if obj_members.is_empty() {
        return Ok(());
    }

    let num_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(obj_members.len());
    let chunk_size = obj_members.len().div_ceil(num_threads);
    let archive_display = archive_path.display().to_string();

    let per_chunk_results: Vec<Vec<SearchResult>> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_threads);
        for chunk_idx in 0..num_threads {
            let start = chunk_idx * chunk_size;
            if start >= obj_members.len() {
                break;
            }
            let end = ((chunk_idx + 1) * chunk_size).min(obj_members.len());
            let slice = &obj_members[start..end];
            let archive_label = archive_display.as_str();

            handles.push(s.spawn(move || {
                let mut local = Vec::new();
                for member in slice {
                    let label = format!("{archive_label}:{}", member.identifier);
                    local.extend(scan_elf_object(
                        binary,
                        header_size,
                        member.data,
                        &label,
                        verbose,
                    ));
                }
                local
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for chunk in per_chunk_results {
        collector.extend(chunk);
    }

    Ok(())
}

/// Executes a full symbol identification scan over `loaded` using `options` and
/// returns the deduplicated, address-sorted symbol list.
pub fn run_scan(loaded: &LoadedBinary, options: &ScanOptions) -> Result<Vec<SearchResult>, String> {
    let likely_offsets = find_likely_function_offsets(&loaded.data);
    let mut collector = ResultCollector::new();

    if options.use_builtin_signatures {
        let builtin_sigs = load_builtin_signatures()?;
        scan_signature_file(
            &loaded.data,
            loaded.header_size,
            &likely_offsets,
            &builtin_sigs,
            options.thorough_scan,
            Some("(built-in signatures)"),
            &mut collector,
        );
    }

    for lib_path in &options.lib_paths {
        let files = match collect_symbol_files(lib_path) {
            Ok(f) => f,
            Err(msg) => {
                eprintln!("{msg}");
                continue;
            }
        };

        for file_path in files {
            if is_signature_file(&file_path) {
                if let Ok(sig_file) = SignatureFile::load(&file_path) {
                    let label = file_path.display().to_string();
                    scan_signature_file(
                        &loaded.data,
                        loaded.header_size,
                        &likely_offsets,
                        &sig_file,
                        options.thorough_scan,
                        Some(&label),
                        &mut collector,
                    );
                }
            } else if is_object_file(&file_path) {
                if let Ok(elf_bytes) = ElfObject::load_file_bytes(&file_path) {
                    let label = file_path.display().to_string();
                    if options.verbose {
                        eprintln!("{label}");
                    }
                    let results = scan_elf_object(
                        &loaded.data,
                        loaded.header_size,
                        &elf_bytes,
                        &label,
                        options.verbose,
                    );
                    collector.extend(results);
                }
            } else if is_static_library(&file_path) {
                let _ = scan_static_library(
                    &loaded.data,
                    loaded.header_size,
                    &file_path,
                    options.verbose,
                    &mut collector,
                );
            }
        }
    }

    Ok(collector.into_sorted_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ar::build_test_ar;
    use crate::elf::{build_test_mips_elf, STT_FUNC};
    use crate::signature::{strip_relocated_word, SignatureReloc};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn detects_likely_function_offsets_from_jr_ra_and_addiu_sp() {
        let mut bin = Vec::new();
        // 0x00: jr ra
        bin.extend_from_slice(&0x03E0_0008u32.to_be_bytes());
        // 0x04: nop (delay slot)
        bin.extend_from_slice(&0x0000_0000u32.to_be_bytes());
        // 0x08: non-zero start of next function (e.g. or v0, a0, zero) -> should detect 0x08
        bin.extend_from_slice(&0x0080_1025u32.to_be_bytes());
        // 0x0C: jr ra
        bin.extend_from_slice(&0x03E0_0008u32.to_be_bytes());
        // 0x10: nop
        bin.extend_from_slice(&0x0000_0000u32.to_be_bytes());
        // 0x14: 0x00000000 padding -> should NOT detect 0x14
        bin.extend_from_slice(&0x0000_0000u32.to_be_bytes());
        // 0x18: addiu sp, sp, +0x20 (positive) -> should NOT detect 0x18
        bin.extend_from_slice(&0x27BD_0020u32.to_be_bytes());
        // 0x1C: addiu sp, sp, -0x20 (negative 0xFFE0) -> should detect 0x1C
        bin.extend_from_slice(&0x27BD_FFE0u32.to_be_bytes());

        let offsets = find_likely_function_offsets(&bin);
        assert_eq!(offsets, vec![0x08, 0x1C]);
    }

    #[test]
    fn signature_scan_resolves_hi16_signed_lo16_and_targ26_relocations() {
        // Place a function at offset 0x20 with addiu sp, sp, -0x18 prologue
        let mut binary = vec![0u8; 0x80];
        let fn_offset = 0x20usize;

        let insns: [u32; 5] = [
            0x27BD_FFE8, // 0x00: addiu sp, sp, -24
            0x0C00_4000, // 0x04: jal 0x80010000 (target = 0x004000 << 2 = 0x00010000)
            0x0000_0000, // 0x08: nop
            0x3C04_8005, // 0x0C: lui a0, 0x8005 (hi16)
            0x2484_FF00, // 0x10: addiu a0, a0, -256 (lo16 -> 0x80050000 + -256 = 0x8004FF00)
        ];

        for (i, w) in insns.iter().enumerate() {
            binary[fn_offset + i * 4..fn_offset + (i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }

        // Compute expected stripped CRCs
        let mut stripped = [0u8; 20];
        stripped[0..4].copy_from_slice(&insns[0].to_be_bytes());
        stripped[4..8].copy_from_slice(&strip_relocated_word(
            insns[1].to_be_bytes(),
            RelocType::Mips26,
        ));
        stripped[8..12].copy_from_slice(&insns[2].to_be_bytes());
        stripped[12..16].copy_from_slice(&strip_relocated_word(
            insns[3].to_be_bytes(),
            RelocType::MipsHi16,
        ));
        stripped[16..20].copy_from_slice(&strip_relocated_word(
            insns[4].to_be_bytes(),
            RelocType::MipsLo16,
        ));

        let sig_file = SignatureFile {
            symbols: vec![SignatureSymbol {
                name: "osTestFunc".to_string(),
                size: 20,
                crc_a: crc32(&stripped[..8]),
                crc_b: crc32(&stripped),
                relocs: vec![
                    SignatureReloc {
                        name: "osCallee".to_string(),
                        reloc_type: RelocType::Mips26,
                        offset: 0x04,
                    },
                    SignatureReloc {
                        name: "__osGlobalVar".to_string(),
                        reloc_type: RelocType::MipsHi16,
                        offset: 0x0C,
                    },
                    SignatureReloc {
                        name: "__osGlobalVar".to_string(),
                        reloc_type: RelocType::MipsLo16,
                        offset: 0x10,
                    },
                ],
            }],
        };

        let likely = find_likely_function_offsets(&binary);
        assert!(likely.contains(&fn_offset));

        let mut collector = ResultCollector::new();
        scan_signature_file(
            &binary,
            0x8000_0000,
            &likely,
            &sig_file,
            false,
            None,
            &mut collector,
        );
        let results = collector.into_sorted_vec();

        assert_eq!(
            results,
            vec![
                SearchResult {
                    address: 0x8000_0020,
                    size: 20,
                    name: "osTestFunc".to_string(),
                },
                SearchResult {
                    address: 0x8001_0000,
                    size: 0,
                    name: "osCallee".to_string(),
                },
                SearchResult {
                    address: 0x8004_FF00,
                    size: 0,
                    name: "__osGlobalVar".to_string(),
                },
            ]
        );
    }

    #[test]
    fn thorough_scan_finds_leaf_function_missed_by_fast_scan() {
        // A leaf function at offset 0x10 with no addiu sp,-n and no preceding jr ra
        let leaf: [u8; 12] = [
            0x00, 0x85, 0x10, 0x21, // addu v0, a0, a1
            0x03, 0xE0, 0x00, 0x08, // jr ra
            0x00, 0x00, 0x00, 0x00, // nop
        ];
        let mut binary = vec![0u8; 0x40];
        binary[0x10..0x1C].copy_from_slice(&leaf);

        let sig_file = SignatureFile {
            symbols: vec![SignatureSymbol {
                name: "leaf_add".to_string(),
                size: 12,
                crc_a: crc32(&leaf[..8]),
                crc_b: crc32(&leaf),
                relocs: vec![],
            }],
        };

        let likely = find_likely_function_offsets(&binary);
        assert!(likely.is_empty());

        // Fast scan should not find it
        let mut fast = ResultCollector::new();
        scan_signature_file(&binary, 0x8000_0000, &likely, &sig_file, false, None, &mut fast);
        assert!(fast.into_sorted_vec().is_empty());

        // Thorough scan must find it
        let mut thorough = ResultCollector::new();
        scan_signature_file(&binary, 0x8000_0000, &likely, &sig_file, true, None, &mut thorough);
        assert_eq!(
            thorough.into_sorted_vec(),
            vec![SearchResult {
                address: 0x8000_0010,
                size: 12,
                name: "leaf_add".to_string(),
            }]
        );
    }

    #[test]
    fn deduplicates_addresses_keeping_first_and_skips_zero() {
        let mut c = ResultCollector::new();
        assert!(!c.add(SearchResult {
            address: 0,
            size: 0,
            name: "null".into(),
        }));
        assert!(c.add(SearchResult {
            address: 0x8000_2000,
            size: 16,
            name: "first".into(),
        }));
        assert!(!c.add(SearchResult {
            address: 0x8000_2000,
            size: 32,
            name: "duplicate".into(),
        }));
        assert!(c.add(SearchResult {
            address: 0x8000_1000,
            size: 8,
            name: "earlier".into(),
        }));

        let sorted = c.into_sorted_vec();
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].name, "earlier");
        assert_eq!(sorted[1].name, "first");
    }

    #[test]
    fn scans_elf_object_and_ar_static_library() {
        let elf_text = [
            0x27, 0xBD, 0xFF, 0xE8, // addiu sp, sp, -24
            0x0C, 0x00, 0x00, 0x00, // jal 0 (relocated)
            0x00, 0x00, 0x00, 0x00, // nop
            0x03, 0xE0, 0x00, 0x08, // jr ra
        ];
        let elf_bytes = build_test_mips_elf(
            &elf_text,
            &[
                ("elf_func", 0, 16, (STB_GLOBAL << 4) | STT_FUNC, 1),
                ("elf_callee", 0, 0, (STB_GLOBAL << 4) | STT_NOTYPE, SHN_UNDEF),
            ],
            &[(4, 2, R_MIPS_26)],
        );

        // Linked binary contains elf_func at 0x40 with jal 0x8002_0000 (0x0C00_8000)
        let mut binary = vec![0u8; 0x80];
        binary[0x40..0x50].copy_from_slice(&elf_text);
        binary[0x44..0x48].copy_from_slice(&0x0C00_8000u32.to_be_bytes());

        // Test direct ELF scanning
        let results = scan_elf_object(&binary, 0x8000_0000, &elf_bytes, "test.o", false);
        assert_eq!(
            results,
            vec![
                SearchResult {
                    address: 0x8000_0040,
                    size: 16,
                    name: "elf_func".to_string(),
                },
                SearchResult {
                    address: 0x8002_0000,
                    size: 0,
                    name: "elf_callee".to_string(),
                },
            ]
        );

        // Test scanning via .a archive
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rust64sym_ar_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ar_path = dir.join("libtest.a");
        fs::write(&ar_path, build_test_ar(&[("test.o", &elf_bytes)])).unwrap();

        let mut collector = ResultCollector::new();
        scan_static_library(&binary, 0x8000_0000, &ar_path, false, &mut collector).unwrap();
        let ar_results = collector.into_sorted_vec();
        assert_eq!(ar_results.len(), 2);
        assert_eq!(ar_results[0].name, "elf_func");
        assert_eq!(ar_results[1].name, "elf_callee");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn indexed_scan_matches_bruteforce_reference_in_fast_and_thorough_modes() {
        let mut binary = vec![0u8; 0x100];
        // Function 1 at 0x20 with addiu sp, sp, -0x10 (likely offset, raw crcA)
        let f1: [u8; 12] = [
            0x27, 0xBD, 0xFF, 0xF0, // addiu sp, sp, -16
            0x00, 0x85, 0x10, 0x21, // addu v0, a0, a1
            0x03, 0xE0, 0x00, 0x08, // jr ra
        ];
        // Function 2 at 0x60 leaf function (not likely offset, raw crcA)
        let f2: [u8; 12] = [
            0x00, 0xA4, 0x10, 0x23, // subu v0, a1, a0
            0x03, 0xE0, 0x00, 0x08, // jr ra
            0x00, 0x00, 0x00, 0x00, // nop
        ];
        binary[0x20..0x2C].copy_from_slice(&f1);
        binary[0x60..0x6C].copy_from_slice(&f2);

        let sig_file = SignatureFile {
            symbols: vec![
                SignatureSymbol {
                    name: "f1".into(),
                    size: 12,
                    crc_a: crc32(&f1[..8]),
                    crc_b: crc32(&f1),
                    relocs: vec![],
                },
                SignatureSymbol {
                    name: "f2".into(),
                    size: 12,
                    crc_a: crc32(&f2[..8]),
                    crc_b: crc32(&f2),
                    relocs: vec![],
                },
            ],
        };

        let likely = find_likely_function_offsets(&binary);
        for thorough in [false, true] {
            let mut indexed = ResultCollector::new();
            scan_signature_file(
                &binary,
                0x8000_0000,
                &likely,
                &sig_file,
                thorough,
                None,
                &mut indexed,
            );

            // Brute-force reference matching n64sym.cpp directly
            let mut brute = ResultCollector::new();
            for sym in &sig_file.symbols {
                let mut found = None;
                for &off in &likely {
                    if off + sym.size as usize <= binary.len() && sym.matches(&binary[off..]) {
                        found = Some(off);
                        break;
                    }
                }
                if found.is_none() && thorough {
                    for off in (0..=binary.len() - sym.size as usize).step_by(4) {
                        if sym.matches(&binary[off..]) {
                            found = Some(off);
                            break;
                        }
                    }
                }
                if let Some(off) = found {
                    brute.extend(extract_signature_match_results(
                        &binary,
                        0x8000_0000,
                        sym,
                        off,
                    ));
                }
            }

            assert_eq!(indexed.into_sorted_vec(), brute.into_sorted_vec());
        }
    }
}
