//! Basic GNU `.a` static library archive reader (matching `n64sym/src/arutil.cpp`).

use std::fs;
use std::path::Path;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_SIZE: usize = 60;

/// A single extracted member from a GNU `ar` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArMember<'a> {
    pub identifier: String,
    pub data: &'a [u8],
}

/// Parsed view of a GNU `.a` archive.
#[derive(Debug, Clone)]
pub struct ArArchive {
    data: Vec<u8>,
}

fn trim_ar_identifier(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .position(|&b| b == b'\n' || b == 0 || b == b'/')
        .unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..end]);
    s.trim_end().to_string()
}

fn parse_ascii_usize(field: &[u8]) -> Option<usize> {
    let s = std::str::from_utf8(field).ok()?.trim();
    s.parse::<usize>().ok()
}

impl ArArchive {
    /// Parses an archive from raw bytes.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < AR_MAGIC.len() || &data[..AR_MAGIC.len()] != AR_MAGIC {
            return Err("Invalid archive magic header".to_string());
        }
        Ok(Self { data })
    }

    /// Loads an archive file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let data =
            fs::read(path).map_err(|err| format!("Failed to read archive '{}': {err}", path.display()))?;
        Self::from_bytes(data)
    }

    /// Returns all regular members in the archive, resolving GNU extended filenames.
    pub fn members(&self) -> Vec<ArMember<'_>> {
        let mut members = Vec::new();
        let mut ext_names: Option<&[u8]> = None;
        let mut pos = AR_MAGIC.len();

        while pos + AR_HEADER_SIZE <= self.data.len() {
            let header = &self.data[pos..pos + AR_HEADER_SIZE];
            pos += AR_HEADER_SIZE;

            let id_field = &header[0..16];
            let size_field = &header[48..58];
            let Some(block_size) = parse_ascii_usize(size_field) else {
                break;
            };

            let Some(block_end) = pos.checked_add(block_size) else {
                break;
            };
            if block_end > self.data.len() {
                break;
            }

            let block_data = &self.data[pos..block_end];
            pos = block_end;
            if !pos.is_multiple_of(2) && pos < self.data.len() {
                pos += 1;
            }

            if id_field[0] == b'/' {
                if id_field[1] == b'/' {
                    // GNU extended filename table
                    ext_names = Some(block_data);
                    continue;
                }
                if id_field[1] == b' ' {
                    // Archive symbol table — skip
                    continue;
                }

                // Extended identifier offset (`/<decimal>`)
                let Some(ext_table) = ext_names else {
                    continue;
                };
                let Some(ext_off) = parse_ascii_usize(&id_field[1..]) else {
                    continue;
                };
                if ext_off >= ext_table.len() {
                    continue;
                }
                let identifier = trim_ar_identifier(&ext_table[ext_off..]);
                members.push(ArMember {
                    identifier,
                    data: block_data,
                });
            } else {
                let identifier = trim_ar_identifier(id_field);
                members.push(ArMember {
                    identifier,
                    data: block_data,
                });
            }
        }

        members
    }
}

/// Helper for tests: builds a GNU `ar` archive with optional symbol table and
/// extended filename table.
#[cfg(test)]
pub(crate) fn build_test_ar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(AR_MAGIC);

    let push_member = |buf: &mut Vec<u8>, id: &str, data: &[u8]| {
        let mut header = [b' '; AR_HEADER_SIZE];
        let id_bytes = id.as_bytes();
        header[..id_bytes.len().min(16)].copy_from_slice(&id_bytes[..id_bytes.len().min(16)]);
        let size_str = data.len().to_string();
        header[48..48 + size_str.len()].copy_from_slice(size_str.as_bytes());
        header[58] = b'`';
        header[59] = b'\n';
        buf.extend_from_slice(&header);
        buf.extend_from_slice(data);
        if !data.len().is_multiple_of(2) {
            buf.push(b'\n');
        }
    };

    // Add dummy symbol table block ("/ ")
    push_member(&mut out, "/ ", &[0, 0, 0, 0]);

    // Build extended filename table for names > 15 chars
    let mut ext_table = Vec::new();
    let mut ext_offsets = Vec::new();
    for &(name, _) in entries {
        if name.len() > 15 {
            ext_offsets.push(Some(ext_table.len()));
            ext_table.extend_from_slice(name.as_bytes());
            ext_table.extend_from_slice(b"/\n");
        } else {
            ext_offsets.push(None);
        }
    }

    if !ext_table.is_empty() {
        push_member(&mut out, "//", &ext_table);
    }

    for (idx, &(name, data)) in entries.iter().enumerate() {
        let id = match ext_offsets[idx] {
            Some(off) => format!("/{off}"),
            None => format!("{name}/"),
        };
        push_member(&mut out, &id, data);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_standard_and_extended_members_with_odd_padding() {
        let raw = build_test_ar(&[
            ("short.o", b"abc"), // odd length 3 -> padded to 4
            ("very_long_object_filename_exceeding_16.o", b"hello!"),
        ]);

        let ar = ArArchive::from_bytes(raw).unwrap();
        let members = ar.members();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].identifier, "short.o");
        assert_eq!(members[0].data, b"abc");
        assert_eq!(
            members[1].identifier,
            "very_long_object_filename_exceeding_16.o"
        );
        assert_eq!(members[1].data, b"hello!");
    }

    #[test]
    fn rejects_invalid_magic() {
        assert!(ArArchive::from_bytes(b"not an archive".to_vec()).is_err());
    }
}
