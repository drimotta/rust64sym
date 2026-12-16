//! Embedded built-in signature database copied from `n64sym`.

use crate::signature::SignatureFile;

/// Raw text of the embedded `builtin_signatures.sig` database.
pub const BUILTIN_SIGNATURES_TEXT: &str = include_str!("../assets/builtin_signatures.sig");

/// Parses and returns the built-in N64 library signature database.
pub fn load_builtin_signatures() -> Result<SignatureFile, String> {
    SignatureFile::parse(BUILTIN_SIGNATURES_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_all_builtin_signatures_cleanly() {
        let sigs = load_builtin_signatures().expect("built-in signatures must parse cleanly");
        assert_eq!(sigs.len(), 5881);
        assert_eq!(sigs.symbols[0].name, "abs");
        assert!(sigs.symbols.iter().any(|s| s.name == "osPiStartDma"));
    }
}
