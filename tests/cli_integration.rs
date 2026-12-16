use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rust64sym::crc32::crc32;
use rust64sym::file_utils::MIN_N64_ROM_SIZE;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_rust64sym")
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rust64sym_it_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_no_args_prints_usage_and_fails() {
    let output = Command::new(bin_path()).output().unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage: rust64sym"));
    assert!(stdout.contains("-s"));
    assert!(stdout.contains("-h <headersize>"));
}

#[test]
fn cli_scans_ram_dump_with_custom_sig_and_all_output_formats() {
    let dir = unique_temp_dir("formats");
    let ram_path = dir.join("ram.bin");
    let sig_path = dir.join("custom.sig");

    // Function with addiu sp, sp, -0x18 prologue at offset 0x100
    let func_bytes: [u8; 16] = [
        0x27, 0xBD, 0xFF, 0xE8, // addiu sp, sp, -24
        0xAF, 0xBF, 0x00, 0x14, // sw ra, 0x14(sp)
        0x8F, 0xBF, 0x00, 0x14, // lw ra, 0x14(sp)
        0x03, 0xE0, 0x00, 0x08, // jr ra
    ];
    let mut ram = vec![0u8; 0x400];
    ram[0x100..0x110].copy_from_slice(&func_bytes);
    fs::write(&ram_path, &ram).unwrap();

    let crc_a = crc32(&func_bytes[..8]);
    let crc_b = crc32(&func_bytes);
    fs::write(
        &sig_path,
        format!("# custom test sig\nmy_custom_fn 0x0010 0x{crc_a:08X} 0x{crc_b:08X}\n"),
    )
    .unwrap();

    // Default format to stdout
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "80000100 my_custom_fn\n"
    );

    // Splat format to file with custom -h header size
    let out_file = dir.join("symbol_addrs.txt");
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .arg("-f")
        .arg("splat")
        .arg("-h")
        .arg("0x80200000")
        .arg("-o")
        .arg(&out_file)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        fs::read_to_string(&out_file).unwrap(),
        "my_custom_fn = 0x80200100;\n"
    );

    // PJ64 format
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .arg("-f")
        .arg("pj64")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "80000100,code,my_custom_fn\n"
    );

    // N64Split format
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .arg("-f")
        .arg("n64split")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "labels:\n   - [0x80000100, \"my_custom_fn\"]\n"
    );

    // Nemu format
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .arg("-f")
        .arg("nemu")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "Root\n\tCPU\n\t\tCPU 0x80000100: my_custom_fn\n\tMemory\n\tRSP\n"
    );

    // Armips format
    let out = Command::new(bin_path())
        .arg(&ram_path)
        .arg("-l")
        .arg(&sig_path)
        .arg("-f")
        .arg("armips")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        ".definelabel my_custom_fn, 0x80000100\n"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_scans_v64_rom_with_builtin_signatures_and_thorough_flag() {
    let dir = unique_temp_dir("v64_rom");
    let rom_path = dir.join("synthetic.v64");

    // Build a valid N64 ROM with entry point 0x80246000 (header_size = 0x80245000)
    // and embed a function whose signature we know (plus test -t on a leaf function).
    let mut rom = vec![0u8; MIN_N64_ROM_SIZE];
    rom[0..4].copy_from_slice(&0x8037_1240u32.to_be_bytes());
    rom[8..12].copy_from_slice(&0x8024_6000u32.to_be_bytes());

    let custom_sig = dir.join("leaf.sig");
    let leaf: [u8; 12] = [
        0x00, 0x85, 0x10, 0x21, // addu v0, a0, a1
        0x03, 0xE0, 0x00, 0x08, // jr ra
        0x00, 0x00, 0x00, 0x00, // nop
    ];
    // Place leaf at 0x2000 (virtual address 0x80245000 + 0x2000 = 0x80247000)
    rom[0x2000..0x200C].copy_from_slice(&leaf);

    // Byte-swap into .v64 format before writing
    for chunk in rom.as_chunks_mut::<2>().0 {
        chunk.swap(0, 1);
    }
    fs::write(&rom_path, &rom).unwrap();

    let crc_a = crc32(&leaf[..8]);
    let crc_b = crc32(&leaf);
    fs::write(
        &custom_sig,
        format!("rom_leaf 0x000C 0x{crc_a:08X} 0x{crc_b:08X}\n"),
    )
    .unwrap();

    // Without -t, leaf function is not at a likely function start
    let out = Command::new(bin_path())
        .arg(&rom_path)
        .arg("-l")
        .arg(&custom_sig)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "");

    // With -t, .v64 is byte-swapped, header_size is auto-detected as 0x80245000, and leaf is found!
    let out = Command::new(bin_path())
        .arg(&rom_path)
        .arg("-l")
        .arg(&custom_sig)
        .arg("-t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "80247000 rom_leaf\n"
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_reports_errors_cleanly_for_missing_binary_and_bad_flags() {
    let out = Command::new(bin_path())
        .arg("/nonexistent/path/game.z64")
        .arg("-s")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Failed to load"));

    let out = Command::new(bin_path())
        .arg("game.z64")
        .arg("-f")
        .arg("invalid_fmt")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Invalid output format"));
}
