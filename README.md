# rust64sym

`rust64sym` is a cross-platform Rust drop-in replacement for [`n64sym`](https://github.com/shygoo/n64sym), a command-line symbol identification utility for Nintendo 64 ROMs and RAM dumps. It compiles and runs natively on macOS, Linux, and Windows with zero external crate dependencies.

## Usage

```sh
rust64sym <binary path> [options]
```

### `<binary path>`

Path to the N64 binary to scan (either a RAM dump or a ROM image).

If the extension is `.z64`, `.n64`, or `.v64` (case-insensitive), `rust64sym` automatically normalizes byte order to big-endian and computes the default header size (`entry_point - 0x1000`, accounting for CIC-6103 and CIC-6106 offsets).

### Options

```
-s                         scan for symbols from built-in signature file
-l <sig/lib/obj path>      scan for symbols from signature/library/object file(s)
-f <format>                set the output format (pj64, nemu, armips, n64split, splat, default)
-o <output path>           set the output path (defaults to stdout)
-h <headersize>            set the header size (default: 0x80000000, or ROM entry point - 0x1000)
-t                         scan thoroughly (every 4-byte offset instead of likely function starts)
-v                         enable verbose logging
```

### Output Formats

| Format     | Description                             |
|------------|-----------------------------------------|
| `pj64`     | Project64 debugger symbols (`*.sym`)    |
| `nemu`     | Nemu64 bookmarks (`*.nbm`)              |
| `armips`   | armips labels (`*.asm`)                 |
| `n64split` | n64split config labels (`*.yaml`)       |
| `splat`    | splat symbol names (`symbol_addrs.txt`) |
| `default`  | Space-separated address and symbol name |

## Building & Testing

```sh
cargo test
cargo build --release
```

## Documentation

- [Signature File Format](docs/signature-file-format.md)
- [Included Libraries](docs/included-libs.md)

## License

MIT — see [LICENSE](LICENSE).
