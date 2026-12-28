<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-dump logo" />
  <h1>kiwi-dump</h1>
  <p><strong>Windows x64 PE32+ memory forensics scanner, Auto-OEP unpacker, and IAT rebuilder</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-dump?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-dump/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Standalone workstation UI, CLI, and Rust library for defensive Windows PE32+ memory analysis. Detects unbacked RWX/PE allocations, diffs relocation-normalized `.text` bytes against disk to expose inline hooks, traces controlled samples to OEP under the Win32 Debug API, rebuilds broken IATs into `.kiwiiat`, and validates every dumped artifact with <a href="https://github.com/Kxwie-Studios/pe-lens">pe-lens</a>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Capabilities

- **Local Desktop Workstation UI**: Running `kiwi-dump` with no arguments (or `kiwi-dump ui`) binds `127.0.0.1` with a per-session `X-Kiwi-Dump-Token` CSRF header and loopback `Host` allowlist. Includes a live process picker, virtual memory layout SVG, anomaly and inline-hook byte-diff tables, live hex memory browser, and 1-click `.exe` dump + IAT rebuild download.
- **Forensic Memory & Hook Scanner**: Walks `VirtualQueryEx` regions and loaded modules to flag unbacked executable memory (`MEM_PRIVATE` / `MEM_MAPPED`), reflective `MZ`/`PE` headers, high-entropy RWX payloads, and IAT pointers redirected outside mapped modules. Maps each on-disk PE, applies `DIR_BASERELOC` to the live base address, masks loader-resolved IAT slots, and prints exact `disk` vs `live` byte diffs with nearest export hints.
- **Controlled Auto-OEP Unpacker (`trace`)**: Launches a target executable under `DEBUG_ONLY_THIS_PROCESS`, supports EntryPoint (`--mode ep`), explicit `--oep 0xRVA` (`INT3`), and multi-section `PAGE_GUARD` cross-section OEP transition capture (`--mode oep`), dumps live memory, and terminates the child cleanly.
- **Scylla-Style IAT Reconstruction & `pe-lens` Verification**: Indexes exports (including forwarded exports) across all loaded DLLs, scans executable sections for x86_64 RIP-relative indirect calls/jumps/loads (`FF 15`, `FF 25`, `48/4C 8B [rip+disp32]`), sweeps contiguous thunk runs, appends a spec-valid `.kiwiiat` section, strips invalidated `DIR_SECURITY`, recalculates OptionalHeader `CheckSum`, and runs `pe_lens::analyze_bytes` on the rebuilt binary.
- **Defensive Scope Guard**: Refuses Windows credential authorities and kernel/session processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, PID `<= 4`). No kernel driver and no anti-cheat bypass code.

## Usage

### Workstation UI

```bash
# Launch standalone workstation window
kiwi-dump

# Open focused on a specific PID or in a regular browser tab
kiwi-dump ui --pid 4812
kiwi-dump ui --browser
```

### CLI

```bash
# List inspectable processes
kiwi-dump ps

# Run forensic scan (JSON or offline standalone HTML report)
kiwi-dump scan 4812
kiwi-dump scan 4812 --html report.html
kiwi-dump scan 4812 --json > scan.json

# Dump a running process image (or an unbacked PE base) and rebuild .kiwiiat
kiwi-dump dump 4812 --out dumped.exe
kiwi-dump dump 4812 --base 0x000001e200000000 --oep 0x1000 --out implant.exe

# Launch a sample under the Win32 debugger, capture EP/OEP, dump, and rebuild IAT
kiwi-dump trace sample.exe --mode oep --out unpacked.exe
kiwi-dump trace sample.exe --oep 0x14a0 --compact --out unpacked.exe

# Offline unmapper for a raw memory-aligned PE dump (works on Windows, Linux, and macOS)
kiwi-dump rebuild raw_mem.bin --oep 0x1000 --out fixed.exe
```

## Build & Test

Requires Rust stable (`1.80+`). Live scanning and tracing run on Windows x64; the PE/IAT unmapper, safety checks, and HTTP server security tests also run on Linux and macOS.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
