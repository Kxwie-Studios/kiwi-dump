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
    Standalone workstation UI, CLI, and Rust library for defensive Windows PE32+ memory analysis. Flags unbacked RWX/PE and wiped-header allocations, diffs relocation-normalized `.text` bytes and x86_64 disassembly against disk, traces packed samples to OEP using `VirtualProtect` + `PAGE_GUARD` interception, rebuilds `.kiwiiat`, and verifies output with <a href="https://github.com/Kxwie-Studios/pe-lens">pe-lens</a>.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-dump/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Capabilities

- **Local Desktop Workstation UI**: Running `kiwi-dump` with no arguments (or `kiwi-dump ui`) binds `127.0.0.1` with a per-session `X-Kiwi-Dump-Token` CSRF header and loopback `Host` allowlist. Includes a filtered process picker (protected OS processes hidden by default), clickable executable memory map, side-by-side disk vs live hook disassembly diffs, live hex + x86_64 disassembly browser, in-app `Trace .exe` unpacker, and `.exe` download.
- **Forensic Memory & Hook Scanner**: Walks `VirtualQueryEx` regions and loaded modules to flag unbacked executable memory (`MEM_PRIVATE` / `MEM_MAPPED`), reflective `MZ`/`PE` headers, wiped-header code pages, extracted IOC strings, and IAT detours. Relocates each on-disk PE via `DIR_BASERELOC`, masks loader-resolved IAT slots, filters Windows 11 `fothk`/retpoline loader sections, and disassembles every disk-vs-live code diff.
- **Auto-OEP Unpacker (`trace`)**: Launches a target executable under `DEBUG_ONLY_THIS_PROCESS`, supports EntryPoint (`--mode ep`), explicit `--oep 0xRVA` (`INT3`), and `Auto-OEP` (`--mode oep`) combining `VirtualProtect` return interception with `PAGE_GUARD` + Trap Flag single-step re-arming to catch exact OEP transitions at native speed.
- **Scylla-Style IAT Reconstruction & `pe-lens` Verification**: Indexes loaded DLL exports (including forwarders), scans executable sections for x86_64 RIP-relative indirect calls/jumps/loads (`FF 15`, `FF 25`, `48/4C 8B [rip+disp32]`), sweeps contiguous thunk runs, synthesizes a spec-valid `.kiwiiat` section, recalculates PE `CheckSum`, and validates the rebuilt binary via `pe_lens::analyze_bytes`.
- **Defensive Scope Guard**: Refuses Windows credential authorities and kernel/session processes (`lsass.exe`, `lsaiso.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, PID `<= 4`).

## Usage

```bash
# Launch standalone workstation window
kiwi-dump

# List inspectable processes
kiwi-dump ps

# Run forensic scan (JSON or offline standalone HTML report)
kiwi-dump scan 4812
kiwi-dump scan 4812 --html report.html

# Dump a running process image (or an unbacked PE base) and rebuild .kiwiiat
kiwi-dump dump 4812 --out dumped.exe

# Launch a packed sample under the Win32 debugger, catch OEP, dump, and rebuild IAT
kiwi-dump trace packed.exe --mode oep --out unpacked.exe

# Offline memory-dump unmapper (Windows, Linux, and macOS)
kiwi-dump rebuild raw_mem.bin --oep 0x1000 --out fixed.exe
```

## Build & Test

Requires Rust stable (`1.80+`).

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
