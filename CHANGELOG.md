# Changelog

## v1.0.0

- Initial release of `kiwi-dump` with local desktop workstation UI, CLI (`ps`, `scan`, `dump`, `trace`, `rebuild`), and Rust library.
- Added forensic scanner for unbacked executable/RWX regions, reflective PE headers, relocation-normalized disk-vs-memory `.text` inline hooks, and IAT detours.
- Added controlled Win32 Debug API tracer supporting EntryPoint (`ep`), explicit `--oep` (`INT3`), and multi-section `PAGE_GUARD` OEP capture (`oep`).
- Added Scylla-style ExportIndex (with forwarder resolution), x86_64 RIP-relative IAT thunk scanner + contiguous sweeper, `.kiwiiat` section synthesizer, raw-align & compact PE32+ unmapper, and live `pe-lens` verification.
- Added strict defensive process denylist refusing Windows credential and kernel/session processes.
