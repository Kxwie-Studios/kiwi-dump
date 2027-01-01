use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use kiwi_dump::rebuilder::{rebuild_pe_from_memory, RebuildOptions};
use kiwi_dump::scanner::{dump_process_image, scan_process};
use kiwi_dump::server::{render_offline_html, serve_ui};
use kiwi_dump::tracer::{trace_and_unpack, TraceMode, TraceOptions};
use kiwi_dump::win_mem::list_processes;
use kiwi_dump::yara::generate_yara_rule;
use kiwi_dump::DumpSummary;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(err) = serve_ui(None, 0, true, true) {
            eprintln!("error: {err}");
            process::exit(1);
        }
        return;
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => print_help(),
        "-V" | "--version" | "version" => println!("kiwi-dump {}", env!("CARGO_PKG_VERSION")),
        "ui" => cmd_ui(&args[1..]),
        "ps" => cmd_ps(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "dump" => cmd_dump(&args[1..]),
        "trace" => cmd_trace(&args[1..]),
        "rebuild" => cmd_rebuild(&args[1..]),
        other => {
            eprintln!("unknown subcommand: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn print_help() {
    println!(
        "kiwi-dump {} - Defensive Windows x64 PE32+ memory forensics scanner & unpacker

USAGE:
  kiwi-dump                                  Launch local workstation app window
  kiwi-dump ui [--pid N] [--port N] [--browser] [--no-open]
  kiwi-dump ps [--json]                      List inspectable processes
  kiwi-dump scan <pid> [--json] [--html report.html] [--yara rule.yar]
  kiwi-dump dump <pid> [--base 0x...] [--oep 0x...] [--compact] [--no-iat] [--json] --out dumped.exe
  kiwi-dump trace <sample.exe> [--args \"...\"] [--mode ep|oep] [--oep 0x...] [--hwbp] [--compact] [--no-iat] [--timeout-ms N] [--json] --out unpacked.exe
  kiwi-dump rebuild <raw_mem.bin> [--oep 0x...] [--compact] [--json] --out fixed.exe",
        env!("CARGO_PKG_VERSION")
    );
}

fn require_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    match args.get(*i) {
        Some(v) => v.as_str(),
        None => {
            eprintln!("error: missing value for {flag}");
            process::exit(2);
        }
    }
}

fn parse_oep_rva(raw: &str) -> u32 {
    match parse_hex_u64(raw).and_then(|v| u32::try_from(v).ok()) {
        Some(v) => v,
        None => {
            eprintln!("error: invalid 32-bit hex OEP RVA '{raw}'");
            process::exit(2);
        }
    }
}

fn cmd_ui(args: &[String]) {
    let mut pid: Option<u32> = None;
    let mut port: u16 = 0;
    let mut open = true;
    let mut app_window = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" => {
                let raw = require_arg(args, &mut i, "--pid");
                pid = Some(raw.parse::<u32>().unwrap_or_else(|_| {
                    eprintln!("error: invalid --pid '{raw}'");
                    process::exit(2);
                }));
            }
            "--port" => {
                let raw = require_arg(args, &mut i, "--port");
                port = raw.parse::<u16>().unwrap_or_else(|_| {
                    eprintln!("error: invalid --port '{raw}'");
                    process::exit(2);
                });
            }
            "--browser" => app_window = false,
            "--no-open" => open = false,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }
    if let Err(err) = serve_ui(pid, port, open, app_window) {
        eprintln!("error: {err}");
        process::exit(1);
    }
}

fn cmd_ps(args: &[String]) {
    let mut as_json = false;
    for flag in args {
        match flag.as_str() {
            "--json" => as_json = true,
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
    }
    match list_processes() {
        Ok(list) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".to_string())
                );
            } else {
                println!("{:<8} {:<12} {:<28} PATH", "PID", "ARCH", "NAME");
                for p in list {
                    let status = if p.protected { "protected" } else { &p.arch };
                    println!(
                        "{:<8} {:<12} {:<28} {}",
                        p.pid,
                        status,
                        p.name,
                        p.path.as_deref().unwrap_or("")
                    );
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_scan(args: &[String]) {
    let Some(pid) = args.first().and_then(|s| s.parse::<u32>().ok()) else {
        eprintln!("usage: kiwi-dump scan <pid> [--json] [--html report.html] [--yara rule.yar]");
        process::exit(2);
    };
    let mut as_json = false;
    let mut html_out: Option<PathBuf> = None;
    let mut yara_out: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--html" => html_out = Some(PathBuf::from(require_arg(args, &mut i, "--html"))),
            "--yara" => yara_out = Some(PathBuf::from(require_arg(args, &mut i, "--yara"))),
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    match scan_process(pid) {
        Ok(report) => {
            if let Some(path) = html_out {
                let html = render_offline_html(&report);
                if let Err(err) = fs::write(&path, html) {
                    eprintln!("failed writing HTML report: {err}");
                    process::exit(1);
                }
                eprintln!("Wrote offline forensic report to {}", path.display());
            }
            if let Some(path) = yara_out {
                let rule = generate_yara_rule(&report);
                if let Err(err) = fs::write(&path, rule) {
                    eprintln!("failed writing YARA rule: {err}");
                    process::exit(1);
                }
                eprintln!("Wrote YARA rule to {}", path.display());
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                let s = &report.summary;
                let m = &report.mitigations;
                println!(
                    "Process     : {} (PID {}, {}, runtime={})",
                    report.process_name,
                    report.pid,
                    report.arch,
                    report.runtime_tags.join("/")
                );
                println!(
                    "Verdict     : {} ({}/100, {} high, {} medium, {} runtime/info)",
                    s.verdict, s.risk_score, s.high_severity, s.medium_severity, s.runtime_noise
                );
                println!(
                    "Mitigations : DEP={} ASLR={} HighEnt={} CFG={} ACG={} CIG={}",
                    m.dep_enabled,
                    m.aslr_bottom_up,
                    m.aslr_high_entropy,
                    m.cfg_enabled,
                    m.acg_prohibit_dynamic_code,
                    m.cig_ms_signed_only
                );
                println!(
                    "Regions     : {} total, {} exec, {} unbacked exec, {} RWX, {} unlinked PEB",
                    s.total_regions,
                    s.executable_regions,
                    s.unbacked_exec_regions,
                    s.rwx_regions,
                    s.unlinked_modules
                );
                println!(
                    "Hooks/Thr   : {} inline hooks, {} IAT detours, {} suspicious threads ({} HWBP, {} total)",
                    s.inline_hooks,
                    s.iat_hooks,
                    s.suspicious_threads,
                    s.hw_breakpoint_threads,
                    report.threads.len()
                );
                for a in report.anomalies.iter().filter(|a| a.severity != "INFO") {
                    println!(
                        "  [{}] {:<28} 0x{:016x}  {}",
                        a.severity, a.kind, a.address, a.summary
                    );
                }
                for d in report
                    .hook_diffs
                    .iter()
                    .filter(|d| d.classification != "RUNTIME_SELF_PATCH")
                {
                    let tgt = d
                        .detour_owner
                        .as_deref()
                        .map(|o| format!(" -> {o}"))
                        .unwrap_or_default();
                    println!(
                        "  [{}] {} ({}) RVA 0x{:08x} {}{} | disk=[{}] live=[{}]",
                        d.classification,
                        d.module,
                        d.section,
                        d.rva,
                        d.export_hint.as_deref().unwrap_or(""),
                        tgt,
                        d.disk_hex,
                        d.live_hex
                    );
                    if !d.live_disasm.is_empty() {
                        println!("       live disasm: {}", d.live_disasm.join(" ; "));
                    }
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_dump(args: &[String]) {
    let Some(pid) = args.first().and_then(|s| s.parse::<u32>().ok()) else {
        eprintln!("usage: kiwi-dump dump <pid> [--base 0x...] [--oep 0x...] [--compact] [--no-iat] [--json] --out dumped.exe");
        process::exit(2);
    };
    let mut base: Option<u64> = None;
    let mut oep: Option<u32> = None;
    let mut compact = false;
    let mut rebuild_iat = true;
    let mut as_json = false;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                let raw = require_arg(args, &mut i, "--base");
                base = Some(parse_hex_u64(raw).unwrap_or_else(|| {
                    eprintln!("error: invalid hex --base '{raw}'");
                    process::exit(2);
                }));
            }
            "--oep" => {
                let raw = require_arg(args, &mut i, "--oep");
                oep = Some(parse_oep_rva(raw));
            }
            "--compact" => compact = true,
            "--no-iat" => rebuild_iat = false,
            "--json" => as_json = true,
            "--out" | "-o" => out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out"))),
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let out_path = out_path.unwrap_or_else(|| PathBuf::from(format!("pid_{pid}_rebuilt.exe")));
    let opts = RebuildOptions {
        oep_rva: oep,
        compact,
        ..RebuildOptions::default()
    };

    match dump_process_image(pid, base, rebuild_iat, &opts) {
        Ok((rebuilt, iat, used_base)) => {
            if let Err(err) = fs::write(&out_path, &rebuilt.pe_bytes) {
                eprintln!("failed writing {}: {err}", out_path.display());
                process::exit(1);
            }
            let summary = DumpSummary {
                artifact_id: None,
                pid,
                base_address: used_base,
                oep_rva: rebuilt.effective_oep_rva,
                raw_size: rebuilt.raw_input_size,
                rebuilt_size: rebuilt.pe_bytes.len(),
                sha256: rebuilt.sha256,
                blake3: rebuilt.blake3,
                iat_rebuilt: rebuilt.iat_rebuilt,
                iat_dlls: rebuilt.iat_dlls,
                iat_thunks: rebuilt.iat_thunks,
                iat_groups: iat.groups,
                pe_lens: rebuilt.pe_lens,
                notes: rebuilt.notes,
                trigger_reason: None,
                trace_events: Vec::new(),
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("Wrote rebuilt PE32+ to {}", out_path.display());
                println!(
                    "Base=0x{:016x} OEP=0x{:08x} Size={} -> {} bytes IAT={} DLLs / {} thunks",
                    summary.base_address,
                    summary.oep_rva,
                    summary.raw_size,
                    summary.rebuilt_size,
                    summary.iat_dlls,
                    summary.iat_thunks
                );
                if let Some(pl) = summary.pe_lens {
                    println!(
                        "pe-lens verification: verdict={} ({}/100) imports={} DLLs ({} funcs) checksum_valid={}",
                        pl.verdict, pl.triage_score, pl.import_dlls, pl.import_functions, pl.checksum_valid
                    );
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_trace(args: &[String]) {
    let Some(sample) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-dump trace <sample.exe> [--mode ep|oep] [--oep 0x...] [--compact] [--no-iat] [--timeout-ms N] [--json] --out unpacked.exe");
        process::exit(2);
    };

    let mut mode = TraceMode::AutoOep;
    let mut compact = false;
    let mut rebuild_iat = true;
    let mut use_hwbp = false;
    let mut timeout_ms = 8000u64;
    let mut extra_args: Option<String> = None;
    let mut as_json = false;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--args" => extra_args = Some(require_arg(args, &mut i, "--args").to_string()),
            "--mode" => {
                let raw = require_arg(args, &mut i, "--mode");
                mode = match raw {
                    "ep" => TraceMode::EntryPoint,
                    "oep" => TraceMode::AutoOep,
                    other => {
                        eprintln!("error: invalid --mode '{other}' (expected 'ep' or 'oep')");
                        process::exit(2);
                    }
                };
            }
            "--oep" => {
                let raw = require_arg(args, &mut i, "--oep");
                mode = TraceMode::ExplicitOep(parse_oep_rva(raw));
            }
            "--hwbp" => use_hwbp = true,
            "--compact" => compact = true,
            "--no-iat" => rebuild_iat = false,
            "--json" => as_json = true,
            "--timeout-ms" => {
                let raw = require_arg(args, &mut i, "--timeout-ms");
                timeout_ms = raw.parse::<u64>().unwrap_or_else(|_| {
                    eprintln!("error: invalid --timeout-ms '{raw}'");
                    process::exit(2);
                });
            }
            "--out" | "-o" => out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out"))),
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let out_path = out_path.unwrap_or_else(|| PathBuf::from("unpacked_rebuilt.exe"));
    let opts = TraceOptions {
        mode,
        rebuild_iat,
        timeout_ms,
        args: extra_args,
        use_hwbp,
        rebuild: RebuildOptions {
            compact,
            ..RebuildOptions::default()
        },
    };

    match trace_and_unpack(&sample, &opts) {
        Ok(res) => {
            if let Err(err) = fs::write(&out_path, &res.rebuilt.pe_bytes) {
                eprintln!("failed writing {}: {err}", out_path.display());
                process::exit(1);
            }
            if as_json {
                let summary = DumpSummary {
                    artifact_id: None,
                    pid: res.child_pid,
                    base_address: res.image_base,
                    oep_rva: res.captured_oep_rva,
                    raw_size: res.rebuilt.raw_input_size,
                    rebuilt_size: res.rebuilt.pe_bytes.len(),
                    sha256: res.rebuilt.sha256,
                    blake3: res.rebuilt.blake3,
                    iat_rebuilt: res.rebuilt.iat_rebuilt,
                    iat_dlls: res.rebuilt.iat_dlls,
                    iat_thunks: res.rebuilt.iat_thunks,
                    iat_groups: res.discovered_iat.groups,
                    pe_lens: res.rebuilt.pe_lens,
                    notes: res.rebuilt.notes,
                    trigger_reason: Some(res.trigger_reason),
                    trace_events: res.trace_events,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!("Unpacked {} -> {}", sample.display(), out_path.display());
                println!("Trigger : {}", res.trigger_reason);
                println!(
                    "Image   : base=0x{:016x} OEP=0x{:08x} DLLs={} size={} -> {} bytes",
                    res.image_base,
                    res.captured_oep_rva,
                    res.loaded_dlls,
                    res.rebuilt.raw_input_size,
                    res.rebuilt.pe_bytes.len()
                );
                println!(
                    "IAT     : rebuilt={} ({} DLLs, {} thunks, {} RIP-relative xrefs, {} trampoline hops)",
                    res.rebuilt.iat_rebuilt,
                    res.rebuilt.iat_dlls,
                    res.rebuilt.iat_thunks,
                    res.discovered_iat.code_xrefs_found,
                    res.discovered_iat.trampoline_hops_resolved
                );
                if let Some(pl) = res.rebuilt.pe_lens {
                    println!(
                        "pe-lens : verdict={} ({}/100) sections={} imports={} DLLs ({} funcs) checksum_valid={}",
                        pl.verdict, pl.triage_score, pl.sections, pl.import_dlls, pl.import_functions, pl.checksum_valid
                    );
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn cmd_rebuild(args: &[String]) {
    let Some(input) = args.first().map(PathBuf::from) else {
        eprintln!("usage: kiwi-dump rebuild <raw_mem.bin> [--oep 0x...] [--compact] [--json] --out fixed.exe");
        process::exit(2);
    };
    let mut oep: Option<u32> = None;
    let mut compact = false;
    let mut as_json = false;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--oep" => {
                let raw = require_arg(args, &mut i, "--oep");
                oep = Some(parse_oep_rva(raw));
            }
            "--compact" => compact = true,
            "--json" => as_json = true,
            "--out" | "-o" => out_path = Some(PathBuf::from(require_arg(args, &mut i, "--out"))),
            unknown => {
                eprintln!("error: unknown flag '{unknown}'");
                process::exit(2);
            }
        }
        i += 1;
    }

    let out_path = out_path.unwrap_or_else(|| PathBuf::from("rebuilt.exe"));
    let raw = match fs::read(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("failed reading {}: {err}", input.display());
            process::exit(1);
        }
    };
    let opts = RebuildOptions {
        oep_rva: oep,
        compact,
        ..RebuildOptions::default()
    };
    match rebuild_pe_from_memory(&raw, None, &opts) {
        Ok(res) => {
            if let Err(err) = fs::write(&out_path, &res.pe_bytes) {
                eprintln!("failed writing {}: {err}", out_path.display());
                process::exit(1);
            }
            if as_json {
                let summary = DumpSummary {
                    artifact_id: None,
                    pid: 0,
                    base_address: 0,
                    oep_rva: res.effective_oep_rva,
                    raw_size: res.raw_input_size,
                    rebuilt_size: res.pe_bytes.len(),
                    sha256: res.sha256,
                    blake3: res.blake3,
                    iat_rebuilt: res.iat_rebuilt,
                    iat_dlls: res.iat_dlls,
                    iat_thunks: res.iat_thunks,
                    iat_groups: Vec::new(),
                    pe_lens: res.pe_lens,
                    notes: res.notes,
                    trigger_reason: None,
                    trace_events: Vec::new(),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "Rebuilt {} -> {} (OEP=0x{:08x}, {} -> {} bytes, sha256={})",
                    input.display(),
                    out_path.display(),
                    res.effective_oep_rva,
                    res.raw_input_size,
                    res.pe_bytes.len(),
                    res.sha256
                );
                if let Some(pl) = res.pe_lens {
                    println!(
                        "pe-lens : verdict={} ({}/100) sections={} checksum_valid={}",
                        pl.verdict, pl.triage_score, pl.sections, pl.checksum_valid
                    );
                }
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(clean, 16).ok()
}
