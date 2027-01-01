use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use kiwi_dump::diff::diff_scan_reports;
use kiwi_dump::iat::{scan_iat_thunks, ExportIndex};
use kiwi_dump::pe_format::{write_u16_le, write_u32_le, write_u64_le, PeLayout};
use kiwi_dump::rebuilder::{rebuild_pe_from_memory, RebuildOptions};
use kiwi_dump::safety::{check_process_allowed, check_trace_path_allowed};
use kiwi_dump::server::start_background_server;
use kiwi_dump::yara::{generate_yara_rule, wildcard_relocatable_x64};
use kiwi_dump::{
    Anomaly, HookDiff, MemoryRegion, ProcessMitigations, ScanReport, ScanSummary, ThreadFinding,
};

fn build_synthetic_mapped_pe64() -> (Vec<u8>, ExportIndex) {
    let mut img = vec![0u8; 0x3000];

    write_u16_le(&mut img, 0x00, 0x5A4D);
    write_u32_le(&mut img, 0x3C, 0x80);

    let pe = 0x80usize;
    write_u32_le(&mut img, pe, 0x0000_4550);
    let coff = pe + 4;
    write_u16_le(&mut img, coff, 0x8664);
    write_u16_le(&mut img, coff + 2, 2);
    write_u16_le(&mut img, coff + 16, 0xF0);
    write_u16_le(&mut img, coff + 18, 0x0022);

    let opt = coff + 20;
    write_u16_le(&mut img, opt, 0x020B);
    write_u32_le(&mut img, opt + 16, 0x1000);
    write_u64_le(&mut img, opt + 24, 0x0000_0001_4000_0000);
    write_u32_le(&mut img, opt + 32, 0x1000);
    write_u32_le(&mut img, opt + 36, 0x0200);
    write_u16_le(&mut img, opt + 40, 6);
    write_u16_le(&mut img, opt + 48, 6);
    write_u32_le(&mut img, opt + 56, 0x3000);
    write_u32_le(&mut img, opt + 60, 0x0400);
    write_u16_le(&mut img, opt + 68, 3);
    write_u32_le(&mut img, opt + 108, 16);

    let sec0 = opt + 0xF0;
    img[sec0..sec0 + 5].copy_from_slice(b".text");
    write_u32_le(&mut img, sec0 + 8, 0x1000);
    write_u32_le(&mut img, sec0 + 12, 0x1000);
    write_u32_le(&mut img, sec0 + 16, 0x0200);
    write_u32_le(&mut img, sec0 + 20, 0x0400);
    write_u32_le(&mut img, sec0 + 36, 0x6000_0020);

    let sec1 = sec0 + 40;
    img[sec1..sec1 + 6].copy_from_slice(b".rdata");
    write_u32_le(&mut img, sec1 + 8, 0x1000);
    write_u32_le(&mut img, sec1 + 12, 0x2000);
    write_u32_le(&mut img, sec1 + 16, 0x0200);
    write_u32_le(&mut img, sec1 + 20, 0x0600);
    write_u32_le(&mut img, sec1 + 36, 0x4000_0040);

    let mut exports = ExportIndex::new();
    let va_exit = 0x0000_7FFB_1000_1200u64;
    let va_get_proc = 0x0000_7FFB_1000_1840u64;
    let va_load_lib = 0x0000_7FFB_1000_2100u64;
    let va_msg_box = 0x0000_7FFB_2000_4400u64;
    exports.add_synthetic_export(va_exit, "KERNEL32.dll", Some("ExitProcess".into()), 10);
    exports.add_synthetic_export(
        va_get_proc,
        "KERNEL32.dll",
        Some("GetProcAddress".into()),
        11,
    );
    exports.add_synthetic_export(va_load_lib, "KERNEL32.dll", Some("LoadLibraryA".into()), 12);
    exports.add_synthetic_export(va_msg_box, "USER32.dll", Some("MessageBoxA".into()), 50);

    write_u64_le(&mut img, 0x2000, va_load_lib);
    write_u64_le(&mut img, 0x2008, va_get_proc);
    write_u64_le(&mut img, 0x2010, va_exit);
    write_u64_le(&mut img, 0x2018, 0);
    write_u64_le(&mut img, 0x2020, va_msg_box);
    write_u64_le(&mut img, 0x2028, 0);

    let disp0 = (0x2000i32 - 0x1006i32) as u32;
    img[0x1000] = 0xFF;
    img[0x1001] = 0x15;
    write_u32_le(&mut img, 0x1002, disp0);

    let disp1 = (0x2020i32 - 0x100Ci32) as u32;
    img[0x1006] = 0xFF;
    img[0x1007] = 0x15;
    write_u32_le(&mut img, 0x1008, disp1);

    img[0x100C] = 0xC3;

    (img, exports)
}

#[test]
fn synthetic_pe_iat_scan_rebuild_and_pe_lens_verification() {
    let (mapped, exports) = build_synthetic_mapped_pe64();
    let layout = PeLayout::parse(&mapped).expect("synthetic PE should parse");
    let discovered = scan_iat_thunks(&mapped, &layout, &exports);

    assert_eq!(discovered.code_xrefs_found, 2);
    assert_eq!(discovered.groups.len(), 2);
    assert_eq!(discovered.total_thunks, 4);

    let opts = RebuildOptions {
        oep_rva: Some(0x1006),
        compact: false,
        ..RebuildOptions::default()
    };
    let rebuilt =
        rebuild_pe_from_memory(&mapped, Some(&discovered), &opts).expect("rebuild should succeed");

    assert!(rebuilt.iat_rebuilt);
    assert_eq!(rebuilt.iat_dlls, 2);
    assert_eq!(rebuilt.iat_thunks, 4);
    assert_eq!(rebuilt.effective_oep_rva, 0x1006);
    assert_eq!(rebuilt.raw_input_size, mapped.len());

    let pl = rebuilt.pe_lens.expect("pe-lens should parse rebuilt PE32+");
    assert!(pl.checksum_valid);
    assert_eq!(pl.entry_point_rva, 0x1006);
    assert_eq!(pl.sections, 3);
    assert_eq!(pl.import_dlls, 2);
    assert_eq!(pl.import_functions, 4);

    let compact_opts = RebuildOptions {
        oep_rva: Some(0x1000),
        compact: true,
        ..RebuildOptions::default()
    };
    let compact = rebuild_pe_from_memory(&mapped, Some(&discovered), &compact_opts)
        .expect("compact rebuild should succeed");
    assert!(compact.pe_lens.as_ref().is_some_and(|p| p.checksum_valid));
    assert_eq!(
        compact.pe_lens.as_ref().map(|p| p.import_functions),
        Some(4)
    );
}

#[test]
fn protected_os_processes_and_unc_paths_are_blocked() {
    assert!(check_process_allowed(4, "System").is_err());
    assert!(check_process_allowed(680, "lsass.exe").is_err());
    assert!(check_process_allowed(680, r"C:\Windows\System32\LSASS.EXE").is_err());
    assert!(check_process_allowed(420, "csrss.exe").is_err());
    assert!(check_process_allowed(910, "MpDefenderCoreService.exe").is_err());
    assert!(check_process_allowed(9999, "sample.exe").is_ok());

    assert!(check_trace_path_allowed(Path::new(r"\\fileserver\drop\sample.exe")).is_err());
    assert!(check_trace_path_allowed(Path::new(r"C:\Windows\System32\lsass.exe")).is_err());
    assert!(check_trace_path_allowed(Path::new(r"C:\work\sample.exe")).is_ok());
}

#[test]
fn yara_rule_generator_wildcards_rip_relative_x64_and_emits_iocs() {
    let raw = [
        0xE8, 0x12, 0x34, 0x56, 0x78, 0xFF, 0x15, 0xAA, 0xBB, 0xCC, 0xDD, 0x48, 0x8B, 0x05, 0x11,
        0x22, 0x33, 0x44, 0xC3,
    ];
    let pat = wildcard_relocatable_x64(&raw);
    assert_eq!(
        pat,
        "E8 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? C3"
    );

    let report = ScanReport {
        pid: 4242,
        process_name: "sample-test.exe".to_string(),
        process_path: None,
        arch: "x86_64".to_string(),
        runtime_tags: vec!["Native".to_string()],
        scanned_at_unix: 1_700_000_000,
        mitigations: ProcessMitigations::default(),
        summary: ScanSummary {
            total_regions: 1,
            executable_regions: 1,
            unbacked_exec_regions: 1,
            rwx_regions: 1,
            inline_hooks: 1,
            iat_hooks: 0,
            suspicious_threads: 0,
            hw_breakpoint_threads: 0,
            unlinked_modules: 0,
            high_severity: 1,
            medium_severity: 0,
            runtime_noise: 0,
            risk_score: 75,
            verdict: "HIGH".to_string(),
        },
        modules: Vec::new(),
        threads: Vec::new(),
        regions: Vec::new(),
        anomalies: vec![Anomaly {
            severity: "HIGH".to_string(),
            kind: "UNBACKED_PE_IMAGE".to_string(),
            address: 0x1000_0000,
            size: 0x4000,
            module: None,
            entropy: Some(6.4),
            summary: "Unbacked PE image".to_string(),
            details: "Synthetic test anomaly".to_string(),
            disasm_preview: Vec::new(),
            ioc_strings: vec!["http://c2.example/beacon".to_string()],
            sample_hex: Some("48 83 ec 28 e8 11 22 33 44 48 83 c4 28 c3".to_string()),
        }],
        hook_diffs: vec![HookDiff {
            module: "kernel32.dll".to_string(),
            section: ".text".to_string(),
            rva: 0x1200,
            va: 0x7FFB_1000_1200,
            length: 5,
            disk_hex: "48 89 5c 24 08".to_string(),
            live_hex: "e9 44 33 22 11".to_string(),
            disk_disasm: vec!["mov [rsp+8], rbx".to_string()],
            live_disasm: vec!["jmp 0x7ffb21224549".to_string()],
            export_hint: Some("CreateFileW".to_string()),
            classification: "DETOUR".to_string(),
            detour_target: Some(0x7FFB_2122_4549),
            detour_owner: Some("UNBACKED 0x00007ffb21224549".to_string()),
        }],
        iat_hooks: Vec::new(),
    };

    let yara = generate_yara_rule(&report);
    assert!(yara.contains("rule kiwi_dump_sample_test_exe_pid_4242"));
    assert!(yara.contains("E9 ?? ?? ?? ??"));
    assert!(yara.contains("48 83 EC 28 E8 ?? ?? ?? ?? 48 83 C4 28 C3"));
    assert!(yara.contains("\"http://c2.example/beacon\" ascii wide nocase"));
}

#[test]
fn snapshot_diff_detects_new_exec_escalation_and_hooks() {
    let base = ScanReport {
        pid: 100,
        process_name: "target.exe".to_string(),
        process_path: None,
        arch: "x86_64".to_string(),
        runtime_tags: vec!["Native".to_string()],
        scanned_at_unix: 1000,
        mitigations: ProcessMitigations::default(),
        summary: ScanSummary {
            total_regions: 1,
            executable_regions: 0,
            unbacked_exec_regions: 0,
            rwx_regions: 0,
            inline_hooks: 0,
            iat_hooks: 0,
            suspicious_threads: 0,
            hw_breakpoint_threads: 0,
            unlinked_modules: 0,
            high_severity: 0,
            medium_severity: 0,
            runtime_noise: 0,
            risk_score: 0,
            verdict: "CLEAN".to_string(),
        },
        modules: Vec::new(),
        threads: Vec::new(),
        regions: vec![MemoryRegion {
            base: 0x2000_0000,
            size: 0x1000,
            state: "COMMIT".to_string(),
            protect: "RW-".to_string(),
            mem_type: "PRIVATE".to_string(),
            executable: false,
            writable: true,
            mapped_module: None,
        }],
        anomalies: Vec::new(),
        hook_diffs: Vec::new(),
        iat_hooks: Vec::new(),
    };

    let mut cur = base.clone();
    cur.scanned_at_unix = 1050;
    cur.summary.risk_score = 80;
    cur.regions[0].protect = "RWX".to_string();
    cur.regions[0].executable = true;
    cur.regions.push(MemoryRegion {
        base: 0x3000_0000,
        size: 0x2000,
        state: "COMMIT".to_string(),
        protect: "R-X".to_string(),
        mem_type: "PRIVATE".to_string(),
        executable: true,
        writable: false,
        mapped_module: None,
    });
    cur.threads.push(ThreadFinding {
        tid: 777,
        start_address: 0x3000_0000,
        current_rip: Some(0x3000_0040),
        owner_module: None,
        start_symbol: None,
        rip_symbol: None,
        hw_breakpoints: Vec::new(),
        unbacked_stack_frames: Vec::new(),
        suspicious: true,
        reason: Some("Start address in unbacked region".to_string()),
    });

    let diff = diff_scan_reports(&base, &cur);
    assert_eq!(diff.new_exec_regions.len(), 1);
    assert_eq!(diff.protect_escalations.len(), 1);
    assert_eq!(diff.protect_escalations[0].old_protect, "RW-");
    assert_eq!(diff.protect_escalations[0].new_protect, "RWX");
    assert_eq!(diff.new_suspicious_threads.len(), 1);
}

#[test]
fn local_server_enforces_loopback_host_csp_and_csrf() {
    let srv = start_background_server(0, None).expect("loopback server should bind");
    let addr = srv.addr;

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /api/processes HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!(
                "POST /api/scan?pid=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!(
                "GET /api/dump/download?id=0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port()).as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("X-Frame-Options: DENY"));
        assert!(resp.contains("Content-Security-Policy:"));
    }

    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(
            format!(
                "GET /api/processes HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains('['));
    }

    srv.stop();
}

#[cfg(windows)]
#[test]
fn live_windows_self_scan_detects_unbacked_rwx_pe_implant() {
    use std::ptr::null;
    use windows::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
    };

    let (synthetic_pe, _) = build_synthetic_mapped_pe64();
    let alloc_ptr = unsafe {
        VirtualAlloc(
            Some(null()),
            synthetic_pe.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    };
    assert!(!alloc_ptr.is_null());

    unsafe {
        std::ptr::copy_nonoverlapping(
            synthetic_pe.as_ptr(),
            alloc_ptr as *mut u8,
            synthetic_pe.len(),
        );
    }

    let report = kiwi_dump::scanner::scan_process(std::process::id())
        .expect("live self-scan should succeed");

    unsafe {
        let _ = VirtualFree(alloc_ptr, 0, MEM_RELEASE);
    }

    let expected_base = alloc_ptr as u64;
    let found = report
        .anomalies
        .iter()
        .find(|a| a.kind == "UNBACKED_PE_IMAGE" && a.address == expected_base);

    assert!(found.is_some());
    assert!(!found.unwrap().disasm_preview.is_empty());
    assert!(report.summary.unbacked_exec_regions >= 1);
    assert!(report.summary.rwx_regions >= 1);
    assert!(!report.threads.is_empty());

    let yara = generate_yara_rule(&report);
    assert!(yara.contains("rule kiwi_dump_"));
}

#[cfg(windows)]
#[test]
fn live_windows_trace_ep_dumps_and_rebuilds_real_pe_with_pe_lens() {
    use kiwi_dump::tracer::{trace_and_unpack, TraceMode, TraceOptions};

    let target = Path::new(r"C:\Windows\System32\where.exe");
    if !target.exists() {
        return;
    }

    let opts = TraceOptions {
        mode: TraceMode::EntryPoint,
        rebuild_iat: true,
        timeout_ms: 8000,
        args: None,
        use_hwbp: false,
        rebuild: RebuildOptions::default(),
    };

    let outcome = trace_and_unpack(target, &opts).expect("EP trace + dump should succeed");
    assert_ne!(outcome.image_base, 0);
    assert_ne!(outcome.captured_oep_rva, 0);
    assert!(outcome.rebuilt.iat_rebuilt && outcome.rebuilt.iat_thunks >= 5);

    let pl = outcome
        .rebuilt
        .pe_lens
        .expect("pe-lens should validate dumped where.exe");
    assert!(pl.checksum_valid);
    assert_eq!(pl.entry_point_rva, outcome.captured_oep_rva);
    assert!(pl.import_dlls >= 1 && pl.import_functions >= 5);
}

#[cfg(windows)]
#[inline(never)]
extern "C" fn inline_hook_canary(x: u32) -> u32 {
    x.wrapping_mul(0x045D_9F3B).wrapping_add(0x1337_C0DE)
}

#[cfg(windows)]
#[test]
fn live_windows_self_scan_detects_inline_code_hook_diff() {
    use std::ffi::c_void;
    use windows::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows::Win32::System::Memory::{
        VirtualProtect, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    let fn_addr = inline_hook_canary as *const () as usize;
    let mut orig = [0u8; 5];
    unsafe {
        std::ptr::copy_nonoverlapping(fn_addr as *const u8, orig.as_mut_ptr(), 5);
    }

    struct RestoreGuard {
        addr: usize,
        orig: [u8; 5],
        old_prot: PAGE_PROTECTION_FLAGS,
    }
    impl Drop for RestoreGuard {
        fn drop(&mut self) {
            unsafe {
                std::ptr::copy_nonoverlapping(self.orig.as_ptr(), self.addr as *mut u8, 5);
                let _ =
                    FlushInstructionCache(GetCurrentProcess(), Some(self.addr as *const c_void), 5);
                let mut dummy = PAGE_PROTECTION_FLAGS(0);
                let _ = VirtualProtect(self.addr as *const c_void, 5, self.old_prot, &mut dummy);
            }
        }
    }

    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        VirtualProtect(
            fn_addr as *const c_void,
            5,
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
        .expect("VirtualProtect(RWX) on canary should succeed");
    }
    let _guard = RestoreGuard {
        addr: fn_addr,
        orig,
        old_prot,
    };

    let hook_stub = [0xE9u8, 0x11, 0x22, 0x33, 0x44];
    unsafe {
        std::ptr::copy_nonoverlapping(hook_stub.as_ptr(), fn_addr as *mut u8, 5);
        let _ = FlushInstructionCache(GetCurrentProcess(), Some(fn_addr as *const c_void), 5);
    }

    let report = kiwi_dump::scanner::scan_process(std::process::id())
        .expect("live inline-hook scan should succeed");

    drop(_guard);

    let matched = report.hook_diffs.iter().find(|d| {
        let end = d.va.saturating_add(d.length as u64);
        let target = fn_addr as u64;
        target >= d.va && target < end && d.live_hex.contains("e9 11 22 33 44")
    });

    assert!(matched.is_some());
    assert_eq!(matched.unwrap().classification, "DETOUR");
    assert!(matched.unwrap().detour_target.is_some());
    assert!(
        matched
            .unwrap()
            .live_disasm
            .iter()
            .any(|l| l.starts_with("jmp ")),
        "hook diff should include live x86_64 disassembly of the E9 jmp"
    );
    assert!(report
        .anomalies
        .iter()
        .any(|a| a.kind == "INLINE_CODE_HOOK" || a.kind == "PROCESS_HOLLOWING_OR_MASS_PATCH"));
    assert_eq!(
        inline_hook_canary(1),
        0x045D_9F3B_u32.wrapping_add(0x1337_C0DE)
    );
}

#[test]
fn v13_iat_trampoline_hops_and_pe32_wow64_rebuild() {
    let (mut mapped, exports) = build_synthetic_mapped_pe64();
    let base = 0x0000_0001_4000_0000u64;
    let va_load_lib = 0x0000_7FFB_1000_2100u64;

    let stub_rva = 0x1100usize;
    let stub2_rva = 0x1140usize;
    mapped[stub_rva] = 0xE9;
    let rel1 = (stub2_rva as i32) - ((stub_rva + 5) as i32);
    write_u32_le(&mut mapped, stub_rva + 1, rel1 as u32);

    mapped[stub2_rva] = 0x48;
    mapped[stub2_rva + 1] = 0xB8;
    write_u64_le(&mut mapped, stub2_rva + 2, va_load_lib);
    mapped[stub2_rva + 10] = 0xFF;
    mapped[stub2_rva + 11] = 0xE0;

    write_u64_le(&mut mapped, 0x2000, base + stub_rva as u64);

    let layout = PeLayout::parse(&mapped).expect("parse synthetic PE64");
    let discovered = scan_iat_thunks(&mapped, &layout, &exports);
    assert_eq!(discovered.total_thunks, 4);
    assert_eq!(discovered.trampoline_hops_resolved, 1);

    let mut pe32 = vec![0u8; 0x3000];
    write_u16_le(&mut pe32, 0x00, 0x5A4D);
    write_u32_le(&mut pe32, 0x3C, 0x80);
    let pe = 0x80usize;
    write_u32_le(&mut pe32, pe, 0x0000_4550);
    let coff = pe + 4;
    write_u16_le(&mut pe32, coff, 0x014C);
    write_u16_le(&mut pe32, coff + 2, 2);
    write_u16_le(&mut pe32, coff + 16, 0xE0);
    write_u16_le(&mut pe32, coff + 18, 0x0102);

    let opt = coff + 20;
    write_u16_le(&mut pe32, opt, 0x010B);
    write_u32_le(&mut pe32, opt + 16, 0x1000);
    write_u32_le(&mut pe32, opt + 28, 0x0040_0000);
    write_u32_le(&mut pe32, opt + 32, 0x1000);
    write_u32_le(&mut pe32, opt + 36, 0x0200);
    write_u16_le(&mut pe32, opt + 40, 6);
    write_u16_le(&mut pe32, opt + 48, 6);
    write_u32_le(&mut pe32, opt + 56, 0x3000);
    write_u32_le(&mut pe32, opt + 60, 0x0400);
    write_u16_le(&mut pe32, opt + 68, 3);
    write_u32_le(&mut pe32, opt + 92, 16);

    let sec0 = opt + 0xE0;
    pe32[sec0..sec0 + 5].copy_from_slice(b".text");
    write_u32_le(&mut pe32, sec0 + 8, 0x1000);
    write_u32_le(&mut pe32, sec0 + 12, 0x1000);
    write_u32_le(&mut pe32, sec0 + 16, 0x0200);
    write_u32_le(&mut pe32, sec0 + 20, 0x0400);
    write_u32_le(&mut pe32, sec0 + 36, 0x6000_0020);

    let sec1 = sec0 + 40;
    pe32[sec1..sec1 + 6].copy_from_slice(b".rdata");
    write_u32_le(&mut pe32, sec1 + 8, 0x1000);
    write_u32_le(&mut pe32, sec1 + 12, 0x2000);
    write_u32_le(&mut pe32, sec1 + 16, 0x0200);
    write_u32_le(&mut pe32, sec1 + 20, 0x0600);
    write_u32_le(&mut pe32, sec1 + 36, 0x4000_0040);

    let mut exp32 = ExportIndex::new();
    let va_exit32 = 0x7610_1200u64;
    let va_getp32 = 0x7610_1840u64;
    exp32.add_synthetic_export(va_exit32, "KERNEL32.dll", Some("ExitProcess".into()), 10);
    exp32.add_synthetic_export(va_getp32, "KERNEL32.dll", Some("GetProcAddress".into()), 11);

    write_u32_le(&mut pe32, 0x2000, va_exit32 as u32);
    write_u32_le(&mut pe32, 0x2004, va_getp32 as u32);
    pe32[0x1000] = 0xFF;
    pe32[0x1001] = 0x15;
    write_u32_le(&mut pe32, 0x1002, 0x0040_2000);
    pe32[0x1006] = 0xC3;

    let l32 = PeLayout::parse(&pe32).expect("parse synthetic PE32");
    let d32 = scan_iat_thunks(&pe32, &l32, &exp32);
    assert_eq!(d32.total_thunks, 2);
    assert_eq!(d32.groups.len(), 1);
    let r32 = rebuild_pe_from_memory(&pe32, Some(&d32), &RebuildOptions::default())
        .expect("rebuild PE32 with IAT");
    assert!(r32.iat_rebuilt);
    assert_eq!(r32.iat_thunks, 2);
    assert!(r32
        .pe_lens
        .as_ref()
        .is_some_and(|p| p.checksum_valid && p.import_functions == 2));
}

#[cfg(windows)]
#[test]
fn live_windows_trace_ep_with_hwbp_captures_oep() {
    use kiwi_dump::tracer::{trace_and_unpack, TraceMode, TraceOptions};

    let target = Path::new(r"C:\Windows\System32\where.exe");
    if !target.exists() {
        return;
    }

    let opts = TraceOptions {
        mode: TraceMode::EntryPoint,
        rebuild_iat: true,
        timeout_ms: 8000,
        args: None,
        use_hwbp: true,
        rebuild: RebuildOptions::default(),
    };

    let outcome = trace_and_unpack(target, &opts).expect("HWBP EP trace should succeed");
    assert!(outcome.trigger_reason.contains("Dr0 hardware breakpoint"));
    assert_ne!(outcome.captured_oep_rva, 0);
    assert!(outcome.rebuilt.iat_rebuilt && outcome.rebuilt.iat_thunks >= 5);
}
