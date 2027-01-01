use std::path::Path;

use crate::iat::DiscoveredIat;
use crate::rebuilder::{RebuildOptions, RebuildOutput};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceMode {
    EntryPoint,
    AutoOep,
    ExplicitOep(u32),
}

#[derive(Debug, Clone)]
pub struct TraceOptions {
    pub mode: TraceMode,
    pub rebuild_iat: bool,
    pub timeout_ms: u64,
    pub args: Option<String>,
    pub use_hwbp: bool,
    pub rebuild: RebuildOptions,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            mode: TraceMode::AutoOep,
            rebuild_iat: true,
            timeout_ms: 8000,
            args: None,
            use_hwbp: false,
            rebuild: RebuildOptions::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TraceOutcome {
    pub child_pid: u32,
    pub image_base: u64,
    pub captured_oep_rva: u32,
    pub trigger_reason: String,
    pub trace_events: Vec<String>,
    pub loaded_dlls: usize,
    pub discovered_iat: DiscoveredIat,
    pub rebuilt: RebuildOutput,
}

#[cfg(windows)]
pub fn trace_and_unpack(sample_path: &Path, opts: &TraceOptions) -> Result<TraceOutcome, String> {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::time::Instant;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE, STATUS_BREAKPOINT,
        STATUS_GUARD_PAGE_VIOLATION, STATUS_SINGLE_STEP,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        ContinueDebugEvent, DebugActiveProcessStop, WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT,
        DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    };
    use windows::Win32::System::Memory::{
        VirtualProtectEx, VirtualQueryEx, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_GUARD,
        PAGE_PROTECTION_FLAGS,
    };
    use windows::Win32::System::Threading::{
        CreateProcessW, TerminateProcess, DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    use crate::iat::scan_iat_thunks_with_reader;
    use crate::pe_format::{read_u64_le, PeLayout};
    use crate::rebuilder::rebuild_pe_from_memory;
    use crate::safety::check_trace_path_allowed;
    use crate::scanner::build_live_export_index;
    use crate::win_mem::{detect_arch, enumerate_modules, read_memory_resilient, LiveProcess};

    check_trace_path_allowed(sample_path)?;
    if !sample_path.exists() {
        return Err(format!("Sample not found: {}", sample_path.display()));
    }

    let mut app_name: Vec<u16> = sample_path.to_string_lossy().encode_utf16().collect();
    app_name.push(0);
    let cmd_str = match opts
        .args
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(extra) => format!("\"{}\" {extra}", sample_path.display()),
        None => format!("\"{}\"", sample_path.display()),
    };
    let mut cmdline: Vec<u16> = cmd_str.encode_utf16().collect();
    cmdline.push(0);

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessW(
            PCWSTR(app_name.as_ptr()),
            PWSTR(cmdline.as_mut_ptr()),
            None,
            None,
            false,
            DEBUG_ONLY_THIS_PROCESS,
            None,
            None,
            &si,
            &mut pi,
        )
        .map_err(|e| format!("CreateProcessW failed: {e}"))?;
    }

    struct ChildGuard {
        pid: u32,
        process: HANDLE,
        thread: HANDLE,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = TerminateProcess(self.process, 0);
                let _ = DebugActiveProcessStop(self.pid);
                let mut ev = DEBUG_EVENT::default();
                for _ in 0..8 {
                    if WaitForDebugEvent(&mut ev, 0).is_err() {
                        break;
                    }
                    let _ = ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
                let _ = CloseHandle(self.thread);
                let _ = CloseHandle(self.process);
            }
        }
    }

    let child = ChildGuard {
        pid: pi.dwProcessId,
        process: pi.hProcess,
        thread: pi.hThread,
    };
    let child_pid = pi.dwProcessId;
    if detect_arch(child.process) == "x86 (WOW64)" {
        return Err(
            "32-bit WOW64 tracing is not supported; supply a 64-bit PE32+ executable".to_string(),
        );
    }

    let started = Instant::now();

    let mut image_base: u64 = 0;
    let mut image_size: u32 = 0;
    let mut ep_rva: u32 = 0;
    let mut ep_sec_range: (u64, u64) = (0, 0);
    let mut ep_in_non_first_section = false;
    let mut loaded_dlls = 0usize;
    let mut initial_bp_seen = false;
    let mut child_exited = false;
    let mut bp_addr: Option<u64> = None;
    let mut bp_orig_byte: u8 = 0;
    let mut hwbp_addr: Option<u64> = None;
    let mut hwbp_stage_bp: Option<(u64, u8, u64)> = None;
    let mut vp_bp_addr: Option<u64> = None;
    let mut vp_orig_byte: u8 = 0;
    let mut va_bp_addr: Option<u64> = None;
    let mut va_orig_byte: u8 = 0;
    let mut ntpv_bp_addr: Option<u64> = None;
    let mut ntpv_orig_byte: u8 = 0;
    let mut ntav_bp_addr: Option<u64> = None;
    let mut ntav_orig_byte: u8 = 0;
    let mut ntmv_bp_addr: Option<u64> = None;
    let mut ntmv_orig_byte: u8 = 0;

    #[derive(Clone, Copy)]
    enum PendingRetKind {
        VirtualProtect { gva: u64, gsz: u64 },
        VirtualAlloc { gsz: u64 },
        NtProtect { base_ptr: u64, size_ptr: u64 },
        NtAlloc { base_ptr: u64, size_ptr: u64 },
        NtMapView { base_ptr: u64, size_ptr: u64 },
    }
    let mut pending_ret_bps: HashMap<u32, (u64, u8, PendingRetKind)> = HashMap::new();
    let mut rearm_bp_on_step: HashMap<u32, u64> = HashMap::new();
    let mut rearm_guard_on_step: HashMap<u32, (u64, u64, PAGE_PROTECTION_FLAGS)> = HashMap::new();

    let mut guarded_ranges: Vec<(u64, u64, String)> = Vec::new();
    let mut ep_armed_for_auto_oep = false;
    let mut saved_prot: HashMap<u64, PAGE_PROTECTION_FLAGS> = HashMap::new();
    let mut step_rearm_budget = 16_384u32;

    let mut captured_oep_rva: Option<u32> = None;
    let mut captured_base_override: Option<u64> = None;
    let mut trigger_reason = String::new();
    let mut trace_events: Vec<String> = Vec::new();
    let mut push_event = |msg: String| {
        if trace_events.len() < 64 {
            trace_events.push(msg);
        }
    };

    let arm_guard_range = |proc_h: HANDLE,
                           va: u64,
                           sz: u64,
                           saved: &mut HashMap<u64, PAGE_PROTECTION_FLAGS>|
     -> Option<(u64, u64)> {
        let aligned_va = va & !0xFFF;
        let end = va.saturating_add(sz);
        let aligned_end = (end.saturating_add(0xFFF)) & !0xFFF;
        let aligned_sz = aligned_end.saturating_sub(aligned_va).max(0x1000);
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let cur_prot = if unsafe {
            VirtualQueryEx(
                proc_h,
                Some(aligned_va as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        } > 0
            && (mbi.Protect.0 & 0xFF) != 0
        {
            PAGE_PROTECTION_FLAGS(mbi.Protect.0 & 0xFF)
        } else {
            PAGE_EXECUTE_READ
        };
        let mut old = PAGE_PROTECTION_FLAGS(0);
        if unsafe {
            VirtualProtectEx(
                proc_h,
                aligned_va as *const c_void,
                aligned_sz as usize,
                cur_prot | PAGE_GUARD,
                &mut old,
            )
        }
        .is_ok()
        {
            saved.insert(aligned_va, cur_prot);
            Some((aligned_va, aligned_sz))
        } else {
            None
        }
    };

    while started.elapsed().as_millis() < u128::from(opts.timeout_ms) {
        let mut ev = DEBUG_EVENT::default();
        if unsafe { WaitForDebugEvent(&mut ev, 100) }.is_err() {
            continue;
        }
        let mut continue_status = DBG_CONTINUE;

        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = unsafe { ev.u.CreateProcessInfo };
                image_base = info.lpBaseOfImage as u64;
                let hdr = read_memory_resilient(child.process, image_base, 0x2000);
                if let Ok(layout) = PeLayout::parse(&hdr) {
                    image_size = layout.size_of_image;
                    ep_rva = layout.entry_point_rva;
                    push_event(format!(
                        "CREATE_PROCESS pid={child_pid} base=0x{image_base:016x} ep=0x{ep_rva:08x} size=0x{image_size:x}"
                    ));
                    let mut ep_sec_idx: Option<usize> = None;
                    if let Some((idx, sec)) = layout.sections.iter().enumerate().find(|(_, s)| {
                        let span = s.virtual_size.max(s.raw_size).max(0x1000);
                        ep_rva >= s.virtual_address
                            && ep_rva < s.virtual_address.saturating_add(span)
                    }) {
                        ep_sec_idx = Some(idx);
                        let s_va = image_base.saturating_add(u64::from(sec.virtual_address));
                        let s_sz = u64::from(sec.virtual_size.max(sec.raw_size).max(0x1000));
                        ep_sec_range = (s_va, s_va.saturating_add(s_sz));
                        ep_in_non_first_section = idx > 0;
                    }
                    for (idx, sec) in layout.sections.iter().enumerate() {
                        if sec.is_executable() && Some(idx) != ep_sec_idx {
                            let va = image_base.saturating_add(u64::from(sec.virtual_address));
                            let sz = u64::from(sec.virtual_size.max(sec.raw_size).max(0x1000));
                            guarded_ranges.push((va, sz, sec.name.clone()));
                        }
                    }
                }
                if !info.hFile.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
            }
            LOAD_DLL_DEBUG_EVENT => {
                loaded_dlls += 1;
                let info = unsafe { ev.u.LoadDll };
                if !info.hFile.is_invalid() {
                    unsafe {
                        let _ = CloseHandle(info.hFile);
                    }
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                child_exited = true;
                let _ = unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE) };
                break;
            }
            EXCEPTION_DEBUG_EVENT => {
                let exc = unsafe { ev.u.Exception.ExceptionRecord };
                let code = exc.ExceptionCode;

                if code == STATUS_BREAKPOINT {
                    let exc_addr = exc.ExceptionAddress as u64;
                    if !initial_bp_seen {
                        initial_bp_seen = true;
                        let target_rva = match opts.mode {
                            TraceMode::EntryPoint => ep_rva,
                            TraceMode::ExplicitOep(r) => r,
                            TraceMode::AutoOep => ep_rva,
                        };
                        if image_base != 0 && target_rva != 0 {
                            let target_va = image_base.saturating_add(u64::from(target_rva));
                            if opts.use_hwbp && !matches!(opts.mode, TraceMode::AutoOep) {
                                if let Some(rts_va) = find_module_export(
                                    child.process,
                                    &["ntdll.dll"],
                                    "RtlUserThreadStart",
                                ) {
                                    if let Ok(orig) = set_int3(child.process, rts_va) {
                                        hwbp_stage_bp = Some((rts_va, orig, target_va));
                                        push_event(format!(
                                            "Staged Dr0 hardware breakpoint at RtlUserThreadStart -> 0x{target_va:016x}"
                                        ));
                                    }
                                }
                                if hwbp_stage_bp.is_none() {
                                    if set_thread_hwbp(ev.dwThreadId, target_va).is_ok() {
                                        hwbp_addr = Some(target_va);
                                    } else if let Ok(orig) = set_int3(child.process, target_va) {
                                        bp_addr = Some(target_va);
                                        bp_orig_byte = orig;
                                    }
                                }
                            } else if let Ok(orig) = set_int3(child.process, target_va) {
                                bp_addr = Some(target_va);
                                bp_orig_byte = orig;
                            }
                        }
                    } else if let Some((rts_va, rts_orig, target_va)) = hwbp_stage_bp {
                        if exc_addr == rts_va {
                            let _ = restore_int3(child.process, rts_va, rts_orig);
                            let _ = rewind_rip_one(ev.dwThreadId);
                            hwbp_stage_bp = None;
                            if set_thread_hwbp(ev.dwThreadId, target_va).is_ok() {
                                hwbp_addr = Some(target_va);
                                push_event(format!(
                                    "Armed Dr0 hardware breakpoint at 0x{target_va:016x}"
                                ));
                            } else if let Ok(orig) = set_int3(child.process, target_va) {
                                bp_addr = Some(target_va);
                                bp_orig_byte = orig;
                            }
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else if bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, bp_orig_byte);
                        let _ = rewind_rip_one(ev.dwThreadId);
                        bp_addr = None;

                        match opts.mode {
                            TraceMode::EntryPoint => {
                                captured_oep_rva = Some(exc_addr.saturating_sub(image_base) as u32);
                                trigger_reason = format!(
                                    "EntryPoint INT3 hit at RVA 0x{:08x}",
                                    captured_oep_rva.unwrap_or(0)
                                );
                                break;
                            }
                            TraceMode::ExplicitOep(r) => {
                                captured_oep_rva = Some(r);
                                trigger_reason = format!("Explicit OEP INT3 hit at RVA 0x{r:08x}");
                                break;
                            }
                            TraceMode::AutoOep => {
                                if !ep_armed_for_auto_oep
                                    && (!guarded_ranges.is_empty() || ep_in_non_first_section)
                                {
                                    ep_armed_for_auto_oep = true;
                                    let initial = std::mem::take(&mut guarded_ranges);
                                    for (va, sz, name) in initial {
                                        if let Some((ava, asz)) =
                                            arm_guard_range(child.process, va, sz, &mut saved_prot)
                                        {
                                            guarded_ranges.push((ava, asz, name));
                                        }
                                    }
                                    if let Some(vp_va) =
                                        find_kernelbase_export(child.process, "VirtualProtect")
                                    {
                                        if let Ok(orig) = set_int3(child.process, vp_va) {
                                            vp_bp_addr = Some(vp_va);
                                            vp_orig_byte = orig;
                                        }
                                    }
                                    if let Some(va_va) =
                                        find_kernelbase_export(child.process, "VirtualAlloc")
                                    {
                                        if let Ok(orig) = set_int3(child.process, va_va) {
                                            va_bp_addr = Some(va_va);
                                            va_orig_byte = orig;
                                        }
                                    }
                                    if let Some(ntpv_va) = find_module_export(
                                        child.process,
                                        &["ntdll.dll"],
                                        "NtProtectVirtualMemory",
                                    ) {
                                        if let Ok(orig) = set_int3(child.process, ntpv_va) {
                                            ntpv_bp_addr = Some(ntpv_va);
                                            ntpv_orig_byte = orig;
                                        }
                                    }
                                    if let Some(ntav_va) = find_module_export(
                                        child.process,
                                        &["ntdll.dll"],
                                        "NtAllocateVirtualMemory",
                                    ) {
                                        if let Ok(orig) = set_int3(child.process, ntav_va) {
                                            ntav_bp_addr = Some(ntav_va);
                                            ntav_orig_byte = orig;
                                        }
                                    }
                                    if let Some(ntmv_va) = find_module_export(
                                        child.process,
                                        &["ntdll.dll"],
                                        "NtMapViewOfSection",
                                    ) {
                                        if let Ok(orig) = set_int3(child.process, ntmv_va) {
                                            ntmv_bp_addr = Some(ntmv_va);
                                            ntmv_orig_byte = orig;
                                        }
                                    }
                                } else {
                                    captured_oep_rva = Some(ep_rva);
                                    trigger_reason = format!(
                                        "Auto-OEP captured at EntryPoint RVA 0x{ep_rva:08x} (single code section)"
                                    );
                                    break;
                                }
                            }
                        }
                    } else if vp_bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, vp_orig_byte);
                        if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                            ctx.Rip = exc_addr;
                            let lp_addr = ctx.Rcx;
                            let dw_size = ctx.Rdx;
                            let fl_new = (ctx.R8 & 0xFF) as u32;
                            let is_exec = matches!(fl_new, 0x10 | 0x20 | 0x40 | 0x80);
                            let in_image = lp_addr >= image_base
                                && lp_addr < image_base.saturating_add(u64::from(image_size));
                            let in_stub = lp_addr >= ep_sec_range.0 && lp_addr < ep_sec_range.1;

                            let mut armed_ret = false;
                            if is_exec && (!in_stub) && (in_image || dw_size >= 0x1000) {
                                let ret_bytes = read_memory_resilient(child.process, ctx.Rsp, 8);
                                if let Ok(ret_va) = read_u64_le(&ret_bytes, 0) {
                                    if let Ok(ret_orig) = set_int3(child.process, ret_va) {
                                        let guard_sz = dw_size.clamp(0x1000, 64 * 1024 * 1024);
                                        pending_ret_bps.insert(
                                            ev.dwThreadId,
                                            (
                                                ret_va,
                                                ret_orig,
                                                PendingRetKind::VirtualProtect {
                                                    gva: lp_addr,
                                                    gsz: guard_sz,
                                                },
                                            ),
                                        );
                                        armed_ret = true;
                                    }
                                }
                            }
                            if !armed_ret {
                                ctx.EFlags |= 0x100;
                                rearm_bp_on_step.insert(ev.dwThreadId, exc_addr);
                            }
                            let _ = write_thread_context(ev.dwThreadId, &ctx);
                        }
                    } else if va_bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, va_orig_byte);
                        if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                            ctx.Rip = exc_addr;
                            let dw_size = ctx.Rdx;
                            let fl_prot = (ctx.R9 & 0xFF) as u32;
                            let is_exec = matches!(fl_prot, 0x10 | 0x20 | 0x40 | 0x80);
                            let mut armed_ret = false;
                            if is_exec && dw_size >= 0x1000 {
                                let ret_bytes = read_memory_resilient(child.process, ctx.Rsp, 8);
                                if let Ok(ret_va) = read_u64_le(&ret_bytes, 0) {
                                    if let Ok(ret_orig) = set_int3(child.process, ret_va) {
                                        pending_ret_bps.insert(
                                            ev.dwThreadId,
                                            (
                                                ret_va,
                                                ret_orig,
                                                PendingRetKind::VirtualAlloc {
                                                    gsz: dw_size.clamp(0x1000, 64 * 1024 * 1024),
                                                },
                                            ),
                                        );
                                        armed_ret = true;
                                    }
                                }
                            }
                            if !armed_ret {
                                ctx.EFlags |= 0x100;
                                rearm_bp_on_step.insert(ev.dwThreadId, exc_addr);
                            }
                            let _ = write_thread_context(ev.dwThreadId, &ctx);
                        }
                    } else if ntpv_bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, ntpv_orig_byte);
                        if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                            ctx.Rip = exc_addr;
                            let base_ptr = ctx.Rdx;
                            let size_ptr = ctx.R8;
                            let new_prot = (ctx.R9 & 0xFF) as u32;
                            let is_exec = matches!(new_prot, 0x10 | 0x20 | 0x40 | 0x80);
                            let mut armed_ret = false;
                            if is_exec && base_ptr != 0 && size_ptr != 0 {
                                let ret_bytes = read_memory_resilient(child.process, ctx.Rsp, 8);
                                if let Ok(ret_va) = read_u64_le(&ret_bytes, 0) {
                                    if let Ok(ret_orig) = set_int3(child.process, ret_va) {
                                        pending_ret_bps.insert(
                                            ev.dwThreadId,
                                            (
                                                ret_va,
                                                ret_orig,
                                                PendingRetKind::NtProtect { base_ptr, size_ptr },
                                            ),
                                        );
                                        armed_ret = true;
                                    }
                                }
                            }
                            if !armed_ret {
                                ctx.EFlags |= 0x100;
                                rearm_bp_on_step.insert(ev.dwThreadId, exc_addr);
                            }
                            let _ = write_thread_context(ev.dwThreadId, &ctx);
                        }
                    } else if ntav_bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, ntav_orig_byte);
                        if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                            ctx.Rip = exc_addr;
                            let base_ptr = ctx.Rdx;
                            let size_ptr = ctx.R9;
                            let prot_bytes = read_memory_resilient(
                                child.process,
                                ctx.Rsp.saturating_add(0x30),
                                4,
                            );
                            let prot = u32::from_le_bytes([
                                prot_bytes.first().copied().unwrap_or(0),
                                prot_bytes.get(1).copied().unwrap_or(0),
                                prot_bytes.get(2).copied().unwrap_or(0),
                                prot_bytes.get(3).copied().unwrap_or(0),
                            ]) & 0xFF;
                            let is_exec = matches!(prot, 0x10 | 0x20 | 0x40 | 0x80);
                            let mut armed_ret = false;
                            if is_exec && base_ptr != 0 && size_ptr != 0 {
                                let ret_bytes = read_memory_resilient(child.process, ctx.Rsp, 8);
                                if let Ok(ret_va) = read_u64_le(&ret_bytes, 0) {
                                    if let Ok(ret_orig) = set_int3(child.process, ret_va) {
                                        pending_ret_bps.insert(
                                            ev.dwThreadId,
                                            (
                                                ret_va,
                                                ret_orig,
                                                PendingRetKind::NtAlloc { base_ptr, size_ptr },
                                            ),
                                        );
                                        armed_ret = true;
                                    }
                                }
                            }
                            if !armed_ret {
                                ctx.EFlags |= 0x100;
                                rearm_bp_on_step.insert(ev.dwThreadId, exc_addr);
                            }
                            let _ = write_thread_context(ev.dwThreadId, &ctx);
                        }
                    } else if ntmv_bp_addr == Some(exc_addr) {
                        let _ = restore_int3(child.process, exc_addr, ntmv_orig_byte);
                        if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                            ctx.Rip = exc_addr;
                            let base_ptr = ctx.R8;
                            let size_ptr_bytes = read_memory_resilient(
                                child.process,
                                ctx.Rsp.saturating_add(0x38),
                                8,
                            );
                            let size_ptr = read_u64_le(&size_ptr_bytes, 0).unwrap_or(0);
                            let prot_bytes = read_memory_resilient(
                                child.process,
                                ctx.Rsp.saturating_add(0x50),
                                4,
                            );
                            let prot = u32::from_le_bytes([
                                prot_bytes.first().copied().unwrap_or(0),
                                prot_bytes.get(1).copied().unwrap_or(0),
                                prot_bytes.get(2).copied().unwrap_or(0),
                                prot_bytes.get(3).copied().unwrap_or(0),
                            ]) & 0xFF;
                            let is_exec = matches!(prot, 0x10 | 0x20 | 0x40 | 0x80);
                            let mut armed_ret = false;
                            if is_exec && base_ptr != 0 && size_ptr != 0 {
                                let ret_bytes = read_memory_resilient(child.process, ctx.Rsp, 8);
                                if let Ok(ret_va) = read_u64_le(&ret_bytes, 0) {
                                    if let Ok(ret_orig) = set_int3(child.process, ret_va) {
                                        pending_ret_bps.insert(
                                            ev.dwThreadId,
                                            (
                                                ret_va,
                                                ret_orig,
                                                PendingRetKind::NtMapView { base_ptr, size_ptr },
                                            ),
                                        );
                                        armed_ret = true;
                                    }
                                }
                            }
                            if !armed_ret {
                                ctx.EFlags |= 0x100;
                                rearm_bp_on_step.insert(ev.dwThreadId, exc_addr);
                            }
                            let _ = write_thread_context(ev.dwThreadId, &ctx);
                        }
                    } else if let Some((ret_va, ret_orig, kind)) =
                        pending_ret_bps.get(&ev.dwThreadId).copied()
                    {
                        if exc_addr == ret_va {
                            pending_ret_bps.remove(&ev.dwThreadId);
                            let _ = restore_int3(child.process, ret_va, ret_orig);
                            let _ = rewind_rip_one(ev.dwThreadId);

                            match kind {
                                PendingRetKind::VirtualProtect { gva, gsz } => {
                                    if let Some((ava, asz)) =
                                        arm_guard_range(child.process, gva, gsz, &mut saved_prot)
                                    {
                                        let label = if ava >= image_base
                                            && ava
                                                < image_base.saturating_add(u64::from(image_size))
                                        {
                                            "unpacked"
                                        } else {
                                            "virtual_alloc"
                                        };
                                        push_event(format!(
                                            "VirtualProtect exec -> PAGE_GUARD 0x{ava:016x} (0x{asz:x}, {label})"
                                        ));
                                        guarded_ranges.push((ava, asz, label.to_string()));
                                    }
                                    if let Some(vp_va) = vp_bp_addr {
                                        if let Ok(orig) = set_int3(child.process, vp_va) {
                                            vp_orig_byte = orig;
                                        }
                                    }
                                }
                                PendingRetKind::VirtualAlloc { gsz } => {
                                    if let Ok(ctx) = read_thread_context(ev.dwThreadId) {
                                        let alloc_va = ctx.Rax;
                                        if alloc_va != 0 {
                                            if let Some((ava, asz)) = arm_guard_range(
                                                child.process,
                                                alloc_va,
                                                gsz,
                                                &mut saved_prot,
                                            ) {
                                                push_event(format!(
                                                    "VirtualAlloc exec -> PAGE_GUARD 0x{ava:016x} (0x{asz:x})"
                                                ));
                                                guarded_ranges.push((
                                                    ava,
                                                    asz,
                                                    "virtual_alloc".to_string(),
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(va_va) = va_bp_addr {
                                        if let Ok(orig) = set_int3(child.process, va_va) {
                                            va_orig_byte = orig;
                                        }
                                    }
                                }
                                PendingRetKind::NtProtect { base_ptr, size_ptr } => {
                                    let b = read_memory_resilient(child.process, base_ptr, 8);
                                    let s = read_memory_resilient(child.process, size_ptr, 8);
                                    if let (Ok(gva), Ok(gsz)) =
                                        (read_u64_le(&b, 0), read_u64_le(&s, 0))
                                    {
                                        let in_stub = gva >= ep_sec_range.0 && gva < ep_sec_range.1;
                                        let already = guarded_ranges
                                            .iter()
                                            .any(|(a, _, _)| *a == (gva & !0xFFF));
                                        if !in_stub && !already && gva >= 0x10000 {
                                            if let Some((ava, asz)) = arm_guard_range(
                                                child.process,
                                                gva,
                                                gsz.clamp(0x1000, 64 * 1024 * 1024),
                                                &mut saved_prot,
                                            ) {
                                                push_event(format!(
                                                    "NtProtectVirtualMemory exec -> PAGE_GUARD 0x{ava:016x} (0x{asz:x})"
                                                ));
                                                guarded_ranges.push((
                                                    ava,
                                                    asz,
                                                    "nt_protect".to_string(),
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(va) = ntpv_bp_addr {
                                        if let Ok(orig) = set_int3(child.process, va) {
                                            ntpv_orig_byte = orig;
                                        }
                                    }
                                }
                                PendingRetKind::NtAlloc { base_ptr, size_ptr } => {
                                    let b = read_memory_resilient(child.process, base_ptr, 8);
                                    let s = read_memory_resilient(child.process, size_ptr, 8);
                                    if let (Ok(gva), Ok(gsz)) =
                                        (read_u64_le(&b, 0), read_u64_le(&s, 0))
                                    {
                                        let already = guarded_ranges
                                            .iter()
                                            .any(|(a, _, _)| *a == (gva & !0xFFF));
                                        if !already && gva >= 0x10000 {
                                            if let Some((ava, asz)) = arm_guard_range(
                                                child.process,
                                                gva,
                                                gsz.clamp(0x1000, 64 * 1024 * 1024),
                                                &mut saved_prot,
                                            ) {
                                                push_event(format!(
                                                    "NtAllocateVirtualMemory exec -> PAGE_GUARD 0x{ava:016x} (0x{asz:x})"
                                                ));
                                                guarded_ranges.push((
                                                    ava,
                                                    asz,
                                                    "nt_alloc".to_string(),
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(va) = ntav_bp_addr {
                                        if let Ok(orig) = set_int3(child.process, va) {
                                            ntav_orig_byte = orig;
                                        }
                                    }
                                }
                                PendingRetKind::NtMapView { base_ptr, size_ptr } => {
                                    let b = read_memory_resilient(child.process, base_ptr, 8);
                                    let s = read_memory_resilient(child.process, size_ptr, 8);
                                    if let (Ok(gva), Ok(gsz)) =
                                        (read_u64_le(&b, 0), read_u64_le(&s, 0))
                                    {
                                        let already = guarded_ranges
                                            .iter()
                                            .any(|(a, _, _)| *a == (gva & !0xFFF));
                                        if !already && gva >= 0x10000 {
                                            if let Some((ava, asz)) = arm_guard_range(
                                                child.process,
                                                gva,
                                                gsz.clamp(0x1000, 64 * 1024 * 1024),
                                                &mut saved_prot,
                                            ) {
                                                push_event(format!(
                                                    "NtMapViewOfSection exec -> PAGE_GUARD 0x{ava:016x} (0x{asz:x})"
                                                ));
                                                guarded_ranges.push((
                                                    ava,
                                                    asz,
                                                    "nt_map_view".to_string(),
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(va) = ntmv_bp_addr {
                                        if let Ok(orig) = set_int3(child.process, va) {
                                            ntmv_orig_byte = orig;
                                        }
                                    }
                                }
                            }
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else {
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if code == STATUS_SINGLE_STEP {
                    if let Some(hw_va) = hwbp_addr {
                        if let Ok(ctx) = read_thread_context(ev.dwThreadId) {
                            if ctx.Rip == hw_va {
                                let _ = clear_thread_hwbp(ev.dwThreadId);
                                let oep = hw_va.saturating_sub(image_base) as u32;
                                captured_oep_rva = Some(oep);
                                trigger_reason =
                                    format!("Dr0 hardware breakpoint hit at RVA 0x{oep:08x}");
                                push_event(trigger_reason.clone());
                                break;
                            }
                        }
                    }
                    if let Some(bp_va) = rearm_bp_on_step.remove(&ev.dwThreadId) {
                        if vp_bp_addr == Some(bp_va) {
                            if let Ok(orig) = set_int3(child.process, bp_va) {
                                vp_orig_byte = orig;
                            }
                        } else if va_bp_addr == Some(bp_va) {
                            if let Ok(orig) = set_int3(child.process, bp_va) {
                                va_orig_byte = orig;
                            }
                        } else if ntpv_bp_addr == Some(bp_va) {
                            if let Ok(orig) = set_int3(child.process, bp_va) {
                                ntpv_orig_byte = orig;
                            }
                        } else if ntav_bp_addr == Some(bp_va) {
                            if let Ok(orig) = set_int3(child.process, bp_va) {
                                ntav_orig_byte = orig;
                            }
                        } else if ntmv_bp_addr == Some(bp_va) {
                            if let Ok(orig) = set_int3(child.process, bp_va) {
                                ntmv_orig_byte = orig;
                            }
                        }
                    }
                    if let Some((gva, gsz, orig_prot)) = rearm_guard_on_step.remove(&ev.dwThreadId)
                    {
                        let mut dummy = PAGE_PROTECTION_FLAGS(0);
                        let _ = unsafe {
                            VirtualProtectEx(
                                child.process,
                                gva as *const c_void,
                                gsz as usize,
                                orig_prot | PAGE_GUARD,
                                &mut dummy,
                            )
                        };
                    }
                } else if code == STATUS_GUARD_PAGE_VIOLATION && ep_armed_for_auto_oep {
                    if let Ok(mut ctx) = read_thread_context(ev.dwThreadId) {
                        let rip = ctx.Rip;
                        if let Some((gva, _, sec_name)) = guarded_ranges
                            .iter()
                            .find(|(va, sz, _)| rip >= *va && rip < va.saturating_add(*sz))
                            .cloned()
                        {
                            for (rva, rsz, _) in &guarded_ranges {
                                if let Some(&orig_prot) = saved_prot.get(rva) {
                                    let mut dummy = PAGE_PROTECTION_FLAGS(0);
                                    let _ = unsafe {
                                        VirtualProtectEx(
                                            child.process,
                                            *rva as *const c_void,
                                            *rsz as usize,
                                            orig_prot,
                                            &mut dummy,
                                        )
                                    };
                                }
                            }
                            if rip >= image_base
                                && rip < image_base.saturating_add(u64::from(image_size))
                            {
                                let oep = rip.saturating_sub(image_base) as u32;
                                captured_oep_rva = Some(oep);
                                trigger_reason = format!(
                                    "PAGE_GUARD OEP transition into '{sec_name}' at RVA 0x{oep:08x}"
                                );
                            } else {
                                captured_base_override = Some(gva);
                                let oep = rip.saturating_sub(gva) as u32;
                                captured_oep_rva = Some(oep);
                                trigger_reason = format!(
                                    "PAGE_GUARD OEP transition into VirtualAlloc region 0x{gva:016x} at RVA 0x{oep:08x}"
                                );
                            }
                            push_event(trigger_reason.clone());
                            break;
                        } else if step_rearm_budget > 0 {
                            let fault_va = exc.ExceptionInformation[1] as u64;
                            if let Some((gva, gsz, _)) = guarded_ranges
                                .iter()
                                .find(|(va, sz, _)| {
                                    fault_va >= *va && fault_va < va.saturating_add(*sz)
                                })
                                .cloned()
                            {
                                let orig_prot =
                                    saved_prot.get(&gva).copied().unwrap_or(PAGE_EXECUTE_READ);
                                step_rearm_budget -= 1;
                                rearm_guard_on_step.insert(ev.dwThreadId, (gva, gsz, orig_prot));
                                ctx.EFlags |= 0x100;
                                let _ = write_thread_context(ev.dwThreadId, &ctx);
                            }
                        }
                    }
                } else {
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            _ => {}
        }

        let _ = unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continue_status) };
    }

    if let Some(bva) = bp_addr {
        let _ = restore_int3(child.process, bva, bp_orig_byte);
    }
    if let Some((rts_va, rts_orig, _)) = hwbp_stage_bp {
        let _ = restore_int3(child.process, rts_va, rts_orig);
    }
    if let Some(vp_va) = vp_bp_addr {
        let _ = restore_int3(child.process, vp_va, vp_orig_byte);
    }
    if let Some(va_va) = va_bp_addr {
        let _ = restore_int3(child.process, va_va, va_orig_byte);
    }
    if let Some(va) = ntpv_bp_addr {
        let _ = restore_int3(child.process, va, ntpv_orig_byte);
    }
    if let Some(va) = ntav_bp_addr {
        let _ = restore_int3(child.process, va, ntav_orig_byte);
    }
    if let Some(va) = ntmv_bp_addr {
        let _ = restore_int3(child.process, va, ntmv_orig_byte);
    }
    for (_, (ret_va, ret_orig, _)) in pending_ret_bps {
        let _ = restore_int3(child.process, ret_va, ret_orig);
    }

    if child_exited && captured_oep_rva.is_none() {
        return Err("Traced child exited before OEP capture".to_string());
    }
    if image_base == 0 {
        return Err("Traced child exited before image base was reported".to_string());
    }

    let dump_base = captured_base_override.unwrap_or(image_base);
    let final_oep = captured_oep_rva.unwrap_or(ep_rva);
    if trigger_reason.is_empty() {
        trigger_reason = format!("Fallback snapshot at RVA 0x{final_oep:08x}");
    }

    let dump_size = if captured_base_override.is_some() {
        let hdr = read_memory_resilient(child.process, dump_base, 0x2000);
        PeLayout::parse(&hdr)
            .map(|l| (l.size_of_image as usize).clamp(0x2000, 128 * 1024 * 1024))
            .unwrap_or(0x10000)
    } else {
        (image_size as usize).clamp(0x2000, 128 * 1024 * 1024)
    };

    let mapped_dump = read_memory_resilient(child.process, dump_base, dump_size);
    let dump_layout = PeLayout::parse(&mapped_dump)?;
    let modules = enumerate_modules(child.process);

    let discovered_iat = if opts.rebuild_iat && dump_layout.is_pe64 {
        let reader = LiveProcess::from_existing_handle(
            child_pid,
            sample_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "sample.exe".to_string()),
            Some(sample_path.display().to_string()),
            child.process,
        )?;
        let exports = build_live_export_index(&reader, &modules, dump_base);
        scan_iat_thunks_with_reader(
            &mapped_dump,
            &dump_layout,
            &exports,
            Some(final_oep),
            dump_base,
            Some(&reader),
        )
    } else {
        DiscoveredIat::default()
    };

    let mut rebuild_opts = opts.rebuild.clone();
    rebuild_opts.oep_rva = Some(final_oep);
    rebuild_opts.update_image_base = Some(dump_base);

    let rebuilt = rebuild_pe_from_memory(
        &mapped_dump,
        if opts.rebuild_iat {
            Some(&discovered_iat)
        } else {
            None
        },
        &rebuild_opts,
    )?;

    Ok(TraceOutcome {
        child_pid,
        image_base: dump_base,
        captured_oep_rva: final_oep,
        trigger_reason,
        trace_events,
        loaded_dlls: loaded_dlls.max(modules.len()),
        discovered_iat,
        rebuilt,
    })
}

#[cfg(windows)]
fn find_kernelbase_export(
    proc_handle: windows::Win32::Foundation::HANDLE,
    sym_name: &str,
) -> Option<u64> {
    find_module_export(proc_handle, &["kernelbase.dll", "kernel32.dll"], sym_name)
}

#[cfg(windows)]
fn find_module_export(
    proc_handle: windows::Win32::Foundation::HANDLE,
    dll_names: &[&str],
    sym_name: &str,
) -> Option<u64> {
    use crate::pe_format::{parse_exports, PeLayout};
    use crate::win_mem::{enumerate_modules, read_memory_resilient};

    let modules = enumerate_modules(proc_handle);
    for &target in dll_names {
        if let Some(m) = modules.iter().find(|m| m.name.eq_ignore_ascii_case(target)) {
            let img =
                read_memory_resilient(proc_handle, m.base, (m.size as usize).min(16 * 1024 * 1024));
            if let Ok(layout) = PeLayout::parse(&img) {
                for exp in parse_exports(&img, &layout, true, &m.name) {
                    if exp.forwarder.is_none()
                        && (exp.name.as_deref() == Some(sym_name)
                            || exp.aliases.iter().any(|a| a == sym_name))
                    {
                        return Some(m.base.saturating_add(u64::from(exp.rva)));
                    }
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn set_thread_hwbp(tid: u32, va: u64) -> Result<(), String> {
    let mut ctx = read_thread_context(tid)?;
    ctx.Dr0 = va;
    ctx.Dr7 = (ctx.Dr7 & !0x000F_0003u64) | 0x1u64;
    write_thread_context(tid, &ctx)
}

#[cfg(windows)]
fn clear_thread_hwbp(tid: u32) -> Result<(), String> {
    let mut ctx = read_thread_context(tid)?;
    ctx.Dr0 = 0;
    ctx.Dr7 &= !0x000F_0003u64;
    write_thread_context(tid, &ctx)
}

#[cfg(windows)]
fn set_int3(proc_handle: windows::Win32::Foundation::HANDLE, va: u64) -> Result<u8, String> {
    use std::ffi::c_void;
    use windows::Win32::System::Diagnostics::Debug::{
        FlushInstructionCache, ReadProcessMemory, WriteProcessMemory,
    };
    use windows::Win32::System::Memory::{
        VirtualProtectEx, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
    };

    let mut orig = [0u8; 1];
    let mut read = 0usize;
    unsafe {
        ReadProcessMemory(
            proc_handle,
            va as *const c_void,
            orig.as_mut_ptr() as *mut c_void,
            1,
            Some(&mut read),
        )
        .map_err(|e| format!("ReadProcessMemory(bp) failed: {e}"))?;
    }
    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    let _ = unsafe {
        VirtualProtectEx(
            proc_handle,
            va as *const c_void,
            1,
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
    };
    let int3 = [0xCCu8; 1];
    let mut written = 0usize;
    unsafe {
        WriteProcessMemory(
            proc_handle,
            va as *const c_void,
            int3.as_ptr() as *const c_void,
            1,
            Some(&mut written),
        )
        .map_err(|e| format!("WriteProcessMemory(bp) failed: {e}"))?;
        let _ = FlushInstructionCache(proc_handle, Some(va as *const c_void), 1);
    }
    let mut dummy = PAGE_PROTECTION_FLAGS(0);
    let _ = unsafe { VirtualProtectEx(proc_handle, va as *const c_void, 1, old_prot, &mut dummy) };
    Ok(orig[0])
}

#[cfg(windows)]
fn restore_int3(
    proc_handle: windows::Win32::Foundation::HANDLE,
    va: u64,
    orig: u8,
) -> Result<(), String> {
    use std::ffi::c_void;
    use windows::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};
    use windows::Win32::System::Memory::{
        VirtualProtectEx, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
    };

    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    let _ = unsafe {
        VirtualProtectEx(
            proc_handle,
            va as *const c_void,
            1,
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
    };
    let byte = [orig];
    let mut written = 0usize;
    unsafe {
        WriteProcessMemory(
            proc_handle,
            va as *const c_void,
            byte.as_ptr() as *const c_void,
            1,
            Some(&mut written),
        )
        .map_err(|e| format!("WriteProcessMemory(restore) failed: {e}"))?;
        let _ = FlushInstructionCache(proc_handle, Some(va as *const c_void), 1);
    }
    let mut dummy = PAGE_PROTECTION_FLAGS(0);
    let _ = unsafe { VirtualProtectEx(proc_handle, va as *const c_void, 1, old_prot, &mut dummy) };
    Ok(())
}

#[cfg(windows)]
fn read_thread_context(
    tid: u32,
) -> Result<windows::Win32::System::Diagnostics::Debug::CONTEXT, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::{GetThreadContext, CONTEXT, CONTEXT_FLAGS};
    use windows::Win32::System::Threading::{OpenThread, THREAD_GET_CONTEXT};

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    let th = unsafe {
        OpenThread(THREAD_GET_CONTEXT, false, tid)
            .map_err(|e| format!("OpenThread({tid}) failed: {e}"))?
    };
    let mut ctx = AlignedContext(CONTEXT::default());
    ctx.0.ContextFlags = CONTEXT_FLAGS(0x0010_0013);
    let res = unsafe { GetThreadContext(th, &mut ctx.0) };
    unsafe {
        let _ = CloseHandle(th);
    }
    res.map_err(|e| format!("GetThreadContext failed: {e}"))?;
    Ok(ctx.0)
}

#[cfg(windows)]
fn write_thread_context(
    tid: u32,
    ctx: &windows::Win32::System::Diagnostics::Debug::CONTEXT,
) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::SetThreadContext;
    use windows::Win32::System::Threading::{OpenThread, THREAD_SET_CONTEXT};

    #[repr(C, align(16))]
    struct AlignedContext(windows::Win32::System::Diagnostics::Debug::CONTEXT);

    let th = unsafe {
        OpenThread(THREAD_SET_CONTEXT, false, tid)
            .map_err(|e| format!("OpenThread({tid}) failed: {e}"))?
    };
    let aligned = AlignedContext(*ctx);
    let res = unsafe { SetThreadContext(th, &aligned.0) };
    unsafe {
        let _ = CloseHandle(th);
    }
    res.map_err(|e| format!("SetThreadContext failed: {e}"))
}

#[cfg(windows)]
fn rewind_rip_one(tid: u32) -> Result<(), String> {
    let mut ctx = read_thread_context(tid)?;
    ctx.Rip = ctx.Rip.saturating_sub(1);
    write_thread_context(tid, &ctx)
}

#[cfg(not(windows))]
pub fn trace_and_unpack(_sample_path: &Path, _opts: &TraceOptions) -> Result<TraceOutcome, String> {
    Err("Controlled Win32 Debug API tracing requires Windows.".to_string())
}
