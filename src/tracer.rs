//! Controlled Win32 Debug API sample launcher and Auto-OEP unpacker tracer.
//!
//! Launches a user-supplied PE executable under `DEBUG_ONLY_THIS_PROCESS`, catches either
//! EntryPoint (`ep`), an explicit OEP RVA (`--oep`), or a `PAGE_GUARD` cross-section OEP
//! transition (`oep`), dumps live memory, rebuilds `.kiwiiat`, and cleanly terminates the child.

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
    pub rebuild: RebuildOptions,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            mode: TraceMode::AutoOep,
            rebuild_iat: true,
            timeout_ms: 8000,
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

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE, STATUS_BREAKPOINT,
        STATUS_GUARD_PAGE_VIOLATION,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        ContinueDebugEvent, WaitForDebugEvent, CREATE_PROCESS_DEBUG_EVENT, DEBUG_EVENT,
        EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    };
    use windows::Win32::System::Memory::{
        VirtualProtectEx, PAGE_EXECUTE_READ, PAGE_GUARD, PAGE_PROTECTION_FLAGS,
    };
    use windows::Win32::System::Threading::{
        CreateProcessW, TerminateProcess, DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    use crate::iat::scan_iat_thunks;
    use crate::pe_format::PeLayout;
    use crate::rebuilder::rebuild_pe_from_memory;
    use crate::scanner::build_live_export_index;
    use crate::win_mem::{enumerate_modules, read_memory_resilient, LiveProcess};

    if !sample_path.exists() {
        return Err(format!("Sample not found: {}", sample_path.display()));
    }

    let mut cmdline: Vec<u16> = format!("\"{}\"", sample_path.display())
        .encode_utf16()
        .collect();
    cmdline.push(0);

    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    unsafe {
        CreateProcessW(
            None,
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
        process: HANDLE,
        thread: HANDLE,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = TerminateProcess(self.process, 0);
                let _ = CloseHandle(self.thread);
                let _ = CloseHandle(self.process);
            }
        }
    }

    let child = ChildGuard {
        process: pi.hProcess,
        thread: pi.hThread,
    };
    let child_pid = pi.dwProcessId;
    let started = Instant::now();

    let mut image_base: u64 = 0;
    let mut image_size: u32 = 0;
    let mut ep_rva: u32 = 0;
    let mut loaded_dlls = 0usize;
    let mut initial_bp_seen = false;
    let mut bp_addr: Option<u64> = None;
    let mut bp_orig_byte: u8 = 0;
    let mut guarded_ranges: Vec<(u64, u64, String)> = Vec::new();
    let mut ep_section_name: Option<String> = None;
    let mut ep_armed_for_auto_oep = false;
    let mut saved_prot: HashMap<u64, PAGE_PROTECTION_FLAGS> = HashMap::new();

    let mut captured_oep_rva: Option<u32> = None;
    let mut trigger_reason = String::new();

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
                    if let Some(sec) = layout.section_for_rva(ep_rva) {
                        ep_section_name = Some(sec.name.clone());
                    }
                    // Record other executable sections for PAGE_GUARD Auto-OEP trapping.
                    for sec in &layout.sections {
                        if sec.is_executable() && Some(sec.name.as_str()) != ep_section_name.as_deref()
                        {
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
                let _ = unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)
                };
                break;
            }
            EXCEPTION_DEBUG_EVENT => {
                let exc = unsafe { ev.u.Exception.ExceptionRecord };
                let code = exc.ExceptionCode;

                if code == STATUS_BREAKPOINT {
                    if !initial_bp_seen {
                        initial_bp_seen = true;
                        // Arm target breakpoint (EP or explicit OEP).
                        let target_rva = match opts.mode {
                            TraceMode::EntryPoint => ep_rva,
                            TraceMode::ExplicitOep(r) => r,
                            TraceMode::AutoOep => ep_rva,
                        };
                        if image_base != 0 && target_rva != 0 {
                            let target_va = image_base.saturating_add(u64::from(target_rva));
                            if let Ok(orig) = set_int3(child.process, target_va) {
                                bp_addr = Some(target_va);
                                bp_orig_byte = orig;
                            }
                        }
                    } else if let Some(bva) = bp_addr {
                        let exc_addr = exc.ExceptionAddress as u64;
                        if exc_addr == bva {
                            // Restore original byte and rewind RIP by 1
                            let _ = restore_int3(child.process, bva, bp_orig_byte);
                            let _ = rewind_rip_one(ev.dwThreadId);
                            bp_addr = None;

                            match opts.mode {
                                TraceMode::EntryPoint => {
                                    captured_oep_rva =
                                        Some(bva.saturating_sub(image_base) as u32);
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
                                    if !ep_armed_for_auto_oep && !guarded_ranges.is_empty() {
                                        // Multi-section executable: arm PAGE_GUARD on non-EP
                                        // executable sections so transition out of unpacker stub
                                        // into the unpacked code section traps at exact OEP!
                                        ep_armed_for_auto_oep = true;
                                        for (va, sz, _) in &guarded_ranges {
                                            let mut old = PAGE_PROTECTION_FLAGS(0);
                                            if unsafe {
                                                VirtualProtectEx(
                                                    child.process,
                                                    *va as *const c_void,
                                                    *sz as usize,
                                                    PAGE_EXECUTE_READ | PAGE_GUARD,
                                                    &mut old,
                                                )
                                            }
                                            .is_ok()
                                            {
                                                saved_prot.insert(*va, old);
                                            }
                                        }
                                    } else {
                                        // Single executable section (normal non-packed PE): capture at EP
                                        captured_oep_rva = Some(ep_rva);
                                        trigger_reason = format!(
                                            "Auto-OEP captured at EntryPoint RVA 0x{ep_rva:08x} (single code section)"
                                        );
                                        break;
                                    }
                                }
                            }
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                        }
                    } else {
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                } else if code == STATUS_GUARD_PAGE_VIOLATION && ep_armed_for_auto_oep {
                    // Check if instruction pointer (RIP) landed in one of our guarded code sections!
                    if let Ok(rip) = read_thread_rip(ev.dwThreadId) {
                        if let Some((va, _, sec_name)) = guarded_ranges
                            .iter()
                            .find(|(va, sz, _)| rip >= *va && rip < va.saturating_add(*sz))
                        {
                            // Restore original protections on all guarded ranges before dumping.
                            for (gva, gsz, _) in &guarded_ranges {
                                if let Some(&orig_prot) = saved_prot.get(gva) {
                                    let mut dummy = PAGE_PROTECTION_FLAGS(0);
                                    let _ = unsafe {
                                        VirtualProtectEx(
                                            child.process,
                                            *gva as *const c_void,
                                            *gsz as usize,
                                            orig_prot,
                                            &mut dummy,
                                        )
                                    };
                                }
                            }
                            let _ = va;
                            let oep = rip.saturating_sub(image_base) as u32;
                            captured_oep_rva = Some(oep);
                            trigger_reason = format!(
                                "PAGE_GUARD cross-section OEP transition into '{sec_name}' at RVA 0x{oep:08x}"
                            );
                            break;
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

    // Restore any remaining software breakpoint before dumping memory!
    if let Some(bva) = bp_addr {
        let _ = restore_int3(child.process, bva, bp_orig_byte);
    }

    let final_oep = captured_oep_rva.unwrap_or(ep_rva);
    if trigger_reason.is_empty() {
        trigger_reason = format!(
            "Fallback snapshot at RVA 0x{final_oep:08x} (timeout/exit reached)"
        );
    }

    if image_base == 0 {
        return Err("Traced child exited before CREATE_PROCESS_DEBUG_EVENT reported image base".to_string());
    }

    let dump_size = (image_size as usize).clamp(0x2000, 128 * 1024 * 1024);
    let mapped_dump = read_memory_resilient(child.process, image_base, dump_size);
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
        let exports = build_live_export_index(&reader, &modules, image_base);
        scan_iat_thunks(&mapped_dump, &dump_layout, &exports)
    } else {
        DiscoveredIat::default()
    };

    let mut rebuild_opts = opts.rebuild.clone();
    rebuild_opts.oep_rva = Some(final_oep);
    rebuild_opts.update_image_base = Some(image_base);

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
        image_base,
        captured_oep_rva: final_oep,
        trigger_reason,
        loaded_dlls: loaded_dlls.max(modules.len()),
        discovered_iat,
        rebuilt,
    })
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
fn read_thread_rip(tid: u32) -> Result<u64, String> {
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
    ctx.0.ContextFlags = CONTEXT_FLAGS(0x0010_0001); // CONTEXT_AMD64 | CONTEXT_CONTROL
    let res = unsafe { GetThreadContext(th, &mut ctx.0) };
    unsafe {
        let _ = CloseHandle(th);
    }
    res.map_err(|e| format!("GetThreadContext failed: {e}"))?;
    Ok(ctx.0.Rip)
}

#[cfg(windows)]
fn rewind_rip_one(tid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, SetThreadContext, CONTEXT, CONTEXT_FLAGS,
    };
    use windows::Win32::System::Threading::{
        OpenThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
    };

    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    let th = unsafe {
        OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, false, tid)
            .map_err(|e| format!("OpenThread({tid}) failed: {e}"))?
    };
    let mut ctx = AlignedContext(CONTEXT::default());
    ctx.0.ContextFlags = CONTEXT_FLAGS(0x0010_0001);
    let get_res = unsafe { GetThreadContext(th, &mut ctx.0) };
    if get_res.is_ok() {
        ctx.0.Rip = ctx.0.Rip.saturating_sub(1);
        let _ = unsafe { SetThreadContext(th, &ctx.0) };
    }
    unsafe {
        let _ = CloseHandle(th);
    }
    get_res.map_err(|e| format!("GetThreadContext failed: {e}"))
}

#[cfg(not(windows))]
pub fn trace_and_unpack(_sample_path: &Path, _opts: &TraceOptions) -> Result<TraceOutcome, String> {
    Err("Controlled Win32 Debug API tracing requires Windows.".to_string())
}
