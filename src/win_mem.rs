use crate::{LoadedModule, MemoryRegion};

pub trait ProcessMemoryReader {
    fn pid(&self) -> u32;
    fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8>;
    fn query_regions(&self) -> Vec<MemoryRegion>;
    fn list_modules(&self) -> Vec<LoadedModule>;
}

#[derive(Debug, Clone)]
pub struct RawThreadSample {
    pub tid: u32,
    pub start_address: u64,
    pub current_rip: Option<u64>,
    pub hw_breakpoints: Vec<u64>,
    pub stack_frames: Vec<u64>,
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::core::{s, w, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, DuplicateHandle, BOOL, DUPLICATE_SAME_ACCESS, HANDLE, HMODULE,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        GetThreadContext, ReadProcessMemory, CONTEXT, CONTEXT_FLAGS,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next,
        PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED,
        MEM_PRIVATE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetMappedFileNameW, GetModuleFileNameExW, GetModuleInformation,
        QueryWorkingSetEx, LIST_MODULES_ALL, MODULEINFO,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, IsWow64Process, OpenProcess, OpenThread,
        QueryFullProcessImageNameW, PROCESS_MITIGATION_POLICY, PROCESS_NAME_WIN32,
        PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
        THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    };

    use crate::safety::{check_process_allowed, is_protected_process};
    use crate::win_mem::{ProcessMemoryReader, RawThreadSample};
    use crate::{LoadedModule, MemoryRegion, ProcessEntry, ProcessMitigations};

    pub struct OwnedHandle(pub HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct LiveProcess {
        pid: u32,
        name: String,
        path: Option<String>,
        arch: String,
        handle: OwnedHandle,
    }

    impl LiveProcess {
        pub fn open_for_read(pid: u32) -> Result<Self, String> {
            if pid <= 4 {
                check_process_allowed(pid, "System")?;
            }

            let handle = unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                    .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?
            };
            let owned = OwnedHandle(handle);

            let path = query_handle_image_path(owned.0);
            let name = path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| lookup_process_name_fast(pid))
                .unwrap_or_else(|| format!("pid_{pid}"));

            check_process_allowed(pid, &name)?;
            if let Some(ref p) = path {
                check_process_allowed(pid, p)?;
            }

            let arch = detect_arch(owned.0);

            Ok(Self {
                pid,
                name,
                path,
                arch,
                handle: owned,
            })
        }

        pub fn from_existing_handle(
            pid: u32,
            name: String,
            path: Option<String>,
            raw_handle: HANDLE,
        ) -> Result<Self, String> {
            check_process_allowed(pid, &name)?;
            if let Some(ref p) = path {
                check_process_allowed(pid, p)?;
            }
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                let cur = GetCurrentProcess();
                DuplicateHandle(
                    cur,
                    raw_handle,
                    cur,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
                .is_ok()
            };
            let handle = if dup_ok && !dup.is_invalid() {
                dup
            } else {
                unsafe {
                    OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                        .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?
                }
            };
            let owned = OwnedHandle(handle);
            if let Some(real_path) = query_handle_image_path(owned.0) {
                check_process_allowed(pid, &real_path)?;
            }
            let arch = detect_arch(owned.0);
            Ok(Self {
                pid,
                name,
                path,
                arch,
                handle: owned,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn path(&self) -> Option<&str> {
            self.path.as_deref()
        }

        pub fn arch(&self) -> &str {
            &self.arch
        }

        pub fn is_64(&self) -> bool {
            self.arch != "x86 (WOW64)"
        }

        pub fn raw_handle(&self) -> HANDLE {
            self.handle.0
        }

        pub fn query_regions_with_modules(&self, modules: &[LoadedModule]) -> Vec<MemoryRegion> {
            query_memory_regions(self.handle.0, modules)
        }

        pub fn query_mitigations(&self) -> ProcessMitigations {
            query_process_mitigations(self.handle.0)
        }

        pub fn enumerate_threads(&self) -> Vec<RawThreadSample> {
            enumerate_process_threads(self.handle.0, self.pid, self.is_64())
        }

        pub fn has_private_exec_pages(&self, base: u64, size: usize) -> bool {
            module_has_private_pages(self.handle.0, base, size)
        }

        pub fn mapped_file_name(&self, addr: u64) -> Option<String> {
            get_mapped_file_name(self.handle.0, addr)
        }
    }

    impl ProcessMemoryReader for LiveProcess {
        fn pid(&self) -> u32 {
            self.pid
        }

        fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8> {
            read_memory_resilient(self.handle.0, addr, len)
        }

        fn query_regions(&self) -> Vec<MemoryRegion> {
            let modules = self.list_modules();
            query_memory_regions(self.handle.0, &modules)
        }

        fn list_modules(&self) -> Vec<LoadedModule> {
            enumerate_modules(self.handle.0)
        }
    }

    fn query_handle_image_path(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .ok()
            .map(|_| String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    fn lookup_process_name_fast(pid: u32) -> Option<String> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()? };
        let _guard = OwnedHandle(snap);
        let mut pe = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap, &mut pe) }.is_err() {
            return None;
        }
        loop {
            if pe.th32ProcessID == pid {
                return Some(utf16_z_to_string(&pe.szExeFile));
            }
            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }
        None
    }

    pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
        let snap = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?
        };
        let _guard = OwnedHandle(snap);

        let mut pe = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut out = Vec::new();
        let first_ok = unsafe { Process32FirstW(snap, &mut pe) }.is_ok();
        if !first_ok {
            return Ok(out);
        }

        loop {
            let pid = pe.th32ProcessID;
            let name = utf16_z_to_string(&pe.szExeFile);
            let protected_reason = is_protected_process(pid, &name);
            let protected = protected_reason.is_some();

            let (path, arch) = if !protected {
                query_limited_path_and_arch(pid)
            } else {
                (None, "protected".to_string())
            };

            out.push(ProcessEntry {
                pid,
                name,
                path,
                arch,
                protected,
                protected_reason,
            });

            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }

        out.sort_by(|a, b| a.protected.cmp(&b.protected).then(a.pid.cmp(&b.pid)));
        Ok(out)
    }

    fn query_limited_path_and_arch(pid: u32) -> (Option<String>, String) {
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            return (None, "unknown".to_string());
        };
        let _guard = OwnedHandle(h);
        let path = query_handle_image_path(h);
        let arch = detect_arch(h);
        (path, arch)
    }

    pub fn detect_arch(handle: HANDLE) -> String {
        let mut is_wow64 = BOOL(0);
        if unsafe { IsWow64Process(handle, &mut is_wow64) }.is_ok() {
            if is_wow64.as_bool() {
                return "x86 (WOW64)".to_string();
            }
            return "x64".to_string();
        }
        "unknown".to_string()
    }

    pub fn read_memory_resilient(handle: HANDLE, base: u64, len: usize) -> Vec<u8> {
        let capped = len.min(128 * 1024 * 1024);
        let mut out = vec![0u8; capped];
        if capped == 0 {
            return out;
        }

        let mut read = 0usize;
        if unsafe {
            ReadProcessMemory(
                handle,
                base as *const c_void,
                out.as_mut_ptr() as *mut c_void,
                capped,
                Some(&mut read),
            )
        }
        .is_ok()
            && read == capped
        {
            return out;
        }

        let mut offset = 0usize;
        while offset < capped {
            let cur_addr = base.saturating_add(offset as u64);
            let to_page_end = (0x1000u64 - (cur_addr & 0xFFF)) as usize;
            let chunk = (capped - offset).min(to_page_end);
            let mut chunk_read = 0usize;
            let _ = unsafe {
                ReadProcessMemory(
                    handle,
                    cur_addr as *const c_void,
                    out[offset..offset + chunk].as_mut_ptr() as *mut c_void,
                    chunk,
                    Some(&mut chunk_read),
                )
            };
            offset += chunk;
        }
        out
    }

    pub fn enumerate_modules(handle: HANDLE) -> Vec<LoadedModule> {
        let mut capacity = 512usize;
        let mut mods = vec![HMODULE::default(); capacity];
        let mut needed = 0u32;

        for _ in 0..3 {
            if unsafe {
                EnumProcessModulesEx(
                    handle,
                    mods.as_mut_ptr(),
                    (mods.len() * size_of::<HMODULE>()) as u32,
                    &mut needed,
                    LIST_MODULES_ALL,
                )
            }
            .is_err()
            {
                return Vec::new();
            }
            let required = needed as usize / size_of::<HMODULE>();
            if required <= mods.len() || capacity >= 4096 {
                break;
            }
            capacity = required.min(4096);
            mods.resize(capacity, HMODULE::default());
        }

        let count = (needed as usize / size_of::<HMODULE>()).min(mods.len());
        let mut out = Vec::with_capacity(count);
        for &hmod in &mods[..count] {
            let mut info = MODULEINFO::default();
            if unsafe {
                GetModuleInformation(handle, hmod, &mut info, size_of::<MODULEINFO>() as u32)
            }
            .is_err()
            {
                continue;
            }
            let mut path_buf = vec![0u16; 1024];
            let path_len = unsafe { GetModuleFileNameExW(handle, hmod, &mut path_buf) } as usize;
            let path = if path_len > 0 {
                String::from_utf16_lossy(&path_buf[..path_len])
            } else {
                String::new()
            };
            let name = path
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string();

            out.push(LoadedModule {
                name,
                path,
                base: info.lpBaseOfDll as u64,
                size: info.SizeOfImage,
                entry_point: info.EntryPoint as u64,
                signed_hint: false,
            });
        }
        out
    }

    pub fn query_memory_regions(handle: HANDLE, modules: &[LoadedModule]) -> Vec<MemoryRegion> {
        let mut out = Vec::new();
        let mut addr: u64 = 0;
        let max_user_addr: u64 = 0x0000_7FFF_FFFF_0000;

        while addr < max_user_addr {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let got = unsafe {
                VirtualQueryEx(
                    handle,
                    Some(addr as *const c_void),
                    &mut mbi,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 || mbi.RegionSize == 0 {
                break;
            }
            let base = mbi.BaseAddress as u64;
            let size = mbi.RegionSize as u64;

            if mbi.State == MEM_COMMIT {
                let protect = mbi.Protect;
                let executable = is_executable_protect(protect);
                let writable = is_writable_protect(protect);
                let alloc_base = mbi.AllocationBase as u64;
                let mapped_module = modules
                    .iter()
                    .find(|m| {
                        (alloc_base != 0 && m.base == alloc_base)
                            || (base >= m.base && base < m.base.saturating_add(u64::from(m.size)))
                    })
                    .map(|m| m.name.clone());

                out.push(MemoryRegion {
                    base,
                    size,
                    state: format_state(mbi.State.0),
                    protect: format_protect(protect),
                    mem_type: format_mem_type(mbi.Type.0),
                    executable,
                    writable,
                    mapped_module,
                });
            }

            let next = base.saturating_add(size);
            if next <= addr {
                break;
            }
            addr = next;
        }
        out
    }

    pub fn query_process_mitigations(handle: HANDLE) -> ProcessMitigations {
        let mut m = ProcessMitigations::default();

        let mut dep = [0u32; 2];
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(0),
                dep.as_mut_ptr() as *mut c_void,
                size_of::<[u32; 2]>(),
            )
        }
        .is_ok()
        {
            m.dep_enabled = (dep[0] & 1) != 0;
        }

        let mut aslr = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(1),
                &mut aslr as *mut u32 as *mut c_void,
                size_of::<u32>(),
            )
        }
        .is_ok()
        {
            m.aslr_bottom_up = (aslr & 1) != 0;
            m.aslr_force_relocate = (aslr & 2) != 0;
            m.aslr_high_entropy = (aslr & 4) != 0;
        }

        let mut acg = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(2),
                &mut acg as *mut u32 as *mut c_void,
                size_of::<u32>(),
            )
        }
        .is_ok()
        {
            m.acg_prohibit_dynamic_code = (acg & 1) != 0;
        }

        let mut ext = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(4),
                &mut ext as *mut u32 as *mut c_void,
                size_of::<u32>(),
            )
        }
        .is_ok()
        {
            m.extension_point_disable = (ext & 1) != 0;
        }

        let mut cfg = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(7),
                &mut cfg as *mut u32 as *mut c_void,
                size_of::<u32>(),
            )
        }
        .is_ok()
        {
            m.cfg_enabled = (cfg & 1) != 0;
        }

        let mut cig = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                handle,
                PROCESS_MITIGATION_POLICY(8),
                &mut cig as *mut u32 as *mut c_void,
                size_of::<u32>(),
            )
        }
        .is_ok()
        {
            m.cig_ms_signed_only = (cig & 1) != 0;
        }

        m
    }

    pub fn enumerate_process_threads(
        proc_handle: HANDLE,
        pid: u32,
        is_64: bool,
    ) -> Vec<RawThreadSample> {
        type NtQueryInfoThreadFn =
            unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

        let nt_query: Option<NtQueryInfoThreadFn> = unsafe {
            GetModuleHandleW(w!("ntdll.dll"))
                .ok()
                .and_then(|h| GetProcAddress(h, s!("NtQueryInformationThread")))
                .map(|p| std::mem::transmute::<_, NtQueryInfoThreadFn>(p))
        };

        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) else {
            return Vec::new();
        };
        let _guard = OwnedHandle(snap);

        let mut te = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        if unsafe { Thread32First(snap, &mut te) }.is_err() {
            return Vec::new();
        }

        let mut out = Vec::new();
        loop {
            if te.th32OwnerProcessID == pid {
                let tid = te.th32ThreadID;
                if let Ok(th) =
                    unsafe { OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, false, tid) }
                {
                    let _tg = OwnedHandle(th);
                    let mut start_addr: u64 = 0;
                    if let Some(qfn) = nt_query {
                        let mut ret_len = 0u32;
                        let status = unsafe {
                            qfn(
                                th,
                                9,
                                &mut start_addr as *mut u64 as *mut c_void,
                                size_of::<u64>() as u32,
                                &mut ret_len,
                            )
                        };
                        if status < 0 {
                            start_addr = 0;
                        }
                    }

                    let mut current_rip = None;
                    let mut hw_breakpoints = Vec::new();
                    let mut stack_frames = Vec::new();

                    if is_64 {
                        #[repr(C, align(16))]
                        struct AlignedCtx(CONTEXT);
                        let mut ctx = AlignedCtx(CONTEXT::default());
                        ctx.0.ContextFlags = CONTEXT_FLAGS(0x0010_0013);
                        if unsafe { GetThreadContext(th, &mut ctx.0) }.is_ok() {
                            current_rip = Some(ctx.0.Rip);
                            let dr_regs = [ctx.0.Dr0, ctx.0.Dr1, ctx.0.Dr2, ctx.0.Dr3];
                            for (slot, &dr) in dr_regs.iter().enumerate() {
                                let local_en = (ctx.0.Dr7 & (1u64 << (slot * 2))) != 0;
                                let global_en = (ctx.0.Dr7 & (1u64 << (slot * 2 + 1))) != 0;
                                if (local_en || global_en) && dr >= 0x10000 {
                                    hw_breakpoints.push(dr);
                                }
                            }
                            stack_frames =
                                walk_thread_stack_frames(proc_handle, ctx.0.Rsp, ctx.0.Rbp);
                        }
                    }

                    out.push(RawThreadSample {
                        tid,
                        start_address: start_addr,
                        current_rip,
                        hw_breakpoints,
                        stack_frames,
                    });
                    if out.len() >= 128 {
                        break;
                    }
                }
            }
            if unsafe { Thread32Next(snap, &mut te) }.is_err() {
                break;
            }
        }
        out
    }

    fn walk_thread_stack_frames(proc_handle: HANDLE, rsp: u64, rbp: u64) -> Vec<u64> {
        let mut frames = Vec::new();
        let valid_user = |va: u64| (0x10000..0x0000_7FFF_FFFF_0000).contains(&va);
        let read_u64 = |addr: u64| -> Option<u64> {
            let mut buf = [0u8; 8];
            let mut n = 0usize;
            unsafe {
                ReadProcessMemory(
                    proc_handle,
                    addr as *const c_void,
                    buf.as_mut_ptr() as *mut c_void,
                    8,
                    Some(&mut n),
                )
                .ok()?;
            }
            (n == 8).then(|| u64::from_le_bytes(buf))
        };

        if valid_user(rsp) {
            if let Some(top_ret) = read_u64(rsp) {
                if valid_user(top_ret) {
                    frames.push(top_ret);
                }
            }
        }

        let mut cur_rbp = rbp;
        for _ in 0..12 {
            if !valid_user(cur_rbp) || (cur_rbp & 7) != 0 {
                break;
            }
            let mut pair = [0u8; 16];
            let mut n = 0usize;
            if unsafe {
                ReadProcessMemory(
                    proc_handle,
                    cur_rbp as *const c_void,
                    pair.as_mut_ptr() as *mut c_void,
                    16,
                    Some(&mut n),
                )
            }
            .is_err()
                || n != 16
            {
                break;
            }
            let next_rbp = u64::from_le_bytes([
                pair[0], pair[1], pair[2], pair[3], pair[4], pair[5], pair[6], pair[7],
            ]);
            let ret_va = u64::from_le_bytes([
                pair[8], pair[9], pair[10], pair[11], pair[12], pair[13], pair[14], pair[15],
            ]);
            if valid_user(ret_va) && !frames.contains(&ret_va) {
                frames.push(ret_va);
            }
            if next_rbp <= cur_rbp || next_rbp.saturating_sub(cur_rbp) > 0x10000 {
                break;
            }
            cur_rbp = next_rbp;
        }
        frames
    }

    pub fn module_has_private_pages(handle: HANDLE, base: u64, size: usize) -> bool {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct WsExEntry {
            va: *mut c_void,
            flags: usize,
        }

        let pages = size.min(16 * 1024 * 1024).div_ceil(0x1000);
        if pages == 0 {
            return false;
        }
        let mut entries = Vec::with_capacity(pages);
        for p in 0..pages {
            entries.push(WsExEntry {
                va: (base.saturating_add((p * 0x1000) as u64)) as *mut c_void,
                flags: 0,
            });
        }
        if unsafe {
            QueryWorkingSetEx(
                handle,
                entries.as_mut_ptr() as *mut c_void,
                (entries.len() * size_of::<WsExEntry>()) as u32,
            )
        }
        .is_err()
        {
            return true;
        }
        entries
            .iter()
            .any(|e| (e.flags & 1) != 0 && (e.flags & (1usize << 15)) == 0)
    }

    pub fn get_mapped_file_name(handle: HANDLE, addr: u64) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        let n = unsafe { GetMappedFileNameW(handle, addr as *const c_void, &mut buf) } as usize;
        if n == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&buf[..n]))
        }
    }

    fn is_executable_protect(p: PAGE_PROTECTION_FLAGS) -> bool {
        let base = PAGE_PROTECTION_FLAGS(p.0 & 0xFF);
        base == PAGE_EXECUTE
            || base == PAGE_EXECUTE_READ
            || base == PAGE_EXECUTE_READWRITE
            || base == PAGE_EXECUTE_WRITECOPY
    }

    fn is_writable_protect(p: PAGE_PROTECTION_FLAGS) -> bool {
        let base = PAGE_PROTECTION_FLAGS(p.0 & 0xFF);
        base == PAGE_READWRITE
            || base == PAGE_WRITECOPY
            || base == PAGE_EXECUTE_READWRITE
            || base == PAGE_EXECUTE_WRITECOPY
    }

    fn format_state(s: u32) -> String {
        if s == MEM_COMMIT.0 {
            "COMMIT".to_string()
        } else if s == MEM_RESERVE.0 {
            "RESERVE".to_string()
        } else if s == MEM_FREE.0 {
            "FREE".to_string()
        } else {
            format!("0x{s:x}")
        }
    }

    fn format_mem_type(t: u32) -> String {
        if t == MEM_IMAGE.0 {
            "IMAGE".to_string()
        } else if t == MEM_MAPPED.0 {
            "MAPPED".to_string()
        } else if t == MEM_PRIVATE.0 {
            "PRIVATE".to_string()
        } else {
            format!("0x{t:x}")
        }
    }

    fn format_protect(p: PAGE_PROTECTION_FLAGS) -> String {
        let base = PAGE_PROTECTION_FLAGS(p.0 & 0xFF);
        let mut s = if base == PAGE_NOACCESS {
            "---".to_string()
        } else if base == PAGE_READONLY {
            "R--".to_string()
        } else if base == PAGE_READWRITE {
            "RW-".to_string()
        } else if base == PAGE_WRITECOPY {
            "RWC".to_string()
        } else if base == PAGE_EXECUTE {
            "--X".to_string()
        } else if base == PAGE_EXECUTE_READ {
            "R-X".to_string()
        } else if base == PAGE_EXECUTE_READWRITE {
            "RWX".to_string()
        } else if base == PAGE_EXECUTE_WRITECOPY {
            "RXC".to_string()
        } else {
            format!("0x{:x}", p.0)
        };
        if (p.0 & PAGE_GUARD.0) != 0 {
            s.push_str("+G");
        }
        s
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::win_mem::{ProcessMemoryReader, RawThreadSample};
    use crate::{LoadedModule, MemoryRegion, ProcessEntry, ProcessMitigations};

    pub struct LiveProcess;

    impl LiveProcess {
        pub fn open_for_read(_pid: u32) -> Result<Self, String> {
            Err("Live Windows process inspection requires Windows (offline `rebuild` works cross-platform).".to_string())
        }

        pub fn name(&self) -> &str {
            ""
        }

        pub fn path(&self) -> Option<&str> {
            None
        }

        pub fn arch(&self) -> &str {
            "unsupported"
        }

        pub fn is_64(&self) -> bool {
            true
        }

        pub fn query_regions_with_modules(&self, _modules: &[LoadedModule]) -> Vec<MemoryRegion> {
            Vec::new()
        }

        pub fn query_mitigations(&self) -> ProcessMitigations {
            ProcessMitigations::default()
        }

        pub fn enumerate_threads(&self) -> Vec<RawThreadSample> {
            Vec::new()
        }

        pub fn has_private_exec_pages(&self, _base: u64, _size: usize) -> bool {
            false
        }

        pub fn mapped_file_name(&self, _addr: u64) -> Option<String> {
            None
        }
    }

    impl ProcessMemoryReader for LiveProcess {
        fn pid(&self) -> u32 {
            0
        }
        fn read_bytes(&self, _addr: u64, _len: usize) -> Vec<u8> {
            Vec::new()
        }
        fn query_regions(&self) -> Vec<MemoryRegion> {
            Vec::new()
        }
        fn list_modules(&self) -> Vec<LoadedModule> {
            Vec::new()
        }
    }

    pub fn list_processes() -> Result<Vec<ProcessEntry>, String> {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
pub use imp::{detect_arch, enumerate_modules, read_memory_resilient};
pub use imp::{list_processes, LiveProcess};
