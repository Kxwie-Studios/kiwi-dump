//! Live process enumeration, module discovery, virtual memory mapping, and page-wise
//! memory reading via Win32 APIs (with safe stubs on non-Windows hosts).

use crate::{LoadedModule, MemoryRegion};

pub trait ProcessMemoryReader {
    fn pid(&self) -> u32;
    fn read_bytes(&self, addr: u64, len: usize) -> Vec<u8>;
    fn query_regions(&self) -> Vec<MemoryRegion>;
    fn list_modules(&self) -> Vec<LoadedModule>;
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HMODULE};
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED,
        MEM_PRIVATE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL,
        MODULEINFO,
    };
    use windows::Win32::System::Threading::{
        IsWow64Process, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    use crate::safety::{check_process_allowed, is_protected_process};
    use crate::win_mem::ProcessMemoryReader;
    use crate::{LoadedModule, MemoryRegion, ProcessEntry};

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
            let (name, path, arch) = lookup_process_meta(pid)?;
            check_process_allowed(pid, &name)?;

            let handle = unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                    .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?
            };

            Ok(Self {
                pid,
                name,
                path,
                arch,
                handle: OwnedHandle(handle),
            })
        }

        pub fn from_existing_handle(
            pid: u32,
            name: String,
            path: Option<String>,
            raw_handle: HANDLE,
        ) -> Result<Self, String> {
            check_process_allowed(pid, &name)?;
            // Duplicate or query arch directly; caller owns handle so we open our own read handle
            let _ = raw_handle;
            let handle = unsafe {
                OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
                    .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?
            };
            let arch = detect_arch(handle);
            Ok(Self {
                pid,
                name,
                path,
                arch,
                handle: OwnedHandle(handle),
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

        pub fn raw_handle(&self) -> HANDLE {
            self.handle.0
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

        out.sort_by_key(|p| p.pid);
        Ok(out)
    }

    fn lookup_process_meta(pid: u32) -> Result<(String, Option<String>, String), String> {
        let list = list_processes()?;
        if let Some(entry) = list.into_iter().find(|p| p.pid == pid) {
            return Ok((entry.name, entry.path, entry.arch));
        }
        Err(format!("Process PID {pid} not found"))
    }

    fn query_limited_path_and_arch(pid: u32) -> (Option<String>, String) {
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            return (None, "unknown".to_string());
        };
        let _guard = OwnedHandle(h);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let path = unsafe {
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
                .ok()
                .map(|_| String::from_utf16_lossy(&buf[..len as usize]))
        };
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

        // Fast path: single ReadProcessMemory call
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

        // Fallback: page-by-page copy so guard/unmapped interior holes zero-fill cleanly
        let page_size = 0x1000usize;
        let mut offset = 0usize;
        while offset < capped {
            let chunk = (capped - offset).min(page_size);
            let mut chunk_read = 0usize;
            let _ = unsafe {
                ReadProcessMemory(
                    handle,
                    base.saturating_add(offset as u64) as *const c_void,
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
        let mut mods = vec![HMODULE::default(); 512];
        let mut needed = 0u32;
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
                let mapped_module = modules
                    .iter()
                    .find(|m| base >= m.base && base < m.base.saturating_add(u64::from(m.size)))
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
    use crate::win_mem::ProcessMemoryReader;
    use crate::{LoadedModule, MemoryRegion, ProcessEntry};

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

pub use imp::{list_processes, LiveProcess};
#[cfg(windows)]
pub use imp::{enumerate_modules, read_memory_resilient};
