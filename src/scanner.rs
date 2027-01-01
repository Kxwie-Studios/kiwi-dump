use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::iat::{scan_iat_thunks_with_reader, DiscoveredIat, ExportIndex};
use crate::pe_format::{
    collect_iat_byte_mask, map_disk_image_and_relocate, parse_exports, read_u32_le, read_u64_le,
    PeLayout, DIR_IMPORT, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE,
};
use crate::rebuilder::{rebuild_pe_from_memory, RebuildOptions, RebuildOutput};
use crate::win_mem::{LiveProcess, ProcessMemoryReader};
use crate::{
    disassemble_compact, extract_region_strings, format_hex_bytes, shannon_entropy, Anomaly,
    HookDiff, IatHookFinding, LoadedModule, ScanReport, ScanSummary, ThreadFinding,
};

fn detect_process_runtimes(modules: &[LoadedModule]) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    let mut push_tag = |tag: &str| {
        if !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
        }
    };

    for m in modules {
        let low = m.name.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "clr.dll" | "coreclr.dll" | "clrjit.dll" | "mscorjit.dll" | "mscorwks.dll"
        ) {
            push_tag("CLR");
        } else if matches!(
            low.as_str(),
            "chakra.dll" | "jscript9.dll" | "jscript9legacy.dll"
        ) {
            push_tag("Chakra");
        } else if matches!(
            low.as_str(),
            "chrome.dll" | "msedge.dll" | "libcef.dll" | "node.exe" | "v8.dll"
        ) {
            push_tag("V8");
        } else if low == "jvm.dll" {
            push_tag("JVM");
        } else if matches!(
            low.as_str(),
            "d3d10warp.dll"
                | "microsoft.internal.warppal.dll"
                | "d3dcompiler_47.dll"
                | "nvoglv64.dll"
                | "atio6axx.dll"
                | "amdxc64.dll"
        ) {
            push_tag("ShaderJIT");
        } else if low == "atlthunk.dll" {
            push_tag("ATL");
        }
    }

    if tags.is_empty() {
        tags.push("Native".to_string());
    }
    tags
}

fn has_jit_runtime(tags: &[String]) -> bool {
    tags.iter()
        .any(|t| matches!(t.as_str(), "CLR" | "Chakra" | "V8" | "JVM" | "ShaderJIT"))
}

fn has_managed_exec_runtime(tags: &[String]) -> bool {
    tags.iter()
        .any(|t| matches!(t.as_str(), "CLR" | "Chakra" | "V8" | "JVM"))
}

fn check_disk_security_dir(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = vec![0u8; 4096];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    hdr.truncate(n);
    PeLayout::parse(&hdr)
        .map(|l| l.has_security_dir)
        .unwrap_or(false)
}

fn detect_shellcode_indicators(sample: &[u8], ioc_strings: &[String]) -> Option<&'static str> {
    if sample
        .windows(9)
        .any(|w| w == [0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00])
        || sample
            .windows(4)
            .any(|w| w == [0x65, 0x48, 0x8B, 0x40] || w == [0x65, 0x48, 0x8B, 0x52])
    {
        return Some("Direct PEB walk via gs:[0x60]");
    }
    let has_syscall = sample.windows(4).any(|w| {
        (w[0] == 0x4C && w[1] == 0x8B && w[2] == 0xD1)
            || (w[0] == 0x0F && w[1] == 0x05 && w[2] == 0xC3)
    });
    if has_syscall && !ioc_strings.is_empty() {
        return Some("Direct syscall stub with embedded IOC strings");
    }
    let has_net_ioc = ioc_strings.iter().any(|s| {
        let low = s.to_ascii_lowercase();
        low.contains("http://") || low.contains("https://") || low.contains("powershell")
    });
    let has_loader_ioc = ioc_strings.iter().any(|s| {
        let low = s.to_ascii_lowercase();
        low.contains("virtualalloc") || low.contains("loadlibrary") || low.contains("ntallocate")
    });
    if has_net_ioc && has_loader_ioc {
        return Some("Network and loader IOC strings inside unbacked code");
    }
    None
}

fn decode_detour_target(
    live_bytes: &[u8],
    run_start: usize,
    va: u64,
    is_64: bool,
) -> (Option<u64>, bool) {
    let slice = &live_bytes[run_start..live_bytes.len().min(run_start + 16)];
    if slice.is_empty() {
        return (None, false);
    }
    let b0 = slice[0];
    if (b0 == 0xE9 || b0 == 0xE8) && slice.len() >= 5 {
        let rel = i32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]) as i64;
        let target = va.wrapping_add(5).wrapping_add(rel as u64);
        return (Some(target), false);
    }
    if b0 == 0xEB && slice.len() >= 2 {
        let rel = (slice[1] as i8) as i64;
        let target = va.wrapping_add(2).wrapping_add(rel as u64);
        return (Some(target), false);
    }
    if b0 == 0xFF && slice.len() >= 6 && (slice[1] == 0x25 || slice[1] == 0x15) && is_64 {
        let disp = i32::from_le_bytes([slice[2], slice[3], slice[4], slice[5]]) as i64;
        let ptr_rva = (run_start as i64).wrapping_add(6).wrapping_add(disp);
        if ptr_rva >= 0 && (ptr_rva as usize) + 8 <= live_bytes.len() {
            if let Ok(target) = read_u64_le(live_bytes, ptr_rva as usize) {
                return (Some(target), false);
            }
        }
    }
    if is_64 && slice.len() >= 12 {
        if slice[0] == 0x48
            && slice[1] == 0xB8
            && slice[10] == 0xFF
            && (slice[11] == 0xE0 || slice[11] == 0xD0)
        {
            if let Ok(target) = read_u64_le(slice, 2) {
                return (Some(target), false);
            }
        }
        if slice[0] == 0x49
            && slice[1] == 0xBA
            && slice.len() >= 13
            && slice[10] == 0x41
            && slice[11] == 0xFF
            && (slice[12] == 0xE2 || slice[12] == 0xD2)
        {
            if let Ok(target) = read_u64_le(slice, 2) {
                return (Some(target), false);
            }
        }
    }
    if slice.len() >= 6 && slice[0] == 0x68 && slice[5] == 0xC3 {
        let imm = u32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]);
        return (Some(u64::from(imm)), false);
    }
    let is_ret_patch = b0 == 0xC3
        || (slice.len() >= 3
            && (slice[0] == 0x31 || slice[0] == 0x33)
            && slice[1] == 0xC0
            && slice[2] == 0xC3)
        || (slice.len() >= 6 && slice[0] == 0xB8 && slice[5] == 0xC3);
    (None, is_ret_patch)
}

fn is_clr_runtime_module(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "clr.dll" | "coreclr.dll" | "mscorwks.dll" | "clrjit.dll"
    ) || lower_name.ends_with(".ni.dll")
}

fn is_benign_clr_self_patch(
    lower_mod: &str,
    live_slice: &[u8],
    len: usize,
    export_hint: Option<&str>,
    detour_target: Option<u64>,
    mod_base: u64,
    mod_end: u64,
) -> bool {
    if !is_clr_runtime_module(lower_mod) {
        return false;
    }
    if let Some(target) = detour_target {
        if target < mod_base || target >= mod_end {
            return false;
        }
    }
    if export_hint.is_some_and(|e| !e.contains('+')) {
        return false;
    }
    if len <= 2 {
        return true;
    }
    if live_slice.len() >= 9
        && live_slice[0] == 0x65
        && live_slice[1] == 0x48
        && live_slice[2] == 0x8B
    {
        return true;
    }
    if live_slice.windows(2).any(|w| w == [0x48, 0xB8])
        && !live_slice
            .windows(2)
            .any(|w| w == [0xFF, 0xE0] || w == [0xFF, 0xD0])
    {
        return true;
    }
    if live_slice.len() >= 4
        && (live_slice[0] == 0x0F && live_slice[1] == 0x1F
            || live_slice.windows(2).any(|w| w == [0xF3, 0xC3]))
    {
        return true;
    }
    if lower_mod.ends_with(".ni.dll") {
        return true;
    }
    false
}

pub fn scan_process(pid: u32) -> Result<ScanReport, String> {
    let proc = LiveProcess::open_for_read(pid)?;
    let is_64 = proc.is_64();
    let mut modules = proc.list_modules();
    for m in &mut modules {
        m.signed_hint = check_disk_security_dir(&m.path);
    }
    let runtime_tags = detect_process_runtimes(&modules);
    let has_jit = has_jit_runtime(&runtime_tags);
    let has_managed = has_managed_exec_runtime(&runtime_tags);
    let has_atl = runtime_tags.iter().any(|t| t == "ATL");

    let regions = proc.query_regions_with_modules(&modules);
    let mitigations = proc.query_mitigations();

    let mut export_index = ExportIndex::new();
    let mut module_export_rvas: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    let mut cached_live_modules: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut anomalies = Vec::new();
    let mut hook_diffs = Vec::new();
    let mut iat_hooks = Vec::new();
    let mut runtime_noise = 0usize;

    for (idx, m) in modules.iter().enumerate() {
        export_index.register_module_span(&m.name, m.base, m.size);
        if m.size == 0 || m.size > 32 * 1024 * 1024 {
            continue;
        }
        let live_img = proc.read_bytes(m.base, m.size as usize);
        if live_img.len() >= 0x200 && live_img[..0x200].iter().all(|&b| b == 0) {
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "WIPED_MODULE_HEADER".to_string(),
                address: m.base,
                size: u64::from(m.size),
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!("Loaded module {} has a zeroed PE header in memory", m.name),
                details: format!("Base 0x{:016x}, path {}", m.base, m.path),
                disasm_preview: Vec::new(),
                ioc_strings: Vec::new(),
                sample_hex: None,
            });
            continue;
        }
        export_index.add_module_exports(&m.name, m.base, &live_img, true);
        if let Ok(layout) = PeLayout::parse(&live_img) {
            let mut pairs: Vec<(u32, String)> = parse_exports(&live_img, &layout, true, &m.name)
                .into_iter()
                .filter(|e| e.forwarder.is_none())
                .map(|e| (e.rva, e.name.unwrap_or_else(|| format!("#{}", e.ordinal))))
                .collect();
            pairs.sort_by_key(|(rva, _)| *rva);
            module_export_rvas.insert(m.name.to_ascii_lowercase(), pairs);
        }
        if idx == 0 || m.size <= 16 * 1024 * 1024 {
            cached_live_modules.insert(m.base, live_img);
        }
    }
    export_index.finalize_forwarders();

    let mut executable_regions = 0usize;
    let mut unbacked_exec_regions = 0usize;
    let mut rwx_regions = 0usize;
    let mut unlinked_modules = 0usize;
    let mut seen_unlinked_bases: HashSet<u64> = HashSet::new();

    for reg in &regions {
        if reg.executable {
            executable_regions += 1;
        }
        if reg.executable && reg.writable {
            rwx_regions += 1;
        }

        if reg.mem_type == "IMAGE" && reg.mapped_module.is_none() && reg.executable {
            let mapped_path = proc.mapped_file_name(reg.base);
            let is_benign_image = mapped_path.as_deref().is_some_and(|p| {
                let low = p.to_ascii_lowercase();
                low.ends_with(".mui")
                    || low.ends_with(".nls")
                    || low.contains("\\windows\\assembly\\nativeimages_")
            });
            if !is_benign_image {
                let page_base = reg.base & !0xFFFF;
                if seen_unlinked_bases.insert(page_base) {
                    unlinked_modules += 1;
                    anomalies.push(Anomaly {
                        severity: "HIGH".to_string(),
                        kind: "UNLINKED_PEB_MODULE".to_string(),
                        address: reg.base,
                        size: reg.size,
                        module: mapped_path.clone(),
                        entropy: None,
                        summary: format!(
                            "Executable MEM_IMAGE region ({}) not linked in PEB module list",
                            reg.protect
                        ),
                        details: mapped_path.unwrap_or_else(|| format!("Base 0x{:016x}", reg.base)),
                        disasm_preview: Vec::new(),
                        ioc_strings: Vec::new(),
                        sample_hex: None,
                    });
                }
            }
            continue;
        }

        let is_unbacked = reg.executable && reg.mem_type != "IMAGE" && reg.mapped_module.is_none();
        if is_unbacked {
            unbacked_exec_regions += 1;
            let probe_len = (reg.size as usize).min(64 * 1024);
            let sample = proc.read_bytes(reg.base, probe_len);
            let ent = shannon_entropy(&sample);
            let has_mz_pe = detect_pe_header(&sample);
            let has_nonzero = sample.iter().any(|&b| b != 0);
            let ioc_strings = extract_region_strings(&sample, 8);
            let shellcode_hit = detect_shellcode_indicators(&sample, &ioc_strings);
            let disasm_offset = find_code_start_offset(&sample, has_mz_pe);
            let code_slice = if has_nonzero && disasm_offset < sample.len() {
                &sample[disasm_offset..sample.len().min(disasm_offset + 64)]
            } else {
                &[]
            };
            let disasm_preview = if !code_slice.is_empty() {
                disassemble_compact(
                    code_slice,
                    reg.base.saturating_add(disasm_offset as u64),
                    is_64,
                    6,
                )
            } else {
                Vec::new()
            };
            let sample_hex = if !code_slice.is_empty() {
                Some(format_hex_bytes(&code_slice[..code_slice.len().min(32)]))
            } else {
                None
            };

            if has_mz_pe {
                anomalies.push(Anomaly {
                    severity: "HIGH".to_string(),
                    kind: "UNBACKED_PE_IMAGE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(ent),
                    summary: format!(
                        "Unbacked {} {} region holds an MZ/PE image ({} KB, entropy {:.2})",
                        reg.mem_type,
                        reg.protect,
                        reg.size / 1024,
                        ent
                    ),
                    details: format!("Base 0x{:016x}, size 0x{:x}", reg.base, reg.size),
                    disasm_preview,
                    ioc_strings,
                    sample_hex,
                });
            } else if detect_wiped_pe_code(&sample) && reg.size >= 0x2000 {
                anomalies.push(Anomaly {
                    severity: "HIGH".to_string(),
                    kind: "WIPED_HEADER_PE_OR_SHELLCODE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(ent),
                    summary: format!(
                        "Unbacked {} {} region with zeroed header page and x64 code prologues ({} KB)",
                        reg.mem_type,
                        reg.protect,
                        reg.size / 1024
                    ),
                    details: format!("Base 0x{:016x}, entropy {:.3}", reg.base, ent),
                    disasm_preview,
                    ioc_strings,
                    sample_hex,
                });
            } else if let Some(sc_reason) = shellcode_hit {
                anomalies.push(Anomaly {
                    severity: "HIGH".to_string(),
                    kind: "SHELLCODE_INDICATOR".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(ent),
                    summary: format!(
                        "{sc_reason} in unbacked {} {} ({} KB)",
                        reg.mem_type,
                        reg.protect,
                        (reg.size / 1024).max(1)
                    ),
                    details: format!("Base 0x{:016x}, entropy {:.3}", reg.base, ent),
                    disasm_preview,
                    ioc_strings,
                    sample_hex,
                });
            } else if has_atl && !reg.writable && reg.size <= 4096 && ent < 1.8 {
                runtime_noise += 1;
                anomalies.push(Anomaly {
                    severity: "INFO".to_string(),
                    kind: "ATL_THUNK_PAGE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: Some("atlthunk.dll".to_string()),
                    entropy: Some(ent),
                    summary: format!("ATL WndProc thunk page (4 KB, entropy {:.2})", ent),
                    details: format!(
                        "Base 0x{:016x}, expected in processes loading atlthunk.dll",
                        reg.base
                    ),
                    disasm_preview,
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            } else if has_jit {
                runtime_noise += 1;
                let rt_label = runtime_tags.join("/");
                anomalies.push(Anomaly {
                    severity: "INFO".to_string(),
                    kind: "JIT_CODE_HEAP".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: Some(rt_label.clone()),
                    entropy: Some(ent),
                    summary: format!(
                        "{rt_label} JIT executable heap ({} {}, {} KB, entropy {:.2})",
                        reg.mem_type,
                        reg.protect,
                        (reg.size / 1024).max(1),
                        ent
                    ),
                    details: format!(
                        "Base 0x{:016x}, classified as runtime JIT allocation",
                        reg.base
                    ),
                    disasm_preview,
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            } else if reg.writable && has_nonzero {
                anomalies.push(Anomaly {
                    severity: if ent >= 5.2 { "HIGH" } else { "MEDIUM" }.to_string(),
                    kind: "UNBACKED_RWX_CODE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(ent),
                    summary: format!(
                        "Unbacked {} {} executable allocation ({} KB, entropy {:.2})",
                        reg.mem_type,
                        reg.protect,
                        (reg.size / 1024).max(1),
                        ent
                    ),
                    details: format!(
                        "Head: {}",
                        format_hex_bytes(&sample[..sample.len().min(16)])
                    ),
                    disasm_preview,
                    ioc_strings,
                    sample_hex,
                });
            } else if has_nonzero {
                anomalies.push(Anomaly {
                    severity: "MEDIUM".to_string(),
                    kind: "UNBACKED_EXEC_REGION".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(ent),
                    summary: format!(
                        "Unbacked {} {} executable region ({} KB)",
                        reg.mem_type,
                        reg.protect,
                        (reg.size / 1024).max(1)
                    ),
                    details: format!("Base 0x{:016x}, entropy {:.3}", reg.base, ent),
                    disasm_preview,
                    ioc_strings,
                    sample_hex,
                });
            }
        } else if !reg.executable
            && reg.writable
            && reg.mem_type == "PRIVATE"
            && reg.size >= 0x4000
            && reg.size <= 32 * 1024 * 1024
        {
            let head = proc.read_bytes(reg.base, 0x400);
            if detect_pe_header(&head) {
                anomalies.push(Anomaly {
                    severity: "MEDIUM".to_string(),
                    kind: "STAGED_UNBACKED_PE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: None,
                    entropy: Some(shannon_entropy(&head)),
                    summary: format!(
                        "Private {} allocation contains a staged non-executable MZ/PE image ({} KB)",
                        reg.protect,
                        reg.size / 1024
                    ),
                    details: format!("Base 0x{:016x}, size 0x{:x}", reg.base, reg.size),
                    disasm_preview: Vec::new(),
                    ioc_strings: extract_region_strings(&head, 6),
                    sample_hex: Some(format_hex_bytes(&head[..head.len().min(32)])),
                });
            }
        } else if reg.executable && reg.writable && reg.mem_type == "IMAGE" {
            let mod_lower = reg
                .mapped_module
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            if is_clr_runtime_module(&mod_lower) && reg.size <= 0x4000 {
                runtime_noise += 1;
                anomalies.push(Anomaly {
                    severity: "INFO".to_string(),
                    kind: "RUNTIME_RWX_PAGE".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: reg.mapped_module.clone(),
                    entropy: None,
                    summary: format!(
                        "{} self-patching write-barrier page ({}, {} KB)",
                        reg.mapped_module.as_deref().unwrap_or("clr.dll"),
                        reg.protect,
                        (reg.size / 1024).max(1)
                    ),
                    details: format!(
                        "Base 0x{:016x}, expected CLR write-barrier hotpatch page",
                        reg.base
                    ),
                    disasm_preview: Vec::new(),
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            } else {
                anomalies.push(Anomaly {
                    severity: "MEDIUM".to_string(),
                    kind: "IMAGE_RWX_SECTION".to_string(),
                    address: reg.base,
                    size: reg.size,
                    module: reg.mapped_module.clone(),
                    entropy: None,
                    summary: format!(
                        "Mapped image {} has writable executable memory ({})",
                        reg.mapped_module.as_deref().unwrap_or("unknown"),
                        reg.protect
                    ),
                    details: format!("Base 0x{:016x}, size 0x{:x}", reg.base, reg.size),
                    disasm_preview: Vec::new(),
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            }
        }
    }

    for (idx, m) in modules.iter().enumerate() {
        if m.path.is_empty() || m.size == 0 || m.size > 32 * 1024 * 1024 {
            continue;
        }
        let lower = m.name.to_ascii_lowercase();
        let core_dll = idx == 0
            || matches!(
                lower.as_str(),
                "ntdll.dll"
                    | "kernel32.dll"
                    | "kernelbase.dll"
                    | "user32.dll"
                    | "advapi32.dll"
                    | "ws2_32.dll"
                    | "winhttp.dll"
                    | "amsi.dll"
            );

        let should_diff = core_dll || proc.has_private_exec_pages(m.base, m.size as usize);
        if !should_diff {
            continue;
        }

        let Ok(disk_bytes) = fs::read(&m.path) else {
            continue;
        };
        let Ok(disk_layout) = PeLayout::parse(&disk_bytes) else {
            continue;
        };

        if disk_layout.subsystem == 1 {
            continue;
        }

        let live_bytes = cached_live_modules
            .remove(&m.base)
            .unwrap_or_else(|| proc.read_bytes(m.base, m.size as usize));
        let disk_mapped = map_disk_image_and_relocate(&disk_bytes, &disk_layout, m.base);
        let iat_mask = collect_iat_byte_mask(&disk_mapped, &disk_layout);
        let exp_lookup = module_export_rvas.get(&lower);

        let (module_diffs, actionable_bytes, actionable_count, noise_count) =
            diff_executable_sections(
                m,
                &disk_layout,
                &disk_mapped,
                &live_bytes,
                &iat_mask,
                exp_lookup,
                &export_index,
            );
        runtime_noise += noise_count;

        if actionable_bytes >= 256 {
            let first = module_diffs
                .iter()
                .find(|d| d.classification != "RUNTIME_SELF_PATCH")
                .or_else(|| module_diffs.first());
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "PROCESS_HOLLOWING_OR_STOMPING".to_string(),
                address: m.base,
                size: actionable_bytes as u64,
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!(
                    "{} has {} modified code bytes across {} patches compared to disk",
                    m.name, actionable_bytes, actionable_count
                ),
                details: format!("Disk image: {}", m.path),
                disasm_preview: first.map(|d| d.live_disasm.clone()).unwrap_or_default(),
                ioc_strings: Vec::new(),
                sample_hex: first.map(|d| d.live_hex.clone()),
            });
        } else if actionable_count > 0 {
            let first = module_diffs
                .iter()
                .find(|d| d.classification != "RUNTIME_SELF_PATCH")
                .unwrap_or(&module_diffs[0]);
            let target_note = first
                .detour_owner
                .as_deref()
                .map(|o| format!(" -> {o}"))
                .unwrap_or_default();
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "INLINE_CODE_HOOK".to_string(),
                address: first.va,
                size: actionable_bytes as u64,
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!(
                    "{} has {} inline code hook(s) ({} bytes){target_note}",
                    m.name, actionable_count, actionable_bytes
                ),
                details: format!(
                    "RVA 0x{:08x} ({})",
                    first.rva,
                    first.export_hint.as_deref().unwrap_or(&first.section)
                ),
                disasm_preview: first.live_disasm.clone(),
                ioc_strings: Vec::new(),
                sample_hex: Some(first.live_hex.clone()),
            });
        }
        hook_diffs.extend(module_diffs);

        if (idx == 0 || core_dll) && disk_layout.is_pe64 {
            let found_iat_hooks =
                check_live_iat_integrity(m, &disk_layout, &disk_mapped, &live_bytes, &export_index);
            for h in &found_iat_hooks {
                anomalies.push(Anomaly {
                    severity: "HIGH".to_string(),
                    kind: "IAT_HOOK".to_string(),
                    address: h.actual_va,
                    size: 8,
                    module: Some(m.name.clone()),
                    entropy: None,
                    summary: format!(
                        "IAT slot 0x{:08x} ({}!{}) points to {} (0x{:016x})",
                        h.thunk_rva, h.expected_dll, h.expected_api, h.actual_owner, h.actual_va
                    ),
                    details: format!("Module {} IAT integrity mismatch", m.name),
                    disasm_preview: Vec::new(),
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            }
            iat_hooks.extend(found_iat_hooks);
        }
    }

    let raw_threads = proc.enumerate_threads();
    let mut threads = Vec::with_capacity(raw_threads.len());
    let mut suspicious_threads = 0usize;
    let mut hw_breakpoint_threads = 0usize;

    let unbacked_exec_spans: Vec<(u64, u64)> = regions
        .iter()
        .filter(|r| {
            r.executable
                && r.mem_type != "IMAGE"
                && r.mapped_module.is_none()
                && !(has_atl && !r.writable && r.size <= 4096)
                && !has_jit
        })
        .map(|r| (r.base, r.base.saturating_add(r.size)))
        .collect();

    for rt in raw_threads {
        let owner = if rt.start_address != 0 {
            export_index
                .module_for_va(rt.start_address)
                .map(|m| m.name.clone())
        } else {
            None
        };
        let start_symbol = if rt.start_address != 0 {
            export_index
                .resolve(rt.start_address)
                .map(|e| format!("{}!{}", e.dll_name, e.display_api()))
                .or_else(|| {
                    export_index.module_for_va(rt.start_address).map(|m| {
                        format!("{}+0x{:x}", m.name, rt.start_address.saturating_sub(m.base))
                    })
                })
        } else {
            None
        };
        let rip_symbol = rt.current_rip.and_then(|rip| {
            if rip == 0 {
                return None;
            }
            export_index
                .resolve(rip)
                .map(|e| format!("{}!{}", e.dll_name, e.display_api()))
                .or_else(|| {
                    export_index
                        .module_for_va(rip)
                        .map(|m| format!("{}+0x{:x}", m.name, rip.saturating_sub(m.base)))
                })
        });
        let rip_unbacked = rt
            .current_rip
            .is_some_and(|rip| rip != 0 && export_index.module_for_va(rip).is_none());

        let hw_breakpoints: Vec<String> = rt
            .hw_breakpoints
            .iter()
            .map(|&va| {
                if let Some(exp) = export_index.resolve(va) {
                    format!("{}!{} (0x{va:016x})", exp.dll_name, exp.display_api())
                } else if let Some(m) = export_index.module_for_va(va) {
                    format!("{}+0x{:x} (0x{va:016x})", m.name, va.saturating_sub(m.base))
                } else {
                    format!("0x{va:016x}")
                }
            })
            .collect();

        let unbacked_stack_frames: Vec<u64> = if !has_managed && !unbacked_exec_spans.is_empty() {
            rt.stack_frames
                .iter()
                .copied()
                .filter(|&ret_va| {
                    export_index.module_for_va(ret_va).is_none()
                        && unbacked_exec_spans
                            .iter()
                            .any(|&(lo, hi)| ret_va >= lo && ret_va < hi)
                        && is_preceded_by_x64_call(&proc, ret_va)
                })
                .collect()
        } else {
            Vec::new()
        };

        let mut suspicious = false;
        let mut reason = None;

        if !hw_breakpoints.is_empty() {
            hw_breakpoint_threads += 1;
            suspicious = true;
            reason = Some(format!(
                "Active hardware breakpoint(s) in Dr0-Dr3: {}",
                hw_breakpoints.join(", ")
            ));
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "HARDWARE_BREAKPOINT_HOOK".to_string(),
                address: rt.hw_breakpoints[0],
                size: 0,
                module: export_index
                    .module_for_va(rt.hw_breakpoints[0])
                    .map(|m| m.name.clone()),
                entropy: None,
                summary: format!(
                    "TID {} has {} active Dr0-Dr3 hardware breakpoint(s): {}",
                    rt.tid,
                    hw_breakpoints.len(),
                    hw_breakpoints.join(", ")
                ),
                details: "Hardware debug register hook (possible VEH/AMSI/ETW bypass)".to_string(),
                disasm_preview: Vec::new(),
                ioc_strings: Vec::new(),
                sample_hex: None,
            });
        } else if !unbacked_stack_frames.is_empty() {
            suspicious = true;
            reason = Some(format!(
                "Call stack contains {} unbacked executable return address(es) (first 0x{:016x})",
                unbacked_stack_frames.len(),
                unbacked_stack_frames[0]
            ));
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "UNBACKED_CALL_STACK".to_string(),
                address: unbacked_stack_frames[0],
                size: 0,
                module: None,
                entropy: None,
                summary: format!(
                    "TID {} call stack returns into unbacked executable memory at 0x{:016x}",
                    rt.tid, unbacked_stack_frames[0]
                ),
                details: format!(
                    "{} unbacked frame(s) captured on stack walk",
                    unbacked_stack_frames.len()
                ),
                disasm_preview: Vec::new(),
                ioc_strings: Vec::new(),
                sample_hex: None,
            });
        } else if rt.start_address != 0 && owner.is_none() {
            suspicious = true;
            reason = Some("Thread start address is outside any mapped image module".to_string());
        } else if rip_unbacked && !has_managed {
            suspicious = true;
            reason = Some(format!(
                "Active RIP 0x{:016x} is executing outside any mapped image module",
                rt.current_rip.unwrap_or(0)
            ));
        } else if let Some(ref sym) = start_symbol {
            let lower = sym.to_ascii_lowercase();
            if lower.contains("loadlibrary") || lower.contains("ldrloaddll") {
                suspicious = true;
                reason = Some(format!(
                    "Thread spawned directly on DLL loader stub ({sym})"
                ));
            }
        }

        if suspicious {
            suspicious_threads += 1;
            if hw_breakpoints.is_empty() && unbacked_stack_frames.is_empty() {
                anomalies.push(Anomaly {
                    severity: "HIGH".to_string(),
                    kind: if owner.is_none() && rt.start_address != 0 {
                        "UNBACKED_THREAD_START"
                    } else {
                        "SUSPICIOUS_THREAD"
                    }
                    .to_string(),
                    address: if rt.start_address != 0 {
                        rt.start_address
                    } else {
                        rt.current_rip.unwrap_or(0)
                    },
                    size: 0,
                    module: owner.clone(),
                    entropy: None,
                    summary: format!(
                        "TID {} start=0x{:016x}: {}",
                        rt.tid,
                        rt.start_address,
                        reason.as_deref().unwrap_or("suspicious thread state")
                    ),
                    details: match rt.current_rip {
                        Some(rip) => format!("Current RIP 0x{rip:016x}"),
                        None => "Thread context unavailable".to_string(),
                    },
                    disasm_preview: Vec::new(),
                    ioc_strings: Vec::new(),
                    sample_hex: None,
                });
            }
        }

        threads.push(ThreadFinding {
            tid: rt.tid,
            start_address: rt.start_address,
            current_rip: rt.current_rip,
            owner_module: owner,
            start_symbol,
            rip_symbol,
            hw_breakpoints,
            unbacked_stack_frames,
            suspicious,
            reason,
        });
    }

    let actionable_hooks = hook_diffs
        .iter()
        .filter(|h| h.classification != "RUNTIME_SELF_PATCH")
        .count();
    let high_severity = anomalies.iter().filter(|a| a.severity == "HIGH").count();
    let medium_severity = anomalies.iter().filter(|a| a.severity == "MEDIUM").count();
    let risk_score = (high_severity as u32 * 35
        + medium_severity as u32 * 15
        + (actionable_hooks.min(4) as u32) * 8)
        .min(100);
    let verdict = if risk_score >= 60 {
        "Suspicious"
    } else if risk_score >= 25 {
        "Review"
    } else {
        "Clean"
    }
    .to_string();

    let scanned_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(ScanReport {
        pid,
        process_name: proc.name().to_string(),
        process_path: proc.path().map(ToString::to_string),
        arch: proc.arch().to_string(),
        runtime_tags,
        scanned_at_unix,
        mitigations,
        summary: ScanSummary {
            total_regions: regions.len(),
            executable_regions,
            unbacked_exec_regions,
            rwx_regions,
            inline_hooks: actionable_hooks,
            iat_hooks: iat_hooks.len(),
            suspicious_threads,
            hw_breakpoint_threads,
            unlinked_modules,
            high_severity,
            medium_severity,
            runtime_noise,
            risk_score,
            verdict,
        },
        modules,
        threads,
        regions,
        anomalies,
        hook_diffs,
        iat_hooks,
    })
}

pub fn dump_process_image(
    pid: u32,
    base_override: Option<u64>,
    rebuild_iat: bool,
    opts: &RebuildOptions,
) -> Result<(RebuildOutput, DiscoveredIat, u64), String> {
    let proc = LiveProcess::open_for_read(pid)?;
    let modules = proc.list_modules();
    let regions = proc.query_regions_with_modules(&modules);

    let target_base = match base_override {
        Some(b) => b,
        None => modules
            .first()
            .map(|m| m.base)
            .ok_or_else(|| format!("Could not determine primary image base for PID {pid}"))?,
    };

    let hdr_bytes = proc.read_bytes(target_base, 0x2000);
    let hdr_layout = PeLayout::parse(&hdr_bytes)?;
    let fallback_size = modules
        .iter()
        .find(|m| m.base == target_base)
        .map(|m| m.size as usize)
        .or_else(|| {
            regions
                .iter()
                .find(|r| r.base == target_base)
                .map(|r| r.size as usize)
        })
        .unwrap_or(0x10000);
    let dump_size = (hdr_layout.size_of_image as usize)
        .max(fallback_size)
        .min(128 * 1024 * 1024);

    let mapped_dump = proc.read_bytes(target_base, dump_size);
    let dump_layout = PeLayout::parse(&mapped_dump)?;

    let discovered_iat = if rebuild_iat {
        let exports = build_live_export_index(&proc, &modules, target_base);
        scan_iat_thunks_with_reader(
            &mapped_dump,
            &dump_layout,
            &exports,
            opts.oep_rva,
            target_base,
            Some(&proc),
        )
    } else {
        DiscoveredIat::default()
    };

    let mut effective_opts = opts.clone();
    if effective_opts.update_image_base.is_none() {
        effective_opts.update_image_base = Some(target_base);
    }

    let rebuilt = rebuild_pe_from_memory(
        &mapped_dump,
        if rebuild_iat {
            Some(&discovered_iat)
        } else {
            None
        },
        &effective_opts,
    )?;

    Ok((rebuilt, discovered_iat, target_base))
}

pub fn build_live_export_index(
    proc: &dyn ProcessMemoryReader,
    modules: &[LoadedModule],
    exclude_base: u64,
) -> ExportIndex {
    let mut index = ExportIndex::new();
    for m in modules {
        if m.base == exclude_base || m.size == 0 {
            continue;
        }
        let img = proc.read_bytes(m.base, (m.size as usize).min(32 * 1024 * 1024));
        index.add_module_exports(&m.name, m.base, &img, true);
    }
    index.finalize_forwarders();
    index
}

fn is_preceded_by_x64_call(proc: &dyn ProcessMemoryReader, ret_va: u64) -> bool {
    if ret_va < 0x10008 {
        return false;
    }
    let pre = proc.read_bytes(ret_va - 7, 7);
    if pre.len() < 7 {
        return false;
    }
    if pre[2] == 0xE8 {
        return true;
    }
    if pre[1] == 0xFF && matches!(pre[2], 0x10..=0x17) {
        return true;
    }
    if pre[5] == 0xFF && (0xD0..=0xD7).contains(&pre[6]) {
        return true;
    }
    if pre[4] == 0x41 && pre[5] == 0xFF && (0xD0..=0xD7).contains(&pre[6]) {
        return true;
    }
    if pre[3] == 0xFF && (0x50..=0x57).contains(&pre[4]) {
        return true;
    }
    false
}

fn detect_pe_header(sample: &[u8]) -> bool {
    if sample.len() < 0x80 {
        return false;
    }
    if read_u32_le(sample, 0).map(|v| (v & 0xFFFF) as u16) != Ok(IMAGE_DOS_SIGNATURE) {
        return false;
    }
    let Ok(lfanew) = read_u32_le(sample, 0x3C) else {
        return false;
    };
    let off = lfanew as usize;
    if off < 0x40 || off + 4 > sample.len() {
        return false;
    }
    read_u32_le(sample, off) == Ok(IMAGE_NT_SIGNATURE)
}

fn detect_wiped_pe_code(sample: &[u8]) -> bool {
    if sample.len() < 0x1040 {
        return false;
    }
    let head_zero = sample[..0x200].iter().all(|&b| b == 0);
    if !head_zero {
        return false;
    }
    let text = &sample[0x1000..sample.len().min(0x2000)];
    let mut prologues = 0usize;
    for w in text.windows(4) {
        if (w[0] == 0x48 && w[1] == 0x83 && w[2] == 0xEC)
            || (w[0] == 0x48 && w[1] == 0x89 && w[2] == 0x5C && w[3] == 0x24)
            || (w[0] == 0x40 && w[1] == 0x53 && w[2] == 0x48 && w[3] == 0x83)
            || (w[0] == 0x55 && w[1] == 0x48 && w[2] == 0x89 && w[3] == 0xE5)
        {
            prologues += 1;
        }
    }
    prologues >= 2
}

fn find_code_start_offset(sample: &[u8], has_mz_pe: bool) -> usize {
    if has_mz_pe {
        if let Ok(layout) = PeLayout::parse(sample) {
            let ep = layout.entry_point_rva as usize;
            if ep < sample.len() {
                return ep;
            }
        }
    }
    if sample.len() > 0x1000 && sample[..0x100].iter().all(|&b| b == 0) {
        return 0x1000;
    }
    sample.iter().position(|&b| b != 0).unwrap_or(0)
}

fn diff_executable_sections(
    module: &LoadedModule,
    layout: &PeLayout,
    disk_mapped: &[u8],
    live_bytes: &[u8],
    iat_mask: &HashSet<u32>,
    export_rvas: Option<&Vec<(u32, String)>>,
    export_index: &ExportIndex,
) -> (Vec<HookDiff>, usize, usize, usize) {
    let mut diffs = Vec::new();
    let mut actionable_bytes = 0usize;
    let mut actionable_count = 0usize;
    let mut noise_count = 0usize;
    let max_diffs_per_module = 32usize;
    let lower_mod = module.name.to_ascii_lowercase();
    let mod_end = module.base.saturating_add(u64::from(module.size));

    for sec in &layout.sections {
        if !sec.is_executable() {
            continue;
        }
        if matches!(
            sec.name.as_str(),
            "fothk" | ".retplne" | ".impcall" | ".fothk"
        ) {
            continue;
        }
        let start = sec.virtual_address as usize;
        let span = if sec.virtual_size > 0 {
            sec.virtual_size as usize
        } else {
            sec.raw_size as usize
        };
        let end = start
            .saturating_add(span)
            .min(disk_mapped.len())
            .min(live_bytes.len());
        if end <= start {
            continue;
        }

        let mut i = start;
        while i < end {
            let rva = i as u32;
            if disk_mapped[i] != live_bytes[i] && !iat_mask.contains(&rva) {
                let run_start = i;
                let mut run_end = i + 1;
                while run_end < end && run_end - run_start < 32 {
                    let cur_rva = run_end as u32;
                    if disk_mapped[run_end] != live_bytes[run_end] && !iat_mask.contains(&cur_rva) {
                        run_end += 1;
                    } else if run_end + 1 < end
                        && disk_mapped[run_end + 1] != live_bytes[run_end + 1]
                        && !iat_mask.contains(&(cur_rva + 1))
                    {
                        run_end += 2;
                    } else {
                        break;
                    }
                }

                let len = run_end - run_start;
                let va = module.base.saturating_add(u64::from(rva));
                let export_hint = export_rvas.and_then(|pairs| find_nearest_export(pairs, rva));
                let (detour_target, is_ret_patch) =
                    decode_detour_target(live_bytes, run_start, va, layout.is_pe64);

                let detour_owner = detour_target.map(|t| {
                    if let Some(exp) = export_index.resolve(t) {
                        format!("{}!{}", exp.dll_name, exp.display_api())
                    } else if let Some(m) = export_index.module_for_va(t) {
                        format!("{}+0x{:x}", m.name, t.saturating_sub(m.base))
                    } else {
                        format!("UNBACKED 0x{t:016x}")
                    }
                });

                let benign_self = is_benign_clr_self_patch(
                    &lower_mod,
                    &live_bytes[run_start..run_end],
                    len,
                    export_hint.as_deref(),
                    detour_target,
                    module.base,
                    mod_end,
                );

                let classification = if benign_self {
                    noise_count += 1;
                    "RUNTIME_SELF_PATCH".to_string()
                } else {
                    actionable_bytes += len;
                    actionable_count += 1;
                    if detour_target.is_some() || is_ret_patch {
                        "DETOUR".to_string()
                    } else {
                        "PATCH".to_string()
                    }
                };

                if diffs.len() < max_diffs_per_module {
                    let disasm_end = run_start.saturating_add(len.max(16)).min(end);
                    let disk_disasm = disassemble_compact(
                        &disk_mapped[run_start..disasm_end],
                        va,
                        layout.is_pe64,
                        4,
                    );
                    let live_disasm = disassemble_compact(
                        &live_bytes[run_start..disasm_end],
                        va,
                        layout.is_pe64,
                        4,
                    );

                    diffs.push(HookDiff {
                        module: module.name.clone(),
                        section: sec.name.clone(),
                        rva,
                        va,
                        length: len,
                        disk_hex: format_hex_bytes(&disk_mapped[run_start..run_end]),
                        live_hex: format_hex_bytes(&live_bytes[run_start..run_end]),
                        disk_disasm,
                        live_disasm,
                        export_hint,
                        classification,
                        detour_target,
                        detour_owner,
                    });
                }
                i = run_end;
            } else {
                i += 1;
            }
        }
    }
    (diffs, actionable_bytes, actionable_count, noise_count)
}

fn find_nearest_export(sorted: &[(u32, String)], rva: u32) -> Option<String> {
    let idx = sorted.partition_point(|(e_rva, _)| *e_rva <= rva);
    if idx == 0 {
        return None;
    }
    let (e_rva, ref name) = sorted[idx - 1];
    let delta = rva.saturating_sub(e_rva);
    if delta == 0 {
        Some(name.clone())
    } else if delta <= 0x200 {
        Some(format!("{name}+0x{delta:x}"))
    } else {
        None
    }
}

fn check_live_iat_integrity(
    module: &LoadedModule,
    layout: &PeLayout,
    disk_mapped: &[u8],
    live_bytes: &[u8],
    exports: &ExportIndex,
) -> Vec<IatHookFinding> {
    let mut findings = Vec::new();
    let imp_dir = layout.data_dirs[DIR_IMPORT];
    if imp_dir.rva == 0 || imp_dir.size < 20 {
        return findings;
    }

    let mut desc_off = imp_dir.rva as usize;
    let desc_end = desc_off
        .saturating_add(imp_dir.size as usize)
        .min(disk_mapped.len());

    while desc_off + 20 <= desc_end && findings.len() < 32 {
        let ilt_rva = read_u32_le(disk_mapped, desc_off).unwrap_or(0);
        let name_rva = read_u32_le(disk_mapped, desc_off + 12).unwrap_or(0);
        let iat_rva = read_u32_le(disk_mapped, desc_off + 16).unwrap_or(0);
        if name_rva == 0 && iat_rva == 0 {
            break;
        }
        let expected_dll = crate::pe_format::read_cstr(disk_mapped, name_rva as usize, 128)
            .unwrap_or_else(|| "unknown.dll".to_string());
        let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };

        let mut idx = 0u32;
        while idx < 2048 && findings.len() < 32 {
            let slot_rva = iat_rva.saturating_add(idx * 8);
            let look_off = lookup_rva.saturating_add(idx * 8) as usize;
            if look_off + 8 > disk_mapped.len() || (slot_rva as usize) + 8 > live_bytes.len() {
                break;
            }
            let ilt_val = read_u64_le(disk_mapped, look_off).unwrap_or(0);
            if ilt_val == 0 {
                break;
            }
            let live_va = read_u64_le(live_bytes, slot_rva as usize).unwrap_or(0);
            if live_va == 0 {
                idx += 1;
                continue;
            }

            let expected_api = if (ilt_val & (1u64 << 63)) != 0 {
                format!("#{}", ilt_val & 0xFFFF)
            } else {
                crate::pe_format::read_cstr(disk_mapped, (ilt_val as usize) + 2, 128)
                    .unwrap_or_else(|| "unknown".to_string())
            };

            let actual_owner = exports.module_for_va(live_va).map(|s| s.name.clone());
            if actual_owner.is_none() {
                findings.push(IatHookFinding {
                    module: module.name.clone(),
                    thunk_rva: slot_rva,
                    expected_dll: expected_dll.clone(),
                    expected_api,
                    actual_va: live_va,
                    actual_owner: "UNBACKED_MEMORY".to_string(),
                });
            } else if let Some(expected_va) = exports.lookup_expected(&expected_dll, &expected_api)
            {
                if expected_va != live_va {
                    let owner_name = actual_owner.unwrap_or_else(|| "unknown".to_string());
                    let lower_owner = owner_name.to_ascii_lowercase();
                    let benign_forward = matches!(
                        lower_owner.as_str(),
                        "ntdll.dll"
                            | "kernelbase.dll"
                            | "kernel32.dll"
                            | "ucrtbase.dll"
                            | "sechost.dll"
                            | "combase.dll"
                    );
                    if !benign_forward {
                        findings.push(IatHookFinding {
                            module: module.name.clone(),
                            thunk_rva: slot_rva,
                            expected_dll: expected_dll.clone(),
                            expected_api,
                            actual_va: live_va,
                            actual_owner: owner_name,
                        });
                    }
                }
            }
            idx += 1;
        }

        desc_off += 20;
    }
    findings
}
