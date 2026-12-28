use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::iat::{scan_iat_thunks_with_oep, DiscoveredIat, ExportIndex};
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

pub fn scan_process(pid: u32) -> Result<ScanReport, String> {
    let proc = LiveProcess::open_for_read(pid)?;
    let is_64 = proc.is_64();
    let modules = proc.list_modules();
    let regions = proc.query_regions_with_modules(&modules);
    let mitigations = proc.query_mitigations();

    let mut export_index = ExportIndex::new();
    let mut module_export_rvas: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    let mut cached_live_modules: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut anomalies = Vec::new();
    let mut hook_diffs = Vec::new();
    let mut iat_hooks = Vec::new();

    for (idx, m) in modules.iter().enumerate() {
        export_index.register_module_span(&m.name, m.base, m.size);
        let probe_len = (m.size as usize).min(24 * 1024 * 1024);
        let live_img = proc.read_bytes(m.base, probe_len);

        if let Ok(layout) = PeLayout::parse(&live_img) {
            export_index.add_module_exports(&m.name, m.base, &live_img, true);
            let exps = parse_exports(&live_img, &layout, true, &m.name);
            let mut pairs: Vec<(u32, String)> = exps
                .into_iter()
                .filter(|e| e.forwarder.is_none())
                .map(|e| (e.rva, e.name.unwrap_or_else(|| format!("#{}", e.ordinal))))
                .collect();
            pairs.sort_by_key(|(rva, _)| *rva);
            module_export_rvas.insert(m.name.to_ascii_lowercase(), pairs);
        } else if m.size >= 0x1000 && !m.path.is_empty() {
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "WIPED_MODULE_HEADER".to_string(),
                address: m.base,
                size: u64::from(m.size),
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!(
                    "Loaded module {} has a missing or wiped MZ/PE header in live memory",
                    m.name
                ),
                details: format!("Disk path: {}", m.path),
                disasm_preview: Vec::new(),
                ioc_strings: Vec::new(),
                sample_hex: Some(format_hex_bytes(&live_img[..live_img.len().min(32)])),
            });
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

        let live_bytes = cached_live_modules
            .remove(&m.base)
            .unwrap_or_else(|| proc.read_bytes(m.base, m.size as usize));
        let disk_mapped = map_disk_image_and_relocate(&disk_bytes, &disk_layout, m.base);
        let iat_mask = collect_iat_byte_mask(&disk_mapped, &disk_layout);
        let exp_lookup = module_export_rvas.get(&lower);

        let (module_diffs, total_patched_bytes) = diff_executable_sections(
            m,
            &disk_layout,
            &disk_mapped,
            &live_bytes,
            &iat_mask,
            exp_lookup,
        );

        if total_patched_bytes >= 256 {
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "PROCESS_HOLLOWING_OR_STOMPING".to_string(),
                address: m.base,
                size: total_patched_bytes as u64,
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!(
                    "{} has {} modified code bytes across {} patches compared to disk",
                    m.name,
                    total_patched_bytes,
                    module_diffs.len()
                ),
                details: format!("Disk image: {}", m.path),
                disasm_preview: module_diffs
                    .first()
                    .map(|d| d.live_disasm.clone())
                    .unwrap_or_default(),
                ioc_strings: Vec::new(),
                sample_hex: module_diffs.first().map(|d| d.live_hex.clone()),
            });
        } else if !module_diffs.is_empty() {
            anomalies.push(Anomaly {
                severity: "HIGH".to_string(),
                kind: "INLINE_CODE_HOOK".to_string(),
                address: module_diffs[0].va,
                size: total_patched_bytes as u64,
                module: Some(m.name.clone()),
                entropy: None,
                summary: format!(
                    "{} has {} inline code modification(s) ({} bytes) vs on-disk PE",
                    m.name,
                    module_diffs.len(),
                    total_patched_bytes
                ),
                details: format!(
                    "RVA 0x{:08x} ({})",
                    module_diffs[0].rva,
                    module_diffs[0]
                        .export_hint
                        .as_deref()
                        .unwrap_or(&module_diffs[0].section)
                ),
                disasm_preview: module_diffs[0].live_disasm.clone(),
                ioc_strings: Vec::new(),
                sample_hex: Some(module_diffs[0].live_hex.clone()),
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
        } else {
            None
        };
        let rip_unbacked = rt
            .current_rip
            .is_some_and(|rip| rip != 0 && export_index.module_for_va(rip).is_none());

        let mut suspicious = false;
        let mut reason = None;

        if rt.start_address != 0 && owner.is_none() {
            suspicious = true;
            reason = Some("Thread start address is outside any mapped image module".to_string());
        } else if rip_unbacked {
            suspicious = true;
            reason = Some(format!(
                "Active RIP 0x{:016x} is executing outside any mapped image module",
                rt.current_rip.unwrap_or(0)
            ));
        } else if let Some(ref sym) = start_symbol {
            let lower = sym.to_ascii_lowercase();
            if lower.contains("loadlibrary") || lower.contains("ldrloaddll") {
                suspicious = true;
                reason = Some(format!("Thread spawned directly on DLL loader stub ({sym})"));
            }
        }

        if suspicious {
            suspicious_threads += 1;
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

        threads.push(ThreadFinding {
            tid: rt.tid,
            start_address: rt.start_address,
            current_rip: rt.current_rip,
            owner_module: owner,
            start_symbol,
            suspicious,
            reason,
        });
    }

    let high_severity = anomalies.iter().filter(|a| a.severity == "HIGH").count();
    let medium_severity = anomalies.iter().filter(|a| a.severity == "MEDIUM").count();
    let risk_score = (high_severity as u32 * 30
        + medium_severity as u32 * 12
        + (hook_diffs.len().min(5) as u32) * 8)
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
        scanned_at_unix,
        mitigations,
        summary: ScanSummary {
            total_regions: regions.len(),
            executable_regions,
            unbacked_exec_regions,
            rwx_regions,
            inline_hooks: hook_diffs.len(),
            iat_hooks: iat_hooks.len(),
            suspicious_threads,
            unlinked_modules,
            high_severity,
            medium_severity,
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

    let discovered_iat = if rebuild_iat && dump_layout.is_pe64 {
        let exports = build_live_export_index(&proc, &modules, target_base);
        scan_iat_thunks_with_oep(&mapped_dump, &dump_layout, &exports, opts.oep_rva)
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
) -> (Vec<HookDiff>, usize) {
    let mut diffs = Vec::new();
    let mut total_patched_bytes = 0usize;
    let max_diffs_per_module = 32usize;

    for sec in &layout.sections {
        if !sec.is_executable() {
            continue;
        }
        if matches!(sec.name.as_str(), "fothk" | ".retplne" | ".impcall" | ".fothk") {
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
                total_patched_bytes += len;
                if diffs.len() < max_diffs_per_module {
                    let va = module.base.saturating_add(u64::from(rva));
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

                    let export_hint = export_rvas.and_then(|pairs| find_nearest_export(pairs, rva));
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
                    });
                }
                i = run_end;
            } else {
                i += 1;
            }
        }
    }
    (diffs, total_patched_bytes)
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
            } else if let Some(expected_va) = exports.lookup_expected(&expected_dll, &expected_api) {
                if expected_va != live_va {
                    let owner_name = actual_owner.unwrap_or_else(|| "unknown".to_string());
                    let lower_owner = owner_name.to_ascii_lowercase();
                    let benign_forward = matches!(
                        lower_owner.as_str(),
                        "ntdll.dll" | "kernelbase.dll" | "kernel32.dll" | "ucrtbase.dll" | "sechost.dll" | "combase.dll"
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
