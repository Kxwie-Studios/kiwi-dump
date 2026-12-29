use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::pe_format::{
    align_up_u32, align_up_usize, compute_pe_checksum, parse_exports, read_u32_le, read_u64_le,
    write_u16_le, write_u32_le, PeLayout, DIR_BOUND_IMPORT, DIR_IAT, DIR_IMPORT,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedExport {
    pub dll_name: String,
    pub name: Option<String>,
    pub ordinal: u16,
    pub va: u64,
}

impl ResolvedExport {
    pub fn display_api(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("#{}", self.ordinal),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModuleSpan {
    pub name: String,
    pub base: u64,
    pub end: u64,
}

type PendingForwarder = (String, Option<String>, Vec<String>, u16, String);

#[derive(Debug, Default, Clone)]
pub struct ExportIndex {
    by_va: HashMap<u64, ResolvedExport>,
    by_dll_name: HashMap<(String, String), u64>,
    by_dll_ord: HashMap<(String, u16), u64>,
    pending_forwarders: Vec<PendingForwarder>,
    modules: Vec<ModuleSpan>,
}

fn dll_rank(name: &str) -> u8 {
    let lower = name.to_ascii_lowercase();
    if lower == "kernel32.dll"
        || lower == "user32.dll"
        || lower == "advapi32.dll"
        || lower == "ws2_32.dll"
    {
        3
    } else if is_api_set(&lower) {
        0
    } else if lower == "kernelbase.dll" || lower == "ntdll.dll" {
        1
    } else {
        2
    }
}

fn api_set_hosts(target_key: &str) -> &'static [&'static str] {
    if target_key.starts_with("api-ms-win-crt-") {
        &["ucrtbase", "msvcrt"]
    } else if target_key.starts_with("api-ms-win-security-")
        || target_key.starts_with("api-ms-win-service-")
    {
        &["advapi32", "sechost", "kernelbase", "ntdll"]
    } else if target_key.starts_with("api-ms-win-core-") || target_key.starts_with("ext-ms-win-") {
        &["kernelbase", "kernel32", "ntdll", "ucrtbase"]
    } else {
        &[]
    }
}

impl ExportIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_module_span(&mut self, name: impl Into<String>, base: u64, size: u32) {
        let name = name.into();
        if !self.modules.iter().any(|m| m.base == base) {
            self.modules.push(ModuleSpan {
                name,
                base,
                end: base.saturating_add(u64::from(size)),
            });
        }
    }

    pub fn add_synthetic_export(
        &mut self,
        va: u64,
        dll_name: impl Into<String>,
        name: Option<String>,
        ordinal: u16,
    ) {
        let dll = dll_name.into();
        let dll_key = normalize_dll_key(&dll);
        if let Some(ref sym) = name {
            self.by_dll_name
                .entry((dll_key.clone(), sym.clone()))
                .or_insert(va);
        }
        self.by_dll_ord.entry((dll_key, ordinal)).or_insert(va);
        self.by_va.entry(va).or_insert(ResolvedExport {
            dll_name: dll,
            name,
            ordinal,
            va,
        });
    }

    pub fn add_module_exports(
        &mut self,
        fallback_dll_name: &str,
        base_va: u64,
        image_bytes: &[u8],
        is_mapped: bool,
    ) -> usize {
        let Ok(layout) = PeLayout::parse(image_bytes) else {
            return 0;
        };
        self.register_module_span(fallback_dll_name, base_va, layout.size_of_image);
        let parsed = parse_exports(image_bytes, &layout, is_mapped, fallback_dll_name);
        let mut added = 0usize;
        for exp in parsed {
            if let Some(fwd) = exp.forwarder {
                self.pending_forwarders.push((
                    exp.dll_name,
                    exp.name,
                    exp.aliases,
                    exp.ordinal,
                    fwd,
                ));
                continue;
            }
            let va = base_va.saturating_add(u64::from(exp.rva));
            let dll_key = normalize_dll_key(&exp.dll_name);
            if let Some(ref sym) = exp.name {
                self.by_dll_name
                    .entry((dll_key.clone(), sym.clone()))
                    .or_insert(va);
            }
            for alias in &exp.aliases {
                self.by_dll_name
                    .entry((dll_key.clone(), alias.clone()))
                    .or_insert(va);
            }
            self.by_dll_ord.entry((dll_key, exp.ordinal)).or_insert(va);

            let should_insert = match self.by_va.get(&va) {
                None => true,
                Some(existing) => dll_rank(&exp.dll_name) > dll_rank(&existing.dll_name),
            };
            if should_insert {
                self.by_va.insert(
                    va,
                    ResolvedExport {
                        dll_name: exp.dll_name,
                        name: exp.name,
                        ordinal: exp.ordinal,
                        va,
                    },
                );
                added += 1;
            }
        }
        added
    }

    pub fn finalize_forwarders(&mut self) {
        let mut remaining = std::mem::take(&mut self.pending_forwarders);
        for _ in 0..4 {
            if remaining.is_empty() {
                break;
            }
            let mut next_round = Vec::new();
            let mut progress = false;
            for (src_dll, src_name, src_aliases, src_ord, fwd) in remaining {
                let Some((target_dll_raw, target_sym)) = fwd.rsplit_once('.') else {
                    continue;
                };
                let target_key = normalize_dll_key(target_dll_raw);
                let target_va = self.lookup_target(&target_key, target_sym);
                if let Some(va) = target_va {
                    progress = true;
                    let src_key = normalize_dll_key(&src_dll);
                    if let Some(ref sym) = src_name {
                        self.by_dll_name
                            .entry((src_key.clone(), sym.clone()))
                            .or_insert(va);
                    }
                    for alias in &src_aliases {
                        self.by_dll_name
                            .entry((src_key.clone(), alias.clone()))
                            .or_insert(va);
                    }
                    self.by_dll_ord.entry((src_key, src_ord)).or_insert(va);

                    let prefer_src = match self.by_va.get(&va) {
                        None => true,
                        Some(existing) => dll_rank(&src_dll) > dll_rank(&existing.dll_name),
                    };
                    if prefer_src {
                        self.by_va.insert(
                            va,
                            ResolvedExport {
                                dll_name: src_dll,
                                name: src_name,
                                ordinal: src_ord,
                                va,
                            },
                        );
                    }
                } else {
                    next_round.push((src_dll, src_name, src_aliases, src_ord, fwd));
                }
            }
            remaining = next_round;
            if !progress {
                break;
            }
        }
    }

    fn lookup_target(&self, target_key: &str, target_sym: &str) -> Option<u64> {
        let direct = if let Some(ord_str) = target_sym.strip_prefix('#') {
            ord_str
                .parse::<u16>()
                .ok()
                .and_then(|o| self.by_dll_ord.get(&(target_key.to_string(), o)).copied())
        } else {
            self.by_dll_name
                .get(&(target_key.to_string(), target_sym.to_string()))
                .copied()
        };
        if direct.is_some() {
            return direct;
        }
        for host in api_set_hosts(target_key) {
            let found = if let Some(ord_str) = target_sym.strip_prefix('#') {
                ord_str
                    .parse::<u16>()
                    .ok()
                    .and_then(|o| self.by_dll_ord.get(&((*host).to_string(), o)).copied())
            } else {
                self.by_dll_name
                    .get(&((*host).to_string(), target_sym.to_string()))
                    .copied()
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }

    pub fn lookup_expected(&self, dll_name: &str, api_name: &str) -> Option<u64> {
        let key = normalize_dll_key(dll_name);
        self.lookup_target(&key, api_name)
    }

    pub fn resolve(&self, va: u64) -> Option<&ResolvedExport> {
        self.by_va.get(&va)
    }

    pub fn module_for_va(&self, va: u64) -> Option<&ModuleSpan> {
        self.modules.iter().find(|m| va >= m.base && va < m.end)
    }

    pub fn len(&self) -> usize {
        self.by_va.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_va.is_empty()
    }
}

fn normalize_dll_key(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".dll").unwrap_or(&lower).to_string()
}

fn is_api_set(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructedThunk {
    pub thunk_rva: u32,
    pub target_va: u64,
    pub name: Option<String>,
    pub ordinal: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructedDll {
    pub dll_name: String,
    pub first_thunk_rva: u32,
    pub thunks: Vec<ReconstructedThunk>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveredIat {
    pub groups: Vec<ReconstructedDll>,
    pub total_thunks: usize,
    pub iat_start_rva: u32,
    pub iat_size: u32,
    pub code_xrefs_found: usize,
}

pub fn scan_iat_thunks(
    mapped_image: &[u8],
    layout: &PeLayout,
    exports: &ExportIndex,
) -> DiscoveredIat {
    scan_iat_thunks_with_oep(mapped_image, layout, exports, None)
}

pub fn scan_iat_thunks_with_oep(
    mapped_image: &[u8],
    layout: &PeLayout,
    exports: &ExportIndex,
    oep_rva: Option<u32>,
) -> DiscoveredIat {
    if !layout.is_pe64 || exports.is_empty() {
        return DiscoveredIat::default();
    }

    let mut seed_slots: Vec<u32> = Vec::new();
    let mut code_xrefs_found = 0usize;

    let mut scan_ranges: Vec<(usize, usize)> = layout
        .sections
        .iter()
        .filter(|s| {
            let contains_oep = oep_rva.is_some_and(|oep| {
                let span = s.virtual_size.max(s.raw_size).max(0x1000);
                oep >= s.virtual_address && oep < s.virtual_address.saturating_add(span)
            });
            s.is_executable() || contains_oep
        })
        .map(|s| {
            let start = s.virtual_address as usize;
            let end = start
                .saturating_add(s.virtual_size.max(s.raw_size) as usize)
                .min(mapped_image.len());
            (start, end)
        })
        .collect();

    if scan_ranges.is_empty() && mapped_image.len() > 0x1000 {
        scan_ranges.push((0x1000, mapped_image.len()));
    }

    for (start, end) in scan_ranges {
        if end <= start + 6 {
            continue;
        }
        let mut i = start;
        while i + 6 <= end {
            let b0 = mapped_image[i];
            let b1 = mapped_image[i + 1];

            if b0 == 0xFF && (b1 == 0x15 || b1 == 0x25) {
                let disp = read_u32_le(mapped_image, i + 2).unwrap_or(0) as i32;
                let next_rip = (i + 6) as i64;
                let target = next_rip.wrapping_add(i64::from(disp));
                if let Some(slot_rva) = check_thunk_slot(mapped_image, target, exports) {
                    seed_slots.push(slot_rva);
                    code_xrefs_found += 1;
                }
            }

            if i + 7 <= end
                && (b0 == 0x48 || b0 == 0x4C)
                && b1 == 0x8B
                && (mapped_image[i + 2] & 0xC7) == 0x05
            {
                let disp = read_u32_le(mapped_image, i + 3).unwrap_or(0) as i32;
                let next_rip = (i + 7) as i64;
                let target = next_rip.wrapping_add(i64::from(disp));
                if let Some(slot_rva) = check_thunk_slot(mapped_image, target, exports) {
                    seed_slots.push(slot_rva);
                    code_xrefs_found += 1;
                }
            }

            i += 1;
        }
    }

    let existing_iat = layout.data_dirs[DIR_IAT];
    if existing_iat.rva != 0 && existing_iat.size >= 8 {
        let mut cursor = existing_iat.rva;
        let limit = existing_iat
            .rva
            .saturating_add(existing_iat.size.min(512 * 1024));
        while cursor.saturating_add(8) <= limit && (cursor as usize) + 8 <= mapped_image.len() {
            if check_thunk_slot(mapped_image, i64::from(cursor), exports).is_some() {
                seed_slots.push(cursor);
            }
            cursor = cursor.saturating_add(8);
        }
    }

    if seed_slots.is_empty() {
        let mut rva = 0x1000usize;
        while rva + 8 <= mapped_image.len() {
            if check_thunk_slot(mapped_image, rva as i64, exports).is_some() {
                seed_slots.push(rva as u32);
            }
            rva += 8;
        }
    }

    if seed_slots.is_empty() {
        return DiscoveredIat::default();
    }

    let mut resolved_slots: BTreeMap<u32, ResolvedExport> = BTreeMap::new();
    for seed in seed_slots {
        if let Some(exp) = resolve_slot(mapped_image, seed, exports) {
            resolved_slots.insert(seed, exp);
        }
        let mut cur = seed;
        let mut gap = 0u32;
        while cur >= 8 {
            cur -= 8;
            if resolved_slots.contains_key(&cur) {
                break;
            }
            if let Some(exp) = resolve_slot(mapped_image, cur, exports) {
                resolved_slots.insert(cur, exp);
                gap = 0;
            } else if gap < 4 && read_u64_le(mapped_image, cur as usize).unwrap_or(1) == 0 {
                gap += 1;
            } else {
                break;
            }
        }
        let mut cur = seed;
        let mut gap = 0u32;
        while (cur as usize).saturating_add(16) <= mapped_image.len() {
            cur = cur.saturating_add(8);
            if resolved_slots.contains_key(&cur) {
                break;
            }
            if let Some(exp) = resolve_slot(mapped_image, cur, exports) {
                resolved_slots.insert(cur, exp);
                gap = 0;
            } else if gap < 4 && read_u64_le(mapped_image, cur as usize).unwrap_or(1) == 0 {
                gap += 1;
            } else {
                break;
            }
        }
    }

    if resolved_slots.is_empty() {
        return DiscoveredIat::default();
    }

    let mut clusters: Vec<Vec<(u32, ResolvedExport)>> = Vec::new();
    for (rva, exp) in resolved_slots {
        let same_cluster = clusters
            .last()
            .and_then(|c| c.last())
            .is_some_and(|(prev_rva, _)| rva.saturating_sub(*prev_rva) <= 0x400);
        if same_cluster {
            if let Some(c) = clusters.last_mut() {
                c.push((rva, exp));
            }
        } else {
            clusters.push(vec![(rva, exp)]);
        }
    }

    let primary_cluster = clusters
        .into_iter()
        .max_by_key(|c| c.len())
        .unwrap_or_default();

    let mut groups: Vec<ReconstructedDll> = Vec::new();
    let mut min_rva = u32::MAX;
    let mut max_end_rva = 0u32;

    for (rva, exp) in primary_cluster {
        min_rva = min_rva.min(rva);
        max_end_rva = max_end_rva.max(rva.saturating_add(8));

        let thunk = ReconstructedThunk {
            thunk_rva: rva,
            target_va: exp.va,
            name: exp.name,
            ordinal: exp.ordinal,
        };

        let can_extend = groups.last().is_some_and(|g| {
            let last_rva = g
                .thunks
                .last()
                .map(|t| t.thunk_rva)
                .unwrap_or(g.first_thunk_rva);
            g.dll_name.eq_ignore_ascii_case(&exp.dll_name) && rva == last_rva.saturating_add(8)
        });

        if can_extend {
            if let Some(last) = groups.last_mut() {
                last.thunks.push(thunk);
            }
        } else {
            groups.push(ReconstructedDll {
                dll_name: exp.dll_name,
                first_thunk_rva: rva,
                thunks: vec![thunk],
            });
        }
    }

    let total_thunks = groups.iter().map(|g| g.thunks.len()).sum();
    DiscoveredIat {
        groups,
        total_thunks,
        iat_start_rva: if min_rva == u32::MAX { 0 } else { min_rva },
        iat_size: max_end_rva.saturating_sub(if min_rva == u32::MAX { 0 } else { min_rva }),
        code_xrefs_found,
    }
}

fn check_thunk_slot(mapped: &[u8], target: i64, exports: &ExportIndex) -> Option<u32> {
    if target < 0x100 || target as usize + 8 > mapped.len() {
        return None;
    }
    let rva = target as u32;
    let ptr_va = read_u64_le(mapped, rva as usize).ok()?;
    if exports.resolve(ptr_va).is_some() {
        Some(rva)
    } else {
        None
    }
}

fn resolve_slot(mapped: &[u8], rva: u32, exports: &ExportIndex) -> Option<ResolvedExport> {
    let ptr_va = read_u64_le(mapped, rva as usize).ok()?;
    exports.resolve(ptr_va).cloned()
}

#[derive(Debug, Clone)]
pub struct RebuiltIatSummary {
    pub section_rva: u32,
    pub section_size: u32,
    pub dll_count: usize,
    pub thunk_count: usize,
}

pub fn append_rebuilt_iat_section(
    pe_bytes: &mut Vec<u8>,
    discovered: &DiscoveredIat,
) -> Result<RebuiltIatSummary, String> {
    if discovered.groups.is_empty() {
        return Err("No discovered imports to rebuild".to_string());
    }
    let layout = PeLayout::parse(pe_bytes)?;
    if !layout.is_pe64 {
        return Err("IAT section builder supports PE32+ (x64) images only".to_string());
    }

    let new_sec_header_off = layout.section_table_offset + usize::from(layout.num_sections) * 40;
    let first_raw_off = layout
        .sections
        .iter()
        .filter(|s| s.raw_offset > 0)
        .map(|s| s.raw_offset as usize)
        .min()
        .unwrap_or(layout.size_of_headers as usize);

    if new_sec_header_off + 40 > first_raw_off || new_sec_header_off + 40 > pe_bytes.len() {
        return Err("Not enough header slack for a new .kiwiiat section header".to_string());
    }

    let max_va_end = layout
        .sections
        .iter()
        .map(|s| {
            let span = s.virtual_size.max(s.raw_size).max(1);
            align_up_u32(
                s.virtual_address.saturating_add(span),
                layout.section_alignment,
            )
        })
        .max()
        .unwrap_or(layout.section_alignment)
        .max(align_up_u32(layout.size_of_image, layout.section_alignment));

    let sec_va = align_up_u32(max_va_end, layout.section_alignment);
    let sec_raw_off = align_up_usize(pe_bytes.len(), layout.file_alignment as usize);
    pe_bytes.resize(sec_raw_off, 0);

    let desc_count = discovered.groups.len() + 1;
    let desc_bytes = desc_count * 20;
    let ilt_start = align_up_usize(desc_bytes, 8);
    let total_ilt_slots: usize = discovered.groups.iter().map(|g| g.thunks.len() + 1).sum();
    let str_start = ilt_start + total_ilt_slots * 8;

    let mut payload = vec![0u8; str_start];
    let mut ilt_cursor = ilt_start;

    for (g_idx, group) in discovered.groups.iter().enumerate() {
        let ilt_rva = sec_va.saturating_add(ilt_cursor as u32);

        let dll_name_off = payload.len();
        payload.extend_from_slice(group.dll_name.as_bytes());
        payload.push(0);
        let dll_name_rva = sec_va.saturating_add(dll_name_off as u32);

        for thunk in &group.thunks {
            let ilt_entry: u64 = if let Some(ref sym) = thunk.name {
                if payload.len() % 2 != 0 {
                    payload.push(0);
                }
                let ibn_off = payload.len();
                payload.extend_from_slice(&thunk.ordinal.to_le_bytes());
                payload.extend_from_slice(sym.as_bytes());
                payload.push(0);
                u64::from(sec_va.saturating_add(ibn_off as u32))
            } else {
                (1u64 << 63) | u64::from(thunk.ordinal)
            };
            payload[ilt_cursor..ilt_cursor + 8].copy_from_slice(&ilt_entry.to_le_bytes());
            ilt_cursor += 8;
        }
        ilt_cursor += 8;

        let d_off = g_idx * 20;
        write_u32_le(&mut payload, d_off, ilt_rva);
        write_u32_le(&mut payload, d_off + 4, 0);
        write_u32_le(&mut payload, d_off + 8, 0);
        write_u32_le(&mut payload, d_off + 12, dll_name_rva);
        write_u32_le(&mut payload, d_off + 16, group.first_thunk_rva);
    }

    let sec_vsize = payload.len() as u32;
    let sec_raw_size = align_up_usize(payload.len(), layout.file_alignment as usize);
    payload.resize(sec_raw_size, 0);
    pe_bytes.extend_from_slice(&payload);

    let sec_name = b".kiwiiat";
    pe_bytes[new_sec_header_off..new_sec_header_off + 8].copy_from_slice(sec_name);
    write_u32_le(pe_bytes, new_sec_header_off + 8, sec_vsize);
    write_u32_le(pe_bytes, new_sec_header_off + 12, sec_va);
    write_u32_le(pe_bytes, new_sec_header_off + 16, sec_raw_size as u32);
    write_u32_le(pe_bytes, new_sec_header_off + 20, sec_raw_off as u32);
    write_u32_le(pe_bytes, new_sec_header_off + 24, 0);
    write_u32_le(pe_bytes, new_sec_header_off + 28, 0);
    write_u16_le(pe_bytes, new_sec_header_off + 32, 0);
    write_u16_le(pe_bytes, new_sec_header_off + 34, 0);
    write_u32_le(
        pe_bytes,
        new_sec_header_off + 36,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    );

    write_u16_le(pe_bytes, layout.coff_offset + 2, layout.num_sections + 1);
    let required_hdr_end =
        align_up_usize(new_sec_header_off + 40, layout.file_alignment as usize) as u32;
    if required_hdr_end > layout.size_of_headers && (required_hdr_end as usize) <= first_raw_off {
        write_u32_le(pe_bytes, layout.optional_offset + 60, required_hdr_end);
    }

    let new_size_of_image = align_up_u32(
        sec_va.saturating_add(sec_vsize.max(1)),
        layout.section_alignment,
    );
    write_u32_le(pe_bytes, layout.optional_offset + 56, new_size_of_image);

    if layout.num_data_dirs as usize > DIR_IMPORT {
        let off = layout.data_dirs_offset + DIR_IMPORT * 8;
        write_u32_le(pe_bytes, off, sec_va);
        write_u32_le(pe_bytes, off + 4, desc_bytes as u32);
    }
    if layout.num_data_dirs as usize > DIR_BOUND_IMPORT {
        let off = layout.data_dirs_offset + DIR_BOUND_IMPORT * 8;
        write_u32_le(pe_bytes, off, 0);
        write_u32_le(pe_bytes, off + 4, 0);
    }
    if layout.num_data_dirs as usize > DIR_IAT && discovered.iat_size > 0 {
        let off = layout.data_dirs_offset + DIR_IAT * 8;
        write_u32_le(pe_bytes, off, discovered.iat_start_rva);
        write_u32_le(pe_bytes, off + 4, discovered.iat_size);
    }

    let checksum = compute_pe_checksum(pe_bytes, layout.checksum_offset);
    write_u32_le(pe_bytes, layout.checksum_offset, checksum);

    Ok(RebuiltIatSummary {
        section_rva: sec_va,
        section_size: sec_vsize,
        dll_count: discovered.groups.len(),
        thunk_count: discovered.total_thunks,
    })
}
