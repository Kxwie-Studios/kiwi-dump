use pe_lens::{analyze_bytes, AnalyzeOptions};

use crate::iat::{append_rebuilt_iat_section, DiscoveredIat};
use crate::pe_format::{
    align_up_u32, align_up_usize, compute_pe_checksum, write_u16_le, write_u32_le, write_u64_le,
    PeLayout, DIR_BASERELOC, DIR_BOUND_IMPORT, DIR_DEBUG, DIR_SECURITY, DIR_TLS,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
};
use crate::{blake3_hex, sha256_hex, PeLensSummary};

#[derive(Debug, Clone)]
pub struct RebuildOptions {
    pub oep_rva: Option<u32>,
    pub compact: bool,
    pub strip_security_dir: bool,
    pub fix_checksum: bool,
    pub update_image_base: Option<u64>,
    pub verify_with_pe_lens: bool,
}

impl Default for RebuildOptions {
    fn default() -> Self {
        Self {
            oep_rva: None,
            compact: false,
            strip_security_dir: true,
            fix_checksum: true,
            update_image_base: None,
            verify_with_pe_lens: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RebuildOutput {
    pub raw_input_size: usize,
    pub pe_bytes: Vec<u8>,
    pub effective_oep_rva: u32,
    pub sha256: String,
    pub blake3: String,
    pub iat_rebuilt: bool,
    pub iat_dlls: usize,
    pub iat_thunks: usize,
    pub pe_lens: Option<PeLensSummary>,
    pub notes: Vec<String>,
}

pub fn rebuild_pe_from_memory(
    mapped_dump: &[u8],
    discovered_iat: Option<&DiscoveredIat>,
    opts: &RebuildOptions,
) -> Result<RebuildOutput, String> {
    let raw_input_size = mapped_dump.len();
    let layout = PeLayout::parse(mapped_dump)?;
    let mut notes = Vec::new();

    let mut out = if opts.compact {
        unmap_compact(mapped_dump, &layout, &mut notes)
    } else {
        unmap_raw_align(mapped_dump, &layout, &mut notes)
    };

    let rebuilt_layout = PeLayout::parse(&out)?;
    let effective_oep_rva = opts.oep_rva.unwrap_or(rebuilt_layout.entry_point_rva);
    if let Some(oep) = opts.oep_rva {
        write_u32_le(&mut out, rebuilt_layout.optional_offset + 16, oep);
        if let Some(sec) = rebuilt_layout.section_for_rva(oep) {
            if !sec.is_executable() {
                let chars = sec.characteristics
                    | IMAGE_SCN_CNT_CODE
                    | IMAGE_SCN_MEM_EXECUTE
                    | IMAGE_SCN_MEM_READ;
                write_u32_le(&mut out, sec.header_offset + 36, chars);
            }
        }
        notes.push(format!("Updated AddressOfEntryPoint to 0x{oep:08x}"));
    }

    if let Some(base) = opts.update_image_base {
        if rebuilt_layout.is_pe64 {
            write_u64_le(&mut out, rebuilt_layout.optional_offset + 24, base);
            notes.push(format!("Updated ImageBase to 0x{base:016x}"));
        } else if base <= u64::from(u32::MAX) {
            write_u32_le(&mut out, rebuilt_layout.optional_offset + 28, base as u32);
            notes.push(format!("Updated PE32 ImageBase to 0x{:08x}", base as u32));
        }
    }

    let clear_dir = |buf: &mut [u8], dir_idx: usize, label: &str, notes: &mut Vec<String>| {
        if rebuilt_layout.num_data_dirs as usize > dir_idx {
            let dir = rebuilt_layout.data_dirs[dir_idx];
            if dir.rva != 0 || dir.size != 0 {
                let off = rebuilt_layout.data_dirs_offset + dir_idx * 8;
                write_u32_le(buf, off, 0);
                write_u32_le(buf, off + 4, 0);
                notes.push(format!("Cleared stale {label} directory entry"));
            }
        }
    };

    if opts.strip_security_dir {
        clear_dir(&mut out, DIR_SECURITY, "DIR_SECURITY", &mut notes);
    }
    clear_dir(&mut out, DIR_DEBUG, "DIR_DEBUG", &mut notes);
    clear_dir(&mut out, DIR_BOUND_IMPORT, "DIR_BOUND_IMPORT", &mut notes);

    let reloc_dir = rebuilt_layout.data_dirs[DIR_BASERELOC];
    let reloc_zeroed = if reloc_dir.rva == 0 || reloc_dir.size < 8 {
        true
    } else if let Some(off) = rebuilt_layout.rva_to_offset(reloc_dir.rva, false, out.len()) {
        let check_end = off
            .saturating_add(reloc_dir.size.min(64) as usize)
            .min(out.len());
        out[off..check_end].iter().all(|&b| b == 0)
    } else {
        true
    };
    if reloc_zeroed
        && (rebuilt_layout.dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0
    {
        let updated = rebuilt_layout.dll_characteristics & !IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
        write_u16_le(&mut out, rebuilt_layout.optional_offset + 70, updated);
        notes.push(
            "Cleared DYNAMIC_BASE because .reloc table was discarded or empty in memory"
                .to_string(),
        );
    }

    if rebuilt_layout.data_dirs[DIR_TLS].rva != 0 {
        notes.push(format!(
            "Image contains DIR_TLS at RVA 0x{:08x} (verify TLS callbacks in static analysis)",
            rebuilt_layout.data_dirs[DIR_TLS].rva
        ));
    }

    let max_img_end = rebuilt_layout
        .sections
        .iter()
        .map(|s| {
            let span = s.virtual_size.max(s.raw_size).max(1);
            align_up_u32(
                s.virtual_address.saturating_add(span),
                rebuilt_layout.section_alignment,
            )
        })
        .max()
        .unwrap_or(rebuilt_layout.size_of_image);
    write_u32_le(&mut out, rebuilt_layout.optional_offset + 56, max_img_end);

    let mut iat_rebuilt = false;
    let mut iat_dlls = 0usize;
    let mut iat_thunks = 0usize;

    if let Some(iat) = discovered_iat {
        if !iat.groups.is_empty() && rebuilt_layout.is_pe64 {
            match append_rebuilt_iat_section(&mut out, iat) {
                Ok(summary) => {
                    iat_rebuilt = true;
                    iat_dlls = summary.dll_count;
                    iat_thunks = summary.thunk_count;
                    notes.push(format!(
                        "Appended .kiwiiat at RVA 0x{:08x} ({} DLLs, {} thunks)",
                        summary.section_rva, summary.dll_count, summary.thunk_count
                    ));
                }
                Err(err) => {
                    notes.push(format!("Skipped .kiwiiat append: {err}"));
                }
            }
        }
    }

    if opts.fix_checksum {
        let final_layout = PeLayout::parse(&out)?;
        let csum = compute_pe_checksum(&out, final_layout.checksum_offset);
        write_u32_le(&mut out, final_layout.checksum_offset, csum);
    }

    let pe_lens = if opts.verify_with_pe_lens {
        match analyze_bytes("dumped.exe", &out, &AnalyzeOptions::default()) {
            Ok(report) => {
                let import_functions: usize =
                    report.pe.imports.iter().map(|d| d.functions.len()).sum();
                Some(PeLensSummary {
                    triage_score: u32::from(report.triage.score),
                    verdict: report.triage.verdict,
                    entry_point_rva: report.pe.entry_point_rva,
                    sections: report.pe.sections.len(),
                    import_dlls: report.pe.imports.len(),
                    import_functions,
                    checksum_valid: report.pe.checksum_valid,
                    signatures: report
                        .triage
                        .signatures
                        .into_iter()
                        .map(|s| s.name)
                        .collect(),
                })
            }
            Err(err) => {
                notes.push(format!("pe-lens verification warning: {err}"));
                None
            }
        }
    } else {
        None
    };

    Ok(RebuildOutput {
        raw_input_size,
        sha256: sha256_hex(&out),
        blake3: blake3_hex(&out),
        pe_bytes: out,
        effective_oep_rva,
        iat_rebuilt,
        iat_dlls,
        iat_thunks,
        pe_lens,
        notes,
    })
}

fn sorted_section_spans(layout: &PeLayout, total_len: usize) -> Vec<(usize, u32)> {
    let mut order: Vec<(usize, u32)> = layout
        .sections
        .iter()
        .enumerate()
        .map(|(idx, s)| (idx, s.virtual_address))
        .collect();
    order.sort_by_key(|&(_, va)| va);

    let max_needed = layout
        .sections
        .iter()
        .map(|s| {
            let va = s.virtual_address as usize;
            let vs =
                align_up_u32(s.virtual_size.max(s.raw_size), layout.section_alignment) as usize;
            va.saturating_add(vs)
        })
        .max()
        .unwrap_or(total_len)
        .min(total_len);

    let mut spans = vec![(0usize, 0u32); layout.sections.len()];
    for (pos, &(idx, va)) in order.iter().enumerate() {
        let next_va = order
            .get(pos + 1)
            .map(|&(_, nva)| nva)
            .unwrap_or(max_needed as u32);
        let available = (total_len as u32).saturating_sub(va);
        let sec = &layout.sections[idx];
        let span = if next_va > va {
            (next_va - va).min(available)
        } else {
            sec.virtual_size.max(sec.raw_size).min(available)
        };
        spans[idx] = (idx, span);
    }
    spans
}

fn unmap_raw_align(mapped: &[u8], layout: &PeLayout, notes: &mut Vec<String>) -> Vec<u8> {
    let mut out = mapped.to_vec();
    let spans = sorted_section_spans(layout, out.len());

    for (idx, sec) in layout.sections.iter().enumerate() {
        let available = (out.len() as u32).saturating_sub(sec.virtual_address);
        let span = spans[idx].1;
        let aligned_raw = align_up_u32(span, layout.file_alignment).min(available);
        write_u32_le(&mut out, sec.header_offset + 8, span.max(sec.virtual_size));
        write_u32_le(&mut out, sec.header_offset + 16, aligned_raw);
        write_u32_le(&mut out, sec.header_offset + 20, sec.virtual_address);
    }

    notes.push(
        "Unmapped memory image with raw-align layout (PointerToRawData = VirtualAddress)"
            .to_string(),
    );
    out
}

fn unmap_compact(mapped: &[u8], layout: &PeLayout, notes: &mut Vec<String>) -> Vec<u8> {
    let file_align = (layout.file_alignment as usize).max(0x200);
    let hdr_size = align_up_usize(
        (layout.size_of_headers as usize)
            .max(layout.section_table_offset + layout.sections.len() * 40),
        file_align,
    );
    let mut out = vec![0u8; hdr_size];
    let copy_hdr = hdr_size.min(mapped.len());
    out[..copy_hdr].copy_from_slice(&mapped[..copy_hdr]);
    write_u32_le(&mut out, layout.optional_offset + 60, hdr_size as u32);

    let spans = sorted_section_spans(layout, mapped.len());
    for (idx, sec) in layout.sections.iter().enumerate() {
        let va = sec.virtual_address as usize;
        let span = spans[idx].1.max(sec.virtual_size).max(sec.raw_size) as usize;
        let slice = if va < mapped.len() {
            let end = va.saturating_add(span).min(mapped.len());
            &mapped[va..end]
        } else {
            &[]
        };

        let non_zero_len = slice
            .iter()
            .rposition(|&b| b != 0)
            .map(|pos| pos + 1)
            .unwrap_or(0);
        let raw_size = align_up_usize(non_zero_len, file_align);
        let raw_off = if raw_size > 0 { out.len() } else { 0 };

        if raw_size > 0 {
            let start = out.len();
            out.resize(start + raw_size, 0);
            let copy_len = non_zero_len.min(slice.len());
            out[start..start + copy_len].copy_from_slice(&slice[..copy_len]);
        }

        if non_zero_len as u32 > sec.virtual_size {
            write_u32_le(&mut out, sec.header_offset + 8, non_zero_len as u32);
        }
        write_u32_le(&mut out, sec.header_offset + 16, raw_size as u32);
        write_u32_le(&mut out, sec.header_offset + 20, raw_off as u32);
    }

    notes.push("Unmapped memory image with compact FileAlignment section packing".to_string());
    out
}
