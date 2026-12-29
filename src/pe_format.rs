use std::collections::HashSet;

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_SECURITY: usize = 4;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_BOUND_IMPORT: usize = 11;
pub const DIR_IAT: usize = 12;
pub const DIR_DELAY_IMPORT: usize = 13;

pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, Default)]
pub struct DataDir {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    pub header_offset: usize,
}

impl SectionInfo {
    pub fn is_executable(&self) -> bool {
        (self.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) != 0
    }
}

#[derive(Debug, Clone)]
pub struct PeLayout {
    pub is_pe64: bool,
    pub e_lfanew: usize,
    pub coff_offset: usize,
    pub optional_offset: usize,
    pub size_of_optional_header: usize,
    pub data_dirs_offset: usize,
    pub section_table_offset: usize,
    pub machine: u16,
    pub num_sections: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub checksum_offset: usize,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub has_security_dir: bool,
    pub num_data_dirs: u32,
    pub data_dirs: [DataDir; 16],
    pub sections: Vec<SectionInfo>,
}

impl PeLayout {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < 0x40 {
            return Err("Buffer smaller than DOS header".to_string());
        }
        let dos_sig = read_u16_le(data, 0)?;
        if dos_sig != IMAGE_DOS_SIGNATURE {
            return Err(format!("Missing MZ signature (found 0x{dos_sig:04x})"));
        }
        let e_lfanew = read_u32_le(data, 0x3C)? as usize;
        if e_lfanew < 0x40 || e_lfanew.saturating_add(24) > data.len() {
            return Err(format!("Invalid e_lfanew offset 0x{e_lfanew:x}"));
        }
        let nt_sig = read_u32_le(data, e_lfanew)?;
        if nt_sig != IMAGE_NT_SIGNATURE {
            return Err(format!("Missing PE\\0\\0 signature at 0x{e_lfanew:x}"));
        }

        let coff_offset = e_lfanew + 4;
        let machine = read_u16_le(data, coff_offset)?;
        let num_sections = read_u16_le(data, coff_offset + 2)?;
        let size_of_optional_header = read_u16_le(data, coff_offset + 16)? as usize;

        let optional_offset = coff_offset + 20;
        if optional_offset.saturating_add(size_of_optional_header) > data.len() {
            return Err("Optional header extends past buffer".to_string());
        }
        if size_of_optional_header < 96 {
            return Err("Optional header truncated".to_string());
        }

        let magic = read_u16_le(data, optional_offset)?;
        let is_pe64 = match magic {
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => true,
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => false,
            other => return Err(format!("Unsupported OptionalHeader magic 0x{other:04x}")),
        };

        let entry_point_rva = read_u32_le(data, optional_offset + 16)?;
        let (image_base, num_rva_off, data_dirs_offset) = if is_pe64 {
            if size_of_optional_header < 112 {
                return Err("PE32+ optional header too small".to_string());
            }
            (
                read_u64_le(data, optional_offset + 24)?,
                optional_offset + 108,
                optional_offset + 112,
            )
        } else {
            (
                u64::from(read_u32_le(data, optional_offset + 28)?),
                optional_offset + 92,
                optional_offset + 96,
            )
        };

        let raw_sec_align = read_u32_le(data, optional_offset + 32)?;
        let raw_file_align = read_u32_le(data, optional_offset + 36)?;
        let file_alignment =
            if raw_file_align.is_power_of_two() && (0x200..=0x10000).contains(&raw_file_align) {
                raw_file_align
            } else {
                0x200
            };
        let section_alignment =
            if raw_sec_align.is_power_of_two() && (0x200..=0x10_0000).contains(&raw_sec_align) {
                raw_sec_align.max(file_alignment)
            } else {
                0x1000
            };
        let size_of_image = read_u32_le(data, optional_offset + 56)?;
        let size_of_headers = read_u32_le(data, optional_offset + 60)?;
        let checksum_offset = optional_offset + 64;
        let checksum = read_u32_le(data, checksum_offset)?;
        let subsystem = read_u16_le(data, optional_offset + 68)?;
        let dll_characteristics = read_u16_le(data, optional_offset + 70)?;
        let declared_dirs = read_u32_le(data, num_rva_off)?.min(16);
        let max_fit_dirs =
            (size_of_optional_header.saturating_sub(data_dirs_offset - optional_offset) / 8) as u32;
        let num_data_dirs = declared_dirs.min(max_fit_dirs).min(16);

        let mut data_dirs = [DataDir::default(); 16];
        for (i, dir) in data_dirs
            .iter_mut()
            .enumerate()
            .take(num_data_dirs as usize)
        {
            let off = data_dirs_offset + i * 8;
            if off + 8 <= data.len() {
                dir.rva = read_u32_le(data, off)?;
                dir.size = read_u32_le(data, off + 4)?;
            }
        }
        let has_security_dir =
            data_dirs[DIR_SECURITY].rva != 0 && data_dirs[DIR_SECURITY].size >= 8;

        let section_table_offset = optional_offset + size_of_optional_header;
        let sections_end = section_table_offset.saturating_add(usize::from(num_sections) * 40);
        if sections_end > data.len() {
            return Err("Section table extends past buffer".to_string());
        }

        let mut sections = Vec::with_capacity(usize::from(num_sections));
        for i in 0..usize::from(num_sections) {
            let off = section_table_offset + i * 40;
            let raw_name = &data[off..off + 8];
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            sections.push(SectionInfo {
                name,
                virtual_size: read_u32_le(data, off + 8)?,
                virtual_address: read_u32_le(data, off + 12)?,
                raw_size: read_u32_le(data, off + 16)?,
                raw_offset: read_u32_le(data, off + 20)?,
                characteristics: read_u32_le(data, off + 36)?,
                header_offset: off,
            });
        }

        Ok(Self {
            is_pe64,
            e_lfanew,
            coff_offset,
            optional_offset,
            size_of_optional_header,
            data_dirs_offset,
            section_table_offset,
            machine,
            num_sections,
            entry_point_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            checksum,
            checksum_offset,
            subsystem,
            dll_characteristics,
            has_security_dir,
            num_data_dirs,
            data_dirs,
            sections,
        })
    }

    pub fn rva_to_offset(&self, rva: u32, is_mapped: bool, buf_len: usize) -> Option<usize> {
        if is_mapped {
            let idx = rva as usize;
            return (idx < buf_len).then_some(idx);
        }
        if rva < self.size_of_headers {
            let idx = rva as usize;
            return (idx < buf_len).then_some(idx);
        }
        for sec in &self.sections {
            let span = sec.virtual_size.max(sec.raw_size);
            if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
                let delta = rva - sec.virtual_address;
                if delta < sec.raw_size {
                    let off = sec.raw_offset.saturating_add(delta) as usize;
                    if off < buf_len {
                        return Some(off);
                    }
                }
            }
        }
        None
    }

    pub fn section_for_rva(&self, rva: u32) -> Option<&SectionInfo> {
        self.sections.iter().find(|sec| {
            let span = align_up_u32(sec.virtual_size.max(sec.raw_size), self.section_alignment);
            rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span)
        })
    }
}

#[derive(Debug, Clone)]
pub struct ParsedExport {
    pub dll_name: String,
    pub name: Option<String>,
    pub aliases: Vec<String>,
    pub ordinal: u16,
    pub rva: u32,
    pub forwarder: Option<String>,
}

pub fn parse_exports(
    data: &[u8],
    layout: &PeLayout,
    is_mapped: bool,
    fallback_dll_name: &str,
) -> Vec<ParsedExport> {
    let dir = layout.data_dirs[DIR_EXPORT];
    if dir.rva == 0 || dir.size < 40 {
        return Vec::new();
    }
    let Some(exp_off) = layout.rva_to_offset(dir.rva, is_mapped, data.len()) else {
        return Vec::new();
    };
    if exp_off + 40 > data.len() {
        return Vec::new();
    }

    let name_rva = read_u32_le(data, exp_off + 12).unwrap_or(0);
    let dll_name = layout
        .rva_to_offset(name_rva, is_mapped, data.len())
        .and_then(|off| read_cstr(data, off, 256))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_dll_name.to_string());

    let ordinal_base = read_u32_le(data, exp_off + 16).unwrap_or(1);
    let num_funcs = read_u32_le(data, exp_off + 20).unwrap_or(0).min(65536) as usize;
    let num_names = read_u32_le(data, exp_off + 24).unwrap_or(0).min(65536) as usize;
    let funcs_rva = read_u32_le(data, exp_off + 28).unwrap_or(0);
    let names_rva = read_u32_le(data, exp_off + 32).unwrap_or(0);
    let ords_rva = read_u32_le(data, exp_off + 36).unwrap_or(0);

    let Some(funcs_off) = layout.rva_to_offset(funcs_rva, is_mapped, data.len()) else {
        return Vec::new();
    };

    let mut names_by_index: Vec<Vec<String>> = vec![Vec::new(); num_funcs];
    if let (Some(names_off), Some(ords_off)) = (
        layout.rva_to_offset(names_rva, is_mapped, data.len()),
        layout.rva_to_offset(ords_rva, is_mapped, data.len()),
    ) {
        for i in 0..num_names {
            let n_off = names_off.saturating_add(i * 4);
            let o_off = ords_off.saturating_add(i * 2);
            if n_off + 4 > data.len() || o_off + 2 > data.len() {
                break;
            }
            let str_rva = read_u32_le(data, n_off).unwrap_or(0);
            let ord_idx = read_u16_le(data, o_off).unwrap_or(0) as usize;
            if ord_idx < num_funcs {
                if let Some(s_off) = layout.rva_to_offset(str_rva, is_mapped, data.len()) {
                    if let Some(sym) = read_cstr(data, s_off, 256) {
                        if !names_by_index[ord_idx].contains(&sym) {
                            names_by_index[ord_idx].push(sym);
                        }
                    }
                }
            }
        }
    }

    let exp_end = dir.rva.saturating_add(dir.size);
    let mut out = Vec::with_capacity(num_funcs);
    for (idx, mut all_names) in names_by_index.into_iter().enumerate() {
        let f_off = funcs_off.saturating_add(idx * 4);
        if f_off + 4 > data.len() {
            break;
        }
        let rva = read_u32_le(data, f_off).unwrap_or(0);
        if rva == 0 {
            continue;
        }
        let ordinal = ordinal_base.saturating_add(idx as u32) as u16;
        let forwarder = if rva >= dir.rva && rva < exp_end {
            layout
                .rva_to_offset(rva, is_mapped, data.len())
                .and_then(|off| read_cstr(data, off, 256))
        } else {
            None
        };
        let primary = if all_names.is_empty() {
            None
        } else {
            Some(all_names.remove(0))
        };
        out.push(ParsedExport {
            dll_name: dll_name.clone(),
            name: primary,
            aliases: all_names,
            ordinal,
            rva,
            forwarder,
        });
    }
    out
}

pub fn map_disk_image_and_relocate(
    disk_bytes: &[u8],
    layout: &PeLayout,
    live_base: u64,
) -> Vec<u8> {
    let img_len = (layout.size_of_image as usize).min(128 * 1024 * 1024);
    let mut mapped = vec![0u8; img_len];

    let hdr_copy = (layout.size_of_headers as usize)
        .min(disk_bytes.len())
        .min(mapped.len());
    mapped[..hdr_copy].copy_from_slice(&disk_bytes[..hdr_copy]);

    for sec in &layout.sections {
        let raw_start = sec.raw_offset as usize;
        let raw_span = if sec.virtual_size > 0 {
            (sec.raw_size as usize).min(sec.virtual_size as usize)
        } else {
            sec.raw_size as usize
        };
        let raw_end = raw_start.saturating_add(raw_span).min(disk_bytes.len());
        let va_start = sec.virtual_address as usize;
        if raw_start < raw_end && va_start < mapped.len() {
            let copy_len = (raw_end - raw_start).min(mapped.len() - va_start);
            mapped[va_start..va_start + copy_len]
                .copy_from_slice(&disk_bytes[raw_start..raw_start + copy_len]);
        }
    }

    let delta = live_base.wrapping_sub(layout.image_base);
    if delta != 0 {
        let reloc_dir = layout.data_dirs[DIR_BASERELOC];
        if reloc_dir.rva != 0 && reloc_dir.size >= 8 {
            let start = reloc_dir.rva as usize;
            let end = start
                .saturating_add(reloc_dir.size as usize)
                .min(mapped.len());
            let mut cursor = start;
            while cursor + 8 <= end {
                let page_rva = read_u32_le(&mapped, cursor).unwrap_or(0);
                let block_size = read_u32_le(&mapped, cursor + 4).unwrap_or(0) as usize;
                if block_size < 8 || cursor.saturating_add(block_size) > end {
                    break;
                }
                let entries = (block_size - 8) / 2;
                for i in 0..entries {
                    let entry = read_u16_le(&mapped, cursor + 8 + i * 2).unwrap_or(0);
                    let kind = entry >> 12;
                    let off = u32::from(entry & 0x0FFF);
                    let target = page_rva.saturating_add(off) as usize;
                    match kind {
                        10 if target + 8 <= mapped.len() => {
                            let cur = read_u64_le(&mapped, target).unwrap_or(0);
                            let patched = cur.wrapping_add(delta);
                            mapped[target..target + 8].copy_from_slice(&patched.to_le_bytes());
                        }
                        3 if target + 4 <= mapped.len() => {
                            let cur = read_u32_le(&mapped, target).unwrap_or(0);
                            let patched = cur.wrapping_add(delta as u32);
                            mapped[target..target + 4].copy_from_slice(&patched.to_le_bytes());
                        }
                        _ => {}
                    }
                }
                cursor = cursor.saturating_add(block_size);
            }
        }
    }

    mapped
}

pub fn collect_iat_byte_mask(mapped: &[u8], layout: &PeLayout) -> HashSet<u32> {
    let mut mask = HashSet::new();
    let ptr_size = if layout.is_pe64 { 8u32 } else { 4u32 };

    let iat_dir = layout.data_dirs[DIR_IAT];
    if iat_dir.rva != 0 && iat_dir.size > 0 {
        for rva in iat_dir.rva..iat_dir.rva.saturating_add(iat_dir.size.min(1024 * 1024)) {
            mask.insert(rva);
        }
    }

    let imp_dir = layout.data_dirs[DIR_IMPORT];
    if imp_dir.rva != 0 && imp_dir.size >= 20 {
        let mut off = imp_dir.rva as usize;
        let end = off.saturating_add(imp_dir.size as usize).min(mapped.len());
        while off + 20 <= end {
            let orig_ft = read_u32_le(mapped, off).unwrap_or(0);
            let name_rva = read_u32_le(mapped, off + 12).unwrap_or(0);
            let first_thunk = read_u32_le(mapped, off + 16).unwrap_or(0);
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            if first_thunk != 0 {
                let probe_rva = if orig_ft != 0 { orig_ft } else { first_thunk };
                let mut idx = 0u32;
                while idx < 8192 {
                    let p_off = probe_rva.saturating_add(idx * ptr_size) as usize;
                    if p_off + ptr_size as usize > mapped.len() {
                        break;
                    }
                    let val = if layout.is_pe64 {
                        read_u64_le(mapped, p_off).unwrap_or(0)
                    } else {
                        u64::from(read_u32_le(mapped, p_off).unwrap_or(0))
                    };
                    if val == 0 {
                        break;
                    }
                    let slot = first_thunk.saturating_add(idx * ptr_size);
                    for b in 0..ptr_size {
                        mask.insert(slot.saturating_add(b));
                    }
                    idx += 1;
                }
            }
            off += 20;
        }
    }

    let delay_dir = layout.data_dirs[DIR_DELAY_IMPORT];
    if delay_dir.rva != 0 && delay_dir.size >= 32 {
        let mut off = delay_dir.rva as usize;
        let end = off
            .saturating_add(delay_dir.size as usize)
            .min(mapped.len());
        while off + 32 <= end {
            let dll_name = read_u32_le(mapped, off + 4).unwrap_or(0);
            let iat_rva = read_u32_le(mapped, off + 12).unwrap_or(0);
            let int_rva = read_u32_le(mapped, off + 16).unwrap_or(0);
            if dll_name == 0 && iat_rva == 0 {
                break;
            }
            if iat_rva != 0 {
                let probe = if int_rva != 0 { int_rva } else { iat_rva };
                let mut idx = 0u32;
                while idx < 4096 {
                    let p_off = probe.saturating_add(idx * ptr_size) as usize;
                    if p_off + ptr_size as usize > mapped.len() {
                        break;
                    }
                    let val = if layout.is_pe64 {
                        read_u64_le(mapped, p_off).unwrap_or(0)
                    } else {
                        u64::from(read_u32_le(mapped, p_off).unwrap_or(0))
                    };
                    if val == 0 {
                        break;
                    }
                    let slot = iat_rva.saturating_add(idx * ptr_size);
                    for b in 0..ptr_size {
                        mask.insert(slot.saturating_add(b));
                    }
                    idx += 1;
                }
            }
            off += 32;
        }
    }

    if layout.is_pe64 {
        collect_dvrt_byte_mask(mapped, layout, &mut mask);
    }

    mask
}

fn collect_dvrt_byte_mask(mapped: &[u8], layout: &PeLayout, mask: &mut HashSet<u32>) {
    let lc = layout.data_dirs[DIR_LOAD_CONFIG];
    if lc.rva == 0 || lc.size < 0xE8 {
        return;
    }
    let lc_off = lc.rva as usize;
    if lc_off + 0xE8 > mapped.len() {
        return;
    }
    let struct_size = read_u32_le(mapped, lc_off).unwrap_or(0) as usize;
    if struct_size >= 0x80 && lc_off + 0x80 <= mapped.len() {
        for ptr_off in [0x70usize, 0x78usize] {
            let va = read_u64_le(mapped, lc_off + ptr_off).unwrap_or(0);
            if va >= layout.image_base {
                let rva = (va - layout.image_base) as u32;
                if (rva as usize) + 8 <= mapped.len() {
                    for b in 0..8u32 {
                        mask.insert(rva.saturating_add(b));
                    }
                }
            }
        }
    }
    if struct_size < 0xE8 {
        return;
    }
    let dvrt_off = read_u32_le(mapped, lc_off + 0xE0).unwrap_or(0);
    let dvrt_sec = read_u16_le(mapped, lc_off + 0xE4).unwrap_or(0);
    if dvrt_sec == 0 || usize::from(dvrt_sec) > layout.sections.len() {
        return;
    }
    let sec = &layout.sections[usize::from(dvrt_sec - 1)];
    let tbl_rva = sec.virtual_address.saturating_add(dvrt_off) as usize;
    if tbl_rva + 8 > mapped.len() {
        return;
    }
    let version = read_u32_le(mapped, tbl_rva).unwrap_or(0);
    let tbl_size = read_u32_le(mapped, tbl_rva + 4).unwrap_or(0) as usize;
    if (version != 1 && version != 2) || tbl_size < 16 || tbl_rva + 8 + tbl_size > mapped.len() {
        return;
    }

    let mut cur = tbl_rva + 8;
    let tbl_end = cur + tbl_size;
    while cur < tbl_end {
        let (symbol, blk_size) = if version == 1 {
            if cur + 12 > tbl_end {
                break;
            }
            let sym = read_u64_le(mapped, cur).unwrap_or(0);
            let sz = read_u32_le(mapped, cur + 8).unwrap_or(0) as usize;
            cur += 12;
            (sym, sz)
        } else {
            if cur + 24 > tbl_end {
                break;
            }
            let hdr_sz = read_u32_le(mapped, cur).unwrap_or(0) as usize;
            let sym = read_u64_le(mapped, cur + 8).unwrap_or(0);
            let sz = read_u32_le(mapped, cur + 20).unwrap_or(0) as usize;
            if hdr_sz < 24 || cur + hdr_sz > tbl_end {
                break;
            }
            cur += hdr_sz;
            (sym, sz)
        };
        if blk_size == 0 || cur + blk_size > tbl_end {
            break;
        }
        let blk_end = cur + blk_size;
        match symbol {
            3 => {
                let mut p = cur;
                while p + 8 <= blk_end {
                    let page_rva = read_u32_le(mapped, p).unwrap_or(0);
                    let sz = read_u32_le(mapped, p + 4).unwrap_or(0) as usize;
                    if sz < 8 || p + sz > blk_end {
                        break;
                    }
                    let mut e = p + 8;
                    while e + 4 <= p + sz {
                        let entry = read_u32_le(mapped, e).unwrap_or(0);
                        let off = entry & 0x0FFF;
                        let rva = page_rva.saturating_add(off);
                        for b in 0..8u32 {
                            mask.insert(rva.saturating_add(b));
                        }
                        e += 4;
                    }
                    p += sz;
                }
            }
            4 | 5 | 8 => {
                let mut p = cur;
                while p + 8 <= blk_end {
                    let page_rva = read_u32_le(mapped, p).unwrap_or(0);
                    let sz = read_u32_le(mapped, p + 4).unwrap_or(0) as usize;
                    if sz < 8 || p + sz > blk_end {
                        break;
                    }
                    let mut e = p + 8;
                    while e + 2 <= p + sz {
                        let entry = read_u16_le(mapped, e).unwrap_or(0);
                        let off = u32::from(entry & 0x0FFF);
                        let rva = page_rva.saturating_add(off);
                        for b in 0..8u32 {
                            mask.insert(rva.saturating_add(b));
                        }
                        e += 2;
                    }
                    p += sz;
                }
            }
            _ => {}
        }
        cur = blk_end;
    }
}

pub fn compute_pe_checksum(data: &[u8], checksum_field_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut idx = 0usize;
    let skip_end = checksum_field_offset.saturating_add(4);
    while idx < data.len() {
        let lo = if idx >= checksum_field_offset && idx < skip_end {
            0
        } else {
            u64::from(data[idx])
        };
        let hi =
            if idx + 1 >= data.len() || (idx + 1 >= checksum_field_offset && idx + 1 < skip_end) {
                0
            } else {
                u64::from(data[idx + 1])
            };
        let word = lo | (hi << 8);
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        idx += 2;
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    ((sum as u32) & 0xFFFF).wrapping_add(data.len() as u32)
}

pub fn align_up_u32(val: u32, align: u32) -> u32 {
    if align <= 1 {
        return val;
    }
    let rem = val % align;
    if rem == 0 {
        val
    } else {
        val.saturating_add(align - rem)
    }
}

pub fn align_up_usize(val: usize, align: usize) -> usize {
    if align <= 1 {
        return val;
    }
    let rem = val % align;
    if rem == 0 {
        val
    } else {
        val.saturating_add(align - rem)
    }
}

pub fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

pub fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_u64_le(data: &[u8], off: usize) -> Result<u64, String> {
    let slice = data
        .get(off..off + 8)
        .ok_or_else(|| format!("Unexpected EOF reading u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn write_u16_le(data: &mut [u8], off: usize, v: u16) {
    if off + 2 <= data.len() {
        data[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
}

pub fn write_u32_le(data: &mut [u8], off: usize, v: u32) {
    if off + 4 <= data.len() {
        data[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

pub fn write_u64_le(data: &mut [u8], off: usize, v: u64) {
    if off + 8 <= data.len() {
        data[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

pub fn read_cstr(data: &[u8], off: usize, max_len: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let slice = &data[off..data.len().min(off + max_len)];
    let nul = slice.iter().position(|&b| b == 0)?;
    let bytes = &slice[..nul];
    if bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        None
    }
}
