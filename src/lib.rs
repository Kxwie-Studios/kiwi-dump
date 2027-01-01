pub mod diff;
pub mod iat;
pub mod pe_format;
pub mod rebuilder;
pub mod safety;
pub mod scanner;
pub mod server;
pub mod tracer;
pub mod win_mem;
pub mod yara;

use serde::{Deserialize, Serialize};

use crate::iat::ExportIndex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub arch: String,
    pub protected: bool,
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    pub state: String,
    pub protect: String,
    pub mem_type: String,
    pub executable: bool,
    pub writable: bool,
    pub mapped_module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedModule {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u32,
    pub entry_point: u64,
    #[serde(default)]
    pub signed_hint: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessMitigations {
    pub dep_enabled: bool,
    pub aslr_bottom_up: bool,
    pub aslr_force_relocate: bool,
    pub aslr_high_entropy: bool,
    pub cfg_enabled: bool,
    pub acg_prohibit_dynamic_code: bool,
    pub cig_ms_signed_only: bool,
    pub extension_point_disable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadFinding {
    pub tid: u32,
    pub start_address: u64,
    pub current_rip: Option<u64>,
    pub owner_module: Option<String>,
    pub start_symbol: Option<String>,
    #[serde(default)]
    pub rip_symbol: Option<String>,
    #[serde(default)]
    pub hw_breakpoints: Vec<String>,
    #[serde(default)]
    pub unbacked_stack_frames: Vec<u64>,
    pub suspicious: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookDiff {
    pub module: String,
    pub section: String,
    pub rva: u32,
    pub va: u64,
    pub length: usize,
    pub disk_hex: String,
    pub live_hex: String,
    pub disk_disasm: Vec<String>,
    pub live_disasm: Vec<String>,
    pub export_hint: Option<String>,
    #[serde(default)]
    pub classification: String,
    #[serde(default)]
    pub detour_target: Option<u64>,
    #[serde(default)]
    pub detour_owner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IatHookFinding {
    pub module: String,
    pub thunk_rva: u32,
    pub expected_dll: String,
    pub expected_api: String,
    pub actual_va: u64,
    pub actual_owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub severity: String,
    pub kind: String,
    pub address: u64,
    pub size: u64,
    pub module: Option<String>,
    pub entropy: Option<f64>,
    pub summary: String,
    pub details: String,
    pub disasm_preview: Vec<String>,
    pub ioc_strings: Vec<String>,
    #[serde(default)]
    pub sample_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_regions: usize,
    pub executable_regions: usize,
    pub unbacked_exec_regions: usize,
    pub rwx_regions: usize,
    pub inline_hooks: usize,
    pub iat_hooks: usize,
    pub suspicious_threads: usize,
    #[serde(default)]
    pub hw_breakpoint_threads: usize,
    pub unlinked_modules: usize,
    pub high_severity: usize,
    pub medium_severity: usize,
    #[serde(default)]
    pub runtime_noise: usize,
    pub risk_score: u32,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub arch: String,
    #[serde(default)]
    pub runtime_tags: Vec<String>,
    pub scanned_at_unix: u64,
    pub mitigations: ProcessMitigations,
    pub summary: ScanSummary,
    pub modules: Vec<LoadedModule>,
    pub threads: Vec<ThreadFinding>,
    pub regions: Vec<MemoryRegion>,
    pub anomalies: Vec<Anomaly>,
    pub hook_diffs: Vec<HookDiff>,
    pub iat_hooks: Vec<IatHookFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeLensSummary {
    pub triage_score: u32,
    pub verdict: String,
    pub entry_point_rva: u32,
    pub sections: usize,
    pub import_dlls: usize,
    pub import_functions: usize,
    pub checksum_valid: bool,
    pub signatures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpSummary {
    pub artifact_id: Option<String>,
    pub pid: u32,
    pub base_address: u64,
    pub oep_rva: u32,
    pub raw_size: usize,
    pub rebuilt_size: usize,
    pub sha256: String,
    pub blake3: String,
    pub iat_rebuilt: bool,
    pub iat_dlls: usize,
    pub iat_thunks: usize,
    pub iat_groups: Vec<iat::ReconstructedDll>,
    pub pe_lens: Option<PeLensSummary>,
    pub notes: Vec<String>,
    pub trigger_reason: Option<String>,
    #[serde(default)]
    pub trace_events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmLine {
    pub va: String,
    pub bytes: String,
    pub text: String,
    pub target_va: Option<String>,
    pub note: Option<String>,
}

pub fn disassemble_slice(
    bytes: &[u8],
    base_va: u64,
    is_64: bool,
    max_insns: usize,
) -> Vec<DisasmLine> {
    disassemble_slice_with_symbols(bytes, base_va, is_64, max_insns, None)
}

pub fn disassemble_slice_with_symbols(
    bytes: &[u8],
    base_va: u64,
    is_64: bool,
    max_insns: usize,
    exports: Option<&ExportIndex>,
) -> Vec<DisasmLine> {
    pe_lens::disasm::disassemble_entry(bytes, 0, base_va, is_64, max_insns)
        .into_iter()
        .map(|insn| {
            let target_u64 = extract_target_va(&insn.mnemonic, &insn.operands);
            let target_va = target_u64.map(|v| format!("0x{v:016x}"));
            let sym_note = target_u64.and_then(|va| {
                exports.and_then(|idx| {
                    if let Some(exp) = idx.resolve(va) {
                        Some(format!("{}!{}", exp.dll_name, exp.display_api()))
                    } else {
                        idx.module_for_va(va)
                            .map(|m| format!("{}+0x{:x}", m.name, va.saturating_sub(m.base)))
                    }
                })
            });
            let note = match (sym_note, insn.note) {
                (Some(s), Some(n)) => Some(format!("{s} | {n}")),
                (Some(s), None) => Some(s),
                (None, n) => n,
            };
            let text = if insn.operands.is_empty() {
                insn.mnemonic
            } else {
                format!("{} {}", insn.mnemonic, insn.operands)
            };
            DisasmLine {
                va: format!("0x{:016x}", insn.va),
                bytes: insn.bytes_hex,
                text,
                target_va,
                note,
            }
        })
        .collect()
}

fn extract_target_va(mnemonic: &str, operands: &str) -> Option<u64> {
    let m = mnemonic.trim().to_ascii_lowercase();
    let is_branch = m == "call" || m.starts_with('j') || m.starts_with("loop");
    if !is_branch {
        return None;
    }
    let idx = operands.find("0x")?;
    let hex_part: String = operands[idx + 2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_part.len() < 4 {
        return None;
    }
    u64::from_str_radix(&hex_part, 16).ok()
}

pub fn disassemble_compact(
    bytes: &[u8],
    base_va: u64,
    is_64: bool,
    max_insns: usize,
) -> Vec<String> {
    disassemble_slice(bytes, base_va, is_64, max_insns)
        .into_iter()
        .map(|l| match l.note {
            Some(n) => format!("{}  ({})", l.text, n),
            None => l.text,
        })
        .collect()
}

pub fn extract_region_strings(data: &[u8], max_items: usize) -> Vec<String> {
    let mut out = Vec::new();
    let capped = &data[..data.len().min(32 * 1024)];
    let mut run = Vec::new();

    for &b in capped {
        if (0x20..=0x7E).contains(&b) {
            run.push(b);
        } else {
            if run.len() >= 6 {
                let s = String::from_utf8_lossy(&run).into_owned();
                if is_interesting_string(&s) && !out.contains(&s) {
                    out.push(s);
                    if out.len() >= max_items {
                        return out;
                    }
                }
            }
            run.clear();
        }
    }
    if run.len() >= 6 && out.len() < max_items {
        let s = String::from_utf8_lossy(&run).into_owned();
        if is_interesting_string(&s) && !out.contains(&s) {
            out.push(s);
        }
    }

    let mut wide_run = Vec::new();
    let mut i = 0usize;
    while i + 1 < capped.len() && out.len() < max_items {
        let lo = capped[i];
        let hi = capped[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            wide_run.push(lo);
            i += 2;
        } else {
            if wide_run.len() >= 6 {
                let s = String::from_utf8_lossy(&wide_run).into_owned();
                if is_interesting_string(&s) && !out.contains(&s) {
                    out.push(s);
                }
            }
            wide_run.clear();
            i += 2;
        }
    }
    if wide_run.len() >= 6 && out.len() < max_items {
        let s = String::from_utf8_lossy(&wide_run).into_owned();
        if is_interesting_string(&s) && !out.contains(&s) {
            out.push(s);
        }
    }

    out
}

fn is_interesting_string(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains(".dll")
        || lower.contains(".exe")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("kernel32")
        || lower.contains("ntdll")
        || lower.contains("virtual")
        || lower.contains("loadlibrary")
        || lower.contains("getprocaddress")
        || lower.contains("cmd.exe")
        || lower.contains("powershell")
        || lower.contains("\\\\.\\")
        || lower.contains("\\\\pipe\\\\")
}

pub fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}
