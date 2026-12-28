pub mod iat;
pub mod pe_format;
pub mod rebuilder;
pub mod safety;
pub mod scanner;
pub mod server;
pub mod tracer;
pub mod win_mem;

use serde::{Deserialize, Serialize};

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
    pub export_hint: Option<String>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_regions: usize,
    pub executable_regions: usize,
    pub unbacked_exec_regions: usize,
    pub rwx_regions: usize,
    pub inline_hooks: usize,
    pub iat_hooks: usize,
    pub high_severity: usize,
    pub medium_severity: usize,
    pub risk_score: u32,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub arch: String,
    pub scanned_at_unix: u64,
    pub summary: ScanSummary,
    pub modules: Vec<LoadedModule>,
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
