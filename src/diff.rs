use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{HookDiff, IatHookFinding, LoadedModule, MemoryRegion, ScanReport, ThreadFinding};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectChange {
    pub base: u64,
    pub size: u64,
    pub old_protect: String,
    pub new_protect: String,
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub pid: u32,
    pub process_name: String,
    pub baseline_unix: u64,
    pub current_unix: u64,
    pub baseline_score: u32,
    pub current_score: u32,
    pub new_exec_regions: Vec<MemoryRegion>,
    pub removed_exec_regions: Vec<MemoryRegion>,
    pub protect_escalations: Vec<ProtectChange>,
    pub new_modules: Vec<LoadedModule>,
    pub removed_modules: Vec<LoadedModule>,
    pub new_hooks: Vec<HookDiff>,
    pub new_iat_hooks: Vec<IatHookFinding>,
    pub new_suspicious_threads: Vec<ThreadFinding>,
}

pub fn diff_scan_reports(baseline: &ScanReport, current: &ScanReport) -> SnapshotDiff {
    let base_regs: HashMap<u64, &MemoryRegion> =
        baseline.regions.iter().map(|r| (r.base, r)).collect();
    let cur_regs: HashMap<u64, &MemoryRegion> =
        current.regions.iter().map(|r| (r.base, r)).collect();

    let mut new_exec_regions = Vec::new();
    let mut protect_escalations = Vec::new();
    for r in &current.regions {
        match base_regs.get(&r.base) {
            None if r.executable => new_exec_regions.push(r.clone()),
            Some(old) => {
                let escalated = (!old.executable && r.executable)
                    || (!(old.executable && old.writable) && r.executable && r.writable);
                if escalated {
                    protect_escalations.push(ProtectChange {
                        base: r.base,
                        size: r.size,
                        old_protect: old.protect.clone(),
                        new_protect: r.protect.clone(),
                        owner: r.mapped_module.clone(),
                    });
                }
            }
            _ => {}
        }
    }

    let removed_exec_regions: Vec<MemoryRegion> = baseline
        .regions
        .iter()
        .filter(|r| r.executable && !cur_regs.contains_key(&r.base))
        .cloned()
        .collect();

    let base_mods: HashSet<u64> = baseline.modules.iter().map(|m| m.base).collect();
    let cur_mods: HashSet<u64> = current.modules.iter().map(|m| m.base).collect();
    let new_modules: Vec<LoadedModule> = current
        .modules
        .iter()
        .filter(|m| !base_mods.contains(&m.base))
        .cloned()
        .collect();
    let removed_modules: Vec<LoadedModule> = baseline
        .modules
        .iter()
        .filter(|m| !cur_mods.contains(&m.base))
        .cloned()
        .collect();

    let base_hooks: HashSet<(u64, String)> = baseline
        .hook_diffs
        .iter()
        .filter(|h| h.classification != "RUNTIME_SELF_PATCH")
        .map(|h| (h.va, h.live_hex.clone()))
        .collect();
    let new_hooks: Vec<HookDiff> = current
        .hook_diffs
        .iter()
        .filter(|h| {
            h.classification != "RUNTIME_SELF_PATCH"
                && !base_hooks.contains(&(h.va, h.live_hex.clone()))
        })
        .cloned()
        .collect();

    let base_iat: HashSet<(u32, u64)> = baseline
        .iat_hooks
        .iter()
        .map(|h| (h.thunk_rva, h.actual_va))
        .collect();
    let new_iat_hooks: Vec<IatHookFinding> = current
        .iat_hooks
        .iter()
        .filter(|h| !base_iat.contains(&(h.thunk_rva, h.actual_va)))
        .cloned()
        .collect();

    let base_tids: HashSet<u32> = baseline
        .threads
        .iter()
        .filter(|t| t.suspicious)
        .map(|t| t.tid)
        .collect();
    let new_suspicious_threads: Vec<ThreadFinding> = current
        .threads
        .iter()
        .filter(|t| t.suspicious && !base_tids.contains(&t.tid))
        .cloned()
        .collect();

    SnapshotDiff {
        pid: current.pid,
        process_name: current.process_name.clone(),
        baseline_unix: baseline.scanned_at_unix,
        current_unix: current.scanned_at_unix,
        baseline_score: baseline.summary.risk_score,
        current_score: current.summary.risk_score,
        new_exec_regions,
        removed_exec_regions,
        protect_escalations,
        new_modules,
        removed_modules,
        new_hooks,
        new_iat_hooks,
        new_suspicious_threads,
    }
}
