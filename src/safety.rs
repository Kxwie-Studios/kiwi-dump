use std::path::Path;

const BLOCKED_PROCESS_NAMES: &[&str] = &[
    "lsass.exe",
    "lsaiso.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "system",
    "registry",
    "memory compression",
    "secure system",
    "fontdrvhost.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "sgrmbroker.exe",
];

pub fn check_process_allowed(pid: u32, process_name: &str) -> Result<(), String> {
    if pid <= 4 {
        return Err(format!(
            "Refused PID {pid}: Windows System/Idle kernel pseudo-process is out of scope."
        ));
    }
    let normalized = process_name.trim().to_ascii_lowercase();
    let basename = normalized
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(normalized.as_str());

    if BLOCKED_PROCESS_NAMES.contains(&basename) {
        return Err(format!(
            "Refused target '{process_name}' (PID {pid}): protected Windows credential or OS subsystem process."
        ));
    }
    Ok(())
}

pub fn check_trace_path_allowed(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Trace path is empty.".to_string());
    }
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err("Refused UNC/network trace path; supply a local executable path.".to_string());
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        check_process_allowed(1000, name)?;
    }
    Ok(())
}

pub fn is_protected_process(pid: u32, process_name: &str) -> Option<String> {
    check_process_allowed(pid, process_name).err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_credential_and_system_processes() {
        assert!(check_process_allowed(4, "System").is_err());
        assert!(check_process_allowed(712, "lsass.exe").is_err());
        assert!(check_process_allowed(712, "C:\\Windows\\System32\\LSASS.EXE").is_err());
        assert!(check_process_allowed(500, "csrss.exe").is_err());
        assert!(check_process_allowed(600, "LsaIso.exe").is_err());
        assert!(check_process_allowed(900, "MpDefenderCoreService.exe").is_err());
        assert!(check_trace_path_allowed(Path::new(r"\\server\share\sample.exe")).is_err());
        assert!(check_trace_path_allowed(Path::new(r"C:\Windows\System32\lsass.exe")).is_err());
    }

    #[test]
    fn allows_user_analysis_targets() {
        assert!(check_process_allowed(4242, "sample_packed.exe").is_ok());
        assert!(check_process_allowed(1337, "unpack_target.exe").is_ok());
        assert!(check_trace_path_allowed(Path::new(r"C:\temp\sample_packed.exe")).is_ok());
    }
}
