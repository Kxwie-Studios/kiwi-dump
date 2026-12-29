use crate::ScanReport;

fn sanitize_rule_ident(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "target".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("p_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn parse_hex_tokens(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .filter_map(|t| u8::from_str_radix(t, 16).ok())
        .collect()
}

pub fn wildcard_relocatable_x64(bytes: &[u8]) -> String {
    let mut tokens: Vec<String> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if (b0 == 0xE8 || b0 == 0xE9) && i + 5 <= bytes.len() {
            tokens.push(format!("{b0:02X}"));
            tokens.extend(["??", "??", "??", "??"].into_iter().map(String::from));
            i += 5;
            continue;
        }
        if b0 == 0xFF && i + 6 <= bytes.len() && (bytes[i + 1] == 0x15 || bytes[i + 1] == 0x25) {
            tokens.push(format!("{b0:02X}"));
            tokens.push(format!("{:02X}", bytes[i + 1]));
            tokens.extend(["??", "??", "??", "??"].into_iter().map(String::from));
            i += 6;
            continue;
        }
        if (b0 == 0x48 || b0 == 0x4C)
            && i + 7 <= bytes.len()
            && (bytes[i + 1] == 0x8B || bytes[i + 1] == 0x8D)
            && (bytes[i + 2] & 0xC7) == 0x05
        {
            tokens.push(format!("{b0:02X}"));
            tokens.push(format!("{:02X}", bytes[i + 1]));
            tokens.push(format!("{:02X}", bytes[i + 2]));
            tokens.extend(["??", "??", "??", "??"].into_iter().map(String::from));
            i += 7;
            continue;
        }
        tokens.push(format!("{b0:02X}"));
        i += 1;
    }
    tokens.join(" ")
}

fn escape_yara_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn generate_yara_rule(report: &ScanReport) -> String {
    let ident = sanitize_rule_ident(&report.process_name);
    let mut out = String::new();
    out.push_str(&format!("rule kiwi_dump_{ident}_pid_{} {{\n", report.pid));
    out.push_str("    meta:\n");
    out.push_str("        generator = \"kiwi-dump v1.2.0\"\n");
    out.push_str(&format!(
        "        process = \"{}\"\n",
        escape_yara_str(&report.process_name)
    ));
    out.push_str(&format!("        pid = {}\n", report.pid));
    out.push_str(&format!(
        "        verdict = \"{} ({}/100)\"\n",
        report.summary.verdict, report.summary.risk_score
    ));
    out.push_str(&format!(
        "        scanned_at_unix = {}\n",
        report.scanned_at_unix
    ));
    out.push_str("    strings:\n");

    let mut hex_vars = Vec::new();
    let mut str_vars = Vec::new();
    let mut seen_patterns: Vec<String> = Vec::new();

    for diff in report
        .hook_diffs
        .iter()
        .filter(|d| d.classification != "RUNTIME_SELF_PATCH")
        .take(6)
    {
        let raw = parse_hex_tokens(&diff.live_hex);
        if raw.len() >= 5 {
            let pat = wildcard_relocatable_x64(&raw);
            if !seen_patterns.contains(&pat) {
                let var = format!("$hook_{}", hex_vars.len());
                out.push_str(&format!("        {var} = {{ {pat} }}\n"));
                hex_vars.push(var);
                seen_patterns.push(pat);
            }
        }
    }

    for anom in report
        .anomalies
        .iter()
        .filter(|a| a.severity != "INFO")
        .take(8)
    {
        if let Some(ref hx) = anom.sample_hex {
            let raw = parse_hex_tokens(hx);
            if raw.len() >= 8 && raw.iter().any(|&b| b != 0 && b != 0x90) {
                let pat = wildcard_relocatable_x64(&raw[..raw.len().min(24)]);
                if !seen_patterns.contains(&pat) && hex_vars.len() < 10 {
                    let var = format!("$code_{}", hex_vars.len());
                    out.push_str(&format!("        {var} = {{ {pat} }}\n"));
                    hex_vars.push(var);
                    seen_patterns.push(pat);
                }
            }
        }
        for ioc in &anom.ioc_strings {
            if str_vars.len() < 10 && !seen_patterns.contains(ioc) {
                let var = format!("$ioc_{}", str_vars.len());
                out.push_str(&format!(
                    "        {var} = \"{}\" ascii wide nocase\n",
                    escape_yara_str(ioc)
                ));
                str_vars.push(var);
                seen_patterns.push(ioc.clone());
            }
        }
    }

    if hex_vars.is_empty() && str_vars.is_empty() {
        out.push_str("        $mz = { 4D 5A }\n");
        out.push_str("    condition:\n");
        out.push_str("        $mz at 0\n");
    } else {
        out.push_str("    condition:\n");
        match (hex_vars.is_empty(), str_vars.is_empty()) {
            (false, false) => {
                out.push_str("        any of ($hook_*, $code_*) or any of ($ioc_*)\n")
            }
            (false, true) => out.push_str("        any of ($hook_*, $code_*)\n"),
            (true, false) => out.push_str("        any of ($ioc_*)\n"),
            (true, true) => out.push_str("        false\n"),
        }
    }

    out.push_str("}\n");
    out
}
