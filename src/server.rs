use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::diff::diff_scan_reports;
use crate::iat::ExportIndex;
use crate::rebuilder::RebuildOptions;
use crate::safety::check_trace_path_allowed;
use crate::scanner::{build_live_export_index, dump_process_image, scan_process};
use crate::tracer::{trace_and_unpack, TraceMode, TraceOptions};
use crate::win_mem::{list_processes, LiveProcess, ProcessMemoryReader};
use crate::yara::generate_yara_rule;
use crate::{disassemble_slice_with_symbols, format_hex_bytes, DumpSummary, ScanReport};

const UI_TEMPLATE: &str = include_str!("ui_template.html");
const MAX_HEADER_LINES: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 16;
const MAX_CACHED_ARTIFACTS: usize = 8;

#[derive(Default)]
struct ServerCache {
    artifacts: HashMap<String, (String, Vec<u8>)>,
    artifact_order: VecDeque<String>,
    last_scan: Option<ScanReport>,
    baseline_scan: Option<ScanReport>,
    symbol_cache: Option<(u32, ExportIndex)>,
}

impl ServerCache {
    fn store_artifact(&mut self, id: String, filename: String, bytes: Vec<u8>) {
        self.artifacts.insert(id.clone(), (filename, bytes));
        self.artifact_order.push_back(id);
        while self.artifact_order.len() > MAX_CACHED_ARTIFACTS {
            if let Some(old_id) = self.artifact_order.pop_front() {
                self.artifacts.remove(&old_id);
            }
        }
    }
}

pub fn generate_csrf_token() -> String {
    let mut h1 = RandomState::new().build_hasher();
    let mut h2 = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h1.write_u128(nanos);
    h1.write_u32(std::process::id());
    h2.write_u128(nanos.rotate_left(37));
    h2.write_u32(std::process::id().wrapping_mul(0x9e37_79b9));
    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

pub fn render_ui_html(csrf: &str, initial_report: Option<&ScanReport>, offline: bool) -> String {
    let init_json = initial_report
        .and_then(|r| serde_json::to_string(r).ok())
        .unwrap_or_else(|| "null".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    UI_TEMPLATE
        .replace("__KIWI_CSRF__", csrf)
        .replace("__KIWI_OFFLINE__", if offline { "true" } else { "false" })
        .replace("__KIWI_INITIAL_REPORT__", &init_json)
}

pub fn render_offline_html(report: &ScanReport) -> String {
    render_ui_html("", Some(report), true)
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    pub csrf: String,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl ServerHandle {
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

pub fn start_background_server(
    port: u16,
    initial_report: Option<ScanReport>,
) -> std::io::Result<ServerHandle> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let csrf = generate_csrf_token();
    let csrf_arc = Arc::new(csrf.clone());
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let next_artifact_id = Arc::new(AtomicU64::new(1));
    let cache = Arc::new(Mutex::new(ServerCache {
        last_scan: initial_report,
        ..ServerCache::default()
    }));

    let join = thread::spawn(move || {
        while !shutdown_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shutdown_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    if active_conns.load(Ordering::SeqCst) >= MAX_CONCURRENT_CONNS {
                        let mut s = stream;
                        let _ = s.set_nonblocking(false);
                        write_json_error(&mut s, 503, "Too many concurrent requests");
                        continue;
                    }
                    active_conns.fetch_add(1, Ordering::SeqCst);
                    let csrf_c = Arc::clone(&csrf_arc);
                    let cache_c = Arc::clone(&cache);
                    let shut_c = Arc::clone(&shutdown_clone);
                    let active_c = Arc::clone(&active_conns);
                    let seq_c = Arc::clone(&next_artifact_id);
                    thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        handle_connection(stream, &csrf_c, &cache_c, &shut_c, &seq_c);
                        active_c.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ServerHandle {
        addr,
        csrf,
        shutdown,
        join: Some(join),
    })
}

pub fn serve_ui(
    initial_pid: Option<u32>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    let initial_report = initial_pid.and_then(|pid| scan_process(pid).ok());
    let handle = start_background_server(port, initial_report)?;
    let url = format!("http://127.0.0.1:{}", handle.addr.port());
    println!("kiwi-dump workstation listening at {url}");
    if open_browser {
        launch_ui_window(&url, app_window);
    }
    while !handle.shutdown.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(120));
    }
    handle.stop();
    Ok(())
}

fn launch_ui_window(url: &str, app_window: bool) {
    #[cfg(windows)]
    {
        if app_window {
            let candidates = [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ];
            for bin in candidates {
                if std::path::Path::new(bin).exists()
                    && Command::new(bin)
                        .arg(format!("--app={url}"))
                        .arg("--window-size=1420,900")
                        .spawn()
                        .is_ok()
                {
                    return;
                }
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = (url, app_window);
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let without_port = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.split(':').next().unwrap_or("")
    };
    matches!(without_port, "127.0.0.1" | "localhost" | "::1")
}

fn sanitize_download_name(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if clean.is_empty() {
        "artifact.bin".to_string()
    } else {
        clean
    }
}

fn error_status_code(err: &str) -> u16 {
    let lower = err.to_ascii_lowercase();
    if lower.contains("refused") || lower.contains("access is denied") {
        403
    } else if lower.contains("not found") || lower.contains("invalid parameter") {
        404
    } else {
        400
    }
}

fn handle_connection(
    mut stream: TcpStream,
    csrf: &str,
    cache: &Arc<Mutex<ServerCache>>,
    shutdown: &Arc<AtomicBool>,
    next_artifact_id: &Arc<AtomicU64>,
) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 || req_line.len() > MAX_HEADER_LINE_BYTES {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers: HashMap<String, String> = HashMap::new();
    for _ in 0..MAX_HEADER_LINES {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.len() > MAX_HEADER_LINE_BYTES {
            write_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "text/plain",
                b"Header too large",
            );
            return;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let Some(host) = headers.get("host") else {
        write_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"Missing Host",
        );
        return;
    };
    if !is_loopback_host(host) {
        write_response(
            &mut stream,
            403,
            "Forbidden",
            "text/plain",
            b"Forbidden non-loopback Host header",
        );
        return;
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        write_json_error(&mut stream, 413, "Request body too large");
        return;
    }
    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        write_json_error(&mut stream, 400, "Truncated request body");
        return;
    }

    let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let params = parse_query(query_str);
    let header_token = headers
        .get("x-kiwi-dump-token")
        .map(String::as_str)
        .unwrap_or("");

    if method == "POST" && header_token != csrf {
        write_response(
            &mut stream,
            403,
            "Forbidden",
            "application/json",
            br#"{"error":"Invalid or missing X-Kiwi-Dump-Token"}"#,
        );
        return;
    }

    match (method, path) {
        ("GET", "/") => {
            let initial = cache.lock().ok().and_then(|c| c.last_scan.clone());
            let html = render_ui_html(csrf, initial.as_ref(), false);
            write_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/api/processes") => match list_processes() {
            Ok(list) => {
                let body = serde_json::to_vec(&list).unwrap_or_else(|_| b"[]".to_vec());
                write_response(&mut stream, 200, "OK", "application/json", &body);
            }
            Err(err) => write_json_error(&mut stream, 500, &err),
        },
        ("POST", "/api/scan") => {
            let Some(pid) = params.get("pid").and_then(|v| v.parse::<u32>().ok()) else {
                write_json_error(&mut stream, 400, "Missing or invalid pid parameter");
                return;
            };
            match scan_process(pid) {
                Ok(report) => {
                    if let Ok(mut c) = cache.lock() {
                        c.last_scan = Some(report.clone());
                        if c.symbol_cache.as_ref().map(|(p, _)| *p) != Some(pid) {
                            c.symbol_cache = None;
                        }
                    }
                    let body = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("POST", "/api/baseline") => {
            let pinned = if let Ok(mut c) = cache.lock() {
                if let Some(scan) = c.last_scan.clone() {
                    let info = (scan.pid, scan.process_name.clone(), scan.scanned_at_unix);
                    c.baseline_scan = Some(scan);
                    Some(info)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((pid, name, ts)) = pinned {
                let body =
                    serde_json::json!({ "pid": pid, "process_name": name, "scanned_at_unix": ts })
                        .to_string();
                write_response(&mut stream, 200, "OK", "application/json", body.as_bytes());
            } else {
                write_json_error(&mut stream, 400, "No scanned process to pin as baseline");
            }
        }
        ("POST", "/api/diff") => {
            let baseline = cache.lock().ok().and_then(|c| c.baseline_scan.clone());
            let Some(base_rep) = baseline else {
                write_json_error(
                    &mut stream,
                    400,
                    "No pinned baseline; click Pin Baseline first",
                );
                return;
            };
            let pid = params
                .get("pid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(base_rep.pid);
            match scan_process(pid) {
                Ok(cur_rep) => {
                    let diff = diff_scan_reports(&base_rep, &cur_rep);
                    if let Ok(mut c) = cache.lock() {
                        c.last_scan = Some(cur_rep);
                    }
                    let body = serde_json::to_vec(&diff).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("POST", "/api/dump") => {
            let Some(pid) = params.get("pid").and_then(|v| v.parse::<u32>().ok()) else {
                write_json_error(&mut stream, 400, "Missing or invalid pid parameter");
                return;
            };
            let base = params.get("base").and_then(|v| parse_hex_u64(v));
            let oep = params
                .get("oep")
                .and_then(|v| parse_hex_u64(v))
                .and_then(|v| u32::try_from(v).ok());
            let rebuild_iat = params
                .get("rebuild_iat")
                .map(|v| v != "0" && v != "false")
                .unwrap_or(true);
            let compact = params
                .get("compact")
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false);

            let opts = RebuildOptions {
                oep_rva: oep,
                compact,
                ..RebuildOptions::default()
            };

            match dump_process_image(pid, base, rebuild_iat, &opts) {
                Ok((rebuilt, iat, used_base)) => {
                    let filename =
                        sanitize_download_name(&format!("pid_{pid}_0x{used_base:x}_rebuilt.exe"));
                    let art_id = format!("art_{}", next_artifact_id.fetch_add(1, Ordering::SeqCst));
                    let raw_size = rebuilt.raw_input_size;
                    let rebuilt_size = rebuilt.pe_bytes.len();
                    if let Ok(mut c) = cache.lock() {
                        c.store_artifact(art_id.clone(), filename, rebuilt.pe_bytes);
                    }
                    let summary = DumpSummary {
                        artifact_id: Some(art_id),
                        pid,
                        base_address: used_base,
                        oep_rva: rebuilt.effective_oep_rva,
                        raw_size,
                        rebuilt_size,
                        sha256: rebuilt.sha256,
                        blake3: rebuilt.blake3,
                        iat_rebuilt: rebuilt.iat_rebuilt,
                        iat_dlls: rebuilt.iat_dlls,
                        iat_thunks: rebuilt.iat_thunks,
                        iat_groups: iat.groups,
                        pe_lens: rebuilt.pe_lens,
                        notes: rebuilt.notes,
                        trigger_reason: None,
                        trace_events: Vec::new(),
                    };
                    let body = serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("POST", "/api/trace") => {
            #[derive(serde::Deserialize)]
            struct TraceReq {
                path: String,
                args: Option<String>,
                mode: Option<String>,
                oep: Option<String>,
                compact: Option<bool>,
                rebuild_iat: Option<bool>,
                timeout_ms: Option<u64>,
            }
            let Ok(req) = serde_json::from_slice::<TraceReq>(&body_buf) else {
                write_json_error(&mut stream, 400, "Invalid JSON trace payload");
                return;
            };
            let sample_path = PathBuf::from(req.path.trim());
            if let Err(err) = check_trace_path_allowed(&sample_path) {
                write_json_error(&mut stream, 403, &err);
                return;
            }
            let mode = if let Some(ref oep_s) = req.oep {
                if let Some(v) = parse_hex_u64(oep_s).and_then(|v| u32::try_from(v).ok()) {
                    TraceMode::ExplicitOep(v)
                } else {
                    TraceMode::AutoOep
                }
            } else if req.mode.as_deref() == Some("ep") {
                TraceMode::EntryPoint
            } else {
                TraceMode::AutoOep
            };

            let opts = TraceOptions {
                mode,
                rebuild_iat: req.rebuild_iat.unwrap_or(true),
                timeout_ms: req.timeout_ms.unwrap_or(8000).clamp(1000, 60_000),
                args: req.args.filter(|s| !s.trim().is_empty()),
                use_hwbp: false,
                rebuild: RebuildOptions {
                    compact: req.compact.unwrap_or(false),
                    ..RebuildOptions::default()
                },
            };

            match trace_and_unpack(&sample_path, &opts) {
                Ok(out) => {
                    let stem = sample_path
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "sample".to_string());
                    let filename = sanitize_download_name(&format!("{stem}_unpacked.exe"));
                    let art_id = format!("art_{}", next_artifact_id.fetch_add(1, Ordering::SeqCst));
                    let raw_size = out.rebuilt.raw_input_size;
                    let rebuilt_size = out.rebuilt.pe_bytes.len();
                    if let Ok(mut c) = cache.lock() {
                        c.store_artifact(art_id.clone(), filename, out.rebuilt.pe_bytes);
                    }
                    let summary = DumpSummary {
                        artifact_id: Some(art_id),
                        pid: out.child_pid,
                        base_address: out.image_base,
                        oep_rva: out.captured_oep_rva,
                        raw_size,
                        rebuilt_size,
                        sha256: out.rebuilt.sha256,
                        blake3: out.rebuilt.blake3,
                        iat_rebuilt: out.rebuilt.iat_rebuilt,
                        iat_dlls: out.rebuilt.iat_dlls,
                        iat_thunks: out.rebuilt.iat_thunks,
                        iat_groups: out.discovered_iat.groups,
                        pe_lens: out.rebuilt.pe_lens,
                        notes: out.rebuilt.notes,
                        trigger_reason: Some(out.trigger_reason),
                        trace_events: out.trace_events,
                    };
                    let body = serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("GET", "/api/dump/download") => {
            if header_token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Dump-Token");
                return;
            }
            let cached = cache.lock().ok().and_then(|c| {
                if let Some(id) = params.get("id") {
                    c.artifacts.get(id).cloned()
                } else {
                    c.artifact_order
                        .back()
                        .and_then(|id| c.artifacts.get(id).cloned())
                }
            });
            if let Some((filename, bytes)) = cached {
                let safe_name = sanitize_download_name(&filename);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{safe_name}\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&bytes);
                let _ = stream.flush();
            } else {
                write_json_error(
                    &mut stream,
                    404,
                    "No dumped image available for that artifact id",
                );
            }
        }
        ("GET", "/api/report/yara") => {
            if header_token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Dump-Token");
                return;
            }
            let scan = cache.lock().ok().and_then(|c| c.last_scan.clone());
            if let Some(rep) = scan {
                let rule = generate_yara_rule(&rep);
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/plain; charset=utf-8",
                    rule.as_bytes(),
                );
            } else {
                write_json_error(&mut stream, 404, "No scan report available yet");
            }
        }
        ("GET", "/api/report/html") => {
            if header_token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Dump-Token");
                return;
            }
            let scan = cache.lock().ok().and_then(|c| c.last_scan.clone());
            if let Some(rep) = scan {
                let html = render_offline_html(&rep);
                write_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    html.as_bytes(),
                );
            } else {
                write_json_error(&mut stream, 404, "No scan report available yet");
            }
        }
        ("GET", "/api/report/json") => {
            if header_token != csrf {
                write_json_error(&mut stream, 403, "Invalid or missing X-Kiwi-Dump-Token");
                return;
            }
            let scan = cache.lock().ok().and_then(|c| c.last_scan.clone());
            if let Some(rep) = scan {
                let body = serde_json::to_vec_pretty(&rep).unwrap_or_else(|_| b"{}".to_vec());
                write_response(&mut stream, 200, "OK", "application/json", &body);
            } else {
                write_json_error(&mut stream, 404, "No scan report available yet");
            }
        }
        ("GET", "/api/mem") => {
            let Some(pid) = params.get("pid").and_then(|v| v.parse::<u32>().ok()) else {
                write_json_error(&mut stream, 400, "Missing pid");
                return;
            };
            let Some(addr) = params.get("addr").and_then(|v| parse_hex_u64(v)) else {
                write_json_error(&mut stream, 400, "Missing or invalid hex addr");
                return;
            };
            let len = params
                .get("len")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(512)
                .clamp(16, 4096);

            match LiveProcess::open_for_read(pid) {
                Ok(proc) => {
                    let is_64 = proc.is_64();
                    let bytes = proc.read_bytes(addr, len);
                    let exports = get_or_build_symbols(cache, pid, &proc);
                    let disasm = disassemble_slice_with_symbols(
                        &bytes[..bytes.len().min(256)],
                        addr,
                        is_64,
                        48,
                        Some(&exports),
                    );
                    let resp = serde_json::json!({
                        "pid": pid,
                        "addr": format!("0x{addr:016x}"),
                        "arch": proc.arch(),
                        "len": bytes.len(),
                        "bytes": bytes,
                        "disasm": disasm,
                    });
                    let body = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("GET", "/api/mem/search") => {
            let Some(pid) = params.get("pid").and_then(|v| v.parse::<u32>().ok()) else {
                write_json_error(&mut stream, 400, "Missing pid");
                return;
            };
            let Some(addr) = params.get("addr").and_then(|v| parse_hex_u64(v)) else {
                write_json_error(&mut stream, 400, "Missing or invalid hex addr");
                return;
            };
            let len = params
                .get("len")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(65536)
                .clamp(16, 2 * 1024 * 1024);
            let mode = params.get("mode").map(String::as_str).unwrap_or("ascii");
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let Some(needle) = build_search_needle(q, mode) else {
                write_json_error(&mut stream, 400, "Invalid or empty search pattern");
                return;
            };

            match LiveProcess::open_for_read(pid) {
                Ok(proc) => {
                    let bytes = proc.read_bytes(addr, len);
                    let mut hits = Vec::new();
                    if needle.len() <= bytes.len() {
                        for (idx, w) in bytes.windows(needle.len()).enumerate() {
                            if w == needle.as_slice() {
                                let preview_end = (idx + 16).min(bytes.len());
                                hits.push(serde_json::json!({
                                    "va": format!("0x{:016x}", addr.saturating_add(idx as u64)),
                                    "offset": format!("0x{idx:x}"),
                                    "preview": format_hex_bytes(&bytes[idx..preview_end]),
                                }));
                                if hits.len() >= 64 {
                                    break;
                                }
                            }
                        }
                    }
                    let resp = serde_json::json!({
                        "pid": pid,
                        "base": format!("0x{addr:016x}"),
                        "scanned": bytes.len(),
                        "hits": hits,
                    });
                    let body = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(&mut stream, 200, "OK", "application/json", &body);
                }
                Err(err) => write_json_error(&mut stream, error_status_code(&err), &err),
            }
        }
        ("POST", "/api/shutdown") => {
            shutdown.store(true, Ordering::SeqCst);
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                br#"{"ok":true}"#,
            );
        }
        _ => write_response(&mut stream, 404, "Not Found", "text/plain", b"Not found"),
    }
}

fn get_or_build_symbols(
    cache: &Arc<Mutex<ServerCache>>,
    pid: u32,
    proc: &LiveProcess,
) -> ExportIndex {
    if let Ok(c) = cache.lock() {
        if let Some((cached_pid, ref idx)) = c.symbol_cache {
            if cached_pid == pid {
                return idx.clone();
            }
        }
    }
    let modules = proc.list_modules();
    let idx = build_live_export_index(proc, &modules, 0);
    if let Ok(mut c) = cache.lock() {
        c.symbol_cache = Some((pid, idx.clone()));
    }
    idx
}

fn build_search_needle(q: &str, mode: &str) -> Option<Vec<u8>> {
    let trimmed = q.trim();
    if trimmed.is_empty() {
        return None;
    }
    match mode {
        "hex" => {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.is_empty() || compact.len() % 2 != 0 {
                return None;
            }
            let mut out = Vec::with_capacity(compact.len() / 2);
            for i in (0..compact.len()).step_by(2) {
                let b = u8::from_str_radix(&compact[i..i + 2], 16).ok()?;
                out.push(b);
            }
            Some(out)
        }
        "utf16" => {
            let mut out = Vec::with_capacity(trimmed.len() * 2);
            for u in trimmed.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            Some(out)
        }
        _ => Some(trimmed.as_bytes().to_vec()),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let clean = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(clean, 16).ok()
}

fn write_json_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let body = serde_json::json!({ "error": msg }).to_string();
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write_response(stream, status, reason, "application/json", body.as_bytes());
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}
