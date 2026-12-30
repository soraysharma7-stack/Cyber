use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    path::{Component, Path, PathBuf, Prefix},
    process::Command,
    process::Stdio,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::{Manager, State};

struct AppDatabase(Mutex<Connection>);

#[derive(Serialize)]
struct ToolAvailability {
    id: String,
    installed: bool,
}

fn ensure_local_path(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        match path.components().next() {
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) =>
            {
                Ok(())
            }
            _ => Err(
                "Network-share and device paths are not supported; choose a local drive path."
                    .to_string(),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

#[derive(Serialize)]
struct FailedLoginSummary {
    available: bool,
    count_24h: u32,
    count_capped: bool,
    recent: Vec<FailedLoginEvent>,
    alerts: Vec<FailedLoginAlert>,
    message: Option<String>,
}

#[derive(Serialize)]
struct FailedLoginEvent {
    time: String,
    account: String,
    source: String,
}

#[derive(Serialize)]
struct FailedLoginAlert {
    account: String,
    source: String,
    count: u32,
}

#[derive(Serialize)]
struct AuditEvent {
    created_at: String,
    action: String,
    detail: String,
}

#[derive(Deserialize, Serialize)]
struct DeviceSummary {
    hostname: String,
    operating_system: String,
    os_version: String,
    processor: String,
    memory_total_gb: Option<f64>,
    memory_free_gb: Option<f64>,
}

#[derive(Deserialize, Serialize)]
struct NetworkConnection {
    local: String,
    remote: String,
    process: String,
    pid: u32,
}

#[derive(Serialize)]
struct KnowledgeNote {
    id: i64,
    title: String,
    source: String,
    content: String,
    created_at: String,
}

#[derive(Serialize)]
struct EvidenceRecord {
    id: i64,
    file_name: String,
    file_size: u64,
    sha256: String,
    modified_at: String,
    created_at: String,
}

#[derive(Deserialize)]
struct ReportInput {
    title: String,
    report_type: String,
    format: String,
    content: serde_json::Value,
}

#[derive(Serialize)]
struct TerminalResult {
    command: String,
    exit_code: Option<i32>,
    output: String,
    truncated: bool,
}

#[derive(Serialize)]
struct LocalScanResult {
    id: i64,
    scanner: String,
    target: String,
    exit_code: i32,
    output: String,
    truncated: bool,
    created_at: String,
}

struct CapturedStream {
    bytes: Vec<u8>,
    truncated: bool,
}

#[derive(Serialize)]
struct ReportRecord {
    id: i64,
    title: String,
    report_type: String,
    path: String,
    created_at: String,
}

#[derive(Serialize)]
struct MonitoringSettings {
    enabled: bool,
    failed_login_threshold: u8,
}

#[derive(Serialize)]
struct GuardianStatus {
    emergency_stop: bool,
    audit_chain_valid: bool,
    guardian_events: u64,
    last_event_hash: String,
}

#[derive(Serialize)]
struct GuardianApproval {
    request_id: i64,
    decision: String,
    scanner: String,
    target: String,
    expires_in_seconds: u64,
}

#[derive(Serialize)]
struct LocalModel {
    name: String,
    size: u64,
    modified_at: String,
}

#[derive(Deserialize)]
struct LocalChatMessage {
    role: String,
    content: String,
}

#[derive(Serialize)]
struct WebAssessmentFinding {
    title: String,
    severity: String,
    evidence: String,
    remediation: String,
}

#[derive(Serialize)]
struct WebAssessmentResult {
    target: String,
    final_url: String,
    status: u16,
    headers: Vec<(String, String)>,
    findings: Vec<WebAssessmentFinding>,
    limitations: Vec<String>,
}
#[derive(Serialize)]
struct SecurityFinding {
    id: i64,
    scan_id: i64,
    scanner: String,
    title: String,
    severity: String,
    resource: String,
    status: String,
    evidence: String,
}

fn database_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let data_dir = app
        .path()
        .app_data_dir()
        .map_err(|error| format!("Could not find local application data directory: {error}"))?;
    std::fs::create_dir_all(&data_dir)
        .map_err(|error| format!("Could not create local application data directory: {error}"))?;
    Ok(data_dir.join("froge-cyber.sqlite3"))
}

fn initialize_database(connection: &Connection) -> Result<(), rusqlite::Error> {
    connection.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS audit_events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             action TEXT NOT NULL,
             detail TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS knowledge_notes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             title TEXT NOT NULL,
             source TEXT NOT NULL DEFAULT '',
             content TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS evidence_items (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             file_name TEXT NOT NULL,
             file_size INTEGER NOT NULL,
             sha256 TEXT NOT NULL,
             modified_at TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS reports (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             title TEXT NOT NULL,
             report_type TEXT NOT NULL,
             path TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS scan_runs (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scanner TEXT NOT NULL,
             target TEXT NOT NULL,
             exit_code INTEGER NOT NULL,
             output TEXT NOT NULL,
             truncated INTEGER NOT NULL DEFAULT 0,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS app_settings (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS guardian_approvals (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scanner TEXT NOT NULL,
             target TEXT NOT NULL,
             rules_path TEXT NOT NULL DEFAULT '',
             expires_at INTEGER NOT NULL,
             approved INTEGER NOT NULL DEFAULT 0,
             consumed INTEGER NOT NULL DEFAULT 0,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS guardian_audit_events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             action TEXT NOT NULL,
             decision TEXT NOT NULL,
             detail TEXT NOT NULL,
             previous_hash TEXT NOT NULL,
             event_hash TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS scan_findings (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scan_id INTEGER NOT NULL REFERENCES scan_runs(id),
             scanner TEXT NOT NULL,
             title TEXT NOT NULL,
             severity TEXT NOT NULL,
             resource TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'unverified',
             evidence TEXT NOT NULL DEFAULT ''
         );
         INSERT OR IGNORE INTO app_settings (key, value)
             VALUES ('monitoring_enabled', 'false');
         INSERT OR IGNORE INTO app_settings (key, value)
             VALUES ('failed_login_threshold', '5');
         INSERT OR IGNORE INTO app_settings (key, value)
             VALUES ('guardian_emergency_stop', 'false');",
    )
}

fn guardian_emergency_stop_enabled(connection: &Connection) -> Result<bool, String> {
    let value: String = connection
        .query_row(
            "SELECT value FROM app_settings WHERE key = 'guardian_emergency_stop'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("Could not read Guardian emergency-stop state: {error}"))?;
    Ok(value == "true")
}

fn append_guardian_event(
    connection: &Connection,
    action: &str,
    decision: &str,
    detail: &str,
) -> Result<(), String> {
    let previous_hash: String = connection
        .query_row(
            "SELECT event_hash FROM guardian_audit_events ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("Could not read Guardian audit chain head: {error}"))?
        .unwrap_or_else(|| "GENESIS".to_string());
    let created_at: String = connection
        .query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("Could not timestamp Guardian event: {error}"))?;
    let payload = format!("v1|{created_at}|{action}|{decision}|{detail}|{previous_hash}");
    let event_hash = format!("{:x}", Sha256::digest(payload.as_bytes()));
    connection
        .execute(
            "INSERT INTO guardian_audit_events
             (created_at, action, decision, detail, previous_hash, event_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                created_at,
                action,
                decision,
                detail,
                previous_hash,
                event_hash
            ],
        )
        .map_err(|error| format!("Could not append Guardian audit event: {error}"))?;
    Ok(())
}

fn verify_guardian_audit_chain(connection: &Connection) -> Result<(bool, u64, String), String> {
    let mut statement = connection
        .prepare(
            "SELECT created_at, action, decision, detail, previous_hash, event_hash
             FROM guardian_audit_events ORDER BY id",
        )
        .map_err(|error| format!("Could not inspect Guardian audit chain: {error}"))?;
    let events = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|error| format!("Could not read Guardian audit chain: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode Guardian audit chain: {error}"))?;

    let mut previous_hash = "GENESIS".to_string();
    let mut valid = true;
    for (created_at, action, decision, detail, stored_previous, stored_hash) in &events {
        let payload = format!("v1|{created_at}|{action}|{decision}|{detail}|{previous_hash}");
        let expected_hash = format!("{:x}", Sha256::digest(payload.as_bytes()));
        if stored_previous != &previous_hash || stored_hash != &expected_hash {
            valid = false;
            break;
        }
        previous_hash = stored_hash.clone();
    }
    Ok((valid, events.len() as u64, previous_hash))
}

fn capture_stream<R: Read>(mut reader: R) -> std::io::Result<CapturedStream> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let mut truncated = false;
    const LIMIT: usize = 256 * 1024;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = LIMIT.saturating_sub(bytes.len());
        let keep = count.min(remaining);
        bytes.extend_from_slice(&buffer[..keep]);
        truncated |= keep < count;
    }
    Ok(CapturedStream { bytes, truncated })
}

fn run_bounded_process(
    executable: &str,
    arguments: &[OsString],
) -> Result<(i32, String, bool), String> {
    let mut child = Command::new(executable)
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start {executable}: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("Could not capture {executable} output."))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| format!("Could not capture {executable} errors."))?;
    let stdout_reader = thread::spawn(move || capture_stream(stdout));
    let stderr_reader = thread::spawn(move || capture_stream(stderr));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("Could not wait for {executable}: {error}"));
            }
        }
        if start.elapsed() >= Duration::from_secs(120) {
            child
                .kill()
                .map_err(|error| format!("Could not stop timed-out {executable}: {error}"))?;
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(format!("{executable} exceeded the 120 second time limit."));
        }
        thread::sleep(Duration::from_millis(100));
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| format!("{executable} output reader failed."))?
        .map_err(|error| format!("Could not read {executable} output: {error}"))?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| format!("{executable} error reader failed."))?
        .map_err(|error| format!("Could not read {executable} errors: {error}"))?;
    let exit_code = status.code().unwrap_or(-1);
    if exit_code > 1 || exit_code < 0 {
        let message = String::from_utf8_lossy(&stderr.bytes);
        return Err(format!(
            "{executable} failed with exit code {exit_code}: {}",
            message.trim()
        ));
    }
    let mut output = String::from_utf8_lossy(&stdout.bytes).to_string();
    if !stderr.bytes.is_empty() {
        output.push_str("\n[stderr]\n");
        output.push_str(&String::from_utf8_lossy(&stderr.bytes));
    }
    let truncated = stdout.truncated || stderr.truncated;
    if truncated {
        output.push_str("\n[Output truncated at 256 KiB per stream.]");
    }
    Ok((exit_code, output, truncated))
}

#[cfg(windows)]
fn run_powershell_json<T: serde::de::DeserializeOwned>(script: &str) -> Result<T, String> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output()
        .map_err(|error| format!("Could not start the Windows system query: {error}"))?;

    if !output.status.success() {
        return Err(format!(
            "Windows system query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("Could not parse Windows system query results: {error}"))
}

fn command_exists(command: &str) -> bool {
    let path_var = match env::var_os("PATH") {
        Some(path) => path,
        None => return false,
    };

    #[cfg(windows)]
    let extensions: &[&str] = &["", ".exe", ".cmd", ".bat"];
    #[cfg(not(windows))]
    let extensions: &[&str] = &[""];

    env::split_paths(&path_var).any(|directory| {
        extensions.iter().any(|extension| {
            let candidate = directory.join(format!("{command}{extension}"));
            candidate.is_file()
        })
    })
}

#[tauri::command]
fn get_tool_availability() -> Vec<ToolAvailability> {
    let tools = [
        ("wazuh", "wazuh-agent"),
        ("suricata", "suricata"),
        ("wireshark", "wireshark"),
        ("osquery", "osqueryi"),
        ("zap", "zap"),
        ("nuclei", "nuclei"),
        ("trivy", "trivy"),
        ("grype", "grype"),
        ("semgrep", "semgrep"),
        ("gitleaks", "gitleaks"),
        ("openscap", "oscap"),
        ("nmap", "nmap"),
        ("yara", "yara"),
        ("ghidra", "ghidraRun"),
        ("clamav", "clamscan"),
        ("velociraptor", "velociraptor"),
        ("autopsy", "autopsy"),
        ("volatility", "vol"),
        ("yarax", "yara-x"),
        ("lynis", "lynis"),
        ("fail2ban", "fail2ban-client"),
        ("auditd", "auditctl"),
        ("firejail", "firejail"),
        ("apparmor", "aa-status"),
        ("selinux", "sestatus"),
        ("sysmon", "Sysmon64"),
        ("spiderfoot", "sf.py"),
    ];

    tools
        .iter()
        .map(|(id, command)| ToolAvailability {
            id: (*id).to_string(),
            installed: command_exists(command),
        })
        .collect()
}

fn local_ollama_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(180)))
        .timeout_connect(Some(Duration::from_secs(3)))
        .timeout_send_request(Some(Duration::from_secs(10)))
        .build()
        .into()
}

fn fetch_local_models(agent: &ureq::Agent) -> Result<Vec<LocalModel>, String> {
    let mut response = agent
        .get("http://127.0.0.1:11434/api/tags")
        .call()
        .map_err(|error| format!("Could not connect to Ollama at 127.0.0.1:11434: {error}"))?;
    let body = response
        .body_mut()
        .with_config()
        .limit(1_000_000)
        .read_to_vec()
        .map_err(|error| format!("Could not read local model list: {error}"))?;
    let payload: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|error| format!("Ollama returned invalid model-list JSON: {error}"))?;
    let models = payload
        .get("models")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "Ollama returned a model list in an unexpected format.".to_string())?;
    let mut result = Vec::new();
    for model in models.iter().take(100) {
        let name = model
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "Ollama returned a model without a valid name.".to_string())?;
        result.push(LocalModel {
            name: name.to_string(),
            size: model
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            modified_at: model
                .get("modified_at")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(result)
}

fn parse_authorized_web_target(target: &str) -> Result<(String, String, u16), String> {
    let target = target.trim();
    if target.len() > 2048 {
        return Err("Web target is too long.".to_string());
    }
    let (scheme, remainder) = if let Some(rest) = target.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = target.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err("Use an absolute http:// or https:// target URL.".to_string());
    };
    let authority = remainder.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains([' ', '\t', '\r', '\n'])
    {
        return Err("Use a public hostname or public IP address without credentials or paths in the authority.".to_string());
    }
    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "Malformed IPv6 target.".to_string())?;
        let host = &authority[1..close];
        let port = authority
            .get(close + 1..)
            .and_then(|tail| tail.strip_prefix(':'))
            .map(str::parse)
            .transpose()
            .map_err(|_| "Malformed target port.".to_string())?
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        (host.to_string(), port)
    } else if authority.matches(':').count() == 1 {
        let (host, port_text) = authority.rsplit_once(':').expect("colon checked");
        let port = port_text
            .parse::<u16>()
            .map_err(|_| "Malformed target port.".to_string())?;
        (host.to_string(), port)
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    if host.is_empty() || host.len() > 253 {
        return Err("Malformed target hostname.".to_string());
    }
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized_host == "localhost"
        || normalized_host.ends_with(".localhost")
        || normalized_host.ends_with(".local")
    {
        return Err(
            "Localhost and local-only names are not allowed in remote web assessment.".to_string(),
        );
    }
    let path_suffix = remainder.strip_prefix(&authority).unwrap_or("");
    Ok((
        format!("{scheme}://{authority}{path_suffix}"),
        normalized_host,
        port,
    ))
}

fn is_public_ip(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(octets[0] == 0
                || octets[0] == 10
                || octets[0] == 127
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || octets[0] >= 224)
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast())
        }
    }
}

fn validate_public_web_host(host: &str, port: u16) -> Result<(), String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(&ip) {
            return Err(
                "Private, loopback, link-local, and local multicast addresses are not allowed."
                    .to_string(),
            );
        }
        return Ok(());
    }
    let resolved = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("Could not resolve authorized web target: {error}"))?;
    let addresses: Vec<IpAddr> = resolved.map(|address| address.ip()).collect();
    if addresses.is_empty() {
        return Err("The web target did not resolve to any address.".to_string());
    }
    if addresses.iter().any(|address| !is_public_ip(address)) {
        return Err(
            "The target resolves to a private or local address. Remote assessment is blocked."
                .to_string(),
        );
    }
    Ok(())
}

fn lower_headers(response_headers: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for name in response_headers.keys() {
        let name = name.as_str();
        let values: Vec<String> = response_headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_string)
            .collect();
        headers.push((name.to_ascii_lowercase(), values.join(", ")));
    }
    headers
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.to_string())
}

#[tauri::command]
fn assess_authorized_web_target(
    database: State<'_, AppDatabase>,
    target: String,
    authorization_confirmed: bool,
) -> Result<WebAssessmentResult, String> {
    if !authorization_confirmed {
        return Err(
            "Explicit authorization confirmation is required before a web assessment.".to_string(),
        );
    }
    let (normalized_target, host, port) = parse_authorized_web_target(&target)?;
    validate_public_web_host(&host, port)?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .build()
        .into();
    let mut response = agent
        .get(&normalized_target)
        .header("User-Agent", "FROGE-Cyber-Defensive-Assessment/1.0")
        .call()
        .map_err(|error| format!("Authorized web target request failed: {error}"))?;
    let status = response.status().as_u16();
    let headers = lower_headers(response.headers());
    let _body = response
        .body_mut()
        .with_config()
        .limit(256 * 1024)
        .read_to_vec()
        .map_err(|error| format!("Could not read bounded web response: {error}"))?;

    let mut findings = Vec::new();
    let scheme = normalized_target.starts_with("https://");
    if scheme && header_value(&headers, "strict-transport-security").is_none() {
        findings.push(WebAssessmentFinding {
            title: "HTTP Strict Transport Security header missing".to_string(),
            severity: "Medium".to_string(),
            evidence: "HTTPS response did not include Strict-Transport-Security.".to_string(),
            remediation: "Add an appropriately scoped Strict-Transport-Security header only after confirming HTTPS availability across the domain.".to_string(),
        });
    }
    if header_value(&headers, "content-security-policy").is_none() {
        findings.push(WebAssessmentFinding {
            title: "Content Security Policy header missing".to_string(),
            severity: "Medium".to_string(),
            evidence: "Response did not include a Content-Security-Policy header.".to_string(),
            remediation: "Define and test a restrictive Content-Security-Policy in report-only mode before enforcement.".to_string(),
        });
    }
    if header_value(&headers, "x-content-type-options").is_none() {
        findings.push(WebAssessmentFinding {
            title: "X-Content-Type-Options header missing".to_string(),
            severity: "Low".to_string(),
            evidence: "Response did not include X-Content-Type-Options: nosniff.".to_string(),
            remediation: "Configure X-Content-Type-Options to nosniff on applicable responses."
                .to_string(),
        });
    }
    if header_value(&headers, "frame-options").is_none()
        && header_value(&headers, "content-security-policy")
            .and_then(|value| Some(!value.to_ascii_lowercase().contains("frame-ancestors")))
            .unwrap_or(true)
    {
        findings.push(WebAssessmentFinding {
            title: "Frame embedding policy not observed".to_string(),
            severity: "Low".to_string(),
            evidence: "No X-Frame-Options header or CSP frame-ancestors directive was observed."
                .to_string(),
            remediation:
                "Use CSP frame-ancestors and, if legacy compatibility requires it, X-Frame-Options."
                    .to_string(),
        });
    }
    if !scheme && status < 400 {
        findings.push(WebAssessmentFinding {
            title: "Target is reachable over plain HTTP".to_string(),
            severity: "High".to_string(),
            evidence: "The assessment received an application response over unencrypted HTTP.".to_string(),
            remediation: "Redirect clients to HTTPS and serve secure TLS configuration; preserve only any required compatibility route.".to_string(),
        });
    }
    if let Some(server) = header_value(&headers, "server") {
        if server.len() > 40 {
            findings.push(WebAssessmentFinding {
                title: "Detailed server identification is exposed".to_string(),
                severity: "Low".to_string(),
                evidence: format!("Server header: {server}"),
                remediation: "Minimize unnecessary server and framework version disclosure through safe server configuration.".to_string(),
            });
        }
    }

    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access audit database: {error}"))?;
    append_guardian_event(
        &connection,
        "authorized_web_assessment",
        "ALLOW",
        &format!(
            "Read-only, no-redirect web assessment completed for {normalized_target}; {} finding(s); status {status}.",
            findings.len()
        ),
    )
    .map_err(|error| format!("Could not record web assessment audit event: {error}"))?;

    Ok(WebAssessmentResult {
        target: target.trim().to_string(),
        final_url: normalized_target,
        status,
        headers,
        findings,
        limitations: vec![
            "This is a passive header/TLS reachability check, not authenticated testing or vulnerability verification."
                .to_string(),
            "Redirects are not followed and response bodies are not analyzed for application content."
                .to_string(),
            "Private, loopback, link-local, and local multicast targets are blocked."
                .to_string(),
        ],
    })
}

fn validate_local_chat(model: &str, messages: &[LocalChatMessage]) -> Result<(), String> {
    if model.trim().is_empty() || model.chars().count() > 200 {
        return Err("Select a valid installed local model.".to_string());
    }
    if messages.is_empty() || messages.len() > 16 {
        return Err("A conversation must contain between 1 and 16 messages.".to_string());
    }
    let mut total_chars = 0;
    let mut previous_role = "";
    for (index, message) in messages.iter().enumerate() {
        if !matches!(message.role.as_str(), "user" | "assistant") {
            return Err("Only user and assistant messages are accepted.".to_string());
        }
        if index == 0 && message.role != "user" {
            return Err("A conversation must begin with a user message.".to_string());
        }
        if message.role == previous_role {
            return Err(
                "Conversation messages must alternate between user and assistant.".to_string(),
            );
        }
        let length = message.content.chars().count();
        if length == 0 || length > 8_000 {
            return Err("Each message must contain between 1 and 8,000 characters.".to_string());
        }
        total_chars += length;
        if total_chars > 16_000 {
            return Err("Conversation history is too large; start a new conversation.".to_string());
        }
        previous_role = &message.role;
    }
    if messages.last().map(|message| message.role.as_str()) != Some("user") {
        return Err("The latest conversation message must be from the user.".to_string());
    }
    Ok(())
}

#[tauri::command]
fn get_local_models() -> Result<Vec<LocalModel>, String> {
    fetch_local_models(&local_ollama_agent())
}

#[tauri::command]
fn chat_with_local_model(
    model: String,
    messages: Vec<LocalChatMessage>,
) -> Result<String, String> {
    validate_local_chat(&model, &messages)?;
    let agent = local_ollama_agent();
    let models = fetch_local_models(&agent)?;
    if !models.iter().any(|installed| installed.name == model) {
        return Err("That model is not installed in Ollama. Refresh the model list and select an installed model.".to_string());
    }
    let mut request_messages = vec![serde_json::json!({
        "role": "system",
        "content": "You are a defensive cybersecurity assistant. Help with authorized asset defense, security concepts, incident response, and remediation. Do not provide instructions for credential theft, evasion, brute force, or exploiting third-party systems. You cannot execute tools or change the user's system. Be clear about uncertainty."
    })];
    request_messages.extend(messages.iter().map(|message| {
        serde_json::json!({"role": message.role, "content": message.content})
    }));
    let request_body = serde_json::json!({
        "model": model,
        "messages": request_messages,
        "stream": false
    });
    let mut response = agent
        .post("http://127.0.0.1:11434/api/chat")
        .send_json(&request_body)
        .map_err(|error| format!("Ollama chat request failed: {error}"))?;
    let response_body = response
        .body_mut()
        .with_config()
        .limit(2_000_000)
        .read_to_vec()
        .map_err(|error| format!("Could not read local model response: {error}"))?;
    let payload: serde_json::Value = serde_json::from_slice(&response_body)
        .map_err(|error| format!("Ollama returned invalid chat JSON: {error}"))?;
    payload
        .pointer("/message/content")
        .and_then(serde_json::Value::as_str)
        .filter(|content| !content.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| "Ollama returned an empty or malformed assistant response.".to_string())
}

#[tauri::command]
fn record_audit_event(
    database: State<'_, AppDatabase>,
    action: String,
    detail: String,
) -> Result<(), String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local audit database: {error}"))?;
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES (?1, ?2)",
            params![action, detail],
        )
        .map_err(|error| format!("Could not save local audit event: {error}"))?;
    append_guardian_event(&connection, &action, "ALLOW", &detail)?;
    Ok(())
}

#[tauri::command]
fn get_guardian_status(database: State<'_, AppDatabase>) -> Result<GuardianStatus, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access Guardian state: {error}"))?;
    let (audit_chain_valid, guardian_events, last_event_hash) =
        verify_guardian_audit_chain(&connection)?;
    Ok(GuardianStatus {
        emergency_stop: guardian_emergency_stop_enabled(&connection)?,
        audit_chain_valid,
        guardian_events,
        last_event_hash,
    })
}

#[tauri::command]
fn request_guardian_approval(
    database: State<'_, AppDatabase>,
    scanner: String,
    target_path: String,
    rules_path: Option<String>,
) -> Result<GuardianApproval, String> {
    if !matches!(
        scanner.as_str(),
        "trivy_fs" | "gitleaks_dir" | "semgrep_local" | "clamav_file" | "yara_file"
    ) {
        return Err("Guardian blocked a scanner outside the approved local list.".to_string());
    }
    let target = std::fs::canonicalize(&target_path).map_err(|error| {
        format!("Guardian could not resolve the selected local target: {error}")
    })?;
    ensure_local_path(&target)?;
    let metadata = std::fs::metadata(&target)
        .map_err(|error| format!("Guardian could not inspect the selected target: {error}"))?;
    let expected_kind = if scanner.ends_with("_file") {
        metadata.is_file()
    } else {
        metadata.is_dir()
    };
    if !expected_kind {
        return Err("Guardian blocked a target with the wrong file or directory type.".to_string());
    }
    let rules_path = if matches!(scanner.as_str(), "semgrep_local" | "yara_file") {
        let rules_path = rules_path
            .ok_or_else(|| "Guardian requires the selected local rules file.".to_string())?;
        let rules = std::fs::canonicalize(&rules_path)
            .map_err(|error| format!("Guardian could not resolve the local rules file: {error}"))?;
        ensure_local_path(&rules)?;
        let rules_metadata = std::fs::metadata(&rules)
            .map_err(|error| format!("Guardian could not inspect local rules: {error}"))?;
        if !rules_metadata.is_file() || rules_metadata.len() > 10 * 1024 * 1024 {
            return Err(
                "Guardian requires a regular local rules file no larger than 10 MiB.".to_string(),
            );
        }
        rules.to_string_lossy().to_string()
    } else {
        if rules_path.is_some() {
            return Err("Guardian blocked unexpected rules for this scanner.".to_string());
        }
        String::new()
    };
    let target = target.to_string_lossy().to_string();
    let mut connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access Guardian state: {error}"))?;
    let transaction = connection
        .transaction()
        .map_err(|error| format!("Could not start Guardian request transaction: {error}"))?;
    if guardian_emergency_stop_enabled(&transaction)? {
        append_guardian_event(
            &transaction,
            "scan_approval_requested",
            "BLOCK",
            "Emergency stop is active.",
        )?;
        transaction
            .commit()
            .map_err(|error| format!("Could not record blocked Guardian request: {error}"))?;
        return Err("Guardian blocked this request because emergency stop is active.".to_string());
    }
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("System clock is invalid: {error}"))?
        .as_secs()
        .saturating_add(120);
    transaction
        .execute(
            "INSERT INTO guardian_approvals (scanner, target, rules_path, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![scanner, target, rules_path, expires_at as i64],
        )
        .map_err(|error| format!("Could not create Guardian approval request: {error}"))?;
    let request_id = transaction.last_insert_rowid();
    append_guardian_event(
        &transaction,
        "scan_approval_requested",
        "ASK",
        &format!("Requested {scanner} on {target}."),
    )?;
    transaction
        .commit()
        .map_err(|error| format!("Could not save Guardian approval request: {error}"))?;
    Ok(GuardianApproval {
        request_id,
        decision: "ASK".to_string(),
        scanner,
        target,
        expires_in_seconds: 120,
    })
}

#[tauri::command]
fn approve_guardian_action(
    database: State<'_, AppDatabase>,
    request_id: i64,
) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("System clock is invalid: {error}"))?
        .as_secs() as i64;
    let mut connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access Guardian state: {error}"))?;
    let transaction = connection
        .transaction()
        .map_err(|error| format!("Could not start Guardian approval transaction: {error}"))?;
    if guardian_emergency_stop_enabled(&transaction)? {
        append_guardian_event(
            &transaction,
            "scan_approval_granted",
            "BLOCK",
            &format!("Emergency stop blocked approval request {request_id}."),
        )?;
        transaction
            .commit()
            .map_err(|error| format!("Could not record blocked Guardian approval: {error}"))?;
        return Err("Guardian blocked approval because emergency stop is active.".to_string());
    }
    let changed = transaction
        .execute(
            "UPDATE guardian_approvals SET approved = 1
             WHERE id = ?1 AND approved = 0 AND consumed = 0 AND expires_at > ?2",
            params![request_id, now],
        )
        .map_err(|error| format!("Could not approve Guardian request: {error}"))?;
    if changed != 1 {
        return Err("Guardian approval is missing, expired, or already used.".to_string());
    }
    append_guardian_event(
        &transaction,
        "scan_approval_granted",
        "ALLOW",
        &format!("User approved local scan request {request_id}."),
    )?;
    transaction
        .commit()
        .map_err(|error| format!("Could not save Guardian approval: {error}"))?;
    Ok(())
}

#[tauri::command]
fn set_guardian_emergency_stop(
    database: State<'_, AppDatabase>,
    stopped: bool,
) -> Result<(), String> {
    let mut connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access Guardian state: {error}"))?;
    let transaction = connection
        .transaction()
        .map_err(|error| format!("Could not start emergency-stop transaction: {error}"))?;
    transaction
        .execute(
            "UPDATE app_settings SET value = ?1 WHERE key = 'guardian_emergency_stop'",
            params![if stopped { "true" } else { "false" }],
        )
        .map_err(|error| format!("Could not update Guardian emergency stop: {error}"))?;
    append_guardian_event(
        &transaction,
        "emergency_stop_changed",
        if stopped { "BLOCK" } else { "ASK" },
        if stopped {
            "Emergency stop activated; new local scans and approvals are blocked."
        } else {
            "Emergency stop deactivated by the user."
        },
    )?;
    transaction
        .commit()
        .map_err(|error| format!("Could not save Guardian emergency-stop state: {error}"))?;
    Ok(())
}

#[tauri::command]
fn get_recent_audit_events(database: State<'_, AppDatabase>) -> Result<Vec<AuditEvent>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local audit database: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT created_at, action, detail
             FROM audit_events
             ORDER BY id DESC
             LIMIT 30",
        )
        .map_err(|error| format!("Could not read local audit events: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(AuditEvent {
                created_at: row.get(0)?,
                action: row.get(1)?,
                detail: row.get(2)?,
            })
        })
        .map_err(|error| format!("Could not read local audit events: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode local audit events: {error}"))
}

#[tauri::command]
fn get_device_summary() -> Result<DeviceSummary, String> {
    #[cfg(windows)]
    {
        let script = "$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name); $os = Get-CimInstance Win32_OperatingSystem; [pscustomobject]@{ hostname=$env:COMPUTERNAME; operating_system='Windows'; os_version=[string]$os.Caption + ' ' + [string]$os.Version; processor=[string]$cpu; memory_total_gb=[math]::Round($os.TotalVisibleMemorySize / 1MB, 2); memory_free_gb=[math]::Round($os.FreePhysicalMemory / 1MB, 2) } | ConvertTo-Json -Compress";
        return run_powershell_json(script);
    }
    #[cfg(not(windows))]
    {
        Err("Device inventory is currently supported on Windows only.".to_string())
    }
}

#[tauri::command]
fn get_network_connections() -> Result<Vec<NetworkConnection>, String> {
    #[cfg(windows)]
    {
        let script = "$items = @(Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object -First 50 @{Name='local';Expression={ \"$($_.LocalAddress):$($_.LocalPort)\" }}, @{Name='remote';Expression={ \"$($_.RemoteAddress):$($_.RemotePort)\" }}, @{Name='pid';Expression={[uint32]$_.OwningProcess}}, @{Name='process';Expression={ try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { 'Unknown' } }}); ConvertTo-Json -InputObject $items -Compress -Depth 3";
        let output: serde_json::Value = run_powershell_json(script)?;
        let entries = if output.is_array() {
            output
        } else if output.is_null() {
            serde_json::Value::Array(Vec::new())
        } else {
            serde_json::Value::Array(vec![output])
        };
        serde_json::from_value(entries)
            .map_err(|error| format!("Could not decode network connections: {error}"))
    }
    #[cfg(not(windows))]
    {
        Err("Network connection inventory is currently supported on Windows only.".to_string())
    }
}

#[tauri::command]
fn add_knowledge_note(
    database: State<'_, AppDatabase>,
    title: String,
    source: String,
    content: String,
) -> Result<i64, String> {
    let title = title.trim();
    if title.is_empty() || title.len() > 200 {
        return Err("A note title between 1 and 200 characters is required.".to_string());
    }
    if content.trim().is_empty() || content.len() > 100_000 {
        return Err("Note content must be between 1 and 100,000 characters.".to_string());
    }
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    connection
        .execute(
            "INSERT INTO knowledge_notes (title, source, content) VALUES (?1, ?2, ?3)",
            params![title, source.trim(), content.trim()],
        )
        .map_err(|error| format!("Could not save knowledge note: {error}"))?;
    let id = connection.last_insert_rowid();
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('knowledge_note_added', ?1)",
            params![format!("Saved local knowledge note: {title}")],
        )
        .map_err(|error| format!("Could not audit saved knowledge note: {error}"))?;
    append_guardian_event(
        &connection,
        "knowledge_note_added",
        "ALLOW",
        &format!("Saved local knowledge note: {title}"),
    )?;
    Ok(id)
}

#[tauri::command]
fn search_knowledge_notes(
    database: State<'_, AppDatabase>,
    query: String,
) -> Result<Vec<KnowledgeNote>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    let search = format!("%{}%", query.trim());
    let mut statement = connection
        .prepare(
            "SELECT id, title, source, content, created_at
             FROM knowledge_notes
             WHERE (?1 = '%%' OR title LIKE ?1 OR source LIKE ?1 OR content LIKE ?1)
             ORDER BY id DESC LIMIT 100",
        )
        .map_err(|error| format!("Could not prepare knowledge search: {error}"))?;
    let rows = statement
        .query_map([search], |row| {
            Ok(KnowledgeNote {
                id: row.get(0)?,
                title: row.get(1)?,
                source: row.get(2)?,
                content: row.get(3)?,
                created_at: row.get(4)?,
            })
        })
        .map_err(|error| format!("Could not search local knowledge: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode local knowledge results: {error}"))
}

#[tauri::command]
fn analyze_file(database: State<'_, AppDatabase>, path: String) -> Result<EvidenceRecord, String> {
    let path = std::fs::canonicalize(&path)
        .map_err(|error| format!("Could not open the selected evidence file: {error}"))?;
    ensure_local_path(&path)?;
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("Could not read evidence file metadata: {error}"))?;
    if !metadata.is_file() {
        return Err("Evidence analysis accepts a single regular file only.".to_string());
    }
    if metadata.len() > 1_073_741_824 {
        return Err("Files larger than 1 GiB are not supported by this MVP.".to_string());
    }
    let mut file = File::open(&path)
        .map_err(|error| format!("Could not read the selected evidence file: {error}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("Could not hash the selected evidence file: {error}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let sha256 = format!("{:x}", hasher.finalize());
    let modified_at = metadata
        .modified()
        .map_err(|error| format!("Could not read evidence modification time: {error}"))?
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("Invalid evidence modification time: {error}"))?
        .as_secs()
        .to_string();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "The selected file has no valid name.".to_string())?
        .to_string();
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    connection
        .execute(
            "INSERT INTO evidence_items (file_name, file_size, sha256, modified_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![file_name, metadata.len() as i64, sha256, modified_at],
        )
        .map_err(|error| format!("Could not save evidence metadata: {error}"))?;
    let id = connection.last_insert_rowid();
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('evidence_hashed', ?1)",
            params![format!("Calculated SHA-256 for {file_name}")],
        )
        .map_err(|error| format!("Could not audit evidence analysis: {error}"))?;
    append_guardian_event(
        &connection,
        "evidence_hashed",
        "ALLOW",
        &format!("Calculated SHA-256 for {file_name}"),
    )?;
    let mut statement = connection
        .prepare(
            "SELECT id, file_name, file_size, sha256, modified_at, created_at
             FROM evidence_items WHERE id = ?1",
        )
        .map_err(|error| format!("Could not read saved evidence metadata: {error}"))?;
    statement
        .query_row([id], |row| {
            Ok(EvidenceRecord {
                id: row.get(0)?,
                file_name: row.get(1)?,
                file_size: row.get(2)?,
                sha256: row.get(3)?,
                modified_at: row.get(4)?,
                created_at: row.get(5)?,
            })
        })
        .map_err(|error| format!("Could not decode saved evidence metadata: {error}"))
}

fn bounded_text(value: Option<&serde_json::Value>, limit: usize) -> String {
    value
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalized_severity(value: Option<&serde_json::Value>) -> String {
    match bounded_text(value, 16).to_ascii_lowercase().as_str() {
        "critical" => "Critical",
        "high" | "error" => "High",
        "medium" | "warning" => "Medium",
        "low" | "info" => "Low",
        "unknown" => "Unknown",
        _ => "Unspecified",
    }
    .to_string()
}

fn normalize_scan_findings(
    scanner: &str,
    output: &str,
) -> Result<Vec<(String, String, String, String)>, String> {
    let output = output.split("\n[stderr]\n").next().unwrap_or(output);
    let mut findings = Vec::new();
    match scanner {
        "trivy_fs" | "gitleaks_dir" | "semgrep_local" => {
            let parsed: serde_json::Value = serde_json::from_str(output).map_err(|error| {
                format!("Scanner output was saved but could not be normalized as JSON: {error}")
            })?;
            match scanner {
                "trivy_fs" => {
                    if let Some(results) = parsed.get("Results").and_then(|value| value.as_array())
                    {
                        for result in results {
                            let target = bounded_text(result.get("Target"), 300);
                            for key in ["Vulnerabilities", "Misconfigurations", "Secrets"] {
                                if let Some(items) =
                                    result.get(key).and_then(|value| value.as_array())
                                {
                                    for item in items {
                                        let identifier = bounded_text(
                                            item.get("VulnerabilityID")
                                                .or_else(|| item.get("ID"))
                                                .or_else(|| item.get("MisconfID")),
                                            120,
                                        );
                                        let title = bounded_text(
                                            item.get("Title")
                                                .or_else(|| item.get("Message"))
                                                .or_else(|| item.get("RuleID")),
                                            240,
                                        );
                                        let title = if title.is_empty() {
                                            if identifier.is_empty() {
                                                "Unclassified scanner finding".to_string()
                                            } else {
                                                identifier.clone()
                                            }
                                        } else if identifier.is_empty() {
                                            title
                                        } else {
                                            format!("{identifier}: {title}")
                                        };
                                        let package = bounded_text(item.get("PkgName"), 160);
                                        let resource = if package.is_empty() {
                                            target.clone()
                                        } else {
                                            format!("{target} · {package}")
                                        };
                                        findings.push((
                                            title,
                                            normalized_severity(item.get("Severity")),
                                            resource,
                                            format!("Observed in Trivy {key}; requires review."),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                "gitleaks_dir" => {
                    if let Some(items) = parsed.as_array() {
                        for item in items {
                            let rule = bounded_text(item.get("RuleID"), 120);
                            let description = bounded_text(item.get("Description"), 200);
                            let title = if description.is_empty() {
                                format!("Potential secret match · {rule}")
                            } else {
                                format!("Potential secret match · {description}")
                            };
                            let path = bounded_text(item.get("File"), 300);
                            let line = item
                                .get("StartLine")
                                .map(serde_json::Value::to_string)
                                .unwrap_or_default();
                            findings.push((
                                title,
                                "Unspecified".to_string(),
                                if line.is_empty() {
                                    path
                                } else {
                                    format!("{path}:{line}")
                                },
                                "Redacted Gitleaks match; secret values are not copied into findings."
                                    .to_string(),
                            ));
                        }
                    }
                }
                "semgrep_local" => {
                    if let Some(items) = parsed.get("results").and_then(|value| value.as_array()) {
                        for item in items {
                            let extra = item.get("extra");
                            let rule = bounded_text(item.get("check_id"), 140);
                            let message =
                                bounded_text(extra.and_then(|value| value.get("message")), 220);
                            let title = if message.is_empty() {
                                rule.clone()
                            } else {
                                format!("{rule}: {message}")
                            };
                            let path = bounded_text(item.get("path"), 300);
                            let line = item
                                .get("start")
                                .and_then(|value| value.get("line"))
                                .map(serde_json::Value::to_string)
                                .unwrap_or_default();
                            findings.push((
                                title,
                                normalized_severity(extra.and_then(|value| value.get("severity"))),
                                if line.is_empty() {
                                    path
                                } else {
                                    format!("{path}:{line}")
                                },
                                format!("Semgrep rule {rule}; review code and rule context."),
                            ));
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        "clamav_file" => {
            for line in output.lines().filter(|line| line.ends_with(" FOUND")) {
                if let Some((resource, signature)) = line
                    .strip_suffix(" FOUND")
                    .and_then(|line| line.rsplit_once(": "))
                {
                    findings.push((
                        bounded_text(
                            Some(&serde_json::Value::String(format!(
                                "ClamAV match · {signature}"
                            ))),
                            240,
                        ),
                        "Unspecified".to_string(),
                        bounded_text(Some(&serde_json::Value::String(resource.to_string())), 300),
                        "Scanner match; independently verify the signature and file context."
                            .to_string(),
                    ));
                }
            }
        }
        "yara_file" => {
            for line in output.lines().filter(|line| !line.trim().is_empty()) {
                let mut parts = line.split_whitespace();
                if let Some(rule) = parts.next() {
                    let resource = parts.collect::<Vec<_>>().join(" ");
                    if !resource.is_empty() {
                        findings.push((
                            format!(
                                "YARA rule match · {}",
                                rule.chars().take(120).collect::<String>()
                            ),
                            "Unspecified".to_string(),
                            resource.chars().take(300).collect(),
                            "YARA rule match; validate the rule and inspect the file safely."
                                .to_string(),
                        ));
                    }
                }
            }
        }
        _ => return Err("No normalizer is available for this scanner.".to_string()),
    }
    findings.truncate(500);
    Ok(findings)
}

fn validate_scan_directory(root: &std::path::Path) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = 0usize;
    let mut bytes = 0u64;
    while let Some(directory) = pending.pop() {
        let children = std::fs::read_dir(&directory)
            .map_err(|error| format!("Could not inspect local scan directory: {error}"))?;
        for child in children {
            let child =
                child.map_err(|error| format!("Could not inspect local scan entry: {error}"))?;
            let metadata = std::fs::symlink_metadata(child.path())
                .map_err(|error| format!("Could not inspect local scan entry: {error}"))?;
            entries += 1;
            if entries > 20_000 {
                return Err("Local scan scope is limited to 20,000 filesystem entries.".to_string());
            }
            if metadata.file_type().is_symlink() {
                return Err(
                    "Local scans do not follow symbolic links or directory junctions.".to_string(),
                );
            }
            if metadata.is_dir() {
                pending.push(child.path());
            } else if metadata.is_file() {
                bytes = bytes.saturating_add(metadata.len());
                if bytes > 536_870_912 {
                    return Err("Local scan scope is limited to 512 MiB of files.".to_string());
                }
            }
        }
    }
    Ok(())
}

#[tauri::command]
fn run_read_only_terminal_command(
    database: State<'_, AppDatabase>,
    command_id: String,
) -> Result<TerminalResult, String> {
    #[cfg(windows)]
    let (label, executable, arguments): (&str, &str, &[&str]) = match command_id.as_str() {
        "identity" => ("whoami", "whoami.exe", &[]),
        "hostname" => ("hostname", "hostname.exe", &[]),
        "network-config" => ("ipconfig /all", "ipconfig.exe", &["/all"]),
        "network-routes" => ("route print", "route.exe", &["print"]),
        _ => return Err("This read-only command is not in the approved command list.".to_string()),
    };

    #[cfg(windows)]
    {
        let output = Command::new(executable)
            .args(arguments)
            .output()
            .map_err(|error| format!("Could not run approved read-only command: {error}"))?;
        let max_bytes = 64 * 1024;
        let truncated = output.stdout.len() > max_bytes || output.stderr.len() > max_bytes;
        let mut text =
            String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(max_bytes)])
                .to_string();
        if !output.stderr.is_empty() {
            text.push_str("\n[stderr]\n");
            text.push_str(&String::from_utf8_lossy(
                &output.stderr[..output.stderr.len().min(max_bytes)],
            ));
        }
        if truncated {
            text.push_str("\n[Output truncated at 64 KiB.]");
        }
        let connection = database
            .0
            .lock()
            .map_err(|error| format!("Could not access local audit database: {error}"))?;
        connection
            .execute(
                "INSERT INTO audit_events (action, detail) VALUES ('read_only_command', ?1)",
                params![format!("Ran approved read-only command: {label}")],
            )
            .map_err(|error| format!("Could not audit terminal command: {error}"))?;
        append_guardian_event(
            &connection,
            "read_only_command",
            "ALLOW",
            &format!("Ran approved read-only command: {label}"),
        )?;
        Ok(TerminalResult {
            command: label.to_string(),
            exit_code: output.status.code(),
            output: text,
            truncated,
        })
    }

    #[cfg(not(windows))]
    {
        let _ = database;
        let _ = command_id;
        Err(
            "The controlled terminal currently supports Windows read-only commands only."
                .to_string(),
        )
    }
}

#[tauri::command]
fn run_local_scan(
    database: State<'_, AppDatabase>,
    scanner: String,
    target_path: String,
    rules_path: Option<String>,
    approval_id: i64,
) -> Result<LocalScanResult, String> {
    let target = std::fs::canonicalize(&target_path)
        .map_err(|error| format!("Could not access the selected local scan target: {error}"))?;
    ensure_local_path(&target)?;
    let target_metadata = std::fs::metadata(&target)
        .map_err(|error| format!("Could not inspect the selected local scan target: {error}"))?;
    let mut arguments: Vec<OsString> = Vec::new();
    let mut rules_target = String::new();
    let executable = match scanner.as_str() {
        "trivy_fs" => {
            if !target_metadata.is_dir() {
                return Err(
                    "Trivy filesystem scanning requires a local project directory.".to_string(),
                );
            }
            validate_scan_directory(&target)?;
            arguments.extend(
                [
                    "--skip-db-update",
                    "--skip-java-db-update",
                    "--offline-scan",
                    "fs",
                    "--scanners",
                    "vuln,misconfig,secret",
                    "--format",
                    "json",
                    "--exit-code",
                    "0",
                ]
                .iter()
                .map(OsString::from),
            );
            arguments.push(target.as_os_str().to_os_string());
            "trivy"
        }
        "gitleaks_dir" => {
            if !target_metadata.is_dir() {
                return Err("Gitleaks scanning requires a local project directory.".to_string());
            }
            validate_scan_directory(&target)?;
            arguments.extend(
                [
                    "dir",
                    "--no-git",
                    "--redact",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                ]
                .iter()
                .map(OsString::from),
            );
            arguments.push(target.as_os_str().to_os_string());
            "gitleaks"
        }
        "semgrep_local" => {
            if !target_metadata.is_dir() {
                return Err("Semgrep scanning requires a local project directory.".to_string());
            }
            validate_scan_directory(&target)?;
            let rules = rules_path.ok_or_else(|| {
                "Select a local Semgrep rules file; network rules are not used.".to_string()
            })?;
            let rules = std::fs::canonicalize(&rules)
                .map_err(|error| format!("Could not access local Semgrep rules: {error}"))?;
            ensure_local_path(&rules)?;
            let rules_metadata = std::fs::metadata(&rules)
                .map_err(|error| format!("Could not inspect local Semgrep rules: {error}"))?;
            if !rules_metadata.is_file() {
                return Err("Semgrep rules must be a local file.".to_string());
            }
            if rules_metadata.len() > 10 * 1024 * 1024 {
                return Err("Local Semgrep rules files are limited to 10 MiB.".to_string());
            }
            rules_target = rules.to_string_lossy().to_string();
            arguments.extend(
                ["scan", "--metrics=off", "--json", "--config"]
                    .iter()
                    .map(OsString::from),
            );
            arguments.push(rules.into_os_string());
            arguments.push(target.as_os_str().to_os_string());
            "semgrep"
        }
        "clamav_file" => {
            if !target_metadata.is_file() {
                return Err("ClamAV file scanning accepts one local file only.".to_string());
            }
            if target_metadata.len() > 1_073_741_824 {
                return Err("ClamAV scan targets larger than 1 GiB are not supported.".to_string());
            }
            arguments.extend(["--no-summary", "--infected"].iter().map(OsString::from));
            arguments.push(target.as_os_str().to_os_string());
            "clamscan"
        }
        "yara_file" => {
            if !target_metadata.is_file() {
                return Err("YARA scanning accepts one local file only.".to_string());
            }
            let rules = rules_path.ok_or_else(|| "Select a local YARA rules file.".to_string())?;
            let rules = std::fs::canonicalize(&rules)
                .map_err(|error| format!("Could not access local YARA rules: {error}"))?;
            ensure_local_path(&rules)?;
            let rules_metadata = std::fs::metadata(&rules)
                .map_err(|error| format!("Could not inspect local YARA rules: {error}"))?;
            if !rules_metadata.is_file() {
                return Err("YARA rules must be a local file.".to_string());
            }
            if rules_metadata.len() > 10 * 1024 * 1024 {
                return Err("Local YARA rules files are limited to 10 MiB.".to_string());
            }
            if target_metadata.len() > 1_073_741_824 {
                return Err("YARA scan targets larger than 1 GiB are not supported.".to_string());
            }
            rules_target = rules.to_string_lossy().to_string();
            arguments.push(rules.into_os_string());
            arguments.push(target.as_os_str().to_os_string());
            "yara"
        }
        _ => return Err("This local scanner is not in the approved integration list.".to_string()),
    };
    if !command_exists(executable) {
        return Err(format!(
            "{executable} was not detected on PATH. Install and configure it before scanning."
        ));
    }
    let target_string = target.to_string_lossy().to_string();
    {
        let mut connection = database
            .0
            .lock()
            .map_err(|error| format!("Could not access Guardian state: {error}"))?;
        let transaction = connection
            .transaction()
            .map_err(|error| format!("Could not start Guardian execution transaction: {error}"))?;
        if guardian_emergency_stop_enabled(&transaction)? {
            append_guardian_event(
                &transaction,
                "local_scan_execution",
                "BLOCK",
                "Emergency stop is active.",
            )?;
            transaction
                .commit()
                .map_err(|error| format!("Could not record blocked scan: {error}"))?;
            return Err("Guardian blocked this scan because emergency stop is active.".to_string());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("System clock is invalid: {error}"))?
            .as_secs() as i64;
        let changed = transaction
            .execute(
                "UPDATE guardian_approvals SET consumed = 1
                 WHERE id = ?1 AND scanner = ?2 AND target = ?3 AND rules_path = ?4
                   AND approved = 1 AND consumed = 0 AND expires_at > ?5",
                params![approval_id, scanner, target_string, rules_target, now],
            )
            .map_err(|error| format!("Could not validate Guardian approval: {error}"))?;
        if changed != 1 {
            append_guardian_event(
                &transaction,
                "local_scan_execution",
                "BLOCK",
                &format!("Blocked scan request {approval_id}: no matching valid approval."),
            )?;
            transaction
                .commit()
                .map_err(|error| format!("Could not record blocked scan: {error}"))?;
            return Err(
                "Guardian blocked this scan: approval is missing, expired, used, or out of scope."
                    .to_string(),
            );
        }
        append_guardian_event(
            &transaction,
            "local_scan_execution",
            "ALLOW",
            &format!("Approved {scanner} local scan on {target_string}."),
        )?;
        transaction
            .commit()
            .map_err(|error| format!("Could not commit Guardian scan approval: {error}"))?;
    }
    let (exit_code, mut output, truncated) = run_bounded_process(executable, &arguments)?;
    let findings = match normalize_scan_findings(&scanner, &output) {
        Ok(findings) => findings,
        Err(warning) => {
            output.push_str(&format!("\n[Finding normalization warning: {warning}]"));
            Vec::new()
        }
    };
    let target_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("selected local target")
        .to_string();
    let mut connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local audit database: {error}"))?;
    let transaction = connection
        .transaction()
        .map_err(|error| format!("Could not start scan-result transaction: {error}"))?;
    transaction
        .execute(
            "INSERT INTO scan_runs (scanner, target, exit_code, output, truncated)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![scanner, target_name, exit_code, output, truncated],
        )
        .map_err(|error| format!("Could not store scan result: {error}"))?;
    let id = transaction.last_insert_rowid();
    for (title, severity, resource, evidence) in findings {
        transaction
            .execute(
                "INSERT INTO scan_findings
                 (scan_id, scanner, title, severity, resource, evidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, scanner, title, severity, resource, evidence],
            )
            .map_err(|error| format!("Could not store normalized scan finding: {error}"))?;
    }
    transaction
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('local_scan', ?1)",
            params![format!("Ran local {scanner} scan on {target_name}")],
        )
        .map_err(|error| format!("Could not audit local scan: {error}"))?;
    append_guardian_event(
        &transaction,
        "local_scan_result",
        "ALLOW",
        &format!("Stored results for {scanner} on {target_name}"),
    )?;
    transaction
        .commit()
        .map_err(|error| format!("Could not commit local scan results: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, scanner, target, exit_code, output, truncated, created_at
             FROM scan_runs WHERE id = ?1",
        )
        .map_err(|error| format!("Could not read scan result: {error}"))?;
    statement
        .query_row([id], |row| {
            Ok(LocalScanResult {
                id: row.get(0)?,
                scanner: row.get(1)?,
                target: row.get(2)?,
                exit_code: row.get(3)?,
                output: row.get(4)?,
                truncated: row.get(5)?,
                created_at: row.get(6)?,
            })
        })
        .map_err(|error| format!("Could not decode scan result: {error}"))
}

#[tauri::command]
fn get_recent_findings(database: State<'_, AppDatabase>) -> Result<Vec<SecurityFinding>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local findings database: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, scan_id, scanner, title, severity, resource, status, evidence
             FROM scan_findings ORDER BY id DESC LIMIT 500",
        )
        .map_err(|error| format!("Could not prepare findings query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(SecurityFinding {
                id: row.get(0)?,
                scan_id: row.get(1)?,
                scanner: row.get(2)?,
                title: row.get(3)?,
                severity: row.get(4)?,
                resource: row.get(5)?,
                status: row.get(6)?,
                evidence: row.get(7)?,
            })
        })
        .map_err(|error| format!("Could not query local findings: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode local findings: {error}"))
}

#[tauri::command]
fn update_finding_status(
    database: State<'_, AppDatabase>,
    finding_id: i64,
    status: String,
) -> Result<(), String> {
    if !matches!(
        status.as_str(),
        "needs_review" | "confirmed" | "false_positive"
    ) {
        return Err(
            "Finding status must be needs_review, confirmed, or false_positive.".to_string(),
        );
    }
    let mut connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access findings database: {error}"))?;
    let transaction = connection
        .transaction()
        .map_err(|error| format!("Could not start finding review transaction: {error}"))?;
    let finding: Option<(String, String)> = transaction
        .query_row(
            "SELECT scanner, title FROM scan_findings WHERE id = ?1",
            [finding_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| format!("Could not read finding for review: {error}"))?;
    let (scanner, title) =
        finding.ok_or_else(|| "The selected finding does not exist.".to_string())?;
    transaction
        .execute(
            "UPDATE scan_findings SET status = ?1 WHERE id = ?2",
            params![status, finding_id],
        )
        .map_err(|error| format!("Could not update finding review status: {error}"))?;
    append_guardian_event(
        &transaction,
        "finding_reviewed",
        "ALLOW",
        &format!("Analyst set finding {finding_id} from {scanner} to {status}: {title}"),
    )?;
    transaction
        .commit()
        .map_err(|error| format!("Could not save finding review: {error}"))?;
    Ok(())
}

#[tauri::command]
fn get_recent_scans(database: State<'_, AppDatabase>) -> Result<Vec<LocalScanResult>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, scanner, target, exit_code, output, truncated, created_at
             FROM scan_runs ORDER BY id DESC LIMIT 20",
        )
        .map_err(|error| format!("Could not read local scan history: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(LocalScanResult {
                id: row.get(0)?,
                scanner: row.get(1)?,
                target: row.get(2)?,
                exit_code: row.get(3)?,
                output: row.get(4)?,
                truncated: row.get(5)?,
                created_at: row.get(6)?,
            })
        })
        .map_err(|error| format!("Could not query local scan history: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode scan history: {error}"))
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn csv_cell(value: &str) -> String {
    let first = value.chars().next();
    let escaped = if matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        format!("'{}", value)
    } else {
        value.to_string()
    };
    format!("\"{}\"", escaped.replace('"', "\"\""))
}

#[tauri::command]
fn create_security_report(
    app: tauri::AppHandle,
    database: State<'_, AppDatabase>,
    report: ReportInput,
) -> Result<ReportRecord, String> {
    let title = report.title.trim();
    if title.is_empty() || title.len() > 200 {
        return Err("A report title between 1 and 200 characters is required.".to_string());
    }
    if !matches!(report.format.as_str(), "json" | "html" | "csv") {
        return Err("Report format must be JSON, HTML, or CSV.".to_string());
    }
    let json_content = serde_json::to_string_pretty(&report.content)
        .map_err(|error| format!("Could not serialize report: {error}"))?;
    if json_content.len() > 1_000_000 {
        return Err("Report data exceeds the 1 MB limit.".to_string());
    }
    let content = match report.format.as_str() {
        "json" => json_content,
        "html" => format!(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title><style>body{{font:16px Segoe UI,Arial,sans-serif;max-width:1000px;margin:40px auto;padding:0 20px;background:#0b0f14;color:#f2f5f8}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;padding:20px;background:#151e28;border:1px solid #293747;border-radius:8px;color:#cbd5e1}}</style><h1>{}</h1><p>FROGÉ Cyber local security report</p><pre>{}</pre></html>",
            escape_html(title),
            escape_html(title),
            escape_html(&json_content)
        ),
        "csv" => format!(
            "\"title\",\"report_type\",\"content_json\"\r\n{},{},{}\r\n",
            csv_cell(title),
            csv_cell(&report.report_type),
            csv_cell(&json_content).replace('\n', "\r\n")
        ),
        _ => unreachable!(),
    };
    if content.len() > 1_000_000 {
        return Err("Rendered report exceeds the 1 MB limit.".to_string());
    }
    let data_dir = app
        .path()
        .app_data_dir()
        .map_err(|error| format!("Could not find application data directory: {error}"))?;
    let reports_dir = data_dir.join("reports");
    std::fs::create_dir_all(&reports_dir)
        .map_err(|error| format!("Could not create report directory: {error}"))?;
    let file_name = format!(
        "report-{}.{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("System clock is invalid: {error}"))?
            .as_nanos(),
        report.format
    );
    let report_path = reports_dir.join(file_name);
    std::fs::write(&report_path, content)
        .map_err(|error| format!("Could not write local report: {error}"))?;
    let path_string = report_path.to_string_lossy().to_string();
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    connection
        .execute(
            "INSERT INTO reports (title, report_type, path) VALUES (?1, ?2, ?3)",
            params![title, report.report_type, path_string],
        )
        .map_err(|error| format!("Could not save report record: {error}"))?;
    let id = connection.last_insert_rowid();
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('report_created', ?1)",
            params![format!("Created local report: {title}")],
        )
        .map_err(|error| format!("Could not audit report creation: {error}"))?;
    append_guardian_event(
        &connection,
        "report_created",
        "ALLOW",
        &format!("Created local report: {title}"),
    )?;
    let created_at: String = connection
        .query_row(
            "SELECT created_at FROM reports WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .map_err(|error| format!("Could not read report timestamp: {error}"))?;
    Ok(ReportRecord {
        id,
        title: title.to_string(),
        report_type: report.report_type,
        path: path_string,
        created_at,
    })
}

#[tauri::command]
fn get_recent_evidence(database: State<'_, AppDatabase>) -> Result<Vec<EvidenceRecord>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, file_name, file_size, sha256, modified_at, created_at
             FROM evidence_items ORDER BY id DESC LIMIT 100",
        )
        .map_err(|error| format!("Could not read local evidence records: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(EvidenceRecord {
                id: row.get(0)?,
                file_name: row.get(1)?,
                file_size: row.get(2)?,
                sha256: row.get(3)?,
                modified_at: row.get(4)?,
                created_at: row.get(5)?,
            })
        })
        .map_err(|error| format!("Could not query local evidence records: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode local evidence records: {error}"))
}

#[tauri::command]
fn get_recent_reports(database: State<'_, AppDatabase>) -> Result<Vec<ReportRecord>, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    let mut statement = connection
        .prepare(
            "SELECT id, title, report_type, path, created_at
             FROM reports ORDER BY id DESC LIMIT 50",
        )
        .map_err(|error| format!("Could not read local reports: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(ReportRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                report_type: row.get(2)?,
                path: row.get(3)?,
                created_at: row.get(4)?,
            })
        })
        .map_err(|error| format!("Could not read local reports: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Could not decode local reports: {error}"))
}

#[tauri::command]
fn get_monitoring_settings(database: State<'_, AppDatabase>) -> Result<MonitoringSettings, String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    let value: String = connection
        .query_row(
            "SELECT value FROM app_settings WHERE key = 'monitoring_enabled'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("Could not read monitoring settings: {error}"))?;
    let threshold: String = connection
        .query_row(
            "SELECT value FROM app_settings WHERE key = 'failed_login_threshold'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("Could not read failed-login threshold: {error}"))?;
    let threshold = threshold
        .parse::<u8>()
        .map_err(|error| format!("Stored failed-login threshold is invalid: {error}"))?;
    Ok(MonitoringSettings {
        enabled: value == "true",
        failed_login_threshold: threshold,
    })
}

#[tauri::command]
fn set_failed_login_threshold(
    database: State<'_, AppDatabase>,
    threshold: u8,
) -> Result<(), String> {
    if !(2..=100).contains(&threshold) {
        return Err("Failed-login threshold must be between 2 and 100.".to_string());
    }
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    connection
        .execute(
            "UPDATE app_settings SET value = ?1 WHERE key = 'failed_login_threshold'",
            params![threshold.to_string()],
        )
        .map_err(|error| format!("Could not save failed-login threshold: {error}"))?;
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('failed_login_threshold_changed', ?1)",
            params![format!("Repeated-failure alert threshold set to {threshold}.")],
        )
        .map_err(|error| format!("Could not audit failed-login threshold: {error}"))?;
    append_guardian_event(
        &connection,
        "failed_login_threshold_changed",
        "ALLOW",
        &format!("Repeated-failure alert threshold set to {threshold}."),
    )?;
    Ok(())
}

#[tauri::command]
fn set_monitoring_enabled(database: State<'_, AppDatabase>, enabled: bool) -> Result<(), String> {
    let connection = database
        .0
        .lock()
        .map_err(|error| format!("Could not access local database: {error}"))?;
    connection
        .execute(
            "UPDATE app_settings SET value = ?1 WHERE key = 'monitoring_enabled'",
            params![if enabled { "true" } else { "false" }],
        )
        .map_err(|error| format!("Could not save monitoring settings: {error}"))?;
    connection
        .execute(
            "INSERT INTO audit_events (action, detail) VALUES ('monitoring_setting_changed', ?1)",
            params![if enabled {
                "Local monitoring enabled by the user."
            } else {
                "Local monitoring disabled by the user."
            }],
        )
        .map_err(|error| format!("Could not audit monitoring settings: {error}"))?;
    append_guardian_event(
        &connection,
        "monitoring_setting_changed",
        "ALLOW",
        if enabled {
            "Local monitoring enabled by the user."
        } else {
            "Local monitoring disabled by the user."
        },
    )?;
    Ok(())
}

#[tauri::command]
fn get_failed_login_summary() -> FailedLoginSummary {
    #[cfg(windows)]
    {
        return query_windows_failed_logins();
    }
    #[cfg(not(windows))]
    {
        FailedLoginSummary {
            available: false,
            count_24h: 0,
            count_capped: false,
            recent: Vec::new(),
            alerts: Vec::new(),
            message: Some(
                "Failed-login event monitoring is currently supported on Windows only.".to_string(),
            ),
        }
    }
}

#[cfg(windows)]
fn query_windows_failed_logins() -> FailedLoginSummary {
    let script = "$null = Get-WinEvent -ListLog Security -ErrorAction Stop; $filter = @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddHours(-24)}; $events = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 5000 -ErrorAction Stop); $normalized = @($events | ForEach-Object { $xml = [xml]$_.ToXml(); $data = @{}; foreach ($entry in $xml.Event.EventData.Data) { $data[$entry.Name] = [string]$entry.'#text' }; [pscustomobject]@{ time=$_.TimeCreated.ToString('o'); account=[string]$data['TargetUserName']; source=[string]$data['IpAddress'] } }); $items = @($normalized | Select-Object -First 5); $alerts = @($normalized | Where-Object { $_.account -and $_.source -and $_.source -ne '-' } | Group-Object -Property account,source | Where-Object { $_.Count -ge 2 } | ForEach-Object { [pscustomobject]@{ account=$_.Group[0].account; source=$_.Group[0].source; count=$_.Count } }); [pscustomobject]@{ count=$events.Count; capped=($events.Count -ge 5000); recent=$items; alerts=$alerts } | ConvertTo-Json -Compress -Depth 4";
    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output();

    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            return FailedLoginSummary {
                available: false,
                count_24h: 0,
                count_capped: false,
                recent: Vec::new(),
                alerts: Vec::new(),
                message: Some(format!(
                    "Windows Security log query failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )),
            };
        }
        Err(error) => {
            return FailedLoginSummary {
                available: false,
                count_24h: 0,
                count_capped: false,
                recent: Vec::new(),
                alerts: Vec::new(),
                message: Some(format!(
                    "Could not start the Windows Security log query: {error}"
                )),
            };
        }
    };

    let json = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = match serde_json::from_str(json.trim()) {
        Ok(parsed) => parsed,
        Err(error) => {
            return FailedLoginSummary {
                available: false,
                count_24h: 0,
                count_capped: false,
                recent: Vec::new(),
                alerts: Vec::new(),
                message: Some(format!(
                    "Could not parse Windows Security log results: {error}"
                )),
            };
        }
    };

    let count_24h = parsed
        .get("count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;
    let count_capped = parsed
        .get("capped")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let raw_events = parsed
        .get("recent")
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    let events = if raw_events.is_array() {
        raw_events
    } else {
        serde_json::Value::Array(vec![raw_events])
    };
    let recent = events
        .as_array()
        .into_iter()
        .flatten()
        .map(|event| FailedLoginEvent {
            time: event
                .get("time")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown time")
                .to_string(),
            account: event
                .get("account")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Unknown account")
                .to_string(),
            source: event
                .get("source")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or("Not reported")
                .to_string(),
        })
        .collect();

    let raw_alerts = parsed
        .get("alerts")
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    let alert_values = if raw_alerts.is_array() {
        raw_alerts
    } else {
        serde_json::Value::Array(vec![raw_alerts])
    };
    let alerts = alert_values
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|alert| {
            Some(FailedLoginAlert {
                account: alert.get("account")?.as_str()?.to_string(),
                source: alert.get("source")?.as_str()?.to_string(),
                count: alert.get("count")?.as_u64()? as u32,
            })
        })
        .collect();

    FailedLoginSummary {
        available: true,
        count_24h,
        count_capped,
        recent,
        alerts,
        message: None,
    }
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let path = database_path(&app.handle()).map_err(std::io::Error::other)?;
            let connection = Connection::open(path)?;
            initialize_database(&connection)?;
            app.manage(AppDatabase(Mutex::new(connection)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_tool_availability,
            get_local_models,
            chat_with_local_model,
            assess_authorized_web_target,
            get_failed_login_summary,
            get_recent_audit_events,
            record_audit_event,
            get_guardian_status,
            request_guardian_approval,
            approve_guardian_action,
            set_guardian_emergency_stop,
            run_read_only_terminal_command,
            run_local_scan,
            get_recent_scans,
            get_recent_findings,
            update_finding_status,
            get_device_summary,
            get_network_connections,
            add_knowledge_note,
            search_knowledge_notes,
            analyze_file,
            create_security_report,
            get_recent_reports,
            get_recent_evidence,
            get_monitoring_settings,
            set_monitoring_enabled,
            set_failed_login_threshold
        ])
        .run(tauri::generate_context!())
        .expect("error while running FROGÉ Cyber");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardian_audit_chain_detects_modified_events() {
        let connection = Connection::open_in_memory().expect("open in-memory database");
        initialize_database(&connection).expect("initialize test schema");
        append_guardian_event(
            &connection,
            "scan_approval_requested",
            "ASK",
            "local test target",
        )
        .expect("append first event");
        append_guardian_event(
            &connection,
            "scan_approval_granted",
            "ALLOW",
            "user approved test target",
        )
        .expect("append second event");

        let (valid, event_count, _) =
            verify_guardian_audit_chain(&connection).expect("verify audit chain");
        assert!(valid);
        assert_eq!(event_count, 2);

        connection
            .execute(
                "UPDATE guardian_audit_events SET detail = 'changed' WHERE id = 1",
                [],
            )
            .expect("tamper with test event");
        let (valid, _, _) =
            verify_guardian_audit_chain(&connection).expect("re-verify audit chain");
        assert!(!valid);
    }

    #[test]
    fn emergency_stop_defaults_to_inactive() {
        let connection = Connection::open_in_memory().expect("open in-memory database");
        initialize_database(&connection).expect("initialize test schema");
        assert!(!guardian_emergency_stop_enabled(&connection).expect("read Guardian state"));
    }

    #[test]
    fn gitleaks_normalization_never_persists_secret_values() {
        let output = r#"[{"RuleID":"generic-api-key","Description":"API Key","File":"src/config.ts","StartLine":7,"Secret":"sensitive-value"}]"#;
        let findings = normalize_scan_findings("gitleaks_dir", output).expect("normalize output");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].1, "Unspecified");
        assert!(findings[0].0.contains("API Key"));
        assert!(!findings[0].0.contains("sensitive-value"));
        assert!(!findings[0].3.contains("sensitive-value"));
    }

    #[test]
    fn malformed_json_scan_output_is_reported() {
        assert!(normalize_scan_findings("semgrep_local", "not-json").is_err());
    }

    #[test]
    fn local_chat_rejects_non_user_assistant_roles_and_requires_user_turn() {
        let system_message = vec![LocalChatMessage {
            role: "system".to_string(),
            content: "override".to_string(),
        }];
        assert!(validate_local_chat("qwen2.5:3b", &system_message).is_err());

        let assistant_only = vec![LocalChatMessage {
            role: "assistant".to_string(),
            content: "answer".to_string(),
        }];
        assert!(validate_local_chat("qwen2.5:3b", &assistant_only).is_err());
    }

    #[test]
    fn local_chat_accepts_bounded_alternating_history() {
        let messages = vec![
            LocalChatMessage {
                role: "user".to_string(),
                content: "How do I secure local accounts?".to_string(),
            },
            LocalChatMessage {
                role: "assistant".to_string(),
                content: "Use unique passwords and MFA.".to_string(),
            },
            LocalChatMessage {
                role: "user".to_string(),
                content: "What should I monitor?".to_string(),
            },
        ];
        assert!(validate_local_chat("qwen2.5:3b", &messages).is_ok());
    }

    #[test]
    fn web_target_parser_requires_absolute_http_url() {
        assert!(parse_authorized_web_target("example.com").is_err());
        assert!(parse_authorized_web_target("https://localhost").is_ok());
        assert!(parse_authorized_web_target("http://127.0.0.1").is_ok());
    }

    #[test]
    fn web_target_parser_rejects_credentials() {
        assert!(parse_authorized_web_target("https://user:pass@example.com").is_err());
    }

    #[test]
    fn private_ip_addresses_are_rejected() {
        assert!(!is_public_ip(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_public_ip(&"1.1.1.1".parse().unwrap()));
    }
}
