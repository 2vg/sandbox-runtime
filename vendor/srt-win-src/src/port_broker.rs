//! Privileged Windows Service (`srt-win-port-broker`) and Named Pipe client
//! for per-command dynamic loopback port leases.
//!
//! ## Architecture
//!
//! Non-elevated brokers (`srt-win exec`) cannot open the WFP engine to add or
//! remove filters. During the one-time elevated `srt-win install` (or
//! `srt-win port-broker install`), `srt-win` copies itself to a locked-down
//! machine directory (`%ProgramData%\sandbox-runtime\bin\srt-win.exe`,
//! writable only by SYSTEM/Administrators, explicitly DENY for
//! `sandbox-runtime-users`) and registers a `LocalSystem` Windows service.
//!
//! At `srt-win exec --allow-local-port <PORT>` time:
//!   1. The non-elevated broker connects to `\\.\pipe\srt-win-port-broker`
//!      (whose DACL explicitly denies `sandbox-runtime-users` and rejects
//!      remote clients).
//!   2. It sends `{"op":"lease","ports":[...],"user_sid":"..."}`.
//!   3. The service validates the client token is NOT a sandbox account,
//!      validates `user_sid` against the installed sandbox account(s), and
//!      opens a dedicated `FWPM_SESSION_FLAG_DYNAMIC` WFP session granting
//!      that SID loopback access to ONLY those ports.
//!   4. The service holds that dynamic WFP session open until the client closes
//!      the pipe (or crashes / is killed). The moment the pipe closes, the
//!      engine handle drops and the Windows kernel removes the filters.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE, GENERIC_READ, GENERIC_WRITE, HANDLE, NO_ERROR, WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    TokenGroups, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
    FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, SetEvent, WaitForMultipleObjects,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::install;
use crate::launch::quote_arg;
use crate::sid::psid_to_string;
use crate::state_db;
use crate::util::{OwnedHandle, OwnedSd, pcwstr, wstr};
use crate::wfp;

/// Windows service name.
pub const SERVICE_NAME: &str = "srt-win-port-broker";
/// Windows service display name.
pub const SERVICE_DISPLAY_NAME: &str = "sandbox-runtime Windows Port Broker";
/// Named Pipe path for local non-elevated brokers.
pub const PIPE_NAME: &str = r"\\.\pipe\srt-win-port-broker";
/// Current wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Hard cap on the number of ports in one dynamic lease.
pub const MAX_LEASE_PORTS: usize = 64;
/// Maximum request line size accepted from a pipe client.
const MAX_REQUEST_BYTES: usize = 4096;

/// Typed error indicating the port broker service is not installed or not reachable.
#[derive(Debug)]
pub struct PortBrokerUnavailable(pub String);

impl std::fmt::Display for PortBrokerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PortBrokerUnavailable {}

/// Status reported by `srt-win port-broker status` and `srt-win status`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortBrokerStatus {
    pub installed: bool,
    pub running: bool,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Wire request sent from non-elevated `srt-win` to the `LocalSystem` service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrokerRequest {
    Ping,
    Lease {
        ports: Vec<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_sid: Option<String>,
    },
}

/// Wire response returned by the `LocalSystem` service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// RAII handle holding an active dynamic WFP port lease on the port broker.
/// Dropping closes the Named Pipe, causing the service to close its dynamic
/// WFP session and remove the temporary filters immediately.
pub struct PortLeaseGuard {
    _pipe: OwnedHandle,
    ports: Vec<u16>,
}

impl PortLeaseGuard {
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }
}

/// Validate and normalize a port list (deduplicate, sort, enforce bounds).
pub fn normalize_lease_ports(ports: &[u16]) -> Result<Vec<u16>> {
    if ports.is_empty() {
        bail!("port lease requires at least one port");
    }
    let mut normalized: Vec<u16> = Vec::with_capacity(ports.len());
    for &p in ports {
        if p <= wfp::LOOPBACK_PROBE_PORT {
            bail!(
                "local port {p} is not allowed (must be >= {})",
                wfp::LOOPBACK_PROBE_PORT + 1
            );
        }
        if !normalized.contains(&p) {
            normalized.push(p);
        }
    }
    if normalized.len() > MAX_LEASE_PORTS {
        bail!(
            "too many local ports requested ({}; max {MAX_LEASE_PORTS})",
            normalized.len()
        );
    }
    normalized.sort_unstable();
    Ok(normalized)
}

/// Locked-down machine path where the service binary lives:
/// `%ProgramData%\sandbox-runtime\bin\srt-win.exe`.
pub fn broker_bin_dir() -> Result<PathBuf> {
    Ok(state_db::machine_store_dir()?.join("bin"))
}

pub fn broker_exe_path() -> Result<PathBuf> {
    Ok(broker_bin_dir()?.join("srt-win.exe"))
}

/// Build the Named Pipe DACL:
/// - explicit DENY for `sandbox_group_sid`
/// - Full Access for SYSTEM (`SY`) and Builtin Administrators (`BA`)
/// - Read+Write for Builtin Users (`BU`) so non-elevated host brokers can connect
pub fn pipe_sddl(sandbox_group_sid: &str) -> String {
    format!(
        "O:SYG:SYD:P(D;;GA;;;{sandbox_group_sid})(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;BU)"
    )
}

/// Build the bin directory DACL:
/// - explicit DENY for `sandbox_group_sid`
/// - Full Access for SYSTEM (`SY`) and Builtin Administrators (`BA`)
/// - Read+Execute (`0x1200a9`) for Builtin Users (`BU`)
fn bin_dir_sddl(sandbox_group_sid: &str) -> String {
    format!(
        "D:P(D;OICI;FA;;;{sandbox_group_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
    )
}

struct ScHandle(SC_HANDLE);
impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

// ────────────────────── Client side (non-elevated) ──────────────────────

fn connect_pipe(timeout_ms: u32) -> Result<OwnedHandle> {
    let pipe_w = wstr(PIPE_NAME);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    loop {
        let res = unsafe {
            CreateFileW(
                pcwstr(&pipe_w),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0),
                None,
            )
        };
        match res {
            Ok(h) => return Ok(OwnedHandle(h)),
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                if code == ERROR_PIPE_BUSY.0 {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis() as u32;
                    if rem == 0 {
                        return Err(anyhow::Error::new(PortBrokerUnavailable(
                            "timed out waiting for srt-win-port-broker pipe".into(),
                        )));
                    }
                    let _ = unsafe { WaitNamedPipeW(pcwstr(&pipe_w), rem.min(250)) };
                    continue;
                }
                if code == ERROR_FILE_NOT_FOUND.0 {
                    return Err(anyhow::Error::new(PortBrokerUnavailable(
                        "srt-win-port-broker service is not running — run `srt-win port-broker install` (or `srt-win install`)".into(),
                    )));
                }
                return Err(anyhow::Error::new(PortBrokerUnavailable(format!(
                    "cannot connect to srt-win-port-broker pipe: {e}"
                ))));
            }
        }
    }
}

fn write_all_pipe(h: HANDLE, data: &[u8]) -> Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let mut written = 0u32;
        unsafe {
            WriteFile(h, Some(&data[offset..]), Some(&mut written), None)
                .context("WriteFile(port-broker pipe)")?;
        }
        if written == 0 {
            bail!("short write to port-broker pipe");
        }
        offset += written as usize;
    }
    Ok(())
}

fn read_line_pipe(h: HANDLE) -> Result<String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let mut n = 0u32;
        unsafe {
            ReadFile(h, Some(&mut byte), Some(&mut n), None)
                .context("ReadFile(port-broker pipe)")?;
        }
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() > MAX_REQUEST_BYTES {
            bail!("port-broker response exceeded {MAX_REQUEST_BYTES} bytes");
        }
    }
    String::from_utf8(buf).context("port-broker response is not valid UTF-8")
}

/// Ping the running `srt-win-port-broker` service. Returns protocol version on success.
pub fn ping() -> Result<u32> {
    let pipe = connect_pipe(1_500)?;
    let mut line = serde_json::to_vec(&BrokerRequest::Ping)?;
    line.push(b'\n');
    write_all_pipe(pipe.raw(), &line)?;
    let resp_str = read_line_pipe(pipe.raw())?;
    let resp: BrokerResponse =
        serde_json::from_str(&resp_str).context("parse port-broker ping response")?;
    if !resp.ok {
        bail!(
            "port-broker ping rejected: {}",
            resp.error.unwrap_or_else(|| "unknown error".into())
        );
    }
    Ok(resp.version.unwrap_or(PROTOCOL_VERSION))
}

/// Acquire a dynamic WFP loopback port lease for `sandbox_user_sid` on `ports`.
/// Keep the returned [`PortLeaseGuard`] alive for the duration of the sandboxed
/// command; dropping it releases the dynamic WFP filters immediately.
pub fn acquire_lease(ports: &[u16], sandbox_user_sid: &str) -> Result<PortLeaseGuard> {
    let normalized = normalize_lease_ports(ports)?;
    let pipe = connect_pipe(5_000)?;
    let req = BrokerRequest::Lease {
        ports: normalized.clone(),
        user_sid: Some(sandbox_user_sid.to_string()),
    };
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    write_all_pipe(pipe.raw(), &line)?;
    let resp_str = read_line_pipe(pipe.raw())?;
    let resp: BrokerResponse =
        serde_json::from_str(&resp_str).context("parse port-broker lease response")?;
    if !resp.ok {
        bail!(
            "port-broker refused lease: {}",
            resp.error.unwrap_or_else(|| "unknown error".into())
        );
    }
    Ok(PortLeaseGuard {
        _pipe: pipe,
        ports: resp.ports.unwrap_or(normalized),
    })
}

/// Non-elevated status probe of the `srt-win-port-broker` service.
pub fn service_status() -> PortBrokerStatus {
    let mut installed = false;
    let mut running = false;

    if let Ok(scm) = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) } {
        let scm = ScHandle(scm);
        let name_w = wstr(SERVICE_NAME);
        if let Ok(svc) = unsafe {
            OpenServiceW(
                scm.0,
                pcwstr(&name_w),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        } {
            let svc = ScHandle(svc);
            installed = true;
            let mut st = SERVICE_STATUS::default();
            if unsafe { QueryServiceStatus(svc.0, &mut st) }.is_ok() {
                running = st.dwCurrentState == SERVICE_RUNNING;
            }
        }
    }

    match ping() {
        Ok(ver) => PortBrokerStatus {
            installed: true,
            running: true,
            reachable: true,
            protocol_version: Some(ver),
            hint: None,
        },
        Err(e) => {
            let hint = if !installed {
                Some("not installed — run `srt-win port-broker install` (one UAC prompt)".into())
            } else if !running {
                Some("installed but not running — run `srt-win port-broker install` to start it".into())
            } else {
                Some(format!("{e:#}"))
            };
            PortBrokerStatus {
                installed,
                running,
                reachable: false,
                protocol_version: None,
                hint,
            }
        }
    }
}

// ────────────────────── Service install / uninstall (elevated) ──────────────────────

fn stop_service_if_running(svc: SC_HANDLE) {
    let mut st = SERVICE_STATUS::default();
    if unsafe { QueryServiceStatus(svc, &mut st) }.is_err() {
        return;
    }
    if st.dwCurrentState == SERVICE_STOPPED {
        return;
    }
    let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if unsafe { QueryServiceStatus(svc, &mut st) }.is_err() {
            break;
        }
        if st.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn provision_broker_bin_dir(sandbox_group_sid: &str) -> Result<PathBuf> {
    let dir = broker_bin_dir()?;
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create port-broker bin dir {}", dir.display()))?;
    let dir_str = dir
        .to_str()
        .ok_or_else(|| anyhow!("port-broker bin dir is not UTF-8"))?;
    if !crate::util::enable_privilege("SeTakeOwnershipPrivilege")? {
        bail!("SeTakeOwnershipPrivilege not held — port-broker install requires elevation");
    }
    crate::util::enable_privilege("SeRestorePrivilege")?;
    let h = match crate::acl::open_for_security_no_follow(dir_str) {
        Ok(h) => h,
        Err(e) if format!("{e:#}").contains("reparse point") => {
            std::fs::remove_dir(&dir)
                .with_context(|| format!("remove planted reparse point {}", dir.display()))?;
            std::fs::create_dir_all(&dir)
                .with_context(|| format!("recreate port-broker bin dir {}", dir.display()))?;
            crate::acl::open_for_security_no_follow(dir_str)?
        }
        Err(e) => return Err(e),
    };
    crate::acl::set_handle_owner_admins(&h, "port-broker bin dir")
        .context("take ownership of port-broker bin dir")?;
    let sddl = bin_dir_sddl(sandbox_group_sid);
    crate::acl::set_handle_dacl_from_sddl(&h, &sddl, "port-broker bin dir")?;
    Ok(dir)
}

/// Install (or update) and start the `srt-win-port-broker` Windows service.
/// Must be called elevated after `srt-win install` has written the setup record.
pub fn install_service(sublayer: &GUID) -> Result<PortBrokerStatus> {
    let setup = install::require_current_setup()
        .context("sandbox user must be installed before installing port-broker")?;
    let _bin_dir = provision_broker_bin_dir(&setup.sandbox_group_sid)?;
    let dst_exe = broker_exe_path()?;

    let scm = ScHandle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
            .context("OpenSCManagerW(SC_MANAGER_ALL_ACCESS)")?,
    );
    let name_w = wstr(SERVICE_NAME);
    let existing = unsafe { OpenServiceW(scm.0, pcwstr(&name_w), SERVICE_ALL_ACCESS) }.ok();
    if let Some(svc_h) = existing {
        let svc = ScHandle(svc_h);
        stop_service_if_running(svc.0);
    }

    let cur_exe = std::env::current_exe().context("current_exe")?;
    let same_path = std::fs::canonicalize(&cur_exe)
        .ok()
        .zip(std::fs::canonicalize(&dst_exe).ok())
        .is_some_and(|(a, b)| a == b);
    if !same_path {
        // After `SetServiceStatus(SERVICE_STOPPED)`, the old service process may
        // still hold the executable image section open for a few dozen milliseconds
        // while exiting. Retry the copy briefly to avoid transient ERROR_SHARING_VIOLATION.
        let copy_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match std::fs::copy(&cur_exe, &dst_exe) {
                Ok(_) => break,
                Err(e) if Instant::now() < copy_deadline => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "copy srt-win binary {} -> {}",
                            cur_exe.display(),
                            dst_exe.display()
                        )
                    });
                }
            }
        }
    }

    let bin_cmdline = format!(
        "{} {} port-broker run --sublayer-guid {}",
        quote_arg(&dst_exe.display().to_string()),
        crate::SRT_WIN_DISPATCH_ARG1,
        wfp::format_guid(sublayer),
    );
    let bin_w = wstr(&bin_cmdline);
    let display_w = wstr(SERVICE_DISPLAY_NAME);

    let svc = match unsafe { OpenServiceW(scm.0, pcwstr(&name_w), SERVICE_ALL_ACCESS) } {
        Ok(h) => {
            let svc = ScHandle(h);
            unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    pcwstr(&bin_w),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    pcwstr(&display_w),
                )
                .context("ChangeServiceConfigW(srt-win-port-broker)")?;
            }
            svc
        }
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
            let h = unsafe {
                CreateServiceW(
                    scm.0,
                    pcwstr(&name_w),
                    pcwstr(&display_w),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    pcwstr(&bin_w),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
                .context("CreateServiceW(srt-win-port-broker)")?
            };
            ScHandle(h)
        }
        Err(e) => return Err(anyhow!("OpenServiceW(srt-win-port-broker): {e}")),
    };

    if let Err(e) = unsafe { StartServiceW(svc.0, None) }
        && e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult()
    {
        return Err(anyhow!("StartServiceW(srt-win-port-broker): {e}"));
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(ver) = ping() {
            return Ok(PortBrokerStatus {
                installed: true,
                running: true,
                reachable: true,
                protocol_version: Some(ver),
                hint: None,
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let st = service_status();
    if st.reachable {
        Ok(st)
    } else {
        bail!(
            "srt-win-port-broker service started but did not respond to ping ({})",
            st.hint.unwrap_or_else(|| "unknown".into())
        )
    }
}

/// Stop and remove the `srt-win-port-broker` Windows service (idempotent).
pub fn uninstall_service() -> Result<bool> {
    let scm = ScHandle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
            .context("OpenSCManagerW(SC_MANAGER_ALL_ACCESS)")?,
    );
    let name_w = wstr(SERVICE_NAME);
    let removed = match unsafe { OpenServiceW(scm.0, pcwstr(&name_w), SERVICE_ALL_ACCESS) } {
        Ok(h) => {
            let svc = ScHandle(h);
            stop_service_if_running(svc.0);
            if let Err(e) = unsafe { DeleteService(svc.0) }
                && e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult()
            {
                return Err(anyhow!("DeleteService(srt-win-port-broker): {e}"));
            }
            true
        }
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => false,
        Err(e) => return Err(anyhow!("OpenServiceW(srt-win-port-broker): {e}")),
    };

    if let Ok(exe) = broker_exe_path() {
        let _ = std::fs::remove_file(&exe);
    }
    if let Ok(dir) = broker_bin_dir() {
        let _ = std::fs::remove_dir(&dir);
    }
    Ok(removed)
}

// ────────────────────── Service runtime (LocalSystem) ──────────────────────

static SERVICE_SUBLAYER: OnceLock<GUID> = OnceLock::new();
static SERVICE_STATUS_HANDLE_RAW: AtomicIsize = AtomicIsize::new(0);
static SERVICE_STOP_EVENT_RAW: AtomicIsize = AtomicIsize::new(0);
static SERVICE_STOPPING: AtomicBool = AtomicBool::new(false);

fn set_scm_status(state: u32, exit_code: u32) {
    let raw = SERVICE_STATUS_HANDLE_RAW.load(Ordering::Acquire);
    if raw == 0 {
        return;
    }
    let controls = if state == SERVICE_RUNNING.0 {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE(state),
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(raw as *mut c_void), &st) };
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SERVICE_STOPPING.store(true, Ordering::Release);
            set_scm_status(SERVICE_STOP_PENDING.0, 0);
            let ev = SERVICE_STOP_EVENT_RAW.load(Ordering::Acquire);
            if ev != 0 {
                let _ = unsafe { SetEvent(HANDLE(ev as *mut c_void)) };
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w = wstr(SERVICE_NAME);
    let Ok(status_handle) = (unsafe {
        RegisterServiceCtrlHandlerExW(pcwstr(&name_w), Some(service_ctrl_handler), None)
    }) else {
        return;
    };
    SERVICE_STATUS_HANDLE_RAW.store(status_handle.0 as isize, Ordering::Release);
    set_scm_status(SERVICE_START_PENDING.0, 0);

    let Ok(stop_ev) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
        set_scm_status(SERVICE_STOPPED.0, 1);
        return;
    };
    let stop_ev = OwnedHandle(stop_ev);
    SERVICE_STOP_EVENT_RAW.store(stop_ev.raw().0 as isize, Ordering::Release);

    let sublayer = *SERVICE_SUBLAYER.get().unwrap_or(&wfp::DEFAULT_SUBLAYER_GUID);
    set_scm_status(SERVICE_RUNNING.0, 0);

    let exit_code = match run_pipe_server(sublayer, stop_ev.raw()) {
        Ok(()) => 0,
        Err(_) => 1,
    };

    SERVICE_STOP_EVENT_RAW.store(0, Ordering::Release);
    set_scm_status(SERVICE_STOPPED.0, exit_code);
}

/// Entry point invoked by SCM (`srt-win port-broker run --sublayer-guid ...`).
pub fn run_service(sublayer: GUID) -> Result<()> {
    let _ = SERVICE_SUBLAYER.set(sublayer);
    let mut name_w = wstr(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .context("StartServiceCtrlDispatcherW (must be started by Windows SCM)")?;
    Ok(())
}

fn create_server_pipe_instance(sandbox_group_sid: &str) -> Result<OwnedHandle> {
    let sd = OwnedSd::from_sddl(&pipe_sddl(sandbox_group_sid))
        .context("build port-broker pipe SD")?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr.0,
        bInheritHandle: false.into(),
    };
    let pipe_w = wstr(PIPE_NAME);
    let h = unsafe {
        CreateNamedPipeW(
            pcwstr(&pipe_w),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            Some(&sa),
        )
    };
    if h.is_invalid() {
        return Err(anyhow!(
            "CreateNamedPipeW({PIPE_NAME}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(OwnedHandle(h))
}

fn run_pipe_server(sublayer: GUID, stop_event: HANDLE) -> Result<()> {
    let setup = install::require_current_setup()?;
    let sandbox_group_sid = setup.sandbox_group_sid;

    while !SERVICE_STOPPING.load(Ordering::Acquire) {
        let pipe = create_server_pipe_instance(&sandbox_group_sid)?;
        let connect_ev = OwnedHandle(
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
                .context("CreateEventW(connect)")?,
        );
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = connect_ev.raw();

        let connected = match unsafe { ConnectNamedPipe(pipe.raw(), Some(&mut ov)) } {
            Ok(()) => true,
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                if code == ERROR_PIPE_CONNECTED.0 {
                    true
                } else if code == ERROR_IO_PENDING.0 {
                    let handles = [stop_event, connect_ev.raw()];
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
                    if wait == WAIT_OBJECT_0 {
                        // Service stopping.
                        break;
                    }
                    let mut transferred = 0u32;
                    unsafe { GetOverlappedResult(pipe.raw(), &ov, &mut transferred, false) }.is_ok()
                } else {
                    std::thread::sleep(Duration::from_millis(50));
                    false
                }
            }
        };

        if !connected || SERVICE_STOPPING.load(Ordering::Acquire) {
            break;
        }

        let pipe_raw = pipe.into_raw().0 as isize;
        let stop_raw = stop_event.0 as isize;
        let group_sid = sandbox_group_sid.clone();
        std::thread::spawn(move || {
            let pipe = OwnedHandle(HANDLE(pipe_raw as *mut c_void));
            let stop_ev = HANDLE(stop_raw as *mut c_void);
            handle_client(pipe, sublayer, &group_sid, stop_ev);
        });
    }

    Ok(())
}

/// Verify via pipe impersonation that the connected client is NOT a sandbox account.
fn verify_client_not_sandbox(
    pipe: HANDLE,
    sandbox_user_sid: &str,
    sandbox_group_sid: &str,
) -> Result<()> {
    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            let _ = unsafe { RevertToSelf() };
        }
    }
    unsafe { ImpersonateNamedPipeClient(pipe) }.context("ImpersonateNamedPipeClient")?;
    let _revert = RevertGuard;

    let mut tok = HANDLE::default();
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut tok) }
        .context("OpenThreadToken")?;
    let tok = OwnedHandle(tok);

    // Check TokenUser
    let user_buf = get_token_info(tok.raw(), TokenUser)?;
    let client_user_sid =
        psid_to_string(unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid })?;
    if client_user_sid.eq_ignore_ascii_case(sandbox_user_sid) {
        bail!("sandbox user is forbidden from requesting port leases");
    }

    // Check TokenGroups
    let groups_buf = get_token_info(tok.raw(), TokenGroups)?;
    unsafe {
        let tg = &*(groups_buf.as_ptr() as *const TOKEN_GROUPS);
        let slice = std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize);
        for g in slice {
            if let Ok(sid_str) = psid_to_string(g.Sid)
                && sid_str.eq_ignore_ascii_case(sandbox_group_sid)
            {
                bail!("sandbox-runtime-users member is forbidden from requesting port leases");
            }
        }
    }

    Ok(())
}

fn get_token_info(
    tok: HANDLE,
    cls: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<Vec<u8>> {
    let mut len = 0u32;
    let _ = unsafe { GetTokenInformation(tok, cls, None, 0, &mut len) };
    if len == 0 {
        bail!("GetTokenInformation returned 0 length");
    }
    let mut buf = vec![0u8; len as usize];
    unsafe {
        GetTokenInformation(tok, cls, Some(buf.as_mut_ptr() as *mut c_void), len, &mut len)
            .context("GetTokenInformation")?;
    }
    Ok(buf)
}

fn read_overlapped(pipe: HANDLE, buf: &mut [u8], stop_event: HANDLE) -> Result<usize> {
    let ev = OwnedHandle(
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.context("CreateEventW(read)")?,
    );
    let mut ov: OVERLAPPED = unsafe { zeroed() };
    ov.hEvent = ev.raw();
    let mut n = 0u32;
    match unsafe { ReadFile(pipe, Some(buf), Some(&mut n), Some(&mut ov)) } {
        Ok(()) => Ok(n as usize),
        Err(e) => {
            let code = e.code().0 as u32 & 0xFFFF;
            if code == ERROR_IO_PENDING.0 {
                let handles = [stop_event, ev.raw()];
                let wait = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
                if wait == WAIT_OBJECT_0 {
                    return Ok(0);
                }
                let mut transferred = 0u32;
                match unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) } {
                    Ok(()) => Ok(transferred as usize),
                    Err(ge) => {
                        let gc = ge.code().0 as u32 & 0xFFFF;
                        if gc == ERROR_BROKEN_PIPE.0 || gc == ERROR_NO_DATA.0 {
                            Ok(0)
                        } else {
                            Err(anyhow!("GetOverlappedResult(read): {ge}"))
                        }
                    }
                }
            } else if code == ERROR_BROKEN_PIPE.0 || code == ERROR_NO_DATA.0 {
                Ok(0)
            } else {
                Err(anyhow!("ReadFile(overlapped): {e}"))
            }
        }
    }
}

fn write_overlapped(pipe: HANDLE, data: &[u8]) -> Result<()> {
    let ev = OwnedHandle(
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .context("CreateEventW(write)")?,
    );
    let mut offset = 0usize;
    while offset < data.len() {
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = ev.raw();
        let mut n = 0u32;
        match unsafe { WriteFile(pipe, Some(&data[offset..]), Some(&mut n), Some(&mut ov)) } {
            Ok(()) => offset += n as usize,
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                if code == ERROR_IO_PENDING.0 {
                    let mut transferred = 0u32;
                    unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, true) }
                        .context("GetOverlappedResult(write)")?;
                    offset += transferred as usize;
                } else {
                    return Err(anyhow!("WriteFile(overlapped): {e}"));
                }
            }
        }
    }
    Ok(())
}

fn read_request_line(pipe: HANDLE, stop_event: HANDLE) -> Result<Option<String>> {
    let mut line = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    loop {
        let n = read_overlapped(pipe, &mut buf, stop_event)?;
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = buf[..n].iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&buf[..pos]);
            break;
        }
        line.extend_from_slice(&buf[..n]);
        if line.len() > MAX_REQUEST_BYTES {
            bail!("request exceeded {MAX_REQUEST_BYTES} bytes");
        }
    }
    Ok(Some(String::from_utf8(line).context("request not UTF-8")?))
}

fn send_response(pipe: HANDLE, resp: &BrokerResponse) {
    if let Ok(mut bytes) = serde_json::to_vec(resp) {
        bytes.push(b'\n');
        let _ = write_overlapped(pipe, &bytes);
    }
}

fn send_response_and_close(pipe: HANDLE, resp: &BrokerResponse) {
    send_response(pipe, resp);
    let _ = unsafe { FlushFileBuffers(pipe) };
    let _ = unsafe { DisconnectNamedPipe(pipe) };
}

fn handle_client(pipe: OwnedHandle, sublayer: GUID, sandbox_group_sid: &str, stop_event: HANDLE) {
    let setup = match install::require_current_setup() {
        Ok(s) => s,
        Err(e) => {
            send_response_and_close(
                pipe.raw(),
                &BrokerResponse {
                    ok: false,
                    version: None,
                    ports: None,
                    error: Some(format!("sandbox setup unavailable: {e}")),
                },
            );
            return;
        }
    };

    // Windows requires the named-pipe server to read at least one byte from
    // the pipe BEFORE calling `ImpersonateNamedPipeClient`; otherwise it fails
    // with ERROR_CANNOT_IMPERSONATE (1368).
    let req_line = match read_request_line(pipe.raw(), stop_event) {
        Ok(Some(s)) => s,
        _ => {
            let _ = unsafe { DisconnectNamedPipe(pipe.raw()) };
            return;
        }
    };

    if let Err(e) = verify_client_not_sandbox(pipe.raw(), &setup.sandbox_user_sid, sandbox_group_sid)
    {
        send_response_and_close(
            pipe.raw(),
            &BrokerResponse {
                ok: false,
                version: None,
                ports: None,
                error: Some(format!("{e:#}")),
            },
        );
        return;
    }

    let req: BrokerRequest = match serde_json::from_str(&req_line) {
        Ok(r) => r,
        Err(e) => {
            send_response_and_close(
                pipe.raw(),
                &BrokerResponse {
                    ok: false,
                    version: None,
                    ports: None,
                    error: Some(format!("invalid request JSON: {e}")),
                },
            );
            return;
        }
    };

    match req {
        BrokerRequest::Ping => {
            send_response_and_close(
                pipe.raw(),
                &BrokerResponse {
                    ok: true,
                    version: Some(PROTOCOL_VERSION),
                    ports: None,
                    error: None,
                },
            );
            return;
        }
        BrokerRequest::Lease { ports, user_sid } => {
            let target_sid = user_sid.as_deref().unwrap_or(&setup.sandbox_user_sid);
            if !target_sid.eq_ignore_ascii_case(&setup.sandbox_user_sid) {
                send_response_and_close(
                    pipe.raw(),
                    &BrokerResponse {
                        ok: false,
                        version: None,
                        ports: None,
                        error: Some(format!(
                            "user_sid '{target_sid}' is not a registered sandbox account"
                        )),
                    },
                );
                return;
            }
            let normalized = match normalize_lease_ports(&ports) {
                Ok(p) => p,
                Err(e) => {
                    send_response_and_close(
                        pipe.raw(),
                        &BrokerResponse {
                            ok: false,
                            version: None,
                            ports: None,
                            error: Some(e.to_string()),
                        },
                    );
                    return;
                }
            };

            let _lease = match wfp::open_dynamic_port_lease(&sublayer, target_sid, &normalized) {
                Ok(l) => l,
                Err(e) => {
                    send_response_and_close(
                        pipe.raw(),
                        &BrokerResponse {
                            ok: false,
                            version: None,
                            ports: None,
                            error: Some(format!("failed to open dynamic WFP lease: {e:#}")),
                        },
                    );
                    return;
                }
            };

            send_response(
                pipe.raw(),
                &BrokerResponse {
                    ok: true,
                    version: Some(PROTOCOL_VERSION),
                    ports: Some(normalized),
                    error: None,
                },
            );

            // Hold the dynamic WFP session open until the client disconnects
            // (normal exit, drop, or process crash) or the service stops.
            let mut drain = [0u8; 64];
            loop {
                match read_overlapped(pipe.raw(), &mut drain, stop_event) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            // `_lease` drops here → Windows kernel deletes the dynamic WFP filters.
        }
    }

    let _ = unsafe { DisconnectNamedPipe(pipe.raw()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_lease_ports_sorts_dedups_and_validates() {
        assert_eq!(
            normalize_lease_ports(&[5432, 3000, 5432]).unwrap(),
            vec![3000, 5432]
        );
        assert!(normalize_lease_ports(&[]).is_err());
        assert!(normalize_lease_ports(&[0]).is_err());
        assert!(normalize_lease_ports(&[1]).is_err());
        assert_eq!(normalize_lease_ports(&[2, 65535]).unwrap(), vec![2, 65535]);
        let too_many: Vec<u16> = (1000..1000 + (MAX_LEASE_PORTS as u16) + 1).collect();
        assert!(normalize_lease_ports(&too_many).is_err());
    }

    #[test]
    fn pipe_sddl_parses_and_denies_sandbox_group() {
        let group = "S-1-5-21-1-2-3-2001";
        let sddl = pipe_sddl(group);
        assert!(sddl.contains(&format!("(D;;GA;;;{group})")));
        assert!(sddl.contains("(A;;GRGW;;;BU)"));
        let sd = OwnedSd::from_sddl(&sddl).expect("pipe SDDL must parse");
        assert!(!sd.ptr.0.is_null());
    }

    #[test]
    fn wire_protocol_round_trip() {
        let req = BrokerRequest::Lease {
            ports: vec![3000, 5432],
            user_sid: Some("S-1-5-21-1-2-3-1005".into()),
        };
        let json = serde_json::to_string(&req).unwrap();
        let back: BrokerRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req);

        let ping_json = serde_json::to_string(&BrokerRequest::Ping).unwrap();
        assert_eq!(ping_json, r#"{"op":"ping"}"#);
    }

    #[test]
    fn named_pipe_impersonation_and_ping_round_trip() {
        let pipe_name = format!(
            r"\\.\pipe\srt-win-port-broker-test-{}",
            std::process::id()
        );
        let pipe_w = wstr(&pipe_name);
        let server_h = unsafe {
            CreateNamedPipeW(
                pcwstr(&pipe_w),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!server_h.is_invalid(), "CreateNamedPipeW failed");
        let server = OwnedHandle(server_h);
        let stop_ev = OwnedHandle(
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.unwrap(),
        );
        let server_raw = server.into_raw().0 as isize;
        let stop_raw = stop_ev.raw().0 as isize;

        let t = std::thread::spawn(move || -> Result<()> {
            let pipe = OwnedHandle(HANDLE(server_raw as *mut c_void));
            let stop_ev = HANDLE(stop_raw as *mut c_void);
            let connect_ev = OwnedHandle(
                unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?,
            );
            let mut ov: OVERLAPPED = unsafe { zeroed() };
            ov.hEvent = connect_ev.raw();
            if let Err(e) = unsafe { ConnectNamedPipe(pipe.raw(), Some(&mut ov)) } {
                let code = e.code().0 as u32 & 0xFFFF;
                if code == ERROR_IO_PENDING.0 {
                    let mut n = 0u32;
                    unsafe { GetOverlappedResult(pipe.raw(), &ov, &mut n, true) }?;
                } else if code != ERROR_PIPE_CONNECTED.0 {
                    return Err(anyhow!("ConnectNamedPipe: {e}"));
                }
            }

            let line = read_request_line(pipe.raw(), stop_ev)?
                .ok_or_else(|| anyhow!("EOF before request"))?;
            verify_client_not_sandbox(pipe.raw(), "S-1-5-21-0-0-0-9999", "S-1-5-21-0-0-0-9998")?;
            let req: BrokerRequest = serde_json::from_str(&line)?;
            assert_eq!(req, BrokerRequest::Ping);
            send_response_and_close(
                pipe.raw(),
                &BrokerResponse {
                    ok: true,
                    version: Some(PROTOCOL_VERSION),
                    ports: None,
                    error: None,
                },
            );
            Ok(())
        });

        let client = OwnedHandle(
            unsafe {
                CreateFileW(
                    pcwstr(&pipe_w),
                    (GENERIC_READ | GENERIC_WRITE).0,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0),
                    None,
                )
            }
            .expect("client CreateFileW failed"),
        );
        let mut req_bytes = serde_json::to_vec(&BrokerRequest::Ping).unwrap();
        req_bytes.push(b'\n');
        write_all_pipe(client.raw(), &req_bytes).unwrap();
        let resp_line = read_line_pipe(client.raw()).unwrap();
        let resp: BrokerResponse = serde_json::from_str(&resp_line).unwrap();
        assert!(resp.ok, "expected ok=true, got {resp:?}");
        assert_eq!(resp.version, Some(PROTOCOL_VERSION));
        drop(client);

        t.join().unwrap().expect("server thread failed");
    }
}
