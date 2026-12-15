//! C ABI.
//!
//! Conventions:
//! * Functions return `ZT_STATUS_OK` (0) on success or a negative `ZtStatus`.
//! * On failure, `zt_last_error` copies a description of the most recent
//!   error *on the calling thread* (thread-local storage), so concurrent
//!   callers never see each other's messages.
//! * Strings are NUL-terminated UTF-8. Output buffers are always
//!   NUL-terminated and never overrun; `ZT_STATUS_BUFFER_TOO_SMALL` reports truncation.
//! * Handles (`ZtClient`, `ZtGateway`) are opaque. A handle may be used from
//!   several threads at once; it must be freed exactly once.
//! * No panic crosses the boundary: every entry point catches unwinding.

#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Mutex;

use tokio::sync::watch;
use zt_common::enroll::Service;
use zt_common::keys;
use zt_core::config::{ClientConfig, ServerConfig};
use zt_server::setup;

/// Status codes.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZtStatus {
    Ok = 0,
    Error = -1,
    InvalidArgument = -2,
    BufferTooSmall = -3,
    Panic = -4,
}

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_error(msg: String) {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg);
}

fn guard<F: FnOnce() -> Result<(), ZtStatus>>(f: F) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => ZtStatus::Ok as c_int,
        Ok(Err(s)) => s as c_int,
        Err(_) => {
            set_error("internal panic".into());
            ZtStatus::Panic as c_int
        }
    }
}

fn fail(e: anyhow::Error) -> ZtStatus {
    set_error(format!("{e:#}"));
    ZtStatus::Error
}

unsafe fn arg_str<'a>(p: *const c_char, name: &str) -> Result<&'a str, ZtStatus> {
    if p.is_null() {
        set_error(format!("{name} is NULL"));
        return Err(ZtStatus::InvalidArgument);
    }
    // SAFETY: caller guarantees a valid NUL-terminated string that outlives the call.
    unsafe { CStr::from_ptr(p) }.to_str().map_err(|_| {
        set_error(format!("{name} is not valid UTF-8"));
        ZtStatus::InvalidArgument
    })
}

unsafe fn write_out(s: &str, buf: *mut c_char, len: usize) -> Result<(), ZtStatus> {
    if buf.is_null() || len == 0 {
        return Ok(()); // caller did not ask for the value
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(len - 1);
    // SAFETY: caller guarantees `buf` points to at least `len` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
        *buf.add(n) = 0;
    }
    if n < bytes.len() {
        set_error("output buffer too small".into());
        return Err(ZtStatus::BufferTooSmall);
    }
    Ok(())
}

fn runtime() -> Result<tokio::runtime::Runtime, ZtStatus> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(e.into()))
}

/// Library version, a static NUL-terminated string.
#[no_mangle]
pub extern "C" fn zt_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// Copies the calling thread's last error message into `buf`.
#[no_mangle]
pub unsafe extern "C" fn zt_last_error(buf: *mut c_char, len: usize) -> c_int {
    // Copy the message out before writing: write_out may itself record an
    // error (truncation), which needs the cell to be free.
    let msg = LAST_ERROR.with(|e| e.borrow().clone());
    guard(|| unsafe { write_out(&msg, buf, len) })
}

/// Creates a gateway in `dir`. Writes its peer id to `peer_id_out` (64 bytes is enough).
#[no_mangle]
pub unsafe extern "C" fn zt_server_init(
    dir: *const c_char,
    name: *const c_char,
    listen: *const c_char,
    public_addr: *const c_char,
    insecure_no_passphrase: c_int,
    peer_id_out: *mut c_char,
    peer_id_len: usize,
) -> c_int {
    guard(|| unsafe {
        let dir = PathBuf::from(arg_str(dir, "dir")?);
        let name = arg_str(name, "name")?;
        let listen = arg_str(listen, "listen")?.parse().map_err(|_| {
            set_error("listen must be ip:port".into());
            ZtStatus::InvalidArgument
        })?;
        let public_addr = arg_str(public_addr, "public_addr")?;
        let r = setup::init_server(&dir, name, listen, public_addr, insecure_no_passphrase != 0).map_err(fail)?;
        write_out(r.peer_id.as_str(), peer_id_out, peer_id_len)
    })
}

/// Creates a client identity and enrollment request in `dir`.
#[no_mangle]
pub unsafe extern "C" fn zt_client_init(
    dir: *const c_char,
    name: *const c_char,
    insecure_no_passphrase: c_int,
    peer_id_out: *mut c_char,
    peer_id_len: usize,
) -> c_int {
    guard(|| unsafe {
        let dir = PathBuf::from(arg_str(dir, "dir")?);
        let name = arg_str(name, "name")?;
        let r = zt_client::setup::init_client(&dir, name, insecure_no_passphrase != 0).map_err(fail)?;
        write_out(r.peer_id.as_str(), peer_id_out, peer_id_len)
    })
}

/// Approves an enrollment request. `services` is comma-separated, e.g. "ztop,voquic".
#[no_mangle]
pub unsafe extern "C" fn zt_server_approve(
    config: *const c_char,
    request: *const c_char,
    services: *const c_char,
    out: *const c_char,
) -> c_int {
    guard(|| unsafe {
        let config = PathBuf::from(arg_str(config, "config")?);
        let request = PathBuf::from(arg_str(request, "request")?);
        let out = PathBuf::from(arg_str(out, "out")?);
        let svcs = arg_str(services, "services")?
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(Service::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| fail(e.into()))?;
        setup::approve(&config, &request, &svcs, &out).map(|_| ()).map_err(fail)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zt_server_revoke(config: *const c_char, peer_id: *const c_char, reason: *const c_char) -> c_int {
    guard(|| unsafe {
        let config = PathBuf::from(arg_str(config, "config")?);
        let reason = if reason.is_null() {
            "revoked by administrator"
        } else {
            arg_str(reason, "reason")?
        };
        setup::revoke(&config, arg_str(peer_id, "peer_id")?, reason).map_err(fail)
    })
}

#[no_mangle]
pub unsafe extern "C" fn zt_client_import(config: *const c_char, capsule: *const c_char) -> c_int {
    guard(|| unsafe {
        let config = PathBuf::from(arg_str(config, "config")?);
        let capsule = PathBuf::from(arg_str(capsule, "capsule")?);
        zt_client::setup::import_capsule(&config, &capsule).map(|_| ()).map_err(fail)
    })
}

/// Opaque connected client.
pub struct ZtClient {
    rt: tokio::runtime::Runtime,
    inner: zt_client::client::Client,
}

/// Connects using a client configuration. `server_addr` may be NULL to use
/// the address in the capsule. Returns NULL on failure (see `zt_last_error`).
#[no_mangle]
pub unsafe extern "C" fn zt_client_connect(config: *const c_char, server_addr: *const c_char) -> *mut ZtClient {
    let mut out: *mut ZtClient = std::ptr::null_mut();
    let status = guard(|| unsafe {
        let config = PathBuf::from(arg_str(config, "config")?);
        let addr = if server_addr.is_null() {
            None
        } else {
            Some(arg_str(server_addr, "server_addr")?.to_owned())
        };
        let rt = runtime()?;
        let inner = rt
            .block_on(async {
                let mut cfg = ClientConfig::load(&config)?;
                if addr.is_some() {
                    cfg.client.server_addr = addr;
                }
                let id = keys::load_identity(&cfg.resolve(&cfg.client.identity_file), &cfg.security)?;
                zt_client::client::Client::connect(cfg, std::sync::Arc::new(id)).await
            })
            .map_err(fail)?;
        out = Box::into_raw(Box::new(ZtClient { rt, inner }));
        Ok(())
    });
    if status == 0 {
        out
    } else {
        std::ptr::null_mut()
    }
}

/// Heartbeat round trip. Either output pointer may be NULL.
#[no_mangle]
pub unsafe extern "C" fn zt_client_ping(client: *const ZtClient, rtt_ms: *mut f64, trust: *mut f64) -> c_int {
    guard(|| unsafe {
        let c = client.as_ref().ok_or_else(|| {
            set_error("client is NULL".into());
            ZtStatus::InvalidArgument
        })?;
        let p = c.rt.block_on(c.inner.ping()).map_err(fail)?;
        if !rtt_ms.is_null() {
            *rtt_ms = p.rtt.as_secs_f64() * 1000.0;
        }
        if !trust.is_null() {
            *trust = p.trust_score;
        }
        Ok(())
    })
}

/// Sends a file. `*accepted` is set to 1 or 0; the stored name (or the
/// rejection reason) is written to `message`.
#[no_mangle]
pub unsafe extern "C" fn zt_client_send_file(
    client: *const ZtClient,
    path: *const c_char,
    accepted: *mut c_int,
    message: *mut c_char,
    message_len: usize,
) -> c_int {
    guard(|| unsafe {
        let c = client.as_ref().ok_or_else(|| {
            set_error("client is NULL".into());
            ZtStatus::InvalidArgument
        })?;
        let path = PathBuf::from(arg_str(path, "path")?);
        let r = c.rt.block_on(c.inner.send_file(&path, None)).map_err(fail)?;
        if !accepted.is_null() {
            *accepted = r.accepted as c_int;
        }
        write_out(if r.accepted { &r.stored_name } else { &r.message }, message, message_len)
    })
}

/// Closes the connection and frees the handle. NULL is ignored.
#[no_mangle]
pub unsafe extern "C" fn zt_client_free(client: *mut ZtClient) {
    if client.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: pointer came from zt_client_connect and is freed once.
        let c = unsafe { Box::from_raw(client) };
        let ZtClient { rt, inner } = *c;
        rt.block_on(inner.close());
    }));
}

/// Opaque running gateway.
pub struct ZtGateway {
    stop: Mutex<Option<watch::Sender<bool>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    addr: String,
}

/// Starts a gateway on background threads. Returns NULL on failure.
#[no_mangle]
pub unsafe extern "C" fn zt_gateway_start(config: *const c_char) -> *mut ZtGateway {
    let mut out: *mut ZtGateway = std::ptr::null_mut();
    let status = guard(|| unsafe {
        let config = PathBuf::from(arg_str(config, "config")?);
        let (tx, rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<String, String>>();
        let thread = std::thread::Builder::new()
            .name("latticeway-gateway".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                rt.block_on(async move {
                    let started = (|| {
                        let cfg = ServerConfig::load(&config)?;
                        let id = zt_server::secrets::load_gateway_identity(&cfg)?;
                        zt_server::server::Server::bind(cfg, id)
                    })();
                    match started {
                        Ok(server) => {
                            let _ = ready_tx.send(server.local_addr().map(|a| a.to_string()).map_err(|e| format!("{e:#}")));
                            if let Err(e) = server.run(rx).await {
                                eprintln!("latticeway gateway stopped with error: {e:#}");
                            }
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(format!("{e:#}")));
                        }
                    }
                });
            })
            .map_err(|e| fail(e.into()))?;
        let addr = match ready_rx.recv() {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                let _ = thread.join();
                set_error(e);
                return Err(ZtStatus::Error);
            }
            Err(_) => {
                set_error("gateway thread exited during start".into());
                return Err(ZtStatus::Error);
            }
        };
        out = Box::into_raw(Box::new(ZtGateway {
            stop: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
            addr,
        }));
        Ok(())
    });
    if status == 0 {
        out
    } else {
        std::ptr::null_mut()
    }
}

/// Copies the gateway's listening address ("ip:port").
#[no_mangle]
pub unsafe extern "C" fn zt_gateway_address(gw: *const ZtGateway, buf: *mut c_char, len: usize) -> c_int {
    guard(|| unsafe {
        let g = gw.as_ref().ok_or_else(|| {
            set_error("gateway is NULL".into());
            ZtStatus::InvalidArgument
        })?;
        write_out(&g.addr, buf, len)
    })
}

/// Stops the gateway, waits for shutdown and frees the handle. NULL is ignored.
#[no_mangle]
pub unsafe extern "C" fn zt_gateway_stop(gw: *mut ZtGateway) {
    if gw.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: pointer came from zt_gateway_start and is freed once.
        let g = unsafe { Box::from_raw(gw) };
        if let Some(tx) = g.stop.lock().ok().and_then(|mut s| s.take()) {
            let _ = tx.send(true);
        }
        if let Some(h) = g.thread.lock().ok().and_then(|mut t| t.take()) {
            let _ = h.join();
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn last() -> String {
        let mut buf = vec![0 as c_char; 512];
        unsafe { zt_last_error(buf.as_mut_ptr(), buf.len()) };
        unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
    }

    #[test]
    fn null_arguments_and_errors_are_reported() {
        let rc = unsafe { zt_client_init(std::ptr::null(), std::ptr::null(), 1, std::ptr::null_mut(), 0) };
        assert_eq!(rc, ZtStatus::InvalidArgument as c_int);
        assert!(last().contains("dir is NULL"));
        let missing = CString::new("C:/definitely/missing/client.toml").unwrap();
        assert!(unsafe { zt_client_connect(missing.as_ptr(), std::ptr::null()) }.is_null());
        assert!(!last().is_empty());
        unsafe { zt_client_free(std::ptr::null_mut()) };
        unsafe { zt_gateway_stop(std::ptr::null_mut()) };
    }

    #[test]
    fn errors_are_per_thread() {
        set_error("main thread error".into());
        std::thread::spawn(|| {
            assert_eq!(last(), "");
            set_error("worker error".into());
        })
        .join()
        .unwrap();
        assert_eq!(last(), "main thread error");
    }

    #[test]
    fn small_buffers_are_truncated_safely() {
        set_error("0123456789".into());
        let mut buf = [0x7f as c_char; 4];
        let rc = unsafe { zt_last_error(buf.as_mut_ptr(), buf.len()) };
        assert_eq!(rc, ZtStatus::BufferTooSmall as c_int);
        assert_eq!(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(), "012");
    }

    #[test]
    fn version_is_c_string() {
        let v = unsafe { CStr::from_ptr(zt_version()) }.to_str().unwrap();
        assert!(v.starts_with(|c: char| c.is_ascii_digit()));
    }
}
