//! Lifecycle controls for a native process session. This module owns waits for traced targets.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use crate::app::LensApp;
use eframe::egui;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Running,
    Paused,
    Exited(ExitStatus),
    Detached,
    OwnershipLost,
}

#[derive(Default)]
pub(crate) struct NativeDebugger {
    session: Option<NativeSession>,
    consent_for: Weak<crate::loader::Binary>,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    attach_pid: String,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    attach_confirmed: bool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    attach_confirmed_pid: String,
    args: String,
    environment: String,
    working_directory: String,
    input_line: String,
    memory_address: String,
    start_paused: bool,
}

struct NativeSession {
    child: Option<Child>,
    attach_helper: Option<Child>,
    attach_commands: Option<SyncSender<String>>,
    attach_events: Option<Receiver<AttachEvent>>,
    detach_pending: bool,
    pid: libc::pid_t,
    attached: bool,
    program: PathBuf,
    state: State,
    traced: bool,
    output: Arc<Mutex<String>>,
    input_tx: Option<SyncSender<String>>,
    input_error: Arc<Mutex<Option<String>>>,
    stop_reason: Option<String>,
    stop_signal: Option<libc::c_int>,
    native_registers: Vec<(String, u64)>,
    memory_snapshot: Option<(u64, Vec<u8>)>,
    memory_error: Option<String>,
    memory_pending: bool,
    step_remaining: u32,
    step_target: u32,
    step_completed: u32,
    event_sequence: u64,
    events: VecDeque<String>,
}

#[derive(Debug)]
enum AttachEvent {
    Stopped(libc::c_int),
    Registers(Vec<(String, u64)>),
    RegisterError(String),
    ProcessCreated(libc::pid_t),
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    Memory(u64, Vec<u8>),
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    MemoryError(u64, String),
    Exited(i32),
    Detached,
    Error(String),
}

#[cfg(target_os = "macos")]
fn trace_attach(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: the user confirmed attaching to this positive process ID.
    if unsafe {
        libc::ptrace(
            libc::PT_ATTACH,
            pid,
            std::ptr::null_mut::<libc::c_char>(),
            0,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn trace_attach(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: the user confirmed attaching to this positive process ID.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_ATTACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn trace_detach(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: this session owns the attached, stopped PID.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_DETACH,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            signal as usize as *mut libc::c_void,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn parse_attach_event(line: &str) -> Option<AttachEvent> {
    let line = line.trim_end_matches(['\r', '\n']);
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if let Some(registers) = parse_native_registers(line) {
        return Some(AttachEvent::Registers(registers));
    }
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if let Some(error) = line.strip_prefix("REGERR ") {
        return Some(AttachEvent::RegisterError(error.to_string()));
    }
    if let Some(pid) = line
        .strip_prefix("PROCESS ")
        .and_then(|value| value.parse().ok())
    {
        return Some(AttachEvent::ProcessCreated(pid));
    }
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if let Some((address, bytes)) = parse_native_memory(line) {
        return Some(AttachEvent::Memory(address, bytes));
    }
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if let Some((address, code)) = parse_native_memory_error(line) {
        return Some(AttachEvent::MemoryError(address, code));
    }
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    if let Some((address, message)) = parse_native_memory_error_text(line) {
        return Some(AttachEvent::MemoryError(address, message));
    }
    if let Some(signal) = line.strip_prefix("STOP ") {
        return signal.parse().ok().map(AttachEvent::Stopped);
    }
    if let Some(status) = line.strip_prefix("EXIT ") {
        return status.parse().ok().map(AttachEvent::Exited);
    }
    if line == "DETACHED" {
        return Some(AttachEvent::Detached);
    }
    line.strip_prefix("ERROR ")
        .map(|error| AttachEvent::Error(error.to_string()))
}

#[cfg(target_os = "macos")]
pub(crate) fn run_attach_helper(pid: libc::pid_t) -> i32 {
    use std::io::BufWriter;
    let stdout = std::io::stdout();
    let mut output = BufWriter::new(stdout.lock());
    let send = |output: &mut BufWriter<std::io::StdoutLock<'_>>, message: &str| {
        use std::io::Write as _;
        writeln!(output, "{message}").and_then(|()| output.flush())
    };
    if pid <= 1 || pid == unsafe { libc::getpid() } {
        let _ = send(&mut output, "ERROR invalid process ID");
        return 2;
    }
    if let Err(error) = trace_attach(pid) {
        #[cfg(target_os = "linux")]
        let message = if matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
            format!("{error} (Linux ptrace policy denied access; check the target user's permissions and kernel ptrace_scope)")
        } else {
            error.to_string()
        };
        #[cfg(target_os = "macos")]
        let message = error.to_string();
        let _ = send(&mut output, &format!("ERROR {message}"));
        return 1;
    }
    let mut status = 0;
    loop {
        // SAFETY: this helper owns the target after PT_ATTACH.
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) };
        if result == pid {
            break;
        }
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            let _ = send(&mut output, &format!("ERROR {error}"));
            return 1;
        }
    }
    if libc::WIFSTOPPED(status) {
        if send(&mut output, &format!("STOP {}", libc::WSTOPSIG(status))).is_err() {
            return 1;
        }
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        let _ = send_native_registers(pid, &mut output);
    } else {
        let _ = send(&mut output, &format!("EXIT {status}"));
        return 0;
    }

    // Keep attach and all later ptrace operations in this isolated helper.
    // A target that rejects tracing cannot take down Lens itself.
    let fd = libc::STDIN_FILENO;
    // SAFETY: fcntl only reads and updates the helper's stdin descriptor flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        let error = io::Error::last_os_error();
        let _ = trace_detach(pid, 0);
        let _ = send(&mut output, &format!("ERROR {error}"));
        return 1;
    }
    let mut command_buffer = String::new();
    let mut running = false;
    let mut detach_pending = false;
    let mut detach_signal = 0;
    loop {
        let mut bytes = [0_u8; 256];
        // SAFETY: bytes is writable for exactly its declared length.
        let count = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if count > 0 {
            command_buffer.push_str(&String::from_utf8_lossy(&bytes[..count as usize]));
            while let Some(newline) = command_buffer.find('\n') {
                let command = command_buffer.drain(..=newline).collect::<String>();
                let command = command.trim();
                let mut parts = command.split_whitespace();
                let action = parts.next().unwrap_or("");
                let argument = parts.next();
                let signal = argument
                    .and_then(|value| value.parse::<libc::c_int>().ok())
                    .unwrap_or(0);
                match action {
                    #[cfg(any(
                        target_os = "macos",
                        all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )
                    ))]
                    "READ" => {
                        let address = argument.and_then(|value| {
                            u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
                        });
                        let Some(address) = address else {
                            let _ = send(
                                &mut output,
                                &format!("MEMERR 0000000000000000 {}", libc::EINVAL),
                            );
                            continue;
                        };
                        if running {
                            let _ = send(
                                &mut output,
                                &format!("MEMERR {address:016x} {}", libc::EBUSY),
                            );
                        } else if let Err(error) = send_native_memory(pid, address, &mut output) {
                            if let Some(code) = error.raw_os_error() {
                                let _ = send(&mut output, &format!("MEMERR {address:016x} {code}"));
                            } else {
                                let message =
                                    error.to_string().replace('\r', " ").replace('\n', " ");
                                let _ = send(
                                    &mut output,
                                    &format!("MEMERRTXT {address:016x} {message}"),
                                );
                            }
                        }
                    }
                    "CONTINUE" => match trace_continue(pid, signal) {
                        Ok(()) => running = true,
                        Err(error) => {
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                    },
                    "STEP" => match trace_step(pid, signal) {
                        Ok(()) => running = true,
                        Err(error) => {
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                    },
                    "PAUSE" => {
                        if unsafe { libc::kill(pid, libc::SIGSTOP) } == -1 {
                            let error = io::Error::last_os_error();
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                        running = true;
                    }
                    "KILL" => {
                        if unsafe { libc::kill(pid, libc::SIGKILL) } == -1 {
                            let error = io::Error::last_os_error();
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                        running = true;
                    }
                    "DETACH" => {
                        if running {
                            detach_pending = true;
                            detach_signal = signal;
                            let _ = unsafe { libc::kill(pid, libc::SIGSTOP) };
                        } else {
                            match trace_detach(pid, signal) {
                                Ok(()) => {
                                    let _ = send(&mut output, "DETACHED");
                                    return 0;
                                }
                                Err(error) => {
                                    let _ = send(&mut output, &format!("ERROR {error}"));
                                    return 1;
                                }
                            }
                        }
                    }
                    _ => {
                        let _ = send(&mut output, "ERROR unknown attach-helper command");
                    }
                }
            }
        } else if count == 0 {
            detach_pending = true;
            if running {
                let _ = unsafe { libc::kill(pid, libc::SIGSTOP) };
            } else {
                match trace_detach(pid, 0) {
                    Ok(()) => {
                        let _ = send(&mut output, "DETACHED");
                        return 0;
                    }
                    Err(error) => {
                        let _ = send(&mut output, &format!("ERROR {error}"));
                        return 1;
                    }
                }
            }
        } else {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR)) {
                let _ = send(&mut output, &format!("ERROR {error}"));
                return 1;
            }
        }

        if running {
            let mut status = 0;
            // SAFETY: poll only the tracee owned by this helper.
            let result = unsafe {
                libc::waitpid(
                    pid,
                    &mut status,
                    libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED,
                )
            };
            if result == pid {
                if libc::WIFSTOPPED(status) {
                    running = false;
                    if detach_pending {
                        match trace_detach(pid, detach_signal) {
                            Ok(()) => {
                                let _ = send(&mut output, "DETACHED");
                                return 0;
                            }
                            Err(error) => {
                                let _ = send(&mut output, &format!("ERROR {error}"));
                                return 1;
                            }
                        }
                    }
                    if send(&mut output, &format!("STOP {}", libc::WSTOPSIG(status))).is_err() {
                        return 1;
                    }
                    #[cfg(any(
                        target_os = "macos",
                        all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )
                    ))]
                    let _ = send_native_registers(pid, &mut output);
                } else if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    let _ = send(&mut output, &format!("EXIT {status}"));
                    return 0;
                }
            } else if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    let _ = send(&mut output, &format!("ERROR {error}"));
                    return 1;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(target_os = "linux")]
fn linux_thread_group(pid: libc::pid_t) -> io::Result<(libc::pid_t, Vec<libc::pid_t>)> {
    const MAX_THREADS: usize = 4096;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    let tgid = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("Tgid:")?
                .trim()
                .parse::<libc::pid_t>()
                .ok()
        })
        .filter(|tgid| *tgid > 1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "could not resolve target thread group",
            )
        })?;
    let mut tids = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{tgid}/task"))? {
        let entry = entry?;
        if let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        {
            if tid > 1 {
                tids.push(tid);
                if tids.len() > MAX_THREADS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("target has more than {MAX_THREADS} threads; attach was refused"),
                    ));
                }
            }
        }
    }
    tids.sort_unstable();
    tids.dedup();
    Ok((tgid, tids))
}

#[cfg(target_os = "linux")]
fn linux_wait_stopped(tid: libc::pid_t) -> io::Result<Option<libc::c_int>> {
    loop {
        let mut status = 0;
        // __WALL is required to receive ptrace stops from non-leader threads.
        let result = unsafe { libc::waitpid(tid, &mut status, libc::WUNTRACED | libc::__WALL) };
        if result == tid {
            return Ok(libc::WIFSTOPPED(status).then_some(status));
        }
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(error);
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_trace_descendants(tid: libc::pid_t) -> io::Result<()> {
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            (libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEFORK | libc::PTRACE_O_TRACEVFORK)
                as usize as *mut libc::c_void,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_ptrace_child(tid: libc::pid_t) -> io::Result<libc::pid_t> {
    let mut child: libc::c_ulong = 0;
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETEVENTMSG,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            (&mut child as *mut libc::c_ulong).cast::<libc::c_void>(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    libc::pid_t::try_from(child).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned an invalid traced child ID",
        )
    })
}

#[cfg(target_os = "linux")]
fn linux_signal_traced_processes(tids: &[libc::pid_t], signal: libc::c_int) -> io::Result<()> {
    let mut groups = std::collections::HashSet::new();
    let mut first_error = None;
    for &tid in tids {
        let status = match std::fs::read_to_string(format!("/proc/{tid}/status")) {
            Ok(status) => status,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
                continue;
            }
        };
        let Some(tgid) = status.lines().find_map(|line| {
            line.strip_prefix("Tgid:")?
                .trim()
                .parse::<libc::pid_t>()
                .ok()
        }) else {
            continue;
        };
        if tgid <= 1 || !groups.insert(tgid) {
            continue;
        }
        if unsafe { libc::kill(tgid, signal) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) && first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(target_os = "linux")]
fn linux_detach_all(
    tids: &[libc::pid_t],
    focus: libc::pid_t,
    signal: libc::c_int,
) -> io::Result<()> {
    let mut first_error = None;
    for &tid in tids.iter().rev() {
        match trace_detach(tid, if tid == focus { signal } else { 0 }) {
            Ok(()) => (),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => (),
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(target_os = "linux")]
fn linux_stop_all_for_detach(
    tids: &mut Vec<libc::pid_t>,
    stopped: &mut std::collections::HashSet<libc::pid_t>,
) -> io::Result<()> {
    linux_signal_traced_processes(tids, libc::SIGSTOP)?;
    let mut index = 0;
    while index < tids.len() {
        let tid = tids[index];
        if stopped.contains(&tid) {
            index += 1;
            continue;
        }
        match linux_wait_stopped(tid) {
            Ok(Some(status)) => {
                stopped.insert(tid);
                let event = ((status as u32) >> 16) as libc::c_int;
                if matches!(
                    event,
                    libc::PTRACE_EVENT_CLONE | libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK
                ) {
                    let child = linux_ptrace_child(tid)?;
                    if child > 1 && !tids.contains(&child) {
                        tids.push(child);
                    }
                }
                index += 1;
            }
            Ok(None) => {
                tids.remove(index);
                stopped.remove(&tid);
            }
            Err(error)
                if matches!(error.raw_os_error(), Some(libc::ESRCH) | Some(libc::ECHILD)) =>
            {
                tids.remove(index);
                stopped.remove(&tid);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn run_attach_helper(pid: libc::pid_t) -> i32 {
    use std::collections::HashSet;
    use std::io::BufWriter;
    let stdout = std::io::stdout();
    let mut output = BufWriter::new(stdout.lock());
    let send = |output: &mut BufWriter<std::io::StdoutLock<'_>>, message: &str| {
        use std::io::Write as _;
        writeln!(output, "{message}").and_then(|()| output.flush())
    };
    if pid <= 1 {
        let _ = send(&mut output, "ERROR invalid process ID or thread ID");
        return 2;
    }
    let (tgid, first_scan) = match linux_thread_group(pid) {
        Ok(group) => group,
        Err(error) => {
            let _ = send(&mut output, &format!("ERROR {error}"));
            return 1;
        }
    };
    if tgid == unsafe { libc::getpid() } {
        let _ = send(&mut output, "ERROR cannot attach Lens to its own process");
        return 2;
    }

    let ptrace_error = |error: &io::Error| {
        if matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
            format!("{error} (Linux ptrace policy denied access; check the target user's permissions and kernel ptrace_scope)")
        } else {
            error.to_string()
        }
    };
    let mut tids = Vec::new();
    let mut stopped = HashSet::new();
    let mut focus = pid;
    let mut stable_scans = 0;
    let mut scans = 0;
    let max_scans = 8;
    let mut candidate_tids = first_scan;
    while stable_scans < 2 && scans < max_scans {
        scans += 1;
        let mut attached_any = false;
        for tid in candidate_tids {
            if tids.contains(&tid) {
                continue;
            }
            match trace_attach(tid) {
                Ok(()) => (),
                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => continue,
                Err(error) => {
                    let _ = linux_detach_all(&tids, focus, 0);
                    let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                    return 1;
                }
            }
            match linux_wait_stopped(tid) {
                Ok(Some(status)) => {
                    tids.push(tid);
                    stopped.insert(tid);
                    if tid == pid || !tids.contains(&focus) {
                        focus = tid;
                    }
                    if !libc::WIFSTOPPED(status) {
                        continue;
                    }
                    attached_any = true;
                }
                Ok(None) => (),
                Err(error) => {
                    tids.push(tid);
                    let _ = linux_detach_all(&tids, focus, 0);
                    let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                    return 1;
                }
            }
        }
        match linux_thread_group(tgid) {
            Ok((_, next_scan)) => {
                let unseen = next_scan.iter().any(|tid| !tids.contains(tid));
                stable_scans = if unseen || attached_any {
                    0
                } else {
                    stable_scans + 1
                };
                candidate_tids = next_scan;
            }
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => break,
            Err(error) => {
                let _ = linux_detach_all(&tids, focus, 0);
                let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                return 1;
            }
        }
    }
    match linux_thread_group(tgid) {
        Ok((_, final_scan)) if final_scan.iter().all(|tid| tids.contains(tid)) => (),
        Ok(_) => {
            let _ = linux_detach_all(&tids, focus, 0);
            let _ = send(
                &mut output,
                "ERROR target thread set kept changing during attach; retry after it settles",
            );
            return 1;
        }
        Err(error) => {
            let _ = linux_detach_all(&tids, focus, 0);
            let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
            return 1;
        }
    }
    if tids.is_empty() {
        let _ = send(
            &mut output,
            "ERROR target exited before any process thread could be attached",
        );
        return 1;
    }
    if !tids.contains(&focus) {
        focus = tids[0];
    }
    // Every currently existing thread is stopped before enabling descendant
    // events, so startup clones and forks are not mistaken for later children.
    for &tid in &tids {
        if let Err(error) = linux_trace_descendants(tid) {
            let _ = linux_detach_all(&tids, focus, 0);
            let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
            return 1;
        }
    }
    let initial_signal = libc::SIGSTOP;
    if send(&mut output, &format!("STOP {initial_signal}")).is_err() {
        let _ = linux_detach_all(&tids, focus, 0);
        return 1;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let _ = send_native_registers(focus, &mut output);

    // All threads discovered during stable attach scans remain stopped.
    // PTRACE_O_TRACECLONE/FORK/VFORK follows subsequently created descendants.
    let fd = libc::STDIN_FILENO;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        let error = io::Error::last_os_error();
        let _ = linux_detach_all(&tids, focus, 0);
        let _ = send(&mut output, &format!("ERROR {error}"));
        return 1;
    }
    let mut command_buffer = String::new();
    let mut running = false;
    let mut detach_pending = false;
    let mut detach_signal = 0;
    let mut pause_pending = false;
    let mut step_active = false;
    loop {
        let mut bytes = [0_u8; 256];
        let count = unsafe { libc::read(fd, bytes.as_mut_ptr().cast(), bytes.len()) };
        if count > 0 {
            command_buffer.push_str(&String::from_utf8_lossy(&bytes[..count as usize]));
            while let Some(newline) = command_buffer.find('\n') {
                let command = command_buffer.drain(..=newline).collect::<String>();
                let mut parts = command.split_whitespace();
                let action = parts.next().unwrap_or("");
                let signal = parts
                    .next()
                    .and_then(|value| value.parse::<libc::c_int>().ok())
                    .unwrap_or(0);
                match action {
                    "READ" => {
                        let address = parts.next().and_then(|value| {
                            u64::from_str_radix(value.trim_start_matches("0x"), 16).ok()
                        });
                        if let Some(address) = address {
                            if running {
                                let _ = send(
                                    &mut output,
                                    &format!("MEMERR {address:016x} {}", libc::EBUSY),
                                );
                            } else {
                                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                                let memory_pid = match linux_thread_group(focus) {
                                    Ok((memory_pid, _)) => memory_pid,
                                    Err(error) => {
                                        let code = error.raw_os_error().unwrap_or(libc::EIO);
                                        let _ = send(
                                            &mut output,
                                            &format!("MEMERR {address:016x} {code}"),
                                        );
                                        continue;
                                    }
                                };
                                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                                if let Err(error) =
                                    send_native_memory(memory_pid, address, &mut output)
                                {
                                    let code = error.raw_os_error().unwrap_or(libc::EIO);
                                    let _ =
                                        send(&mut output, &format!("MEMERR {address:016x} {code}"));
                                }
                                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                                let _ = send(
                                    &mut output,
                                    &format!("MEMERR {address:016x} {}", libc::ENOTSUP),
                                );
                            }
                        } else {
                            let _ = send(
                                &mut output,
                                &format!("MEMERR 0000000000000000 {}", libc::EINVAL),
                            );
                        }
                    }
                    "CONTINUE" => {
                        pause_pending = false;
                        step_active = false;
                        let mut resumed = Vec::new();
                        let mut exited = Vec::new();
                        for &tid in &tids {
                            if !stopped.contains(&tid) {
                                continue;
                            }
                            match trace_continue(tid, if tid == focus { signal } else { 0 }) {
                                Ok(()) => resumed.push(tid),
                                Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {
                                    exited.push(tid)
                                }
                                Err(error) => {
                                    let _ = linux_signal_traced_processes(&tids, libc::SIGSTOP);
                                    let _ = send(
                                        &mut output,
                                        &format!("ERROR {}", ptrace_error(&error)),
                                    );
                                    return 1;
                                }
                            }
                        }
                        for tid in resumed {
                            stopped.remove(&tid);
                        }
                        for tid in exited {
                            tids.retain(|candidate| *candidate != tid);
                            stopped.remove(&tid);
                        }
                        running = !stopped.contains(&focus);
                    }
                    "STEP" => match trace_step(focus, signal) {
                        Ok(()) => {
                            pause_pending = false;
                            step_active = true;
                            stopped.remove(&focus);
                            running = true;
                        }
                        Err(error) => {
                            let _ = send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                            return 1;
                        }
                    },
                    "PAUSE" => {
                        if let Err(error) = linux_signal_traced_processes(&tids, libc::SIGSTOP) {
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                        pause_pending = true;
                        running = true;
                    }
                    "KILL" => {
                        if let Err(error) = linux_signal_traced_processes(&tids, libc::SIGKILL) {
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                        running = true;
                    }
                    "DETACH" => {
                        if running {
                            detach_pending = true;
                            detach_signal = signal;
                            let _ = linux_signal_traced_processes(&tids, libc::SIGSTOP);
                        } else {
                            match linux_detach_all(&tids, focus, signal) {
                                Ok(()) => {
                                    let _ = send(&mut output, "DETACHED");
                                    return 0;
                                }
                                Err(error) => {
                                    let _ = send(&mut output, &format!("ERROR {error}"));
                                    return 1;
                                }
                            }
                        }
                    }
                    _ => {
                        let _ = send(&mut output, "ERROR unknown attach-helper command");
                    }
                }
            }
        } else if count == 0 {
            if running {
                let _ = linux_stop_all_for_detach(&mut tids, &mut stopped);
            }
            let _ = linux_detach_all(&tids, focus, 0);
            let _ = send(&mut output, "DETACHED");
            return 0;
        } else {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR)) {
                let _ = send(&mut output, &format!("ERROR {error}"));
                return 1;
            }
        }

        if running {
            let mut status = 0;
            let result = unsafe {
                libc::waitpid(
                    -1,
                    &mut status,
                    libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED | libc::__WALL,
                )
            };
            if result > 0 {
                let tid = result;
                if libc::WIFSTOPPED(status) {
                    stopped.insert(tid);
                    focus = tid;
                    let event = ((status as u32) >> 16) as libc::c_int;
                    let mut topology_event = matches!(
                        event,
                        libc::PTRACE_EVENT_CLONE
                            | libc::PTRACE_EVENT_FORK
                            | libc::PTRACE_EVENT_VFORK
                    );
                    if topology_event {
                        match linux_ptrace_child(tid) {
                            Ok(child) if child > 1 && !tids.contains(&child) => {
                                tids.push(child);
                                if matches!(
                                    event,
                                    libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK
                                ) {
                                    let _ = send(&mut output, &format!("PROCESS {child}"));
                                }
                            }
                            Ok(_) => (),
                            Err(error) => {
                                let _ =
                                    send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                                return 1;
                            }
                        }
                    }
                    // Stop peers before reporting a coherent process-wide pause.
                    if stopped.len() < tids.len() {
                        let _ = linux_signal_traced_processes(&tids, libc::SIGSTOP);
                    }
                    loop {
                        if tids.iter().all(|candidate| stopped.contains(candidate)) {
                            break;
                        }
                        let mut peer_status = 0;
                        let peer = unsafe {
                            libc::waitpid(-1, &mut peer_status, libc::WUNTRACED | libc::__WALL)
                        };
                        if peer > 0 {
                            if libc::WIFSTOPPED(peer_status) {
                                stopped.insert(peer);
                                let peer_event = ((peer_status as u32) >> 16) as libc::c_int;
                                if matches!(
                                    peer_event,
                                    libc::PTRACE_EVENT_CLONE
                                        | libc::PTRACE_EVENT_FORK
                                        | libc::PTRACE_EVENT_VFORK
                                ) {
                                    topology_event = true;
                                    match linux_ptrace_child(peer) {
                                        Ok(child) if child > 1 && !tids.contains(&child) => {
                                            tids.push(child);
                                            if matches!(
                                                peer_event,
                                                libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK
                                            ) {
                                                let _ =
                                                    send(&mut output, &format!("PROCESS {child}"));
                                            }
                                        }
                                        Ok(_) => (),
                                        Err(error) => {
                                            let _ = send(
                                                &mut output,
                                                &format!("ERROR {}", ptrace_error(&error)),
                                            );
                                            return 1;
                                        }
                                    }
                                }
                            } else if libc::WIFEXITED(peer_status) || libc::WIFSIGNALED(peer_status)
                            {
                                tids.retain(|candidate| *candidate != peer);
                                stopped.remove(&peer);
                            }
                        } else if peer == -1
                            && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                        {
                            let error = io::Error::last_os_error();
                            let _ = send(&mut output, &format!("ERROR {error}"));
                            return 1;
                        }
                    }
                    if tids.is_empty() {
                        let _ = send(&mut output, &format!("EXIT {status}"));
                        return 0;
                    }
                    running = false;
                    if topology_event {
                        if detach_pending {
                            match linux_detach_all(&tids, focus, detach_signal) {
                                Ok(()) => {
                                    let _ = send(&mut output, "DETACHED");
                                    return 0;
                                }
                                Err(error) => {
                                    let _ = send(&mut output, &format!("ERROR {error}"));
                                    return 1;
                                }
                            }
                        }
                        if pause_pending {
                            pause_pending = false;
                            step_active = false;
                            running = false;
                            if send(&mut output, &format!("STOP {}", libc::SIGSTOP)).is_err() {
                                return 1;
                            }
                            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                            let _ = send_native_registers(focus, &mut output);
                            continue;
                        }
                        if step_active {
                            if let Err(error) = trace_step(focus, 0) {
                                let _ =
                                    send(&mut output, &format!("ERROR {}", ptrace_error(&error)));
                                return 1;
                            }
                            stopped.remove(&focus);
                            running = true;
                            continue;
                        }
                        let mut exited = Vec::new();
                        for &thread in &tids {
                            if stopped.contains(&thread) {
                                if let Err(error) = trace_continue(thread, 0) {
                                    if error.raw_os_error() == Some(libc::ESRCH) {
                                        exited.push(thread);
                                    } else {
                                        let _ = send(
                                            &mut output,
                                            &format!("ERROR {}", ptrace_error(&error)),
                                        );
                                        return 1;
                                    }
                                }
                            }
                        }
                        for thread in exited {
                            tids.retain(|candidate| *candidate != thread);
                        }
                        stopped.clear();
                        if tids.is_empty() {
                            let _ = send(&mut output, "EXIT 0");
                            return 0;
                        }
                        running = true;
                        continue;
                    }
                    if detach_pending {
                        match linux_detach_all(&tids, focus, detach_signal) {
                            Ok(()) => {
                                let _ = send(&mut output, "DETACHED");
                                return 0;
                            }
                            Err(error) => {
                                let _ = send(&mut output, &format!("ERROR {error}"));
                                return 1;
                            }
                        }
                    }
                    pause_pending = false;
                    step_active = false;
                    let signal = libc::WSTOPSIG(status);
                    if send(&mut output, &format!("STOP {signal}")).is_err() {
                        return 1;
                    }
                    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                    let _ = send_native_registers(focus, &mut output);
                } else if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    tids.retain(|candidate| *candidate != tid);
                    stopped.remove(&tid);
                    if tids.is_empty() {
                        let _ = send(&mut output, &format!("EXIT {status}"));
                        return 0;
                    }
                }
            } else if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted
                    && error.raw_os_error() != Some(libc::ECHILD)
                {
                    let _ = send(&mut output, &format!("ERROR {error}"));
                    return 1;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(target_os = "macos")]
fn trace_detach(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: this session owns the attached, stopped PID.
    if unsafe {
        libc::ptrace(
            libc::PT_DETACH,
            pid,
            std::ptr::null_mut::<libc::c_char>(),
            signal,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn capture_output<R: Read + Send + 'static>(
    mut reader: R,
    output: Arc<Mutex<String>>,
    label: &'static str,
) {
    const MAX_OUTPUT_BYTES: usize = 64 * 1024;
    const TRUNCATED: &str = "[earlier output omitted]\n";
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        let mut first_chunk = true;
        loop {
            let count = match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            let mut output = output
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if first_chunk {
                output.push_str(label);
                output.push('\n');
                first_chunk = false;
            }
            output.push_str(&String::from_utf8_lossy(&buffer[..count]));
            if output.len() > MAX_OUTPUT_BYTES {
                let excess = output
                    .len()
                    .saturating_sub(MAX_OUTPUT_BYTES - TRUNCATED.len());
                let boundary = output
                    .char_indices()
                    .find(|(index, _)| *index >= excess)
                    .map(|(index, _)| index)
                    .unwrap_or(output.len());
                output.drain(..boundary);
                if !output.starts_with(TRUNCATED) {
                    output.insert_str(0, TRUNCATED);
                }
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn trace_me() -> io::Result<()> {
    // SAFETY: PTRACE_TRACEME is called only in the freshly spawned child.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<libc::c_void>(),
            0,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn trace_me() -> io::Result<()> {
    // SAFETY: PT_TRACE_ME is called only in the freshly spawned child.
    if unsafe { libc::ptrace(libc::PT_TRACE_ME, 0, std::ptr::null_mut(), 0) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn trace_continue(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: this session owns the traced child PID and it is stopped.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            signal as usize as *mut libc::c_void,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn trace_continue(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: address 1 means continue from the child's current instruction.
    if unsafe { libc::ptrace(libc::PT_CONTINUE, pid, 1_usize as *mut libc::c_char, signal) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn trace_step(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: this session owns the stopped traced child PID.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_SINGLESTEP,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            signal as usize as *mut libc::c_void,
        )
    } == -1
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_native_registers(pid: libc::pid_t) -> io::Result<Vec<(String, u64)>> {
    // SAFETY: user_regs_struct is a plain kernel ABI record written by PTRACE_GETREGS.
    let mut registers: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    // SAFETY: pid is a traced, stopped process and the output buffer is writable.
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGS,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            (&mut registers as *mut libc::user_regs_struct).cast::<libc::c_void>(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(vec![
        ("rax".into(), registers.rax),
        ("rbx".into(), registers.rbx),
        ("rcx".into(), registers.rcx),
        ("rdx".into(), registers.rdx),
        ("rsi".into(), registers.rsi),
        ("rdi".into(), registers.rdi),
        ("rbp".into(), registers.rbp),
        ("rsp".into(), registers.rsp),
        ("rip".into(), registers.rip),
        ("r8".into(), registers.r8),
        ("r9".into(), registers.r9),
        ("r10".into(), registers.r10),
        ("r11".into(), registers.r11),
        ("r12".into(), registers.r12),
        ("r13".into(), registers.r13),
        ("r14".into(), registers.r14),
        ("r15".into(), registers.r15),
        ("eflags".into(), registers.eflags),
    ])
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn read_native_registers(pid: libc::pid_t) -> io::Result<Vec<(String, u64)>> {
    // Linux arm64 NT_PRSTATUS is user_pt_regs: x0-x30, SP, PC, and PSTATE.
    let mut raw = [0_u64; 34];
    let mut registers = libc::iovec {
        iov_base: raw.as_mut_ptr().cast(),
        iov_len: std::mem::size_of_val(&raw),
    };
    // SAFETY: pid is a traced, stopped process; the kernel writes at most the
    // declared register-set length into the initialized buffer.
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            1_usize as *mut libc::c_void, // NT_PRSTATUS
            (&mut registers as *mut libc::iovec).cast::<libc::c_void>(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    if registers.iov_len < std::mem::size_of_val(&raw) {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "kernel returned a short arm64 register set",
        ));
    }
    let mut values = (0..31)
        .map(|index| (format!("x{index}"), raw[index]))
        .collect::<Vec<_>>();
    values.extend([
        ("sp".into(), raw[31]),
        ("pc".into(), raw[32]),
        ("pstate".into(), raw[33]),
    ]);
    Ok(values)
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn send_native_registers(pid: libc::pid_t, output: &mut impl Write) -> io::Result<()> {
    let registers = match read_native_registers(pid) {
        Ok(registers) => registers,
        Err(error) => {
            let message = error.to_string().replace(['\r', '\n'], " ");
            writeln!(output, "REGERR {message}")?;
            return output.flush();
        }
    };
    write!(output, "REGS")?;
    for (name, value) in registers {
        write!(output, " {name}={value:016x}")?;
    }
    writeln!(output)?;
    output.flush()
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn parse_native_registers(line: &str) -> Option<Vec<(String, u64)>> {
    let payload = line.trim().strip_prefix("REGS ")?;
    let mut registers = Vec::new();
    for field in payload.split_whitespace() {
        let (name, value) = field.split_once('=')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return None;
        }
        registers.push((name.to_string(), u64::from_str_radix(value, 16).ok()?));
    }
    (!registers.is_empty()).then_some(registers)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn read_native_memory(pid: libc::pid_t, address: u64, length: usize) -> io::Result<Vec<u8>> {
    if length == 0 || length > 256 || address == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "memory read must be 1–256 bytes at a nonzero address",
        ));
    }
    let mut bytes = vec![0_u8; length];
    let local = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let remote = libc::iovec {
        iov_base: address as usize as *mut libc::c_void,
        iov_len: bytes.len(),
    };
    // SAFETY: both iovecs reference valid buffers for this synchronous read; the target
    // is stopped and ptrace ownership is held by this process or its isolated helper.
    let count = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(count as usize);
    Ok(bytes)
}

#[cfg(target_os = "macos")]
#[link(name = "System")]
extern "C" {
    fn mach_vm_read_overwrite(
        target_task: libc::task_t,
        address: u64,
        size: u64,
        data: u64,
        out_size: *mut u64,
    ) -> libc::kern_return_t;
    fn mach_port_deallocate(task: libc::task_t, name: libc::mach_port_t) -> libc::kern_return_t;
    fn task_threads(
        target_task: libc::task_t,
        threads: *mut *mut libc::mach_port_t,
        count: *mut u32,
    ) -> i32;
    fn thread_get_state(
        thread: libc::thread_act_t,
        flavor: i32,
        state: *mut u32,
        count: *mut u32,
    ) -> i32;
    fn vm_deallocate(target_task: libc::task_t, address: u64, size: u64) -> i32;
}

#[cfg(target_os = "macos")]
fn read_native_registers(pid: libc::pid_t) -> io::Result<Vec<(String, u64)>> {
    let host = unsafe { libc::mach_task_self() };
    let mut task = 0;
    let status = unsafe { libc::task_for_pid(host, pid, &mut task) };
    if status != 0 {
        return Err(io::Error::other(format!(
            "task_for_pid could not obtain the target task port (Mach status 0x{status:x})"
        )));
    }

    let mut threads = std::ptr::null_mut();
    let mut thread_count = 0_u32;
    let status = unsafe { task_threads(task, &mut threads, &mut thread_count) };
    if status != 0 {
        unsafe {
            mach_port_deallocate(host, task);
        }
        return Err(io::Error::other(format!(
            "task_threads failed (Mach status 0x{status:x})"
        )));
    }
    if threads.is_null() || thread_count == 0 {
        if !threads.is_null() {
            unsafe {
                vm_deallocate(host, threads as usize as u64, 0);
            }
        }
        unsafe {
            mach_port_deallocate(host, task);
        }
        return Err(io::Error::other("target task has no readable threads"));
    }

    let thread = unsafe { *threads };
    let mut raw = [0_u64; 40];
    #[cfg(target_arch = "aarch64")]
    let (flavor, state_words) = (6, 68_u32); // ARM_THREAD_STATE64
    #[cfg(target_arch = "x86_64")]
    let (flavor, state_words) = (4, 42_u32); // x86_THREAD_STATE64
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let (flavor, state_words) = {
        let _ = (&mut raw, thread);
        unsafe {
            for index in 0..thread_count {
                mach_port_deallocate(host, *threads.add(index as usize));
            }
            vm_deallocate(
                host,
                threads as usize as u64,
                thread_count as u64 * std::mem::size_of::<libc::mach_port_t>() as u64,
            );
            mach_port_deallocate(host, task);
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native register snapshots support macOS x86_64 and AArch64",
        ));
    };
    let mut count = state_words;
    let state_status =
        unsafe { thread_get_state(thread, flavor, raw.as_mut_ptr().cast::<u32>(), &mut count) };

    unsafe {
        for index in 0..thread_count {
            mach_port_deallocate(host, *threads.add(index as usize));
        }
        vm_deallocate(
            host,
            threads as usize as u64,
            thread_count as u64 * std::mem::size_of::<libc::mach_port_t>() as u64,
        );
        mach_port_deallocate(host, task);
    }
    if state_status != 0 {
        return Err(io::Error::other(format!(
            "thread_get_state failed (Mach status 0x{state_status:x})"
        )));
    }
    if count < state_words {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Mach returned a short thread-state record",
        ));
    }

    #[cfg(target_arch = "x86_64")]
    let registers = {
        let names = [
            "rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip", "rflags", "cs", "fs", "gs",
        ];
        names
            .into_iter()
            .enumerate()
            .map(|(index, name)| (name.to_string(), raw[index]))
            .collect()
    };
    #[cfg(target_arch = "aarch64")]
    let registers = {
        let mut values = (0..29)
            .map(|index| (format!("x{index}"), raw[index]))
            .collect::<Vec<_>>();
        values.extend([
            ("fp".into(), raw[29]),
            ("lr".into(), raw[30]),
            ("sp".into(), raw[31]),
            ("pc".into(), raw[32]),
            ("cpsr".into(), raw[33] as u32 as u64),
        ]);
        values
    };
    Ok(registers)
}

#[cfg(target_os = "macos")]
fn read_native_memory(pid: libc::pid_t, address: u64, length: usize) -> io::Result<Vec<u8>> {
    if length == 0 || length > 256 || address == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "memory read must be 1–256 bytes at a nonzero address",
        ));
    }
    let mut task = 0;
    let status = unsafe { libc::task_for_pid(libc::mach_task_self(), pid, &mut task) };
    if status != 0 {
        return Err(io::Error::other(format!(
            "task_for_pid could not obtain the target task port (Mach status 0x{status:x})"
        )));
    }
    let mut bytes = vec![0_u8; length];
    let mut copied = 0_u64;
    let status = unsafe {
        mach_vm_read_overwrite(
            task,
            address,
            length as u64,
            bytes.as_mut_ptr() as usize as u64,
            &mut copied,
        )
    };
    unsafe {
        mach_port_deallocate(libc::mach_task_self(), task);
    }
    if status != 0 {
        return Err(io::Error::other(format!(
            "mach_vm_read_overwrite failed (Mach status 0x{status:x})"
        )));
    }
    bytes.truncate(copied.min(length as u64) as usize);
    Ok(bytes)
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn send_native_memory(pid: libc::pid_t, address: u64, output: &mut impl Write) -> io::Result<()> {
    let bytes = read_native_memory(pid, address, 128)?;
    write!(output, "MEM {address:016x} ")?;
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)?;
    output.flush()
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn parse_native_memory(line: &str) -> Option<(u64, Vec<u8>)> {
    let payload = line.strip_prefix("MEM ")?;
    let (address, encoded) = payload.split_once(' ')?;
    let address = u64::from_str_radix(address, 16).ok()?;
    if encoded.len() > 512
        || encoded.len() % 2 != 0
        || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..encoded.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some((address, bytes))
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn parse_native_memory_error(line: &str) -> Option<(u64, String)> {
    let payload = line.strip_prefix("MEMERR ")?;
    let (address, code) = payload.split_once(' ')?;
    Some((
        u64::from_str_radix(address, 16).ok()?,
        io::Error::from_raw_os_error(code.parse().ok()?).to_string(),
    ))
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn parse_native_memory_error_text(line: &str) -> Option<(u64, String)> {
    let payload = line.strip_prefix("MEMERRTXT ")?;
    let (address, message) = payload.split_once(' ')?;
    Some((u64::from_str_radix(address, 16).ok()?, message.to_string()))
}

#[cfg(target_os = "macos")]
fn trace_step(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: address 1 means step the stopped traced child from its current instruction.
    if unsafe { libc::ptrace(libc::PT_STEP, pid, 1_usize as *mut libc::c_char, signal) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl NativeSession {
    fn record_event(&mut self, event: String) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events
            .push_back(format!("#{} {event}", self.event_sequence));
        if self.events.len() > 128 {
            self.events.pop_front();
        }
    }

    fn record_exit(&mut self, status: i32) {
        self.step_remaining = 0;
        self.step_target = 0;
        self.step_completed = 0;
        self.memory_snapshot = None;
        self.memory_pending = false;
        self.input_tx = None;
        let status = ExitStatus::from_raw(status);
        let event = if let Some(code) = status.code() {
            format!("Process exited with code {code}")
        } else if let Some(signal) = status.signal() {
            format!("Process terminated by signal {signal}")
        } else {
            "Process exited".to_string()
        };
        self.record_event(event);
    }

    fn record_stop(&mut self, signal: libc::c_int) {
        self.state = State::Paused;
        self.stop_signal = Some(signal);
        self.native_registers.clear();
        self.memory_snapshot = None;
        self.memory_error = None;
        self.memory_pending = false;
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        if !self.attached {
            match read_native_registers(self.pid) {
                Ok(registers) => self.native_registers = registers,
                Err(error) => self.record_event(format!("Register snapshot unavailable: {error}")),
            }
        }
        let name = match signal {
            libc::SIGHUP => "SIGHUP",
            libc::SIGINT => "SIGINT",
            libc::SIGQUIT => "SIGQUIT",
            libc::SIGTRAP => "SIGTRAP",
            libc::SIGSTOP => "SIGSTOP",
            libc::SIGCONT => "SIGCONT",
            libc::SIGALRM => "SIGALRM",
            libc::SIGUSR1 => "SIGUSR1",
            libc::SIGUSR2 => "SIGUSR2",
            libc::SIGPIPE => "SIGPIPE",
            libc::SIGTERM => "SIGTERM",
            libc::SIGBUS => "SIGBUS",
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGILL => "SIGILL",
            libc::SIGABRT => "SIGABRT",
            libc::SIGFPE => "SIGFPE",
            libc::SIGXCPU => "SIGXCPU",
            libc::SIGXFSZ => "SIGXFSZ",
            libc::SIGSYS => "SIGSYS",
            _ => "signal",
        };
        self.stop_reason = Some(format!("{name} ({signal})"));
        self.record_event(format!("Stopped by {name} ({signal})"));
    }

    fn launch(
        program: &Path,
        args: &[OsString],
        environment: &[(OsString, Option<OsString>)],
        working_directory: Option<&Path>,
        start_paused: bool,
    ) -> io::Result<Self> {
        // Resolve even a bare filename against the current directory, bypassing PATH lookup.
        let program = std::path::absolute(program)?;
        let mut command = Command::new(&program);
        command.args(args);
        for (key, value) in environment {
            if let Some(value) = value {
                command.env(key, value);
            } else {
                command.env_remove(key);
            }
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = working_directory {
            command.current_dir(directory);
        }
        if start_paused {
            // SAFETY: the trace-me request is a single syscall in the child.
            // The kernel stops it after exec and before the first target instruction.
            unsafe {
                command.pre_exec(trace_me);
            }
        }
        let mut child = command.spawn()?;
        let input_error = Arc::new(Mutex::new(None));
        let input_tx = child.stdin.take().map(|mut input| {
            let (tx, rx) = mpsc::sync_channel::<String>(32);
            let errors = Arc::clone(&input_error);
            std::thread::spawn(move || {
                while let Ok(line) = rx.recv() {
                    if let Err(error) = input
                        .write_all(line.as_bytes())
                        .and_then(|()| input.write_all(b"\n"))
                        .and_then(|()| input.flush())
                    {
                        *errors
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                            Some(error.to_string());
                        break;
                    }
                }
            });
            tx
        });
        let output = Arc::new(Mutex::new(String::new()));
        if let Some(stdout) = child.stdout.take() {
            capture_output(stdout, Arc::clone(&output), "[stdout]");
        }
        if let Some(stderr) = child.stderr.take() {
            capture_output(stderr, Arc::clone(&output), "[stderr]");
        }
        let mut session = Self {
            pid: child.id() as libc::pid_t,
            child: Some(child),
            attach_helper: None,
            attach_commands: None,
            attach_events: None,
            detach_pending: false,
            attached: false,
            program,
            state: State::Running,
            traced: start_paused,
            output,
            input_tx,
            input_error,
            stop_reason: None,
            stop_signal: None,
            native_registers: Vec::new(),
            memory_snapshot: None,
            memory_error: None,
            memory_pending: false,
            step_remaining: 0,
            step_target: 0,
            step_completed: 0,
            event_sequence: 0,
            events: VecDeque::new(),
        };
        session.record_event(format!("Started process {}", session.pid));
        if start_paused {
            session.wait_for_initial_stop()?;
        }
        Ok(session)
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn attach(pid: libc::pid_t) -> io::Result<Self> {
        if pid <= 1 || pid == unsafe { libc::getpid() } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enter a positive process ID other than Lens itself",
            ));
        }
        #[cfg(target_os = "linux")]
        let pid = linux_thread_group(pid)?.0;
        let executable = std::env::current_exe()?;
        let mut helper = Command::new(executable)
            .arg("--lens-native-attach-helper")
            .arg(pid.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let helper_input = helper
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("attach helper stdin was unavailable"))?;
        let helper_output = helper
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("attach helper stdout was unavailable"))?;
        let output = Arc::new(Mutex::new(String::new()));
        if let Some(stderr) = helper.stderr.take() {
            capture_output(stderr, Arc::clone(&output), "[attach helper]");
        }
        let mut reader = BufReader::new(helper_output);
        let mut initial = String::new();
        if reader.read_line(&mut initial)? == 0 {
            let status = helper
                .wait()
                .ok()
                .and_then(|status| status.code())
                .unwrap_or(-1);
            return Err(io::Error::other(format!("isolated attach helper exited before attaching (status {status}); target may deny tracing or macOS may prohibit access")));
        }
        let initial = match parse_attach_event(&initial) {
            Some(event) => event,
            None => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "attach helper returned an invalid initial status",
                ));
            }
        };
        #[cfg(target_os = "macos")]
        let program = PathBuf::from(format!("<attached process {pid}>"));
        #[cfg(target_os = "linux")]
        let program = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap_or_else(|_| PathBuf::from(format!("<attached process {pid}>")));
        let (state, stop_signal) = match initial {
            AttachEvent::Stopped(signal) => (State::Paused, Some(signal)),
            AttachEvent::Registers(_)
            | AttachEvent::RegisterError(_)
            | AttachEvent::ProcessCreated(_) => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "attach helper returned registers before its initial stop",
                ));
            }
            #[cfg(any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            AttachEvent::Memory(_, _) | AttachEvent::MemoryError(_, _) => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "attach helper returned memory before the session started",
                ));
            }
            AttachEvent::Exited(status) => (State::Exited(ExitStatus::from_raw(status)), None),
            AttachEvent::Error(error) => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(io::Error::other(error));
            }
            AttachEvent::Detached => {
                let _ = helper.wait();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "attach helper detached before the session started",
                ));
            }
        };
        let (commands, command_rx) = mpsc::sync_channel::<String>(32);
        let (event_tx, events) = mpsc::channel::<AttachEvent>();
        std::thread::spawn(move || {
            let mut input = helper_input;
            while let Ok(command) = command_rx.recv() {
                if input
                    .write_all(command.as_bytes())
                    .and_then(|()| input.write_all(b"\n"))
                    .and_then(|()| input.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            let mut reader = reader;
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Some(event) = parse_attach_event(&line) {
                            if event_tx.send(event).is_err() {
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        let _ = event_tx.send(AttachEvent::Error(error.to_string()));
                        break;
                    }
                }
            }
        });
        let mut session = Self {
            child: None,
            attach_helper: Some(helper),
            attach_commands: Some(commands),
            attach_events: Some(events),
            detach_pending: false,
            pid,
            attached: true,
            program,
            state,
            traced: true,
            output,
            input_tx: None,
            input_error: Arc::new(Mutex::new(None)),
            stop_reason: None,
            stop_signal,
            native_registers: Vec::new(),
            memory_snapshot: None,
            memory_error: None,
            memory_pending: false,
            step_remaining: 0,
            step_target: 0,
            step_completed: 0,
            event_sequence: 0,
            events: VecDeque::new(),
        };
        session.record_event(format!("Attached to target PID {pid}"));
        if let Some(signal) = stop_signal {
            session.record_stop(signal);
        } else if let State::Exited(status) = session.state {
            session.record_exit(status.into_raw());
        }
        Ok(session)
    }

    fn live(&self) -> bool {
        matches!(self.state, State::Running | State::Paused)
    }

    fn detach(&mut self) -> io::Result<()> {
        self.poll()?;
        if !self.attached || !self.live() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "detach is only available for a live attached process",
            ));
        }
        if self.attach_commands.is_some() {
            self.detach_pending = true;
            let signal = self
                .stop_signal
                .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
                .unwrap_or(0);
            self.send_attach_command(&format!("DETACH {signal}"))?;
            self.record_event(
                "Detach requested; waiting for the tracer helper to release the target".into(),
            );
            return Ok(());
        }
        if self.state != State::Paused {
            self.signal(libc::SIGSTOP)?;
            let mut status = 0;
            loop {
                // SAFETY: wait only for the PID already owned by this ptrace session.
                let result = unsafe { libc::waitpid(self.pid, &mut status, libc::WUNTRACED) };
                if result == self.pid {
                    if libc::WIFSTOPPED(status) {
                        self.record_stop(libc::WSTOPSIG(status));
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "process exited before it could be detached",
                    ));
                }
                if result == -1 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        let signal = self
            .stop_signal
            .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
            .unwrap_or(0);
        trace_detach(self.pid, signal)?;
        self.traced = false;
        self.state = State::Detached;
        self.step_remaining = 0;
        self.step_target = 0;
        self.step_completed = 0;
        self.record_event("Detached; target process continues without Lens".into());
        Ok(())
    }

    fn wait_for_initial_stop(&mut self) -> io::Result<()> {
        let mut status = 0;
        loop {
            // SAFETY: this session owns the spawned child and a writable status word.
            let result = unsafe { libc::waitpid(self.pid, &mut status, libc::WUNTRACED) };
            if result > 0 {
                if libc::WIFSTOPPED(status) {
                    let signal = libc::WSTOPSIG(status);
                    if self.step_remaining > 0 && signal == libc::SIGTRAP {
                        self.step_completed = self.step_completed.saturating_add(1);
                        self.step_remaining -= 1;
                        if self.step_remaining > 0 {
                            match trace_step(self.pid, 0) {
                                Ok(()) => {
                                    self.stop_signal = None;
                                    self.state = State::Running;
                                    return Ok(());
                                }
                                Err(error) => {
                                    let completed = self.step_completed;
                                    let target = self.step_target;
                                    self.step_remaining = 0;
                                    self.step_target = 0;
                                    self.step_completed = 0;
                                    self.record_stop(signal);
                                    self.record_event(format!("Step sequence stopped after {completed} of {target} steps: {error}"));
                                    return Err(error);
                                }
                            }
                        }
                        let completed = self.step_completed;
                        let target = self.step_target;
                        self.step_remaining = 0;
                        self.step_target = 0;
                        self.step_completed = 0;
                        self.record_stop(signal);
                        self.record_event(format!(
                            "Completed {completed} of {target} requested single steps"
                        ));
                    } else {
                        let completed = self.step_completed;
                        let target = self.step_target;
                        let interrupted = self.step_remaining > 0;
                        self.step_remaining = 0;
                        self.step_target = 0;
                        self.step_completed = 0;
                        self.record_stop(signal);
                        if interrupted {
                            self.record_event(format!("Step sequence interrupted by signal {signal} after {completed} of {target} steps"));
                        }
                    }
                    return Ok(());
                }
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    self.state = State::Exited(ExitStatus::from_raw(status));
                    self.record_exit(status);
                    return Ok(());
                }
                continue;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
    }

    fn poll(&mut self) -> io::Result<()> {
        if !self.live() {
            return Ok(());
        }
        if self.attached {
            let mut stopped = None;
            let mut exited = None;
            let mut detached = false;
            let mut helper_error = None;
            let mut registers = None;
            let mut register_error = None;
            let mut created_processes = Vec::new();
            #[cfg(any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            let mut memory = None;
            #[cfg(any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            let mut memory_error = None;
            if let Some(events) = &self.attach_events {
                loop {
                    match events.try_recv() {
                        Ok(AttachEvent::Stopped(signal)) => stopped = Some(signal),
                        Ok(AttachEvent::Registers(snapshot)) => registers = Some(snapshot),
                        Ok(AttachEvent::RegisterError(error)) => register_error = Some(error),
                        Ok(AttachEvent::ProcessCreated(pid)) => created_processes.push(pid),
                        #[cfg(any(
                            target_os = "macos",
                            all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            )
                        ))]
                        Ok(AttachEvent::Memory(address, bytes)) => memory = Some((address, bytes)),
                        #[cfg(any(
                            target_os = "macos",
                            all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            )
                        ))]
                        Ok(AttachEvent::MemoryError(address, code)) => {
                            memory_error = Some((address, code))
                        }
                        Ok(AttachEvent::Exited(status)) => exited = Some(status),
                        Ok(AttachEvent::Detached) => detached = true,
                        Ok(AttachEvent::Error(error)) => helper_error = Some(error),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => break,
                    }
                }
            }
            for pid in created_processes {
                self.record_event(format!("Following forked child process PID {pid}"));
            }
            if let Some(status) = exited {
                self.state = State::Exited(ExitStatus::from_raw(status));
                self.record_exit(status);
                return Ok(());
            }
            if detached {
                self.state = State::Detached;
                self.traced = false;
                self.detach_pending = false;
                self.memory_snapshot = None;
                self.memory_pending = false;
                self.record_event("Detached; target process continues without Lens".into());
                return Ok(());
            }
            if let Some(error) = helper_error {
                self.state = State::OwnershipLost;
                self.memory_snapshot = None;
                self.memory_pending = false;
                self.record_event(format!("Native attach helper stopped: {error}"));
                return Err(io::Error::other(error));
            }
            if let Some(signal) = stopped {
                if self.step_remaining > 0 && signal == libc::SIGTRAP {
                    self.step_completed += 1;
                    self.step_remaining -= 1;
                    if self.step_remaining > 0 {
                        self.send_attach_command("STEP")?;
                        return Ok(());
                    }
                    self.record_event(format!(
                        "Completed {} of {} requested single steps",
                        self.step_completed, self.step_target
                    ));
                    self.step_remaining = 0;
                    self.step_target = 0;
                    self.step_completed = 0;
                } else if self.step_remaining > 0 {
                    self.record_event(format!(
                        "Step sequence interrupted by signal {signal} after {} of {} steps",
                        self.step_completed, self.step_target
                    ));
                    self.step_remaining = 0;
                    self.step_target = 0;
                    self.step_completed = 0;
                }
                self.record_stop(signal);
                if let Some(snapshot) = registers {
                    self.native_registers = snapshot;
                }
                if let Some(error) = register_error {
                    self.record_event(format!("Register snapshot unavailable: {error}"));
                }
                if self.detach_pending {
                    self.send_attach_command("DETACH")?;
                }
            } else if let Some(snapshot) = registers {
                self.native_registers = snapshot;
            } else if let Some(error) = register_error {
                self.record_event(format!("Register snapshot unavailable: {error}"));
            }
            #[cfg(any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            if let Some((address, bytes)) = memory {
                if stopped.is_none() && self.state == State::Paused {
                    self.memory_snapshot = Some((address, bytes));
                    self.memory_error = None;
                    self.memory_pending = false;
                }
            }
            #[cfg(any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            if let Some((address, code)) = memory_error {
                if stopped.is_none() && self.state == State::Paused {
                    self.memory_snapshot = None;
                    self.memory_error = Some(format!("Read at 0x{address:016x} failed: {code}"));
                    self.memory_pending = false;
                }
            }
            return Ok(());
        }
        let flags = libc::WNOHANG | libc::WUNTRACED | libc::WCONTINUED;
        let mut status = 0;
        loop {
            // SAFETY: a positive PID from spawn and a writable status word.
            let result = unsafe { libc::waitpid(self.pid, &mut status, flags) };
            if result == 0 {
                return Ok(());
            }
            if result > 0 {
                if libc::WIFSTOPPED(status) {
                    self.record_stop(libc::WSTOPSIG(status));
                } else if libc::WIFCONTINUED(status) {
                    self.state = State::Running;
                } else if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    self.state = State::Exited(ExitStatus::from_raw(status));
                    self.record_exit(status);
                }
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                // The PID can be reused once reaped. Disable all further signals.
                self.state = State::OwnershipLost;
                self.record_event("Lost child status ownership; future controls are disabled to avoid a reused PID".into());
            }
            return Err(error);
        }
    }

    fn signal(&mut self, signal: libc::c_int) -> io::Result<()> {
        self.poll()?;
        if !self.live() {
            return Ok(());
        }
        if self.attached {
            return self.send_attach_command(match signal {
                libc::SIGSTOP => "PAUSE",
                libc::SIGKILL => "KILL",
                libc::SIGCONT => "CONTINUE",
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "signal is unsupported for attached native sessions",
                    ))
                }
            });
        }
        // SAFETY: only this session reaps the child. Even if it exits after poll,
        // its positive PID stays reserved until we collect its exit status.
        if unsafe { libc::kill(self.pid, signal) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            self.poll()?;
            if !self.live() {
                return Ok(());
            }
        }
        Err(error)
    }

    fn pause(&mut self) -> io::Result<()> {
        self.signal(libc::SIGSTOP)
    }

    fn resume(&mut self) -> io::Result<()> {
        self.poll()?;
        if !self.live() {
            return Ok(());
        }
        if self.attached {
            let signal = self
                .stop_signal
                .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
                .unwrap_or(0);
            self.send_attach_command(&format!("CONTINUE {signal}"))?;
            self.native_registers.clear();
            self.memory_snapshot = None;
            self.memory_pending = false;
            self.stop_signal = None;
            self.state = State::Running;
            return Ok(());
        }
        if self.traced && self.state == State::Paused {
            let signal = self
                .stop_signal
                .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
                .unwrap_or(0);
            trace_continue(self.pid, signal)?;
            self.native_registers.clear();
            self.memory_snapshot = None;
            self.memory_pending = false;
            self.stop_signal = None;
            self.state = State::Running;
            Ok(())
        } else {
            self.signal(libc::SIGCONT)
        }
    }

    fn step(&mut self, count: u32) -> io::Result<()> {
        self.poll()?;
        if !self.live() || !self.traced || self.state != State::Paused {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "single-step requires a paused native trace session",
            ));
        }
        if !(1..=1000).contains(&count) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "single-step count must be between 1 and 1000",
            ));
        }
        if self.attached {
            self.step_remaining = count;
            self.step_target = count;
            self.step_completed = 0;
            let signal = self
                .stop_signal
                .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
                .unwrap_or(0);
            self.send_attach_command(&format!("STEP {signal}"))?;
            self.stop_signal = None;
            self.state = State::Running;
            return Ok(());
        }
        let signal = self
            .stop_signal
            .filter(|signal| !matches!(*signal, libc::SIGSTOP | libc::SIGTRAP))
            .unwrap_or(0);
        if let Err(error) = trace_step(self.pid, signal) {
            self.step_remaining = 0;
            self.step_target = 0;
            self.step_completed = 0;
            return Err(error);
        }
        self.step_remaining = count;
        self.step_target = count;
        self.step_completed = 0;
        self.stop_signal = None;
        self.state = State::Running;
        Ok(())
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.poll()?;
        if self.traced && !self.attached && self.state == State::Paused {
            // A traced stop can retain a pending SIGKILL until the tracer
            // resumes the child. Deliver it through the tracing interface.
            trace_continue(self.pid, libc::SIGKILL)?;
            self.state = State::Running;
            self.native_registers.clear();
        }
        self.signal(libc::SIGKILL)
    }

    fn send_attach_command(&self, command: &str) -> io::Result<()> {
        self.attach_commands
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "attach helper is unavailable")
            })?
            .try_send(command.to_string())
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "attach helper command queue is full",
                ),
                mpsc::TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "attach helper has exited")
                }
            })
    }

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    fn read_memory(&mut self, address: u64) -> io::Result<()> {
        self.poll()?;
        if self.state != State::Paused {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "memory inspection requires a paused native process",
            ));
        }
        self.memory_snapshot = None;
        self.memory_error = None;
        if self.attached {
            self.send_attach_command(&format!("READ {address:016x}"))?;
            self.memory_pending = true;
            Ok(())
        } else {
            self.memory_snapshot = Some((address, read_native_memory(self.pid, address, 128)?));
            Ok(())
        }
    }

    fn send_line(&self, line: &str) -> io::Result<()> {
        if line.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input line exceeds the 4 KiB limit",
            ));
        }
        let sender = self
            .input_tx
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "child stdin is closed"))?;
        sender
            .try_send(line.to_string())
            .map_err(|error| match error {
                TrySendError::Full(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "child input queue is full; wait for the child to read before sending more",
                ),
                TrySendError::Disconnected(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "child stdin is closed")
                }
            })
    }

    fn close_input(&mut self) {
        if self.input_tx.take().is_some() {
            self.record_event("Closed child stdin".into());
        }
    }
}

fn parse_arguments(input: &str) -> Result<Vec<OsString>, &'static str> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;
    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            started = true;
        } else if ch == '\\' && quote != Some('\'') {
            escaped = true;
            started = true;
        } else if let Some(delimiter) = quote {
            if ch == delimiter {
                quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
            started = true;
        } else if ch.is_whitespace() {
            if started {
                args.push(OsString::from(std::mem::take(&mut current)));
                started = false;
            }
        } else {
            current.push(ch);
            started = true;
        }
    }
    if escaped {
        return Err("Argument list ends with an incomplete escape.");
    }
    if quote.is_some() {
        return Err("Argument list has an unclosed quote.");
    }
    if started {
        args.push(OsString::from(current));
    }
    Ok(args)
}

fn parse_environment(input: &str) -> Result<Vec<(OsString, Option<OsString>)>, &'static str> {
    input
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            if let Some((key, value)) = line.split_once('=') {
                if key.is_empty() || key.contains('\0') || value.contains('\0') {
                    return Err("Environment names cannot be empty; names and values cannot contain NUL characters.");
                }
                Ok((OsString::from(key), Some(OsString::from(value))))
            } else if let Some(key) = line.strip_prefix('-') {
                if key.is_empty() || key.contains('\0') || key.contains('=') {
                    return Err("Environment removals use -NAME and require a valid name.");
                }
                Ok((OsString::from(key), None))
            } else {
                Err("Environment entries use NAME=VALUE to set a value or -NAME to remove one.")
            }
        })
        .collect()
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        if self.attached {
            if self.live() {
                let _ = self.send_attach_command("DETACH");
            }
            self.attach_commands.take();
            if let Some(mut helper) = self.attach_helper.take() {
                let _ = helper.wait();
            }
            return;
        }
        // SIGKILL also works on a paused child. Wait only if this session spawned it.
        if self.terminate().is_ok() && self.live() {
            if let Some(child) = &mut self.child {
                let _ = child.wait();
            }
        }
    }
}

impl NativeDebugger {
    fn control(&mut self, pid: i64, operation: &str, count: u32) -> Result<(), String> {
        let session = self.session.as_mut().ok_or("no native debugger session")?;
        session.poll().map_err(|error| error.to_string())?;
        if i64::from(session.pid) != pid { return Err("debugger process changed".into()); }
        let result = match (operation, session.state) {
            ("pause", State::Running) => session.pause(),
            ("resume", State::Paused) => session.resume(),
            ("step", State::Paused) => session.step(count),
            _ => return Err("operation is unavailable in the current debugger state".into()),
        };
        result.map_err(|error| error.to_string())
    }

    fn snapshot(&self) -> Option<serde_json::Value> {
        use serde_json::json;
        let session = self.session.as_ref()?;
        let state = match session.state {
            State::Running => "running",
            State::Paused => "stopped",
            State::Exited(_) => "exited",
            State::Detached => "detached",
            State::OwnershipLost => "ownership_lost",
        };
        let controls = match session.state {
            State::Running => vec!["pause"],
            State::Paused if session.traced => vec!["resume", "step"],
            State::Paused => vec!["resume"],
            _ => Vec::new(),
        };
        Some(json!({"backend":"native", "state":state, "pid":session.pid,
            "controls":controls,
            "reason":session.stop_reason, "pc":session.native_registers.iter()
                .find(|(name, _)| matches!(name.as_str(), "pc" | "rip" | "eip"))
                .filter(|_| session.state == State::Paused).map(|(_, value)| format!("0x{value:X}")),
            "registers":if session.state == State::Paused {
                session.native_registers.iter().map(|(name, value)| (name, format!("0x{value:X}"))).collect::<Vec<_>>()
            } else { Vec::new() },
            "events":session.events.iter().rev().take(20)
                .map(|event| event.chars().take(512).collect::<String>()).collect::<Vec<_>>() }))
    }
}

impl LensApp {
    pub(crate) fn native_debug_snapshot(&self) -> Option<serde_json::Value> {
        self.native_debugger.snapshot()
    }

    pub(crate) fn native_debug_control(&mut self, pid: i64, operation: &str, count: u32) -> Result<(), String> {
        self.native_debugger.control(pid, operation, count)
    }

    /// Render at the top of the debugger window. True means the native session owns the pane.
    pub(crate) fn native_session_ui(&mut self, ui: &mut egui::Ui) -> bool {
        if self.dbg.is_some() {
            self.native_debugger.consent_for = Weak::new();
            return false;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if self.native_debugger.session.is_none() {
            let mut confirmed = self.native_debugger.attach_confirmed;
            let attach = ui.collapsing("Attach native debugger", |ui| {
                ui.label("Attach requires OS permission and may be restricted by process tracing policy.");
                #[cfg(target_os = "linux")]
                ui.label("Linux attaches all existing process threads from a PID or TID and follows new threads plus fork/vfork child processes.");
                ui.horizontal(|ui| {
                    #[cfg(target_os = "macos")]
                    ui.label("Process ID");
                    #[cfg(target_os = "linux")]
                    ui.label("PID / TID");
                    ui.text_edit_singleline(&mut self.native_debugger.attach_pid);
                });
                if self.native_debugger.attach_pid != self.native_debugger.attach_confirmed_pid {
                    confirmed = false;
                }
                ui.checkbox(&mut confirmed, "I understand, attach to this process");
                if confirmed {
                    self.native_debugger.attach_confirmed_pid = self.native_debugger.attach_pid.clone();
                }
                ui.add_enabled(confirmed, egui::Button::new("Attach to target")).clicked()
            });
            self.native_debugger.attach_confirmed = confirmed;
            if confirmed && attach.body_returned == Some(true) {
                self.native_debugger.attach_confirmed = false;
                let result = self
                    .native_debugger
                    .attach_pid
                    .trim()
                    .parse::<libc::pid_t>()
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "process ID must be a positive integer",
                        )
                    })
                    .and_then(NativeSession::attach);
                match result {
                    Ok(session) => self.native_debugger.session = Some(session),
                    Err(error) => {
                        self.modal_message("Couldn't attach native debugger", error.to_string())
                    }
                }
            }
        }
        let Some(session) = &mut self.native_debugger.session else {
            let Some(bin) = self.loaded().map(|loaded| Arc::clone(&loaded.bin)) else {
                self.native_debugger.consent_for = Weak::new();
                return false;
            };
            // Identity belongs to this load, even if the next file has the same path.
            let current = Arc::downgrade(&bin);
            let mut confirmed = self.native_debugger.consent_for.ptr_eq(&current);
            let launch = ui.collapsing("Native local child", |ui| {
                ui.label(format!("Run {} as a local child process.", bin.path));
                ui.horizontal(|ui| {
                    ui.label("Arguments");
                    ui.text_edit_singleline(&mut self.native_debugger.args)
                        .on_hover_text("Space-separated arguments; single or double quotes group a value. Arguments are passed directly, without a shell.");
                });
                ui.label("Environment (NAME=VALUE or -NAME per line)");
                ui.add(egui::TextEdit::multiline(&mut self.native_debugger.environment).desired_rows(3))
                    .on_hover_text("Set values with NAME=VALUE or remove an inherited variable with -NAME. No shell expansion is used.");
                ui.horizontal(|ui| {
                    ui.label("Working directory");
                    ui.text_edit_singleline(&mut self.native_debugger.working_directory)
                        .on_hover_text("Optional directory used to resolve relative paths in the child process.");
                });
                ui.checkbox(&mut self.native_debugger.start_paused, "Stop at program entry")
                    .on_hover_text("Stop the child before it begins executing the selected program.");
                ui.checkbox(&mut confirmed, "I understand, run it and capture local output");
                ui.add_enabled(confirmed, egui::Button::new("Launch local child"))
                    .clicked()
            });
            self.native_debugger.consent_for = if confirmed {
                current.clone()
            } else {
                Weak::new()
            };
            if confirmed && launch.body_returned == Some(true) {
                self.native_debugger.consent_for = Weak::new();
                let args = parse_arguments(&self.native_debugger.args);
                let environment = parse_environment(&self.native_debugger.environment);
                match args.and_then(|args| environment.map(|environment| (args, environment))) {
                    Ok((args, environment)) => match NativeSession::launch(
                        Path::new(&bin.path),
                        &args,
                        &environment,
                        (!self.native_debugger.working_directory.is_empty())
                            .then(|| Path::new(&self.native_debugger.working_directory)),
                        self.native_debugger.start_paused,
                    ) {
                        Ok(session) => self.native_debugger.session = Some(session),
                        Err(error) => {
                            self.modal_message("Couldn't launch local child", error.to_string())
                        }
                    },
                    Err(error) => {
                        self.modal_message("Couldn't launch local child", error.to_string())
                    }
                }
            }
            return self.native_debugger.session.is_some();
        };

        let mut result = session.poll();
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} · PID {} · {}",
                if session.attached {
                    "Attached target"
                } else {
                    "Local child"
                },
                session.pid,
                session.program.display()
            ));
            if ui.small_button("Copy PID").clicked() {
                ui.ctx().copy_text(session.pid.to_string());
            }
        });
        if !session.native_registers.is_empty() {
            ui.horizontal(|ui| {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                ui.label("General registers · Linux x86_64");
                #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
                ui.label("General registers · Linux AArch64");
                #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
                ui.label("General registers · macOS x86_64");
                #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                ui.label("General registers · macOS AArch64");
                if ui.small_button("Copy registers").clicked() {
                    ui.ctx().copy_text(
                        session
                            .native_registers
                            .iter()
                            .map(|(name, value)| format!("{name} = 0x{value:016x}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
            });
            egui::Grid::new("native-register-snapshot")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    for row in session.native_registers.chunks(3) {
                        for (name, value) in row {
                            ui.monospace(name);
                            ui.monospace(format!("0x{value:016x}"));
                        }
                        for _ in row.len()..3 {
                            ui.label("");
                            ui.label("");
                        }
                        ui.end_row();
                    }
                });
        }
        #[cfg(any(
            target_os = "macos",
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        {
            if self.native_debugger.memory_address.is_empty() {
                let instruction_pointer = if cfg!(target_arch = "aarch64") {
                    "pc"
                } else {
                    "rip"
                };
                if let Some((_, pc)) = session
                    .native_registers
                    .iter()
                    .find(|(name, _)| name == instruction_pointer)
                {
                    self.native_debugger.memory_address = format!("0x{pc:016x}");
                }
            }
            ui.horizontal(|ui| {
                ui.label("Memory address");
                ui.text_edit_singleline(&mut self.native_debugger.memory_address)
                    .on_hover_text("Read up to 128 bytes from a paused native target. Enter a hexadecimal address.");
                let address = self.native_debugger.memory_address.trim()
                    .strip_prefix("0x").or_else(|| self.native_debugger.memory_address.trim().strip_prefix("0X"))
                    .and_then(|value| u64::from_str_radix(value, 16).ok());
                if ui.add_enabled(session.state == State::Paused, egui::Button::new("Read 128 bytes")).clicked() {
                    match address {
                        Some(address) => {
                            if let Err(error) = session.read_memory(address) {
                                session.memory_error = Some(error.to_string());
                            }
                        }
                        None => session.memory_error = Some("Enter a valid hexadecimal address.".into()),
                    }
                }
            });
            if let Some(error) = &session.memory_error {
                ui.label(error);
            }
            if session.memory_pending {
                ui.label("Reading target memory…");
            }
            if let Some((address, bytes)) = &session.memory_snapshot {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "Memory at 0x{address:016x} · {} byte(s) read",
                        bytes.len()
                    ));
                    if ui.small_button("Copy bytes").clicked() {
                        ui.ctx().copy_text(
                            bytes
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<Vec<_>>()
                                .join(" "),
                        );
                    }
                });
                egui::ScrollArea::vertical()
                    .id_salt("native-memory-preview")
                    .max_height(110.0)
                    .show(ui, |ui| {
                        for (line, chunk) in bytes.chunks(16).enumerate() {
                            let hex = chunk
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let ascii = chunk
                                .iter()
                                .map(|byte| {
                                    if byte.is_ascii_graphic() || *byte == b' ' {
                                        *byte as char
                                    } else {
                                        '.'
                                    }
                                })
                                .collect::<String>();
                            ui.monospace(format!(
                                "{:016x}  {hex:<47}  {ascii}",
                                address.saturating_add((line * 16) as u64)
                            ));
                        }
                    });
            }
        }
        if session.live() && !session.attached {
            ui.horizontal(|ui| {
                ui.label("Child input");
                ui.text_edit_singleline(&mut self.native_debugger.input_line)
                    .on_hover_text("Send one line to the child process stdin. Input is queued off the UI thread.");
                if ui.add_enabled(session.input_tx.is_some(), egui::Button::new("Send line")).clicked() {
                    result = session.send_line(&self.native_debugger.input_line);
                    if result.is_ok() { self.native_debugger.input_line.clear(); }
                }
                if ui.add_enabled(session.input_tx.is_some(), egui::Button::new("Close stdin")).clicked() {
                    session.close_input();
                }
            });
        }
        if let Some(error) = session
            .input_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            ui.label(format!("Child input error: {error}"));
        }
        let output = session
            .output
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !output.is_empty() {
            ui.horizontal(|ui| {
                ui.label("Child output (last 64 KiB)");
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(output.clone());
                }
                if ui.small_button("Clear").clicked() {
                    session
                        .output
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clear();
                }
            });
            egui::ScrollArea::vertical()
                .id_salt("native-child-output")
                .max_height(120.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.monospace(output);
                });
        }
        if !session.events.is_empty() {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Process events ({} retained)",
                    session.events.len()
                ));
                if ui.small_button("Copy events").clicked() {
                    ui.ctx().copy_text(
                        session
                            .events
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
                if ui.small_button("Clear events").clicked() {
                    session.events.clear();
                }
            });
            egui::ScrollArea::vertical()
                .id_salt("native-process-events")
                .max_height(72.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for event in session.events.iter().rev().take(8).rev() {
                        ui.monospace(event);
                    }
                });
        }
        let mut restart = false;
        let mut dismiss = false;
        match session.state {
            State::Running | State::Paused => {
                let paused = session.state == State::Paused;
                if let Some(reason) = &session.stop_reason {
                    ui.label(format!("Last stop: {reason}"));
                }
                ui.horizontal(|ui| {
                    ui.label(if paused { "Paused" } else { "Running" });
                    if paused && session.traced {
                        for count in [1, 10, 100, 1000] {
                            let label = if count == 1 { "Step 1".to_string() } else { format!("Step {count}") };
                            if ui.button(label).on_hover_text(format!("Execute up to {count} single-instruction steps without blocking the debugger UI.")).clicked() {
                                result = session.step(count);
                            }
                        }
                    }
                    if session.step_remaining > 0 {
                        ui.label(format!("Stepping {}/{}", session.step_completed, session.step_target));
                    }
                    if paused && ui.button("Resume").clicked() {
                        result = session.resume();
                    }
                    if !paused && ui.button("Pause").clicked() {
                        result = session.pause();
                    }
                    if session.attached && ui.button("Detach").clicked() {
                        result = session.detach();
                    }
                    if ui.button(if session.attached { "Terminate process" } else { "Terminate child" }).clicked() {
                        result = session.terminate();
                    }
                });
                ui.ctx().request_repaint_after(Duration::from_millis(100));
            }
            State::Exited(status) => {
                ui.label(format!("Exited ({status})"));
                if session.child.is_some() {
                    restart = ui.button("Restart with same configuration").clicked();
                }
            }
            State::Detached => {
                ui.label("Detached; the target continues without Lens.");
            }
            State::OwnershipLost => {
                ui.label(if session.attached {
                    "Attach helper status unavailable."
                } else {
                    "Child status unavailable."
                });
            }
        }
        if let Err(error) = result {
            ui.label(format!("Child process error: {error}"));
        }
        if !session.live() && !restart {
            dismiss = ui.button("Dismiss").clicked();
        }
        if restart {
            let program = session.program.clone();
            let args = parse_arguments(&self.native_debugger.args);
            let environment = parse_environment(&self.native_debugger.environment);
            let working_directory = (!self.native_debugger.working_directory.is_empty())
                .then(|| Path::new(&self.native_debugger.working_directory).to_path_buf());
            let start_paused = self.native_debugger.start_paused;
            let launched = args.and_then(|args| environment.map(|environment| (args, environment)));
            match launched {
                Ok((args, environment)) => match NativeSession::launch(
                    &program,
                    &args,
                    &environment,
                    working_directory.as_deref(),
                    start_paused,
                ) {
                    Ok(next) => self.native_debugger.session = Some(next),
                    Err(error) => {
                        self.modal_message("Couldn't restart local child", error.to_string());
                        self.native_debugger.session = None;
                    }
                },
                Err(error) => {
                    self.modal_message("Couldn't restart local child", error.to_string());
                    self.native_debugger.session = None;
                }
            }
        } else if dismiss {
            self.native_debugger.session = None;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn sleeper() -> NativeSession {
        NativeSession::launch(
            Path::new("/bin/sleep"),
            &[OsString::from("60")],
            &[],
            None,
            false,
        )
        .unwrap()
    }

    fn await_state(session: &mut NativeSession, expected: State) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            session.poll().unwrap();
            if session.state == expected {
                return;
            }
            assert!(Instant::now() < deadline, "last state: {:?}", session.state);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn snapshot_reports_stopped_native_child() {
        // Trace the test executable itself, which is an owned local child.
        let executable = std::env::current_exe().unwrap();
        let session = NativeSession::launch(&executable, &[OsString::from("--list")], &[], None, true).unwrap();
        let debugger = NativeDebugger { session: Some(session), ..Default::default() };
        let snapshot = debugger.snapshot().unwrap();
        assert_eq!(snapshot["backend"], "native");
        assert_eq!(snapshot["state"], "stopped");
        assert_eq!(snapshot["controls"], serde_json::json!(["resume", "step"]));
        assert!(snapshot["pid"].as_i64().unwrap() > 0);
        assert!(snapshot["events"].as_array().is_some_and(|events| !events.is_empty()));
        let has_registers = snapshot["registers"].as_array().is_some_and(|registers| !registers.is_empty());
        if has_registers {
            assert!(snapshot["pc"].as_str().is_some());
        } else {
            assert!(snapshot["events"].as_array().unwrap().iter()
                .any(|event| event.as_str().is_some_and(|s| s.contains("Register snapshot unavailable"))));
        }
    }

    #[test]
    fn observes_stop_continue_and_forced_exit() {
        let mut child = sleeper();
        child.pause().unwrap();
        await_state(&mut child, State::Paused);
        child.resume().unwrap();
        await_state(&mut child, State::Running);
        child.terminate().unwrap();
        await_state(
            &mut child,
            State::Exited(ExitStatus::from_raw(libc::SIGKILL)),
        );
    }

    #[test]
    fn agent_control_checks_process_and_state() {
        let child = sleeper();
        let pid = i64::from(child.pid);
        let mut debugger = NativeDebugger { session: Some(child), ..Default::default() };
        assert!(debugger.control(pid + 1, "pause", 1).is_err());
        assert!(debugger.control(pid, "resume", 1).is_err());
        debugger.control(pid, "pause", 1).unwrap();
        await_state(debugger.session.as_mut().unwrap(), State::Paused);
        assert!(debugger.control(pid, "step", 1).is_err());
        debugger.control(pid, "resume", 1).unwrap();
        await_state(debugger.session.as_mut().unwrap(), State::Running);
    }

    #[test]
    fn agent_control_steps_owned_traced_child() {
        let executable = std::env::current_exe().unwrap();
        let child = NativeSession::launch(&executable, &[OsString::from("--list")], &[], None, true).unwrap();
        let pid = i64::from(child.pid);
        let mut debugger = NativeDebugger { session: Some(child), ..Default::default() };
        assert!(debugger.control(pid, "step", 0).is_err());
        debugger.control(pid, "step", 1).unwrap();
        await_state(debugger.session.as_mut().unwrap(), State::Paused);
    }

    #[test]
    fn preserves_natural_exit_across_late_controls() {
        let args = [OsString::from("-c"), OsString::from("exit 7")];
        let mut child =
            NativeSession::launch(Path::new("/bin/sh"), &args, &[], None, false).unwrap();
        let status = State::Exited(ExitStatus::from_raw(7 << 8));
        await_state(&mut child, status);
        child.pause().unwrap();
        child.resume().unwrap();
        child.terminate().unwrap();
        assert_eq!(child.state, status);
    }

    #[test]
    fn dropping_paused_child_reaps_only_that_child() {
        let mut sibling = sleeper();
        let mut child = sleeper();
        child.pause().unwrap();
        await_state(&mut child, State::Paused);
        let pid = child.pid;
        drop(child);
        // SAFETY: query just the former child's PID, without blocking or sending a signal.
        let result = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
        let error = io::Error::last_os_error();
        assert_eq!(result, -1);
        assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
        sibling.poll().unwrap();
        assert_eq!(sibling.state, State::Running);
    }
}
