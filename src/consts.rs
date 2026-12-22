//! Turns magic numbers in call arguments into the names a programmer would have written
//! (`open(path, 0x602)` becomes `open(path, O_RDWR | O_CREAT | O_TRUNC)`), per operating system.

#[derive(Clone, Copy, PartialEq)]
pub enum Os {
    Mac,
    Linux,
    Windows,
}

pub fn os_of(format: &str) -> Os {
    if format.starts_with("Mach-O") { Os::Mac } else if format.starts_with("PE") || format.starts_with("COFF") { Os::Windows } else { Os::Linux }
}

fn flags(n: u64, table: &[(u64, &str)]) -> Option<String> {
    let mut rest = n;
    let mut parts: Vec<String> = vec![];
    for (bit, name) in table {
        if *bit != 0 && rest & bit == *bit {
            parts.push((*name).to_string());
            rest &= !bit;
        }
    }
    if parts.is_empty() {
        return None;
    }
    if rest != 0 {
        parts.push(format!("0x{rest:X}"));
    }
    Some(parts.join(" | "))
}

fn exact(n: u64, table: &[(u64, &str)]) -> Option<String> {
    table.iter().find(|(v, _)| *v == n).map(|(_, s)| s.to_string())
}

const PROT: &[(u64, &str)] = &[(1, "PROT_READ"), (2, "PROT_WRITE"), (4, "PROT_EXEC")];
const SIG_COMMON: &[(u64, &str)] = &[(1, "SIGHUP"), (2, "SIGINT"), (3, "SIGQUIT"), (4, "SIGILL"), (6, "SIGABRT"), (9, "SIGKILL"), (11, "SIGSEGV"), (13, "SIGPIPE"), (14, "SIGALRM"), (15, "SIGTERM")];

/// The symbolic text for argument `idx` (0-based) of `func`, if this is a place where we know what the number means.
pub fn symbolize(os: Os, func: &str, idx: usize, n: i64) -> Option<String> {
    let n = n as u64;
    let f = func.trim_start_matches('_');
    let f = if os == Os::Windows { f.strip_suffix('W').or_else(|| f.strip_suffix('A')).unwrap_or(f) } else { f };
    match (f, idx) {
        ("open", 1) | ("openat", 2) => {
            let mode = match n & 3 { 0 => "O_RDONLY", 1 => "O_WRONLY", _ => "O_RDWR" };
            let extra: &[(u64, &str)] = match os {
                Os::Mac => &[(0x4, "O_NONBLOCK"), (0x8, "O_APPEND"), (0x200, "O_CREAT"), (0x400, "O_TRUNC"), (0x800, "O_EXCL"), (0x100_0000, "O_CLOEXEC")],
                _ => &[(0x40, "O_CREAT"), (0x80, "O_EXCL"), (0x100, "O_NOCTTY"), (0x200, "O_TRUNC"), (0x400, "O_APPEND"), (0x800, "O_NONBLOCK"), (0x10_1000, "O_SYNC"), (0x1000, "O_DSYNC"), (0x4000, "O_DIRECT"), (0x8000, "O_LARGEFILE"), (0x41_0000, "O_TMPFILE"), (0x1_0000, "O_DIRECTORY"), (0x2_0000, "O_NOFOLLOW"), (0x4_0000, "O_NOATIME"), (0x8_0000, "O_CLOEXEC"), (0x20_0000, "O_PATH")],
            };
            let rest = n & !3;
            if rest == 0 { return Some(mode.to_string()); }
            let e = flags(rest, extra)?;
            Some(format!("{mode} | {e}"))
        }
        ("mmap", 2) | ("mprotect", 2) => if n == 0 { Some("PROT_NONE".into()) } else { flags(n, PROT) },
        ("mmap", 3) => {
            let t: &[(u64, &str)] = match os {
                Os::Mac => &[(1, "MAP_SHARED"), (2, "MAP_PRIVATE"), (0x10, "MAP_FIXED"), (0x1000, "MAP_ANON")],
                _ => &[(1, "MAP_SHARED"), (2, "MAP_PRIVATE"), (0x10, "MAP_FIXED"), (0x20, "MAP_ANONYMOUS")],
            };
            flags(n, t)
        }
        ("open", 2) | ("mkdir", 1) | ("chmod", 1) | ("creat", 1) | ("fchmod", 1) if n > 0 && n <= 0o7777 => Some(format!("0{n:o}")),
        ("lseek", 2) | ("fseek", 2) => exact(n, &[(0, "SEEK_SET"), (1, "SEEK_CUR"), (2, "SEEK_END")]),
        ("socket", 0) => exact(n, &[(1, "AF_UNIX"), (2, "AF_INET"), (if os == Os::Mac { 30 } else { 10 }, "AF_INET6")]),
        ("socket", 1) => exact(n & 0xf, &[(1, "SOCK_STREAM"), (2, "SOCK_DGRAM"), (3, "SOCK_RAW")]),
        ("signal", 0) | ("kill", 1) | ("raise", 0) => exact(n, SIG_COMMON).or_else(|| {
            let t: &[(u64, &str)] = if os == Os::Mac { &[(20, "SIGCHLD"), (30, "SIGUSR1"), (31, "SIGUSR2")] } else { &[(17, "SIGCHLD"), (10, "SIGUSR1"), (12, "SIGUSR2")] };
            exact(n, t)
        }),
        ("access", 1) => if n == 0 { Some("F_OK".into()) } else { flags(n, &[(4, "R_OK"), (2, "W_OK"), (1, "X_OK")]) },
        ("renameat2", 4) => if os == Os::Linux { flags(n, &[(1, "RENAME_NOREPLACE"), (2, "RENAME_EXCHANGE"), (4, "RENAME_WHITEOUT")]) } else { None },
        ("unlinkat", 2) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(0x200, "AT_REMOVEDIR")]) } else { None },
        ("faccessat", 3) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(0x100, "AT_SYMLINK_NOFOLLOW"), (0x200, "AT_EACCESS"), (0x1000, "AT_EMPTY_PATH")]) } else { None },
        ("fchownat", 4) | ("execveat", 4) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(0x100, "AT_SYMLINK_NOFOLLOW"), (0x1000, "AT_EMPTY_PATH")]) } else { None },
        ("close_range", 2) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(2, "CLOSE_RANGE_UNSHARE"), (4, "CLOSE_RANGE_CLOEXEC")]) } else { None },
        ("getrandom", 2) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(1, "GRND_NONBLOCK"), (2, "GRND_RANDOM"), (4, "GRND_INSECURE")]) } else { None },
        ("prctl", 0) => if os == Os::Linux { exact(n, &[(1, "PR_SET_PDEATHSIG"), (2, "PR_GET_PDEATHSIG"), (4, "PR_GET_DUMPABLE"), (15, "PR_SET_DUMPABLE"), (16, "PR_GET_NAME"), (22, "PR_SET_NAME"), (38, "PR_SET_NO_NEW_PRIVS"), (39, "PR_GET_NO_NEW_PRIVS"), (47, "PR_SET_SECCOMP")]) } else { None },
        ("ptrace", 0) if os == Os::Linux => exact(n, &[(0, "PTRACE_TRACEME"), (1, "PTRACE_PEEKTEXT"), (2, "PTRACE_PEEKDATA"), (3, "PTRACE_PEEKUSER"), (4, "PTRACE_POKETEXT"), (5, "PTRACE_POKEDATA"), (6, "PTRACE_POKEUSER"), (7, "PTRACE_CONT"), (8, "PTRACE_KILL"), (9, "PTRACE_SINGLESTEP"), (12, "PTRACE_GETREGS"), (13, "PTRACE_SETREGS"), (16, "PTRACE_ATTACH"), (17, "PTRACE_DETACH"), (24, "PTRACE_SYSCALL"), (0x4200, "PTRACE_SETOPTIONS"), (0x4201, "PTRACE_GETEVENTMSG"), (0x4202, "PTRACE_GETSIGINFO"), (0x4203, "PTRACE_SETSIGINFO"), (0x4204, "PTRACE_GETREGSET"), (0x4205, "PTRACE_SETREGSET"), (0x4206, "PTRACE_SEIZE"), (0x4207, "PTRACE_INTERRUPT"), (0x4208, "PTRACE_LISTEN")]),
        ("seccomp", 0) => if os == Os::Linux { exact(n, &[(0, "SECCOMP_SET_MODE_STRICT"), (1, "SECCOMP_SET_MODE_FILTER"), (2, "SECCOMP_GET_ACTION_AVAIL"), (3, "SECCOMP_GET_NOTIF_SIZES")]) } else { None },
        ("seccomp", 1) => if n == 0 { Some("0".into()) } else if os == Os::Linux { flags(n, &[(1, "SECCOMP_FILTER_FLAG_TSYNC"), (2, "SECCOMP_FILTER_FLAG_LOG"), (4, "SECCOMP_FILTER_FLAG_SPEC_ALLOW"), (8, "SECCOMP_FILTER_FLAG_NEW_LISTENER"), (16, "SECCOMP_FILTER_FLAG_TSYNC_ESRCH"), (32, "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV")]) } else { None },
        ("VirtualAlloc", 2) | ("VirtualFree", 2) => flags(n, &[(0x1000, "MEM_COMMIT"), (0x2000, "MEM_RESERVE"), (0x8000, "MEM_RELEASE"), (0x4000, "MEM_DECOMMIT")]),
        ("VirtualAlloc", 3) | ("VirtualProtect", 2) => exact(n, &[(0x01, "PAGE_NOACCESS"), (0x02, "PAGE_READONLY"), (0x04, "PAGE_READWRITE"), (0x10, "PAGE_EXECUTE"), (0x20, "PAGE_EXECUTE_READ"), (0x40, "PAGE_EXECUTE_READWRITE")]),
        ("CreateFile", 1) => flags(n, &[(0x8000_0000, "GENERIC_READ"), (0x4000_0000, "GENERIC_WRITE"), (0x2000_0000, "GENERIC_EXECUTE")]),
        ("CreateFile", 4) => exact(n, &[(1, "CREATE_NEW"), (2, "CREATE_ALWAYS"), (3, "OPEN_EXISTING"), (4, "OPEN_ALWAYS"), (5, "TRUNCATE_EXISTING")]),
        ("CreateToolhelp32Snapshot", 0) => flags(n, &[(0xF, "TH32CS_SNAPALL"), (1, "TH32CS_SNAPHEAPLIST"), (2, "TH32CS_SNAPPROCESS"), (4, "TH32CS_SNAPTHREAD"), (8, "TH32CS_SNAPMODULE"), (0x10, "TH32CS_SNAPMODULE32")]),
        ("OpenProcess", 0) => flags(n, &[(0x2, "PROCESS_CREATE_THREAD"), (0x8, "PROCESS_VM_OPERATION"), (0x10, "PROCESS_VM_READ"), (0x20, "PROCESS_VM_WRITE"), (0x400, "PROCESS_QUERY_INFORMATION"), (0x800, "PROCESS_SUSPEND_RESUME"), (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION")]),
        ("OpenThread", 0) => flags(n, &[(1, "THREAD_TERMINATE"), (2, "THREAD_SUSPEND_RESUME"), (8, "THREAD_GET_CONTEXT"), (0x10, "THREAD_SET_CONTEXT"), (0x20, "THREAD_SET_INFORMATION"), (0x40, "THREAD_QUERY_INFORMATION"), (0x80, "THREAD_SET_THREAD_TOKEN"), (0x100, "THREAD_IMPERSONATE"), (0x200, "THREAD_DIRECT_IMPERSONATION"), (0x800, "THREAD_QUERY_LIMITED_INFORMATION")]),
        ("QueryFullProcessImageName", 1) if os == Os::Windows => exact(n, &[(0, "Win32 image path"), (1, "PROCESS_NAME_NATIVE (device path)")]),
        ("NtQuerySystemInformation", 0) | ("ZwQuerySystemInformation", 0) => exact(n, &[(0, "SystemBasicInformation"), (1, "SystemProcessorInformation"), (2, "SystemPerformanceInformation"), (3, "SystemTimeOfDayInformation"), (5, "SystemProcessInformation"), (6, "SystemCallCountInformation"), (8, "SystemProcessorPerformanceInformation"), (11, "SystemModuleInformation"), (16, "SystemHandleInformation"), (17, "SystemObjectInformation"), (18, "SystemPagefileInformation"), (23, "SystemInterruptInformation"), (33, "SystemExceptionInformation"), (37, "SystemRegistryQuotaInformation"), (45, "SystemLookasideInformation"), (57, "SystemExtendedProcessInformation"), (64, "SystemExtendedHandleInformation"), (88, "SystemProcessIdInformation"), (148, "SystemFullProcessInformation")]),
        ("NtQueryInformationProcess", 1) | ("ZwQueryInformationProcess", 1) => exact(n, &[(0, "ProcessBasicInformation"), (7, "ProcessDebugPort"), (26, "ProcessWow64Information"), (27, "ProcessImageFileName"), (29, "ProcessBreakOnTermination"), (30, "ProcessDebugObjectHandle"), (31, "ProcessDebugFlags")]),
        ("NtQueryInformationThread", 1) | ("ZwQueryInformationThread", 1) | ("NtSetInformationThread", 1) | ("ZwSetInformationThread", 1) => exact(n, &[(0, "ThreadBasicInformation"), (1, "ThreadTimes"), (2, "ThreadPriority"), (3, "ThreadBasePriority"), (4, "ThreadAffinityMask"), (5, "ThreadImpersonationToken"), (9, "ThreadQuerySetWin32StartAddress"), (17, "ThreadHideFromDebugger"), (18, "ThreadBreakOnTermination"), (22, "ThreadIoPriority"), (23, "ThreadCycleTime"), (24, "ThreadPagePriority"), (35, "ThreadSuspendCount")]),
        ("NtQueryVirtualMemory", 2) | ("ZwQueryVirtualMemory", 2) => exact(n, &[(0, "MemoryBasicInformation"), (1, "MemoryWorkingSetInformation"), (2, "MemoryMappedFilenameInformation"), (3, "MemoryRegionInformation"), (4, "MemoryWorkingSetExInformation")]),
        ("VirtualAllocEx", 3) => flags(n, &[(0x1000, "MEM_COMMIT"), (0x2000, "MEM_RESERVE"), (0x8000, "MEM_RELEASE"), (0x4000, "MEM_DECOMMIT")]),
        ("VirtualAllocEx", 5) | ("VirtualProtectEx", 3) => exact(n, &[(0x01, "PAGE_NOACCESS"), (0x02, "PAGE_READONLY"), (0x04, "PAGE_READWRITE"), (0x10, "PAGE_EXECUTE"), (0x20, "PAGE_EXECUTE_READ"), (0x40, "PAGE_EXECUTE_READWRITE")]),
        ("CreateRemoteThread", 5) | ("CreateRemoteThreadEx", 5) => flags(n, &[(4, "CREATE_SUSPENDED"), (0x10000, "STACK_SIZE_PARAM_IS_A_RESERVATION")]),
        ("Sleep", 0) if n == 0xFFFF_FFFF => Some("INFINITE".into()),
        ("WaitForSingleObject", 1) if n == 0xFFFF_FFFF => Some("INFINITE".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_open_flags_per_os() {
        assert_eq!(symbolize(Os::Mac, "_open", 1, 0x602).unwrap(), "O_RDWR | O_CREAT | O_TRUNC");
        assert_eq!(symbolize(Os::Linux, "open", 1, 0x241).unwrap(), "O_WRONLY | O_CREAT | O_TRUNC");
        assert_eq!(symbolize(Os::Linux, "open", 1, 0).unwrap(), "O_RDONLY");
    }

    #[test]
    fn names_memory_and_win32() {
        assert_eq!(symbolize(Os::Linux, "mmap", 2, 7).unwrap(), "PROT_READ | PROT_WRITE | PROT_EXEC");
        assert_eq!(symbolize(Os::Windows, "VirtualAlloc", 3, 0x40).unwrap(), "PAGE_EXECUTE_READWRITE");
        assert_eq!(symbolize(Os::Windows, "CreateFileW", 4, 3).unwrap(), "OPEN_EXISTING");
        assert!(symbolize(Os::Mac, "printf", 0, 5).is_none());
    }
}
