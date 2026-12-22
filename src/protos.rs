//! Function prototypes: a built-in library for libc / POSIX / macOS / Win32 plus the person's own.
//! The decompiler uses them to give calls the right number of arguments, to mark functions that never return,
//! and to print a function's own signature with real types and parameter names.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
#[cfg(test)]
use std::cell::RefCell;

#[derive(Clone, Debug, PartialEq)]
pub struct Proto {
    pub name: String,
    pub ret: String,
    pub params: Vec<(String, String)>, // (type, name)
    pub variadic: bool,
    pub noreturn: bool,
}

impl Proto {
    pub fn signature(&self) -> String {
    let mut ps: Vec<String> = self.params.iter().map(|(t, n)| {
        if n.is_empty() { t.clone() }
        else { crate::dwarf::named_type(t, n) }
    }).collect();
        if self.variadic { ps.push("...".into()); }
        crate::dwarf::function_declaration(&self.ret, &self.name, &if ps.is_empty() { "void".into() } else { ps.join(", ") })
    }
}

const BASE_TYPES: &[&str] = &["void", "int", "char", "short", "long", "float", "double", "unsigned", "signed", "const", "struct", "union", "enum", "size_t", "ssize_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "intptr_t", "uintptr_t", "__int128", "__uint128", "__int128_t", "__uint128_t", "int128_t", "uint128_t", "bool", "BOOL", "BOOLEAN", "CHAR", "UCHAR", "WCHAR", "DWORD", "DWORD32", "DWORD64", "HANDLE", "LPVOID", "LPWSTR", "LPCSTR", "LPCWSTR", "HMODULE", "HRESULT", "LSTATUS", "NTSTATUS", "INT", "UINT", "INT32", "UINT32", "INT64", "UINT64", "ULONG", "ULONG32", "ULONG64", "LONGLONG", "ULONGLONG", "LONG", "LONG32", "LONG64", "WORD", "USHORT", "ATOM", "BYTE", "ACCESS_MASK", "REGSAM", "off_t", "pid_t", "FILE", "va_list", "time_t", "mode_t", "socklen_t"];

fn strip_comments(s: &str) -> String {
    let mut out = String::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') { i += 1; }
            i += 2;
        } else if b[i] == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' { i += 1; }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn tidy(t: String) -> String {
    let mut t = t;
    while t.contains("* *") { t = t.replace("* *", "**"); }
    t.trim().to_string()
}

fn collect_typedefs(decls: &[String]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    for d in decls {
        let d = d.trim();
        if !d.starts_with("typedef ") { continue; }
        let body = d.trim_start_matches("typedef ").trim();
        if let Some(start) = body.find("(*") {
            let Some(end) = body[start + 2..].find(')') else { continue };
            let end = start + 2 + end;
            let name = body[start + 2..end].trim();
            if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') { continue; }
            aliases.insert(name.to_string(), tidy(format!("{} (*){}", body[..start].trim(), body[end + 1..].trim())));
        } else {
            let toks: Vec<&str> = body.split_whitespace().collect();
            if toks.len() >= 2 {
                let name = toks[toks.len() - 1];
                if name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    aliases.insert(name.to_string(), tidy(toks[..toks.len() - 1].join(" ")));
                }
            }
        }
    }
    aliases
}

fn resolve_alias(ty: String, aliases: &HashMap<String, String>) -> String {
    let mut current = ty;
    for _ in 0..8 {
        let Some(next) = aliases.get(current.trim()) else { break };
        if next == &current { break; }
        current = next.clone();
    }
    current
}

fn split_top(s: &str) -> Vec<String> {
    let (mut depth, mut cur, mut out) = (0i32, String::new(), vec![]);
    for c in s.chars() {
        match c {
            '(' => { depth += 1; cur.push(c); }
            ')' => { depth -= 1; cur.push(c); }
            ',' if depth == 0 => { out.push(cur.trim().to_string()); cur.clear(); }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

/// "const char *fmt" -> ("const char *", "fmt")
fn split_param(p: &str, i: usize) -> (String, String) {
    let p = p.trim();
    // C++ reference declarators retain their spelling in debug prototypes.
    if let Some(start) = p.find("(&") {
        if let Some(end) = p[start..].find(')').map(|n| start + n) {
            let declarator = &p[start + 2..end];
            let name = declarator.trim_start_matches('&').trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let mut ty = p.to_string();
                ty.replace_range(end - name.len()..end, "");
                return (ty, name.to_string());
            }
        }
    }
    if let Some(marker) = p.rfind('&') {
        let name = p[marker + 1..].trim();
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return (p[..marker + 1].trim_end().to_string(), name.to_string());
        }
    }
    // An unnamed tagged type has two tokens, with the second naming the
    // type itself rather than a parameter.
    let words: Vec<_> = p.split_whitespace().collect();
    let tagged: Vec<_> = words.iter().copied().filter(|word| !matches!(*word, "const" | "volatile" | "restrict")).collect();
    if tagged.len() == 2 && matches!(tagged[0], "struct" | "union" | "enum") {
        return (p.to_string(), format!("a{}", i + 1));
    }
    // A qualified typedef without a declarator is still a complete type.
    // Keep builtin multiword specifiers such as `long double` intact too.
    if tagged.len() == 1 && words.len() > 1
        && words.iter().any(|word| matches!(*word, "const" | "volatile" | "restrict"))
        && tagged[0].chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return (p.to_string(), format!("a{}", i + 1));
    }
    if matches!(words.as_slice(), ["long", "double"] | ["double", "long"]) {
        return (p.to_string(), format!("a{}", i + 1));
    }
    if p.contains('(') {
        // Normalize `int (*cmp)(int)` into type `int (*)(int)` plus name `cmp`.
        // Keeping the name separate makes signatures and call metadata useful.
        if let Some(start) = p.find("(*") {
            if let Some(end) = p[start + 2..].find(')') {
                let end = start + 2 + end;
                let declarator = &p[start + 2..end];
                let name = declarator.trim_end_matches(char::is_whitespace);
                let name_start = name.rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .map_or(0, |i| i + 1);
                let name = &name[name_start..];
                if !name.is_empty() && !matches!(name, "const" | "volatile" | "restrict")
                    && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    let mut ty = p.to_string();
                    let name_end = start + 2 + name_start + name.len();
                    ty.replace_range(start + 2 + name_start..name_end, "");
                    let ty = ty.replace(" )", ")");
                    return (ty, name.to_string());
                }
            }
        }
        return (p.to_string(), format!("a{}", i + 1));
    }
    let spaced = p.replace('*', " * ");
    let toks: Vec<&str> = spaced.split_whitespace().collect();
    let name_ok = |t: &str| t.chars().all(|c| c.is_alphanumeric() || c == '_') && !t.is_empty();
    if let Some(last) = toks.last() {
        let only_type = toks.len() == 1 || BASE_TYPES.contains(last) && toks.len() < 2;
        if !only_type && name_ok(last) && !BASE_TYPES.contains(last) && !matches!(*last, "*") {
            let ty = toks[..toks.len() - 1].join(" ").replace(" *", "*").replace("* ", "*");
            let ty = ty.replace('*', " *").replace("  ", " ");
            return (ty.trim().replace(" *", " *"), last.to_string());
        }
    }
    (toks.join(" ").replace(" *", "*").replace('*', " *").trim().to_string(), format!("a{}", i + 1))
}

/// Recognize a function whose return type is a function pointer or array pointer.
fn returned_pointer_declaration(d: &str) -> Option<(String, String, String)> {
    let start = d.find("(*").or_else(|| d.find("(&"))?;
    let marker = &d[start + 1..start + 2];
    let tail = &d[start + 2..];
    let open = start + 2 + tail.find('(')?;
    let prefix = d[start + 2..open].trim();
    let name_start = prefix.rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map_or(0, |i| i + 1);
    let name = &prefix[name_start..];
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) { return None; }
    let pointer = &prefix[..name_start];
    if !pointer.chars().all(|c| c == '*' || c == '&' || c.is_ascii_whitespace())
        && !pointer.split_whitespace().all(|s| matches!(s, "*" | "&" | "&&" | "const" | "volatile" | "restrict"))
    { return None; }
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in d[open..].char_indices() {
        if c == '(' { depth += 1; }
        if c == ')' { depth -= 1; if depth == 0 { close = Some(open + i); break; } }
    }
    let close = close?;
    let suffix = d[close + 1..].trim_start().strip_prefix(')')?.trim_start();
    if !suffix.starts_with('(') && !suffix.starts_with('[') { return None; }
    let ret = format!("{} ({marker}{pointer}){suffix}", d[..start].trim());
    Some((name.to_string(), ret, d[open + 1..close].to_string()))
}

/// Parses C-style declarations such as `int open(const char *path, int flags, ...);`. Lines that aren't declarations are skipped.
pub fn parse(text: &str) -> (Vec<Proto>, Vec<String>) {
    let clean = strip_comments(text);
    let declarations: Vec<String> = clean.split(';').map(|d| d.trim().replace('\n', " ")).collect();
    let aliases = collect_typedefs(&declarations);
    let mut out = vec![];
    let mut errs = vec![];
    for d in declarations {
        let mut d = d;
        let mut leading_noret = false;
        for attr in ["__attribute__((noreturn))", "__attribute__((__noreturn__))", "[[noreturn]]", "[[gnu::noreturn]]"] {
            if d.trim_start().starts_with(attr) {
                leading_noret = true;
                d = d.trim_start()[attr.len()..].trim().to_string();
            }
        }
        if d.is_empty() || d.starts_with("typedef") || d.starts_with("struct ") && !d.contains('(') || d.starts_with('#') { continue; }
        if let Some((name, ret, inner)) = returned_pointer_declaration(&d) {
            let mut params = Vec::new();
            let mut variadic = false;
            for (i, p) in split_top(&inner).into_iter().enumerate() {
                if p == "..." { variadic = true; continue; }
                if p == "void" && i == 0 || p.is_empty() { continue; }
                params.push(split_param(&p, params.len()));
            }
            out.push(Proto { name, ret, params, variadic, noreturn: leading_noret });
            continue;
        }
        let Some(open) = d.find('(') else { errs.push(format!("Not a function declaration: {d}")); continue };
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in d.char_indices().skip(open) {
            if c == '(' { depth += 1 } else if c == ')' { depth -= 1; if depth == 0 { close = Some(i); break; } }
        }
        let Some(close) = close else { errs.push(format!("Missing ) in: {d}")); continue };
        let head = d[..open].trim();
        let mut noret = leading_noret || d[close + 1..].contains("noreturn");
        let head: Vec<&str> = head.split_whitespace().filter(|w| {
            if matches!(*w, "noreturn" | "__noreturn" | "_Noreturn" | "__declspec(noreturn)" | "__attribute__((noreturn))" | "__attribute__((__noreturn__))" | "[[noreturn]]" | "[[gnu::noreturn]]") { noret = true; false } else { !matches!(*w, "extern" | "static" | "inline" | "WINAPI" | "__stdcall" | "__cdecl" | "APIENTRY") }
        }).collect();
        let joined = head.join(" ").replace('*', " * ");
        let mut toks: Vec<&str> = joined.split_whitespace().collect();
        let Some(last) = toks.pop() else { errs.push(format!("No name in: {d}")); continue };
        let operator_name = if matches!(last, "new" | "delete" | "new[]" | "delete[]") {
            if toks.last() == Some(&"operator") { toks.pop(); Some(format!("operator {last}")) } else { None }
        } else { None };
        let name = operator_name.as_deref().unwrap_or(last);
        if toks.is_empty() || (!name.starts_with("operator ") && !name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$')) { errs.push(format!("Couldn't read: {d}")); continue; }
        let ret = resolve_alias(toks.join(" ").replace(" *", "*").replace('*', " *").trim().to_string(), &aliases);
        let inner = &d[open + 1..close];
        let mut variadic = false;
        let mut params = vec![];
        for (i, p) in split_top(inner).into_iter().enumerate() {
            if p == "..." { variadic = true; continue; }
            if p == "void" && i == 0 { continue; }
            if p.is_empty() { continue; }
            let (t, n) = split_param(&p, params.len());
            params.push((resolve_alias(tidy(t), &aliases), n));
        }
        out.push(Proto { name: name.to_string(), ret: tidy(ret), params, variadic, noreturn: noret });
    }
    (out, errs)
}

static BUILTIN: OnceLock<HashMap<String, Proto>> = OnceLock::new();
static USER: RwLock<Option<HashMap<String, Proto>>> = RwLock::new(None);
static OVERRIDES: RwLock<Option<HashMap<String, Proto>>> = RwLock::new(None);
#[cfg(test)]
thread_local! {
    static TEST_USER: RefCell<Option<HashMap<String, Proto>>> = const { RefCell::new(None) };
    static TEST_OVERRIDES: RefCell<Option<HashMap<String, Proto>>> = const { RefCell::new(None) };
}

fn builtin() -> &'static HashMap<String, Proto> {
    BUILTIN.get_or_init(|| parse(LIBRARY).0.into_iter().map(|p| (p.name.clone(), p)).collect())
}

pub fn builtin_count() -> usize {
    builtin().len()
}

/// Installs the person's own prototypes (called whenever they change).
pub fn set_user(text: &str) {
    let m: HashMap<String, Proto> = parse(text).0.into_iter().map(|p| (p.name.clone(), p)).collect();
    #[cfg(test)]
    {
        TEST_OVERRIDES.with(|user| *user.borrow_mut() = Some(m.clone()));
        TEST_USER.with(|user| *user.borrow_mut() = Some(m));
        return;
    }
    #[cfg(not(test))]
    {
        if let Ok(mut g) = OVERRIDES.write() { *g = Some(m.clone()); }
        if let Ok(mut g) = USER.write() { *g = Some(m); }
    }
}

/// Keep user annotations separate from debug declarations, which can share
/// names across translation units.
pub fn set_sources(debug: &str, overrides: &str) {
    set_user(&format!("{debug}\n{overrides}"));
    let explicit = parse(overrides).0.into_iter().map(|p| (p.name.clone(), p)).collect();
    #[cfg(test)]
    TEST_OVERRIDES.with(|user| *user.borrow_mut() = Some(explicit));
    #[cfg(not(test))]
    if let Ok(mut g) = OVERRIDES.write() { *g = Some(explicit); }
}

fn find_override(name: &str) -> Option<Proto> {
    let normalized = norm(name);
    #[cfg(test)]
    { TEST_OVERRIDES.with(|user| user.borrow().as_ref().and_then(|m| m.get(name).or_else(|| m.get(&normalized)).cloned())) }
    #[cfg(not(test))]
    { OVERRIDES.read().ok().and_then(|user| user.as_ref().and_then(|m| m.get(name).or_else(|| m.get(&normalized)).cloned())) }
}

fn norm(name: &str) -> String {
    let n = name.trim_start_matches("__imp_").trim_start_matches('_');
    let n = n.split('@').next().unwrap_or(n);
    n.to_string()
}

pub fn find(name: &str) -> Option<Proto> {
    let n = norm(name);
    #[cfg(test)]
    if let Some(p) = TEST_USER.with(|user| user.borrow().as_ref().and_then(|m| m.get(name).or_else(|| m.get(&n)).cloned())) {
        return Some(p);
    }
    if let Ok(g) = USER.read() {
        if let Some(m) = g.as_ref() {
            if let Some(p) = m.get(name).or_else(|| m.get(&n)) {
                return Some(p.clone());
            }
        }
    }
    let b = builtin();
    if let Some(p) = b.get(&n) {
        return Some(p.clone());
    }
    // glibc redirects these public scanf functions to versioned entry points.
    if let Some(base) = n.strip_prefix("isoc99_").or_else(|| n.strip_prefix("isoc23_")) {
        if matches!(base, "scanf" | "fscanf" | "sscanf" | "vscanf" | "vfscanf" | "vsscanf") {
            if let Some(proto) = b.get(base) { return Some(proto.clone()); }
        }
    }
    // Win32 A/W variants: CreateFileW -> CreateFile entry
    if n.len() > 3 && (n.ends_with('W') || n.ends_with('A')) {
        if let Some(p) = b.get(&n[..n.len() - 1]) {
            let mut p = p.clone();
            p.name = n;
            return Some(p);
        }
    }
    None
}

/// Resolve the same signature used by the decompiler for a function entry.
pub fn for_function(bin: &crate::loader::Binary, address: u64, name: &str) -> Option<Proto> {
    find_override(name)
        .or_else(|| bin.debug_function_protos.get(&address).cloned())
        .or_else(|| find(name))
}

pub fn count_builtin_names() -> Vec<String> {
    let mut v: Vec<String> = builtin().keys().cloned().collect();
    v.sort();
    v
}

const LIBRARY: &str = r#"
// ---- Linux eBPF helpers (stable helper IDs; only common base helpers are modeled)
void *bpf_map_lookup_elem(void *map, const void *key); long bpf_map_update_elem(void *map, const void *key, const void *value, uint64_t flags); long bpf_map_delete_elem(void *map, const void *key);
long bpf_probe_read(void *dst, uint32_t size, const void *unsafe_ptr); uint64_t bpf_ktime_get_ns(void); long bpf_trace_printk(const char *fmt, uint32_t fmt_size, ...);
uint32_t bpf_get_prandom_u32(void); uint32_t bpf_get_smp_processor_id(void); long bpf_tail_call(void *ctx, void *map, uint32_t index);
uint64_t bpf_get_current_pid_tgid(void); uint64_t bpf_get_current_uid_gid(void); long bpf_get_current_comm(char *buf, uint32_t size);
long bpf_perf_event_output(void *ctx, void *map, uint64_t flags, void *data, uint32_t size); long bpf_probe_read_str(void *dst, uint32_t size, const void *unsafe_ptr);
long bpf_skb_load_bytes(void *skb, uint32_t offset, void *to, uint32_t len); long bpf_ringbuf_output(void *ringbuf, void *data, uint64_t size, uint64_t flags);
void *bpf_ringbuf_reserve(void *ringbuf, uint64_t size, uint64_t flags); void bpf_ringbuf_submit(void *data, uint64_t flags); void bpf_ringbuf_discard(void *data, uint64_t flags);
uint64_t bpf_ringbuf_query(void *ringbuf, uint64_t flags);
// ---- byte-order intrinsics used by eBPF endian-conversion instructions
uint16_t __builtin_bswap16(uint16_t value); uint32_t __builtin_bswap32(uint32_t value); uint64_t __builtin_bswap64(uint64_t value);
// ---- program entry
int main(int argc, char **argv, char **envp);
// ---- string / memory
void *memcpy(void *dst, const void *src, size_t n); void *memmove(void *dst, const void *src, size_t n);
void *memset(void *s, int c, size_t n); int memcmp(const void *a, const void *b, size_t n); void *memchr(const void *s, int c, size_t n);
int memset_s(void *s, size_t smax, int c, size_t n); void *memccpy(void *dst, const void *src, int c, size_t n);
size_t strlen(const char *s); size_t strnlen(const char *s, size_t n); char *strcpy(char *dst, const char *src); char *strncpy(char *dst, const char *src, size_t n);
// Fortified libc entry points retain the destination size argument.
void *memcpy_chk(void *dst, const void *src, size_t n, size_t dst_size);
void *memmove_chk(void *dst, const void *src, size_t n, size_t dst_size);
void *memset_chk(void *dst, int value, size_t n, size_t dst_size);
char *strcpy_chk(char *dst, const char *src, size_t dst_size);
char *strncpy_chk(char *dst, const char *src, size_t n, size_t dst_size);
char *strcat(char *dst, const char *src); char *strncat(char *dst, const char *src, size_t n); int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n); int strcasecmp(const char *a, const char *b); int strncasecmp(const char *a, const char *b, size_t n);
char *strchr(const char *s, int c); char *strrchr(const char *s, int c); char *strstr(const char *h, const char *n); char *strdup(const char *s);
char *strtok(char *s, const char *delim); size_t strspn(const char *s, const char *accept); size_t strcspn(const char *s, const char *reject);
char *strerror(int errnum); char *strpbrk(const char *s, const char *accept); size_t strlcpy(char *dst, const char *src, size_t n); size_t strlcat(char *dst, const char *src, size_t n);
// ---- stdlib
void *malloc(size_t size); void *calloc(size_t n, size_t size); void *realloc(void *p, size_t size); void free(void *p);
void *reallocarray(void *p, size_t n, size_t size); int posix_memalign(void **out, size_t alignment, size_t size); void *aligned_alloc(size_t alignment, size_t size);
void *operator new(size_t size); void operator delete(void *p); void *operator new[](size_t size); void operator delete[](void *p);
void exit(int status) noreturn; void abort(void) noreturn; void _exit(int status) noreturn; int atexit(void (*fn)(void));
int atoi(const char *s); long atol(const char *s); long strtol(const char *s, char **end, int base); unsigned long strtoul(const char *s, char **end, int base); long long strtoll(const char *s, char **end, int base); unsigned long long strtoull(const char *s, char **end, int base);
long wcstol(const void *s, void **end, int base); unsigned long wcstoul(const void *s, void **end, int base); int getentropy(void *buf, size_t len); unsigned arc4random(void); void arc4random_buf(void *buf, size_t n);
double strtod(const char *s, char **end); double atof(const char *s); char *getenv(const char *name); int setenv(const char *name, const char *value, int overwrite);
int putenv(char *s); int system(const char *cmd); int abs(int x); long labs(long x); int rand(void); void srand(unsigned seed);
void qsort(void *base, size_t n, size_t size, int (*cmp)(const void *, const void *)); void *bsearch(const void *key, const void *base, size_t n, size_t size, int (*cmp)(const void *, const void *));
// ---- stdio
int printf_chk(int flag, const char *fmt, ...); int fprintf_chk(FILE *f, int flag, const char *fmt, ...);
int sprintf_chk(char *buf, int flag, size_t size, const char *fmt, ...);
int snprintf_chk(char *buf, size_t maxlen, int flag, size_t size, const char *fmt, ...);
int asprintf_chk(char **buf, int flag, const char *fmt, ...); int dprintf_chk(int fd, int flag, const char *fmt, ...);
int printf(const char *fmt, ...); int fprintf(FILE *f, const char *fmt, ...); int sprintf(char *buf, const char *fmt, ...); int snprintf(char *buf, size_t n, const char *fmt, ...);
int vprintf(const char *fmt, va_list ap); int vfprintf(FILE *f, const char *fmt, va_list ap); int vsnprintf(char *buf, size_t n, const char *fmt, va_list ap);
int vasprintf(char **buf, const char *fmt, va_list ap); int asprintf(char **buf, const char *fmt, ...); ssize_t getline(char **line, size_t *cap, FILE *f); ssize_t getdelim(char **line, size_t *cap, int delim, FILE *f);
int wprintf(const wchar_t *fmt, ...); int fwprintf(FILE *f, const wchar_t *fmt, ...);
int swprintf(wchar_t *buf, size_t n, const wchar_t *fmt, ...);
int wscanf(const wchar_t *fmt, ...); int fwscanf(FILE *f, const wchar_t *fmt, ...);
int swscanf(const wchar_t *s, const wchar_t *fmt, ...);
int scanf(const char *fmt, ...); int sscanf(const char *s, const char *fmt, ...); int fscanf(FILE *f, const char *fmt, ...);
int puts(const char *s); int putchar(int c); int fputs(const char *s, FILE *f); int fputc(int c, FILE *f); int getchar(void); int fgetc(FILE *f);
char *fgets(char *buf, int n, FILE *f); FILE *fopen(const char *path, const char *mode); int fclose(FILE *f); size_t fread(void *buf, size_t size, size_t n, FILE *f);
size_t fwrite(const void *buf, size_t size, size_t n, FILE *f); size_t fwrite_unlocked(const void *buf, size_t size, size_t n, FILE *f); int fseek(FILE *f, long off, int whence); long ftell(FILE *f); int fflush(FILE *f);
int feof(FILE *f); int ferror(FILE *f); void perror(const char *s); int remove(const char *path); int rename(const char *from, const char *to);
void err(int eval, const char *fmt, ...) noreturn; void errx(int eval, const char *fmt, ...) noreturn; void warn(const char *fmt, ...); void warnx(const char *fmt, ...);
char *setlocale(int cat, const char *loc); int fchmod(int fd, mode_t mode); int rmdir(const char *path); int readlink(const char *path, char *buf, size_t n);
// ---- POSIX
int open(const char *path, int flags, ...); int close(int fd); ssize_t read(int fd, void *buf, size_t n); ssize_t write(int fd, const void *buf, size_t n);
int openat(int dirfd, const char *path, int flags, ...); int openat2(int dirfd, const char *path, const void *how, size_t size);
int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath); int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned flags);
int unlinkat(int dirfd, const char *path, int flags); int faccessat(int dirfd, const char *path, int mode, int flags); int fchownat(int dirfd, const char *path, uid_t owner, gid_t group, int flags);
int execveat(int dirfd, const char *path, char *const argv[], char *const envp[], int flags);
int close_range(unsigned first, unsigned last, unsigned flags); ssize_t getrandom(void *buf, size_t len, unsigned flags);
int prctl(int option, ...); int seccomp(unsigned operation, unsigned flags, void *args);
int pidfd_open(pid_t pid, unsigned flags); int pidfd_send_signal(int pidfd, int signal, const void *info, unsigned flags);
int copy_file_range(int fd_in, long long *off_in, int fd_out, long long *off_out, size_t len, unsigned flags);
ssize_t splice(int fd_in, long long *off_in, int fd_out, long long *off_out, size_t len, unsigned flags);
int landlock_create_ruleset(const void *attr, size_t size, unsigned flags); int landlock_add_rule(int ruleset_fd, int rule_type, const void *rule_attr, unsigned flags); int landlock_restrict_self(int ruleset_fd, unsigned flags);
int pledge(const char *promises, const char *execpromises); int unveil(const char *path, const char *permissions);
ssize_t pread(int fd, void *buf, size_t n, off_t off); ssize_t pwrite(int fd, const void *buf, size_t n, off_t off);
ssize_t readv(int fd, const void *iov, int count); ssize_t writev(int fd, const void *iov, int count); ssize_t pwritev(int fd, const void *iov, int count, off_t offset); ssize_t pwritev2(int fd, const void *iov, int count, off_t offset, int flags);
off_t lseek(int fd, off_t off, int whence); int stat(const char *path, void *st); int fstat(int fd, void *st); int unlink(const char *path); int access(const char *path, int mode);
int mkdir(const char *path, mode_t mode); int chdir(const char *path); char *getcwd(char *buf, size_t n); int dup(int fd); int dup2(int from, int to); int pipe(int fds[2]);
int fchmodat(int dirfd, const char *path, mode_t mode, int flags); int lchmod(const char *path, mode_t mode); int renamex_np(const char *from, const char *to, unsigned flags); int fchown(int fd, uid_t owner, gid_t group); int chown(const char *path, uid_t owner, gid_t group); mode_t umask(mode_t mask);
int mkstemp(char *template); int mkstemps(char *template, int suffixlen); int statx(int dirfd, const char *path, int flags, unsigned mask, void *buf);
pid_t fork(void); pid_t getpid(void); int execve(const char *path, char *const argv[], char *const envp[]); int execv(const char *path, char *const argv[]);
int execvp(const char *file, char *const argv[]); pid_t waitpid(pid_t pid, int *status, int options); int kill(pid_t pid, int sig); unsigned sleep(unsigned s); int usleep(unsigned us);
int posix_spawn(pid_t *pid, const char *path, const void *actions, const void *attr, char *const argv[], char *const envp[]); int posix_spawnp(pid_t *pid, const char *file, const void *actions, const void *attr, char *const argv[], char *const envp[]);
pid_t waitid(int idtype, unsigned id, void *info, int options); int getrusage(int who, void *usage); pid_t setsid(void); pid_t setpgid(pid_t pid, pid_t pgid);
ssize_t process_vm_writev(pid_t pid, const void *local_iov, unsigned long local_count, const void *remote_iov, unsigned long remote_count, unsigned long flags);
ssize_t process_vm_readv(pid_t pid, const void *local_iov, unsigned long local_count, const void *remote_iov, unsigned long remote_count, unsigned long flags);
long ptrace(int request, pid_t pid, void *addr, void *data);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off); int munmap(void *addr, size_t len); int mprotect(void *addr, size_t len, int prot);
void *mmap64(void *addr, size_t len, int prot, int flags, int fd, long long off); void *mremap(void *old_addr, size_t old_size, size_t new_size, int flags, ...);
int madvise(void *addr, size_t len, int advice); int mincore(void *addr, size_t len, unsigned char *vec); int mlock(const void *addr, size_t len); int munlock(const void *addr, size_t len);
int mlockall(int flags); int munlockall(void); int mlock2(const void *addr, size_t len, int flags); int brk(void *addr); void *sbrk(intptr_t increment);
void *valloc(size_t size); void *pvalloc(size_t size); int posix_fadvise(int fd, off_t offset, off_t len, int advice);
int shm_open(const char *name, int flags, mode_t mode); int shm_unlink(const char *name); int shmget(int key, size_t size, int flags);
void *shmat(int shmid, const void *addr, int flags); int shmdt(const void *addr); int shmctl(int shmid, int cmd, void *buf);
int memfd_create(const char *name, unsigned int flags); int memfd_secret(unsigned int flags); int fexecve(int fd, char *const argv[], char *const envp[]);
int fallocate(int fd, int mode, off_t offset, off_t len); int ftruncate(int fd, off_t len);
void *dlopen(const char *path, int mode); void *dlsym(void *h, const char *name); int dlclose(void *h); int ioctl(int fd, unsigned long req, ...);
int dladdr(const void *addr, void *info); char *dlerror(void); void *dlvsym(void *h, const char *name, const char *version);
int fcntl(int fd, int cmd, ...); int isatty(int fd); int getopt(int argc, char *const argv[], const char *opts); uid_t getuid(void); int chmod(const char *path, mode_t mode);
char *realpath(const char *path, char *resolved); int strerror_r(int errnum, char *buf, size_t buflen);
time_t time(time_t *t); int gettimeofday(void *tv, void *tz); int clock_gettime(int clockid, void *tp); int clock_getres(int clockid, void *res); int nanosleep(const void *req, void *rem); int signal(int sig, void *handler); int sigaction(int sig, const void *act, void *old);
int sigprocmask(int how, const void *set, void *old); int sigemptyset(void *set); int sigaddset(void *set, int sig); int raise(int sig); int killpg(int pgrp, int sig);
// ---- sockets
int socket(int domain, int type, int proto); int connect(int fd, const void *addr, socklen_t len); int bind(int fd, const void *addr, socklen_t len); int listen(int fd, int backlog);
int accept(int fd, void *addr, socklen_t *len); ssize_t send(int fd, const void *buf, size_t n, int flags); ssize_t recv(int fd, void *buf, size_t n, int flags);
ssize_t sendto(int fd, const void *buf, size_t n, int flags, const void *addr, socklen_t len); ssize_t recvfrom(int fd, void *buf, size_t n, int flags, void *addr, socklen_t *len);
int setsockopt(int fd, int level, int opt, const void *val, socklen_t len); int getaddrinfo(const char *node, const char *svc, const void *hints, void **res); int select(int n, void *r, void *w, void *e, void *tv);
void freeaddrinfo(void *res); int getnameinfo(const void *addr, socklen_t len, char *host, socklen_t hostlen, char *svc, socklen_t svclen, int flags); const char *inet_ntop(int family, const void *src, char *dst, socklen_t size);
int poll(void *fds, unsigned long nfds, int timeout); int epoll_create1(int flags); int epoll_ctl(int epfd, int op, int fd, void *event); int epoll_wait(int epfd, void *events, int maxevents, int timeout);
// ---- threads
int pthread_create(void *t, const void *attr, void *(*fn)(void *), void *arg); int pthread_join(void *t, void **ret); int pthread_mutex_lock(void *m); int pthread_mutex_unlock(void *m);
int pthread_mutex_init(void *m, const void *attr); void pthread_exit(void *ret) noreturn;
int pthread_cond_init(void *cond, const void *attr); int pthread_cond_wait(void *cond, void *mutex); int pthread_cond_signal(void *cond); int pthread_cond_broadcast(void *cond);
int pthread_rwlock_init(void *lock, const void *attr); int pthread_rwlock_rdlock(void *lock); int pthread_rwlock_wrlock(void *lock); int pthread_rwlock_unlock(void *lock);
int sem_init(void *sem, int shared, unsigned value); int sem_wait(void *sem); int sem_post(void *sem); int sem_destroy(void *sem);
int pthread_attr_init(void *attr); int pthread_attr_destroy(void *attr); int pthread_attr_setstacksize(void *attr, size_t size);
// ---- runtime
void assert_rtn(const char *func, const char *file, int line, const char *expr) noreturn; void stack_chk_fail(void) noreturn; void cxa_throw(void *ex, void *type, void *dtor) noreturn;
void *cxa_allocate_exception(size_t n); void cxa_free_exception(void *exception); int cxa_atexit(void (*fn)(void *), void *arg, void *dso); void *cxa_begin_catch(void *exception); void cxa_end_catch(void); void cxa_rethrow(void) noreturn; void cxa_pure_virtual(void) noreturn; int cxa_guard_acquire(unsigned long long *guard); void cxa_guard_release(unsigned long long *guard); void cxa_guard_abort(unsigned long long *guard); void *cxa_vec_new(size_t count, size_t size, size_t padding, void *ctor, void *dtor); void cxa_vec_delete(void *array, size_t size, size_t padding, void *dtor); void cxa_vec_cleanup(void *array, size_t count, size_t size, void *dtor); void longjmp(void *env, int val) noreturn; int setjmp(void *env);
void cxa_vec_ctor(void *array, size_t count, size_t size, void *ctor); void cxa_vec_dtor(void *array, size_t count, size_t size, void *dtor); void cxa_vec_cleanup2(void *array, size_t count, size_t size, void *dtor);
void *cxa_vec_new2(size_t count, size_t size, size_t padding, void *ctor, void *dtor, void *alloc); void cxa_vec_delete2(void *array, size_t size, size_t padding, void *dtor, void *dealloc);
void *cxa_vec_new3(size_t count, size_t size, size_t padding, void *ctor, void *dtor, void *alloc); void cxa_vec_delete3(void *array, size_t size, size_t padding, void *dtor, void *dealloc);
void cxa_throw_bad_array_new_length(void) noreturn; void cxa_bad_alloc(void) noreturn; void cxa_call_unexpected(void *exception) noreturn;
void objc_msgSend(void *self, const char *sel, ...); void *objc_alloc(void *cls); void *objc_retain(void *o); void objc_release(void *o); void *objc_getClass(const char *name);
void *sel_registerName(const char *name); void CFRelease(const void *cf); const void *CFRetain(const void *cf); void NSLog(void *fmt, ...);
// ---- Win32
HANDLE CreateFile(LPCWSTR name, DWORD access, DWORD share, void *sec, DWORD disp, DWORD flags, HANDLE tmpl); BOOL ReadFile(HANDLE h, LPVOID buf, DWORD n, DWORD *read, void *ov);
BOOL WriteFile(HANDLE h, LPCVOID buf, DWORD n, DWORD *written, void *ov); BOOL WriteFileEx(HANDLE h, LPCVOID buf, DWORD n, void *ov, void *completion); BOOL CloseHandle(HANDLE h); HMODULE LoadLibrary(LPCWSTR name); void *GetProcAddress(HMODULE m, LPCSTR name);
HMODULE GetModuleHandle(LPCWSTR name); LPVOID VirtualAlloc(LPVOID addr, size_t n, DWORD type, DWORD prot); BOOL VirtualFree(LPVOID addr, size_t n, DWORD type);
BOOL VirtualProtect(LPVOID addr, size_t n, DWORD prot, DWORD *old); void ExitProcess(UINT code) noreturn; void ExitThread(DWORD code) noreturn; void Sleep(DWORD ms);
BOOL GetFileSizeEx(HANDLE h, void *size); BOOL SetFilePointerEx(HANDLE h, long long distance, long long *newpos, DWORD method); BOOL ReadFileEx(HANDLE h, LPVOID buf, DWORD n, void *offset, void *complete);
BOOL MoveFileA(LPCSTR from, LPCSTR to); BOOL MoveFileW(LPCWSTR from, LPCWSTR to); BOOL MoveFileExA(LPCSTR from, LPCSTR to, DWORD flags); BOOL MoveFileExW(LPCWSTR from, LPCWSTR to, DWORD flags); BOOL ReplaceFileA(LPCSTR replaced, LPCSTR replacement, LPCSTR backup, DWORD flags, void *exclude, void *reserved); BOOL ReplaceFileW(LPCWSTR replaced, LPCWSTR replacement, LPCWSTR backup, DWORD flags, void *exclude, void *reserved); BOOL SetFileAttributesA(LPCSTR path, DWORD attributes); BOOL SetFileAttributesW(LPCWSTR path, DWORD attributes);
BOOL InternetWriteFile(HANDLE h, const void *buffer, DWORD bytes, DWORD *written); BOOL WinHttpWriteData(HANDLE request, const void *buffer, DWORD bytes, DWORD *written);
int WSASend(uintptr_t socket, const void *buffers, DWORD count, DWORD *bytes_sent, DWORD flags, void *overlapped, void *completion); int WSASendTo(uintptr_t socket, const void *buffers, DWORD count, DWORD *bytes_sent, DWORD flags, const void *address, int address_length, void *overlapped, void *completion);
long CFWriteStreamWrite(void *stream, const uint8_t *buffer, long length); int curl_easy_send(void *curl, const void *buffer, size_t length, size_t *sent);
HANDLE CreateFileMapping(HANDLE h, void *sec, DWORD protect, DWORD high, DWORD low, LPCWSTR name); LPVOID MapViewOfFile(HANDLE map, DWORD access, DWORD high, DWORD low, size_t n); BOOL UnmapViewOfFile(LPVOID addr);
DWORD GetLastError(void); HANDLE CreateThread(void *sec, size_t stack, void *fn, LPVOID arg, DWORD flags, DWORD *id); HANDLE CreateProcess(LPCWSTR app, LPWSTR cmd, void *pa, void *ta, BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, void *si, void *pi);
HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid); LPVOID VirtualAllocEx(HANDLE process, LPVOID addr, size_t size, DWORD type, DWORD prot); BOOL VirtualProtectEx(HANDLE process, LPVOID addr, size_t size, DWORD prot, DWORD *old);
BOOL ReadProcessMemory(HANDLE process, const void *addr, void *buf, size_t size, size_t *read); BOOL WriteProcessMemory(HANDLE process, LPVOID addr, const void *buf, size_t size, size_t *written);
HANDLE CreateToolhelp32Snapshot(DWORD flags, DWORD pid); BOOL Process32FirstW(HANDLE snapshot, void *entry); BOOL Process32NextW(HANDLE snapshot, void *entry); BOOL Process32FirstA(HANDLE snapshot, void *entry); BOOL Process32NextA(HANDLE snapshot, void *entry);
BOOL Module32FirstW(HANDLE snapshot, void *entry); BOOL Module32NextW(HANDLE snapshot, void *entry); BOOL Module32FirstA(HANDLE snapshot, void *entry); BOOL Module32NextA(HANDLE snapshot, void *entry);
BOOL Thread32First(HANDLE snapshot, void *entry); BOOL Thread32Next(HANDLE snapshot, void *entry); HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid); DWORD SuspendThread(HANDLE thread); DWORD ResumeThread(HANDLE thread); BOOL GetThreadContext(HANDLE thread, void *context); DWORD GetThreadId(HANDLE thread); DWORD GetProcessId(HANDLE process);
BOOL EnumProcesses(DWORD *process_ids, DWORD buffer_bytes, DWORD *bytes_needed); BOOL EnumProcessModules(HANDLE process, HANDLE *modules, DWORD buffer_bytes, DWORD *bytes_needed); BOOL EnumProcessModulesEx(HANDLE process, HANDLE *modules, DWORD buffer_bytes, DWORD *bytes_needed, DWORD filter);
DWORD GetModuleBaseNameW(HANDLE process, HANDLE module, uint16_t *name, DWORD size); DWORD GetModuleBaseNameA(HANDLE process, HANDLE module, char *name, DWORD size); DWORD GetModuleFileNameExW(HANDLE process, HANDLE module, uint16_t *name, DWORD size); DWORD GetModuleFileNameExA(HANDLE process, HANDLE module, char *name, DWORD size);
BOOL QueryFullProcessImageNameW(HANDLE process, DWORD flags, uint16_t *name, DWORD *size); BOOL QueryFullProcessImageNameA(HANDLE process, DWORD flags, char *name, DWORD *size);
DWORD GetProcessImageFileNameW(HANDLE process, uint16_t *name, DWORD size); DWORD GetProcessImageFileNameA(HANDLE process, char *name, DWORD size);
HANDLE CreateRemoteThread(HANDLE process, void *sec, size_t stack, void *start, void *arg, DWORD flags, DWORD *id); HANDLE CreateRemoteThreadEx(HANDLE process, void *sec, size_t stack, void *start, void *arg, DWORD flags, void *attrs, DWORD *id);
BOOL QueueUserAPC(void *fn, HANDLE thread, uintptr_t data); BOOL SetThreadContext(HANDLE thread, const void *context);
LONG NtWriteVirtualMemory(HANDLE process, LPVOID addr, const void *buf, size_t size, size_t *written); LONG ZwWriteVirtualMemory(HANDLE process, LPVOID addr, const void *buf, size_t size, size_t *written);
LONG NtWriteFile(HANDLE file, HANDLE event, void *apc_routine, void *apc_context, void *io_status, const void *buffer, ULONG length, void *byte_offset, ULONG *key); LONG ZwWriteFile(HANDLE file, HANDLE event, void *apc_routine, void *apc_context, void *io_status, const void *buffer, ULONG length, void *byte_offset, ULONG *key);
LONG NtCreateThreadEx(HANDLE *thread, DWORD access, void *attrs, HANDLE process, void *start, void *arg, DWORD flags, size_t zero_bits, size_t stack, size_t max_stack, void *attrs2);
LONG NtReadVirtualMemory(HANDLE process, const void *addr, void *buf, size_t size, size_t *read); LONG ZwReadVirtualMemory(HANDLE process, const void *addr, void *buf, size_t size, size_t *read);
LONG NtQueryVirtualMemory(HANDLE process, const void *addr, int info_class, void *info, size_t info_size, size_t *return_size); LONG ZwQueryVirtualMemory(HANDLE process, const void *addr, int info_class, void *info, size_t info_size, size_t *return_size);
LONG NtQueryInformationProcess(HANDLE process, int info_class, void *info, DWORD info_size, DWORD *return_size); LONG ZwQueryInformationProcess(HANDLE process, int info_class, void *info, DWORD info_size, DWORD *return_size);
BOOL CheckRemoteDebuggerPresent(HANDLE process, BOOL *debugger_present); LONG NtSetInformationThread(HANDLE thread, int info_class, const void *info, DWORD info_size); LONG ZwSetInformationThread(HANDLE thread, int info_class, const void *info, DWORD info_size);
LONG NtQueryInformationThread(HANDLE thread, int info_class, void *info, DWORD info_size, DWORD *return_size); LONG ZwQueryInformationThread(HANDLE thread, int info_class, void *info, DWORD info_size, DWORD *return_size);
void OutputDebugStringA(const char *message); void OutputDebugStringW(const uint16_t *message);
LONG NtQuerySystemInformation(int info_class, void *info, DWORD info_size, DWORD *return_size); LONG ZwQuerySystemInformation(int info_class, void *info, DWORD info_size, DWORD *return_size);
LONG NtOpenProcess(HANDLE *process, DWORD access, void *object_attrs, void *client_id); LONG ZwOpenProcess(HANDLE *process, DWORD access, void *object_attrs, void *client_id);
LONG NtClose(HANDLE handle); LONG ZwClose(HANDLE handle); LONG NtDuplicateObject(HANDLE source_process, HANDLE source, HANDLE target_process, HANDLE *target, DWORD access, DWORD attributes, DWORD options); LONG ZwDuplicateObject(HANDLE source_process, HANDLE source, HANDLE target_process, HANDLE *target, DWORD access, DWORD attributes, DWORD options);
LONG NtAllocateVirtualMemory(HANDLE process, LPVOID *base, uintptr_t zero_bits, size_t *size, DWORD type, DWORD prot); LONG NtProtectVirtualMemory(HANDLE process, LPVOID *base, size_t *size, DWORD prot, DWORD *old); LONG NtMapViewOfSection(HANDLE section, HANDLE process, LPVOID *base, uintptr_t zero_bits, size_t commit, uint64_t *offset, size_t *view_size, DWORD inherit, DWORD type, DWORD prot);
LONG NtUnmapViewOfSection(HANDLE process, LPVOID base); LONG ZwUnmapViewOfSection(HANDLE process, LPVOID base);
LONG ZwCreateThreadEx(HANDLE *thread, DWORD access, void *attrs, HANDLE process, void *start, void *arg, DWORD flags, size_t zero_bits, size_t stack, size_t max_stack, void *attrs2);
LONG ZwAllocateVirtualMemory(HANDLE process, LPVOID *base, uintptr_t zero_bits, size_t *size, DWORD type, DWORD prot); LONG ZwProtectVirtualMemory(HANDLE process, LPVOID *base, size_t *size, DWORD prot, DWORD *old); LONG ZwMapViewOfSection(HANDLE section, HANDLE process, LPVOID *base, uintptr_t zero_bits, size_t commit, uint64_t *offset, size_t *view_size, DWORD inherit, DWORD type, DWORD prot);
LONG NtQueueApcThread(HANDLE thread, void *routine, void *arg1, void *arg2, void *arg3); LONG ZwQueueApcThread(HANDLE thread, void *routine, void *arg1, void *arg2, void *arg3);
LONG NtSetContextThread(HANDLE thread, const void *context); LONG ZwSetContextThread(HANDLE thread, const void *context);
LONG NtResumeThread(HANDLE thread, DWORD *previous_suspend_count); LONG ZwResumeThread(HANDLE thread, DWORD *previous_suspend_count);
LONG NtSuspendProcess(HANDLE process); LONG ZwSuspendProcess(HANDLE process); LONG NtResumeProcess(HANDLE process); LONG ZwResumeProcess(HANDLE process);
DWORD WaitForMultipleObjects(DWORD count, const HANDLE *handles, BOOL waitall, DWORD ms); BOOL GetExitCodeProcess(HANDLE h, DWORD *code); BOOL GetExitCodeThread(HANDLE thread, DWORD *code);
LONG RegOpenKeyExA(void *key, const char *subkey, DWORD options, DWORD access, void **result); LONG RegOpenKeyExW(void *key, const uint16_t *subkey, DWORD options, DWORD access, void **result);
LONG RegCreateKeyExA(void *key, const char *subkey, DWORD reserved, char *class_name, DWORD options, DWORD access, void *security, void **result, DWORD *disposition);
LONG RegSetValueExA(void *key, const char *value, DWORD reserved, DWORD type, const uint8_t *data, DWORD size); LONG RegQueryValueExA(void *key, const char *value, DWORD *reserved, DWORD *type, uint8_t *data, DWORD *size);
LONG RegDeleteValueA(void *key, const char *value); LONG RegDeleteKeyA(void *key, const char *subkey); LONG RegDeleteTreeA(void *key, const char *subkey);
LONG RegDeleteKeyExA(void *key, const char *subkey, DWORD access, DWORD reserved); LONG RegDeleteKeyExW(void *key, const uint16_t *subkey, DWORD access, DWORD reserved);
LONG RegEnumKeyExA(void *key, DWORD index, char *name, DWORD *name_length, DWORD *reserved, char *class_name, DWORD *class_length, uint64_t *last_write_time);
LONG RegEnumValueA(void *key, DWORD index, char *value_name, DWORD *value_name_length, DWORD *reserved, DWORD *type, uint8_t *data, DWORD *data_size);
LONG RegGetValueA(void *key, const char *subkey, const char *value_name, DWORD flags, DWORD *type, void *data, DWORD *data_size);
LONG RegQueryInfoKeyA(void *key, char *class_name, DWORD *class_length, DWORD *reserved, DWORD *subkeys, DWORD *max_subkey_length, DWORD *max_class_length, DWORD *values, DWORD *max_value_name_length, DWORD *max_value_data_length, DWORD *security_descriptor_size, uint64_t *last_write_time);
LONG RegQueryInfoKeyW(void *key, uint16_t *class_name, DWORD *class_length, DWORD *reserved, DWORD *subkeys, DWORD *max_subkey_length, DWORD *max_class_length, DWORD *values, DWORD *max_value_name_length, DWORD *max_value_data_length, DWORD *security_descriptor_size, uint64_t *last_write_time);
LONG RegSetKeyValueA(void *key, const char *subkey, const char *value_name, DWORD type, const void *data, DWORD size); LONG RegSetKeyValueW(void *key, const uint16_t *subkey, const uint16_t *value_name, DWORD type, const void *data, DWORD size);
LONG RegOpenCurrentUser(DWORD access, void **result); LONG RegConnectRegistryA(const char *machine, void *key, void **result); LONG RegConnectRegistryW(const uint16_t *machine, void *key, void **result);
LONG RegFlushKey(void *key); LONG RegLoadKeyA(void *key, const char *subkey, const char *file); LONG RegLoadKeyW(void *key, const uint16_t *subkey, const uint16_t *file); LONG RegSaveKeyA(void *key, const char *file, void *security); LONG RegSaveKeyW(void *key, const uint16_t *file, void *security);
LONG NtDeleteKey(void *key); LONG ZwDeleteKey(void *key); LONG NtDeleteValueKey(void *key, void *value_name); LONG ZwDeleteValueKey(void *key, void *value_name);
BOOL OpenProcessToken(HANDLE process, DWORD access, HANDLE *token); BOOL OpenThreadToken(HANDLE thread, DWORD access, BOOL open_as_self, HANDLE *token);
BOOL GetTokenInformation(HANDLE token, int information_class, void *information, DWORD information_length, DWORD *return_length); BOOL SetTokenInformation(HANDLE token, int information_class, const void *information, DWORD information_length);
BOOL AdjustTokenPrivileges(HANDLE token, BOOL disable_all, const void *new_state, DWORD buffer_length, void *previous_state, DWORD *return_length); BOOL AdjustTokenGroups(HANDLE token, BOOL reset_to_default, const void *new_state, DWORD buffer_length, void *previous_state, DWORD *return_length);
BOOL LookupPrivilegeValueA(const char *system, const char *name, void *luid); BOOL LookupPrivilegeValueW(const uint16_t *system, const uint16_t *name, void *luid);
BOOL LookupPrivilegeNameA(const char *system, const void *luid, char *name, DWORD *length); BOOL LookupPrivilegeNameW(const uint16_t *system, const void *luid, uint16_t *name, DWORD *length);
BOOL LookupPrivilegeDisplayNameA(const char *system, const char *name, char *display_name, DWORD *length, DWORD *language_id); BOOL LookupPrivilegeDisplayNameW(const uint16_t *system, const uint16_t *name, uint16_t *display_name, DWORD *length, DWORD *language_id);
BOOL CheckTokenMembership(HANDLE token, void *sid, BOOL *is_member); BOOL CheckTokenMembershipEx(HANDLE token, void *sid, DWORD flags, BOOL *is_member);
BOOL CreateRestrictedToken(HANDLE token, DWORD flags, DWORD disabled_sid_count, const void *disabled_sids, DWORD deleted_privilege_count, const void *deleted_privileges, DWORD restricted_sid_count, const void *restricted_sids, HANDLE *new_token);
BOOL DuplicateToken(HANDLE token, int impersonation_level, HANDLE *new_token); BOOL DuplicateTokenEx(HANDLE token, DWORD access, void *attributes, int impersonation_level, int token_type, HANDLE *new_token);
BOOL ImpersonateLoggedOnUser(HANDLE token); BOOL ImpersonateSelf(int impersonation_level); BOOL RevertToSelf(void); BOOL SetThreadToken(HANDLE *thread, HANDLE token);
BOOL CreateProcessAsUserA(HANDLE token, const char *application, char *command_line, void *process_attributes, void *thread_attributes, BOOL inherit_handles, DWORD flags, void *environment, const char *current_directory, void *startup_info, void *process_info);
BOOL CreateProcessAsUserW(HANDLE token, const uint16_t *application, uint16_t *command_line, void *process_attributes, void *thread_attributes, BOOL inherit_handles, DWORD flags, void *environment, const uint16_t *current_directory, void *startup_info, void *process_info);
BOOL CreateProcessWithTokenW(HANDLE token, DWORD logon_flags, const uint16_t *application, uint16_t *command_line, DWORD flags, void *environment, const uint16_t *current_directory, void *startup_info, void *process_info);
LONG NtOpenProcessToken(HANDLE *token, HANDLE process, DWORD access); LONG ZwOpenProcessToken(HANDLE *token, HANDLE process, DWORD access);
LONG NtOpenThreadToken(HANDLE thread, DWORD access, uint8_t open_as_self, HANDLE *token); LONG ZwOpenThreadToken(HANDLE thread, DWORD access, uint8_t open_as_self, HANDLE *token);
LONG NtQueryInformationToken(HANDLE token, int information_class, void *information, DWORD information_length, DWORD *return_length); LONG ZwQueryInformationToken(HANDLE token, int information_class, void *information, DWORD information_length, DWORD *return_length);
LONG NtSetInformationToken(HANDLE token, int information_class, const void *information, DWORD information_length); LONG ZwSetInformationToken(HANDLE token, int information_class, const void *information, DWORD information_length);
LONG NtAdjustPrivilegesToken(HANDLE token, uint8_t disable_all, const void *new_state, DWORD buffer_length, void *previous_state, DWORD *return_length); LONG ZwAdjustPrivilegesToken(HANDLE token, uint8_t disable_all, const void *new_state, DWORD buffer_length, void *previous_state, DWORD *return_length);
LONG NtDuplicateToken(HANDLE *new_token, HANDLE token, DWORD access, void *attributes, uint8_t effective_only, int token_type); LONG ZwDuplicateToken(HANDLE *new_token, HANDLE token, DWORD access, void *attributes, uint8_t effective_only, int token_type);
LONG NtImpersonateThread(HANDLE thread, HANDLE target_thread, const void *security_quality_of_service); LONG ZwImpersonateThread(HANDLE thread, HANDLE target_thread, const void *security_quality_of_service);
DWORD GetNamedSecurityInfoA(const char *name, DWORD object_type, DWORD security_info, void **owner, void **group, void **dacl, void **sacl, void **descriptor);
DWORD GetNamedSecurityInfoW(const uint16_t *name, DWORD object_type, DWORD security_info, void **owner, void **group, void **dacl, void **sacl, void **descriptor);
DWORD SetNamedSecurityInfoA(char *name, DWORD object_type, DWORD security_info, void *owner, void *group, void *dacl, void *sacl);
DWORD SetNamedSecurityInfoW(uint16_t *name, DWORD object_type, DWORD security_info, void *owner, void *group, void *dacl, void *sacl);
DWORD GetSecurityInfo(HANDLE object, DWORD object_type, DWORD security_info, void **owner, void **group, void **dacl, void **sacl, void **descriptor);
DWORD SetSecurityInfo(HANDLE object, DWORD object_type, DWORD security_info, void *owner, void *group, void *dacl, void *sacl);
DWORD SetEntriesInAclA(DWORD entry_count, const void *entries, void *old_acl, void **new_acl); DWORD SetEntriesInAclW(DWORD entry_count, const void *entries, void *old_acl, void **new_acl);
BOOL AccessCheck(const void *descriptor, HANDLE token, DWORD desired_access, const void *generic_mapping, void *privilege_set, DWORD *privilege_set_length, DWORD *granted_access, BOOL *access_status);
BOOL PrivilegeCheck(HANDLE token, void *required_privileges, BOOL *result);
BOOL InitializeAcl(void *acl, DWORD acl_length, DWORD revision); BOOL IsValidAcl(const void *acl); BOOL GetAclInformation(const void *acl, void *information, DWORD information_length, DWORD information_class); BOOL GetAce(const void *acl, DWORD ace_index, void **ace);
BOOL AddAccessAllowedAce(void *acl, DWORD revision, DWORD access_mask, void *sid); BOOL AddAccessDeniedAce(void *acl, DWORD revision, DWORD access_mask, void *sid);
BOOL AddAccessAllowedAceEx(void *acl, DWORD revision, DWORD flags, DWORD access_mask, void *sid); BOOL AddAccessDeniedAceEx(void *acl, DWORD revision, DWORD flags, DWORD access_mask, void *sid); BOOL DeleteAce(void *acl, DWORD ace_index);
BOOL ConvertStringSecurityDescriptorToSecurityDescriptorA(const char *text, DWORD revision, void **descriptor, DWORD *size); BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(const uint16_t *text, DWORD revision, void **descriptor, DWORD *size);
BOOL ConvertSecurityDescriptorToStringSecurityDescriptorA(const void *descriptor, DWORD revision, DWORD security_info, char **text, DWORD *length); BOOL ConvertSecurityDescriptorToStringSecurityDescriptorW(const void *descriptor, DWORD revision, DWORD security_info, uint16_t **text, DWORD *length);
BOOL ConvertStringSidToSidA(const char *text, void **sid); BOOL ConvertStringSidToSidW(const uint16_t *text, void **sid); BOOL ConvertSidToStringSidA(const void *sid, char **text); BOOL ConvertSidToStringSidW(const void *sid, uint16_t **text);
BOOL GetFileSecurityA(const char *name, DWORD security_info, void *descriptor, DWORD length, DWORD *needed); BOOL GetFileSecurityW(const uint16_t *name, DWORD security_info, void *descriptor, DWORD length, DWORD *needed);
BOOL SetFileSecurityA(const char *name, DWORD security_info, const void *descriptor); BOOL SetFileSecurityW(const uint16_t *name, DWORD security_info, const void *descriptor); BOOL SetKernelObjectSecurity(HANDLE object, DWORD security_info, const void *descriptor);
LONG NtSetSecurityObject(HANDLE object, DWORD security_info, const void *descriptor); LONG ZwSetSecurityObject(HANDLE object, DWORD security_info, const void *descriptor);
BOOL InitializeSecurityDescriptor(void *descriptor, DWORD revision); BOOL IsValidSecurityDescriptor(const void *descriptor); BOOL GetSecurityDescriptorDacl(const void *descriptor, BOOL *present, void **dacl, BOOL *defaulted); BOOL SetSecurityDescriptorDacl(void *descriptor, BOOL present, void *dacl, BOOL defaulted);
BOOL GetSecurityDescriptorOwner(const void *descriptor, void **owner, BOOL *defaulted); BOOL GetSecurityDescriptorGroup(const void *descriptor, void **group, BOOL *defaulted); BOOL SetSecurityDescriptorOwner(void *descriptor, void *owner, BOOL defaulted); BOOL SetSecurityDescriptorGroup(void *descriptor, void *group, BOOL defaulted);
BOOL MakeSelfRelativeSD(const void *absolute_descriptor, void *relative_descriptor, DWORD *size); BOOL MakeAbsoluteSD(const void *relative_descriptor, void *absolute_descriptor, DWORD *absolute_size, void *dacl, DWORD *dacl_size, void *sacl, DWORD *sacl_size, void *owner, DWORD *owner_size, void *group, DWORD *group_size);
void MapGenericMask(DWORD *access_mask, const void *generic_mapping); BOOL CreateWellKnownSid(DWORD sid_type, void *domain_sid, void *sid, DWORD *sid_size); BOOL EqualSid(const void *sid1, const void *sid2);
BOOL InitializeCriticalSection(void *cs); void EnterCriticalSection(void *cs); void LeaveCriticalSection(void *cs); void DeleteCriticalSection(void *cs);
HANDLE CreateEvent(void *sec, BOOL manual, BOOL initial, LPCWSTR name); BOOL SetEvent(HANDLE event); BOOL ResetEvent(HANDLE event); DWORD QueueUserWorkItem(void *fn, void *ctx, DWORD flags);
int MessageBox(HANDLE wnd, LPCWSTR text, LPCWSTR caption, UINT type); HANDLE HeapAlloc(HANDLE heap, DWORD flags, size_t n); BOOL HeapFree(HANDLE heap, DWORD flags, LPVOID p);
HANDLE GetProcessHeap(void); BOOL IsDebuggerPresent(void); DWORD WaitForSingleObject(HANDLE h, DWORD ms); DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable);
DWORD WaitForMultipleObjectsEx(DWORD count, const HANDLE *handles, BOOL waitall, DWORD ms, BOOL alertable); LONG RegOpenKeyEx(HANDLE key, LPCWSTR sub, DWORD opt, DWORD sam, HANDLE *out);
LONG RegCreateKeyExW(void *key, const uint16_t *subkey, DWORD reserved, const uint16_t *class_name, DWORD options, DWORD access, void *security, void **result, DWORD *disposition);
LONG RegSetValueExW(void *key, const uint16_t *value, DWORD reserved, DWORD type, const uint8_t *data, DWORD size); LONG RegQueryValueExW(void *key, const uint16_t *value, DWORD *reserved, DWORD *type, uint8_t *data, DWORD *size);
LONG RegDeleteValueW(void *key, const uint16_t *value); LONG RegDeleteKeyW(void *key, const uint16_t *subkey); LONG RegDeleteTreeW(void *key, const uint16_t *subkey);
LONG RegCloseKey(void *key); LONG RegEnumKeyExW(void *key, DWORD index, uint16_t *name, DWORD *name_length, DWORD *reserved, uint16_t *class_name, DWORD *class_length, uint64_t *last_write_time);
LONG RegEnumValueW(void *key, DWORD index, uint16_t *value_name, DWORD *value_name_length, DWORD *reserved, DWORD *type, uint8_t *data, DWORD *data_size);
LONG RegGetValueW(void *key, LPCWSTR subkey, LPCWSTR value_name, DWORD flags, DWORD *type, void *data, DWORD *data_size);
BOOL CredReadW(LPCWSTR target, DWORD type, DWORD flags, void **credential); BOOL CredWriteW(const void *credential, DWORD flags);
BOOL CredDeleteW(LPCWSTR target, DWORD type, DWORD flags); void CredFree(void *buffer);
void *OpenSCManagerW(const uint16_t *machine, const uint16_t *database, DWORD access);
void *OpenServiceW(void *manager, const uint16_t *service_name, DWORD access);
void *CreateServiceW(void *manager, const uint16_t *name, const uint16_t *display_name, DWORD access, DWORD service_type, DWORD start_type, DWORD error_control, const uint16_t *path, const uint16_t *group, DWORD *tag, const uint16_t *dependencies, const uint16_t *account, const uint16_t *password);
BOOL StartServiceW(void *service, DWORD argc, const uint16_t **argv); BOOL ChangeServiceConfigW(void *service, DWORD service_type, DWORD start_type, DWORD error_control, const uint16_t *path, const uint16_t *group, DWORD *tag, const uint16_t *dependencies, const uint16_t *account, const uint16_t *password, const uint16_t *display_name);
BOOL DeleteService(void *service); BOOL CloseServiceHandle(void *service);
BOOL ControlService(void *service, DWORD control, void *status); BOOL QueryServiceConfigW(void *service, void *config, DWORD size, DWORD *needed);
BOOL QueryServiceStatusEx(void *service, DWORD level, void *status, DWORD size, DWORD *needed); BOOL ChangeServiceConfig2W(void *service, DWORD level, void *info);
BOOL StartServiceCtrlDispatcherW(const void *service_table); LONG NtLoadDriver(const uint16_t *service_name); LONG ZwLoadDriver(const uint16_t *service_name);
void *WinHttpOpen(const uint16_t *agent, DWORD access_type, const uint16_t *proxy, const uint16_t *bypass, DWORD flags);
void *WinHttpConnect(void *session, const uint16_t *server, WORD port, DWORD reserved);
void *WinHttpOpenRequest(void *connection, const uint16_t *verb, const uint16_t *object, const uint16_t *version, const uint16_t *referrer, const uint16_t **accept_types, DWORD flags);
BOOL WinHttpSendRequest(void *request, const uint16_t *headers, DWORD headers_length, void *optional, DWORD optional_length, DWORD total_length, uintptr_t context);
BOOL WinHttpReceiveResponse(void *request, void *reserved); BOOL WinHttpReadData(void *request, void *buffer, DWORD bytes_to_read, DWORD *bytes_read); BOOL WinHttpCloseHandle(void *handle);
void *InternetOpenW(LPCWSTR agent, DWORD access_type, LPCWSTR proxy, LPCWSTR proxy_bypass, DWORD flags);
void *InternetOpenA(LPCSTR agent, DWORD access_type, LPCSTR proxy, LPCSTR proxy_bypass, DWORD flags);
void *InternetConnectW(void *internet, LPCWSTR server, WORD port, LPCWSTR username, LPCWSTR password, DWORD service, DWORD flags, uintptr_t context);
void *InternetConnectA(void *internet, LPCSTR server, WORD port, LPCSTR username, LPCSTR password, DWORD service, DWORD flags, uintptr_t context);
void *HttpOpenRequestW(void *connection, LPCWSTR verb, LPCWSTR object, LPCWSTR version, LPCWSTR referrer, const uint16_t **accept_types, DWORD flags, uintptr_t context);
void *HttpOpenRequestA(void *connection, LPCSTR verb, LPCSTR object, LPCSTR version, LPCSTR referrer, const char **accept_types, DWORD flags, uintptr_t context);
BOOL HttpSendRequestW(void *request, LPCWSTR headers, DWORD headers_length, void *optional, DWORD optional_length);
BOOL HttpSendRequestA(void *request, LPCSTR headers, DWORD headers_length, void *optional, DWORD optional_length);
void *InternetOpenUrlW(void *internet, LPCWSTR url, LPCWSTR headers, DWORD headers_length, DWORD flags, uintptr_t context);
void *InternetOpenUrlA(void *internet, LPCSTR url, LPCSTR headers, DWORD headers_length, DWORD flags, uintptr_t context);
BOOL InternetReadFile(void *handle, void *buffer, DWORD bytes_to_read, DWORD *bytes_read);
BOOL InternetSetOptionW(void *handle, DWORD option, void *buffer, DWORD buffer_length); BOOL InternetQueryOptionW(void *handle, DWORD option, void *buffer, DWORD *buffer_length);
BOOL InternetSetOptionA(void *handle, DWORD option, void *buffer, DWORD buffer_length); BOOL InternetQueryOptionA(void *handle, DWORD option, void *buffer, DWORD *buffer_length);
BOOL InternetCloseHandle(void *handle); HRESULT URLDownloadToFileW(void *caller, LPCWSTR url, LPCWSTR file_name, DWORD reserved, void *callback);
HRESULT URLDownloadToFileA(void *caller, const char *url, const char *file_name, DWORD reserved, void *callback);
HRESULT URLDownloadToCacheFileA(void *caller, const char *url, char *file_name, DWORD buffer_length, DWORD reserved, void *callback);
HRESULT URLDownloadToCacheFileW(void *caller, LPCWSTR url, LPWSTR file_name, DWORD buffer_length, DWORD reserved, void *callback);
void *curl_easy_init(void); int curl_easy_setopt(void *curl, int option, ...); int curl_easy_perform(void *curl); int curl_easy_getinfo(void *curl, int info, ...); void curl_easy_cleanup(void *curl); const char *curl_easy_strerror(int code);
void *SSL_new(void *context); void SSL_free(void *ssl); int SSL_connect(void *ssl); int SSL_accept(void *ssl); int SSL_shutdown(void *ssl);
int SSL_read(void *ssl, void *buffer, int size); int SSL_write(void *ssl, const void *buffer, int size);
int SSL_read_ex(void *ssl, void *buffer, size_t size, size_t *read_bytes); int SSL_write_ex(void *ssl, const void *buffer, size_t size, size_t *written_bytes);
int SSL_get_error(const void *ssl, int result); int SSL_set_fd(void *ssl, int fd);
int WSAStartup(WORD ver, void *data); int closesocket(int s);
int task_for_pid(unsigned target_task, int pid, unsigned *task);
int mach_vm_read(unsigned target_task, uint64_t address, uint64_t size, uint64_t *data, unsigned *data_count);
int mach_vm_read_overwrite(unsigned target_task, uint64_t address, uint64_t size, uint64_t data, uint64_t *data_size);
int mach_vm_write(unsigned target_task, uint64_t address, const void *data, uint32_t data_count);
int mach_vm_allocate(unsigned target_task, uint64_t *address, uint64_t size, int flags);
int mach_vm_map(unsigned target_task, uint64_t *address, uint64_t size, uint64_t mask, int flags, unsigned object, uint64_t offset, int copy, int cur_protection, int max_protection, int inheritance);
int mach_vm_protect(unsigned target_task, uint64_t address, uint64_t size, int set_maximum, int new_protection);
int mach_vm_region(unsigned target_task, uint64_t *address, uint64_t *size, int flavor, void *info, unsigned *info_count, unsigned *object_name);
int task_info(unsigned task, int flavor, void *info, unsigned *info_count);
int task_suspend(unsigned task); int task_resume(unsigned task); int task_terminate(unsigned task);
int thread_suspend(unsigned thread); int thread_resume(unsigned thread); int thread_terminate(unsigned thread);
int thread_create_running(unsigned target_task, unsigned *thread, int flavor, const void *state, unsigned count);
int thread_set_state(unsigned thread, int flavor, const void *state, unsigned count);
// ---- Objective-C runtime and dyld
void *objc_getMetaClass(const char *name); void *objc_getProtocol(const char *name);
void *objc_allocateClassPair(void *superclass, const char *name, size_t extra_bytes); void objc_registerClassPair(void *cls); void objc_disposeClassPair(void *cls);
void *class_getSuperclass(void *cls); const char *class_getName(void *cls); void *class_getInstanceMethod(void *cls, void *selector); void *class_getClassMethod(void *cls, void *selector);
void *class_copyMethodList(void *cls, unsigned int *count); void *class_getInstanceVariable(void *cls, const char *name); void *class_copyIvarList(void *cls, unsigned int *count);
void *method_getName(void *method); const char *method_getTypeEncoding(void *method); char *method_copyReturnType(void *method); void method_getReturnType(void *method, char *buffer, size_t size);
const char *sel_getName(void *selector); void *sel_getUid(const char *name);
void *objc_autorelease(void *object); void *objc_autoreleasePoolPush(void); void objc_autoreleasePoolPop(void *pool);
void objc_storeStrong(void **slot, void *value); void *objc_retainAutoreleasedReturnValue(void *object); void *objc_unsafeClaimAutoreleasedReturnValue(void *object);
void *objc_retainAutorelease(void *object); void *objc_retainAutoreleaseReturnValue(void *object); void *objc_retainBlock(void *block);
void *objc_getAssociatedObject(void *object, const void *key); void objc_setAssociatedObject(void *object, const void *key, void *value, uintptr_t policy);
int dyld_image_count(void); const char *dyld_get_image_name(unsigned int image); const void *dyld_get_image_header(unsigned int image); intptr_t dyld_get_image_vmaddr_slide(unsigned int image);
void dyld_register_func_for_add_image(void (*callback)(const void *, intptr_t)); void dyld_register_func_for_remove_image(void (*callback)(const void *, intptr_t));
bool dlopen_preflight(const char *path);
"#;

/// Replaces whole-word occurrences of `from` in `text`.
pub fn replace_word(text: &str, from: &str, to: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let b = text.as_bytes();
    let f = from.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hit = b[i..].starts_with(f)
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
            && b.get(i + f.len()).map(|c| !(c.is_ascii_alphanumeric() || *c == b'_')).unwrap_or(true);
        if hit {
            out.push_str(to);
            i += f.len();
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn unnamed_tagged_parameters_keep_the_type() {
        for ty in ["struct LensFloatPair", "const struct Item", "union Value", "enum Mode",
            "const ItemAlias", "ItemAlias volatile", "long double"] {
            assert_eq!(super::split_param(ty, 0), (ty.to_string(), "a1".to_string()));
        }
        assert_eq!(super::split_param("struct Item value", 0), ("struct Item".into(), "value".into()));
        assert_eq!(super::split_param("const ItemAlias value", 0), ("const ItemAlias".into(), "value".into()));
        assert_eq!(super::split_param("long double value", 0), ("long double".into(), "value".into()));
    }
    #[test]
    fn callback_return_declarations_round_trip() {
        let declarations = [
            "int (*factory(int value))(int);",
            "int (**factory(void))(int);",
            "const int (*row(int index))[4];",
        ];
        for declaration in declarations {
            let (protos, errors) = super::parse(declaration);
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(protos.len(), 1);
            let signature = protos[0].signature();
            let (reparsed, errors) = super::parse(&format!("{signature};"));
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(reparsed, protos, "{signature}");
        }
    }

    #[test]
    fn nested_callback_parameter_retains_pointer_depth() {
        let (protos, errors) = super::parse("void install(int (**slot)(int), int (* const *other)(int));");
        assert!(errors.is_empty());
        assert_eq!(protos[0].params[0], ("int (**)(int)".into(), "slot".into()));
        assert_eq!(protos[0].params[1], ("int (* const *)(int)".into(), "other".into()));
        assert_eq!(protos[0].signature(), "void install(int (**slot)(int), int (* const *other)(int))");
    }
    use super::*;

    #[test]
    fn parses_prototypes() {
        let (p, e) = parse("int open(const char *path, int flags, ...); void exit(int s) noreturn; char *strdup(const char *);");
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(p[0].name, "open");
        assert_eq!(p[0].params.len(), 2);
        assert_eq!(p[0].params[0].1, "path");
        assert!(p[0].variadic);
        assert!(p[1].noreturn);
        assert_eq!(p[2].params[0].0.replace(' ', ""), "constchar*");
    }

    #[test]
    fn preserves_cpp_reference_declarators() {
        let (p, errors) = parse("const int & fetch(const int &value, int &&other, int (&rows)[4], int (&callback)(int));");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(p[0].ret, "const int &");
        assert_eq!(p[0].params, vec![
            ("const int &".into(), "value".into()), ("int &&".into(), "other".into()),
            ("int (&)[4]".into(), "rows".into()), ("int (&)(int)".into(), "callback".into()),
        ]);
        assert_eq!(p[0].signature(), "const int & fetch(const int &value, int &&other, int (&rows)[4], int (&callback)(int))");
        assert_eq!(crate::dwarf::abi_type("int (&&)[4]"), "int (*)[4]");
    }

    #[test]
    fn preserves_named_function_pointer_parameters() {
        let (p, e) = parse("void register_cb(int (*callback)(int, void *));");
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(p[0].params[0].1, "callback");
        assert_eq!(p[0].signature(), "void register_cb(int (*callback)(int, void *))");
    }

    #[test]
    fn resolves_function_pointer_typedef_parameters() {
        let (p, e) = parse("typedef int (*callback_t)(int, void *); typedef callback_t callback_alias_t; void register_cb(callback_alias_t cb); callback_t get_cb(void);");
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(p[0].params[0].0, "int (*)(int, void *)");
        assert_eq!(p[1].ret, "int (*)(int, void *)");
    }

    #[test]
    fn parses_common_noreturn_attributes() {
        let (p, e) = parse("__attribute__((noreturn)) void die(void); [[noreturn]] void halt(void); __attribute__((__noreturn__)) void abort2(void); [[gnu::noreturn]] void halt2(void);");
        assert!(e.is_empty(), "{e:?}");
        assert!(p.iter().all(|proto| proto.noreturn));
    }

    #[test]
    fn library_loads_and_normalises_names() {
        assert!(builtin_count() > 150);
        assert_eq!(find("_memcpy").unwrap().params.len(), 3);
        assert_eq!(find("__imp_CreateFileW").unwrap().params.len(), 7);
        assert!(find("exit").unwrap().noreturn);
        assert!(find("no_such_function_xyz").is_none());
        assert_eq!(find("operator new").unwrap().ret, "void *");
        assert_eq!(find("operator delete").unwrap().params.len(), 1);
        assert_eq!(find("operator new[]").unwrap().ret, "void *");
        assert_eq!(find("operator delete[]").unwrap().params.len(), 1);
        assert_eq!(find("__cxa_begin_catch").unwrap().ret, "void *");
        assert!(find("__cxa_pure_virtual").unwrap().noreturn);
        assert_eq!(find("__cxa_guard_acquire").unwrap().ret, "int");
        assert_eq!(find("__cxa_guard_release").unwrap().params.len(), 1);
        assert_eq!(find("__cxa_vec_new").unwrap().ret, "void *");
        assert_eq!(find("__cxa_vec_delete").unwrap().params.len(), 4);
        assert_eq!(find("pread").unwrap().params.len(), 4);
        assert_eq!(find("pwrite").unwrap().params.len(), 4);
        assert_eq!(find("readv").unwrap().params.len(), 3);
        assert_eq!(find("writev").unwrap().params.len(), 3);
        assert_eq!(find("realpath").unwrap().ret, "char *");
        assert_eq!(find("strerror_r").unwrap().params.len(), 3);
        assert_eq!(find("memset_s").unwrap().params.len(), 4);
        assert_eq!(find("memccpy").unwrap().params.len(), 4);
        assert_eq!(find("__cxa_vec_ctor").unwrap().params.len(), 4);
        assert_eq!(find("__cxa_vec_dtor").unwrap().params.len(), 4);
        assert_eq!(find("__cxa_vec_new2").unwrap().params.len(), 6);
        assert_eq!(find("__cxa_vec_delete2").unwrap().params.len(), 5);
        assert_eq!(find("__cxa_vec_new3").unwrap().params.len(), 6);
        assert_eq!(find("__cxa_vec_delete3").unwrap().params.len(), 5);
        assert!(find("__cxa_bad_alloc").unwrap().noreturn);
        assert!(find("__cxa_throw_bad_array_new_length").unwrap().noreturn);
        assert!(find("__cxa_call_unexpected").unwrap().noreturn);
        assert_eq!(find("GetFileSizeEx").unwrap().params.len(), 2);
        assert_eq!(find("SetFilePointerEx").unwrap().params.len(), 4);
        assert_eq!(find("ReadFileEx").unwrap().params.len(), 5);
        assert_eq!(find("CreateFileMappingW").unwrap().params.len(), 6);
        assert_eq!(find("MapViewOfFile").unwrap().params.len(), 5);
        assert_eq!(find("UnmapViewOfFile").unwrap().params.len(), 1);
        assert_eq!(find("WaitForMultipleObjects").unwrap().params.len(), 4);
        assert_eq!(find("GetExitCodeProcess").unwrap().params.len(), 2);
        assert_eq!(find("freeaddrinfo").unwrap().params.len(), 1);
        assert_eq!(find("getnameinfo").unwrap().params.len(), 7);
        assert_eq!(find("inet_ntop").unwrap().params.len(), 4);
        assert_eq!(find("poll").unwrap().params.len(), 3);
        assert_eq!(find("epoll_create1").unwrap().params.len(), 1);
        assert_eq!(find("epoll_ctl").unwrap().params.len(), 4);
        assert_eq!(find("epoll_wait").unwrap().params.len(), 4);
        assert_eq!(find("pthread_cond_wait").unwrap().params.len(), 2);
        assert_eq!(find("pthread_cond_broadcast").unwrap().params.len(), 1);
        assert_eq!(find("pthread_rwlock_wrlock").unwrap().params.len(), 1);
        assert_eq!(find("sem_init").unwrap().params.len(), 3);
        assert_eq!(find("sem_post").unwrap().params.len(), 1);
        assert_eq!(find("pthread_attr_setstacksize").unwrap().params.len(), 2);
        assert_eq!(find("dladdr").unwrap().params.len(), 2);
        assert_eq!(find("dlerror").unwrap().ret, "char *");
        assert_eq!(find("dlvsym").unwrap().params.len(), 3);
        assert_eq!(find("sigprocmask").unwrap().params.len(), 3);
        assert_eq!(find("sigemptyset").unwrap().params.len(), 1);
        assert_eq!(find("sigaddset").unwrap().params.len(), 2);
        assert_eq!(find("raise").unwrap().params.len(), 1);
        assert_eq!(find("killpg").unwrap().params.len(), 2);
        assert_eq!(find("posix_spawn").unwrap().params.len(), 6);
        assert_eq!(find("posix_spawnp").unwrap().params.len(), 6);
        assert_eq!(find("waitid").unwrap().params.len(), 4);
        assert_eq!(find("getrusage").unwrap().params.len(), 2);
        assert_eq!(find("setsid").unwrap().params.len(), 0);
        assert_eq!(find("setpgid").unwrap().params.len(), 2);
        assert_eq!(find("clock_gettime").unwrap().params.len(), 2);
        assert_eq!(find("clock_getres").unwrap().params.len(), 2);
        assert_eq!(find("fchmodat").unwrap().params.len(), 4);
        assert_eq!(find("fchown").unwrap().params.len(), 3);
        assert_eq!(find("chown").unwrap().params.len(), 3);
        assert_eq!(find("umask").unwrap().params.len(), 1);
        assert_eq!(find("mkstemp").unwrap().params.len(), 1);
        assert_eq!(find("mkstemps").unwrap().params.len(), 2);
        assert_eq!(find("statx").unwrap().params.len(), 5);
        assert_eq!(find("strtoll").unwrap().params.len(), 3);
        assert_eq!(find("strtoull").unwrap().params.len(), 3);
        assert_eq!(find("wcstol").unwrap().params.len(), 3);
        assert_eq!(find("wcstoul").unwrap().params.len(), 3);
        assert_eq!(find("getentropy").unwrap().params.len(), 2);
        assert_eq!(find("arc4random").unwrap().params.len(), 0);
        assert_eq!(find("arc4random_buf").unwrap().params.len(), 2);
        assert_eq!(find("vasprintf").unwrap().params.len(), 3);
        assert!(find("asprintf").unwrap().variadic);
        assert_eq!(find("getline").unwrap().params.len(), 3);
        assert_eq!(find("getdelim").unwrap().params.len(), 4);
        assert_eq!(find("InitializeCriticalSection").unwrap().params.len(), 1);
        assert_eq!(find("EnterCriticalSection").unwrap().params.len(), 1);
        assert_eq!(find("CreateEventW").unwrap().params.len(), 4);
        assert_eq!(find("SetEvent").unwrap().params.len(), 1);
        assert_eq!(find("QueueUserWorkItem").unwrap().params.len(), 3);
    }

    #[test]
    fn resolves_glibc_scanf_redirects() {
        for name in ["__isoc99_sscanf", "__isoc23_sscanf"] {
            let proto = find(name).unwrap();
            assert_eq!(proto.name, "sscanf");
            assert_eq!(proto.params.len(), 2);
            assert!(proto.variadic);
        }
        assert!(find("__isoc99_unknown").is_none());
    }

    #[test]
    fn word_replace() {
        assert_eq!(replace_word("a1 + a10 + (a1)", "a1", "key"), "key + a10 + (key)");
    }
}
