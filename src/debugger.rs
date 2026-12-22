//! Debugger front-end. Lens drives `lldb` (installed with Xcode's command line tools): it launches the
//! program, sets breakpoints at addresses from the listing, steps, and shows registers, stack and
//! backtrace next to the code. Any other lldb command can be typed into the console, including
//! `gdb-remote host:port` to debug firmware in an emulator or on a board.
//! Lens can also replay static PCs from an exported trace entirely offline.

mod replay;
use replay::{Replay, MAX_STEPS};

use crate::analysis::{Analysis, Flow, NameKind};
use crate::app::{Action, LensApp, State};
use eframe::egui::{self, FontId, RichText, ScrollArea, TextEdit};
use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd};
use std::io::{Read, Write};
use std::fs::File;
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

const DONE: &str = "@@LENS_PROMPT@@";
const MAX_DEBUG_WATCHES: usize = 32;
const MAX_DEBUG_WATCH_EXPRESSION_BYTES: usize = 256;
const MAX_DEBUG_WATCH_OUTPUT_BYTES: usize = 512;
const MAX_DEBUG_CONSOLE_LINES: usize = 1000;
const MAX_LIVE_SAMPLE_BYTES: usize = 128 * 1024;
const MAX_LIVE_SAMPLE_FUNCTIONS: usize = 4096;
const MAX_LIVE_SAMPLE_FRAMES: usize = 8192;
const MAX_LIVE_SAMPLE_EDGES: usize = 4096;
const MAX_LIVE_SAMPLE_THREAD_FUNCTIONS: usize = 2048;
const MAX_LIVE_SAMPLE_WINDOWS: usize = 60;
const MAX_LIVE_SAMPLE_WINDOW_HOTSPOTS: usize = 32;
const MAX_LIVE_SAMPLE_WINDOW_EDGES: usize = 5;
const MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES: usize = 12;
// Keep a wider slice of each one-second interval so the active assembly view
// can expose secondary hot instructions instead of only the top handful.
const MAX_LIVE_SAMPLE_WINDOW_FRAMES: usize = 32;
const MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS: usize = 32;
const MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES: usize = 32;
type BehaviorCallSite = (u64, u64, String, Vec<String>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunState {
    Starting,
    Stopped,
    Running,
    Exited,
}

#[derive(Clone, Debug)]
pub struct DynamicEvent {
    id: u64,
    pub category: String,
    pub severity: String,
    pub address: Option<u64>,
    /// Zero-based position in the active instruction trace, when captured.
    pub trace_step: Option<u64>,
    pub message: String,
    /// Register values captured at the stop, kept so call-site evidence remains
    /// attached to its own event after the debugger advances.
    pub registers: Vec<(String, String)>,
    /// Stack words captured before a watched API call, in ascending address order.
    pub stack_words: Vec<String>,
    pub string_arguments: Vec<(String, String)>,
    /// Bounded bytes read from buffers passed to selected watched APIs.
    pub buffer_arguments: Vec<(String, String)>,
    /// Bounded output bytes read after an explicitly stepped-over API call.
    pub output_arguments: Vec<(String, String)>,
    pub api_stepped_over: bool,
    /// Return-register value captured after the analyst steps over a watched API call.
    pub return_value: Option<String>,
    /// Conservative interpretation of an API's documented return convention.
    pub return_outcome: Option<String>,
}

impl DynamicEvent {
    fn new(id: u64, message: String) -> Self {
        let lower = message.to_ascii_lowercase();
        let (category, severity) = if ["sigsegv", "sigbus", "sigill", "sigabrt", "sigfpe"]
            .iter().any(|signal| lower.contains(signal)) {
            ("fault", "high")
        } else if lower.contains("watchpoint") {
            ("memory-watch", "medium")
        } else if lower.contains("breakpoint") || lower.contains("sigtrap") {
            ("breakpoint", "info")
        } else if lower.contains("exited") {
            ("process-exit", "info")
        } else if lower.contains("signal") {
            ("signal", "medium")
        } else {
            ("stop", "info")
        };
        Self { id, category: category.into(), severity: severity.into(), address: None, trace_step: None, message, registers: Vec::new(), stack_words: Vec::new(), string_arguments: Vec::new(), buffer_arguments: Vec::new(), output_arguments: Vec::new(), api_stepped_over: false, return_value: None, return_outcome: None }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Kind {
    Plain,
    Launch,
    Slide,
    Resume,
    TraceStep,
    Regs,
    Stack,
    Memory,
    StringArgument { event_id: u64, name: String, wide: bool },
    BufferArgument { event_id: u64, name: String, requested: usize, captured: usize },
    OutputArgument { event_id: u64, name: String, captured: usize },
    Bt,
    Pc,
    Bp(u64),
    Watch(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum WatchAccess {
    Read,
    #[default]
    Write,
    ReadWrite,
}

impl WatchAccess {
    fn lldb(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read_write",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Read => "Read",
            Self::Write => "Write",
            Self::ReadWrite => "Read/write",
        }
    }
}

struct Req {
    kind: Kind,
    cmd: String,
}

pub struct Dbg {
    child: Child,
    stdin: File,
    rx: Receiver<String>,
    buf: Vec<String>,
    queue: VecDeque<Req>,
    inflight: Option<Kind>,
    ready: bool,
    last_cmd: String,
    pub state: RunState,
    local_target: bool,
    pub target_pid: Option<String>,
    pub slide: u64,
    pub pc: Option<u64>,
    pub regs: Vec<(String, String)>,
    pub stack: Vec<String>,
    pub memory: Vec<String>,
    pub bt: Vec<String>,
    pub watch_values: HashMap<String, String>,
    /// Program counters observed at debugger stops while stop tracing is enabled.
    pub trace: Vec<u64>,
    trace_total_steps: u64,
    /// Bounded, human-readable stop/exit events captured alongside the trace.
    pub dynamic_events: Vec<DynamicEvent>,
    next_event_id: u64,
    behavior_site_apis: HashMap<u64, String>,
    behavior_site_returns: HashMap<u64, u64>,
    pending_api_return: Option<(u64, u64, Option<&'static str>, String, Option<(String, u64, usize)>)>,
    argument_registers: Vec<String>,
    capture_string_arguments: bool,
    pub trace_enabled: bool,
    trace_active: bool,
    trace_remaining: usize,
    watch_exprs: Vec<String>,
    pub console: VecDeque<String>,
    bp_ids: HashMap<u64, u32>,
    bp_conditions: HashMap<u64, String>,
    pending_bps: Vec<u64>,
    stack_arch: crate::loader::Arch,
    hardware_breakpoints: bool,
}

#[derive(Default)]
pub struct DbgUi {
    replay: Option<Replay>,
    pub open: bool,
    pub args: String,
    pub remote: String,
    pub attach_pid: String,
    attach_candidates: Vec<(String, String)>,
    live_sample_standalone_pid: Option<String>,
    live_sample_enabled: bool,
    live_sample_rx: Option<Receiver<Result<String, String>>>,
    live_sample_report: String,
    live_sample_status: String,
    pub(crate) live_sample_binary_path: String,
    live_sample_totals: std::collections::BTreeMap<u64, u64>,
    pub(crate) live_sample_frame_totals: std::collections::BTreeMap<(u64, u64), u64>,
    live_sample_edge_totals: std::collections::BTreeMap<(u64, u64), u64>,
    live_sample_thread_totals: std::collections::BTreeMap<(String, u64), u64>,
    live_sample_count: u64,
    live_sample_started_at: Option<std::time::Instant>,
    live_sample_history: VecDeque<LiveSampleWindow>,
    live_sample_selected_elapsed_ms: Option<u64>,
    live_sample_profile_identity: Option<(String, u64)>,
    live_sample_elapsed_offset_ms: u64,
    pub memory_address: String,
    memory_watch_size: usize,
    memory_watch_access: WatchAccess,
    pub hardware_breakpoints: bool,
    pub behavior_watch: bool,
    pub behavior_strings: bool,
    behavior_sites: Vec<BehaviorCallSite>,
    behavior_sites_key: Option<(String, u64, u64)>,
    pub trace: bool,
    pub triage_only: bool,
    pub event_category_filter: String,
    pub confirm: bool,
    pub input: String,
    pub follow: bool,
    pub watches: Vec<String>,
    pub new_watch: String,
    pub condition: String,
    pub condition_addr: Option<u64>,
}

#[derive(Clone, Debug)]
struct LiveSampleWindow {
    elapsed_ms: u64,
    function_hits: Vec<(u64, u64)>,
    frame_hits: Vec<(u64, u64, u64)>,
    edge_hits: Vec<(u64, u64, u64)>,
    external_edge_hits: Vec<(String, String, String, u64)>,
    thread_hits: Vec<(String, u64, u64)>,
    other_image_hits: Vec<(String, String, String, u64)>,
}

#[derive(Default)]
struct MappedSampleData {
    frames: Vec<(u64, u64, u64)>,
    adjacent_edges: Vec<(u64, u64, u64)>,
    external_edges: Vec<(String, String, String, u64)>,
    thread_functions: Vec<(String, u64, u64)>,
    other_image_frames: Vec<(String, String, String, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SampledFrameKey {
    Main(u64),
    External(String, String),
}

/// Rank the functions that appeared among the five busiest mapped functions
/// in each retained sample window, preserving one hit value per window.
fn live_sample_timeline(history: &VecDeque<LiveSampleWindow>) -> Vec<(u64, Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<u64, u64>::new();
    for window in history {
        for (function, hits) in &window.function_hits {
            let total = totals.entry(*function).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut functions = totals.into_iter().collect::<Vec<_>>();
    functions.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    functions.truncate(MAX_LIVE_SAMPLE_WINDOW_HOTSPOTS);
    functions.into_iter().map(|(function, _)| {
        let windows = history.iter().map(|window| {
            window.function_hits.iter()
                .find_map(|(candidate, hits)| (*candidate == function).then_some(*hits))
                .unwrap_or(0)
        }).collect();
        (function, windows)
    }).collect()
}

fn live_sample_edge_timeline(history: &VecDeque<LiveSampleWindow>) -> Vec<((u64, u64), Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<(u64, u64), u64>::new();
    for window in history {
        for (caller, callee, hits) in &window.edge_hits {
            let total = totals.entry((*caller, *callee)).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut edges = totals.into_iter().collect::<Vec<_>>();
    edges.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    edges.truncate(MAX_LIVE_SAMPLE_WINDOW_EDGES);
    edges.into_iter().map(|(edge, _)| {
        let windows = history.iter().map(|window| {
            window.edge_hits.iter()
                .find_map(|(caller, callee, hits)| ((*caller, *callee) == edge).then_some(*hits))
                .unwrap_or(0)
        }).collect();
        (edge, windows)
    }).collect()
}

fn live_sample_frame_timeline(history: &VecDeque<LiveSampleWindow>) -> Vec<((u64, u64), Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<(u64, u64), u64>::new();
    for window in history {
        for (pc, function, hits) in &window.frame_hits {
            let total = totals.entry((*pc, *function)).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut frames = totals.into_iter().collect::<Vec<_>>();
    frames.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    frames.truncate(MAX_LIVE_SAMPLE_WINDOW_FRAMES);
    frames.into_iter().map(|(frame, _)| {
        let windows = history.iter().map(|window| {
            window.frame_hits.iter()
                .find_map(|(pc, function, hits)| ((*pc, *function) == frame).then_some(*hits))
                .unwrap_or(0)
        }).collect();
        (frame, windows)
    }).collect()
}

fn live_sample_thread_timeline(history: &VecDeque<LiveSampleWindow>) -> Vec<((String, u64), Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<(String, u64), u64>::new();
    for window in history {
        for (thread, function, hits) in &window.thread_hits {
            let total = totals.entry((thread.clone(), *function)).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut functions = totals.into_iter().collect::<Vec<_>>();
    functions.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    functions.truncate(MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS);
    functions.into_iter().map(|(key, _)| {
        let windows = history.iter().map(|window| {
            window.thread_hits.iter()
                .find_map(|(thread, function, hits)| ((thread, *function) == (&key.0, key.1)).then_some(*hits))
                .unwrap_or(0)
        }).collect();
        (key, windows)
    }).collect()
}

fn live_sample_external_timeline(history: &VecDeque<LiveSampleWindow>) -> Vec<((String, String), Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<(String, String), u64>::new();
    for window in history {
        for (_, image, symbol, hits) in &window.other_image_hits {
            if !resolved_external_sample(image, symbol) {
                continue;
            }
            let total = totals.entry((image.clone(), symbol.clone())).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut symbols = totals.into_iter().collect::<Vec<_>>();
    symbols.sort_by(|left, right| right.1.cmp(&left.1)
        .then_with(|| left.0.0.cmp(&right.0.0)).then_with(|| left.0.1.cmp(&right.0.1)));
    symbols.truncate(12);
    symbols.into_iter().map(|(key, _)| {
        let windows = history.iter().map(|window| {
            window.other_image_hits.iter()
                .filter(|(_, image, symbol, _)| {
                    resolved_external_sample(image, symbol) && image == &key.0 && symbol == &key.1
                })
                .fold(0u64, |sum, (_, _, _, hits)| sum.saturating_add(*hits))
        }).collect();
        (key, windows)
    }).collect()
}

fn live_sample_external_edge_timeline(history: &VecDeque<LiveSampleWindow>, main_image: &str) -> Vec<((String, String), Vec<u64>)> {
    let mut totals = std::collections::BTreeMap::<(String, String), u64>::new();
    for window in history {
        for (_, caller, callee, hits) in &window.external_edge_hits {
            let total = totals.entry((caller.clone(), callee.clone())).or_default();
            *total = total.saturating_add(*hits);
        }
    }
    let mut edges = totals.into_iter().collect::<Vec<_>>();
    let touches_main_image = |edge: &(String, String)| {
        edge.0.starts_with(&format!("{main_image}!")) || edge.1.starts_with(&format!("{main_image}!"))
    };
    edges.sort_by(|left, right| touches_main_image(&right.0).cmp(&touches_main_image(&left.0))
        .then_with(|| right.1.cmp(&left.1))
        .then_with(|| left.0.0.cmp(&right.0.0)).then_with(|| left.0.1.cmp(&right.0.1)));
    edges.truncate(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES);
    edges.into_iter().map(|(key, _)| {
        let windows = history.iter().map(|window| {
            window.external_edge_hits.iter()
                .filter(|(_, caller, callee, _)| caller == &key.0 && callee == &key.1)
                .fold(0u64, |sum, (_, _, _, hits)| sum.saturating_add(*hits))
        }).collect();
        (key, windows)
    }).collect()
}

impl DbgUi {
    fn selected_live_sample_index(&self) -> Option<usize> {
        if self.live_sample_history.is_empty() {
            return None;
        }
        self.live_sample_selected_elapsed_ms
            .and_then(|elapsed_ms| self.live_sample_history.iter().position(|window| window.elapsed_ms == elapsed_ms))
            .or_else(|| Some(self.live_sample_history.len() - 1))
    }

    pub(crate) fn selected_live_sample_pc_hits(&self) -> std::collections::BTreeMap<u64, u64> {
        let Some(window) = self.selected_live_sample_index().and_then(|index| self.live_sample_history.get(index)) else {
            return std::collections::BTreeMap::new();
        };
        window.frame_hits.iter().fold(std::collections::BTreeMap::new(), |mut hits, (pc, _function, count)| {
            let total = hits.entry(*pc).or_insert(0_u64);
            *total = total.saturating_add(*count);
            hits
        })
    }

    pub(crate) fn selected_live_sample_function_hits(&self) -> std::collections::BTreeMap<u64, u64> {
        self.selected_live_sample_index()
            .and_then(|index| self.live_sample_history.get(index))
            .map(|window| window.function_hits.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn live_sample_pc_timeline(&self) -> std::collections::BTreeMap<u64, Vec<u64>> {
        let mut by_pc = std::collections::BTreeMap::<u64, Vec<u64>>::new();
        for ((pc, _function), windows) in live_sample_frame_timeline(&self.live_sample_history) {
            let values = by_pc.entry(pc).or_insert_with(|| vec![0; windows.len()]);
            for (value, hits) in values.iter_mut().zip(windows) {
                *value = value.saturating_add(hits);
            }
        }
        by_pc
    }
}

pub(crate) fn live_sample_sparkline(values: &[u64]) -> String {
    const LEVELS: &[char] = &[' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let maximum = values.iter().copied().max().unwrap_or(0);
    values.iter().map(|value| {
        if *value == 0 || maximum == 0 {
            LEVELS[0]
        } else {
            LEVELS[(((*value as u128 * 8) / maximum as u128).max(1).min(8)) as usize]
        }
    }).collect()
}

/// Find running processes whose executable name matches the binary currently
/// open in Lens. This keeps attach discovery useful for games and other apps
/// without turning the dialog into an unfiltered system process browser.
fn matching_processes(program_path: &str) -> Vec<(String, String)> {
    let Some(program_name) = std::path::Path::new(program_path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_ascii_lowercase)
    else {
        return Vec::new();
    };
    let Ok(output) = Command::new("ps")
        .args(["-ww", "-axo", "pid=,comm="])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut processes = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let (pid, command) = line.trim().split_once(char::is_whitespace)?;
            let pid = pid.trim();
            let command = command.trim();
            let executable = std::path::Path::new(command)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(command);
            (executable.eq_ignore_ascii_case(&program_name)
                && pid.parse::<u32>().is_ok_and(|pid| pid != std::process::id()))
                .then(|| (pid.to_owned(), command.to_owned()))
        })
        .collect::<Vec<_>>();
    processes.sort_by(|left, right| left.0.cmp(&right.0));
    processes
}

fn record_bounded_sample_hit<K: Clone + Ord>(
    counts: &mut std::collections::BTreeMap<K, u64>,
    key: K,
    hits: u64,
    maximum_entries: usize,
) {
    let total = counts.entry(key).or_default();
    *total = total.saturating_add(hits);
    if counts.len() > maximum_entries {
        if let Some(coldest) = counts.iter().min_by_key(|(_, count)| *count).map(|(key, _)| key.clone()) {
            counts.remove(&coldest);
        }
    }
}

/// Map sampled addresses from the main Mach-O image back to known Lens
/// functions. macOS `sample` reports both the runtime image load address and
/// absolute sampled PCs; subtracting the runtime base preserves ASLR handling.
fn parse_sampled_frames(
    report: &str,
    bin: &crate::loader::Binary,
    analysis: &Analysis,
) -> MappedSampleData {
    if !bin.format.starts_with("Mach-O ") {
        return MappedSampleData::default();
    }
    let Some(report_path) = report.lines().find_map(|line| {
        line.trim().strip_prefix("Path:").map(str::trim).filter(|path| !path.is_empty())
    }) else {
        return MappedSampleData::default();
    };
    let report_path = std::path::Path::new(report_path);
    let binary_path = std::path::Path::new(&bin.path);
    let same_image = match (std::fs::canonicalize(report_path), std::fs::canonicalize(binary_path)) {
        (Ok(report_path), Ok(binary_path)) => report_path == binary_path,
        _ => report_path == binary_path,
    };
    if !same_image {
        return MappedSampleData::default();
    }
    let Some(image_name) = std::path::Path::new(&bin.path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_ascii_lowercase)
    else {
        return MappedSampleData::default();
    };
    let Some(runtime_base) = report.lines().find_map(|line| {
        let value = line.trim().strip_prefix("Load Address:")?.trim();
        u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16).ok()
    }) else {
        return MappedSampleData::default();
    };
    let Some(static_base) = bin.segments.iter()
        .filter(|segment| segment.name.starts_with("__TEXT,") && segment.exec)
        .filter_map(|segment| segment.file_offset.and_then(|offset| segment.start.checked_sub(offset)))
        .min()
    else {
        return MappedSampleData::default();
    };

    let mut in_call_graph = false;
    let mut frame_counts = std::collections::BTreeMap::<(u64, u64), u64>::new();
    let mut edge_counts = std::collections::BTreeMap::<(u64, u64), u64>::new();
    let mut external_edge_counts = std::collections::BTreeMap::<(String, String, String), u64>::new();
    let mut thread_counts = std::collections::BTreeMap::<(String, u64), u64>::new();
    let mut other_image_counts = std::collections::BTreeMap::<(String, String, String), u64>::new();
    let mut current_thread: Option<String> = None;
    let mut thread_base_sample_column: Option<usize> = None;
    let mut stack = Vec::<Option<SampledFrameKey>>::new();
    for line in report.lines() {
        let trimmed = line.trim();
        if trimmed == "Call graph:" {
            in_call_graph = true;
            continue;
        }
        if in_call_graph && trimmed == "Binary Images:" {
            break;
        }
        if !in_call_graph {
            continue;
        }
        if trimmed.starts_with("Thread_") || trimmed.contains(" Thread_") {
            current_thread = trimmed.find("Thread_").map(|start| {
                trimmed[start..].split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                    .next().unwrap_or("Thread_unknown").chars().take(64).collect()
            });
            thread_base_sample_column = None;
            stack.clear();
            continue;
        }
        let Some(marker @ ('+' | '!')) = trimmed.chars().next() else {
            continue;
        };
        let after_marker = &trimmed[marker.len_utf8()..];
        // `sample` prefixes tree rows with `+`/`!`; find the decimal sample
        // count rather than assuming it is the first whitespace-delimited token.
        let Some(sample_token) = after_marker.split_whitespace().find(|token| token.parse::<u64>().is_ok()) else {
            stack.clear();
            continue;
        };
        let sample_count = sample_token.parse::<u64>().unwrap_or(0);
        let sample_column = after_marker.find(sample_token).unwrap_or(0);
        let base_column = *thread_base_sample_column.get_or_insert(sample_column);
        let depth_delta = sample_column.saturating_sub(base_column);
        let depth = if sample_column >= base_column && depth_delta % 2 == 0 {
            let depth = depth_delta / 2;
            if stack.len() <= depth {
                stack.resize(depth + 1, None);
            } else {
                stack.truncate(depth + 1);
            }
            Some(depth)
        } else {
            // `sample` aligns split hot branches in fixed-width columns. Use
            // each row's sample-count column to recover their common stack
            // depth instead of discarding rows whose prefix contains `!`,
            // `:`, or `|` tree markers.
            stack.clear();
            None
        };
        let Some(runtime_pc) = line.rsplit_once('[')
            .and_then(|(_, tail)| tail.split(']').next())
            .map(str::trim)
            .and_then(|address| u64::from_str_radix(address.strip_prefix("0x").unwrap_or(address), 16).ok())
        else {
            if let Some(depth) = depth { stack[depth] = None; }
            continue;
        };
        let is_main_image = line.to_ascii_lowercase().contains(&format!("(in {image_name})"));
        let external_frame = if !is_main_image {
            sampled_external_symbol(trimmed)
        } else {
            None
        };
        if let Some((image, symbol)) = &external_frame {
                let thread = current_thread.clone().unwrap_or_else(|| "Thread_unknown".into());
                let hits = other_image_counts.entry((thread, image.clone(), symbol.clone())).or_default();
                *hits = hits.saturating_add(sample_count);
        }
        let mapped = if is_main_image {
            runtime_pc.checked_sub(runtime_base)
                .and_then(|offset| static_base.checked_add(offset))
                .filter(|static_pc| bin.segment_of(*static_pc).is_some_and(|segment| segment.exec))
                .and_then(|static_pc| analysis.function_containing(static_pc).map(|function| (static_pc, function.start)))
        } else {
            None
        };
        if let Some((static_pc, function)) = mapped {
            let hits = frame_counts.entry((static_pc, function)).or_default();
            *hits = hits.saturating_add(sample_count);
            if let Some(thread) = &current_thread {
                let thread_hits = thread_counts.entry((thread.clone(), function)).or_default();
                *thread_hits = thread_hits.saturating_add(sample_count);
            }
            if let Some(depth) = depth {
                if depth > 0 {
                    if let Some(Some(caller)) = stack.get(depth - 1) {
                        if let SampledFrameKey::Main(caller_function) = caller {
                            let edge_hits = edge_counts.entry((*caller_function, function)).or_default();
                            *edge_hits = edge_hits.saturating_add(sample_count);
                        } else {
                            let thread = current_thread.clone().unwrap_or_else(|| "Thread_unknown".into());
                            let caller = sampled_frame_label(caller, &image_name, analysis);
                            let callee = format!("{image_name}!{}", sampled_function_name(function, analysis));
                            let edge_hits = external_edge_counts.entry((thread, caller, callee)).or_default();
                            *edge_hits = edge_hits.saturating_add(sample_count);
                        }
                    }
                }
                stack[depth] = Some(SampledFrameKey::Main(function));
            }
        } else if let (Some(depth), Some((image, symbol))) = (depth, external_frame) {
            if depth > 0 {
                if let Some(Some(caller)) = stack.get(depth - 1) {
                    let thread = current_thread.clone().unwrap_or_else(|| "Thread_unknown".into());
                    let caller = sampled_frame_label(caller, &image_name, analysis);
                    let callee = format!("{image}!{symbol}");
                    let edge_hits = external_edge_counts.entry((thread, caller, callee)).or_default();
                    *edge_hits = edge_hits.saturating_add(sample_count);
                }
            }
            stack[depth] = Some(SampledFrameKey::External(image, symbol));
        } else if let Some(depth) = depth {
            stack[depth] = None;
        }
    }
    let mut external_edges = external_edge_counts.into_iter()
        .map(|((thread, caller, callee), hits)| (thread, caller, callee, hits))
        .collect::<Vec<_>>();
    let touches_main_image = |edge: &(String, String, String, u64)| {
        edge.1.starts_with(&format!("{image_name}!")) || edge.2.starts_with(&format!("{image_name}!"))
    };
    external_edges.sort_by(|left, right| touches_main_image(right).cmp(&touches_main_image(left))
        .then_with(|| right.3.cmp(&left.3))
        .then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)).then_with(|| left.2.cmp(&right.2)));
    external_edges.truncate(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES);
    let mut other_image_frames = other_image_counts.into_iter()
        .map(|((thread, image, symbol), hits)| (thread, image, symbol, hits))
        .collect::<Vec<_>>();
    other_image_frames.sort_by(|left, right| right.3.cmp(&left.3)
        .then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)).then_with(|| left.2.cmp(&right.2)));
    other_image_frames.truncate(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES);
    MappedSampleData {
        frames: frame_counts.into_iter().map(|((pc, function), hits)| (pc, function, hits)).collect(),
        adjacent_edges: edge_counts.into_iter().map(|((caller, callee), hits)| (caller, callee, hits)).collect(),
        external_edges,
        thread_functions: thread_counts.into_iter().map(|((thread, function), hits)| (thread, function, hits)).collect(),
        other_image_frames,
    }
}

fn sampled_function_name(function: u64, analysis: &Analysis) -> String {
    analysis.names.get(&function).map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{function:X}"))
}

fn sampled_frame_label(frame: &SampledFrameKey, main_image: &str, analysis: &Analysis) -> String {
    match frame {
        SampledFrameKey::Main(function) => format!("{main_image}!{}", sampled_function_name(*function, analysis)),
        SampledFrameKey::External(image, symbol) => format!("{image}!{symbol}"),
    }
}

fn main_function_for_sampled_edge(
    caller: &str,
    callee: &str,
    main_image: &str,
    names: &HashMap<u64, (String, NameKind)>,
) -> Option<u64> {
    [caller, callee].into_iter().find_map(|frame| {
        let (image, name) = frame.split_once('!')?;
        if image != main_image { return None; }
        if let Some(address) = name.strip_prefix("sub_").and_then(|hex| u64::from_str_radix(hex, 16).ok()) {
            return Some(address);
        }
        names.iter().find_map(|(&address, (candidate, _))| (candidate == name).then_some(address))
    })
}

fn sampled_external_symbol(line: &str) -> Option<(String, String)> {
    let (prefix, image_tail) = line.split_once("(in ")?;
    let image = image_tail.split(')').next()?.trim();
    if !resolved_external_sample(image, "resolved") {
        return None;
    }
    let mut saw_count = false;
    let mut symbol_parts = Vec::new();
    for token in prefix.split_whitespace() {
        if !saw_count && token.parse::<u64>().is_ok() {
            saw_count = true;
            continue;
        }
        if saw_count {
            // Some `sample` formats include the raw frame address before
            // the symbol; keep the display focused on the image and name.
            if !token.starts_with("0x") && !token.starts_with("0X") {
                symbol_parts.push(token);
            }
        }
    }
    if !saw_count || symbol_parts.is_empty() {
        return None;
    }
    let image: String = image.chars().take(96).collect();
    let symbol: String = symbol_parts.join(" ").chars().take(192).collect();
    resolved_external_sample(&image, &symbol).then_some((image, symbol))
}

fn resolved_external_sample(image: &str, symbol: &str) -> bool {
    let image = image.trim();
    let symbol = symbol.trim();
    !image.is_empty()
        && !image.eq_ignore_ascii_case("???")
        && !image.to_ascii_lowercase().contains("unknown binary")
        && !symbol.is_empty()
        && !symbol.chars().all(|character| character == '?')
}

/// Capture one bounded macOS stack-sampling report without issuing an LLDB
/// pause. `sample` runs off the UI thread and writes to a unique temporary
/// file because the system utility does not reliably stream its report to stdout.
#[cfg(target_os = "macos")]
fn start_live_sample(pid: String) -> Receiver<Result<String, String>> {
    let (tx, rx) = channel();
    let worker_tx = tx.clone();
    let spawned = std::thread::Builder::new()
        .name("lens-live-sample".into())
        .spawn(move || {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let report_path = std::env::temp_dir().join(format!("lens-sample-{}-{nonce}.txt", pid));
            let result = Command::new("/usr/bin/sample")
                .args([pid.as_str(), "1", "10", "-mayDie", "-file"])
                .arg(&report_path)
                .output()
                .map_err(|error| format!("Couldn't start macOS sample: {error}"))
                .and_then(|output| {
                    if !output.status.success() {
                        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                        return Err(if detail.is_empty() {
                            format!("macOS sample exited with {}", output.status)
                        } else {
                            detail
                        });
                    }
                    let file = File::open(&report_path)
                        .map_err(|error| format!("Couldn't open the sample report: {error}"))?;
                    let mut bytes = Vec::with_capacity(MAX_LIVE_SAMPLE_BYTES + 1);
                    file.take((MAX_LIVE_SAMPLE_BYTES + 1) as u64)
                        .read_to_end(&mut bytes)
                        .map_err(|error| format!("Couldn't read the sample report: {error}"))?;
                    let truncated = bytes.len() > MAX_LIVE_SAMPLE_BYTES;
                    let mut report = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LIVE_SAMPLE_BYTES)]).into_owned();
                    if truncated {
                        report.push_str("\n\n[Report truncated at 128 KiB by Lens.]");
                    }
                    Ok(report)
                });
            let _ = std::fs::remove_file(&report_path);
            let _ = worker_tx.send(result);
        });
    if let Err(error) = spawned {
        let _ = tx.send(Err(format!("Couldn't start the sampling worker: {error}")));
    }
    rx
}

impl Drop for Dbg {
    fn drop(&mut self) {
        let _ = self.stdin.write_all(b"process kill\nquit\n");
        let _ = self.child.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::weighted_signal_counts;
    use std::collections::HashMap;

    #[test]
    fn weighted_signal_counts_use_address_hits_once() {
        let mut lookup = HashMap::new();
        lookup.insert(0x10, ("f".into(), vec!["Network communication".into()]));
        lookup.insert(0x20, ("g".into(), vec!["Network communication".into(), "Process execution".into()]));
        let counts = weighted_signal_counts(&[0x10, 0x10, 0x20], &lookup);
        assert_eq!(counts.get("Network communication"), Some(&3));
        assert_eq!(counts.get("Process execution"), Some(&1));
    }
}

fn clean(line: &str) -> String {
    line.replace("(lldb) ", "").trim_end().to_string()
}

fn lldb_process_pid(lines: &[String]) -> Option<String> {
    lines.iter().find_map(|line| {
        let value = line.trim().strip_prefix("Process ")?.split_whitespace().next()?;
        value.parse::<libc::pid_t>().ok().filter(|pid| *pid > 0).map(|pid| pid.to_string())
    })
}

fn bounded_watch_output(lines: &[String]) -> String {
    let mut output = String::new();
    let mut truncated = false;
    'lines: for line in lines.iter().filter(|line| !line.trim().is_empty()) {
        if !output.is_empty() {
            output.push(' ');
        }
        for character in line.chars() {
            if output.len() + character.len_utf8() > MAX_DEBUG_WATCH_OUTPUT_BYTES {
                truncated = true;
                break 'lines;
            }
            output.push(character);
        }
    }
    if truncated {
        output.push_str(" …");
    }
    output
}

fn parse_hex_after(s: &str, key: &str) -> Option<u64> {
    let i = s.find(key)? + key.len();
    let rest = s[i..].trim_start().strip_prefix("0x")?;
    let end = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
    u64::from_str_radix(&rest[..end], 16).ok()
}

fn parse_register_pointer(value: &str) -> Option<u64> {
    let value = value.trim().strip_prefix("0x").or_else(|| value.trim().strip_prefix("0X"))?;
    let end = value.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(value.len());
    u64::from_str_radix(&value[..end], 16).ok()
}

fn parse_stack_words(lines: &[String]) -> Vec<String> {
    lines.iter().filter_map(|line| line.split_once(':').map(|(_, values)| values))
        .flat_map(|values| values.split_whitespace())
        .filter_map(parse_register_pointer)
        .map(|value| format!("0x{value:x}"))
        .collect()
}

fn x86_argument_width(ty: &str) -> Option<usize> {
    match ty.trim() {
        "BOOL" | "DWORD" | "LONG" | "ULONG" | "UINT" | "HRESULT" => return Some(4),
        "BYTE" => return Some(1),
        "WORD" => return Some(2),
        "ULONGLONG" | "LONGLONG" => return Some(8),
        _ => {}
    }
    let compact = ty.split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>().join("").to_ascii_lowercase();
    if compact.contains('*') || compact.contains('[')
        || matches!(compact.as_str(), "handle" | "hmodule" | "hwnd" | "lpcstr" | "pcstr" | "lpstr" | "pstr" | "lpcwstr" | "pwstr" | "lpwstr" | "pcwstr" | "lpvoid" | "lpcvoid" | "lpcbyte" | "lpbyte")
    { return Some(4); }
    match compact.as_str() {
        "char" | "signedchar" | "unsignedchar" | "int8_t" | "uint8_t" | "bool" | "_bool" => Some(1),
        "short" | "shortint" | "signedshort" | "signedshortint" | "unsignedshort" | "unsignedshortint" | "int16_t" | "uint16_t" => Some(2),
        "int" | "signed" | "signedint" | "unsigned" | "unsignedint" | "long" | "longint" | "signedlong" | "signedlongint" | "unsignedlong" | "unsignedlongint"
        | "int32_t" | "uint32_t" | "size_t" | "ssize_t" | "uintptr_t" | "intptr_t" | "mode_t" | "pid_t" | "uid_t" | "gid_t"
        | "int32" | "uint32" | "bool32" | "dword" | "word32" | "uint" | "long32" | "ulong" | "hresult" | "enum" | "float" => Some(4),
        "wchar_t" => Some(2),
        "longlong" | "longlongint" | "signedlonglong" | "signedlonglongint" | "unsignedlonglong" | "unsignedlonglongint" | "int64_t" | "uint64_t" | "int64" | "uint64" | "double" | "__int64" => Some(8),
        other if other.starts_with("enum") => Some(4),
        _ => None,
    }
}

fn stack_argument_location(
    arch: crate::loader::Arch,
    register_count: usize,
    index: usize,
    parameters: &[(String, String)],
) -> Option<(usize, usize)> {
    if index < register_count { return None; }
    match (arch, register_count) {
        (crate::loader::Arch::X86, 0) => {
            // At a function-entry breakpoint, ESP still points to the return
            // address; the first stack argument begins immediately after it.
            let mut offset = 4usize;
            for (ty, _) in parameters.iter().take(index) {
                let width = x86_argument_width(ty)?;
                offset = offset.checked_add((width + 3) & !3)?;
            }
            Some((offset, x86_argument_width(&parameters.get(index)?.0)?))
        }
        (crate::loader::Arch::X64, 6) => Some((8 + (index - 6) * 8, 8)), // Return address precedes System V stack args.
        (crate::loader::Arch::X64, 4) => Some((40 + (index - 4) * 8, 8)), // Return address and 32-byte Windows shadow space.
        (crate::loader::Arch::Arm64, 8) => Some(((index - 8) * 8, 8)),
        _ => None,
    }
}

fn read_stack_argument(words: &[String], offset: usize, width: usize) -> Option<u64> {
    if width == 0 || width > 8 { return None; }
    let mut value = 0u64;
    for byte in 0..width {
        let address = offset.checked_add(byte)?;
        let word = parse_register_pointer(words.get(address / 8)?)?;
        value |= ((word >> ((address % 8) * 8)) & 0xff) << (byte * 8);
    }
    Some(value)
}

fn weighted_signal_counts(trace: &[u64], lookup: &HashMap<u64, (String, Vec<String>)>) -> std::collections::BTreeMap<String, usize> {
    let mut hits = HashMap::<u64, usize>::new();
    for address in trace { *hits.entry(*address).or_default() += 1; }
    let mut counts = std::collections::BTreeMap::new();
    for (address, (_, signals)) in lookup {
        let weight = hits.get(address).copied().unwrap_or(1);
        for signal in signals { *counts.entry(signal.clone()).or_default() += weight; }
    }
    counts
}

#[derive(Clone)]
struct RuntimeEventAnnotation {
    function: String,
    api: Option<String>,
    category: String,
    api_signals: Vec<String>,
    signals: Vec<String>,
    severity: String,
}

fn behavior_api_category(api: &str) -> &'static str {
    let api = api.rsplit(|character| character == '!' || character == ':').next().unwrap_or(api).to_ascii_lowercase();
    // Mach-O C imports carry one ABI-leading underscore (for example
    // `_ptrace` and `_objc_release`); normalize it so the same API family
    // labels work for Mach-O and ELF/PE symbols.
    let api = api.trim_start_matches('_').trim_start_matches("imp_");
    if ["isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "ntqueryinformationthread", "ntsetinformationthread", "outputdebugstring", "ptrace", "sysctl"].iter().any(|name| api.contains(name)) {
        "anti-debugging"
    } else if ["ntquerysysteminformation", "zwquerysysteminformation", "dyld_get_image", "dyld_image_count"].iter().any(|name| api.contains(name)) {
        "system-information"
    } else if ["regopen", "regcreate", "regset", "regquery", "reggetvalue", "regdelete", "regenum", "ntopenkey", "ntsetvalue", "ntqueryvalue", "ntdeletekey", "ntdeletevalue", "ntenumeratekey", "ntenumeratevalue"].iter().any(|name| api.contains(name)) {
        "registry"
    } else if ["processtoken", "threadtoken", "tokeninformation", "tokenprivileges", "tokengroups", "lookupprivilege", "checktokenmembership", "createrestrictedtoken", "duplicatetoken", "impersonate", "reverttoself", "setthreadtoken", "ntadjustprivileges", "ntqueryinformationtoken", "ntsetinformationtoken", "ntduplicatetoken"].iter().any(|name| api.contains(name)) {
        "token-security"
    } else if ["securityinfo", "securitydescriptor", "setfilesecurity", "setkernelobjectsecurity", "setentriesinacl", "accesscheck", "privilegecheck", "initializeacl", "getaclinformation", "getace", "isvalidacl", "addaccess", "deleteace", "securityacl", "convertstringsid", "convertsid", "ntsetsecurityobject", "zwsetsecurityobject"].iter().any(|name| api.contains(name)) {
        "access-control"
    } else if ["createservice", "changeserviceconfig", "startservice", "deleteservice", "ntloaddriver", "zwloaddriver", "registertaskdefinition", "smappserviceregister", "lssharedfilelistinsertitemurl"].iter().any(|name| api.contains(name)) {
        "persistence"
    } else if ["socket", "connect", "send", "recv", "accept", "bind", "listen", "getaddrinfo", "internet", "httpopenrequest", "httpsendrequest", "winhttp", "wininet", "urldownloadtofile", "urlopen", "dnsquery", "wsastartup", "curl", "cfnetwork", "cfwritestreamwrite", "nsurlsession", "nsurlconnection", "urlsession", "ssl_"].iter().any(|name| api.contains(name)) {
        "network"
    } else if api.starts_with("objc_") || api.starts_with("class_get") || api.starts_with("class_copy") || api.starts_with("method_get") || api.starts_with("method_copy") || api.starts_with("sel_") {
        "runtime-reflection"
    } else if ["loadlibrary", "ldrloaddll", "dlopen", "dlopen_preflight", "dlsym", "getprocaddress", "cfbundle", "nsbundle", "dyld_register_func_for_add_image", "dyld_register_func_for_remove_image"].iter().any(|name| api.contains(name)) {
        "runtime-code-loading"
    } else if ["virtualallocex", "virtualprotectex", "writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory", "process_vm_writev", "mach_vm_write", "task_write_for_pid", "ntallocvirtualmemory", "zwallocvirtualmemory", "mach_vm_allocate", "mach_vm_map", "ntmapviewofsection", "zwmapviewofsection", "ntunmapviewofsection", "zwunmapviewofsection", "ntprotectvirtualmemory", "mach_vm_protect", "vm_protect", "createremotethread", "ntcreatethreadex", "zwcreatethreadex", "rtlcreateuserthread", "queueuserapc", "ntqueueapcthread", "zwqueueapcthread", "setthreadcontext", "ntsetcontextthread", "zwsetcontextthread", "resumethread", "ntresumethread", "zwresumethread", "ntalertresumethread", "thread_create_running", "thread_set_state"].iter().any(|name| api.contains(name)) {
        "process-injection"
    } else if ["virtualalloc", "virtualprotect", "virtualfree", "createfilemapping", "mapview", "ntmapviewofsection", "process_vm_readv", "mach_vm_read", "mach_vm_region", "task_read_for_pid", "mmap", "mremap", "mprotect", "madvise", "mlock", "munlock", "mincore", "brk", "sbrk", "valloc", "pvalloc", "memfd_create", "memfd_secret", "shm_open", "shmget", "shmat", "shmdt", "shmctl", "shm_unlink", "aligned_alloc", "posix_memalign", "reallocarray", "heapalloc", "heapfree", "malloc", "calloc", "realloc", "free", "readprocessmemory"].iter().any(|name| api.contains(name)) {
        "memory"
    } else if ["seccomp", "prctl", "landlock", "pledge", "unveil"].iter().any(|name| api.contains(name)) {
        "sandbox"
    } else if ["credread", "credwrite", "creddelete", "credenumerate", "lsaretrieveprivatedata", "secitemcopymatching", "seckeychainfindgenericpassword", "pam_get_authtok", "getpass"].iter().any(|name| api.contains(name)) {
        "credentials"
    } else if ["createtoolhelp32snapshot", "process32first", "process32next", "thread32first", "thread32next", "module32first", "module32next", "enumprocesses", "enumprocessmodules", "getmodulebasename", "getmodulefilenameex", "queryfullprocessimagename", "getprocessimagefilename", "openthread", "suspendthread", "resumethread", "thread_suspend", "thread_resume", "thread_terminate", "task_for_pid", "task_suspend", "task_resume", "task_terminate", "task_info", "getthreadcontext", "getthreadid", "getprocessid", "getexitcodeprocess", "getexitcodethread", "waitforsingleobject", "waitformultipleobjects"].iter().any(|name| api.contains(name)) {
        "process"
    } else if ["bcrypt", "ncrypt", "crypt", "evp_", "aes_", "rsa_", "sha256", "md5", "cc_sha", "cc_md5", "cccrypt", "seckey", "secrandom", "mbedtls", "sodium_", "gcry_"].iter().any(|name| api.contains(name)) {
        "cryptography"
    } else if ["createfile", "ntcreatefile", "readfile", "ntreadfile", "writefile", "writefileex", "ntwritefile", "deletefile", "movefile", "movefilea", "movefilew", "movefileex", "movefileexa", "movefileexw", "replacefile", "replacefilea", "replacefilew", "setfileattributes", "setfileattributesa", "setfileattributesw", "internetwritefile", "winhttpwritedata", "copyfile", "copy_file_range", "splice", "fopen", "fread", "fwrite_unlocked", "fwrite", "shm_open", "shm_unlink", "fallocate", "ftruncate", "openat2", "openat", "pwritev2", "pwritev", "writev", "pwrite64", "pwrite", "open", "read", "write", "unlinkat", "unlink", "renamex_np", "renameat2", "renameat", "rename", "remove", "fchmodat", "fchmod", "lchmod", "chmod", "setfilepermissions", "setfileattributes", "mkdir"].iter().any(|name| api == *name || api.ends_with(name)) {
        "filesystem"
    } else if ["createprocess", "ntcreateuserprocess", "shellexecute", "winexec", "createproc", "fork", "exec", "posix_spawn", "pidfd_open", "pidfd_send_signal", "close_range", "popen", "createremotethread", "ntcreatethread", "openprocess", "terminateprocess", "ntterminateprocess", "waitforsingleobject"].iter().any(|name| api.contains(name)) || matches!(api, "system" | "_system") {
        "process"
    } else {
        "behavior-callsite"
    }
}

fn valid_remote_target(remote: &str) -> bool {
    let (host, port) = if let Some(address) = remote.strip_prefix('[') {
        let Some((host, port)) = address.split_once("]:") else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (host, port)
    } else {
        let Some((host, port)) = remote.rsplit_once(':') else {
            return false;
        };
        if host.contains(':') {
            return false;
        }
        (host, port)
    };
    !host.is_empty()
        && host
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-_".contains(character))
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn runtime_event_category<'a>(event: &'a DynamicEvent, annotation: Option<&'a RuntimeEventAnnotation>) -> &'a str {
    annotation.filter(|annotation| !annotation.api_signals.is_empty())
        .map(|annotation| annotation.category.as_str()).unwrap_or(event.category.as_str())
}

fn api_call_state(event: &DynamicEvent, annotation: Option<&RuntimeEventAnnotation>) -> Option<&'static str> {
    annotation.filter(|annotation| !annotation.api_signals.is_empty())?;
    Some(if event.api_stepped_over { "stepped_over_api_call" } else { "stopped_before_api_call" })
}

#[derive(Clone)]
struct RuntimeArgument {
    name: String,
    ty: String,
    register: String,
    value: String,
    symbolic_value: Option<String>,
    string_preview: Option<String>,
}

fn abi_argument_registers(arch: crate::loader::Arch, format: &str) -> &'static [&'static str] {
    match arch {
        crate::loader::Arch::X64 if crate::consts::os_of(format) == crate::consts::Os::Windows => &["rcx", "rdx", "r8", "r9"],
        crate::loader::Arch::X64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        crate::loader::Arch::Arm64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        crate::loader::Arch::Arm32 | crate::loader::Arch::Thumb => &["r0", "r1", "r2", "r3"],
        crate::loader::Arch::RiscV32 | crate::loader::Arch::RiscV64 => {
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
        }
        crate::loader::Arch::Mips32 => &["a0", "a1", "a2", "a3"],
        crate::loader::Arch::Mips64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        crate::loader::Arch::Ppc32 | crate::loader::Arch::Ppc64 => &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
        _ => &[],
    }
}

fn abi_return_register(arch: crate::loader::Arch) -> Option<&'static str> {
    match arch {
        crate::loader::Arch::X16 | crate::loader::Arch::X86 => Some("eax"),
        crate::loader::Arch::X64 => Some("rax"),
        crate::loader::Arch::Arm64 => Some("x0"),
        crate::loader::Arch::Arm32 | crate::loader::Arch::Thumb => Some("r0"),
        crate::loader::Arch::RiscV32 | crate::loader::Arch::RiscV64 => Some("a0"),
        crate::loader::Arch::Mips32 | crate::loader::Arch::Mips64 => Some("v0"),
        crate::loader::Arch::Ppc32 | crate::loader::Arch::Ppc64 => Some("r3"),
        crate::loader::Arch::M68k => Some("d0"),
        crate::loader::Arch::Sparc32 | crate::loader::Arch::Sparc64 => Some("o0"),
        crate::loader::Arch::SysZ64 => Some("r2"),
        crate::loader::Arch::M680x => None,
        crate::loader::Arch::Bpf => None,
        crate::loader::Arch::Other => None,
    }
}

fn api_return_outcome(api: &str, raw_value: &str) -> Option<String> {
    let value = raw_value.trim().trim_start_matches('$');
    let numeric = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .or_else(|| value.parse::<u64>().ok())
        .or_else(|| value.parse::<i64>().ok().map(|value| value as u64))?;
    let signed = if numeric <= u32::MAX as u64 { (numeric as u32 as i32) as i64 } else { numeric as i64 };
    let name = api.rsplit(['!', ':']).next().unwrap_or(api).trim_start_matches('_').to_ascii_lowercase();
    if name == "isdebuggerpresent" {
        return Some(if numeric == 0 {
            "reported no debugger detected by this check"
        } else {
            "reported a debugger detected"
        }.into());
    }
    if name == "checkremotedebuggerpresent" {
        return Some(if numeric == 0 {
            "reported API failure; debugger-present output is not a valid result"
        } else {
            "reported API success; inspect the debugger-present output parameter"
        }.into());
    }
    if name == "ptrace" {
        return Some(if signed == -1 {
            "reported -1; inspect errno (PTRACE_PEEK* can also return -1 as data)"
        } else {
            "reported request-specific result; PTRACE_PEEK* returns data while other requests use request-specific status"
        }.into());
    }
    if matches!(name.as_str(), "ntqueryinformationprocess" | "zwqueryinformationprocess") {
        return Some(if numeric == 0x103 {
            "reported STATUS_PENDING; output data was not captured"
        } else if numeric & (1u64 << 31) == 0 {
            "reported NT success status; supported process-debug output is shown below when readable"
        } else {
            "reported NT failure status; output data was not read"
        }.into());
    }
    if matches!(name.as_str(), "getexitcodeprocess" | "getexitcodethread") {
        return Some(if numeric == 0 {
            "reported API failure; process/thread exit code was not read"
        } else {
            "reported API success; process/thread exit code is shown below"
        }.into());
    }
    if matches!(name.as_str(), "queryfullprocessimagenamea" | "queryfullprocessimagenamew") {
        return Some(if numeric == 0 { "reported image-path query failure; inspect GetLastError" } else { "reported image-path query success; inspect the output buffer and character count" }.into());
    }
    if matches!(name.as_str(), "getprocessimagefilenamea" | "getprocessimagefilenamew") {
        return Some(if numeric == 0 { "reported image-path query failure" } else { "reported image-path character count; inspect the output buffer" }.into());
    }
    if matches!(name.as_str(), "writefile" | "writefilea" | "writefilew" | "writefileex" | "writefileexa" | "writefileexw") {
        return Some(if numeric == 0 {
            "reported write submission failure (BOOL false); inspect GetLastError"
        } else if name.contains("ex") {
            "reported asynchronous write submission; completion callback reports final result"
        } else {
            "reported BOOL success; inspect the written-byte output parameter"
        }.into());
    }
    if name == "writeprocessmemory" {
        return Some(if numeric == 0 {
            "reported remote-memory write failure; inspect GetLastError and bytes-written output"
        } else {
            "reported remote-memory write success; inspect bytes-written output"
        }.into());
    }
    if matches!(name.as_str(), "ntwritefile" | "zwwritefile") {
        return Some(if numeric == 0x103 {
            "reported STATUS_PENDING; inspect IO_STATUS_BLOCK for completion"
        } else if numeric & (1u64 << 31) == 0 {
            "reported NT success status; inspect IO_STATUS_BLOCK for the byte count"
        } else {
            "reported NT failure status"
        }.into());
    }
    if matches!(name.as_str(), "ntwritevirtualmemory" | "zwwritevirtualmemory") {
        return Some(if numeric & (1u64 << 31) == 0 {
            "reported NT success status; inspect the bytes-written output parameter"
        } else {
            "reported NT failure status; inspect the byte-count output because partial writes may occur"
        }.into());
    }
    if matches!(name.as_str(), "fwrite" | "fwrite_unlocked") {
        return Some("reported number of elements written; compare with the requested count and check ferror".into());
    }
    if matches!(name.as_str(), "suspendthread" | "resumethread") {
        return Some(if signed == -1 {
            "reported thread control failure (DWORD -1)".into()
        } else {
            format!("reported previous suspend count: {numeric}")
        });
    }
    if matches!(name.as_str(), "task_for_pid" | "mach_vm_read" | "mach_vm_read_overwrite" | "mach_vm_write" | "mach_vm_allocate" | "mach_vm_map" | "mach_vm_protect" | "mach_vm_region" | "task_info" | "task_suspend" | "task_resume" | "task_terminate" | "thread_suspend" | "thread_resume" | "thread_terminate" | "thread_create_running" | "thread_set_state") {
        return Some(if numeric == 0 {
            "reported Mach status success (KERN_SUCCESS)".into()
        } else {
            format!("reported Mach status error ({numeric})")
        });
    }
    if matches!(name.as_str(), "waitforsingleobject" | "waitforsingleobjectex" | "waitformultipleobjects" | "waitformultipleobjectsex") {
        return Some(if numeric == u32::MAX as u64 || numeric == u64::MAX {
            "reported WAIT_FAILED"
        } else if numeric == 0x102 {
            "reported WAIT_TIMEOUT"
        } else if numeric == 0xC0 {
            "reported WAIT_IO_COMPLETION"
        } else if (0x80..0xC0).contains(&numeric) {
            "reported WAIT_ABANDONED_0 plus an object index"
        } else {
            "reported a signaled-object result; decode the index against the requested object count"
        }.into());
    }
    let outcome = if matches!(name.as_str(), "execl" | "execle" | "execlp" | "execve" | "execveat" | "execv" | "execvp" | "execvpe" | "fexecve") {
        if signed == -1 { "reported exec failure; successful exec replaces the process and does not return" }
        else { "reported an unexpected return from an exec-family API" }
    } else if matches!(name.as_str(), "posix_spawn" | "posix_spawnp") {
        if signed == 0 { "reported successful spawn" } else { "reported spawn error code (nonzero)" }
    } else if name == "winexec" {
        if numeric <= 31 { "reported WinExec failure (return value <= 31)" } else { "reported WinExec success (return value > 31)" }
    } else if matches!(name.as_str(), "shellexecute" | "shellexecutea" | "shellexecutew") {
        if numeric <= 32 { "reported ShellExecute failure (return value <= 32)" } else { "reported ShellExecute success (return value > 32)" }
    } else if name == "system" || name == "_system" {
        if signed == -1 { "reported system() launch or wait failure" } else { "reported wait status; decode it before inferring child exit" }
    } else if name.starts_with("reg") && !name.starts_with("register") {
        if numeric == 0 { "reported success (status 0)" } else { "reported error (nonzero status)" }
    } else if name.starts_with("nt") || name.starts_with("zw") || matches!(name.as_str(), "ldrloaddll" | "ldrgetprocedureaddress") {
        if numeric & (1u64 << 31) == 0 { "reported NT success status" } else { "reported NT failure status" }
    } else if matches!(name.as_str(), "urldownloadtofile" | "urldownloadtofilea" | "urldownloadtofilew" | "urldownloadtocachefilea" | "urldownloadtocachefilew" | "urlopentostreamw") {
        if numeric < 0x8000_0000 { "reported HRESULT success" } else { "reported HRESULT failure" }
    } else if name == "curl_easy_perform" {
        if numeric == 0 { "reported CURLcode success (CURLE_OK)" } else { "reported nonzero CURLcode error" }
    } else if matches!(name.as_str(), "getaddrinfo" | "wsastartup") {
        if numeric == 0 { "reported success (status 0)" } else { "reported resolver or Winsock startup error code" }
    } else if matches!(name.as_str(), "ssl_read" | "ssl_write") {
        if signed > 0 { "reported TLS plaintext byte count" } else { "reported nonpositive TLS result; inspect SSL_get_error and connection state" }
    } else if matches!(name.as_str(), "ssl_read_ex" | "ssl_write_ex") {
        if numeric != 0 { "reported SSL *_ex success; byte count is an output parameter" } else { "reported SSL *_ex failure; inspect SSL_get_error and connection state" }
    } else if matches!(name.as_str(), "registerclassa" | "registerclassw" | "registerclassexa" | "registerclassexw") {
        if numeric == 0 { "reported class registration failure (atom 0)" } else { "reported class registration success (nonzero atom)" }
    } else if matches!(name.as_str(), "registerservicectrlhandlera" | "registerservicectrlhandlerw" | "registerservicectrlhandlerexa" | "registerservicectrlhandlerexw") {
        if numeric == 0 { "reported null service-handler handle" } else { "reported non-null service-handler handle" }
    } else if matches!(name.as_str(), "open" | "open64" | "openat" | "openat64" | "creat" | "creat64" | "socket" | "accept" | "accept4" | "shm_open" | "memfd_create" | "pidfd_open") {
        if signed < 0 { "reported descriptor failure (-1 or errno)" } else { "reported nonnegative file descriptor" }
    } else if matches!(name.as_str(), "mmap" | "mmap64") {
        if signed == -1 { "reported MAP_FAILED sentinel" } else { "reported mapping address" }
    } else if matches!(name.as_str(), "malloc" | "calloc" | "realloc" | "aligned_alloc" | "valloc" | "pvalloc") {
        if numeric == 0 { "reported null allocation" } else { "reported non-null allocation" }
    } else if matches!(name.as_str(), "fork" | "vfork" | "clone" | "clone3") {
        if signed < 0 { "reported process creation failure" }
        else if signed == 0 { "reported child process" }
        else { "reported child process ID" }
    } else if matches!(name.as_str(), "read" | "pread" | "pread64" | "readv" | "write" | "pwrite" | "pwrite64" | "writev" | "pwritev" | "pwritev2" | "recv" | "recvfrom" | "recvmsg" | "send" | "sendto" | "sendmsg" | "cfwritestreamwrite" | "copy_file_range" | "splice" | "getrandom") {
        if signed < 0 { "reported I/O failure (-1 or errno)" } else { "reported I/O byte count" }
    } else if matches!(name.as_str(), "wsasend" | "wsasendto") {
        if numeric == 0 { "reported Winsock send success; inspect the bytes-sent output" } else { "reported Winsock send failure; inspect WSAGetLastError" }
    } else if name == "curl_easy_send" {
        if numeric == 0 { "reported CURLcode success; inspect the sent-byte output" } else { "reported nonzero CURLcode error" }
    } else if matches!(name.as_str(), "movefilea" | "movefilew" | "movefileexa" | "movefileexw" | "replacefilea" | "replacefilew" | "setfileattributesa" | "setfileattributesw") {
        if numeric == 0 { "reported false (BOOL API failure)" } else { "reported true (BOOL API success)" }
    } else if matches!(name.as_str(), "close" | "connect" | "mprotect" | "munmap" | "ftruncate" | "unlink" | "unlinkat" | "rename" | "renameat" | "renameat2" | "renamex_np" | "chmod" | "fchmod" | "fchmodat" | "lchmod" | "mkdir" | "mkdirat" | "rmdir" | "kill" | "ptrace" | "seccomp" | "prctl" | "pledge" | "unveil" | "wsasend" | "wsasendto") {
        if signed == 0 { "reported success (status 0)" } else { "reported failure (-1 or errno)" }
    } else if matches!(name.as_str(), "createprocess" | "createprocessa" | "createprocessw" | "createprocessasusera" | "createprocessasuserw" | "createprocesswithtokenw" | "createprocesswithlogonw" | "createprocessinternalw" | "shellexecuteexa" | "shellexecuteexw" | "ntcreateuserprocess" | "internetwritefile" | "winhttpwritedata" | "urldownloadtofilea" | "urldownloadtofilew" | "readfile" | "writefile" | "readprocessmemory" | "writeprocessmemory" | "virtualprotectex" | "internetreadfile" | "httpsendrequestw" | "winhttpsendrequest" | "winhttpreceiveresponse" | "winhttpreaddata" | "startservicew" | "controlservice" | "changeserviceconfig2w" | "deleteservice" | "credreadw" | "credwritew" | "creddeletew" | "internetsetoptionw" | "internetqueryoptionw" | "internetclosehandle" | "winhttpclosehandle" | "registerhotkey" | "registerwaitforsingleobject" | "enumprocesses" | "enumprocessmodules" | "enumprocessmodulesex" | "process32firsta" | "process32firstw" | "process32nexta" | "process32nextw" | "thread32first" | "thread32next" | "module32firsta" | "module32firstw" | "module32nexta" | "module32nextw" | "getthreadcontext" | "getexitcodeprocess" | "getexitcodethread") {
        if numeric == 0 { "reported false (API failure)" } else { "reported true" }
    } else if matches!(name.as_str(), "dlsym" | "getprocaddress") {
        if numeric == 0 { "reported null symbol address" } else { "reported non-null symbol address" }
    } else if matches!(name.as_str(), "internetopenw" | "internetconnectw" | "internetopenurlw" | "httpopenrequestw" | "winhttpopen" | "winhttpconnect" | "winhttpopenrequest" | "openprocess" | "openthread" | "createtoolhelp32snapshot" | "createfile" | "createfilew" | "createservicew" | "openscmanagerw" | "openservicew" | "loadlibrarya" | "loadlibraryw" | "loadlibraryexa" | "loadlibraryexw" | "dlopen") {
        if numeric == 0 || numeric == u32::MAX as u64 || numeric == u64::MAX { "reported null/invalid handle" } else { "reported non-null handle" }
    } else {
        return None;
    };
    Some(outcome.to_string())
}

fn api_reported_success(api: &str, raw_value: &str) -> bool {
    let name = api.rsplit(['!', ':']).next().unwrap_or(api).trim_start_matches('_').to_ascii_lowercase();
    let value = raw_value.trim().trim_start_matches('$');
    let numeric = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X"))
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .or_else(|| value.parse::<u64>().ok());
    numeric.is_some_and(|status| {
        if matches!(name.as_str(), "checkremotedebuggerpresent" | "getexitcodeprocess" | "getexitcodethread") { status != 0 }
        else { status != 0x103 && status & (1u64 << 31) == 0 }
    })
}

fn narrow_string_pointer(ty: &str) -> bool {
    let compact = ty.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>().join("").to_ascii_lowercase();
    matches!(compact.as_str(), "char*" | "signedchar*" | "unsignedchar*" | "lpcstr" | "pcstr" | "lpstr" | "pstr")
}

fn wide_string_pointer(ty: &str) -> bool {
    let compact = ty.split_whitespace().filter(|word| !matches!(*word, "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>().join("").to_ascii_lowercase();
    matches!(
        compact.as_str(),
        "lpwstr" | "lpcwstr" | "pwstr" | "pcwstr" | "wchar_t*" | "char16_t*" | "uint16_t*"
    )
}

fn parse_string_preview(lines: &[String], wide: bool) -> Option<String> {
    let mut bytes = Vec::new();
    let max_bytes = if wide { 192 } else { 96 };
    for line in lines {
        let Some((_, values)) = line.split_once(':') else { continue };
        for token in values.split_whitespace() {
            let Some(hex) = token.strip_prefix("0x") else { continue };
            if hex.is_empty() || hex.len() > 2 { continue; }
            let byte = u8::from_str_radix(hex, 16).ok()?;
            bytes.push(byte);
            if bytes.len() == max_bytes { break; }
        }
        if bytes.len() == max_bytes { break; }
    }
    if wide {
        let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|unit| *unit != 0).collect::<Vec<_>>();
        if units.is_empty() { return None; }
        Some(String::from_utf16_lossy(&units).chars().flat_map(char::escape_default).collect())
    } else {
        let bytes = bytes.into_iter().take_while(|byte| *byte != 0).collect::<Vec<_>>();
        if bytes.is_empty() { return None; }
        Some(String::from_utf8_lossy(&bytes).chars().flat_map(char::escape_default).collect())
    }
}

fn buffer_argument_indices(api: &str) -> Option<(usize, usize)> {
    let name = api.rsplit(['!', ':']).next().unwrap_or(api)
        .trim_start_matches('_').to_ascii_lowercase();
    match name.as_str() {
        "writefile" | "writefilea" | "writefilew" | "writefileex" | "writefileexa" | "writefileexw"
        | "internetwritefile" | "winhttpwritedata" => Some((1, 2)),
        "writeprocessmemory" => Some((2, 3)),
        "ntwritevirtualmemory" | "zwwritevirtualmemory" => Some((2, 3)),
        "ntwritefile" | "zwwritefile" => Some((5, 6)),
        "regsetvalueexa" | "regsetvalueexw" | "regsetvalueex" => Some((5, 6)),
        "regsetkeyvaluea" | "regsetkeyvaluew" => Some((4, 5)),
        "write" | "pwrite" | "pwrite64" | "send" | "sendto" | "ssl_write" | "bio_write" => Some((1, 2)),
        _ => None,
    }
}

fn parse_buffer_preview(lines: &[String], limit: usize) -> Option<String> {
    let limit = limit.min(64);
    let bytes = parse_memory_bytes(lines, limit)?;
    let hex = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" ");
    let ascii = bytes.iter().map(|byte| if byte.is_ascii_graphic() || *byte == b' ' { *byte as char } else { '.' }).collect::<String>();
    Some(format!("captured {} bytes: {hex} |{ascii}|", bytes.len()))
}

fn parse_memory_bytes(lines: &[String], limit: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit);
    for line in lines {
        let Some((_, values)) = line.split_once(':') else { continue };
        for token in values.split_whitespace() {
            let Some(hex) = token.strip_prefix("0x") else { continue };
            if hex.is_empty() || hex.len() > 2 { continue; }
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            if bytes.len() == limit { break; }
        }
        if bytes.len() == limit { break; }
    }
    if bytes.is_empty() { return None; }
    Some(bytes)
}

fn runtime_event_arguments(
    event: &DynamicEvent,
    annotation: Option<&RuntimeEventAnnotation>,
    arch: crate::loader::Arch,
    format: &str,
) -> Vec<RuntimeArgument> {
    let Some(annotation) = annotation.filter(|annotation| !annotation.api_signals.is_empty()) else { return Vec::new() };
    let Some(api) = annotation.api.as_deref() else { return Vec::new() };
    let registers: HashMap<String, String> = event.registers.iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone())).collect();
    let argument_registers = abi_argument_registers(arch, format);
    let prototype = crate::protos::find(api);
    let mut out = argument_registers.iter().enumerate().filter_map(|(index, register)| {
        let value = registers.get(*register)?.clone();
        let symbolic_value = symbolic_runtime_value(format, api, index, &value);
        let (ty, name) = prototype.as_ref().and_then(|prototype| prototype.params.get(index))
            .map(|(ty, name)| (ty.clone(), if name.trim().is_empty() { format!("arg{}", index + 1) } else { name.clone() }))
            .unwrap_or_else(|| ("?".into(), format!("arg{}", index + 1)));
        let string_preview = event.string_arguments.iter().find(|(param, _)| param == &name).map(|(_, text)| text.clone());
        Some(RuntimeArgument { name, ty, register: (*register).to_string(), value, symbolic_value, string_preview })
    }).collect::<Vec<_>>();
    if let Some(prototype) = &prototype {
        for index in argument_registers.len()..prototype.params.len() {
            let (ty, parameter) = &prototype.params[index];
            let Some((offset, width)) = stack_argument_location(arch, argument_registers.len(), index, &prototype.params) else { continue };
            let Some(raw) = read_stack_argument(&event.stack_words, offset, width) else { continue };
            let value = if arch == crate::loader::Arch::X86 { format!("0x{raw:08x}") } else { format!("0x{raw:x}") };
            let symbolic_value = symbolic_runtime_value(format, api, index, &value);
            let name = if parameter.trim().is_empty() { format!("arg{}", index + 1) } else { parameter.clone() };
            let string_preview = event.string_arguments.iter().find(|(param, _)| param == &name).map(|(_, text)| text.clone());
            out.push(RuntimeArgument { name, ty: ty.clone(), register: format!("stack+0x{offset:x}"), value, symbolic_value, string_preview });
        }
    }
    out
}

fn post_call_output_spec(
    api: &str,
    arch: crate::loader::Arch,
    argument_registers: &[String],
    registers: &[(String, String)],
    stack: &[String],
) -> Option<(String, u64, usize)> {
    let name = api.rsplit(['!', ':']).next().unwrap_or(api).trim_start_matches('_').to_ascii_lowercase();
    let query_process = matches!(name.as_str(), "ntqueryinformationprocess" | "zwqueryinformationprocess");
    let check_remote = name == "checkremotedebuggerpresent";
    let exit_code = matches!(name.as_str(), "getexitcodeprocess" | "getexitcodethread");
    if !query_process && !check_remote && !exit_code { return None; }
    let pointer_width = match arch {
        crate::loader::Arch::X86 => 4,
        crate::loader::Arch::X64 => 8,
        _ => return None,
    };
    let prototype = crate::protos::find(api)?;
    let stack_words = parse_stack_words(stack);
    let argument = |index: usize| -> Option<u64> {
        if let Some(register) = argument_registers.get(index) {
            return registers.iter().find(|(name, _)| name.eq_ignore_ascii_case(register))
                .and_then(|(_, value)| parse_register_pointer(value));
        }
        let (offset, width) = stack_argument_location(arch, argument_registers.len(), index, &prototype.params)?;
        read_stack_argument(&stack_words, offset, width)
    };
    let (label, pointer_index, width) = if check_remote {
        ("DebuggerPresent", 1, 4)
    } else if exit_code {
        (if name == "getexitcodeprocess" { "ProcessExitCode" } else { "ThreadExitCode" }, 1, 4)
    } else {
        let info_class = argument(1)?;
        let (label, width) = match info_class {
            7 => ("ProcessDebugPort", pointer_width),
            30 => ("ProcessDebugObjectHandle", pointer_width),
            31 => ("ProcessDebugFlags", 4),
            _ => return None,
        };
        (label, 2, width)
    };
    let output = argument(pointer_index)?;
    if output == 0 { return None; }
    if query_process && usize::try_from(argument(3)?).ok()? < width { return None; }
    Some((label.to_string(), output, width))
}

fn post_call_output_interpretation(name: &str, value: u64) -> Option<String> {
    match name {
        "DebuggerPresent" => Some(if value != 0 { "reported a debugger in the remote process" } else { "reported no debugger in the remote process" }.to_string()),
        "ProcessDebugPort" => Some(if value != 0 { "reported a non-zero debug port" } else { "reported a zero debug port" }.to_string()),
        "ProcessDebugObjectHandle" => Some(if value != 0 { "reported a non-zero debug-object handle" } else { "reported no debug-object handle" }.to_string()),
        "ProcessDebugFlags" => Some(if value == 0 { "reported flags consistent with a debugger being present" } else { "reported flags consistent with no debugger" }.to_string()),
        "ProcessExitCode" | "ThreadExitCode" => Some(if value == 259 {
            "reported STILL_ACTIVE (259)".to_string()
        } else {
            format!("reported exit code 0x{value:X}")
        }),
        _ => return None,
    }
}

fn symbolic_runtime_value(format: &str, api: &str, index: usize, value: &str) -> Option<String> {
    let raw = u64::from_str_radix(value.trim().strip_prefix("0x")?, 16).ok()?;
    crate::consts::symbolize(crate::consts::os_of(format), api, index, raw as i64)
}

fn runtime_arguments_json(arguments: &[RuntimeArgument]) -> Vec<serde_json::Value> {
    arguments.iter().map(|argument| {
        serde_json::json!({"name": argument.name, "type": argument.ty, "register": argument.register, "value": argument.value, "symbolic_value": argument.symbolic_value, "string_preview": argument.string_preview})
    }).collect()
}

fn runtime_event_json(
    event: &DynamicEvent,
    annotation: Option<&RuntimeEventAnnotation>,
    arch: crate::loader::Arch,
    format: &str,
) -> serde_json::Value {
    serde_json::json!({
        "id": event.id,
        "category": runtime_event_category(event, annotation),
        "api_call_state": api_call_state(event, annotation),
        "trace_step": event.trace_step,
        "return_value": event.return_value,
        "return_outcome": event.return_outcome,
        "api_stepped_over": event.api_stepped_over,
        "severity": annotation.filter(|annotation| !annotation.signals.is_empty()).map(|annotation| annotation.severity.as_str()).unwrap_or(event.severity.as_str()),
        "address": event.address,
        "message": event.message,
        "function": annotation.map(|annotation| annotation.function.as_str()),
        "api": annotation.and_then(|annotation| annotation.api.as_deref()),
        "heuristic_signals": annotation.map(|annotation| annotation.signals.clone()).unwrap_or_default(),
        "arguments": runtime_arguments_json(&runtime_event_arguments(event, annotation, arch, format)),
        "captured_registers": event.registers,
        "captured_stack_words": event.stack_words,
        "captured_string_arguments": event.string_arguments,
        "captured_buffer_arguments": event.buffer_arguments,
        "captured_output_arguments": event.output_arguments,
    })
}

fn format_runtime_arguments(arguments: &[RuntimeArgument]) -> String {
    arguments.iter().map(|argument| {
        let label = if argument.ty == "?" { format!("{} [{}]={}", argument.name, argument.register, argument.value) }
            else { format!("{} {} [{}]={}", argument.ty, argument.name, argument.register, argument.value) };
        let label = argument.symbolic_value.as_ref().map(|symbol| format!("{label} ({symbol})")).unwrap_or(label);
        if let Some(preview) = &argument.string_preview { format!("{label} → \"{preview}\"") }
        else { label }
    }).collect::<Vec<_>>().join(", ")
}

fn api_target_at(
    address: u64,
    analysis: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
) -> Option<String> {
    let instruction = analysis.insns.get(&address)?;
    let target = match instruction.flow {
        Flow::Call => instruction.target,
        Flow::IndirectCall => instruction.mem,
        _ => return None,
    };
    let (name, kind) = names.get(&target)?;
    (*kind == NameKind::Import).then(|| name.clone())
}

fn behavior_api_call_sites(
    analysis: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    signals: &[crate::detect::ThreatSignal],
) -> Vec<BehaviorCallSite> {
    let mut sites = analysis.insns.iter().filter_map(|(address, instruction)| {
        let return_address = address.checked_add(instruction.len as u64)?;
        let api = api_target_at(*address, analysis, names)?;
        let matched = signals.iter().filter(|signal| signal_matches_callee(signal, &api))
            .map(|signal| signal.name.clone()).collect::<Vec<_>>();
        if matched.is_empty() { return None; }
        let severity = signals.iter().filter(|signal| matched.contains(&signal.name)).map(|signal| signal.severity).max().unwrap_or(0);
        Some((*address, return_address, api, matched, severity))
    }).collect::<Vec<_>>();
    sites.sort_by(|a, b| b.4.cmp(&a.4).then(a.0.cmp(&b.0)));
    sites.truncate(64);
    sites.into_iter().map(|(address, return_address, api, signals, _)| (address, return_address, api, signals)).collect()
}

fn runtime_event_annotations(
    events: &[DynamicEvent],
    analysis: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    signals: &[crate::detect::ThreatSignal],
) -> HashMap<u64, RuntimeEventAnnotation> {
    events.iter().filter_map(|event| {
        let address = event.address?;
        let function = analysis.function_containing(address)?;
        let function_name = names.get(&function.start).map(|(name, _)| name.clone())
            .unwrap_or_else(|| format!("sub_{:X}", function.start));
        let api = api_target_at(address, analysis, names);
        let mut api_signals = api.as_ref().map(|api| signals.iter().filter(|signal| signal_matches_callee(signal, api))
            .map(|signal| signal.name.clone()).collect::<Vec<_>>()).unwrap_or_default();
        api_signals.sort();
        api_signals.dedup();
        let mut matched = signals.iter().filter(|signal| signal_matches_callee(signal, &function_name))
            .map(|signal| signal.name.clone()).collect::<Vec<_>>();
        matched.extend(api_signals.iter().cloned());
        matched.sort();
        matched.dedup();
        let severity = signals.iter().filter(|signal| matched.contains(&signal.name)).map(|signal| signal.severity).max().unwrap_or(0);
        let severity = match severity { 3 => "high", 2 => "medium", 1 => "info", _ => "info" }.to_string();
        let category = api.as_deref().filter(|_| !api_signals.is_empty()).map(behavior_api_category).unwrap_or("behavior-callsite").to_string();
        Some((address, RuntimeEventAnnotation { function: function_name, api, category, api_signals, signals: matched, severity }))
    }).collect()
}

fn effective_event_severity<'a>(
    event: &'a DynamicEvent,
    annotations: &'a HashMap<u64, RuntimeEventAnnotation>,
) -> &'a str {
    event.address.and_then(|address| annotations.get(&address))
        .filter(|annotation| !annotation.signals.is_empty())
        .map(|annotation| annotation.severity.as_str())
        .unwrap_or(event.severity.as_str())
}

// (trace step, call-site PC, callee entry, caller name, callee/API name, signals)
type RuntimeCall = (u64, u64, u64, String, String, Vec<String>);
struct RuntimeBehaviorSequence {
    kind: &'static str,
    first_step: u64,
    last_step: u64,
    first_pc: u64,
    last_pc: u64,
    first_call_site_pc: u64,
    last_call_site_pc: u64,
    memory_write_api: String,
    thread_control_api: String,
    apis: Vec<String>,
}

fn runtime_behavior_sequence_label(kind: &str) -> &'static str {
    match kind {
        "ordered_remote_allocation_write_protection_thread_control" => "Remote allocation, write, protection, then thread control",
        "ordered_remote_allocation_write_thread_control" => "Remote allocation, write, then thread control",
        "ordered_memory_write_protection_thread_control" => "Memory write, protection, then thread control",
        "ordered_memory_write_then_thread_control" => "Memory write followed by thread control",
        "ordered_data_write_then_process_execution" => "Data write followed by process execution",
        "ordered_data_write_then_runtime_code_loading" => "Data write followed by runtime code loading",
        "ordered_network_activity_then_process_execution" => "Network activity followed by process execution",
        "ordered_network_activity_then_runtime_code_loading" => "Network activity followed by runtime code loading",
        "ordered_network_file_write_then_process_execution" => "Network activity, file write, then process execution",
        "ordered_data_read_crypto_file_mutation" => "Read API, crypto API, then file mutation (heuristic)",
        "ordered_file_write_permission_change_then_process_execution" => "File write, permission change, then process execution",
        "ordered_file_write_rename_then_process_execution" => "File write, rename, then process execution",
        "ordered_image_unmap_replacement_context_resume" => "Image unmap, replacement, context update, then resume",
        "ordered_process_discovery_then_targeted_control" => "Process discovery followed by targeted process control",
        "ordered_registry_key_activity_then_value_write" => "Registry key activity followed by value write",
        "ordered_registry_key_activity_then_configuration_removal" => "Registry key activity followed by value or key removal",
        "ordered_token_security_then_process_execution" => "Token or privilege activity followed by process creation (heuristic)",
        "ordered_access_control_then_process_execution" => "Access-control update followed by process creation (heuristic)",
        "ordered_service_create_then_start" => "Service creation followed by start",
        "ordered_service_reconfigure_then_start" => "Service reconfiguration followed by start",
        _ => "Observed ordered API activity",
    }
}

fn observed_behavior_sequences(calls: &[RuntimeCall]) -> Vec<RuntimeBehaviorSequence> {
    let api_basename = |name: &str| {
        name.rsplit(['!', ':']).next().unwrap_or(name).to_ascii_lowercase()
            .trim_start_matches("__imp_").trim_start_matches("imp_").trim_start_matches('_')
            .split('@').next().unwrap_or("").to_string()
    };
    let has_api_variant = |name: &str, base: &str| {
        name == base || name.strip_prefix(base).is_some_and(|suffix| {
            matches!(suffix, "a" | "w" | "ex" | "exa" | "exw" | "asusera" | "asuserw" | "withtokenw" | "withlogonw" | "internalw")
        })
    };
    let is_remote_allocation = |name: &str| {
        let name = api_basename(name);
        ["virtualallocex", "ntallocatevirtualmemory", "zwallocatevirtualmemory", "ntmapviewofsection", "zwmapviewofsection", "mach_vm_allocate", "mach_vm_map"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_memory_write = |name: &str| {
        let name = api_basename(name);
        ["writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory", "process_vm_writev", "mach_vm_write", "task_write_for_pid"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_memory_protection = |name: &str| {
        let name = api_basename(name);
        ["virtualprotectex", "ntprotectvirtualmemory", "zwprotectvirtualmemory", "mach_vm_protect", "vm_protect"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_thread_control = |name: &str| {
        let name = api_basename(name);
        ["createremotethread", "ntcreatethreadex", "zwcreatethreadex", "queueuserapc", "ntqueueapcthread", "zwqueueapcthread", "rtlcreateuserthread", "thread_create_running"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_network_activity = |name: &str| {
        let name = api_basename(name);
        ["urldownloadtofile", "urldownloadtocachefile", "internetreadfile", "internetwritefile", "winhttpreaddata", "winhttpwritedata", "urlsessiondownloadtask", "recv", "recvfrom", "recvmsg", "send", "sendto", "sendmsg", "wsasend", "wsasendto", "curl_easy_perform", "curl_easy_send", "cfreadstreamread", "cfwritestreamwrite", "ssl_read", "ssl_read_ex", "ssl_write", "ssl_write_ex"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_process_discovery = |name: &str| {
        let name = api_basename(name);
        ["createtoolhelp32snapshot", "process32first", "process32next", "enumprocesses", "enumprocessmodules", "ntquerysysteminformation", "queryfullprocessimagename", "getprocessimagefilename"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_targeted_process_control = |name: &str| {
        let name = api_basename(name);
        ["openprocess", "ntopenprocess", "terminateprocess", "ntterminateprocess", "writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory", "process_vm_writev", "createremotethread", "ntcreatethreadex", "zwcreatethreadex", "queueuserapc", "ntqueueapcthread", "zwqueueapcthread", "ntunmapviewofsection", "zwunmapviewofsection", "ntmapviewofsection", "zwmapviewofsection", "setthreadcontext", "wow64setthreadcontext", "ntsetcontextthread", "zwsetcontextthread", "resumethread", "ntresumethread", "zwresumethread", "ntalertresumethread", "task_for_pid"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_image_unmap = |name: &str| {
        let name = api_basename(name);
        ["ntunmapviewofsection", "zwunmapviewofsection"]
            .iter()
            .any(|api| has_api_variant(&name, api))
    };
    let is_thread_context_update = |name: &str| {
        let name = api_basename(name);
        ["setthreadcontext", "wow64setthreadcontext", "ntsetcontextthread", "zwsetcontextthread"]
            .iter()
            .any(|api| has_api_variant(&name, api))
    };
    let is_thread_resume = |name: &str| {
        let name = api_basename(name);
        ["resumethread", "ntresumethread", "zwresumethread", "ntalertresumethread"]
            .iter()
            .any(|api| has_api_variant(&name, api))
    };
    let is_file_write = |name: &str| {
        let name = api_basename(name);
        ["writefile", "writefileex", "ntwritefile", "zwwritefile", "fwrite", "fwrite_unlocked", "write", "pwrite", "pwrite64", "writev", "pwritev", "pwritev2"]
            .iter().any(|api| name == *api || has_api_variant(&name, api))
    };
    let is_data_read = |name: &str| {
        let name = api_basename(name);
        ["readfile", "ntreadfile", "zwreadfile", "fread", "fread_unlocked", "read", "pread", "pread64", "readv", "preadv", "preadv2"]
            .iter().any(|api| name == *api || has_api_variant(&name, api))
    };
    let is_file_removal = |name: &str| {
        let name = api_basename(name);
        ["deletefile", "ntdeletefile", "zwdeletefile", "unlink", "unlinkat", "remove", "truncate", "ftruncate", "setendoffile"]
            .iter().any(|api| name == *api || has_api_variant(&name, api))
    };
    let is_crypto_operation = |name: &str| {
        let name = api_basename(name);
        ["cryptencrypt", "bcryptencrypt", "ncryptencrypt", "evp_encrypt", "cccrypt", "cccryptor", "mbedtls_cipher_", "crypto_secretbox", "crypto_aead_", "gcry_cipher_encrypt"]
            .iter().any(|api| name.starts_with(api))
    };
    let is_file_permission_change = |name: &str| {
        let name = api_basename(name);
        ["chmod", "fchmod", "fchmodat", "lchmod", "setfilepermissions", "setfileattributes"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_file_rename = |name: &str| {
        let name = api_basename(name);
        ["rename", "renameat", "renameat2", "renamex_np", "movefile", "movefileex", "replacefile"]
            .iter().any(|api| name == *api || has_api_variant(&name, api))
    };
    let is_service_manager_open = |name: &str| {
        let name = api_basename(name);
        ["openscmanager"].iter().any(|api| has_api_variant(&name, api))
    };
    let is_service_create = |name: &str| {
        let name = api_basename(name);
        ["createservice"].iter().any(|api| has_api_variant(&name, api))
    };
    let is_service_configure = |name: &str| {
        let name = api_basename(name);
        ["changeserviceconfig", "changeserviceconfig2"].iter().any(|api| has_api_variant(&name, api))
    };
    let is_service_start = |name: &str| {
        let name = api_basename(name);
        ["startservice"].iter().any(|api| has_api_variant(&name, api))
    };
    let is_token_security_change = |name: &str| {
        let name = api_basename(name);
        ["adjusttokenprivileges", "adjusttokengroups", "settokeninformation", "ntadjustprivilegestoken", "zwadjustprivilegestoken", "ntsetinformationtoken", "zwsetinformationtoken", "impersonateloggedonuser", "impersonateself", "reverttoself", "setthreadtoken", "ntimpersonatethread", "zwimpersonatethread", "createrestrictedtoken"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_access_control_change = |name: &str| {
        let name = api_basename(name);
        ["setnamedsecurityinfo", "setsecurityinfo", "setfilesecurity", "setkernelobjectsecurity", "ntsetsecurityobject", "zwsetsecurityobject"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_registry_key_open = |name: &str| {
        let name = api_basename(name);
        ["regopenkey", "regcreatekey", "ntopenkey", "ntcreatekey"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_registry_value_write = |name: &str| {
        let name = api_basename(name);
        ["regsetvalue", "regsetkeyvalue", "ntsetvaluekey"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let is_registry_configuration_removal = |name: &str| {
        let name = api_basename(name);
        ["regdeletevalue", "regdeletekey", "regdeletetree", "ntdeletekey", "ntdeletevaluekey"]
            .iter().any(|api| has_api_variant(&name, api))
    };
    let execution_kind = |name: &str| {
        let name = api_basename(name);
        if matches!(name.as_str(), "execl" | "execle" | "execlp" | "execve" | "execveat" | "execv" | "execvp" | "execvpe" | "fexecve" | "posix_spawn" | "posix_spawnp" | "system" | "popen" | "fork" | "vfork")
            || ["createprocess", "createprocessinternal", "ntcreateuserprocess", "shellexecute", "shellexecuteex", "winexec"].iter().any(|api| has_api_variant(&name, api)) {
            Some("ordered_network_activity_then_process_execution")
        } else if ["loadlibrary", "ldrloaddll", "dlopen"].iter().any(|api| has_api_variant(&name, api)) {
            Some("ordered_network_activity_then_runtime_code_loading")
        } else {
            None
        }
    };
    let mut sequences = Vec::new();
    for (control_index, control) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_thread_control(&control.4) { continue; }
        let write_start = control_index.saturating_sub(32);
        let Some(write_index) = calls[write_start..control_index]
            .iter().rposition(|call| is_memory_write(&call.4))
            .map(|offset| write_start + offset)
        else { continue };
        let write = &calls[write_index];
        if control.0.saturating_sub(write.0) > 256 { continue; }
        let protection_start = control_index.saturating_sub(32).max(write_index + 1);
        let protection = calls[protection_start..control_index]
            .iter()
            .rposition(|call| is_memory_protection(&call.4))
            .map(|offset| &calls[protection_start + offset])
            .filter(|call| control.0.saturating_sub(call.0) <= 256 && call.0.saturating_sub(write.0) <= 256);
        let allocation_start = write_index.saturating_sub(32);
        let allocation = calls[allocation_start..write_index]
            .iter()
            .rposition(|call| is_remote_allocation(&call.4))
            .map(|offset| &calls[allocation_start + offset])
            .filter(|call| write.0.saturating_sub(call.0) <= 256 && control.0.saturating_sub(call.0) <= 256);
        if let Some(allocation) = allocation {
            if let Some(protection) = protection {
                sequences.push(RuntimeBehaviorSequence {
                    kind: "ordered_remote_allocation_write_protection_thread_control",
                    first_step: allocation.0,
                    last_step: control.0,
                    first_pc: allocation.2,
                    last_pc: control.2,
                    first_call_site_pc: allocation.1,
                    last_call_site_pc: control.1,
                    memory_write_api: write.4.clone(),
                    thread_control_api: control.4.clone(),
                    apis: vec![allocation.4.clone(), write.4.clone(), protection.4.clone(), control.4.clone()],
                });
                continue;
            }
            sequences.push(RuntimeBehaviorSequence {
                kind: "ordered_remote_allocation_write_thread_control",
                first_step: allocation.0,
                last_step: control.0,
                first_pc: allocation.2,
                last_pc: control.2,
                first_call_site_pc: allocation.1,
                last_call_site_pc: control.1,
                memory_write_api: write.4.clone(),
                thread_control_api: control.4.clone(),
                apis: vec![allocation.4.clone(), write.4.clone(), control.4.clone()],
            });
        } else if let Some(protection) = protection {
            sequences.push(RuntimeBehaviorSequence {
                kind: "ordered_memory_write_protection_thread_control",
                first_step: write.0,
                last_step: control.0,
                first_pc: write.2,
                last_pc: control.2,
                first_call_site_pc: write.1,
                last_call_site_pc: control.1,
                memory_write_api: write.4.clone(),
                thread_control_api: control.4.clone(),
                apis: vec![write.4.clone(), protection.4.clone(), control.4.clone()],
            });
        } else {
            sequences.push(RuntimeBehaviorSequence {
                kind: "ordered_memory_write_then_thread_control",
                first_step: write.0,
                last_step: control.0,
                first_pc: write.2,
                last_pc: control.2,
                first_call_site_pc: write.1,
                last_call_site_pc: control.1,
                memory_write_api: write.4.clone(),
                thread_control_api: control.4.clone(),
                apis: vec![write.4.clone(), control.4.clone()],
            });
        }
    }
    // A network-related API followed by a process-launch API is useful triage
    // context, but temporal proximity alone does not prove downloaded content
    // was executed or that either API succeeded.
    for (execution_index, execution) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        let Some(kind) = execution_kind(&execution.4) else { continue };
        let start = execution_index.saturating_sub(32);
        if let Some(token_index) = calls[start..execution_index]
            .iter()
            .rposition(|call| is_token_security_change(&call.4))
            .map(|offset| start + offset)
        {
            let token_call = &calls[token_index];
            if execution.0.saturating_sub(token_call.0) <= 256 {
                sequences.push(RuntimeBehaviorSequence {
                    kind: "ordered_token_security_then_process_execution",
                    first_step: token_call.0,
                    last_step: execution.0,
                    first_pc: token_call.2,
                    last_pc: execution.2,
                    first_call_site_pc: token_call.1,
                    last_call_site_pc: execution.1,
                    memory_write_api: String::new(),
                    thread_control_api: String::new(),
                    apis: vec![token_call.4.clone(), execution.4.clone()],
                });
                if sequences.len() >= 256 { break; }
            }
        }
        if let Some(acl_index) = calls[start..execution_index]
            .iter()
            .rposition(|call| is_access_control_change(&call.4))
            .map(|offset| start + offset)
        {
            let acl_call = &calls[acl_index];
            if execution.0.saturating_sub(acl_call.0) <= 256 {
                sequences.push(RuntimeBehaviorSequence {
                    kind: "ordered_access_control_then_process_execution",
                    first_step: acl_call.0,
                    last_step: execution.0,
                    first_pc: acl_call.2,
                    last_pc: execution.2,
                    first_call_site_pc: acl_call.1,
                    last_call_site_pc: execution.1,
                    memory_write_api: String::new(),
                    thread_control_api: String::new(),
                    apis: vec![acl_call.4.clone(), execution.4.clone()],
                });
                if sequences.len() >= 256 { break; }
            }
        }
        if let Some(write_index) = calls[start..execution_index]
            .iter()
            .rposition(|call| is_file_write(&call.4))
            .map(|offset| start + offset)
        {
            let write = &calls[write_index];
            if execution.0.saturating_sub(write.0) <= 256 {
                let file_kind = if kind.ends_with("process_execution") {
                    "ordered_data_write_then_process_execution"
                } else {
                    "ordered_data_write_then_runtime_code_loading"
                };
                sequences.push(RuntimeBehaviorSequence {
                    kind: file_kind,
                    first_step: write.0,
                    last_step: execution.0,
                    first_pc: write.2,
                    last_pc: execution.2,
                    first_call_site_pc: write.1,
                    last_call_site_pc: execution.1,
                    memory_write_api: String::new(),
                    thread_control_api: String::new(),
                    apis: vec![write.4.clone(), execution.4.clone()],
                });
                if sequences.len() >= 256 { break; }
            }
        }
        let Some(network_index) = calls[start..execution_index]
            .iter()
            .rposition(|call| is_network_activity(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let network = &calls[network_index];
        if execution.0.saturating_sub(network.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind,
            first_step: network.0,
            last_step: execution.0,
            first_pc: network.2,
            last_pc: execution.2,
            first_call_site_pc: network.1,
            last_call_site_pc: execution.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![network.4.clone(), execution.4.clone()],
        });

    }
    // Read calls followed by crypto and a later file mutation are useful
    // ransomware triage context. Generic reads can target non-file handles;
    // the bounded API order does not prove a shared target or success.
    for (mutation_index, mutation) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_file_write(&mutation.4) && !is_file_removal(&mutation.4) && !is_file_rename(&mutation.4) { continue; }
        let start = mutation_index.saturating_sub(32);
        let Some(crypto_index) = calls[start..mutation_index]
            .iter()
            .rposition(|call| is_crypto_operation(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let Some(read_index) = calls[start..crypto_index]
            .iter()
            .rposition(|call| is_data_read(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let read = &calls[read_index];
        let crypto = &calls[crypto_index];
        if mutation.0.saturating_sub(read.0) > 256 || mutation.0.saturating_sub(crypto.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_data_read_crypto_file_mutation",
            first_step: read.0,
            last_step: mutation.0,
            first_pc: read.2,
            last_pc: mutation.2,
            first_call_site_pc: read.1,
            last_call_site_pc: mutation.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![read.4.clone(), crypto.4.clone(), mutation.4.clone()],
        });
    }
    // File staging followed by a permission change and execution is useful
    // cross-platform triage context. API order does not establish file identity
    // or success. This pass is independent of the network-correlation pass.
    for (execution_index, execution) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !execution_kind(&execution.4).is_some_and(|kind| kind.ends_with("process_execution")) { continue; }
        let start = execution_index.saturating_sub(32);
        let Some(permission_index) = calls[start..execution_index]
            .iter().rposition(|call| is_file_permission_change(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let Some(write_index) = calls[start..permission_index]
            .iter().rposition(|call| is_file_write(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let write = &calls[write_index];
        let permission = &calls[permission_index];
        if execution.0.saturating_sub(write.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_file_write_permission_change_then_process_execution",
            first_step: write.0,
            last_step: execution.0,
            first_pc: write.2,
            last_pc: execution.2,
            first_call_site_pc: write.1,
            last_call_site_pc: execution.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![write.4.clone(), permission.4.clone(), execution.4.clone()],
        });
    }
    // Tie network transfer, file output, and execution together when all three
    // call classes occur in order. This narrows review context while remaining
    // a temporal heuristic with no file, socket, or process identity proof.
    for (execution_index, execution) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !execution_kind(&execution.4).is_some_and(|kind| kind.ends_with("process_execution")) { continue; }
        let start = execution_index.saturating_sub(32);
        let Some(write_index) = calls[start..execution_index]
            .iter()
            .rposition(|call| is_file_write(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let Some(network_index) = calls[start..write_index]
            .iter()
            .rposition(|call| is_network_activity(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let network = &calls[network_index];
        let write = &calls[write_index];
        if execution.0.saturating_sub(network.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_network_file_write_then_process_execution",
            first_step: network.0,
            last_step: execution.0,
            first_pc: network.2,
            last_pc: execution.2,
            first_call_site_pc: network.1,
            last_call_site_pc: execution.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![network.4.clone(), write.4.clone(), execution.4.clone()],
        });
    }
    // A rename between file output and process execution can be relevant to
    // staged or replaced payload review, but path identity remains unknown.
    for (execution_index, execution) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !execution_kind(&execution.4).is_some_and(|kind| kind.ends_with("process_execution")) { continue; }
        let start = execution_index.saturating_sub(32);
        let Some(rename_index) = calls[start..execution_index]
            .iter().rposition(|call| is_file_rename(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let Some(write_index) = calls[start..rename_index]
            .iter().rposition(|call| is_file_write(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let write = &calls[write_index];
        let rename = &calls[rename_index];
        if execution.0.saturating_sub(write.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_file_write_rename_then_process_execution",
            first_step: write.0,
            last_step: execution.0,
            first_pc: write.2,
            last_pc: execution.2,
            first_call_site_pc: write.1,
            last_call_site_pc: execution.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![write.4.clone(), rename.4.clone(), execution.4.clone()],
        });
    }
    // Process enumeration followed by an operation against another process is
    // useful behavior context. The ordering is a heuristic and does not prove
    // that the same PID was selected or that the control API succeeded.
    for (control_index, control) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_targeted_process_control(&control.4) { continue; }
        let start = control_index.saturating_sub(32);
        let Some(discovery_index) = calls[start..control_index]
            .iter()
            .rposition(|call| is_process_discovery(&call.4))
            .map(|offset| start + offset)
        else { continue };
        let discovery = &calls[discovery_index];
        if control.0.saturating_sub(discovery.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_process_discovery_then_targeted_control",
            first_step: discovery.0,
            last_step: control.0,
            first_pc: discovery.2,
            last_pc: control.2,
            first_call_site_pc: discovery.1,
            last_call_site_pc: control.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![discovery.4.clone(), control.4.clone()],
        });
    }
    // Service installation/configuration followed by start is a useful
    // persistence-triage pattern, but the trace cannot establish API success
    // or that the same service handle was used throughout.
    for (start_index, start_call) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_service_start(&start_call.4) { continue; }
        let stage_start = start_index.saturating_sub(32);
        let Some(stage_index) = calls[stage_start..start_index]
            .iter()
            .rposition(|call| is_service_create(&call.4) || is_service_configure(&call.4))
            .map(|offset| stage_start + offset)
        else { continue };
        let stage = &calls[stage_index];
        if start_call.0.saturating_sub(stage.0) > 256 { continue; }
        let manager_start = stage_index.saturating_sub(32);
        let manager = calls[manager_start..stage_index]
            .iter()
            .rposition(|call| is_service_manager_open(&call.4))
            .map(|offset| &calls[manager_start + offset])
            .filter(|call| stage.0.saturating_sub(call.0) <= 256 && start_call.0.saturating_sub(call.0) <= 256);
        let first = manager.unwrap_or(stage);
        sequences.push(RuntimeBehaviorSequence {
            kind: if is_service_create(&stage.4) { "ordered_service_create_then_start" } else { "ordered_service_reconfigure_then_start" },
            first_step: first.0,
            last_step: start_call.0,
            first_pc: first.2,
            last_pc: start_call.2,
            first_call_site_pc: first.1,
            last_call_site_pc: start_call.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: if let Some(manager) = manager {
                vec![manager.4.clone(), stage.4.clone(), start_call.4.clone()]
            } else {
                vec![stage.4.clone(), start_call.4.clone()]
            },
        });
    }
    // Registry-key activity followed by a value write is useful review
    // context; without captured key/value arguments it does not identify a
    // persistence location or prove that the write succeeded.
    for (write_index, write_call) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_registry_value_write(&write_call.4) { continue; }
        let search_start = write_index.saturating_sub(32);
        let Some(key_index) = calls[search_start..write_index]
            .iter()
            .rposition(|call| is_registry_key_open(&call.4))
            .map(|offset| search_start + offset)
        else { continue };
        let key_open = &calls[key_index];
        if write_call.0.saturating_sub(key_open.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_registry_key_activity_then_value_write",
            first_step: key_open.0,
            last_step: write_call.0,
            first_pc: key_open.2,
            last_pc: write_call.2,
            first_call_site_pc: key_open.1,
            last_call_site_pc: write_call.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![key_open.4.clone(), write_call.4.clone()],
        });
    }
    // Key activity followed by a registry removal call is useful review
    // context; the bounded trace does not prove the same key was affected or
    // that either API succeeded.
    for (delete_index, delete_call) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_registry_configuration_removal(&delete_call.4) { continue; }
        let search_start = delete_index.saturating_sub(32);
        let Some(key_index) = calls[search_start..delete_index]
            .iter()
            .rposition(|call| is_registry_key_open(&call.4))
            .map(|offset| search_start + offset)
        else { continue };
        let key_open = &calls[key_index];
        if delete_call.0.saturating_sub(key_open.0) > 256 { continue; }
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_registry_key_activity_then_configuration_removal",
            first_step: key_open.0,
            last_step: delete_call.0,
            first_pc: key_open.2,
            last_pc: delete_call.2,
            first_call_site_pc: key_open.1,
            last_call_site_pc: delete_call.1,
            memory_write_api: String::new(),
            thread_control_api: String::new(),
            apis: vec![key_open.4.clone(), delete_call.4.clone()],
        });
    }
    // This ordered API pattern is useful when triaging process hollowing, but
    // does not establish that the calls target one process or succeed.
    for (resume_index, resume) in calls.iter().enumerate() {
        if sequences.len() >= 256 { break; }
        if !is_thread_resume(&resume.4) { continue; }
        let context_start = resume_index.saturating_sub(32);
        let Some(context_index) = calls[context_start..resume_index]
            .iter()
            .rposition(|call| is_thread_context_update(&call.4))
            .map(|offset| context_start + offset)
        else { continue };
        let context = &calls[context_index];
        let unmap_start = context_index.saturating_sub(32);
        let Some(unmap_index) = calls[unmap_start..context_index]
            .iter()
            .rposition(|call| is_image_unmap(&call.4))
            .map(|offset| unmap_start + offset)
        else { continue };
        let unmap = &calls[unmap_index];
        if resume.0.saturating_sub(unmap.0) > 256 { continue; }
        let replacements = calls[unmap_index + 1..context_index]
            .iter()
            .filter(|call| is_remote_allocation(&call.4) || is_memory_write(&call.4))
            .collect::<Vec<_>>();
        if replacements.is_empty() { continue; }
        let mut apis = vec![unmap.4.clone()];
        apis.extend(replacements.iter().map(|call| call.4.clone()));
        apis.push(context.4.clone());
        apis.push(resume.4.clone());
        let memory_write_api = replacements
            .iter()
            .find(|call| is_memory_write(&call.4))
            .map(|call| call.4.clone())
            .unwrap_or_default();
        sequences.push(RuntimeBehaviorSequence {
            kind: "ordered_image_unmap_replacement_context_resume",
            first_step: unmap.0,
            last_step: resume.0,
            first_pc: unmap.2,
            last_pc: resume.2,
            first_call_site_pc: unmap.1,
            last_call_site_pc: resume.1,
            memory_write_api,
            thread_control_api: resume.4.clone(),
            apis,
        });
    }
    sequences
}

fn sequence_call_sites(sequence: &RuntimeBehaviorSequence, calls: &[RuntimeCall]) -> Vec<(u64, u64, String)> {
    let mut cursor = calls.partition_point(|call| call.0 < sequence.first_step);
    let mut sites = Vec::with_capacity(sequence.apis.len());
    for api in &sequence.apis {
        let Some(relative) = calls[cursor..].iter().take_while(|call| call.0 <= sequence.last_step)
            .position(|call| call.4.as_str() == api.as_str()) else { break };
        cursor += relative;
        let call = &calls[cursor];
        sites.push((call.0, call.1, api.clone()));
        cursor += 1;
    }
    sites
}

fn normalized_runtime_api_name(name: &str) -> String {
    name.rsplit(['!', ':']).next().unwrap_or(name)
        .trim_start_matches("__imp_").trim_start_matches("imp_").trim_start_matches('_')
        .split('@').next().unwrap_or(name).to_ascii_lowercase()
}

fn signal_matches_callee(signal: &crate::detect::ThreatSignal, callee_name: &str) -> bool {
    let callee = normalized_runtime_api_name(callee_name);
    signal.evidence.strip_prefix("imports:")
        .and_then(|evidence| evidence.split(';').next())
        .map(|apis| apis.split(',').any(|api| normalized_runtime_api_name(api.trim()) == callee))
        .unwrap_or(false)
}

fn observed_runtime_calls(
    trace: &[u64],
    first_step: u64,
    analysis: &Analysis,
    names: &HashMap<u64, (String, NameKind)>,
    signals: &[crate::detect::ThreatSignal],
) -> Vec<RuntimeCall> {
    trace.windows(2).enumerate().filter_map(|(offset, pair)| {
        let step = first_step.saturating_add(offset as u64);
        let from = pair[0];
        let to = pair[1];
        let instruction = analysis.insns.get(&from)?;
        if !matches!(instruction.flow, Flow::Call | Flow::IndirectCall) { return None; }
        let caller = analysis.function_containing(from)?;
        let callee = analysis.function_containing(to)?;
        if instruction.flow == Flow::Call
            && (instruction.target == 0 || (instruction.target != to && instruction.target != callee.start)) { return None; }
        let name_at = |address: u64| names.get(&address).map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{address:X}"));
        let caller_name = name_at(caller.start);
        let callee_name = name_at(callee.start);
        let matched_signals = signals.iter().filter(|signal| signal_matches_callee(signal, &callee_name)).map(|signal| signal.name.clone()).collect();
        Some((step, from, to, caller_name, callee_name, matched_signals))
    }).collect()
}

impl Dbg {
    pub fn start(path: &str, arch_flag: Option<&str>, args: &str, remote: &str, attach_pid: &str, hardware_breakpoints: bool, bps: &[u64], conditions: &HashMap<u64, String>, behavior_sites: &[BehaviorCallSite], stack_arch: crate::loader::Arch, argument_registers: &[String], capture_string_arguments: bool) -> Result<Dbg, String> {
        let attach_pid = attach_pid.trim();
        if !attach_pid.is_empty()
            && !attach_pid
                .parse::<libc::pid_t>()
                .is_ok_and(|pid| pid > 0)
        {
            return Err("Process ID must be a positive integer in the supported range.".into());
        }
        let remote = remote.trim();
        if !remote.is_empty() && !attach_pid.is_empty() {
            return Err("Choose either a remote target or a local process ID.".into());
        }
        if !remote.is_empty() && !valid_remote_target(remote) {
            return Err("Remote target must be a hostname or IP address with a valid port (IPv6 in brackets).".into());
        }
        // lldb needs a terminal: without one it buffers its output and stalls while the program runs
        let (mut master, mut slave) = (0i32, 0i32);
        if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
            return Err("Couldn't open a terminal for lldb".into());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            libc::tcgetattr(slave.as_raw_fd(), &mut t);
            t.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK | libc::ECHONL);
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t);
        }
        let mut stdio_fds = Vec::with_capacity(3);
        for _ in 0..3 {
            let fd = unsafe { libc::dup(slave.as_raw_fd()) };
            if fd < 0 {
                return Err(format!("Couldn't duplicate debugger terminal ({})", std::io::Error::last_os_error()));
            }
            stdio_fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let mut cmd = Command::new("lldb");
        cmd.arg("--no-lldbinit").env("TERM", "dumb");
        cmd.stdin(Stdio::from(File::from(stdio_fds.remove(0))));
        cmd.stdout(Stdio::from(File::from(stdio_fds.remove(0))));
        cmd.stderr(Stdio::from(File::from(stdio_fds.remove(0))));
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| format!("Couldn't start lldb ({e}). Install Xcode's command line tools: xcode-select --install"))?;
        drop(slave);
        let stdin = File::from(master);
        let reader = stdin.try_clone().map_err(|e| e.to_string())?;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut reader = reader;
            let mut acc = String::new();
            let mut buf = [0u8; 4096];
            let strip = |t: &str| -> String {
                let mut out = String::new();
                let mut in_esc = false;
                for c in t.chars() {
                    if in_esc { if c.is_ascii_alphabetic() { in_esc = false } continue }
                    if c == '\x1b' { in_esc = true; continue }
                    if c != '\r' { out.push(c) }
                }
                out
            };
            loop {
                let n = match reader.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                while let Some(pos) = acc.find('\n') {
                    let line: String = acc.drain(..=pos).collect();
                    let _ = tx.send(strip(&line));
                }
                // lldb shows "(lldb) " without a newline when it is ready for the next command
                let t = strip(&acc);
                if t.trim_end().ends_with("(lldb)") && t.ends_with(' ') {
                    let before = t.trim_end().trim_end_matches("(lldb)").to_string();
                    if !before.trim().is_empty() { let _ = tx.send(format!("{before}\n")); }
                    let _ = tx.send(format!("{DONE}\n"));
                    acc.clear();
                }
            }
        });
        let mut d = Dbg {
            child,
            stdin,
            rx,
            buf: vec![],
            queue: VecDeque::new(),
            inflight: None,
            ready: false,
            last_cmd: String::new(),
            state: RunState::Starting,
            local_target: remote.is_empty(),
            target_pid: if remote.is_empty() && !attach_pid.is_empty() { Some(attach_pid.to_owned()) } else { None },
            slide: 0,
            pc: None,
            regs: vec![],
            stack: vec![],
            memory: vec![],
            bt: vec![],
            watch_values: HashMap::new(),
            trace: Vec::new(),
            trace_total_steps: 0,
            dynamic_events: Vec::new(),
            next_event_id: 0,
            behavior_site_apis: behavior_sites.iter().map(|(address, _, api, _)| (*address, api.clone())).collect(),
            behavior_site_returns: behavior_sites.iter().map(|(address, return_address, _, _)| (*address, *return_address)).collect(),
            pending_api_return: None,
            argument_registers: argument_registers.to_vec(),
            capture_string_arguments,
            trace_enabled: false,
            trace_active: false,
            trace_remaining: 0,
            watch_exprs: vec![],
            console: VecDeque::new(),
            bp_ids: HashMap::new(),
            bp_conditions: conditions.clone(),
            pending_bps: bps.to_vec(),
            stack_arch,
            hardware_breakpoints,
        };
        d.push(Kind::Plain, "settings set auto-confirm true");
        d.push(Kind::Plain, "settings set stop-line-count-before 0");
        let a = arch_flag.map(|a| format!("-a {a} ")).unwrap_or_default();
        d.push(Kind::Plain, &format!("target create {a}\"{path}\""));
        if !remote.is_empty() {
            d.push(Kind::Launch, &format!("gdb-remote {remote}"));
        } else if !attach_pid.is_empty() {
            d.push(Kind::Launch, &format!("process attach --pid {attach_pid}"));
        } else {
            d.push(Kind::Launch, &format!("process launch --stop-at-entry --stdin /dev/null -- {args}"));
        }
        d.push(Kind::Slide, "target modules list -o -f");
        Ok(d)
    }

    fn push(&mut self, kind: Kind, cmd: &str) {
        self.queue.push_back(Req { kind, cmd: cmd.to_string() });
    }

    fn queue_buffer_previews(&mut self, event_id: u64, api: &str, allow_stack: bool) {
        let Some((pointer_index, length_index)) = buffer_argument_indices(api) else { return };
        let Some(prototype) = crate::protos::find(api) else { return };
        let event_has_preview = self.dynamic_events.iter().find(|event| event.id == event_id)
            .is_some_and(|event| !event.buffer_arguments.is_empty());
        if event_has_preview { return; }
        let pointer_name = prototype.params.get(pointer_index)
            .map(|(_, name)| if name.trim().is_empty() { format!("arg{}", pointer_index + 1) } else { name.clone() })
            .unwrap_or_else(|| format!("arg{}", pointer_index + 1));
        if self.queue.iter().any(|request| matches!(
            &request.kind,
            Kind::BufferArgument { event_id: queued_id, name, .. }
                if *queued_id == event_id && *name == pointer_name
        )) { return; }

        let argument_value = |index: usize| -> Option<u64> {
            if let Some(register) = self.argument_registers.get(index) {
                return self.regs.iter().find(|(name, _)| name.eq_ignore_ascii_case(register))
                    .and_then(|(_, value)| parse_register_pointer(value));
            }
            if !allow_stack { return None; }
            let (offset, width) = stack_argument_location(self.stack_arch, self.argument_registers.len(), index, &prototype.params)?;
            read_stack_argument(&parse_stack_words(&self.stack), offset, width)
        };
        let Some(pointer) = argument_value(pointer_index).filter(|pointer| *pointer != 0) else { return };
        let Some(requested) = argument_value(length_index).and_then(|value| usize::try_from(value).ok()) else { return };
        if requested == 0 { return; }
        let captured = requested.min(64);
        let command = format!("memory read -f x -s 1 -c {captured} 0x{pointer:x}");
        self.push(Kind::BufferArgument { event_id, name: pointer_name, requested, captured }, &command);
    }

    fn log_console(&mut self, line: String) {
        if self.console.len() >= MAX_DEBUG_CONSOLE_LINES {
            self.console.pop_front();
        }
        self.console.push_back(line);
    }

    fn log_console_lines(&mut self, lines: impl IntoIterator<Item = String>) {
        for line in lines {
            self.log_console(line);
        }
    }

    pub fn command(&mut self, cmd: &str) {
        self.push(Kind::Plain, cmd);
        self.log_console(format!("> {cmd}"));
    }

    pub fn resume(&mut self, cmd: &str) {
        if self.state != RunState::Stopped {
            return;
        }
        self.pending_api_return = if cmd == "thread step-inst-over" {
            self.pc.and_then(|address| {
                let return_address = *self.behavior_site_returns.get(&address)?;
                let api = self.behavior_site_apis.get(&address)?;
                let register = crate::protos::find(api).filter(|prototype| prototype.ret.trim() != "void")
                    .and_then(|_| abi_return_register(self.stack_arch));
                let event = self.dynamic_events.iter().rev().find(|event| event.address == Some(address))?;
                let output = post_call_output_spec(api, self.stack_arch, &self.argument_registers, &self.regs, &self.stack);
                Some((event.id, return_address, register, api.clone(), output))
            })
        } else {
            None
        };
        self.push(Kind::Resume, cmd);
    }

    pub fn queue_idle(&self) -> bool {
        self.queue.is_empty() && self.inflight.is_none()
    }

    pub fn interrupt(&mut self) {
        if self.state == RunState::Running {
            // lldb stops the program when it gets SIGINT
            let _ = self.stdin.write_all(&[3]); // ^C reaches lldb through the terminal and stops the program
        }
    }

    /// Steps one instruction at a time and records each resulting PC, up to the requested limit.
    pub fn trace_instructions(&mut self, count: usize) -> Result<(), String> {
        if self.state != RunState::Stopped || !self.queue_idle() {
            return Err("Instruction tracing starts when the target is stopped and the debugger is idle.".into());
        }
        let count = count.clamp(1, MAX_STEPS);
        let pc = self.pc.ok_or("The current instruction address is unavailable.")?;
        self.record_trace_pc(pc);
        self.trace_active = true;
        self.trace_remaining = count;
        self.push(Kind::TraceStep, "thread step-inst");
        Ok(())
    }

    pub fn stop_trace(&mut self) {
        self.trace_active = false;
        self.trace_remaining = 0;
    }

    fn record_trace_pc(&mut self, pc: u64) {
        self.trace.push(pc);
        self.trace_total_steps = self.trace_total_steps.saturating_add(1);
        if self.trace.len() > MAX_STEPS { self.trace.remove(0); }
    }

    pub fn set_bp(&mut self, addr: u64, on: bool) {
        if on {
            if self.slide == 0 && self.state == RunState::Starting {
                self.pending_bps.push(addr);
            } else {
                let hw = if self.hardware_breakpoints { " -H" } else { "" };
                self.push(Kind::Bp(addr), &format!("breakpoint set{hw} -a 0x{:x}", addr + self.slide));
            }
        } else {
            self.bp_conditions.remove(&addr);
            if let Some(id) = self.bp_ids.remove(&addr) {
                self.push(Kind::Plain, &format!("breakpoint delete {id}"));
            }
        }
        self.pending_bps.retain(|a| on || *a != addr);
    }

    pub fn set_condition(&mut self, addr: u64, condition: &str) {
        let condition = condition.trim();
        if condition.contains(['\n', '\r']) { return; }
        if condition.is_empty() {
            self.bp_conditions.remove(&addr);
        } else {
            self.bp_conditions.insert(addr, condition.to_string());
        }
        if let Some(id) = self.bp_ids.get(&addr).copied() {
            let escaped = condition.replace('\\', "\\\\").replace('"', "\\\"");
            let cmd = if condition.is_empty() {
                format!("breakpoint modify --condition '' {id}")
            } else {
                format!("breakpoint modify --condition \"{escaped}\" {id}")
            };
            self.push(Kind::Plain, &cmd);
        }
    }

    fn send_next(&mut self) {
        if self.inflight.is_some() || !self.ready {
            return;
        }
        let Some(r) = self.queue.pop_front() else { return };
        let ok = writeln!(self.stdin, "{}", r.cmd).is_ok() && self.stdin.flush().is_ok();
        if !ok {
            self.state = RunState::Exited;
            self.log_console("lldb stopped responding.".into());
            return;
        }
        if matches!(r.kind, Kind::Resume | Kind::TraceStep | Kind::Launch) {
            self.state = RunState::Running;
        }
        self.ready = false;
        self.last_cmd = r.cmd.clone();
        self.buf.clear();
        self.inflight = Some(r.kind);
    }

    fn after_stop(&mut self) {
        self.push(Kind::Pc, "register read pc");
        self.push(Kind::Regs, "register read");
        self.push(Kind::Stack, "memory read -s8 -fx -c24 $sp");
        self.push(Kind::Bt, "thread backtrace -c 16");
        for expression in self.watch_exprs.clone() {
            self.push(Kind::Watch(expression.clone()), &format!("expression -- {expression}"));
        }
    }

    fn mark_target_exited(&mut self) {
        self.state = RunState::Exited;
        self.pc = None;
        self.queue.clear();
        self.pending_api_return = None;
        self.trace_active = false;
        self.trace_remaining = 0;
    }

    fn retain_dynamic_event(&mut self, message: String) {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.wrapping_add(1);
        self.dynamic_events.push(DynamicEvent::new(id, message));
        if self.dynamic_events.len() > 512 { self.dynamic_events.remove(0); }
    }

    pub fn set_watches(&mut self, expressions: Vec<String>) {
        let mut seen = std::collections::HashSet::new();
        let mut normalized = Vec::new();
        for expression in expressions {
            let expression = expression.trim();
            if expression.is_empty()
                || expression.len() > MAX_DEBUG_WATCH_EXPRESSION_BYTES
                || expression.chars().any(char::is_control)
            {
                continue;
            }
            let expression = expression.to_string();
            if seen.insert(expression.clone()) {
                normalized.push(expression);
                if normalized.len() == MAX_DEBUG_WATCHES { break; }
            }
        }
        let expressions = normalized;
        if expressions == self.watch_exprs { return; }
        self.watch_exprs = expressions;
        self.watch_values.retain(|expr, _| self.watch_exprs.contains(expr));
        if self.state == RunState::Stopped {
            for expression in self.watch_exprs.clone() {
                self.push(Kind::Watch(expression.clone()), &format!("expression -- {expression}"));
            }
        }
    }

    pub fn read_memory(&mut self, address: &str) -> Result<(), String> {
        if self.state != RunState::Stopped { return Err("Pause the target before reading memory.".into()); }
        let a = address.trim().trim_start_matches("0x").trim_start_matches("0X");
        if a.is_empty() || a.len() > 16 || !a.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Enter a hexadecimal memory address.".into());
        }
        let address = u64::from_str_radix(a, 16).map_err(|_| "Invalid memory address.")?;
        self.push(Kind::Memory, &format!("memory read -f x -s 1 -c 128 0x{address:x}"));
        Ok(())
    }

    fn set_memory_watchpoint(&mut self, address: &str, size: usize, access: WatchAccess) -> Result<(), String> {
        if self.state != RunState::Stopped {
            return Err("Pause the target before setting a memory watchpoint.".into());
        }
        if !matches!(size, 1 | 2 | 4 | 8) {
            return Err("Memory watchpoint size must be 1, 2, 4, or 8 bytes.".into());
        }
        let address = address.trim().strip_prefix("0x").or_else(|| address.trim().strip_prefix("0X")).unwrap_or(address.trim());
        if address.is_empty() || address.len() > 16 || !address.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Enter a valid hexadecimal memory address.".into());
        }
        let address = u64::from_str_radix(address, 16).map_err(|_| "Enter a valid hexadecimal memory address.")?;
        if address % size as u64 != 0 {
            return Err(format!("Align the address to the selected {size}-byte watchpoint size."));
        }
        let ty = match size { 1 => "unsigned char", 2 => "unsigned short", 4 => "unsigned int", _ => "unsigned long long" };
        self.command(&format!("watchpoint set expression -w {} -s {size} -- *({ty}*)0x{address:X}", access.lldb()));
        Ok(())
    }

    /// Reads lldb's output. Returns the new program counter (static address) when the program stopped somewhere new.
    pub fn poll(&mut self) -> Option<u64> {
        let mut new_pc = None;
        while let Ok(line) = self.rx.try_recv() {
            let l = clean(&line);
            if l.trim() == DONE {
                self.ready = true;
                let lines = std::mem::take(&mut self.buf);
                if let Some(k) = self.inflight.take() {
                    new_pc = new_pc.or(self.finish(k, lines));
                }
            } else if l.trim().is_empty() || l.trim() == self.last_cmd {
                // blank lines and the echo of the command we just sent
            } else if self.inflight.is_some() {
                self.buf.push(l);
            } else {
                self.log_console(l);
            }
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            if self.state != RunState::Exited {
                self.mark_target_exited();
                self.ready = false;
                self.inflight = None;
                self.log_console(format!("lldb exited{}.", status.code().map(|code| format!(" with status {code}")).unwrap_or_default()));
            }
        }
        self.send_next();
        new_pc
    }

    fn finish(&mut self, kind: Kind, lines: Vec<String>) -> Option<u64> {
        let joined = lines.join("\n");
        match kind {
            Kind::Slide => {
                // "[  0] 0x0000000000000000 /path/to/program"
                if let Some(l) = lines.iter().find(|l| l.trim_start().starts_with("[  0]") || l.trim_start().starts_with("[0]")) {
                    self.slide = parse_hex_after(l, "]").unwrap_or(0);
                }
                let bps: Vec<u64> = std::mem::take(&mut self.pending_bps);
                for a in bps {
                    self.set_bp(a, true);
                }
                if self.state != RunState::Exited {
                    self.state = RunState::Stopped;
                }
                self.log_console_lines(lines);
                self.after_stop();
            }
            Kind::Launch | Kind::Resume | Kind::TraceStep => {
                self.log_console_lines(lines.iter().cloned());
                if self.local_target && self.target_pid.is_none() {
                    self.target_pid = lldb_process_pid(&lines);
                }
                if let Some(reason) = lines.iter().find(|line| line.contains("stop reason")) {
                    self.retain_dynamic_event(reason.clone());
                }
                if joined.contains("exited with status") || (joined.contains("Process") && joined.contains("exited")) {
                    self.mark_target_exited();
                    self.retain_dynamic_event(lines.iter().find(|line| line.contains("exited")).cloned().unwrap_or_else(|| "process exited".into()));
                } else if joined.contains("error:") && !joined.contains("stop reason") {
                    self.mark_target_exited();
                } else {
                    self.state = RunState::Stopped;
                    if kind == Kind::TraceStep && self.trace_active {
                        self.push(Kind::Pc, "register read pc");
                    } else if kind == Kind::Resume || kind == Kind::TraceStep {
                        self.after_stop();
                    }
                }
            }
            Kind::Pc => {
                if let Some(pc) = lines.iter().find_map(|l| parse_hex_after(l, "= ")) {
                    self.pc = Some(pc.wrapping_sub(self.slide));
                    let trace_tracking = self.trace_enabled || self.trace_active;
                    if self.pending_api_return.as_ref().is_some_and(|(_, expected, _, _, _)| self.pc != Some(*expected)) {
                        self.pending_api_return = None;
                    }
                    if let Some(event) = self.dynamic_events.iter_mut().rev().find(|event| event.address.is_none()) {
                        event.address = self.pc;
                    }
                    if self.trace_enabled && !self.trace_active {
                        let pc = pc.wrapping_sub(self.slide);
                        if self.trace.last() != Some(&pc) { self.record_trace_pc(pc); }
                    }
                    if self.trace_active {
                        let pc = pc.wrapping_sub(self.slide);
                        self.trace_remaining = self.trace_remaining.saturating_sub(1);
                        if self.trace_remaining > 0 {
                            self.record_trace_pc(pc);
                            self.push(Kind::TraceStep, "thread step-inst");
                        } else {
                            self.trace_active = false;
                            self.push(Kind::Regs, "register read");
                            self.push(Kind::Stack, "memory read -s8 -fx -c24 $sp");
                            self.push(Kind::Bt, "thread backtrace -c 16");
                            for expression in self.watch_exprs.clone() {
                                self.push(Kind::Watch(expression.clone()), &format!("expression -- {expression}"));
                            }
                        }
                    }
                    if trace_tracking {
                        let trace_step = self.trace.last().filter(|last| **last == pc.wrapping_sub(self.slide))
                            .and_then(|_| self.trace_total_steps.checked_sub(1));
                        if let Some(event) = self.dynamic_events.iter_mut().rev().find(|event| event.address == self.pc) {
                            event.trace_step = trace_step;
                        }
                    }
                    return self.pc;
                }
            }
            Kind::Regs => {
                self.regs = lines
                    .iter()
                    .filter_map(|l| {
                        let (n, v) = l.split_once('=')?;
                        let n = n.trim();
                        if n.is_empty() || n.contains(' ') { return None; }
                        Some((n.to_string(), v.split_whitespace().next()?.to_string()))
                    })
                    .collect();
                let event_id = self.dynamic_events.iter_mut().rev().find(|event| event.address == self.pc && self.pc.is_some()).map(|event| {
                    event.registers = self.regs.clone();
                    event.id
                });
                if let Some((pending_event_id, expected_pc, register, api, output)) = self.pending_api_return.take() {
                    if self.pc == Some(expected_pc) {
                        let mut call_succeeded = false;
                        if let Some(event) = self.dynamic_events.iter_mut().find(|event| event.id == pending_event_id) {
                            event.api_stepped_over = true;
                            if let Some(register) = register {
                                let value = self.regs.iter().find(|(name, _)| name.eq_ignore_ascii_case(register)).map(|(_, value)| value.clone());
                                if let Some(value) = value {
                                    event.return_outcome = api_return_outcome(&api, &value);
                                    call_succeeded = api_reported_success(&api, &value);
                                    event.return_value = Some(value);
                                }
                            }
                        }
                        if call_succeeded {
                            if let Some((name, address, captured)) = output {
                            let command = format!("memory read -f x -s 1 -c {captured} 0x{address:x}");
                            self.push(Kind::OutputArgument { event_id: pending_event_id, name, captured }, &command);
                            }
                        }
                    }
                }
                if self.capture_string_arguments {
                    if let (Some(event_id), Some(address)) = (event_id, self.pc) {
                        if let Some(api) = self.behavior_site_apis.get(&address).cloned() {
                            if let Some(prototype) = crate::protos::find(&api) {
                                let mut captured = 0;
                                for (index, (ty, parameter)) in prototype.params.iter().enumerate() {
                                    if captured == 4 { break; }
                                    let wide = wide_string_pointer(ty);
                                    if !wide && !narrow_string_pointer(ty) { continue; }
                                    let Some(register) = self.argument_registers.get(index) else { continue };
                                    let Some(raw) = self.regs.iter().find(|(name, _)| name.eq_ignore_ascii_case(register)).map(|(_, value)| value) else { continue };
                                    let Some(pointer) = parse_register_pointer(raw).filter(|pointer| *pointer != 0) else { continue };
                                    let name = if parameter.trim().is_empty() { format!("arg{}", index + 1) } else { parameter.clone() };
                                    let byte_limit = if wide { 192 } else { 96 };
                                    self.push(Kind::StringArgument { event_id, name, wide }, &format!("memory read -f x -s 1 -c {byte_limit} 0x{pointer:x}"));
                                    captured += 1;
                                }
                            }
                            self.queue_buffer_previews(event_id, &api, false);
                        }
                    }
                }
            }
            Kind::StringArgument { event_id, name, wide } => {
                if let Some(preview) = parse_string_preview(&lines, wide) {
                    if let Some(event) = self.dynamic_events.iter_mut().find(|event| event.id == event_id) {
                        if let Some(existing) = event.string_arguments.iter_mut().find(|(parameter, _)| parameter == &name) {
                            existing.1 = preview;
                        } else {
                            event.string_arguments.push((name, preview));
                        }
                    }
                }
            }
            Kind::BufferArgument { event_id, name, requested, captured } => {
                if let Some(preview) = parse_buffer_preview(&lines, captured) {
                    if let Some(event) = self.dynamic_events.iter_mut().find(|event| event.id == event_id) {
                        if let Some(existing) = event.buffer_arguments.iter_mut().find(|(parameter, _)| parameter == &name) {
                            existing.1 = preview;
                        } else {
                            event.buffer_arguments.push((name, format!("requested {requested} bytes; {preview}")));
                        }
                    }
                }
            }
            Kind::OutputArgument { event_id, name, captured } => {
                if let Some(preview) = parse_buffer_preview(&lines, captured) {
                    let bytes = parse_memory_bytes(&lines, captured).unwrap_or_default();
                    let interpretation = (bytes.len() == captured).then(|| {
                        let value = bytes.iter().enumerate().fold(0u64, |acc, (index, byte)| acc | ((*byte as u64) << (index * 8)));
                        post_call_output_interpretation(&name, value)
                    }).flatten();
                    if let Some(event) = self.dynamic_events.iter_mut().find(|event| event.id == event_id) {
                        event.output_arguments.push((name, interpretation.as_ref().map(|text| format!("{preview}; {text}")).unwrap_or(preview)));
                        if interpretation.is_some() { event.return_outcome = interpretation; }
                    }
                }
            }
            Kind::Stack => {
                self.stack = lines;
                let stack_words = parse_stack_words(&self.stack);
                let event_id = self.dynamic_events.iter_mut().rev()
                    .find(|event| event.address == self.pc && self.pc.is_some())
                    .map(|event| {
                        event.stack_words = stack_words.clone();
                        event.id
                    });
                if self.capture_string_arguments {
                    if let (Some(event_id), Some(address)) = (event_id, self.pc) {
                        if let Some(api) = self.behavior_site_apis.get(&address).cloned() {
                            if let Some(prototype) = crate::protos::find(&api) {
                                let existing = self.dynamic_events.iter().find(|event| event.id == event_id)
                                    .map(|event| event.string_arguments.len()).unwrap_or(0);
                                let queued = self.queue.iter().filter(|request| matches!(
                                    &request.kind,
                                    Kind::StringArgument { event_id: queued_id, .. } if *queued_id == event_id
                                )).count();
                                let mut captured = existing + queued;
                                for (index, (ty, parameter)) in prototype.params.iter().enumerate().skip(self.argument_registers.len()) {
                                    if captured == 4 { break; }
                                    let wide = wide_string_pointer(ty);
                                    if !wide && !narrow_string_pointer(ty) { continue; }
                                    let Some((offset, width)) = stack_argument_location(self.stack_arch, self.argument_registers.len(), index, &prototype.params) else { continue };
                                    let Some(pointer) = read_stack_argument(&stack_words, offset, width) else { continue };
                                    if pointer == 0 { continue; }
                                    let name = if parameter.trim().is_empty() { format!("arg{}", index + 1) } else { parameter.clone() };
                                    let byte_limit = if wide { 192 } else { 96 };
                                    self.push(Kind::StringArgument { event_id, name, wide }, &format!("memory read -f x -s 1 -c {byte_limit} 0x{pointer:x}"));
                                    captured += 1;
                                }
                            }
                            self.queue_buffer_previews(event_id, &api, true);
                        }
                    }
                }
            }
            Kind::Memory => self.memory = lines,
            Kind::Bt => self.bt = lines,
            Kind::Watch(expression) => {
                let value = bounded_watch_output(&lines);
                if self.watch_exprs.contains(&expression) {
                    self.watch_values.insert(expression, if value.is_empty() { "<no value>".into() } else { value });
                }
            }
            Kind::Bp(addr) => {
                // "Breakpoint 3: where = ..."
                if let Some(id) = joined.strip_prefix("Breakpoint ").and_then(|r| r.split(':').next()).and_then(|n| n.trim().parse::<u32>().ok()) {
                    self.bp_ids.insert(addr, id);
                    if let Some(condition) = self.bp_conditions.get(&addr).cloned() {
                        self.set_condition(addr, &condition);
                    }
                }
                self.log_console_lines(lines);
            }
            Kind::Plain => self.log_console_lines(lines),
        }
        None
    }
}

impl LensApp {
    pub fn dbg_sync_breakpoint(&mut self, addr: u64, on: bool) {
        if let Some(d) = &mut self.dbg {
            d.set_bp(addr, on);
        }
    }

    pub fn dbg_start(&mut self) {
        if self.tools2.dbg.replay.is_some() { return; }
        let Some(l) = self.loaded() else { return };
        let path = l.bin.path.clone();
        let arch = match l.bin.slice.as_str() {
            "x86_64" => Some("x86_64"),
            "arm64e" => Some("arm64e"),
            _ if l.bin.arch == crate::loader::Arch::X64 && cfg!(target_arch = "aarch64") => Some("x86_64"),
            _ => None,
        };
        let (args, remote, pid, hardware) = (self.tools2.dbg.args.clone(), self.tools2.dbg.remote.clone(), self.tools2.dbg.attach_pid.clone(), self.tools2.dbg.hardware_breakpoints);
        let watch_requested = self.tools2.dbg.behavior_watch;
        let local_launch = remote.trim().is_empty() && pid.trim().is_empty();
        let behavior_sites = if watch_requested && local_launch && !hardware {
            behavior_api_call_sites(&l.an, &l.names, &l.det.threat_signals)
        } else { Vec::new() };
        let mut bps = l.ann.breakpoints.clone();
        bps.extend(behavior_sites.iter().map(|(address, _, _, _)| *address));
        bps.sort_unstable();
        bps.dedup();
        let conditions = l.ann.bp_conditions.clone();
        let argument_registers = abi_argument_registers(l.bin.arch, &l.bin.format).iter().map(|register| (*register).to_string()).collect::<Vec<_>>();
        let capture_strings = self.tools2.dbg.behavior_watch && self.tools2.dbg.behavior_strings;
        match Dbg::start(&path, arch, &args, &remote, &pid, hardware, &bps, &conditions, &behavior_sites, l.bin.arch, &argument_registers, capture_strings) {
            Ok(d) => {
                self.tools2.dbg.live_sample_standalone_pid = None;
                self.tools2.dbg.live_sample_enabled = false;
                self.tools2.dbg.live_sample_rx = None;
                self.tools2.dbg.live_sample_report.clear();
                self.tools2.dbg.live_sample_status.clear();
                self.tools2.dbg.live_sample_binary_path = path.clone();
                self.tools2.dbg.live_sample_totals.clear();
                self.tools2.dbg.live_sample_frame_totals.clear();
                self.tools2.dbg.live_sample_edge_totals.clear();
                self.tools2.dbg.live_sample_thread_totals.clear();
                self.tools2.dbg.live_sample_count = 0;
                self.tools2.dbg.live_sample_started_at = None;
                self.tools2.dbg.live_sample_history.clear();
                self.tools2.dbg.live_sample_selected_elapsed_ms = None;
                self.dbg = Some(d);
                if watch_requested && !local_launch {
                    self.logm("Behavior API watchpoints require a local launch; no automatic breakpoints were added.");
                } else if watch_requested && hardware {
                    self.logm("Behavior API watchpoints use software breakpoints; turn off the hardware-breakpoint requirement to arm them.");
                } else if watch_requested {
                    self.logm(format!("Debugging {path} with lldb; watching {} statically flagged API call sites (execution pauses at each hit).", behavior_sites.len()));
                } else {
                    self.logm(format!("Debugging {path} with lldb"));
                }
            }
            Err(e) => self.modal_message("Couldn't start the debugger", e),
        }
    }

    pub fn poll_debugger(&mut self, ctx: &egui::Context) {
        if let Some((path, size)) = self.loaded().map(|loaded| (loaded.bin.path.clone(), loaded.bin.file_size)) {
            let identity = (path.clone(), size);
            if self.tools2.dbg.live_sample_profile_identity.as_ref() != Some(&identity) {
                self.tools2.dbg.live_sample_profile_identity = Some(identity);
                self.tools2.dbg.live_sample_binary_path = path.clone();
                self.tools2.dbg.live_sample_report.clear();
                self.tools2.dbg.live_sample_totals.clear();
                self.tools2.dbg.live_sample_frame_totals.clear();
                self.tools2.dbg.live_sample_edge_totals.clear();
                self.tools2.dbg.live_sample_thread_totals.clear();
                self.tools2.dbg.live_sample_history.clear();
                self.tools2.dbg.live_sample_selected_elapsed_ms = None;
                self.tools2.dbg.live_sample_count = 0;
                self.tools2.dbg.live_sample_started_at = None;
                self.tools2.dbg.live_sample_elapsed_offset_ms = 0;
                self.tools2.dbg.live_sample_standalone_pid = None;
                self.tools2.dbg.live_sample_enabled = false;
                if let Some(profile) = crate::store::load_live_sample_profile(&path, size) {
                    let read_hits = |name: &str| -> std::collections::BTreeMap<u64, u64> {
                        profile.get(name).and_then(serde_json::Value::as_array).into_iter().flatten()
                            .take(MAX_LIVE_SAMPLE_FUNCTIONS)
                            .filter_map(|row| Some((row.get(0)?.as_u64()?, row.get(1)?.as_u64()?)))
                            .collect()
                    };
                    self.tools2.dbg.live_sample_totals = read_hits("functions");
                    self.tools2.dbg.live_sample_frame_totals = profile.get("frames").and_then(serde_json::Value::as_array).into_iter().flatten()
                        .take(MAX_LIVE_SAMPLE_FRAMES)
                        .filter_map(|row| Some(((row.get(0)?.as_u64()?, row.get(1)?.as_u64()?), row.get(2)?.as_u64()?)))
                        .collect();
                    self.tools2.dbg.live_sample_edge_totals = profile.get("edges").and_then(serde_json::Value::as_array).into_iter().flatten()
                        .take(MAX_LIVE_SAMPLE_EDGES)
                        .filter_map(|row| Some(((row.get(0)?.as_u64()?, row.get(1)?.as_u64()?), row.get(2)?.as_u64()?)))
                        .collect();
                    self.tools2.dbg.live_sample_thread_totals = profile.get("thread_functions").and_then(serde_json::Value::as_array).into_iter().flatten()
                        .take(MAX_LIVE_SAMPLE_THREAD_FUNCTIONS)
                        .filter_map(|row| Some(((row.get(0)?.as_str()?.chars().take(64).collect(), row.get(1)?.as_u64()?), row.get(2)?.as_u64()?)))
                        .collect();
                    self.tools2.dbg.live_sample_history = profile.get("history").and_then(serde_json::Value::as_array).into_iter().flatten()
                        .rev().take(MAX_LIVE_SAMPLE_WINDOWS).collect::<Vec<_>>().into_iter().rev()
                        .filter_map(|row| {
                            let elapsed_ms = row.get("elapsed_ms")?.as_u64()?;
                            let function_hits = row.get("function_hits")?.as_array()?.iter()
                                .filter_map(|hit| Some((hit.get(0)?.as_u64()?, hit.get(1)?.as_u64()?))).collect();
                            let frame_hits = row.get("frame_hits").and_then(serde_json::Value::as_array).into_iter().flatten()
                                .take(MAX_LIVE_SAMPLE_WINDOW_FRAMES)
                                .filter_map(|hit| Some((hit.get(0)?.as_u64()?, hit.get(1)?.as_u64()?, hit.get(2)?.as_u64()?)))
                                .collect();
                            let edge_hits = row.get("edge_hits").and_then(serde_json::Value::as_array).into_iter().flatten()
                                .take(MAX_LIVE_SAMPLE_WINDOW_EDGES)
                                .filter_map(|hit| Some((hit.get(0)?.as_u64()?, hit.get(1)?.as_u64()?, hit.get(2)?.as_u64()?)))
                                .collect();
                            let external_edge_hits: Vec<(String, String, String, u64)> = row.get("external_edge_hits").and_then(serde_json::Value::as_array).into_iter().flatten()
                                .take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES)
                                .filter_map(|hit| Some((
                                    hit.get(0)?.as_str()?.chars().take(64).collect::<String>(),
                                    hit.get(1)?.as_str()?.chars().take(288).collect::<String>(),
                                    hit.get(2)?.as_str()?.chars().take(288).collect::<String>(),
                                    hit.get(3)?.as_u64()?,
                                )))
                                .collect();
                            let thread_hits = row.get("thread_hits").and_then(serde_json::Value::as_array).into_iter().flatten()
                                .take(MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS)
                                .filter_map(|hit| Some((hit.get(0)?.as_str()?.chars().take(64).collect(), hit.get(1)?.as_u64()?, hit.get(2)?.as_u64()?)))
                                .collect();
                            let other_image_hits: Vec<(String, String, String, u64)> = row.get("other_image_hits").and_then(serde_json::Value::as_array).into_iter().flatten()
                                .take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES)
                                .filter_map(|hit| Some((
                                    hit.get(0)?.as_str()?.chars().take(64).collect::<String>(),
                                    hit.get(1)?.as_str()?.chars().take(96).collect::<String>(),
                                    hit.get(2)?.as_str()?.chars().take(192).collect::<String>(),
                                    hit.get(3)?.as_u64()?,
                                )))
                                .filter(|(_, image, symbol, _)| resolved_external_sample(image, symbol))
                                .collect();
                            Some(LiveSampleWindow { elapsed_ms, function_hits, frame_hits, edge_hits, external_edge_hits, thread_hits, other_image_hits })
                        }).collect();
                    while self.tools2.dbg.live_sample_history.len() > MAX_LIVE_SAMPLE_WINDOWS {
                        self.tools2.dbg.live_sample_history.pop_front();
                    }
                    self.tools2.dbg.live_sample_count = profile.get("completed_sample_windows").and_then(serde_json::Value::as_u64).unwrap_or(0);
                    self.tools2.dbg.live_sample_count = self.tools2.dbg.live_sample_count.min(1_000_000_000);
                    self.tools2.dbg.live_sample_report = profile.get("last_report").and_then(serde_json::Value::as_str).unwrap_or("").to_string();
                    while self.tools2.dbg.live_sample_report.len() > MAX_LIVE_SAMPLE_BYTES {
                        self.tools2.dbg.live_sample_report.pop();
                    }
                    self.tools2.dbg.live_sample_elapsed_offset_ms = self.tools2.dbg.live_sample_history.back().map(|window| window.elapsed_ms).unwrap_or(0);
                    if self.tools2.dbg.live_sample_count > 0 {
                        self.tools2.dbg.live_sample_status = "Restored the most recent saved sample profile. Resume sampling to collect new windows.".into();
                    }
                }
            }
        }
        let follow = self.tools2.dbg.follow;
        let sample_result = match self.tools2.dbg.live_sample_rx.as_ref().map(Receiver::try_recv) {
            Some(Ok(result)) => Some(result),
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected)) => {
                self.tools2.dbg.live_sample_rx = None;
                self.tools2.dbg.live_sample_enabled = false;
                self.tools2.dbg.live_sample_status = "Live sample stopped: sampler exited before returning a report.".into();
                None
            }
            Some(Err(std::sync::mpsc::TryRecvError::Empty)) | None => None,
        };
        if let Some(result) = sample_result {
            self.tools2.dbg.live_sample_rx = None;
            match result {
                Ok(report) => {
                    let mapped_frames = self.loaded().map(|loaded| {
                        if loaded.bin.path == self.tools2.dbg.live_sample_binary_path {
                            parse_sampled_frames(&report, &loaded.bin, &loaded.an)
                        } else {
                            MappedSampleData::default()
                        }
                    }).unwrap_or_default();
                    let mut window_counts = std::collections::BTreeMap::<u64, u64>::new();
                    let mut window_frame_counts = std::collections::BTreeMap::<(u64, u64), u64>::new();
                    let mut window_edge_counts = std::collections::BTreeMap::<(u64, u64), u64>::new();
                    let mut window_thread_counts = std::collections::BTreeMap::<(String, u64), u64>::new();
                    for (pc, function, hits) in mapped_frames.frames {
                        let window_hits = window_counts.entry(function).or_default();
                        *window_hits = window_hits.saturating_add(hits);
                        let frame_hits = window_frame_counts.entry((pc, function)).or_default();
                        *frame_hits = frame_hits.saturating_add(hits);
                        record_bounded_sample_hit(
                            &mut self.tools2.dbg.live_sample_totals,
                            function,
                            hits,
                            MAX_LIVE_SAMPLE_FUNCTIONS,
                        );
                        record_bounded_sample_hit(
                            &mut self.tools2.dbg.live_sample_frame_totals,
                            (pc, function),
                            hits,
                            MAX_LIVE_SAMPLE_FRAMES,
                        );
                    }
                    for (caller, callee, hits) in mapped_frames.adjacent_edges {
                        let window_hits = window_edge_counts.entry((caller, callee)).or_default();
                        *window_hits = window_hits.saturating_add(hits);
                        record_bounded_sample_hit(
                            &mut self.tools2.dbg.live_sample_edge_totals,
                            (caller, callee),
                            hits,
                            MAX_LIVE_SAMPLE_EDGES,
                        );
                    }
                    for (thread, function, hits) in mapped_frames.thread_functions {
                        let window_hits = window_thread_counts.entry((thread.clone(), function)).or_default();
                        *window_hits = window_hits.saturating_add(hits);
                        record_bounded_sample_hit(
                            &mut self.tools2.dbg.live_sample_thread_totals,
                            (thread, function),
                            hits,
                            MAX_LIVE_SAMPLE_THREAD_FUNCTIONS,
                        );
                    }
                    let window_external_edge_hits = mapped_frames.external_edges;
                    let mut window_hotspots = window_counts.into_iter().collect::<Vec<_>>();
                    window_hotspots.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
                    window_hotspots.truncate(MAX_LIVE_SAMPLE_WINDOW_HOTSPOTS);
                    let mut window_frame_hotspots = window_frame_counts.into_iter()
                        .map(|((pc, function), hits)| (pc, function, hits)).collect::<Vec<_>>();
                    window_frame_hotspots.sort_by(|left, right| right.2.cmp(&left.2)
                        .then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)));
                    window_frame_hotspots.truncate(MAX_LIVE_SAMPLE_WINDOW_FRAMES);
                    let mut window_edge_hotspots = window_edge_counts.into_iter().map(|((caller, callee), hits)| (caller, callee, hits)).collect::<Vec<_>>();
                    window_edge_hotspots.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)));
                    window_edge_hotspots.truncate(MAX_LIVE_SAMPLE_WINDOW_EDGES);
                    let mut window_thread_hotspots = window_thread_counts.into_iter()
                        .map(|((thread, function), hits)| (thread, function, hits)).collect::<Vec<_>>();
                    window_thread_hotspots.sort_by(|left, right| right.2.cmp(&left.2)
                        .then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)));
                    window_thread_hotspots.truncate(MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS);
                    let window_other_image_hits = mapped_frames.other_image_frames;
                    let elapsed_ms = self.tools2.dbg.live_sample_elapsed_offset_ms.saturating_add(self.tools2.dbg.live_sample_started_at
                        .get_or_insert_with(std::time::Instant::now)
                        .elapsed()
                        .as_millis()
                        .min(u64::MAX as u128) as u64);
                    self.tools2.dbg.live_sample_history.push_back(LiveSampleWindow {
                        elapsed_ms,
                        function_hits: window_hotspots,
                        frame_hits: window_frame_hotspots,
                        edge_hits: window_edge_hotspots,
                        external_edge_hits: window_external_edge_hits,
                        thread_hits: window_thread_hotspots,
                        other_image_hits: window_other_image_hits,
                    });
                    while self.tools2.dbg.live_sample_history.len() > MAX_LIVE_SAMPLE_WINDOWS {
                        self.tools2.dbg.live_sample_history.pop_front();
                    }
                    self.tools2.dbg.live_sample_count = self.tools2.dbg.live_sample_count.saturating_add(1);
                    self.tools2.dbg.live_sample_report = report;
                    self.tools2.dbg.live_sample_status = "Latest one-second sample captured. Stacks are statistical observations, not a complete trace.".into();
                    if let Some((path, size)) = self.tools2.dbg.live_sample_profile_identity.as_ref() {
                        let profile = serde_json::json!({
                            "completed_sample_windows": self.tools2.dbg.live_sample_count,
                            "functions": self.tools2.dbg.live_sample_totals.iter().map(|(address, hits)| [*address, *hits]).collect::<Vec<_>>(),
                            "frames": self.tools2.dbg.live_sample_frame_totals.iter().map(|((pc, function), hits)| [*pc, *function, *hits]).collect::<Vec<_>>(),
                            "edges": self.tools2.dbg.live_sample_edge_totals.iter().map(|((caller, callee), hits)| [*caller, *callee, *hits]).collect::<Vec<_>>(),
                            "thread_functions": self.tools2.dbg.live_sample_thread_totals.iter().map(|((thread, function), hits)| serde_json::json!([thread, function, hits])).collect::<Vec<_>>(),
                            "history": self.tools2.dbg.live_sample_history.iter().map(|window| serde_json::json!({"elapsed_ms": window.elapsed_ms, "function_hits": window.function_hits, "frame_hits": window.frame_hits, "edge_hits": window.edge_hits, "external_edge_hits": window.external_edge_hits, "thread_hits": window.thread_hits, "other_image_hits": window.other_image_hits})).collect::<Vec<_>>(),
                            "last_report": self.tools2.dbg.live_sample_report,
                        });
                        if let Err(error) = crate::store::save_live_sample_profile(path, *size, &profile) {
                            self.tools2.dbg.live_sample_status = format!("Sample captured; couldn't save profile: {error}");
                        }
                    }
                }
                Err(error) => {
                    self.tools2.dbg.live_sample_enabled = false;
                    self.tools2.dbg.live_sample_status = format!("Live sample stopped: {error}");
                }
            }
        }
        let mut goto = None;
        let mut pc = None;
        let mut trace_hits = std::collections::BTreeMap::new();
        if let Some(d) = &mut self.dbg {
            if let Some(a) = d.poll() {
                goto = Some(a);
            }
            pc = d.pc.filter(|_| d.state == RunState::Stopped);
            for address in &d.trace {
                let hits = trace_hits.entry(*address).or_insert(0_u64);
                *hits = hits.saturating_add(1);
            }
            if !matches!(d.state, RunState::Exited) {
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
        }
        #[cfg(target_os = "macos")]
        if self.tools2.dbg.live_sample_enabled && self.tools2.dbg.live_sample_rx.is_none() {
            let pid = self.tools2.dbg.live_sample_standalone_pid.clone().or_else(|| {
                self.dbg.as_ref()
                    .filter(|debugger| debugger.state == RunState::Running)
                    .and_then(|debugger| debugger.target_pid.clone())
            });
            if let Some(pid) = pid {
                self.tools2.dbg.live_sample_started_at.get_or_insert_with(std::time::Instant::now);
                self.tools2.dbg.live_sample_status = "Refreshing one-second samples while the target runs…".into();
                self.tools2.dbg.live_sample_rx = Some(start_live_sample(pid));
            }
        }
        if self.tools2.dbg.live_sample_rx.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
        if let State::Ready(l) = &mut self.state {
            l.dbg_pc = match &self.tools2.dbg.replay {
                Some(replay) => Some(replay.pc()).filter(|&a| l.bin.is_mapped(a)),
                None => pc,
            };
            l.dbg_trace_hits = trace_hits;
        }
        let mapped = goto.map(|a| self.loaded().map(|l| l.bin.is_mapped(a)).unwrap_or(false)).unwrap_or(false);
        if let (Some(a), true, true) = (goto, follow, mapped) {
            if self.nav.view == crate::app::View::Overview {
                self.actions.push(Action::SetView(crate::app::View::Text));
            }
            self.actions.push(Action::Goto(a));
        }
    }

    pub fn debugger_window(&mut self, ctx: &egui::Context) {
        let p = self.p;
        let mut open = true;
        let ready = self.loaded().is_some();
        let program_path = self.loaded().map(|loaded| loaded.bin.path.clone()).unwrap_or_default();
        let sample_binary_matches = self.loaded().is_some_and(|loaded| {
            loaded.bin.path == self.tools2.dbg.live_sample_binary_path
        });
        let sample_names = self.loaded().map(|loaded| loaded.names.clone());
        let sample_main_image = std::path::Path::new(&program_path).file_name()
            .and_then(|name| name.to_str()).unwrap_or_default().to_ascii_lowercase();
        let sample_analysis_names = self.loaded().map(|loaded| loaded.an.names.clone());
        let dynamic_trace: Vec<(u64, String, Vec<String>)> = match (&self.dbg, self.loaded()) {
            (Some(d), Some(l)) => d.trace.iter().rev().filter_map(|address| {
                let function = l.an.function_containing(*address)?;
                let name = l.names.get(&function.start).map(|(n, _)| n.clone()).unwrap_or_else(|| format!("sub_{:X}", function.start));
                let signals = l.det.threat_signals.iter().filter(|signal| signal_matches_callee(signal, &name)).map(|signal| signal.name.clone()).collect();
                Some((*address, name, signals))
            }).collect(),
            _ => vec![],
        };
        let sampled_rows = if sample_binary_matches { self.loaded().map(|loaded| {
            let mut rows = self.tools2.dbg.live_sample_totals.iter().map(|(&address, &hits)| {
                let name = loaded.names.get(&address).map(|(name, _)| name.clone())
                    .unwrap_or_else(|| format!("sub_{address:X}"));
                (address, hits, name)
            }).collect::<Vec<_>>();
            rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
            rows.truncate(30);
            rows
        }).unwrap_or_default() } else { Vec::new() };
        let sampled_frame_rows = if sample_binary_matches { self.loaded().map(|loaded| {
            let mut rows = self.tools2.dbg.live_sample_frame_totals.iter().map(|(&(pc, function), &hits)| {
                let name = loaded.names.get(&function).map(|(name, _)| name.clone())
                    .unwrap_or_else(|| format!("sub_{function:X}"));
                (pc, function, hits, name)
            }).collect::<Vec<_>>();
            rows.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)));
            rows.truncate(30);
            rows
        }).unwrap_or_default() } else { Vec::new() };
        let sampled_edge_rows = if sample_binary_matches { self.loaded().map(|loaded| {
            let mut rows = self.tools2.dbg.live_sample_edge_totals.iter().map(|(&(caller, callee), &hits)| {
                let caller_name = loaded.names.get(&caller).map(|(name, _)| name.clone())
                    .unwrap_or_else(|| format!("sub_{caller:X}"));
                let callee_name = loaded.names.get(&callee).map(|(name, _)| name.clone())
                    .unwrap_or_else(|| format!("sub_{callee:X}"));
                (caller, callee, hits, caller_name, callee_name)
            }).collect::<Vec<_>>();
            rows.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)).then_with(|| left.1.cmp(&right.1)));
            rows.truncate(24);
            rows
        }).unwrap_or_default() } else { Vec::new() };
        let runtime_calls: Vec<RuntimeCall> = match (&self.dbg, self.loaded()) {
            (Some(d), Some(l)) => observed_runtime_calls(&d.trace, d.trace_total_steps.saturating_sub(d.trace.len() as u64), &l.an, &l.names, &l.det.threat_signals),
            _ => vec![],
        };
        let behavior_sequences = observed_behavior_sequences(&runtime_calls);
        let dynamic_lookup: HashMap<u64, (String, Vec<String>)> = dynamic_trace.iter().cloned().fold(HashMap::new(), |mut map, (address, name, signals)| {
            map.entry(address).or_insert((name, signals));
            map
        });
        let runtime_event_lookup = match (&self.dbg, self.loaded()) {
            (Some(d), Some(l)) => runtime_event_annotations(&d.dynamic_events, &l.an, &l.names, &l.det.threat_signals),
            _ => HashMap::new(),
        };
        let (event_arch, event_format) = self.loaded()
            .map(|loaded| (loaded.bin.arch, loaded.bin.format.clone()))
            .unwrap_or((crate::loader::Arch::Other, String::new()));
        let behavior_sites_count = if self.tools2.dbg.behavior_watch && self.dbg.is_none() {
            let key = self.loaded().map(|l| (l.bin.path.clone(), l.bin.file_size, l.version));
            if self.tools2.dbg.behavior_sites_key != key {
                let sites = self.loaded().map(|l| behavior_api_call_sites(&l.an, &l.names, &l.det.threat_signals)).unwrap_or_default();
                self.tools2.dbg.behavior_sites = sites;
                self.tools2.dbg.behavior_sites_key = key;
            }
            self.tools2.dbg.behavior_sites.len()
        } else { 0 };
        let dynamic_function_count = dynamic_trace.iter().map(|(_, name, _)| name).collect::<std::collections::BTreeSet<_>>().len();
        let dynamic_signal_count = dynamic_trace.iter().filter(|(_, _, signals)| !signals.is_empty()).count();
        let dynamic_signal_addresses = dynamic_trace.iter().filter(|(_, _, signals)| !signals.is_empty()).map(|(address, _, _)| address).collect::<std::collections::BTreeSet<_>>().len();
        let dynamic_flagged_function_count = dynamic_lookup.values().filter(|(_, signals)| !signals.is_empty()).map(|(name, _)| name).collect::<std::collections::BTreeSet<_>>().len();
        let dynamic_signal_hit_count = match &self.dbg {
            Some(d) => d.trace.iter().filter(|address| dynamic_lookup.get(address).map(|(_, signals)| !signals.is_empty()).unwrap_or(false)).count(),
            None => 0,
        };
        let mut dynamic_signal_counts = std::collections::BTreeMap::<String, usize>::new();
        for signals in dynamic_lookup.values().map(|(_, signals)| signals) {
            for signal in signals { *dynamic_signal_counts.entry(signal.clone()).or_default() += 1; }
        }
        let mut dynamic_signal_hit_counts = std::collections::BTreeMap::<String, usize>::new();
        if let Some(d) = &self.dbg {
            let mut hits = std::collections::HashMap::<u64, usize>::new();
            for address in &d.trace { *hits.entry(*address).or_default() += 1; }
            for (address, (_, signals)) in &dynamic_lookup {
                let weight = hits.get(address).copied().unwrap_or(1);
                for signal in signals { *dynamic_signal_hit_counts.entry(signal.clone()).or_default() += weight; }
            }
        }
        let hot_trace: Vec<(u64, usize)> = match &self.dbg {
            Some(d) => {
                let mut counts = std::collections::HashMap::<u64, usize>::new();
                for address in &d.trace { *counts.entry(*address).or_default() += 1; }
                let mut hot: Vec<_> = counts.into_iter().collect();
                hot.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                hot.into_iter().take(5).collect()
            }
            None => vec![],
        };
        let cursor = self.nav.cursor;
        let mut start = false;
        let mut stop = false;
        let mut cmd: Option<String> = None;
        let mut resume: Option<&'static str> = None;
        let mut goto: Option<u64> = None;
        let mut bp: Option<u64> = None;
        let mut remove_watch: Option<usize> = None;
        let mut add_watch = false;
        let mut read_memory = false;
        let mut set_memory_watchpoint = false;
        let mut trace_instructions: Option<usize> = None;
        let mut stop_instruction_trace = false;
        let mut set_condition: Option<(u64, String)> = None;
        let bps = self.loaded().map(|l| l.ann.breakpoints.clone()).unwrap_or_default();
        let bp_conditions = self.loaded().map(|l| l.ann.bp_conditions.clone()).unwrap_or_default();
        let bin = self.loaded().map(|l| l.bin.clone());
        let mut replay_error = None;
        let mut navigate_replay = false;
        egui::Window::new("Debugger")
            .open(&mut open)
            .default_size([760.0, 560.0])
            .max_height((ctx.content_rect().height() - 32.0).max(240.0))
            .vscroll(true)
            .resizable(true)
            .show(ctx, |ui| {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if self.tools2.dbg.replay.is_none() && self.native_session_ui(ui) {
                return;
            }
            let ui_state = &mut self.tools2.dbg;
            if self.dbg.is_none() {
                if ui.button("Open offline trace…").clicked() {
                    if let Some(path) = rfd::FileDialog::new().set_title("Open Lens instruction trace")
                        .add_filter("Lens instruction trace", &["json", "txt"]).pick_file()
                    {
                        match Replay::open(&path) {
                            Ok(replay) => {
                                ui_state.replay = Some(replay);
                                navigate_replay = true;
                            }
                            Err(error) => replay_error = Some(error),
                        }
                    }
                }
                if let Some(replay) = &mut ui_state.replay {
                    ui.heading("Offline trace replay");
                    ui.horizontal(|ui| {
                        if ui.add_enabled(replay.step_index() > 0, egui::Button::new("Back")).clicked() {
                            replay.back();
                            navigate_replay = true;
                        }
                        if ui.add_enabled(replay.step_index() + 1 < replay.len(), egui::Button::new("Step")).clicked() {
                            replay.step();
                            navigate_replay = true;
                        }
                        ui.label(format!("Instruction {} of {}", replay.step_index() + 1, replay.len()));
                    });
                    let pc = replay.pc();
                    ui.monospace(format!("Static PC  0x{pc:016X}"));
                    let mapped = bin.as_ref().is_some_and(|b| b.is_mapped(pc));
                    if ui.add_enabled(mapped, egui::Button::new("Show in disassembly")).clicked() {
                        navigate_replay = true;
                    }
                    if !ready {
                        ui.label("Open the corresponding program to navigate its disassembly.");
                    } else if !mapped {
                        ui.label("This address is outside the loaded program.");
                    }
                    if ui.button("Close replay").clicked() { ui_state.replay = None; }
                    return;
                }
                ui.separator();
            }
            if !ready {
                ui.label(RichText::new("Open a program to start a live debugger.").color(p.muted));
                return;
            }
            if ui_state.condition_addr != Some(cursor) {
                ui_state.condition_addr = Some(cursor);
                ui_state.condition = bp_conditions.get(&cursor).cloned().unwrap_or_default();
            }
            if bps.contains(&cursor) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Condition at {cursor:X}")).small().color(p.faint));
                    ui.add(TextEdit::singleline(&mut ui_state.condition).desired_width(260.0).font(FontId::monospace(13.0)).hint_text("e.g. $rax == 0"));
                    if ui.button("Apply").clicked() { set_condition = Some((cursor, ui_state.condition.clone())); }
                });
            }
            match &mut self.dbg {
                None => {
                    ui.label(RichText::new("Start a local program, attach to its PID, or connect to a GDB remote target. Only debug targets you are authorized to inspect.").color(p.muted));
                    ui.checkbox(&mut ui_state.confirm, "I understand, run it");
                    ui.horizontal(|ui| {
                        ui.label("Arguments");
                        ui.add(TextEdit::singleline(&mut ui_state.args).desired_width(260.0).font(FontId::monospace(13.0)));
                    });
                    ui.horizontal(|ui| {
                        ui.label("or connect to");
                        ui.add(TextEdit::singleline(&mut ui_state.remote).desired_width(220.0).hint_text("localhost:1234 (gdb server)").font(FontId::monospace(13.0)));
                    });
                    ui.horizontal(|ui| {
                        ui.label("or attach PID");
                        ui.add(TextEdit::singleline(&mut ui_state.attach_pid).desired_width(140.0).hint_text("process ID").font(FontId::monospace(13.0)));
                        if ui.button("Find running copy").clicked() {
                            ui_state.attach_candidates = matching_processes(&program_path);
                        }
                    });
                    if !ui_state.attach_candidates.is_empty() {
                        let selected = ui_state.attach_candidates.iter()
                            .find(|(pid, _)| pid == &ui_state.attach_pid)
                            .map(|(pid, command)| format!("{command} · PID {pid}"))
                            .unwrap_or_else(|| "Choose matching process…".into());
                        egui::ComboBox::from_id_salt("debugger_attach_candidate")
                            .selected_text(selected)
                            .show_ui(ui, |ui| {
                                for (pid, command) in &ui_state.attach_candidates {
                                    if ui.selectable_label(
                                        ui_state.attach_pid == *pid,
                                        format!("{command} · PID {pid}"),
                                    ).clicked() {
                                        ui_state.attach_pid = pid.clone();
                                    }
                                }
                            });
                    } else if !program_path.is_empty() {
                        ui.label(RichText::new("Find running copy lists processes with the same executable name as the open binary.").small().color(p.faint));
                    }
                    #[cfg(target_os = "macos")]
                    {
                        ui.separator();
                        ui.label(RichText::new("Live process sampling · no LLDB attach").small().color(p.faint));
                        ui.label(RichText::new("Read one-second thread-stack samples from the selected running copy and map its frames into this binary’s disassembly.").small().color(p.muted));
                        if let Some(pid) = ui_state.live_sample_standalone_pid.clone() {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("Monitoring PID {pid}")).monospace().small());
                                if ui_state.live_sample_enabled {
                                    if ui.small_button("Stop sampling").clicked() {
                                        ui_state.live_sample_enabled = false;
                                        ui_state.live_sample_standalone_pid = None;
                                        ui_state.live_sample_status = "Sampling stopped after the current window.".into();
                                    }
                                } else if ui.add_enabled(ui_state.live_sample_rx.is_none(), egui::Button::new("Resume sampling")).clicked() {
                                    ui_state.live_sample_standalone_pid = Some(pid);
                                    ui_state.live_sample_enabled = true;
                                }
                                if !ui_state.live_sample_status.is_empty() {
                                    ui.label(RichText::new(&ui_state.live_sample_status).small().color(p.muted));
                                }
                            });
                        } else {
                            let selected_pid = ui_state.attach_pid.trim().to_owned();
                            let matching = ui_state.attach_candidates.iter().any(|(pid, _)| pid == &selected_pid);
                            if ui.add_enabled(matching && ui_state.live_sample_rx.is_none(), egui::Button::new("Start live sampling").fill(p.accent_soft)).clicked() {
                                ui_state.live_sample_standalone_pid = Some(selected_pid);
                                ui_state.live_sample_enabled = true;
                                ui_state.live_sample_binary_path = program_path.clone();
                                ui_state.live_sample_elapsed_offset_ms = ui_state.live_sample_history.back().map(|window| window.elapsed_ms).unwrap_or(0);
                                ui_state.live_sample_status = "Capturing the first one-second window…".into();
                                ui_state.live_sample_started_at = Some(std::time::Instant::now());
                            }
                        }
                        if !ui_state.live_sample_report.is_empty() {
                            ui.collapsing("Live activity in disassembly", |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{} one-second samples · inclusive statistical hits", ui_state.live_sample_count)).small().color(p.muted));
                                    if ui.small_button("Export profile JSON…").clicked() {
                                        if let Some(path) = rfd::FileDialog::new()
                                            .set_title("Export live sample profile")
                                            .set_file_name("lens-live-profile.json")
                                            .save_file()
                                        {
                                            let functions = ui_state.live_sample_totals.iter().map(|(&address, &hits)| {
                                                let name = sample_names.as_ref()
                                                    .and_then(|names| names.get(&address))
                                                    .map(|(name, _)| name.clone())
                                                    .unwrap_or_else(|| format!("sub_{address:X}"));
                                                serde_json::json!({
                                                    "function_address": format!("0x{address:016X}"),
                                                    "function_name": name,
                                                    "inclusive_stack_hits": hits,
                                                })
                                            }).collect::<Vec<_>>();
                                            let frames = ui_state.live_sample_frame_totals.iter().map(|(&(pc, function), &hits)| {
                                                let name = sample_names.as_ref()
                                                    .and_then(|names| names.get(&function))
                                                    .map(|(name, _)| name.clone())
                                                    .unwrap_or_else(|| format!("sub_{function:X}"));
                                                serde_json::json!({
                                                    "frame_address": format!("0x{pc:016X}"),
                                                    "function_address": format!("0x{function:016X}"),
                                                    "function_name": name,
                                                    "inclusive_stack_hits": hits,
                                                })
                                            }).collect::<Vec<_>>();
                                            let edges = ui_state.live_sample_edge_totals.iter().map(|(&(caller, callee), &hits)| {
                                                let caller_name = sample_names.as_ref().and_then(|names| names.get(&caller))
                                                    .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{caller:X}"));
                                                let callee_name = sample_names.as_ref().and_then(|names| names.get(&callee))
                                                    .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{callee:X}"));
                                                serde_json::json!({
                                                    "caller_function_address": format!("0x{caller:016X}"),
                                                    "caller_function_name": caller_name,
                                                    "callee_function_address": format!("0x{callee:016X}"),
                                                    "callee_function_name": callee_name,
                                                    "adjacent_stack_sample_hits": hits,
                                                })
                                            }).collect::<Vec<_>>();
                                            let thread_functions = ui_state.live_sample_thread_totals.iter().map(|((thread, function), hits)| {
                                                let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                    .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{function:X}"));
                                                serde_json::json!({
                                                    "thread": thread,
                                                    "function_address": format!("0x{function:016X}"),
                                                    "function_name": name,
                                                    "inclusive_stack_hits": hits,
                                                })
                                            }).collect::<Vec<_>>();
                                            let recent_windows = ui_state.live_sample_history.iter().map(|window| {
                                                serde_json::json!({
                                                    "elapsed_ms": window.elapsed_ms,
                                                    "functions": window.function_hits.iter().map(|(function, hits)| {
                                                        let name = sample_names.as_ref()
                                                            .and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.clone())
                                                            .unwrap_or_else(|| format!("sub_{function:X}"));
                                                        serde_json::json!({
                                                            "function_address": format!("0x{function:016X}"),
                                                            "function_name": name,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                    "threads": window.thread_hits.iter().map(|(thread, function, hits)| {
                                                        let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{function:X}"));
                                                        serde_json::json!({
                                                            "thread": thread,
                                                            "function_address": format!("0x{function:016X}"),
                                                            "function_name": name,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                    "other_image_stack_frames": window.other_image_hits.iter().map(|(thread, image, symbol, hits)| {
                                                        serde_json::json!({
                                                            "thread": thread,
                                                            "image": image,
                                                            "symbol": symbol,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                    "sampled_instructions": window.frame_hits.iter().map(|(pc, function, hits)| {
                                                        let name = sample_names.as_ref()
                                                            .and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.clone())
                                                            .unwrap_or_else(|| format!("sub_{function:X}"));
                                                        serde_json::json!({
                                                            "instruction_address": format!("0x{pc:016X}"),
                                                            "function_address": format!("0x{function:016X}"),
                                                            "function_name": name,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                    "adjacent_frame_edges": window.edge_hits.iter().map(|(caller, callee, hits)| {
                                                        let caller_name = sample_names.as_ref().and_then(|names| names.get(caller))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{caller:X}"));
                                                        let callee_name = sample_names.as_ref().and_then(|names| names.get(callee))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{callee:X}"));
                                                        serde_json::json!({
                                                            "caller_function_address": format!("0x{caller:016X}"),
                                                            "caller_function_name": caller_name,
                                                            "callee_function_address": format!("0x{callee:016X}"),
                                                            "callee_function_name": callee_name,
                                                            "adjacent_stack_sample_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                    "cross_image_stack_relationships": window.external_edge_hits.iter().map(|(thread, caller, callee, hits)| {
                                                        serde_json::json!({
                                                            "thread": thread,
                                                            "caller": caller,
                                                            "callee": callee,
                                                            "adjacent_stack_sample_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>(),
                                                })
                                            }).collect::<Vec<_>>();
                                            let profile = serde_json::json!({
                                                "format": "lens-live-sample-profile-v1",
                                                "binary_path": ui_state.live_sample_binary_path,
                                                "pid": ui_state.live_sample_standalone_pid,
                                                "sample_window_seconds": 1,
                                                "sampling_interval_ms": 10,
                                                "completed_sample_windows": ui_state.live_sample_count,
                                                "retention_limits": {
                                                    "functions": MAX_LIVE_SAMPLE_FUNCTIONS,
                                                    "per_window_functions": MAX_LIVE_SAMPLE_WINDOW_HOTSPOTS,
                                                    "frame_addresses": MAX_LIVE_SAMPLE_FRAMES,
                                                    "per_window_frame_addresses": MAX_LIVE_SAMPLE_WINDOW_FRAMES,
                                                    "thread_functions": MAX_LIVE_SAMPLE_THREAD_FUNCTIONS,
                                                    "per_window_thread_functions": MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS,
                                                    "per_window_other_image_stack_frames": MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES,
                                                    "per_window_cross_image_stack_relationships": MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES,
                                                    "adjacent_frame_edges": MAX_LIVE_SAMPLE_EDGES,
                                                },
                                                "interpretation": "Inclusive statistical stack samples; not instruction coverage or a complete execution trace. Caller frames may be return sites.",
                                                "functions": functions,
                                                "sampled_frames": frames,
                                            "adjacent_frame_edges": edges,
                                                "thread_functions": thread_functions,
                                                "recent_windows": recent_windows,
                                                "last_report": ui_state.live_sample_report,
                                            });
                                            match serde_json::to_string_pretty(&profile) {
                                                Ok(json) => match std::fs::write(&path, json) {
                                                    Ok(()) => ui_state.live_sample_status = format!("Profile exported to {}", path.display()),
                                                    Err(error) => ui_state.live_sample_status = format!("Profile export failed: {error}"),
                                                },
                                                Err(error) => ui_state.live_sample_status = format!("Profile serialization failed: {error}"),
                                            }
                                        }
                                    }
                                });
                                let history_len = ui_state.live_sample_history.len();
                                if history_len > 0 {
                                    let mut selected_index = ui_state.selected_live_sample_index().unwrap_or(history_len - 1) as i32;
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Sample window").small().color(p.muted));
                                        let slider = egui::Slider::new(&mut selected_index, 0..=(history_len - 1) as i32)
                                            .show_value(false);
                                        if ui.add(slider).changed() {
                                            ui_state.live_sample_selected_elapsed_ms = ui_state.live_sample_history
                                                .get(selected_index.clamp(0, history_len as i32 - 1) as usize)
                                                .map(|window| window.elapsed_ms);
                                        }
                                        if ui.small_button("Latest").clicked() {
                                            ui_state.live_sample_selected_elapsed_ms = None;
                                            selected_index = history_len as i32 - 1;
                                        }
                                        ui.label(RichText::new(format!("{} / {}", selected_index + 1, history_len)).small().color(p.faint));
                                    });
                                    let selected_index = ui_state.selected_live_sample_index().unwrap_or(history_len - 1);
                                    if let Some(window) = ui_state.live_sample_history.get(selected_index) {
                                        ui.label(RichText::new(format!("{:.1}s · PCs observed in this window", window.elapsed_ms as f64 / 1000.0)).small().color(p.muted));
                                        let mut pcs = window.frame_hits.clone();
                                        pcs.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(&right.0)));
                                        if pcs.is_empty() {
                                            ui.label(RichText::new("No mapped instruction addresses were retained in this window.").small().color(p.faint));
                                        } else {
                                            ui.horizontal_wrapped(|ui| {
                                                for (pc, function, hits) in pcs.iter().take(MAX_LIVE_SAMPLE_WINDOW_FRAMES) {
                                                    let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown function");
                                                    if ui.small_button(format!("{pc:016X} · {name} · {hits}")).clicked() {
                                                        goto = Some(*pc);
                                                    }
                                                }
                                            });
                                        }
                                        if !window.thread_hits.is_empty() {
                                            ui.label(RichText::new("Thread activity in this window").small().color(p.muted));
                                            ui.horizontal_wrapped(|ui| {
                                                for (thread, function, hits) in &window.thread_hits {
                                                    let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown function");
                                                    if ui.small_button(format!("{thread} · {name} · {hits}")).clicked() {
                                                        goto = Some(*function);
                                                    }
                                                }
                                            });
                                        }
                                        if !window.other_image_hits.is_empty() {
                                            ui.label(RichText::new("Other image stack frames in this window · symbols only").small().color(p.muted));
                                            for (thread, image, symbol, hits) in window.other_image_hits.iter().take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES) {
                                                ui.label(RichText::new(format!("{thread} · {image} · {symbol} · {hits} hits")).small().monospace());
                                            }
                                        }
                                        if !window.external_edge_hits.is_empty() {
                                            ui.label(RichText::new("Cross-image stack relationships · statistical adjacency, not direct-call proof").small().color(p.muted));
                                            for (thread, caller, callee, hits) in window.external_edge_hits.iter().take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES) {
                                                let label = format!("{thread} · {caller} → {callee} · {hits} samples");
                                                if let Some(address) = sample_analysis_names.as_ref().and_then(|names| main_function_for_sampled_edge(caller, callee, &sample_main_image, names)) {
                                                    if ui.small_button(label).on_hover_text("Open the observed game function in disassembly").clicked() {
                                                        goto = Some(address);
                                                    }
                                                } else {
                                                    ui.label(RichText::new(label).small().monospace());
                                                }
                                            }
                                        }
                                    }
                                }
                                let external_timeline = live_sample_external_timeline(&ui_state.live_sample_history);
                                if !external_timeline.is_empty() {
                                    ui.label(RichText::new("Loaded-library activity · oldest to newest; statistical samples").small().color(p.muted));
                                    for ((image, symbol), values) in external_timeline {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(format!("{image} · {symbol}")).small().monospace());
                                            ui.monospace(live_sample_sparkline(&values))
                                                .on_hover_text(format!("{} retained windows · {} inclusive samples across threads", values.len(), values.iter().copied().sum::<u64>()));
                                        });
                                    }
                                }
                                let main_image = std::path::Path::new(&ui_state.live_sample_binary_path).file_name()
                                    .and_then(|name| name.to_str()).unwrap_or_default().to_ascii_lowercase();
                                let external_edge_timeline = live_sample_external_edge_timeline(&ui_state.live_sample_history, &main_image);
                                if !external_edge_timeline.is_empty() {
                                    ui.label(RichText::new("Cross-image stack flow · oldest to newest; statistical adjacency").small().color(p.muted));
                                    for ((caller, callee), values) in external_edge_timeline {
                                        ui.horizontal(|ui| {
                                            let label = format!("{caller} → {callee}");
                                            if let Some(address) = sample_analysis_names.as_ref().and_then(|names| main_function_for_sampled_edge(&caller, &callee, &sample_main_image, names)) {
                                                if ui.small_button(label).on_hover_text("Open the observed game function in disassembly").clicked() {
                                                    goto = Some(address);
                                                }
                                            } else {
                                                ui.label(RichText::new(label).small().monospace());
                                            }
                                            ui.monospace(live_sample_sparkline(&values))
                                                .on_hover_text(format!("{} retained windows · {} adjacent stack samples", values.len(), values.iter().copied().sum::<u64>()));
                                        });
                                    }
                                }
                                for (address, hits, name) in sampled_rows.iter().take(12) {
                                    if ui.small_button(format!("{name} · {hits} hits · {address:016X}"))
                                        .on_hover_text("Open the sampled function in the disassembly")
                                        .clicked()
                                    {
                                        goto = Some(*address);
                                    }
                                }
                                let frame_timeline = live_sample_frame_timeline(&ui_state.live_sample_history);
                                if !frame_timeline.is_empty() {
                                    ui.label(RichText::new("Top sampled instructions · oldest to newest (up to 8 per window)").small().color(p.muted));
                                    for ((pc, function), values) in frame_timeline {
                                        let name = sample_names.as_ref().and_then(|names| names.get(&function))
                                            .map(|(name, _)| name.as_str()).unwrap_or("unknown function");
                                        ui.horizontal(|ui| {
                                            if ui.small_button(format!("{pc:016X} · {name}")).clicked() { goto = Some(pc); }
                                            ui.monospace(live_sample_sparkline(&values))
                                                .on_hover_text(format!("{} retained windows · {} inclusive samples at this instruction", values.len(), values.iter().copied().sum::<u64>()));
                                        });
                                    }
                                }
                                if !sampled_edge_rows.is_empty() {
                                    ui.label(RichText::new("Adjacent frames in sampled stacks · not direct-call proof").small().color(p.muted));
                                for (_caller, callee, hits, caller_name, callee_name) in sampled_edge_rows.iter().take(12) {
                                        if ui.small_button(format!("{caller_name} → {callee_name} · {hits} samples"))
                                            .on_hover_text("Navigate to the callee. This relationship was adjacent in sampled stacks; it is statistical evidence, not a counted call instruction.")
                                            .clicked()
                                        {
                                            goto = Some(*callee);
                                        }
                                    }
                                }
                                let timeline = live_sample_timeline(&ui_state.live_sample_history);
                                for (function, values) in timeline {
                                    let name = sample_names.as_ref()
                                        .and_then(|names| names.get(&function))
                                        .map(|(name, _)| name.as_str())
                                        .unwrap_or("unknown function");
                                    ui.horizontal(|ui| {
                                        if ui.small_button(name).clicked() { goto = Some(function); }
                                        ui.monospace(live_sample_sparkline(&values))
                                            .on_hover_text(format!("{} retained windows · {} inclusive sampled hits", values.len(), values.iter().copied().sum::<u64>()));
                                    });
                                }
                                let edge_timeline = live_sample_edge_timeline(&ui_state.live_sample_history);
                                if !edge_timeline.is_empty() {
                                    ui.label(RichText::new("Recent sampled frame flow · oldest to newest").small().color(p.muted));
                                    for ((caller, callee), values) in edge_timeline {
                                        let caller_name = sample_names.as_ref().and_then(|names| names.get(&caller))
                                            .map(|(name, _)| name.as_str()).unwrap_or("unknown caller");
                                        let callee_name = sample_names.as_ref().and_then(|names| names.get(&callee))
                                            .map(|(name, _)| name.as_str()).unwrap_or("unknown callee");
                                        ui.horizontal(|ui| {
                                            if ui.small_button(format!("{caller_name} → {callee_name}")).clicked() { goto = Some(callee); }
                                            ui.monospace(live_sample_sparkline(&values))
                                                .on_hover_text(format!("{} retained windows · {} adjacent stack samples", values.len(), values.iter().copied().sum::<u64>()));
                                        });
                                    }
                                }
                                let thread_timeline = live_sample_thread_timeline(&ui_state.live_sample_history);
                                if !thread_timeline.is_empty() {
                                    ui.label(RichText::new("Activity by sampled thread · oldest to newest").small().color(p.muted));
                                    for ((thread, function), values) in thread_timeline {
                                        let name = sample_names.as_ref().and_then(|names| names.get(&function))
                                            .map(|(name, _)| name.as_str()).unwrap_or("unknown function");
                                        ui.horizontal(|ui| {
                                            if ui.small_button(format!("{thread} · {name}")).clicked() { goto = Some(function); }
                                            ui.monospace(live_sample_sparkline(&values))
                                                .on_hover_text(format!("{} retained windows · {} inclusive samples for this thread and function", values.len(), values.iter().copied().sum::<u64>()));
                                        });
                                    }
                                }
                                egui::CollapsingHeader::new("Last sampled thread stacks")
                                    .id_salt("standalone_live_sample_report")
                                    .show(ui, |ui| {
                                        ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                                            ui.add(TextEdit::multiline(&mut ui_state.live_sample_report)
                                                .font(FontId::monospace(11.0))
                                                .desired_rows(12)
                                                .interactive(false));
                                        });
                                    });
                                ui.label(RichText::new("Frames outside this Mach-O image remain in the raw stack report. Samples omit instructions that were not observed in the sampled intervals.").small().color(p.faint));
                            });
                        }
                    }
                    ui.checkbox(&mut ui_state.hardware_breakpoints, "Require hardware breakpoints").on_hover_text("Uses LLDB's hardware breakpoint request; target hardware and debugger permissions still apply.");
                    if ui.add_enabled(ui_state.confirm, egui::Button::new("Start").fill(p.accent_soft)).clicked() {
                        start = true;
                    }
                    ui.label(RichText::new("macOS only debugs programs that allow it: your own builds work; Apple's protected system programs don't.").small().color(p.faint));
                ui.checkbox(&mut ui_state.behavior_watch, "Watch behavior APIs at call sites")
                    .on_hover_text("Opt in to temporary software breakpoints at up to 64 imported API call sites linked to static behavior clues. This stops execution immediately before a watched call and can change timing. Local launch only; remote and attached targets are not instrumented.");
                if ui_state.behavior_watch {
                    let status = if ui_state.hardware_breakpoints { "candidates · turn off hardware mode to arm" } else { "behavior call sites ready · local launch only" };
                    ui.label(RichText::new(format!("{} {status}", behavior_sites_count)).small().color(p.muted));
                    ui.checkbox(&mut ui_state.behavior_strings, "Preview string and selected buffer arguments")
                        .on_hover_text("When stopped before a watched API, read at most four prototype-marked character pointers (96 bytes for narrow strings or 192 bytes for UTF-16), plus up to 64 bytes from WriteFile, WriteProcessMemory, Nt/ZwWrite*, RegSetValueEx*, RegSetKeyValue*, WinINet/WinHTTP, POSIX write/pwrite/send/sendto, and OpenSSL SSL_write/BIO_write buffers. This records requested input bytes only; it does not prove that the API succeeded. Pointer contents are read only when this option is enabled.");
                }
                }
                Some(d) => {
                    ui.horizontal(|ui| {
                        let stopped = d.state == RunState::Stopped;
                        let st = match d.state { RunState::Starting => "starting", RunState::Stopped => "stopped", RunState::Running => "running", RunState::Exited => "exited" };
                        ui.label(RichText::new(st).strong().color(if stopped { p.accent } else { p.muted }));
                        if ui.add_enabled(stopped, egui::Button::new("Continue")).clicked() { resume = Some("process continue"); }
                        if ui.add_enabled(stopped, egui::Button::new("Step in")).clicked() { resume = Some("thread step-inst"); }
                        if ui.add_enabled(stopped, egui::Button::new("Step over")).clicked() { resume = Some("thread step-inst-over"); }
                        if ui.add_enabled(stopped, egui::Button::new("Step out")).clicked() { resume = Some("thread step-out"); }
                        if ui.add_enabled(d.state == RunState::Running, egui::Button::new("Pause")).clicked() { d.interrupt(); }
                        if ui.button("Stop").clicked() { stop = true; }
                        if d.state == RunState::Exited && ui.button("Reconnect / restart").clicked() { start = true; }
                        ui.checkbox(&mut ui_state.follow, "follow").on_hover_text("Move the listing to the current instruction");
                    });
                    #[cfg(target_os = "macos")]
                    if d.target_pid.is_some() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("LIVE ACTIVITY").small().color(p.faint));
                            ui.checkbox(&mut ui_state.live_sample_enabled, "Refresh sampled stacks continuously")
                                .on_hover_text("Repeated one-second macOS thread samples refresh for a local target launched or attached by Lens while LLDB leaves it in the running state. Sampling is statistical and does not record every instruction.");
                            if !ui_state.live_sample_status.is_empty() {
                                ui.label(RichText::new(&ui_state.live_sample_status).small().color(p.muted));
                            }
                        });
                        if !ui_state.live_sample_report.is_empty() {
                            egui::CollapsingHeader::new("Last sampled thread stacks")
                                .id_salt("live_sample_stacks")
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("{} one-second samples · accumulated inclusive stack hits", ui_state.live_sample_count)).small().color(p.muted));
                                        if ui.small_button("Export profile JSON…").clicked() {
                                            if let Some(path) = rfd::FileDialog::new()
                                                .set_title("Export live sample profile")
                                                .set_file_name("lens-live-profile.json")
                                                .save_file()
                                            {
                                                let functions = ui_state.live_sample_totals.iter().map(|(&address, &hits)| {
                                                    let name = sample_names.as_ref()
                                                        .and_then(|names| names.get(&address))
                                                        .map(|(name, _)| name.clone())
                                                        .unwrap_or_else(|| format!("sub_{address:X}"));
                                                    serde_json::json!({
                                                        "function_address": format!("0x{address:016X}"),
                                                        "function_name": name,
                                                        "inclusive_stack_hits": hits,
                                                    })
                                                }).collect::<Vec<_>>();
                                                let frames = ui_state.live_sample_frame_totals.iter().map(|(&(pc, function), &hits)| {
                                                    let name = sample_names.as_ref()
                                                        .and_then(|names| names.get(&function))
                                                        .map(|(name, _)| name.clone())
                                                        .unwrap_or_else(|| format!("sub_{function:X}"));
                                                    serde_json::json!({
                                                        "sampled_frame_address": format!("0x{pc:016X}"),
                                                        "function_address": format!("0x{function:016X}"),
                                                        "function_name": name,
                                                        "inclusive_stack_hits": hits,
                                                    })
                                                }).collect::<Vec<_>>();
                                                let edges = ui_state.live_sample_edge_totals.iter().map(|(&(caller, callee), &hits)| {
                                                    let caller_name = sample_names.as_ref().and_then(|names| names.get(&caller))
                                                        .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{caller:X}"));
                                                    let callee_name = sample_names.as_ref().and_then(|names| names.get(&callee))
                                                        .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{callee:X}"));
                                                    serde_json::json!({
                                                        "caller_function_address": format!("0x{caller:016X}"),
                                                        "caller_function_name": caller_name,
                                                        "callee_function_address": format!("0x{callee:016X}"),
                                                        "callee_function_name": callee_name,
                                                        "adjacent_stack_sample_hits": hits,
                                                    })
                                                }).collect::<Vec<_>>();
                                                let thread_functions = ui_state.live_sample_thread_totals.iter().map(|((thread, function), hits)| {
                                                    let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                        .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{function:X}"));
                                                    serde_json::json!({
                                                        "thread": thread,
                                                        "function_address": format!("0x{function:016X}"),
                                                        "function_name": name,
                                                        "inclusive_stack_hits": hits,
                                                    })
                                                }).collect::<Vec<_>>();
                                                let recent_windows = ui_state.live_sample_history.iter().map(|window| {
                                                    let hotspots = window.function_hits.iter().map(|(function, hits)| {
                                                        let name = sample_names.as_ref()
                                                            .and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.clone())
                                                            .unwrap_or_else(|| format!("sub_{function:X}"));
                                                        serde_json::json!({
                                                            "function_address": format!("0x{function:016X}"),
                                                            "function_name": name,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>();
                                                    let edges = window.edge_hits.iter().map(|(caller, callee, hits)| {
                                                        let caller_name = sample_names.as_ref().and_then(|names| names.get(caller))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{caller:X}"));
                                                        let callee_name = sample_names.as_ref().and_then(|names| names.get(callee))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{callee:X}"));
                                                        serde_json::json!({
                                                            "caller_function_address": format!("0x{caller:016X}"),
                                                            "caller_function_name": caller_name,
                                                            "callee_function_address": format!("0x{callee:016X}"),
                                                            "callee_function_name": callee_name,
                                                            "adjacent_stack_sample_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>();
                                                    let cross_image_edges = window.external_edge_hits.iter().map(|(thread, caller, callee, hits)| {
                                                        serde_json::json!({
                                                            "thread": thread,
                                                            "caller": caller,
                                                            "callee": callee,
                                                            "adjacent_stack_sample_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>();
                                                    let threads = window.thread_hits.iter().map(|(thread, function, hits)| {
                                                        let name = sample_names.as_ref().and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.clone()).unwrap_or_else(|| format!("sub_{function:X}"));
                                                        serde_json::json!({
                                                            "thread": thread,
                                                            "function_address": format!("0x{function:016X}"),
                                                            "function_name": name,
                                                            "inclusive_stack_hits": hits,
                                                        })
                                                    }).collect::<Vec<_>>();
                                                    serde_json::json!({
                                                        "elapsed_ms": window.elapsed_ms,
                                                        "top_functions": hotspots,
                                                        "adjacent_frame_edges": edges,
                                                        "cross_image_stack_relationships": cross_image_edges,
                                                        "threads": threads,
                                                        "other_image_stack_frames": window.other_image_hits.iter().map(|(thread, image, symbol, hits)| {
                                                            serde_json::json!({
                                                                "thread": thread,
                                                                "image": image,
                                                                "symbol": symbol,
                                                                "inclusive_stack_hits": hits,
                                                            })
                                                        }).collect::<Vec<_>>(),
                                                    })
                                                }).collect::<Vec<_>>();
                                                let target_pid = d.target_pid.clone().unwrap_or_default();
                                                let profile = serde_json::json!({
                                                    "schema": "lens.live-sample-profile.v1",
                                                    "binary_path": ui_state.live_sample_binary_path,
                                                    "pid": target_pid,
                                                    "sample_window_seconds": 1,
                                                    "sampling_interval_ms": 10,
                                                    "completed_sample_windows": ui_state.live_sample_count,
                                                    "retention_limits": {
                                                        "functions": MAX_LIVE_SAMPLE_FUNCTIONS,
                                                        "per_window_functions": MAX_LIVE_SAMPLE_WINDOW_HOTSPOTS,
                                                        "frame_addresses": MAX_LIVE_SAMPLE_FRAMES,
                                                        "per_window_frame_addresses": MAX_LIVE_SAMPLE_WINDOW_FRAMES,
                                                        "adjacent_frame_edges": MAX_LIVE_SAMPLE_EDGES,
                                                        "thread_functions": MAX_LIVE_SAMPLE_THREAD_FUNCTIONS,
                                                        "per_window_thread_functions": MAX_LIVE_SAMPLE_WINDOW_THREAD_HOTSPOTS,
                                                        "per_window_other_image_stack_frames": MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES,
                                                        "per_window_cross_image_stack_relationships": MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES,
                                                    },
                                                    "interpretation": "Inclusive statistical stack samples; not instruction coverage or a complete execution trace. Caller frames may be return sites.",
                                                    "functions": functions,
                                                    "sampled_frames": frames,
                                                    "adjacent_frame_edges": edges,
                                                    "thread_functions": thread_functions,
                                                    "recent_windows": recent_windows,
                                                    "last_report": ui_state.live_sample_report,
                                                });
                                                match serde_json::to_string_pretty(&profile) {
                                                    Ok(json) => match std::fs::write(&path, json) {
                                                        Ok(()) => d.log_console(format!("live sample profile exported to {}", path.display())),
                                                        Err(error) => d.log_console(format!("live sample profile export failed: {error}")),
                                                    },
                                                    Err(error) => d.log_console(format!("live sample profile serialization failed: {error}")),
                                                }
                                            }
                                        }
                                        if ui.small_button("Clear totals").clicked() {
                                            ui_state.live_sample_totals.clear();
                                            ui_state.live_sample_frame_totals.clear();
                                            ui_state.live_sample_edge_totals.clear();
                                            ui_state.live_sample_thread_totals.clear();
                                            ui_state.live_sample_count = 0;
                                            ui_state.live_sample_started_at = Some(std::time::Instant::now());
                                            ui_state.live_sample_history.clear();
                                            ui_state.live_sample_selected_elapsed_ms = None;
                                            ui_state.live_sample_elapsed_offset_ms = 0;
                                            if let Some((path, size)) = ui_state.live_sample_profile_identity.as_ref() {
                                                let empty_profile = serde_json::json!({
                                                    "completed_sample_windows": 0,
                                                    "functions": [],
                                                    "frames": [],
                                                    "edges": [],
                                                    "thread_functions": [],
                                                    "history": [],
                                                    "last_report": ui_state.live_sample_report,
                                                });
                                                if let Err(error) = crate::store::save_live_sample_profile(path, *size, &empty_profile) {
                                                    ui_state.live_sample_status = format!("Totals cleared; couldn't save the cleared profile: {error}");
                                                }
                                            }
                                        }
                                    });
                                    if sampled_rows.is_empty() {
                                        let message = if sample_binary_matches {
                                            "No sampled main-image frames mapped to known Lens functions."
                                        } else {
                                            "The open binary differs from the attached session; sample addresses are not mapped."
                                        };
                                        ui.label(RichText::new(message).small().color(p.muted));
                                    } else {
                                        egui::Grid::new("live_sample_functions").striped(true).show(ui, |ui| {
                                            for (address, hits, name) in &sampled_rows {
                                                if ui.small_button(name).on_hover_text("Open this sampled function in the disassembly").clicked() {
                                                    goto = Some(*address);
                                                }
                                                ui.label(format!("{hits}"));
                                                ui.monospace(format!("{address:016X}"));
                                                ui.end_row();
                                            }
                                        });
                                    }
                                    if !sampled_frame_rows.is_empty() {
                                        ui.label(RichText::new("Mapped sampled frame addresses · callers may point at return sites").small().color(p.muted));
                                        egui::Grid::new("live_sample_frame_addresses").striped(true).show(ui, |ui| {
                                            for (pc, _function, hits, name) in &sampled_frame_rows {
                                                if ui.small_button(format!("{pc:016X}")).on_hover_text("Open this sampled frame address in the disassembly").clicked() {
                                                    goto = Some(*pc);
                                                }
                                                ui.label(name);
                                                ui.label(format!("{hits}"));
                                                ui.end_row();
                                            }
                                        });
                                    }
                                    if let Some(window) = ui_state.live_sample_history.back() {
                                        if !window.other_image_hits.is_empty() {
                                            ui.label(RichText::new("Other image stack frames in latest window · symbols only").small().color(p.muted));
                                            for (thread, image, symbol, hits) in window.other_image_hits.iter().take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_FRAMES) {
                                                ui.label(RichText::new(format!("{thread} · {image} · {symbol} · {hits} hits")).small().monospace());
                                            }
                                        }
                                        if !window.external_edge_hits.is_empty() {
                                            ui.label(RichText::new("Cross-image stack relationships · statistical adjacency, not direct-call proof").small().color(p.muted));
                                            for (thread, caller, callee, hits) in window.external_edge_hits.iter().take(MAX_LIVE_SAMPLE_WINDOW_EXTERNAL_EDGES) {
                                                let label = format!("{thread} · {caller} → {callee} · {hits} samples");
                                                if let Some(address) = sample_analysis_names.as_ref().and_then(|names| main_function_for_sampled_edge(caller, callee, &sample_main_image, names)) {
                                                    if ui.small_button(label).on_hover_text("Open the observed game function in disassembly").clicked() {
                                                        goto = Some(address);
                                                    }
                                                } else {
                                                    ui.label(RichText::new(label).small().monospace());
                                                }
                                            }
                                        }
                                    }
                                    if !sampled_edge_rows.is_empty() {
                                        ui.label(RichText::new("Adjacent frames in sampled stacks · not direct-call proof").small().color(p.muted));
                                        for (_caller, callee, hits, caller_name, callee_name) in sampled_edge_rows.iter().take(12) {
                                            if ui.small_button(format!("{caller_name} → {callee_name} · {hits} samples"))
                                                .on_hover_text("Navigate to the callee. This relationship was adjacent in sampled stacks; it is statistical evidence, not a counted call instruction.")
                                                .clicked()
                                            {
                                                goto = Some(*callee);
                                            }
                                        }
                                    }
                                    if !ui_state.live_sample_history.is_empty() {
                                        ui.label(RichText::new("Recent one-second windows · rolling 60").small().color(p.muted));
                                        ScrollArea::vertical().max_height(130.0).show(ui, |ui| {
                                            for window in ui_state.live_sample_history.iter().rev() {
                                                let hotspots = if window.function_hits.is_empty() {
                                                    "no mapped main-image frames".to_owned()
                                                } else {
                                                    window.function_hits.iter().map(|(function, hits)| {
                                                        let name = sample_names.as_ref()
                                                            .and_then(|names| names.get(function))
                                                            .map(|(name, _)| name.as_str())
                                                            .unwrap_or("unknown function");
                                                        format!("{name} ({hits})")
                                                    }).collect::<Vec<_>>().join(" · ")
                                                };
                                                let flow = window.edge_hits.iter().take(3).map(|(caller, callee, hits)| {
                                                    let caller = sample_names.as_ref().and_then(|names| names.get(caller))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown caller");
                                                    let callee = sample_names.as_ref().and_then(|names| names.get(callee))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown callee");
                                                    format!("{caller} → {callee} ({hits})")
                                                }).collect::<Vec<_>>().join(" · ");
                                                let flow = if flow.is_empty() { String::new() } else { format!(" · flow: {flow}") };
                                                ui.label(RichText::new(format!("+{:>6.1}s  {hotspots}{flow}", window.elapsed_ms as f64 / 1000.0)).small().monospace());
                                            }
                                        });
                                        let timeline = live_sample_timeline(&ui_state.live_sample_history);
                                        if !timeline.is_empty() {
                                            ui.label(RichText::new("Recent function activity · oldest to newest; each row scales to its own peak").small().color(p.muted));
                                            egui::Grid::new("live_sample_activity_timeline").striped(true).show(ui, |ui| {
                                                for (function, values) in timeline {
                                                    let name = sample_names.as_ref()
                                                        .and_then(|names| names.get(&function))
                                                        .map(|(name, _)| name.as_str())
                                                        .unwrap_or("unknown function");
                                                    if ui.small_button(name).on_hover_text("Open this sampled function in the disassembly").clicked() {
                                                        goto = Some(function);
                                                    }
                                                    ui.monospace(live_sample_sparkline(&values))
                                                        .on_hover_text(format!("{} retained windows · {} inclusive sampled hits · peak {} in one window", values.len(), values.iter().copied().sum::<u64>(), values.iter().copied().max().unwrap_or(0)));
                                                    ui.end_row();
                                                }
                                            });
                                        }
                                        let edge_timeline = live_sample_edge_timeline(&ui_state.live_sample_history);
                                        if !edge_timeline.is_empty() {
                                            ui.label(RichText::new("Recent sampled frame flow · oldest to newest").small().color(p.muted));
                                            egui::Grid::new("live_sample_edge_timeline").striped(true).show(ui, |ui| {
                                                for ((caller, callee), values) in edge_timeline {
                                                    let caller_name = sample_names.as_ref().and_then(|names| names.get(&caller))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown caller");
                                                    let callee_name = sample_names.as_ref().and_then(|names| names.get(&callee))
                                                        .map(|(name, _)| name.as_str()).unwrap_or("unknown callee");
                                                    if ui.small_button(format!("{caller_name} → {callee_name}")).clicked() {
                                                        goto = Some(callee);
                                                    }
                                                    ui.monospace(live_sample_sparkline(&values))
                                                        .on_hover_text(format!("{} retained windows · {} adjacent stack samples", values.len(), values.iter().copied().sum::<u64>()));
                                                    ui.end_row();
                                                }
                                            });
                                        }
                                        let external_timeline = live_sample_external_timeline(&ui_state.live_sample_history);
                                        if !external_timeline.is_empty() {
                                            ui.label(RichText::new("Loaded-library activity · oldest to newest; statistical samples").small().color(p.muted));
                                            egui::Grid::new("live_sample_external_timeline").striped(true).show(ui, |ui| {
                                                for ((image, symbol), values) in external_timeline {
                                                    ui.label(RichText::new(format!("{image} · {symbol}")).small().monospace());
                                                    ui.monospace(live_sample_sparkline(&values))
                                                        .on_hover_text(format!("{} retained windows · {} inclusive samples across threads", values.len(), values.iter().copied().sum::<u64>()));
                                                    ui.end_row();
                                                }
                                            });
                                        }
                                        let main_image = std::path::Path::new(&ui_state.live_sample_binary_path).file_name()
                                            .and_then(|name| name.to_str()).unwrap_or_default().to_ascii_lowercase();
                                        let external_edge_timeline = live_sample_external_edge_timeline(&ui_state.live_sample_history, &main_image);
                                        if !external_edge_timeline.is_empty() {
                                            ui.label(RichText::new("Cross-image stack flow · oldest to newest; statistical adjacency").small().color(p.muted));
                                            egui::Grid::new("live_sample_external_edge_timeline").striped(true).show(ui, |ui| {
                                                for ((caller, callee), values) in external_edge_timeline {
                                                    let label = format!("{caller} → {callee}");
                                                    if let Some(address) = sample_analysis_names.as_ref().and_then(|names| main_function_for_sampled_edge(&caller, &callee, &sample_main_image, names)) {
                                                        if ui.small_button(label).on_hover_text("Open the observed game function in disassembly").clicked() {
                                                            goto = Some(address);
                                                        }
                                                    } else {
                                                        ui.label(RichText::new(label).small().monospace());
                                                    }
                                                    ui.monospace(live_sample_sparkline(&values))
                                                        .on_hover_text(format!("{} retained windows · {} adjacent stack samples", values.len(), values.iter().copied().sum::<u64>()));
                                                    ui.end_row();
                                                }
                                            });
                                        }
                                    }
                                    ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                                        ui.add(
                                            TextEdit::multiline(&mut ui_state.live_sample_report)
                                                .font(FontId::monospace(11.0))
                                                .desired_rows(12)
                                                .interactive(false),
                                        );
                                    });
                                });
                        }
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Breakpoint at cursor (F2)").clicked() { bp = Some(cursor); }
                        ui.checkbox(&mut ui_state.hardware_breakpoints, "hardware").on_hover_text("Request a processor debug-register breakpoint when adding breakpoints.");
                        if let Some(pc) = d.pc { if ui.button(format!("Go to {pc:X}")).clicked() { goto = Some(pc); } }
                        ui.label(RichText::new(format!("{} breakpoints", bps.len())).small().color(p.muted));
                    });
                    d.trace_enabled = ui_state.trace;
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut ui_state.trace, "Record stop trace").on_hover_text("Records up to 5,000 program-counter locations observed at stops.");
                        ui.checkbox(&mut ui_state.triage_only, "Triage only").on_hover_text("Show only dynamic trace entries matching static heuristic signals.");
                        if ui.add_enabled(d.state == RunState::Stopped && d.queue_idle(), egui::Button::new("Trace 100 instructions")).clicked() { trace_instructions = Some(100); }
                        if ui.add_enabled(d.state == RunState::Stopped && d.queue_idle(), egui::Button::new("Trace 1,000")).clicked() { trace_instructions = Some(1000); }
                        if ui.add_enabled(d.trace_active, egui::Button::new("Stop trace")).clicked() { stop_instruction_trace = true; }
                        if ui.small_button("Clear trace").clicked() {
                            d.trace.clear();
                            d.trace_total_steps = 0;
                            for event in &mut d.dynamic_events { event.trace_step = None; }
                        }
                        if ui.add_enabled(!d.trace.is_empty(), egui::Button::new("Export trace…")).clicked() {
                            if let Some(path) = rfd::FileDialog::new().set_title("Export instruction trace").set_file_name("lens-trace.txt").save_file() {
                                let mut hits = std::collections::HashMap::<u64, usize>::new();
                                for address in &d.trace { *hits.entry(*address).or_default() += 1; }
                                let first_step = d.trace_total_steps.saturating_sub(d.trace.len() as u64);
                                let text = d.trace.iter().enumerate().map(|(i, address)| {
                                    let annotation = dynamic_lookup.get(address).map(|(name, signals)| {
                                        format!("  {name}  {}", if signals.is_empty() { "".into() } else { format!("heuristic: {}", signals.join(", ")) })
                                    }).unwrap_or_default();
                                    format!("{:06}  {address:016X}  hits={}{}", first_step.saturating_add(i as u64), hits.get(address).copied().unwrap_or(1), annotation)
                                }).collect::<Vec<_>>().join("\n");
                                match std::fs::write(&path, format!("# Lens instruction trace\n# columns: step address hits function signal\n{text}\n")) {
                                    Ok(_) => d.log_console(format!("trace exported to {}", path.display())),
                                    Err(error) => d.log_console(format!("trace export failed: {error}")),
                                }
                            }
                        }
                        if ui.add_enabled(!d.trace.is_empty(), egui::Button::new("Export trace JSON…")).clicked() {
                            if let Some(path) = rfd::FileDialog::new().set_title("Export JSON instruction trace").set_file_name("lens-trace.json").save_file() {
                                let mut hits = std::collections::HashMap::<u64, usize>::new();
                                for address in &d.trace { *hits.entry(*address).or_default() += 1; }
                                let first_step = d.trace_total_steps.saturating_sub(d.trace.len() as u64);
                                let mut runtime_event_ids = HashMap::<u64, Vec<u64>>::new();
                                for event in &d.dynamic_events {
                                    if let Some(step) = event.trace_step {
                                        runtime_event_ids.entry(step).or_default().push(event.id);
                                    }
                                }
                                let records = d.trace.iter().enumerate().map(|(offset, address)| {
                                    let step = first_step.saturating_add(offset as u64);
                                    let resolved = dynamic_lookup.get(address);
                                    serde_json::json!({
                                        "step": step,
                                        "address": address,
                                        "hits": hits.get(address).copied().unwrap_or(1),
                                        "function": resolved.map(|(name, _)| name),
                                        "heuristic_signal": resolved.map(|(_, signals)| !signals.is_empty()).unwrap_or(false),
                                        "heuristic_signals": resolved.map(|(_, signals)| signals.clone()).unwrap_or_default(),
                                        "runtime_event_ids": runtime_event_ids.get(&step).cloned().unwrap_or_default(),
                                    })
                                }).collect::<Vec<_>>();
                                let unique_addresses = hits.len();
                                let flagged_addresses = dynamic_trace.iter().filter(|(_, _, signals)| !signals.is_empty()).map(|(address, _, _)| address).collect::<std::collections::BTreeSet<_>>().len();
                                let heuristic_matches = dynamic_trace.iter().filter(|(_, _, signals)| !signals.is_empty()).count();
                                let flagged_functions = dynamic_lookup.values().filter(|(_, signals)| !signals.is_empty()).map(|(name, _)| name).collect::<std::collections::BTreeSet<_>>().len();
                                let flagged_function_names = dynamic_lookup.values().filter(|(_, signals)| !signals.is_empty()).map(|(name, _)| name.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>();
                                let max_hits = hits.values().copied().max().unwrap_or(0);
                                let hot_addresses = hits.values().filter(|hits| **hits > 1).count();
                                let mut signal_names = dynamic_trace.iter().flat_map(|(_, _, signals)| signals.iter().cloned()).collect::<Vec<_>>();
                                signal_names.sort();
                                signal_names.dedup();
                                let mut signal_counts = std::collections::BTreeMap::<String, usize>::new();
                                for signals in dynamic_lookup.values().map(|(_, signals)| signals) {
                                    for signal in signals { *signal_counts.entry(signal.clone()).or_default() += 1; }
                                }
                                let signal_hit_counts = weighted_signal_counts(&d.trace, &dynamic_lookup);
                                let observed_calls = runtime_calls.iter().map(|(step, from, to, caller, callee, signals)| serde_json::json!({"step": step, "from": from, "to": to, "caller": caller, "callee": callee, "heuristic_signals": signals})).collect::<Vec<_>>();
                                let observed_sequences = behavior_sequences.iter().map(|sequence| {
                                    let call_sites = sequence_call_sites(sequence, &runtime_calls).into_iter()
                                        .map(|(step, pc, api)| {
                                            let event = d.dynamic_events.iter().find(|event| event.address == Some(pc) && event.trace_step == Some(step));
                                            let annotation = event.and_then(|event| event.address.and_then(|address| runtime_event_lookup.get(&address)));
                                            serde_json::json!({
                                                "step": step,
                                                "call_site_pc": pc,
                                                "api": api,
                                                "event_id": event.map(|event| event.id),
                                                "api_call_state": event.and_then(|event| api_call_state(event, annotation)),
                                                "return_value": event.and_then(|event| event.return_value.as_deref()),
                                                "return_outcome": event.and_then(|event| event.return_outcome.as_deref()),
                                            })
                                        })
                                        .collect::<Vec<_>>();
                                    serde_json::json!({"kind": sequence.kind, "label": runtime_behavior_sequence_label(sequence.kind), "first_step": sequence.first_step, "last_step": sequence.last_step, "first_pc": sequence.first_pc, "last_pc": sequence.last_pc, "first_call_site_pc": sequence.first_call_site_pc, "last_call_site_pc": sequence.last_call_site_pc, "apis": sequence.apis, "call_sites": call_sites, "memory_write_api": sequence.memory_write_api, "thread_control_api": sequence.thread_control_api, "heuristic": true})
                                }).collect::<Vec<_>>();
                                let runtime_events = d.dynamic_events.iter().map(|event| {
                                    let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                                    runtime_event_json(event, annotation, event_arch, &event_format)
                                }).collect::<Vec<_>>();
                                let event_counts = ["high", "medium", "info"].into_iter().map(|severity| (severity, d.dynamic_events.iter().filter(|event| {
                                    effective_event_severity(event, &runtime_event_lookup) == severity
                                }).count())).collect::<std::collections::BTreeMap<_, _>>();
                                let event_category_counts = d.dynamic_events.iter().fold(std::collections::BTreeMap::<String, usize>::new(), |mut counts, event| {
                                    let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                                    *counts.entry(runtime_event_category(event, annotation).to_string()).or_default() += 1;
                                    counts
                                });
                                let value = serde_json::json!({"schema": "lens.dynamic-trace.v1", "entries": d.trace.len(), "unique_addresses": unique_addresses, "hot_addresses": hot_addresses, "max_hits": max_hits, "flagged_addresses": flagged_addresses, "flagged_functions": flagged_functions, "flagged_function_names": flagged_function_names, "heuristic_matches": heuristic_matches, "signal_names": signal_names, "signal_counts": signal_counts, "signal_hit_counts": signal_hit_counts, "observed_call_count": observed_calls.len(), "observed_calls": observed_calls, "observed_behavior_sequence_count": observed_sequences.len(), "observed_behavior_sequence_limit": 256, "observed_behavior_sequences_may_be_truncated": behavior_sequences.len() >= 256, "observed_behavior_sequences": observed_sequences, "event_count": d.dynamic_events.len(), "event_capacity": 512, "event_severity_counts": event_counts, "event_category_counts": event_category_counts, "events": d.dynamic_events.iter().map(|event| event.message.clone()).collect::<Vec<_>>(), "runtime_events": runtime_events, "records": records});
                                match std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap_or_default()) {
                                    Ok(_) => d.log_console(format!("trace JSON exported to {}", path.display())),
                                    Err(error) => d.log_console(format!("trace JSON export failed: {error}")),
                                }
                            }
                        }
                        ui.label(RichText::new(format!("{} instructions", d.trace.len())).small().color(p.muted));
                    });
                    ScrollArea::vertical().id_salt("dbg_trace").max_height(90.0).show(ui, |ui| {
                        let first_step = d.trace_total_steps.saturating_sub(d.trace.len() as u64);
                        for (offset, address) in d.trace.iter().enumerate().rev().take(16) {
                            let step = first_step.saturating_add(offset as u64);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(format!("{:06}", step.saturating_add(1))).monospace().small().color(p.faint));
                                if ui.small_button(format!("{address:016X}")).clicked() { goto = Some(*address); }
                                for event in d.dynamic_events.iter().filter(|event| event.trace_step == Some(step)) {
                                    let annotation = event.address.and_then(|event_address| runtime_event_lookup.get(&event_address));
                                    let severity = effective_event_severity(event, &runtime_event_lookup);
                                    let color = match severity { "high" => p.edge_not, "medium" => p.comment, _ => p.muted };
                                    let category = runtime_event_category(event, annotation);
                                    let api = annotation.and_then(|annotation| annotation.api.as_deref());
                                    let event_label = api.map(|api| format!("{} · {category}: {api}", severity.to_ascii_uppercase()))
                                        .unwrap_or_else(|| format!("{} · {category}: {}", severity.to_ascii_uppercase(), event.message));
                                    let event_label = if event_label.chars().count() > 54 {
                                        format!("{}…", event_label.chars().take(53).collect::<String>())
                                    } else { event_label };
                                    let response = ui.add(egui::Label::new(RichText::new(event_label).small().color(color)).sense(egui::Sense::click()));
                                    if let Some(address) = event.address.filter(|address| bin.as_ref().is_some_and(|binary| binary.is_mapped(*address))) {
                                        if response.clicked() { goto = Some(address); }
                                    }
                                    response.on_hover_text(&event.message);
                                }
                            });
                        }
                    });
                    if !dynamic_trace.is_empty() {
                        ui.label(RichText::new("DYNAMIC TRACE TRIAGE").small().color(p.faint));
                        ui.label(RichText::new(format!("{} trace entries · {} functions · {} heuristic hits ({} addresses · {} functions · {} executions)", dynamic_trace.len(), dynamic_function_count, dynamic_signal_count, dynamic_signal_addresses, dynamic_flagged_function_count, dynamic_signal_hit_count)).small().color(p.muted));
                        if !dynamic_signal_counts.is_empty() {
                            let mut ranked = dynamic_signal_counts.iter().map(|(name, count)| (name, *count)).collect::<Vec<_>>();
                            ranked.sort_by(|(a_name, a_count), (b_name, b_count)| b_count.cmp(a_count).then(a_name.cmp(b_name)));
                            let summary = ranked.iter().map(|(name, count)| format!("{name} ×{count}")).collect::<Vec<_>>().join(" · ");
                            ui.label(RichText::new(format!("Observed signal frequency: {summary}")).small().color(p.muted));
                            if ui.small_button("Copy signal frequencies").clicked() { ui.ctx().copy_text(summary); }
                            if !dynamic_signal_hit_counts.is_empty() && ui.small_button("Copy signal intensity").clicked() {
                                let mut ranked = dynamic_signal_hit_counts.iter().map(|(name, count)| (name, *count)).collect::<Vec<_>>();
                                ranked.sort_by(|(a_name, a_count), (b_name, b_count)| b_count.cmp(a_count).then(a_name.cmp(b_name)));
                                ui.ctx().copy_text(ranked.iter().map(|(name, count)| format!("{name}\t{count}")).collect::<Vec<_>>().join("\n"));
                            }
                        }
                        if dynamic_signal_count > 0 && ui.small_button("Copy observed signals").clicked() {
                            let mut names = dynamic_lookup.values().flat_map(|(_, signals)| signals.iter().cloned()).collect::<Vec<_>>();
                            names.sort();
                            names.dedup();
                            ui.ctx().copy_text(names.join("\n"));
                        }
                        if dynamic_lookup.values().any(|(_, signals)| !signals.is_empty()) && ui.small_button("Copy flagged functions").clicked() {
                            let names = dynamic_lookup.values().filter(|(_, signals)| !signals.is_empty()).map(|(name, _)| name.clone()).collect::<std::collections::BTreeSet<_>>();
                            ui.ctx().copy_text(names.into_iter().collect::<Vec<_>>().join("\n"));
                        }
                        if hot_trace.len() > 1 {
                            ui.label(RichText::new("HOT ADDRESSES").small().color(p.faint));
                            if ui.small_button("Copy hotspots").clicked() {
                                ui.ctx().copy_text(hot_trace.iter().map(|(address, hits)| {
                                    let name = dynamic_lookup.get(address).map(|(name, _)| name.as_str()).unwrap_or("unknown");
                                    format!("{name}\t{address:016X}\t{hits}")
                                }).collect::<Vec<_>>().join("\n"));
                            }
                            ui.horizontal_wrapped(|ui| {
                                for (address, hits) in &hot_trace {
                                    let label = dynamic_lookup.get(address).map(|(name, _)| name.as_str()).unwrap_or("unknown");
                                    if ui.small_button(format!("{label}  {address:016X} ×{hits}")).clicked() { goto = Some(*address); }
                                }
                            });
                        }
                        for (address, name, signals) in dynamic_trace.iter().filter(|(_, _, signals)| !ui_state.triage_only || !signals.is_empty()).take(8) {
                            let flagged = !signals.is_empty();
                            let color = if flagged { p.edge_not } else { p.muted };
                            ui.label(RichText::new(format!("{address:016X}  {name}{}", if flagged { format!("  · {}", signals.join(", ")) } else { String::new() })).monospace().small().color(color));
                        }
                    }
                    if !runtime_calls.is_empty() {
                        ui.label(RichText::new(format!("OBSERVED CALLS · {} transitions", runtime_calls.len())).small().color(p.faint));
                        if ui.small_button("Copy observed calls").clicked() {
                            ui.ctx().copy_text(runtime_calls.iter().map(|(step, from, to, caller, callee, signals)| format!("step {step}\t{caller}\t{from:016X}\t{callee}\t{to:016X}\t{}", signals.join(", "))).collect::<Vec<_>>().join("\n"));
                        }
                        for (step, from, to, caller, callee, signals) in runtime_calls.iter().rev().filter(|(_, _, _, _, _, signals)| !ui_state.triage_only || !signals.is_empty()).take(8) {
                            let label = format!("step {step} · {caller} → {callee} · {to:016X}{}", if signals.is_empty() { String::new() } else { format!(" · {}", signals.join(", ")) });
                            if ui.add(egui::Button::new(RichText::new(label).small().color(if signals.is_empty() { p.muted } else { p.edge_not }))).clicked() { goto = Some(*to); }
                            ui.label(RichText::new(format!("call at {from:016X}")).monospace().small().color(p.muted));
                        }
                        if !behavior_sequences.is_empty() {
                            ui.label(RichText::new(format!("OBSERVED BEHAVIOR SEQUENCES · {} heuristic · cap 256", behavior_sequences.len())).small().color(p.edge_not));
                            if behavior_sequences.len() >= 256 {
                                ui.label(RichText::new("Sequence cap reached; additional matches may be omitted.").small().color(p.nav_unexplored));
                            }
                            ui.label(RichText::new("Ordered call-site evidence only; this does not establish that an operation succeeded or prove malware activity.").small().color(p.muted));
                            for sequence in behavior_sequences.iter().rev().take(8) {
                                let label = format!("{} · steps {}–{} · {} · call at {:016X}", runtime_behavior_sequence_label(sequence.kind), sequence.first_step, sequence.last_step, sequence.apis.join(" → "), sequence.last_call_site_pc);
                                if ui.add(egui::Button::new(RichText::new(label).small().color(p.edge_not))).clicked() { goto = Some(sequence.last_call_site_pc); }
                                let call_sites = sequence_call_sites(sequence, &runtime_calls);
                                ui.horizontal_wrapped(|ui| {
                                    for (step, pc, api) in call_sites.iter().take(8) {
                                        let event = d.dynamic_events.iter().find(|event| event.address == Some(*pc) && event.trace_step == Some(*step));
                                        let (marker, status) = match event {
                                            Some(event) if event.api_stepped_over => (
                                                "✓",
                                                event.return_outcome.as_deref().unwrap_or("stepped over; return value unavailable"),
                                            ),
                                            Some(_) => ("…", "stopped before API completion"),
                                            None => ("?", "API completion was not captured"),
                                        };
                                        if ui.small_button(format!("{step} · {api} @ {pc:X} {marker}")).on_hover_text(status).clicked() { goto = Some(*pc); }
                                    }
                                    if ui.small_button("Copy stages").clicked() {
                                        let rows = call_sites.iter().map(|(step, pc, api)| {
                                            let event = d.dynamic_events.iter().find(|event| event.address == Some(*pc) && event.trace_step == Some(*step));
                                            let state = event.map(|event| if event.api_stepped_over { "stepped_over" } else { "stopped_before_call" }).unwrap_or("completion_unobserved");
                                            let value = event.and_then(|event| event.return_value.as_deref()).unwrap_or("");
                                            let outcome = event.and_then(|event| event.return_outcome.as_deref()).unwrap_or("");
                                            format!("{step}\t{api}\t{pc:016X}\t{state}\t{value}\t{outcome}")
                                        }).collect::<Vec<_>>().join("\n");
                                        ui.ctx().copy_text(format!("step\tapi\tcall_site_pc\tstate\treturn_value\treturn_outcome\n{rows}"));
                                    }
                                    if call_sites.len() > 8 {
                                        ui.label(RichText::new(format!("+{} stages in JSON", call_sites.len() - 8)).small().color(p.muted));
                                    }
                                });
                            }
                        }
                    }
                    if !d.dynamic_events.is_empty() {
                        let high = d.dynamic_events.iter().filter(|event| effective_event_severity(event, &runtime_event_lookup) == "high").count();
                        let medium = d.dynamic_events.iter().filter(|event| effective_event_severity(event, &runtime_event_lookup) == "medium").count();
                        ui.label(RichText::new(format!("RUNTIME EVENTS · {}/512 retained · {high} high · {medium} medium", d.dynamic_events.len())).small().color(if high > 0 { p.edge_not } else { p.faint }));
                        egui::ComboBox::from_id_salt("runtime_event_category_filter")
                            .selected_text(if ui_state.event_category_filter.is_empty() { "All behavior categories" } else { ui_state.event_category_filter.as_str() })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut ui_state.event_category_filter, String::new(), "All behavior categories");
                                for category in ["process", "system-information", "filesystem", "registry", "persistence", "memory", "network", "runtime-reflection", "runtime-code-loading", "process-injection", "anti-debugging", "sandbox", "credentials", "cryptography", "behavior-callsite", "fault", "signal", "breakpoint", "memory-watch", "process-exit", "stop"] {
                                    ui.selectable_value(&mut ui_state.event_category_filter, category.to_string(), category);
                                }
                            });
                        if ui.small_button("Copy debug events").clicked() {
                            let rows = d.dynamic_events.iter().rev().map(|event| {
                                let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                                let arguments = format_runtime_arguments(&runtime_event_arguments(event, annotation, event_arch, &event_format));
                                format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", event.id, annotation.filter(|annotation| !annotation.signals.is_empty()).map(|annotation| annotation.severity.as_str()).unwrap_or(event.severity.as_str()), runtime_event_category(event, annotation), event.address.map(|address| format!("{address:016X}")).unwrap_or_default(), event.trace_step.map(|step| step.saturating_add(1).to_string()).unwrap_or_default(), annotation.map(|annotation| annotation.function.as_str()).unwrap_or(""), annotation.and_then(|annotation| annotation.api.as_deref()).unwrap_or(""), annotation.map(|annotation| annotation.signals.join(", ")).unwrap_or_default(), arguments, event.return_value.as_deref().unwrap_or(""), event.return_outcome.as_deref().unwrap_or(""), event.buffer_arguments.iter().map(|(name, preview)| format!("{name}: {preview}")).collect::<Vec<_>>().join("; "), event.message, event.output_arguments.iter().map(|(name, preview)| format!("{name}: {preview}")).collect::<Vec<_>>().join("; "))
                            }).collect::<Vec<_>>().join("\n");
                            ui.ctx().copy_text(format!("event_id\tseverity\tcategory\taddress\ttrace_step\tfunction\tapi\theuristic_signals\targuments\treturn_value\treturn_outcome\tbuffer_preview\tmessage\toutput_preview\n{rows}"));
                        }
                        if ui.small_button("Copy events JSON").clicked() {
                            let value = d.dynamic_events.iter().map(|event| {
                                let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                                runtime_event_json(event, annotation, event_arch, &event_format)
                            }).collect::<Vec<_>>();
                            ui.ctx().copy_text(serde_json::to_string_pretty(&value).unwrap_or_default());
                        }
                        if ui.small_button("Clear debug events").clicked() { d.dynamic_events.clear(); }
                        for event in d.dynamic_events.iter().rev().filter(|event| {
                            let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                            (!ui_state.triage_only || effective_event_severity(event, &runtime_event_lookup) != "info")
                                && (ui_state.event_category_filter.is_empty() || runtime_event_category(event, annotation) == ui_state.event_category_filter.as_str())
                        }).take(8) {
                            let annotation = event.address.and_then(|address| runtime_event_lookup.get(&address));
                            let function = annotation.map(|annotation| format!(" · {}", annotation.function)).unwrap_or_default();
                            let api = annotation.and_then(|annotation| annotation.api.as_ref()).map(|api| format!(" → {api}")).unwrap_or_default();
                            let signals = annotation.filter(|annotation| !annotation.signals.is_empty()).map(|annotation| format!(" · {}", annotation.signals.join(", "))).unwrap_or_default();
                            let category = runtime_event_category(event, annotation);
                            let severity = effective_event_severity(event, &runtime_event_lookup);
                            let call_result = event.return_value.as_deref().map(|value| format!(" · return {value}{}", event.return_outcome.as_deref().map(|outcome| format!(" ({outcome})")).unwrap_or_default()))
                                .or_else(|| event.api_stepped_over.then(|| " · stepped over".to_string())).unwrap_or_default();
                            let trace_step = event.trace_step.map(|step| format!(" · trace step {}", step.saturating_add(1))).unwrap_or_default();
                            let label = format!("event {} · {} · {}{}{}{}{}{}{} · {}", event.id, severity.to_ascii_uppercase(), category, event.address.map(|address| format!(" · {address:016X}")).unwrap_or_default(), trace_step, function, api, signals, call_result, event.message);
                            let color = match severity { "high" => p.edge_not, "medium" => p.comment, _ => p.muted };
                            if let Some(address) = event.address.filter(|address| bin.as_ref().is_some_and(|binary| binary.is_mapped(*address))) {
                                if ui.add(egui::Button::new(RichText::new(label).small().color(color))).clicked() { goto = Some(address); }
                            } else {
                                ui.label(RichText::new(label).small().color(color));
                            }
                            let arguments = runtime_event_arguments(event, annotation, event_arch, &event_format);
                            if !arguments.is_empty() {
                                ui.label(RichText::new(format!("   Args: {}", format_runtime_arguments(&arguments))).small().monospace().color(p.muted));
                            }
                            if !event.registers.is_empty() || !event.stack_words.is_empty() || !event.string_arguments.is_empty() || !event.buffer_arguments.is_empty() || !event.output_arguments.is_empty() {
                                egui::CollapsingHeader::new("Captured call state")
                                    .id_salt(("runtime_event_state", event.id))
                                    .show(ui, |ui| {
                                        if !event.registers.is_empty() {
                                            let values = event.registers.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("  ");
                                            ui.label(RichText::new(format!("Registers: {values}")).small().monospace().color(p.muted));
                                        }
                                        if !event.stack_words.is_empty() {
                                            ui.label(RichText::new(format!("Stack words: {}", event.stack_words.join("  "))).small().monospace().color(p.muted));
                                        }
                                        for (parameter, preview) in &event.string_arguments {
                                            ui.label(RichText::new(format!("{parameter}: \"{preview}\"")).small().monospace().color(p.muted));
                                        }
                                        for (parameter, preview) in &event.buffer_arguments {
                                            ui.label(RichText::new(format!("{parameter} bytes: {preview}")).small().monospace().color(p.muted));
                                        }
                                        for (parameter, preview) in &event.output_arguments {
                                            ui.label(RichText::new(format!("{parameter} after call: {preview}")).small().monospace().color(p.muted));
                                        }
                                    });
                            }
                            if !event.api_stepped_over && api_call_state(event, annotation) == Some("stopped_before_api_call")
                                && event.address == d.pc && d.state == RunState::Stopped {
                                ui.label(RichText::new("   Step over the call to capture its return register.").small().color(p.faint));
                            }
                        }
                    }
                    ui.separator();
                    ui.columns(2, |cols| {
                        cols[0].label(RichText::new("REGISTERS").small().color(p.faint));
                        ScrollArea::vertical().id_salt("regs").max_height(170.0).show(&mut cols[0], |ui| {
                            egui::Grid::new("regsg").num_columns(2).spacing([12.0, 1.0]).show(ui, |ui| {
                                for (n, v) in &d.regs {
                                    ui.label(RichText::new(n).monospace().color(p.register));
                                    let target = u64::from_str_radix(v.trim_start_matches("0x"), 16).ok().map(|x| x.wrapping_sub(d.slide)).filter(|x| bin.as_ref().is_some_and(|b| b.is_mapped(*x)));
                                    if ui.add(egui::Label::new(RichText::new(v).monospace().color(if target.is_some() { p.func_name } else { p.text })).sense(egui::Sense::click())).clicked() {
                                        goto = target;
                                    }
                                    ui.end_row();
                                }
                            });
                        });
                        cols[1].label(RichText::new("CALL STACK").small().color(p.faint));
                        ScrollArea::vertical().id_salt("bt").max_height(170.0).show(&mut cols[1], |ui| {
                            for l in &d.bt { ui.label(RichText::new(l).monospace().small()); }
                        });
                    });
                    ui.label(RichText::new("STACK").small().color(p.faint));
                    ScrollArea::vertical().id_salt("stk").max_height(90.0).show(ui, |ui| {
                        for l in &d.stack { ui.label(RichText::new(l).monospace().small()); }
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("MEMORY").small().color(p.faint));
                        ui.add(TextEdit::singleline(&mut ui_state.memory_address).desired_width(160.0).font(FontId::monospace(13.0)).hint_text("hex address"));
                        if ui.add_enabled(d.state == RunState::Stopped, egui::Button::new("Read 128 bytes")).clicked() { read_memory = true; }
                        egui::ComboBox::from_id_salt("debugger_memory_watch_size")
                            .selected_text(format!("{} bytes", match ui_state.memory_watch_size { 1 | 2 | 4 | 8 => ui_state.memory_watch_size, _ => 4 }))
                            .show_ui(ui, |ui| {
                                for size in [1, 2, 4, 8] {
                                    ui.selectable_value(&mut ui_state.memory_watch_size, size, format!("{size} byte{}", if size == 1 { "" } else { "s" }));
                                }
                            });
                        egui::ComboBox::from_id_salt("debugger_memory_watch_access")
                            .selected_text(ui_state.memory_watch_access.label())
                            .show_ui(ui, |ui| {
                                for access in [WatchAccess::Read, WatchAccess::Write, WatchAccess::ReadWrite] {
                                    ui.selectable_value(&mut ui_state.memory_watch_access, access, access.label());
                                }
                            });
                        if ui.add_enabled(d.state == RunState::Stopped, egui::Button::new("Break on access"))
                            .on_hover_text("Set an LLDB hardware data watchpoint at this address. Available slots depend on the target processor.")
                            .clicked() { set_memory_watchpoint = true; }
                    });
                    ScrollArea::vertical().id_salt("dbg_mem").max_height(100.0).show(ui, |ui| {
                        for line in &d.memory { ui.label(RichText::new(line).monospace().small()); }
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("WATCHES").small().color(p.faint));
                        ui.add(TextEdit::singleline(&mut ui_state.new_watch).desired_width(240.0).font(FontId::monospace(13.0)).hint_text("expression, e.g. $rax"));
                        if ui.button("Add watch").clicked() || (ui.input(|i| i.key_pressed(egui::Key::Enter)) && ui_state.new_watch.trim() != "") {
                            add_watch = true;
                        }
                    });
                    for (i, expression) in ui_state.watches.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(expression).monospace().color(p.keyword));
                            ui.label(RichText::new(d.watch_values.get(expression).map(String::as_str).unwrap_or("(waiting for stop)" )).monospace().small());
                            if ui.small_button("×").clicked() { remove_watch = Some(i); }
                        });
                    }
                    ui.separator();
                    ui.label(RichText::new("CONSOLE (any lldb command)").small().color(p.faint));
                    ScrollArea::vertical().id_salt("con").max_height(120.0).stick_to_bottom(true).show(ui, |ui| {
                        for l in &d.console { ui.label(RichText::new(l).monospace().small()); }
                    });
                    let r = ui.add(TextEdit::singleline(&mut ui_state.input).desired_width(f32::INFINITY).font(FontId::monospace(13.0)).hint_text("memory read 0x… · expr x0 · gdb-remote localhost:1234"));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !ui_state.input.trim().is_empty() {
                        cmd = Some(std::mem::take(&mut ui_state.input));
                        r.request_focus();
                    }
                }
            }
        });
        if let Some(error) = replay_error {
            self.modal_message("Couldn't open instruction trace", error);
        }
        if navigate_replay && open {
            if let Some(pc) = self.tools2.dbg.replay.as_ref().map(Replay::pc)
                .filter(|&pc| bin.as_ref().is_some_and(|b| b.is_mapped(pc)))
            {
                self.actions.push(Action::SetView(crate::app::View::Text));
                goto = Some(pc);
            }
        }
        if start {
            self.dbg_start();
        }
        if stop {
            self.dbg = None;
            if let State::Ready(l) = &mut self.state { l.dbg_pc = None; }
            self.logm("Debugger stopped.");
        }
        if let Some(d) = &mut self.dbg {
            d.hardware_breakpoints = self.tools2.dbg.hardware_breakpoints;
            d.trace_enabled = self.tools2.dbg.trace;
            if stop_instruction_trace {
                d.stop_trace();
                if d.state == RunState::Running { d.interrupt(); }
            }
            if let Some(count) = trace_instructions {
                if let Err(error) = d.trace_instructions(count) { d.log_console(error); }
            }
            if read_memory {
                if let Err(error) = d.read_memory(&self.tools2.dbg.memory_address) {
                    d.log_console(error);
                }
            }
            if set_memory_watchpoint {
                let size = match self.tools2.dbg.memory_watch_size { 1 | 2 | 4 | 8 => self.tools2.dbg.memory_watch_size, _ => 4 };
                if let Err(error) = d.set_memory_watchpoint(&self.tools2.dbg.memory_address, size, self.tools2.dbg.memory_watch_access) {
                    d.log_console(error);
                }
            }
            if let Some(i) = remove_watch { if i < self.tools2.dbg.watches.len() { self.tools2.dbg.watches.remove(i); } }
            if add_watch {
                let expression = self.tools2.dbg.new_watch.trim().to_string();
                if expression.is_empty() || expression.len() > MAX_DEBUG_WATCH_EXPRESSION_BYTES || expression.chars().any(char::is_control) {
                    d.log_console(format!("Watch expressions must be 1–{MAX_DEBUG_WATCH_EXPRESSION_BYTES} bytes and contain no control characters."));
                } else if self.tools2.dbg.watches.contains(&expression) {
                    d.log_console("That watch expression is already listed.".into());
                } else if self.tools2.dbg.watches.len() >= MAX_DEBUG_WATCHES {
                    d.log_console(format!("Lens supports at most {MAX_DEBUG_WATCHES} watch expressions per session."));
                } else {
                    self.tools2.dbg.watches.push(expression);
                }
                self.tools2.dbg.new_watch.clear();
            }
            d.set_watches(self.tools2.dbg.watches.clone());
            if let Some((addr, condition)) = &set_condition { d.set_condition(*addr, condition); }
            if let Some(c) = resume { d.resume(c); }
            if let Some(c) = cmd { d.command(&c); }
        }
        if let Some((addr, condition)) = set_condition {
            if let State::Ready(l) = &mut self.state {
                if condition.trim().is_empty() { l.ann.bp_conditions.remove(&addr); }
                else if !condition.contains(['\n', '\r']) { l.ann.bp_conditions.insert(addr, condition.trim().to_string()); }
                crate::store::save_annotations(&l.bin.path, l.bin.file_size, &l.ann);
            }
        }
        if let Some(a) = bp { self.actions.push(Action::ToggleBreakpoint(a)); }
        if let Some(a) = goto { self.actions.push(Action::Goto(a)); }
        self.tools2.dbg.open = open;
        if !open {
            self.dbg = None;
            self.tools2.dbg.replay = None;
        }
    }
}
