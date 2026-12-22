//! Remembers recent files, settings and the person's own names and comments for each program.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

const PROJECT_SCHEMA_VERSION: u32 = 1;

/// A user-managed workspace containing one or more binaries. Per-file annotations
/// remain in their normal keyed stores; this manifest only defines membership and
/// which file should be opened first.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProjectManifest {
    pub schema_version: u32,
    pub name: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub active_file: Option<String>,
}

pub fn load_project(path: &std::path::Path) -> Result<ProjectManifest, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("Couldn't read project: {e}"))?;
    let project: ProjectManifest = serde_json::from_str(&text).map_err(|e| format!("Invalid Lens project: {e}"))?;
    if project.schema_version > PROJECT_SCHEMA_VERSION { return Err("This Lens project was created by a newer version".into()); }
    if project.files.is_empty() { return Err("The Lens project has no files".into()); }
    Ok(project)
}

pub fn resolve_project_file(project_path: &std::path::Path, file: &str) -> PathBuf {
    let candidate = std::path::Path::new(file);
    if candidate.is_absolute() { candidate.to_path_buf() } else { project_path.parent().unwrap_or_else(|| std::path::Path::new(".")).join(candidate) }
}

pub fn save_project(path: &std::path::Path, name: &str, files: &[String], active_file: Option<&str>) -> Result<(), String> {
    save_project_with_overwrite(path, name, files, active_file, true)
}

pub fn save_project_with_overwrite(path: &std::path::Path, name: &str, files: &[String], active_file: Option<&str>, overwrite: bool) -> Result<(), String> {
    if files.is_empty() { return Err("A Lens project needs at least one file".into()); }
    let base = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let portable = |file: &str| {
        let candidate = std::path::Path::new(file);
        candidate.strip_prefix(base).ok()
            .filter(|relative| !relative.as_os_str().is_empty())
            .map(|relative| relative.to_string_lossy().to_string())
            .unwrap_or_else(|| file.to_string())
    };
    let project = ProjectManifest {
        schema_version: PROJECT_SCHEMA_VERSION,
        name: name.trim().to_string(),
        files: files.iter().map(|file| portable(file)).collect(),
        active_file: active_file.map(portable),
    };
    let text = serde_json::to_string_pretty(&project).map_err(|e| format!("Couldn't encode project: {e}"))?;
    let tmp = path.with_extension(format!("lensproj.{}.tmp", std::process::id()));
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
            .map_err(|e| format!("Couldn't create project temporary file: {e}"))?;
        if let Err(error) = file.write_all(text.as_bytes()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Couldn't write project: {error}"));
        }
    }
    let result = if overwrite { std::fs::rename(&tmp, path) } else { std::fs::hard_link(&tmp, path) };
    let _ = std::fs::remove_file(&tmp);
    result.map_err(|e| format!("Couldn't save project: {e}"))
}

#[derive(Default, Serialize, Deserialize, Clone)]
pub struct Annotations {
    #[serde(default)]
    pub names: HashMap<u64, String>,
    #[serde(default)]
    pub comments: HashMap<u64, String>,
    #[serde(default)]
    pub functions: Vec<u64>,
    #[serde(default)]
    pub marks: Vec<u64>,
    /// Data the person defined by hand (D, A, U): address -> size code, see `analysis::DEF_*`.
    #[serde(default)]
    pub data_defs: HashMap<u64, u8>,
    #[serde(default)]
    pub patches: Vec<crate::patch::Patch>,
    #[serde(default)]
    pub structs: Vec<crate::types::StructDef>,
    /// (address, struct name) pairs: the struct is laid over the data at that address.
    #[serde(default)]
    pub applied: Vec<(u64, String)>,
    #[serde(default)]
    pub breakpoints: Vec<u64>,
    /// LLDB condition expressions keyed by static breakpoint address.
    #[serde(default)]
    pub bp_conditions: HashMap<u64, String>,
    /// The person's own function prototypes (C declarations, one per line).
    #[serde(default)]
    pub protos: String,
    /// Names the person gave to variables in pseudocode: "func_addr_hex:old" -> new.
    #[serde(default)]
    pub vars: HashMap<String, String>,
    /// Analyst-provided pseudocode variable types: "func_addr_hex:variable" -> C type.
    #[serde(default)]
    pub var_types: HashMap<String, String>,
    /// Names found by signature matching (not saved; recomputed on every open).
    #[serde(skip)]
    pub sig_names: HashMap<u64, String>,
}

/// Versioned per-binary analysis database. Older releases wrote `Annotations`
/// directly; the loader below continues to accept that format and upgrades it
/// when the file is next saved.
#[derive(Serialize, Deserialize)]
struct ProjectDb {
    schema_version: u32,
    binary_path: String,
    binary_size: u64,
    annotations: Annotations,
}

const PROJECT_DB_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone)]
pub struct Prefs {
    #[serde(default)]
    pub recent: Vec<String>,
    #[serde(default)]
    pub dark: bool,
    #[serde(default = "yes")]
    pub inspector: bool,
    #[serde(default = "default_min")]
    pub min_string_len: usize,
    #[serde(default = "yes")]
    pub auto_update: bool,
    #[serde(default = "one")]
    pub zoom: f32,
    #[serde(default = "code13")]
    pub code_size: f32,
    #[serde(default = "builtin")]
    pub ui_font: String,
    #[serde(default = "builtin")]
    pub mono_font: String,
    /// Key bindings that differ from the defaults (action id -> "Cmd+F").
    #[serde(default)]
    pub keys: HashMap<String, String>,
    #[serde(default = "crate::custom::default_integrations")]
    pub integrations: Vec<crate::custom::Integration>,
    #[serde(default = "ask_default")]
    pub ask_text: String,
    /// Most recent release whose first-launch notes the user dismissed.
    #[serde(default)]
    pub last_seen_release: String,
}
fn code13() -> f32 {
    13.0
}
fn builtin() -> String {
    "Built-in".into()
}
fn ask_default() -> String {
    "Explain what this function does, then suggest clearer names for it and its variables.".into()
}

fn yes() -> bool {
    true
}
fn one() -> f32 {
    1.0
}
fn default_min() -> usize {
    5
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            recent: vec![],
            dark: false,
            inspector: true,
            min_string_len: 5,
            auto_update: true,
            zoom: 1.0,
            code_size: 13.0,
            ui_font: builtin(),
            mono_font: builtin(),
            keys: HashMap::new(),
            integrations: crate::custom::default_integrations(),
            ask_text: ask_default(),
            last_seen_release: String::new(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    let base = if cfg!(target_os = "macos") {
        PathBuf::from(&home).join("Library/Application Support/Lens")
    } else if cfg!(target_os = "windows") {
        std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(&home)).join("Lens")
    } else {
        std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(&home).join(".config"))
            .join("lens")
    };
    let _ = std::fs::create_dir_all(&base);
    base
}

pub fn load_prefs() -> Prefs {
    let mut prefs: Prefs = std::fs::read_to_string(config_dir().join("prefs.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    crate::custom::upgrade_default_integration_commands(&mut prefs.integrations);
    prefs
}

pub fn save_prefs(p: &Prefs) {
    if let Ok(s) = serde_json::to_string_pretty(p) {
        let _ = std::fs::write(config_dir().join("prefs.json"), s);
    }
}

fn key(path: &str, size: u64) -> String {
    // FNV-1a of the path and size.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in path.bytes().chain(size.to_le_bytes()) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn ann_path(path: &str, size: u64) -> PathBuf {
    let d = config_dir().join("notes");
    let _ = std::fs::create_dir_all(&d);
    d.join(format!("{}.json", key(path, size)))
}

pub fn load_annotations(path: &str, size: u64) -> Annotations {
    let canonical = std::fs::canonicalize(path).ok().map(|p| p.to_string_lossy().into_owned());
    // Read older notes stored under the original spelling if no canonical
    // record exists yet. Subsequent saves use the shared canonical path.
    let text = canonical.as_deref().and_then(|p| std::fs::read_to_string(ann_path(p, size)).ok())
        .or_else(|| std::fs::read_to_string(ann_path(path, size)).ok());
    let Some(text) = text else { return Annotations::default() };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { return Annotations::default() };
    if value.get("schema_version").is_some() {
        return serde_json::from_value::<ProjectDb>(value).ok()
            .filter(|db| db.schema_version <= PROJECT_DB_VERSION && db.binary_size == size
                && (db.binary_path == path || canonical.as_deref() == Some(db.binary_path.as_str())
                    || crate::chat::Bridge::same_file(&db.binary_path, path)))
            .map(|db| db.annotations).unwrap_or_default();
    }
    // Backward compatibility with pre-project-database annotation files.
    serde_json::from_str::<Annotations>(&text).unwrap_or_default()
}

pub fn save_annotations(path: &str, size: u64, a: &Annotations) {
    let _ = save_annotations_checked(path, size, a);
}

/// Save annotations atomically and return errors to explicit automation callers.
pub fn save_annotations_checked(path: &str, size: u64, a: &Annotations) -> Result<(), String> {
    let canonical = std::fs::canonicalize(path).ok().map(|p| p.to_string_lossy().into_owned());
    let path = canonical.as_deref().unwrap_or(path);
    let db = ProjectDb { schema_version: PROJECT_DB_VERSION, binary_path: path.to_string(), binary_size: size, annotations: a.clone() };
    let text = serde_json::to_string_pretty(&db).map_err(|error| format!("Couldn't encode annotations: {error}"))?;
    let dest = ann_path(path, size);
    let tmp = dest.with_extension(format!("json.{}.tmp", std::process::id()));
    if let Err(error) = std::fs::write(&tmp, text) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Couldn't write annotations: {error}"));
    }
    std::fs::rename(&tmp, &dest).map_err(|error| {
        let _ = std::fs::remove_file(&tmp);
        format!("Couldn't save annotations: {error}")
    })
}

const LIVE_SAMPLE_PROFILE_VERSION: u32 = 1;

fn live_sample_profile_path(path: &str, size: u64) -> PathBuf {
    config_dir().join("live-profiles").join(format!("{}.json", key(path, size)))
}

/// Store the most recent bounded live sample profile for an exact binary
/// identity. The caller owns the profile schema; this envelope prevents a
/// profile from being silently applied to a different file at the same path.
pub fn save_live_sample_profile(path: &str, size: u64, profile: &serde_json::Value) -> Result<(), String> {
    let dest = live_sample_profile_path(path, size);
    let parent = dest.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| format!("Couldn't create live profile directory: {error}"))?;
    let envelope = serde_json::json!({
        "schema_version": LIVE_SAMPLE_PROFILE_VERSION,
        "binary_path": path,
        "binary_size": size,
        "profile": profile,
    });
    let text = serde_json::to_string_pretty(&envelope).map_err(|error| format!("Couldn't encode live profile: {error}"))?;
    let tmp = dest.with_extension(format!("json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, text).map_err(|error| format!("Couldn't write live profile: {error}"))?;
    std::fs::rename(&tmp, &dest).map_err(|error| {
        let _ = std::fs::remove_file(&tmp);
        format!("Couldn't save live profile: {error}")
    })
}

/// Load a profile only when its saved path and size match the opened image.
pub fn load_live_sample_profile(path: &str, size: u64) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(live_sample_profile_path(path, size)).ok()?;
    let envelope = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    if envelope.get("schema_version")?.as_u64()? > LIVE_SAMPLE_PROFILE_VERSION as u64
        || envelope.get("binary_path")?.as_str()? != path
        || envelope.get("binary_size")?.as_u64()? != size
    {
        return None;
    }
    envelope.get("profile").cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_manifest_round_trips_and_rejects_empty_projects() {
        let dir = std::env::temp_dir().join(format!("lens-project-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("sample.lensproj");
        let local_file = dir.join("one.bin").to_string_lossy().to_string();
        let files = vec![local_file, "/tmp/two.bin".into()];
        save_project(&path, "Sample", &files, Some("/tmp/two.bin")).unwrap();
        let loaded = load_project(&path).unwrap();
        assert_eq!(loaded.name, "Sample");
        assert_eq!(loaded.files, vec!["one.bin", "/tmp/two.bin"]);
        assert_eq!(loaded.active_file.as_deref(), Some("/tmp/two.bin"));
        assert!(save_project(&path, "Empty", &[], None).is_err());
        assert!(save_project_with_overwrite(&path, "Replacement", &files, None, false).is_err());
        assert_eq!(load_project(&path).unwrap().name, "Sample");
        save_project_with_overwrite(&path, "Replacement", &files, None, true).unwrap();
        assert_eq!(load_project(&path).unwrap().name, "Replacement");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir(dir);
    }

    #[test]
    fn resolves_relative_project_files_against_manifest_location() {
        let project = std::path::Path::new("/tmp/work/sample.lensproj");
        assert_eq!(resolve_project_file(project, "bin/app").to_string_lossy(), "/tmp/work/bin/app");
        assert_eq!(resolve_project_file(project, "/opt/app").to_string_lossy(), "/opt/app");
    }
}
