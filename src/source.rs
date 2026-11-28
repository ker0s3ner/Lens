//! Recovering real source where the program really contains it (Electron apps keep their
//! JavaScript in app.asar), and honest notes where it doesn't.

use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct AsarInfo {
    pub path: PathBuf,
    pub files: usize,
    pub js_files: usize,
    pub bytes: u64,
}

struct Entry {
    path: String,
    offset: u64,
    size: u64,
}

pub fn find_asar(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    for anc in p.ancestors() {
        for rel in ["Contents/Resources/app.asar", "resources/app.asar", "Resources/app.asar"] {
            let c = anc.join(rel);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

fn read_header(path: &Path) -> Result<(Vec<Entry>, u64), String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = [0u8; 16];
    f.read_exact(&mut h).map_err(|e| e.to_string())?;
    let header_size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as u64;
    let json_len = u32::from_le_bytes([h[12], h[13], h[14], h[15]]) as usize;
    if json_len == 0 || json_len > 64 << 20 {
        return Err("This doesn't look like an asar archive.".into());
    }
    let mut js = vec![0u8; json_len];
    f.read_exact(&mut js).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&js).map_err(|e| e.to_string())?;
    let mut out = vec![];
    fn walk(v: &Value, prefix: &str, out: &mut Vec<Entry>) {
        if let Some(files) = v.get("files").and_then(|f| f.as_object()) {
            for (name, node) in files {
                let p = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                if node.get("files").is_some() {
                    walk(node, &p, out);
                } else if node.get("unpacked").and_then(|u| u.as_bool()) != Some(true) {
                    let size = node.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                    let offset = node.get("offset").and_then(|o| o.as_str()).and_then(|o| o.parse().ok()).unwrap_or(0);
                    out.push(Entry { path: p, offset, size });
                }
            }
        }
    }
    walk(&v, "", &mut out);
    Ok((out, 8 + header_size))
}

pub fn asar_info(path: &Path) -> Option<AsarInfo> {
    let (e, _) = read_header(path).ok()?;
    Some(AsarInfo {
        path: path.to_path_buf(),
        files: e.len(),
        js_files: e.iter().filter(|x| x.path.ends_with(".js") || x.path.ends_with(".mjs") || x.path.ends_with(".ts")).count(),
        bytes: e.iter().fold(0u64, |total, entry| total.saturating_add(entry.size)),
    })
}

/// Writes every file of the archive under `dest`. Returns how many were written.
pub fn extract_asar(path: &Path, dest: &Path) -> Result<usize, String> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let (entries, data_start) = read_header(path)?;
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let archive_len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        let relative = Path::new(&entry.path);
        if relative.as_os_str().is_empty()
            || relative.components().any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            continue;
        }
        let start = data_start.checked_add(entry.offset)
            .ok_or_else(|| format!("ASAR entry offset overflow: {}", entry.path))?;
        let end = start.checked_add(entry.size)
            .ok_or_else(|| format!("ASAR entry size overflow: {}", entry.path))?;
        if end > archive_len {
            return Err(format!("ASAR entry extends past end of archive: {}", entry.path));
        }
        validated.push((entry, start));
    }
    let mut n = 0;
    for (e, start) in validated {
        let rel = Path::new(&e.path);
        let target = dest.join(rel);
        std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
        if std::fs::symlink_metadata(dest).map_err(|e| e.to_string())?.file_type().is_symlink() {
            return Err("ASAR extraction destination may not be a symbolic link".into());
        }
        if let Some(parent) = target.parent() {
            let relative_parent = parent.strip_prefix(dest).map_err(|e| e.to_string())?;
            let mut current = dest.to_path_buf();
            for component in relative_parent.components() {
                let std::path::Component::Normal(part) = component else { continue };
                current.push(part);
                match std::fs::symlink_metadata(&current) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err(format!("ASAR extraction path crosses a symbolic link: {}", e.path));
                    }
                    Ok(metadata) if !metadata.is_dir() => {
                        return Err(format!("ASAR extraction parent is not a directory: {}", e.path));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        std::fs::create_dir(&current).map_err(|e| e.to_string())?;
                    }
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!("ASAR extraction target is a symbolic link: {}", e.path));
            }
            Ok(metadata) if metadata.is_dir() => {
                return Err(format!("ASAR extraction target is a directory: {}", e.path));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let mut output = std::fs::File::create(&target).map_err(|e| e.to_string())?;
        let copied = std::io::copy(&mut (&mut f).take(e.size), &mut output).map_err(|e| e.to_string())?;
        if copied != e.size {
            return Err(format!("ASAR entry was truncated during extraction: {}", e.path));
        }
        output.flush().map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}
