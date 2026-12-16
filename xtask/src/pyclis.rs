//! Ports of the Python command-line tools' `main` functions:
//!
//! | xtask subcommand        | original                                             |
//! |-------------------------|------------------------------------------------------|
//! | `normalize-metadata`    | `src/MetadataNormalizer/normalize_metadata.py`       |
//! | `infer-native-decoder`  | `src/MetadataNormalizer/infer_native_decoder.py`     |
//! | `discover-api-bindings` | `src/ApiResolver/discover_api_bindings.py`           |
//! | `prepare-api-map`       | `src/ApiResolver/prepare_api_map.py` (and `recover_api_map.py`) |
//!
//! `canonical_api_schema.py` has no `main`; it is a library used by
//! `prepare_api_map.py`, ported in `carx-disasm`.
//!
//! Arguments, defaults, outputs (file bytes, stdout JSON, messages) and exit
//! codes follow the scripts and `argparse` (exit 2 for usage errors). Where a
//! script let an exception escape (a traceback, exit 1), xtask prints the
//! exception's last line (`ValueError: message`) and exits 1.
//! `Path.write_text` translates `\n` to `\r\n` on Windows, so those outputs
//! use CRLF; the scripts' binary and `newline="\n"` writes use LF. `print` to
//! stdout/stderr is text mode too, so every printed line ends in `\r\n`.
//! `argparse` usage and help are formatted as Python 3.14 formats them
//! (wrapped at `$COLUMNS` - 2, else 78 columns), paths in OSError messages as
//! `pathlib.Path` renders them, and JSON field types as the scripts produce
//! them (`call_target.rva` stays an integer).

use crate::util::{py_resolve, same_path};
use carx_disasm::json::{self as dj, Json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Python's `print` on Windows: `sys.stdout`/`sys.stderr` are text streams, so
/// each `\n` is written as `\r\n`.
macro_rules! py_println {
    () => { py_write(false, "") };
    ($($arg:tt)*) => { py_write(false, &format!($($arg)*)) };
}
macro_rules! py_eprintln {
    ($($arg:tt)*) => { py_write(true, &format!($($arg)*)) };
}

fn py_write(err: bool, line: &str) {
    use std::io::Write;
    let nl = if cfg!(windows) { "\r\n" } else { "\n" };
    let body = if cfg!(windows) { line.replace('\n', "\r\n") } else { line.to_string() };
    let text = format!("{body}{nl}");
    if err {
        let _ = std::io::stderr().write_all(text.as_bytes());
    } else {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }
}

/// Python keeps `call_target['rva']` an integer (the other RVAs are `hex()`
/// strings); carx-disasm renders it as hex, so convert it back.
fn py_call_target_ints(v: &mut Json) {
    match v {
        Json::Object(fields) => {
            for (k, val) in fields.iter_mut() {
                if k == "call_target" {
                    if let Json::Object(ct) = val {
                        for (ck, cv) in ct.iter_mut() {
                            if ck == "rva" {
                                let n = cv.as_str().and_then(|s| s.strip_prefix("0x")).and_then(|h| u64::from_str_radix(h, 16).ok());
                                if let Some(n) = n {
                                    *cv = dj::num(n);
                                }
                            }
                        }
                    }
                } else {
                    py_call_target_ints(val);
                }
            }
        }
        Json::Array(items) => items.iter_mut().for_each(py_call_target_ints),
        _ => {}
    }
}

const SCHEMA_JSON: &str = include_str!("../../crates/loader/data/il2cpp-api-schema.json");

// ------------------------------------------------------------------ argparse

pub struct ArgSpec {
    pub flag: &'static str,
    pub required: bool,
    pub default: Option<&'static str>,
    pub help: Option<&'static str>,
}

/// A finished CLI run: exit code (stdout/stderr already printed).
pub type Exit = u8;

fn metavar(flag: &str) -> String {
    flag.trim_start_matches('-').replace('-', "_").to_uppercase()
}

/// argparse's formatter width: `shutil.get_terminal_size().columns - 2`
/// (`COLUMNS`, else the 80-column fallback Python uses for redirected output).
fn py_width() -> usize {
    let cols = std::env::var("COLUMNS").ok().and_then(|c| c.trim().parse::<usize>().ok()).filter(|c| *c > 0).unwrap_or(80);
    cols.saturating_sub(2)
}

fn is_letter(c: char) -> bool {
    (c.is_alphanumeric() || c == '_') && !c.is_numeric()
}

/// `textwrap.TextWrapper._split`: words, single spaces, and hyphenated word
/// parts (break_on_hyphens) of whitespace-collapsed text.
fn wrap_chunks(text: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    for (i, word) in text.split(' ').enumerate() {
        if i > 0 {
            chunks.push(" ".to_string());
        }
        let c: Vec<char> = word.chars().collect();
        let mut start = 0;
        for k in 0..c.len() {
            if c[k] != '-' || k + 2 >= c.len() + 1 {
                continue;
            }
            let before2 = k >= 2 && is_letter(c[k - 2]) && is_letter(c[k - 1]);
            let before_lhl = k >= 3 && is_letter(c[k - 3]) && c[k - 2] == '-' && is_letter(c[k - 1]);
            let after = c.get(k + 1).is_some_and(|x| is_letter(*x))
                && (c.get(k + 2).is_some_and(|x| is_letter(*x))
                    || (c.get(k + 2) == Some(&'-') && c.get(k + 3).is_some_and(|x| is_letter(*x))));
            if (before2 || before_lhl) && after && k + 1 > start {
                chunks.push(c[start..=k].iter().collect());
                start = k + 1;
            }
        }
        if start < c.len() {
            chunks.push(c[start..].iter().collect());
        }
    }
    chunks.retain(|c| !c.is_empty());
    chunks
}

/// `textwrap.wrap(text, width)` with argparse's whitespace collapsing.
fn py_wrap(text: &str, width: usize) -> Vec<String> {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chunks: Vec<String> = wrap_chunks(&collapsed);
    chunks.reverse();
    let mut lines = Vec::new();
    while !chunks.is_empty() {
        let mut cur: Vec<String> = Vec::new();
        let mut cur_len = 0;
        if chunks.last().is_some_and(|c| c.trim().is_empty()) && !lines.is_empty() {
            chunks.pop();
        }
        while let Some(c) = chunks.last() {
            let l = c.chars().count();
            if cur_len + l <= width {
                cur_len += l;
                cur.push(chunks.pop().unwrap_or_default());
            } else {
                break;
            }
        }
        if let Some(c) = chunks.last().cloned() {
            let l = c.chars().count();
            if l > width {
                let space_left = width.saturating_sub(cur_len).max(1);
                let chars: Vec<char> = c.chars().collect();
                let mut end = space_left;
                if let Some(h) = chars[..space_left.min(chars.len())].iter().rposition(|x| *x == '-') {
                    if h > 0 && chars[..h].iter().any(|x| *x != '-') {
                        end = h + 1;
                    }
                }
                cur.push(chars[..end].iter().collect());
                let rest: String = chars[end..].iter().collect();
                chunks.pop();
                chunks.push(rest);
            }
        }
        if cur.last().is_some_and(|c| c.trim().is_empty()) {
            cur.pop();
        }
        if !cur.is_empty() {
            lines.push(cur.concat());
        }
    }
    lines
}

fn usage_parts(specs: &[ArgSpec]) -> Vec<String> {
    let mut parts = vec!["[-h]".to_string()];
    for a in specs {
        let item = format!("{} {}", a.flag, metavar(a.flag));
        parts.push(if a.required { item } else { format!("[{item}]") });
    }
    parts
}

/// `ArgumentParser.format_usage()` without its trailing newline.
fn usage(prog: &str, specs: &[ArgSpec]) -> String {
    let prefix = "usage: ";
    let text_width = py_width();
    let parts = usage_parts(specs);
    let full = format!("{prog} {}", parts.join(" "));
    if prefix.len() + full.chars().count() <= text_width {
        return format!("{prefix}{full}");
    }
    let get_lines = |parts: &[String], indent: &str, with_prefix: bool| -> Vec<String> {
        let mut lines = Vec::new();
        let mut line: Vec<&str> = Vec::new();
        let indent_len = indent.len();
        let mut line_len = if with_prefix { prefix.len() - 1 } else { indent_len - 1 };
        for part in parts {
            if line_len + 1 + part.chars().count() > text_width && !line.is_empty() {
                lines.push(format!("{indent}{}", line.join(" ")));
                line.clear();
                line_len = indent_len - 1;
            }
            line.push(part);
            line_len += part.chars().count() + 1;
        }
        if !line.is_empty() {
            lines.push(format!("{indent}{}", line.join(" ")));
        }
        if with_prefix {
            if let Some(first) = lines.first_mut() {
                *first = first[indent.len()..].to_string();
            }
        }
        lines
    };
    let lines = if prefix.len() + prog.len() <= text_width * 3 / 4 {
        let indent = " ".repeat(prefix.len() + prog.len() + 1);
        let mut all = vec![prog.to_string()];
        all.extend(parts);
        get_lines(&all, &indent, true)
    } else {
        let indent = " ".repeat(prefix.len());
        let mut lines = vec![prog.to_string()];
        lines.extend(get_lines(&parts, &indent, false));
        lines
    };
    format!("{prefix}{}", lines.join("\n"))
}

/// `ArgumentParser.format_help()` without its trailing newline.
fn help_text(prog: &str, description: &str, specs: &[ArgSpec]) -> String {
    let width = py_width();
    let mut out = format!("{}\n\n", usage(prog, specs));
    let desc = py_wrap(description, width);
    if !desc.is_empty() {
        out.push_str(&desc.join("\n"));
        out.push_str("\n\n");
    }
    out.push_str("options:\n");
    let mut items: Vec<(String, Option<&str>)> = vec![("-h, --help".into(), Some("show this help message and exit"))];
    for s in specs {
        items.push((format!("{} {}", s.flag, metavar(s.flag)), s.help));
    }
    let indent = 2;
    let max_len = items.iter().map(|(i, _)| i.chars().count() + indent).max().unwrap_or(0);
    let max_help_position = 24usize.min(width.saturating_sub(20).max(4));
    let help_position = (max_len + 2).min(max_help_position);
    let help_width = width.saturating_sub(help_position).max(11);
    let action_width = help_position - indent - 2;
    for (inv, help) in items {
        let help = help.filter(|h| !h.trim().is_empty());
        let Some(help) = help else {
            out.push_str(&format!("{:indent$}{inv}\n", ""));
            continue;
        };
        let lines = py_wrap(help, help_width);
        if inv.chars().count() <= action_width {
            out.push_str(&format!("{:indent$}{inv:<action_width$}  {}\n", "", lines[0]));
        } else {
            out.push_str(&format!("{:indent$}{inv}\n{:help_position$}{}\n", "", "", lines[0]));
        }
        for l in &lines[1..] {
            out.push_str(&format!("{:help_position$}{l}\n", ""));
        }
    }
    out.trim_end_matches('\n').to_string()
}

fn arg_error(prog: &str, specs: &[ArgSpec], message: &str) -> Exit {
    py_eprintln!("{}", usage(prog, specs));
    py_eprintln!("{prog}: error: {message}");
    2
}
/// `argparse.ArgumentParser.parse_args` for `--flag VALUE` options (with
/// `--flag=VALUE` and unique-prefix abbreviations).
pub fn parse_args(prog: &str, description: &str, specs: &[ArgSpec], args: &[String]) -> Result<HashMap<&'static str, String>, Exit> {
    let mut values: HashMap<&'static str, String> = HashMap::new();
    let mut extras: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-h" || a == "--help" {
            py_println!("{}", help_text(prog, description, specs));
            return Err(0);
        }
        if !a.starts_with("--") || a == "--" {
            extras.push(a.clone());
            i += 1;
            continue;
        }
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (a.as_str(), None),
        };
        let exact = specs.iter().find(|s| s.flag == name);
        let spec = match exact {
            Some(s) => s,
            None => {
                let matches: Vec<&ArgSpec> = specs.iter().filter(|s| s.flag.starts_with(name)).collect();
                match matches.as_slice() {
                    [one] => *one,
                    [] => {
                        extras.push(a.clone());
                        i += 1;
                        continue;
                    }
                    many => {
                        let names: Vec<&str> = many.iter().map(|s| s.flag).collect();
                        return Err(arg_error(prog, specs, &format!("ambiguous option: {name} could match {}", names.join(", "))));
                    }
                }
            }
        };
        let value = match inline {
            Some(v) => v,
            None => match args.get(i + 1) {
                Some(v) if !(v.starts_with('-') && v.len() > 1 && !v[1..].starts_with(|c: char| c.is_ascii_digit())) => {
                    i += 1;
                    v.clone()
                }
                _ => return Err(arg_error(prog, specs, &format!("argument {}: expected one argument", spec.flag))),
            },
        };
        values.insert(spec.flag, value);
        i += 1;
    }
    let missing: Vec<&str> = specs.iter().filter(|s| s.required && !values.contains_key(s.flag)).map(|s| s.flag).collect();
    if !missing.is_empty() {
        return Err(arg_error(prog, specs, &format!("the following arguments are required: {}", missing.join(", "))));
    }
    if !extras.is_empty() {
        return Err(arg_error(prog, specs, &format!("unrecognized arguments: {}", extras.join(" "))));
    }
    for s in specs {
        if let (Some(d), false) = (s.default, values.contains_key(s.flag)) {
            values.insert(s.flag, d.to_string());
        }
    }
    Ok(values)
}

// ------------------------------------------------------------- Python-isms

/// `repr(str)` for the ASCII paths these tools report.
fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// `str(OSError)` as Python formats file errors.
/// `str(pathlib.Path(p))` on Windows: `\` separators, no empty or `.` parts.
fn py_path_str(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let (prefix, rest) = if let Some(r) = s.strip_prefix("\\\\") {
        ("\\\\".to_string(), r.to_string())
    } else if s.len() >= 2 && s.as_bytes()[1] == b':' {
        let root = s[2..].starts_with('\\');
        (format!("{}{}", &s[..2], if root { "\\" } else { "" }), s[2..].to_string())
    } else if let Some(r) = s.strip_prefix('\\') {
        ("\\".to_string(), r.to_string())
    } else {
        (String::new(), s.clone())
    };
    let parts: Vec<&str> = rest.split('\\').filter(|x| !x.is_empty() && *x != ".").collect();
    let out = format!("{prefix}{}", parts.join("\\"));
    if out.is_empty() { ".".into() } else { out }
}

/// `str(OSError)` for a Win32 error (`os.stat` and friends): the system
/// message without its trailing period, as CPython formats it.
fn win_error(code: i32, path: &Path) -> String {
    let msg = std::io::Error::from_raw_os_error(code).to_string();
    let msg = msg.split(" (os error").next().unwrap_or("").trim_end_matches(|c: char| c == '.' || c.is_whitespace()).to_string();
    format!("[WinError {code}] {msg}: {}", py_repr(&py_path_str(path)))
}

/// Python exception class of an OSError message produced here.
fn os_class(e: &str) -> &'static str {
    if e.starts_with("[Errno 2]") || e.starts_with("[WinError 2]") || e.starts_with("[WinError 3]") {
        "FileNotFoundError"
    } else if e.starts_with("[Errno 13]") || e.starts_with("[WinError 5]") {
        "PermissionError"
    } else if e.starts_with("[Errno") || e.starts_with("[WinError") {
        "OSError"
    } else {
        "ValueError"
    }
}

fn os_error(e: &std::io::Error, path: &Path) -> String {
    let p = py_repr(&py_path_str(path));
    match e.kind() {
        std::io::ErrorKind::NotFound => format!("[Errno 2] No such file or directory: {p}"),
        std::io::ErrorKind::PermissionDenied => format!("[Errno 13] Permission denied: {p}"),
        _ => format!("{e}: {p}"),
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| os_error(&e, path))
}

/// Text read with `encoding='utf-8-sig'`.
fn read_utf8_sig(path: &Path) -> Result<String, String> {
    let bytes = read(path)?;
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    String::from_utf8(body.to_vec()).map_err(|_| format!("'utf-8' codec can't decode bytes in {}", py_repr(&path.to_string_lossy())))
}

/// Python `json.dumps(value)` (default separators, `ensure_ascii`).
pub fn py_compact(v: &Json) -> String {
    let mut out = String::new();
    compact(v, &mut out);
    out
}

fn compact(v: &Json, out: &mut String) {
    match v {
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                compact(item, out);
            }
            out.push(']');
        }
        Json::Object(fields) => {
            out.push('{');
            for (i, (k, item)) in fields.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&dj::to_pretty_string(&Json::String(k.clone())));
                out.push_str(": ");
                compact(item, out);
            }
            out.push('}');
        }
        scalar => out.push_str(&dj::to_pretty_string(scalar)),
    }
}

/// `json.dumps(value, indent=2) + "\n"`.
fn py_pretty(v: &Json) -> String {
    format!("{}\n", dj::to_pretty_string(v))
}

/// `Path.write_text(text, encoding='utf-8')`: newline translation on Windows.
fn write_text(path: &Path, text: &str) -> Result<(), String> {
    let data = if cfg!(windows) { text.replace('\n', "\r\n") } else { text.to_string() };
    fs::write(path, data).map_err(|e| os_error(&e, path))
}

fn mkdir_parents(path: &Path) -> Result<(), String> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => fs::create_dir_all(p).map_err(|e| os_error(&e, p)),
        _ => Ok(()),
    }
}

fn parent_join(p: &Path, name: &str) -> PathBuf {
    match p.parent() {
        Some(d) => d.join(name),
        None => PathBuf::from(name),
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn disasm_message(e: &carx_disasm::Error) -> (&'static str, String) {
    use carx_disasm::Error as E;
    match e {
        E::Json(m) => ("JSONDecodeError", m.clone()),
        E::Schema(m) => ("SchemaError", m.clone()),
        E::Anchor(m) => ("SemanticAnchorError", m.clone()),
        E::Discovery(m) => ("DiscoveryError", m.clone()),
        E::Map(m) => ("ValueError", m.clone()),
        E::Io(m) => ("OSError", m.clone()),
    }
}

fn digest(bytes: &[u8]) -> String {
    carx_disasm::sha256::sha256_hex(bytes)
}

// ------------------------------------------------------ infer_native_decoder

fn api_map_for<'a>(path: &Path, text: &'a str) -> carx_il2cpp::native::ApiMap<'a> {
    let is_json = path.extension().map(|e| e.to_string_lossy().eq_ignore_ascii_case("json")).unwrap_or(false);
    if is_json { carx_il2cpp::native::ApiMap::Json(text) } else { carx_il2cpp::native::ApiMap::Ini(text) }
}

fn section_json(s: &carx_il2cpp::native::SectionInfo) -> Vec<(String, Json)> {
    let f = |k: &str, v: Json| (k.to_string(), v);
    vec![
        f("size_field", dj::int(s.size_field)),
        f("offset_field", dj::int(s.offset_field)),
        f("offset_adjustment", dj::int(s.offset_adjustment)),
        f("xor_index_coefficient", dj::int(s.xor_index_coefficient)),
        f("xor_size_coefficient", dj::int(s.xor_size_coefficient)),
        f("xor_constant", dj::int(s.xor_constant)),
        f("allocation_rva", dj::hex(s.allocation_rva)),
        f("copy_rva", dj::hex(s.copy_rva)),
        f("copy_function_rva", dj::hex(s.copy_function_rva)),
        f("xor_rva", dj::hex(s.xor_rva)),
        f("runtime_pointer_globals", Json::Array(s.runtime_pointer_globals.iter().map(|g| dj::hex(*g)).collect())),
    ]
}

/// `infer_decoder(...)` result dict, with `sections` either the inferred
/// sections or (when `eager` is given) the decoded sections without `data`.
fn inference_json(inf: &carx_il2cpp::native::Inference, eager: Option<&[carx_il2cpp::native::EagerSection]>) -> Json {
    let h = &inf.header;
    let header = dj::obj(vec![
        ("length", dj::num(h.length)),
        ("key", dj::num(h.key as u64)),
        ("index_reg", dj::s(&h.index_reg)),
        ("header_reg", dj::s(&h.header_reg)),
        ("allocation_index", dj::num(h.allocation_index as u64)),
        ("allocator", dj::num(h.allocator)),
        ("loop_index", dj::num(h.loop_index as u64)),
        ("loop_rva", dj::hex(h.loop_rva)),
    ]);
    let sections: Vec<Json> = match eager {
        Some(list) => list
            .iter()
            .map(|e| {
                let mut fields = section_json(&e.section);
                fields.push(("file_offset".into(), dj::num(e.file_offset)));
                fields.push(("byte_size".into(), dj::num(e.byte_size)));
                fields.push(("decoded_sha256".into(), dj::s(&e.decoded_sha256)));
                Json::Object(fields)
            })
            .collect(),
        None => inf.sections.iter().map(|s| Json::Object(section_json(s))).collect(),
    };
    dj::obj(vec![
        ("function_rva", dj::hex(inf.function_rva)),
        ("call_path", Json::Array(inf.call_path.iter().map(|r| dj::hex(*r)).collect())),
        ("header", header),
        ("sections", Json::Array(sections)),
        ("format", dj::num(carx_il2cpp::native::FORMAT as u64)),
        ("method", dj::s(carx_il2cpp::native::METHOD)),
        ("game_assembly_sha256", dj::s(&inf.game_assembly_sha256)),
        ("native_functions_examined", dj::num(inf.native_functions_examined as u64)),
    ])
}

fn infer(game: &Path, api_map: &Path) -> Result<carx_il2cpp::native::Inference, String> {
    let game_bytes = read(game)?;
    // Python opens the PE (pefile) before it reads the API map.
    carx_il2cpp::native::NativeImage::new(&game_bytes).map_err(|e| e.to_string())?;
    let text = read_utf8_sig(api_map)?;
    carx_il2cpp::native::infer_decoder(&game_bytes, api_map_for(api_map, &text)).map_err(|e| e.to_string())
}

pub fn infer_native_decoder_main(args: &[String]) -> Exit {
    let prog = "infer_native_decoder.py";
    let specs = [
        ArgSpec { flag: "--game", required: true, default: None, help: None },
        ArgSpec { flag: "--api-map", required: false, default: Some("doorstop_api.ini"), help: None },
        ArgSpec { flag: "--output", required: false, default: None, help: Some("Optional inference JSON output") },
        ArgSpec { flag: "--metadata", required: false, default: None, help: Some("Optional metadata to validate and decode") },
        ArgSpec { flag: "--decoded-dir", required: false, default: None, help: Some("Optional directory for decoded header and eager sections") },
    ];
    let desc = "Infer metadata decoder parameters from native IL2CPP initialization code. Inputs are a GameAssembly PE, its verified binary-derived API map and metadata. No game version, native RVA, metadata field offset, or XOR key is embedded. Instruction shapes are checked and ambiguous cases are rejected.";
    let a = match parse_args(prog, desc, &specs, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    if a.contains_key("--decoded-dir") && !a.contains_key("--metadata") {
        return arg_error(prog, &specs, "--decoded-dir requires --metadata");
    }
    let run = || -> Result<(), String> {
        let game = PathBuf::from(&a["--game"]);
        let inference = infer(&game, Path::new(&a["--api-map"]))?;
        let mut result = inference_json(&inference, None);
        if let Some(metadata) = a.get("--metadata") {
            let raw = read(Path::new(metadata))?;
            let sections = carx_il2cpp::native::decode_eager_sections(&raw, &inference).map_err(|e| e.to_string())?;
            result = inference_json(&inference, Some(&sections));
            if let Some(dir) = a.get("--decoded-dir") {
                let dir = PathBuf::from(dir);
                fs::create_dir_all(&dir).map_err(|e| os_error(&e, &dir))?;
                let header = carx_il2cpp::native::decode_header(&raw, &inference).map_err(|e| e.to_string())?;
                fs::write(dir.join("decoded-header.bin"), header).map_err(|e| os_error(&e, &dir))?;
                for (index, section) in sections.iter().enumerate() {
                    let p = dir.join(format!("section-{index:02}.bin"));
                    fs::write(&p, &section.data).map_err(|e| os_error(&e, &p))?;
                }
            }
        }
        if let Some(output) = a.get("--output") {
            let output = PathBuf::from(output);
            mkdir_parents(&output)?;
            write_text(&output, &py_pretty(&result))?;
        }
        let count = result.get("sections").and_then(Json::as_array).map(|s| s.len()).unwrap_or(0);
        py_println!(
            "Inferred header length0x{:x}, XOR key0x{:x}, {count} eager sections; examined {} native functions",
            inference.header.length, inference.header.key, inference.native_functions_examined
        );
        if let Some(output) = a.get("--output") {
            py_println!("{}", path_str(&py_resolve(Path::new(output))));
        }
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            py_eprintln!("{}: {e}", os_class(&e));
            1
        }
    }
}

// --------------------------------------------------------- normalize_metadata

fn validation_json(v: &carx_il2cpp::Validation) -> Json {
    dj::obj(vec![
        ("type_definitions", dj::num(v.type_definitions)),
        ("methods", dj::num(v.methods)),
        ("fields", dj::num(v.fields)),
        ("images", dj::num(v.images)),
        ("assemblies", dj::num(v.assemblies)),
        ("string_literals", dj::num(v.string_literals)),
        ("checks", Json::Array(carx_il2cpp::VALIDATION_CHECKS.iter().map(|c| dj::s(c)).collect())),
    ])
}

fn evidence_json(e: &carx_il2cpp::Evidence) -> Vec<(String, Json)> {
    let f = |k: &str, v: Json| (k.to_string(), v);
    let keys = e.section_xor.keys.iter().map(|(i, k)| (carx_il2cpp::NAMES[*i].to_string(), dj::num(*k as u64))).collect();
    vec![
        f("schema_version", dj::num(1)),
        f("metadata_version", dj::num(e.metadata_version as u64)),
        f("header_length", dj::num(e.header_length)),
        f("header_xor_key", dj::num(e.header_xor_key as u64)),
        f("header_xor_direction", dj::int(e.header_xor_direction)),
        f(
            "triple_order",
            dj::obj(vec![
                ("offset", dj::num(e.triple_order[0] as u64)),
                ("size", dj::num(e.triple_order[1] as u64)),
                ("count", dj::num(e.triple_order[2] as u64)),
            ]),
        ),
        f(
            "index_widths",
            dj::obj(vec![
                ("type", dj::num(e.widths.ty)),
                ("type_definition", dj::num(e.widths.type_definition)),
                ("generic_container", dj::num(e.widths.generic_container)),
                ("parameter", dj::num(e.widths.parameter)),
            ]),
        ),
        f(
            "section_xor",
            dj::obj(vec![("component", dj::s(e.section_xor.component)), ("addend", dj::num(e.section_xor.addend as u64)), ("keys", Json::Object(keys))]),
        ),
        f("validation", validation_json(&e.validation)),
        f(
            "sections",
            Json::Array(
                e.sections
                    .iter()
                    .map(|s| {
                        dj::obj(vec![
                            ("name", dj::s(s.name)),
                            ("source_start", dj::num(s.source_start)),
                            ("source_claimed_offset", dj::num(s.source_claimed_offset)),
                            ("source_offset_delta", dj::int(s.source_offset_delta)),
                            ("source_header_slot", dj::num(s.source_header_slot as u64)),
                            ("size", dj::num(s.size)),
                            ("count", dj::num(s.count)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]
}

/// `atomic_write` of normalize_metadata.py: temp file beside the target, then replace.
fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    mkdir_parents(path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temp = parent_join(path, &format!("{name}.{}.tmp", &crate::util::guid_n()[..8]));
    let result = fs::write(&temp, data).and_then(|_| fs::rename(&temp, path)).map_err(|e| os_error(&e, path));
    if temp.exists() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub fn normalize_metadata_main(args: &[String]) -> Exit {
    let prog = "normalize_metadata.py";
    let specs = [
        ArgSpec { flag: "--game", required: true, default: None, help: Some("GameAssembly.dll; read only") },
        ArgSpec { flag: "--metadata", required: true, default: None, help: Some("Original metadata; read only") },
        ArgSpec { flag: "--api-map", required: false, default: None, help: Some("Verified Doorstop API map; defaults to doorstop_api.ini beside GameAssembly.dll") },
        ArgSpec { flag: "--output", required: true, default: None, help: Some("Separate normalized metadata output") },
    ];
    let desc = "Normalize MFuscator IL2CPP metadata using file structure, not game addresses. The recognizer infers the rotating header key, header length, shuffled triple order, section boundaries, variable-width indices, and section XOR family. Its output is an ordinary IL2CPP metadata file for Cpp2IL/Il2CppInterop. Only metadata schema versions 38 and 39 are currently supported.";
    let a = match parse_args(prog, desc, &specs, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let game = PathBuf::from(&a["--game"]);
    let metadata = PathBuf::from(&a["--metadata"]);
    let output = PathBuf::from(&a["--output"]);
    let api_map = a.get("--api-map").map(PathBuf::from).unwrap_or_else(|| parent_join(&game, "doorstop_api.ini"));
    match normalize_run(&game, &metadata, &api_map, &output) {
        Ok(()) => 0,
        Err(e) => {
            py_eprintln!("Metadata normalization failed: {e}");
            1
        }
    }
}

fn normalize_run(game: &Path, metadata: &Path, api_map: &Path, output: &Path) -> Result<(), String> {
    let player = parent_join(game, "UnityPlayer.dll");
    let out_resolved = py_resolve(output);
    if [game, metadata, api_map, player.as_path()].iter().any(|p| same_path(&out_resolved, &py_resolve(p))) {
        return Err("Output must be separate from game and original metadata".into());
    }
    if !player.is_file() {
        let name = game.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        return Err(format!("UnityPlayer.dll is required beside {name} to identify the metadata schema"));
    }
    let (unity, version) = carx_il2cpp::unity::metadata_schema_for_player(&read(&player)?).map_err(|e| e.to_string())?;
    let original = read(metadata)?;
    let is_standard = original.len() >= 8 && u32::from_le_bytes([original[0], original[1], original[2], original[3]]) == carx_il2cpp::MAGIC;
    let (normalized, mut evidence): (Vec<u8>, Vec<(String, Json)>) = if is_standard {
        let validation = carx_il2cpp::validate_standard(&original, version).map_err(|e| e.to_string())?;
        let ev = vec![
            ("schema_version".to_string(), dj::num(1)),
            ("metadata_version".to_string(), dj::num(version as u64)),
            ("method".to_string(), dj::s("already-standard-validated")),
            ("validation".to_string(), validation_json(&validation)),
        ];
        (original.clone(), ev)
    } else {
        let native = infer(game, api_map)?;
        let sections = carx_il2cpp::native::decode_eager_sections(&original, &native).map_err(|e| e.to_string())?;
        let decoder = carx_il2cpp::NativeDecoder {
            header: carx_il2cpp::NativeHeader { length: native.header.length, key: native.header.key },
            sections: sections
                .iter()
                .map(|s| carx_il2cpp::NativeSection {
                    file_offset: s.file_offset,
                    byte_size: s.byte_size,
                    offset_field: usize::try_from(s.section.offset_field).unwrap_or(usize::MAX),
                    size_field: usize::try_from(s.section.size_field).unwrap_or(usize::MAX),
                    decoded_sha256: s.decoded_sha256.clone(),
                })
                .collect(),
        };
        let n = carx_il2cpp::normalize(&original, version, Some(&decoder)).map_err(|e| e.to_string())?;
        let mut ev = evidence_json(&n.evidence);
        ev.push(("native_validation".into(), inference_json(&native, Some(&sections))));
        (n.bytes, ev)
    };
    let game_sha = digest(&read(game)?);
    evidence.extend([
        ("unity_version".to_string(), dj::s(&unity)),
        ("input_sha256".to_string(), dj::s(&digest(&original))),
        ("output_sha256".to_string(), dj::s(&digest(&normalized))),
        ("game_sha256".to_string(), dj::s(&game_sha)),
        ("input_size".to_string(), dj::num(original.len() as u64)),
        ("output_size".to_string(), dj::num(normalized.len() as u64)),
    ]);
    let validation = evidence.iter().find(|(k, _)| k == "validation").map(|(_, v)| v.clone()).unwrap_or(Json::Null);
    let evidence = Json::Object(evidence);
    atomic_write_bytes(output, &normalized)?;
    let mut evidence_path = output.as_os_str().to_owned();
    evidence_path.push(".evidence.json");
    atomic_write_bytes(Path::new(&evidence_path), py_pretty(&evidence).as_bytes())?;
    let summary = dj::obj(vec![
        ("output", dj::s(&path_str(&py_resolve(output)))),
        ("metadata_version", dj::num(version as u64)),
        ("sha256", dj::s(&digest(&normalized))),
        ("validation", validation),
    ]);
    py_println!("{}", py_compact(&summary));
    Ok(())
}

// ------------------------------------------------------ discover_api_bindings

/// Reads and discovers. `pefile_open`: the caller is discover_api_bindings.py,
/// where pefile's `os.stat` reports a missing file as a Win32 error.
fn discover_files(unity: &Path, game: &Path, pefile_open: bool) -> Result<(carx_disasm::Discovery, Vec<u8>, Vec<u8>), String> {
    let load = |p: &Path| -> Result<Vec<u8>, String> {
        match fs::read(p) {
            Ok(b) => Ok(b),
            Err(e) => {
                let m = match e.raw_os_error() {
                    Some(code) if pefile_open => win_error(code, p),
                    _ => os_error(&e, p),
                };
                Err(format!("{}: {m}", os_class(&m)))
            }
        }
    };
    let unity_bytes = load(unity)?;
    let game_bytes = load(game)?;
    let digests = carx_disasm::ImageDigests { unity_sha256: digest(&unity_bytes), game_sha256: digest(&game_bytes) };
    let unity_src = carx_disasm::pe_source::PeSource::new(&unity_bytes).map_err(|e| format!("PEFormatError: {e}"))?;
    let game_src = carx_disasm::pe_source::PeSource::new(&game_bytes).map_err(|e| format!("PEFormatError: {e}"))?;
    let d = carx_disasm::discover(&unity_src, &game_src, digests).map_err(|e| {
        let (class, msg) = disasm_message(&e);
        format!("{class}: {msg}")
    })?;
    Ok((d, unity_bytes, game_bytes))
}

/// `discover_bindings(...)` result: the discovery with the resolved input paths after `method`.
fn discovery_json(d: &carx_disasm::Discovery, unity: &Path, game: &Path) -> Json {
    let mut fields = match d.to_json() {
        Json::Object(f) => f,
        other => vec![("discovery".into(), other)],
    };
    let at = fields.iter().position(|(k, _)| k == "method").map_or(0, |i| i + 1);
    fields.insert(at, ("unity_player".into(), dj::s(&path_str(&py_resolve(unity)))));
    fields.insert(at + 1, ("game_assembly".into(), dj::s(&path_str(&py_resolve(game)))));
    let mut out = Json::Object(fields);
    py_call_target_ints(&mut out);
    out
}

pub fn discover_api_bindings_main(args: &[String]) -> Exit {
    let prog = "discover_api_bindings.py";
    let specs = [
        ArgSpec { flag: "--unity", required: true, default: None, help: None },
        ArgSpec { flag: "--game", required: true, default: None, help: None },
        ArgSpec { flag: "--output", required: false, default: None, help: None },
    ];
    let desc = "Find Unity's native API binding calls without symbols or a reference build. This module establishes which GameAssembly export is assigned to each loader slot and preserves the loader's declaration order. It deliberately does not assign canonical IL2CPP names: a separate schema/semantic validator must do that before a runtime alias map is emitted.";
    let a = match parse_args(prog, desc, &specs, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = || -> Result<(), String> {
        let (unity, game) = (PathBuf::from(&a["--unity"]), PathBuf::from(&a["--game"]));
        let (d, _, _) = discover_files(&unity, &game, true)?;
        let result = discovery_json(&d, &unity, &game);
        if let Some(output) = a.get("--output") {
            let output = PathBuf::from(output);
            mkdir_parents(&output)?;
            write_text(&output, &py_pretty(&result))?;
        }
        let pick = |k: &str| result.get(k).cloned().unwrap_or(Json::Null);
        let summary = dj::obj(vec![
            ("binding_count", pick("binding_count")),
            ("loader", pick("loader")),
            ("resolver_import_witness", pick("resolver_import_witness")),
            ("pdb_used", Json::Bool(false)),
        ]);
        py_println!("{}", py_compact(&summary));
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            py_eprintln!("{e}");
            1
        }
    }
}

// ------------------------------------------------------------ prepare_api_map

pub fn prepare_api_map_main(args: &[String]) -> Exit {
    let prog = "prepare_api_map.py";
    let cwd = std::env::current_dir().unwrap_or_default();
    let d = |rel: &str| cwd.join(rel).to_string_lossy().into_owned();
    let defaults = [d("UnityPlayer.dll"), d("GameAssembly.dll"), d("doorstop_api.ini"), d("BepInEx/cache/compatibility/api-map.json")];
    let specs = [
        ArgSpec { flag: "--unity", required: false, default: None, help: None },
        ArgSpec { flag: "--game", required: false, default: None, help: None },
        ArgSpec { flag: "--output", required: false, default: None, help: None },
        ArgSpec { flag: "--json", required: false, default: None, help: None },
    ];
    let desc = "Build a validated IL2CPP alias map directly from paired native binaries. No symbol files, reference builds, downloaded schemas, or saved mappings are consulted. The native binder is discovered from PE unwind/import/export data; canonical SDK declarations and native semantic checks establish API identity.";
    let mut a = match parse_args(prog, desc, &specs, args) {
        Ok(a) => a,
        Err(code) => return code,
    };
    for (spec, default) in specs.iter().zip(defaults) {
        a.entry(spec.flag).or_insert(default);
    }
    let (unity, game) = (PathBuf::from(&a["--unity"]), PathBuf::from(&a["--game"]));
    let (output, json_path) = (PathBuf::from(&a["--output"]), PathBuf::from(&a["--json"]));
    let run = || -> Result<(), String> {
        let protected = [py_resolve(&unity), py_resolve(&game)];
        let (out_r, json_r) = (py_resolve(&output), py_resolve(&json_path));
        if protected.iter().any(|p| same_path(p, &out_r) || same_path(p, &json_r)) || same_path(&out_r, &json_r) {
            return Err("Map outputs must be separate from the game binaries and each other".into());
        }
        let msg = |e: carx_disasm::Error| disasm_message(&e).1;
        let (discovery, _, _) = discover_files(&unity, &game, false).map_err(|e| e.split_once(": ").map(|(_, m)| m.to_string()).unwrap_or(e))?;
        let unity_now = read(&unity)?;
        let game_now = read(&game)?;
        carx_disasm::canonical::check_image_bytes(&discovery, &unity_now, &game_now).map_err(msg)?;
        let schema = carx_disasm::load_schema(SCHEMA_JSON).map_err(msg)?;
        let game_src = carx_disasm::pe_source::PeSource::new(&game_now).map_err(|e| e.to_string())?;
        let after = carx_disasm::ImageDigests { unity_sha256: digest(&unity_now), game_sha256: digest(&game_now) };
        let paths = (path_str(&py_resolve(&unity)), path_str(&py_resolve(&game)));
        let prepared = carx_disasm::prepare(&game_src, &discovery, &schema, (&paths.0, &paths.1), &after).map_err(msg)?;
        let mut published = prepared.json.clone();
        py_call_target_ints(&mut published);
        carx_disasm::publish::atomic_write(&json_path, py_pretty(&published).as_bytes()).map_err(msg)?;
        carx_disasm::publish::atomic_write(&output, prepared.ini.as_bytes()).map_err(msg)?;
        py_println!("Verified {} API bindings directly from native binaries; no symbol files used.", prepared.map.mapping.len());
        py_println!("{}", path_str(&py_resolve(&output)));
        py_println!("{}", path_str(&py_resolve(&json_path)));
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            py_eprintln!("API map preparation failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xtask-py-{tag}-{}", crate::util::guid_n()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn argparse_required_and_abbreviations() {
        let specs = [ArgSpec { flag: "--game", required: true, default: None, help: None }, ArgSpec { flag: "--api-map", required: false, default: Some("x"), help: None }];
        let a = parse_args("p", "d", &specs, &strings(&["--ga", "g.dll"])).unwrap();
        assert_eq!(a["--game"], "g.dll");
        assert_eq!(a["--api-map"], "x");
        assert_eq!(parse_args("p", "d", &specs, &[]).unwrap_err(), 2);
        assert_eq!(parse_args("p", "d", &specs, &strings(&["--game"])).unwrap_err(), 2);
        assert_eq!(parse_args("p", "d", &specs, &strings(&["--game=a", "extra"])).unwrap_err(), 2);
    }

    #[test]
    fn compact_json_matches_python_separators() {
        let v = dj::obj(vec![("a", dj::num(1)), ("b", Json::Array(vec![dj::s("x\\y"), Json::Bool(false)]))]);
        assert_eq!(py_compact(&v), r#"{"a": 1, "b": ["x\\y", false]}"#);
    }

    #[test]
    fn python_repr_of_windows_paths() {
        assert_eq!(py_repr(r"C:\a\b.ini"), r"'C:\\a\\b.ini'");
    }

    #[test]
    fn normalize_refuses_output_equal_to_any_input() {
        let dir = scratch("same");
        let game = dir.join("GameAssembly.dll");
        fs::write(&game, b"MZ").unwrap();
        for out in [game.clone(), dir.join("UnityPlayer.dll"), dir.join("doorstop_api.ini"), dir.join("global-metadata.dat")] {
            let err = normalize_run(&game, &dir.join("global-metadata.dat"), &dir.join("doorstop_api.ini"), &out).unwrap_err();
            assert_eq!(err, "Output must be separate from game and original metadata");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_requires_unity_player() {
        let dir = scratch("player");
        let game = dir.join("GameAssembly.dll");
        fs::write(&game, b"MZ").unwrap();
        let err = normalize_run(&game, &dir.join("m.dat"), &dir.join("doorstop_api.ini"), &dir.join("out.dat")).unwrap_err();
        assert_eq!(err, "UnityPlayer.dll is required beside GameAssembly.dll to identify the metadata schema");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_reports_missing_api_map_like_python() {
        let dir = scratch("api");
        let game = dir.join("GameAssembly.dll");
        fs::write(&game, b"MZ").unwrap();
        // UTF-16 product version 6000.3.2f1 selects schema 39.
        let player: Vec<u8> = "6000.3.2f1".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        fs::write(dir.join("UnityPlayer.dll"), player).unwrap();
        fs::write(dir.join("m.dat"), [0x11u8; 64]).unwrap();
        let api = dir.join("doorstop_api.ini");
        let err = normalize_run(&game, &dir.join("m.dat"), &api, &dir.join("out.dat")).unwrap_err();
        assert!(!err.is_empty());
        let missing = normalize_run(&dir.join("absent.dll"), &dir.join("m.dat"), &api, &dir.join("out.dat"));
        assert!(missing.unwrap_err().starts_with("[Errno 2] No such file or directory: "));
        assert!(!dir.join("out.dat").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_codes_for_cli_errors() {
        assert_eq!(normalize_metadata_main(&strings(&["--game", "x"])), 2);
        assert_eq!(infer_native_decoder_main(&strings(&["--game", "x", "--decoded-dir", "d"])), 2);
        assert_eq!(discover_api_bindings_main(&strings(&["--unity", "u"])), 2);
    }

    #[test]
    fn schema_is_embedded_and_valid() {
        let s = carx_disasm::load_schema(SCHEMA_JSON).unwrap();
        assert_eq!(s.functions.len(), 241);
    }
    /// Outputs captured from the original scripts (Python 3.14, 80 columns).
    #[test]
    fn argparse_usage_and_help_match_python() {
        let specs = [
            ArgSpec { flag: "--game", required: true, default: None, help: Some("GameAssembly.dll; read only") },
            ArgSpec { flag: "--metadata", required: true, default: None, help: Some("Original metadata; read only") },
            ArgSpec { flag: "--api-map", required: false, default: None, help: Some("Verified Doorstop API map; defaults to doorstop_api.ini beside GameAssembly.dll") },
            ArgSpec { flag: "--output", required: true, default: None, help: Some("Separate normalized metadata output") },
        ];
        if std::env::var_os("COLUMNS").is_some() {
            return;
        }
        assert_eq!(
            usage("normalize_metadata.py", &specs),
            "usage: normalize_metadata.py [-h] --game GAME --metadata METADATA\n                             [--api-map API_MAP] --output OUTPUT"
        );
        let help = help_text("normalize_metadata.py", "Normalize things.", &specs);
        assert!(help.ends_with(
            "  --api-map API_MAP    Verified Doorstop API map; defaults to doorstop_api.ini\n                       beside GameAssembly.dll\n  --output OUTPUT      Separate normalized metadata output"
        ), "{help}");
        assert_eq!(py_wrap("a binary-derived map", 10), ["a binary-", "derived", "map"]);
    }

    #[test]
    fn python_path_strings_and_call_target_ints() {
        assert_eq!(py_path_str(Path::new("C:/a/./b//c.ini")), r"C:\a\b\c.ini");
        assert_eq!(py_path_str(Path::new("./x")), "x");
        let mut v = dj::obj(vec![("bindings", Json::Array(vec![dj::obj(vec![("call_target", dj::obj(vec![("kind", dj::s("direct")), ("rva", dj::s("0x12c21a0"))])), ("slot_rva", dj::s("0x10"))])]))]);
        py_call_target_ints(&mut v);
        assert_eq!(py_compact(&v), r#"{"bindings": [{"call_target": {"kind": "direct", "rva": 19669408}, "slot_rva": "0x10"}]}"#);
    }
}
