//! Checks a game build without starting it: runs the loader's API discovery and metadata decoding on the files of a
//! folder and writes both results to another one. Nothing in the game's folder is changed.
//!
//! `cargo run --release -p carx-loader --example check_game -- <game folder> [<output folder>]`
//!
//! The folder is the game's own, or one with just `GameAssembly.dll`, `UnityPlayer.dll` and `global-metadata.dat`.
//! Exit code 0: this loader supports the build, 1: it does not, 2: the files cannot be read.

use carx_il2cpp::normalizer;
use carx_loader::apimap::render_map_lines;
use carx_loader::discovery::{image::ImageView, native::discover_native_apis};
use carx_loader::metadata::{Paths, decode, validate_metadata};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Instant;

/// `global-metadata.dat` beside the DLLs, or below the folder that ends in `_Data`.
fn find_metadata(game: &Path) -> Option<PathBuf> {
    let flat = game.join("global-metadata.dat");
    if flat.is_file() {
        return Some(flat);
    }
    std::fs::read_dir(game).ok()?.flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with("_Data")).find_map(|p| {
        let file = p.join("il2cpp_data").join("Metadata").join("global-metadata.dat");
        file.is_file().then_some(file)
    })
}

/// A DLL laid out as Windows loads it (sections at their addresses, nothing relocated), so that the same code runs on it
/// as in the game.
struct FileView {
    base: usize,
    headers: usize,
    image: Vec<u8>,
    exports: HashMap<Vec<u8>, u32>,
}

impl FileView {
    fn new(file: &[u8]) -> Option<Self> {
        let u16_at = |b: &[u8], o: usize| b.get(o..o + 2).map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])));
        let u32_at = |b: &[u8], o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize);
        let nt = u32_at(file, 0x3C)?;
        let optional = nt + 24;
        let headers = u32_at(file, optional + 60)?;
        let mut image = vec![0u8; u32_at(file, optional + 56)?];
        image.get_mut(..headers)?.copy_from_slice(file.get(..headers)?);
        let table = optional + u16_at(file, nt + 20)?;
        for i in 0..u16_at(file, nt + 6)? {
            let s = table + 40 * i;
            let (virtual_size, address, raw_size, raw) =
                (u32_at(file, s + 8)?, u32_at(file, s + 12)?, u32_at(file, s + 16)?, u32_at(file, s + 20)?);
            let size = if virtual_size == 0 { raw_size } else { raw_size.min(virtual_size) };
            image.get_mut(address..address + size)?.copy_from_slice(file.get(raw..raw + size)?);
        }
        let mut exports = HashMap::new();
        let directory = u32_at(&image, optional + 112)?;
        if directory != 0 {
            let (functions, names, ordinals) =
                (u32_at(&image, directory + 28)?, u32_at(&image, directory + 32)?, u32_at(&image, directory + 36)?);
            for i in 0..u32_at(&image, directory + 24)? {
                let name = image.get(u32_at(&image, names + 4 * i)?..)?;
                let name = name[..name.iter().position(|b| *b == 0)?].to_vec();
                exports.insert(name, u32_at(&image, functions + 4 * u16_at(&image, ordinals + 2 * i)?)? as u32);
            }
        }
        let base = u32_at(&image, optional + 24)? | u32_at(&image, optional + 28)? << 32;
        Some(Self { base, headers, image, exports })
    }
}

impl ImageView for FileView {
    fn base(&self) -> usize {
        self.base
    }
    fn header_region(&self) -> Option<usize> {
        Some(self.headers)
    }
    fn bytes(&self, rva: u32, len: usize) -> &[u8] {
        &self.image[rva as usize..rva as usize + len]
    }
    fn proc_address(&self, name: &[u8]) -> usize {
        self.exports.get(name).map_or(0, |rva| self.base + *rva as usize)
    }
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(game) = args.next().map(PathBuf::from) else {
        eprintln!("usage: check_game <game folder> [<output folder>]");
        exit(2);
    };
    let out = args.next().map_or_else(|| std::env::temp_dir().join("carx-check-game"), PathBuf::from);
    let read = |p: &Path| {
        std::fs::read(p).unwrap_or_else(|e| {
            eprintln!("{}: {e}", p.display());
            exit(2)
        })
    };
    let Some(metadata) = find_metadata(&game) else {
        eprintln!("no global-metadata.dat in {}", game.display());
        exit(2);
    };
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("{}: {e}", out.display());
        exit(2);
    }
    let (game_assembly, unity_player) = (game.join("GameAssembly.dll"), game.join("UnityPlayer.dll"));
    let mut good = true;

    let view = |p: &Path| {
        FileView::new(&read(p)).unwrap_or_else(|| {
            eprintln!("{}: not a DLL this tool can read", p.display());
            exit(2)
        })
    };
    let (unity, assembly) = (view(&unity_player), view(&game_assembly));
    let api_map = out.join("doorstop_api.ini");
    let start = Instant::now();
    match discover_native_apis(&unity, &assembly) {
        Ok(map) => {
            println!("API map:  ok, {} bindings in {} ms", map.entries.len(), start.elapsed().as_millis());
            if !map.unconfirmed.is_empty() {
                println!("          not recognized, but confirmed by their neighbours: {}", map.unconfirmed.join(", "));
            }
            let entries: Vec<_> = map.entries.iter().map(|e| (e.canonical.unwrap_or("").as_bytes(), &e.actual[..], e.rva)).collect();
            let text = render_map_lines(map.timestamp, map.image_size, &entries).map(|lines| lines.concat());
            if let Err(e) = std::fs::write(&api_map, text.unwrap_or_default()) {
                eprintln!("{}: {e}", api_map.display());
                exit(2);
            }
        }
        Err(e) => {
            good = false;
            println!("API map:  FAILED: {}", e.unwrap_or_default());
        }
    }

    let start = Instant::now();
    let output = out.join("global-metadata.dat");
    let paths = Paths {
        game_assembly,
        unity_player,
        metadata,
        api_map,
        decoder: PathBuf::new(),
        disassembler: PathBuf::new(),
        output: output.clone(),
        bepinex_root: out.clone(),
        config: out.join("BepInEx.cfg"),
    };
    let result = decode(&paths, "", &output, &mut |line| {
        println!("          {line}");
        Ok(())
    })
    .and_then(|()| validate_metadata(&output));
    match result {
        Ok(()) => println!("Metadata: ok in {} ms, {}", start.elapsed().as_millis(), output.display()),
        Err(e) => {
            good = false;
            println!("Metadata: FAILED: {}", e.message);
        }
    }
    // The way that does without the game's decoding code: a later build may need it.
    let start = Instant::now();
    let raw = read(&paths.metadata);
    if !normalizer::is_standard(&raw) {
        let version = std::fs::read(&output).ok().and_then(|b| b.get(4..8).map(|v| i32::from_le_bytes([v[0], v[1], v[2], v[3]])));
        match version.map(|version| normalizer::normalize_without_native(&raw, version, "not recognized")) {
            Some(Ok((bytes, _))) if std::fs::read(&output).is_ok_and(|b| b == bytes) => {
                println!("Fallback: ok, the same metadata from the data alone in {} ms", start.elapsed().as_millis());
            }
            Some(Ok(_)) => println!("Fallback: gives OTHER metadata"),
            Some(Err(e)) => println!("Fallback: would not work: {}", e.message),
            None => println!("Fallback: not tried"),
        }
    }
    println!("{}", if good { "This loader supports the build." } else { "This loader does NOT support the build." });
    exit(i32::from(!good));
}
