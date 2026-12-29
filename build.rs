// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Verify the pinned release index before using any library, including local overrides.
//! Network access is only for the selected binary. No private Git credentials needed.
use flate2::read::GzDecoder;
use ring::{digest, signature};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const INDEX: &[u8] = include_bytes!("release/manifest.json");
const SIGNATURE: &[u8] = include_bytes!("release/manifest.sig");
const KEY: &str = include_str!("release/ed25519.pub");
const CDN: &str = "https://github.com/R-Open-Source/Route-SDK/releases/download";
const MAX_ARCHIVE: u64 = 48 * 1024 * 1024;
const MAX_LIBRARY: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    abi: u32,
    version: String,
    targets: BTreeMap<String, Binary>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binary {
    size: u64,
    sha256: String,
    gzip_size: u64,
    gzip_sha256: String,
}

fn manifest() -> Result<Index> {
    let key = KEY.trim();
    if !key.is_ascii() || key.len() != 64 {
        return Err("invalid SDK verification key".into());
    }
    let mut public = [0; 32];
    for (i, byte) in public.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16)?;
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, public)
        .verify(INDEX, SIGNATURE)
        .map_err(|_| "Route SDK manifest signature invalid")?;
    let index: Index = serde_json::from_slice(INDEX)?;
    if index.version != VERSION || index.abi != 0x1_0000 {
        return Err("Route SDK version or ABI mismatch".into());
    }
    Ok(index)
}
fn sha256(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn read(reader: impl Read, expected: u64, hash: &str) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(expected as usize);
    reader.take(expected + 1).read_to_end(&mut b)?;
    if b.len() as u64 != expected || sha256(&b) != hash {
        return Err("Route SDK size or SHA-256 mismatch".into());
    }
    Ok(b)
}
fn file(path: &Path, expected: u64, hash: &str) -> Result<Vec<u8>> {
    let attr = fs::symlink_metadata(path)?;
    if !attr.is_file() || attr.len() != expected {
        return Err("unexpected SDK cache entry".into());
    }
    read(File::open(path)?, expected, hash)
}
fn store(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or("invalid output path")?;
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".route-tmp-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    let action = (|| -> Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if action.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    action
}
fn download(name: &str, entry: &Binary) -> Result<Vec<u8>> {
    let client: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(5)
        .user_agent("route-sdk-build")
        .timeout_connect(Some(Duration::from_secs(12)))
        .timeout_global(Some(Duration::from_secs(100)))
        .build()
        .into();
    let url = format!("{CDN}/v{VERSION}/{name}");
    eprintln!("Fetching {url}");
    for attempt in 0..3 {
        if let Ok(mut response) = client
            .get(&url)
            .header("Accept-Encoding", "identity")
            .call()
            && response.status() == 200
        {
            return read(
                response.body_mut().as_reader(),
                entry.gzip_size,
                &entry.gzip_sha256,
            );
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_secs(1 << attempt));
        }
    }
    Err(format!("download failed for {url}. For offline builds set ROUTE_SDK_DIR to the directory containing {name}").into())
}
fn obtain(name: &str, entry: &Binary, out: &Path) -> Result<Vec<u8>> {
    if let Some(local) = env::var_os("ROUTE_SDK_DIR") {
        let path = PathBuf::from(local).join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        return file(&path, entry.gzip_size, &entry.gzip_sha256)
            .map_err(|e| format!("invalid local SDK package {}: {e}", path.display()).into());
    }
    let cache = env::var_os("ROUTE_SDK_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| out.into())
                .join("route-sdk")
        });
    let path = cache.join(VERSION).join(&entry.gzip_sha256).join(name);
    if path.exists() {
        return file(&path, entry.gzip_size, &entry.gzip_sha256).map_err(|e| {
            format!(
                "invalid cached SDK {}: {e}. Remove this file to retry",
                path.display()
            )
            .into()
        });
    }
    if ["CARGO_NET_OFFLINE", "ROUTE_SDK_OFFLINE"]
        .iter()
        .any(|k| matches!(env::var(k).as_deref(), Ok("true" | "1")))
    {
        return Err(format!(
            "missing {name} in offline mode. Set ROUTE_SDK_DIR or run one online build"
        )
        .into());
    }
    let bytes = download(name, entry)?;
    if let Err(e) = store(&path, &bytes) {
        // A concurrent builder may have populated the identical cache path.
        if file(&path, entry.gzip_size, &entry.gzip_sha256).is_err() {
            eprintln!("Route SDK cache not writable: {e}. Using verified build-local copy.");
        }
    }
    Ok(bytes)
}

fn build() -> Result<()> {
    for k in [
        "ROUTE_SDK_CACHE",
        "ROUTE_SDK_DIR",
        "ROUTE_SDK_OFFLINE",
        "CARGO_NET_OFFLINE",
        "CARGO_HOME",
    ] {
        println!("cargo:rerun-if-env-changed={k}");
    }
    for f in [
        "build.rs",
        "release/manifest.sig",
        "release/manifest.json",
        "release/ed25519.pub",
    ] {
        println!("cargo:rerun-if-changed={f}");
    }
    let index = manifest()?;
    let target = env::var("TARGET")?;
    let entry = index.targets.get(&target).ok_or_else(|| {
        format!(
            "no Route SDK v{VERSION} for {target}. Available: {}",
            index.targets.keys().cloned().collect::<Vec<_>>().join(", ")
        )
    })?;
    if !(1..=MAX_LIBRARY).contains(&entry.size) || !(1..=MAX_ARCHIVE).contains(&entry.gzip_size) {
        return Err("invalid Route SDK size".into());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR missing")?);
    let archive = obtain(&format!("route-{target}.gz"), entry, &out)?;
    let library = read(
        GzDecoder::new(archive.as_slice()),
        entry.size,
        &entry.sha256,
    )?;
    if !library.starts_with(b"!<arch>\n") {
        return Err("not a static native library".into());
    }
    let name = if target.ends_with("-msvc") {
        "route.lib"
    } else {
        "libroute.a"
    };
    let destination = out.join(name);
    if file(&destination, entry.size, &entry.sha256).is_err() {
        store(&destination, &library)?;
    }
    println!("cargo:rerun-if-changed={}", destination.display());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=route");
    if target.contains("-windows-") {
        for lib in [
            "ws2_32", "userenv", "bcrypt", "advapi32", "secur32", "crypt32", "ntdll", "kernel32",
        ] {
            println!("cargo:rustc-link-lib={lib}");
        }
    } else if target.contains("-android") {
        for lib in ["log", "dl", "m"] {
            println!("cargo:rustc-link-lib={lib}");
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = build() {
        panic!("Route SDK v{VERSION}: {e}")
    }
}
