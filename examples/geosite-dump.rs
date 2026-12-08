//! 打印 geosite.dat 中某个分类（默认 `gfw`）的域名条目。
//!
//! 用法:
//!   cargo run --example geosite-dump                 # 打印 gfw 分类
//!   cargo run --example geosite-dump -- cn           # 打印 cn 分类
//!   cargo run --example geosite-dump -- -v gfw       # 带上匹配类型前缀
//!   cargo run --example geosite-dump -- -d /path/geosite.dat gfw

use std::io::Write;
use std::process::ExitCode;

#[cfg(feature = "geosite")]
#[path = "../src/geosite.rs"]
mod geosite;

const DEFAULT_DAT: &str = "contrib/etc/xtp-rs/geosite.dat";
const DEFAULT_TAG: &str = "gfw";

fn main() -> ExitCode {
    #[cfg(not(feature = "geosite"))]
    {
        eprintln!("未启用 geosite feature，无法解析 geosite.dat");
        ExitCode::FAILURE
    }
    #[cfg(feature = "geosite")]
    {
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(feature = "geosite")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut dat = DEFAULT_DAT.to_string();
    let mut tag = DEFAULT_TAG.to_string();
    let mut verbose = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            "-d" | "--dat" => dat = args.next().ok_or("--dat 需要一个文件路径")?,
            other if other.starts_with('-') => return Err(format!("未知参数: {other}").into()),
            other => tag = other.to_string(),
        }
    }

    let data = std::fs::read(&dat).map_err(|e| format!("读取 {dat} 失败: {e}"))?;
    let list = <geosite::GeoSiteList as prost::Message>::decode(&data[..])
        .map_err(|e| format!("解析 {dat} 失败: {e}"))?;

    let wanted = tag.trim().to_ascii_lowercase();
    let wanted = wanted
        .strip_prefix("geosite:")
        .unwrap_or(&wanted)
        .to_string();

    let mut found = false;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for entry in &list.entry {
        if entry.country_code.to_ascii_lowercase() != wanted {
            continue;
        }
        found = true;
        for d in &entry.domain {
            if verbose {
                writeln!(out, "{}:{}", type_name(d.r#type), d.value)?;
            } else {
                writeln!(out, "{}", d.value)?;
            }
        }
    }
    out.flush()?;

    if !found {
        return Err(format!("{dat} 中没有分类 {wanted}").into());
    }
    Ok(())
}

/// 用 v2ray 文本格式的类型名，方便直接对照 domain-list-community 的写法。
#[cfg(feature = "geosite")]
fn type_name(t: i32) -> &'static str {
    match geosite::domain::Type::try_from(t) {
        Ok(geosite::domain::Type::Plain) => "keyword",
        Ok(geosite::domain::Type::Regex) => "regexp",
        Ok(geosite::domain::Type::Domain) => "domain",
        Ok(geosite::domain::Type::Full) => "full",
        Err(_) => "unknown",
    }
}

#[cfg(feature = "geosite")]
fn print_usage() {
    println!(
        "用法: cargo run --example geosite-dump -- [-v] [-d PATH] [TAG]\n\
         \n\
         位置参数:\n  TAG              geosite 分类名，默认 {DEFAULT_TAG}\n\
         选项:\n  -d, --dat PATH   geosite.dat 路径，默认 {DEFAULT_DAT}\n  \
         -v, --verbose    输出 \"类型:值\"，类型为 keyword/domain/full/regexp\n  \
         -h, --help       显示本帮助"
    );
}
