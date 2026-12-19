use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let include = protoc_bin_vendored::include_path()?;
    std::env::set_var("PROTOC", protoc);
    tonic_prost_build::configure().compile_protos(
        &["../../proto/authguard/access/v1/access_context.proto"],
        &["../../proto", include.to_str().ok_or("invalid protoc include path")?],
    )?;
    println!("cargo:rerun-if-changed=../../proto/authguard/access/v1/access_context.proto");
    let root = Path::new("../../migration");
    println!("cargo:rerun-if-changed={}", root.display());
    let out = std::env::var_os("OUT_DIR").ok_or("missing Cargo output directory")?;
    for database in ["postgres", "sqlite"] {
        let migrations = migrations(&root.join(database))?;
        fs::write(Path::new(&out).join(format!("{database}_migrations.rs")), migrations)?;
    }
    Ok(())
}

fn migrations(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut versions = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
    versions.sort_by_key(fs::DirEntry::file_name);
    if versions.is_empty() {
        return Err(format!("no migrations in {}", path.display()).into());
    }
    let mut source = String::from("&[\n");
    for directory in versions {
        let name = directory.file_name();
        let name = name.to_str().ok_or("non-UTF-8 migration directory")?;
        if !directory.file_type()?.is_dir()
            || name.len() != 14
            || !name.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(format!(
                "expected a yyyyMMddHHmmss directory: {}",
                directory.path().display()
            )
            .into());
        }
        let version = name
            .as_bytes()
            .rchunks(3)
            .rev()
            .map(std::str::from_utf8)
            .collect::<Result<Vec<_>, _>>()?
            .join("_");
        let files = fs::read_dir(directory.path())?.collect::<Result<Vec<_>, _>>()?;
        let ddl =
            files.iter().find(|file| file.file_name().to_string_lossy().ends_with(".ddl.sql"));
        let ddl = ddl.filter(|_| files.len() == 2).ok_or("migration requires one DDL/DML pair")?;
        let file_name = ddl.file_name();
        let stem = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(".ddl.sql"))
            .filter(|name| !name.is_empty())
            .ok_or("invalid migration script filename")?;
        let schema = fs::read_to_string(ddl.path())?;
        let data = fs::read_to_string(directory.path().join(format!("{stem}.dml.sql")))?;
        writeln!(source, "    ({version}, {schema:?}, {data:?}),")?;
    }
    source.push_str("]\n");
    Ok(source)
}
