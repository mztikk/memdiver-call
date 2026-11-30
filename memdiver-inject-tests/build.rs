//! Builds the injection fixture DLLs and host with the MinGW toolchain that
//! matches the test target, patches the `.wcopy` section characteristics
//! (write-without-read, GAPS-005 fixture) and exports the marker RVAs.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool(bin: &str) -> String {
    let prefix = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "i686-w64-mingw32-",
        _ => "x86_64-w64-mingw32-",
    };
    format!("{prefix}{bin}")
}

fn run(command: &mut Command, what: &str) {
    let status = command.status().unwrap_or_else(|error| {
        panic!("{what}: could not start {command:?}: {error}");
    });
    assert!(status.success(), "{what} failed: {command:?}");
}

/// Rewrites a PE section's characteristics (name match, 8 bytes).
fn set_section_characteristics(path: &Path, section: &str, characteristics: u32) {
    let mut bytes = fs::read(path).expect("read pe");
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().expect("lfanew")) as usize;
    assert_eq!(&bytes[lfanew..lfanew + 4], b"PE\0\0", "not a PE image");
    let coff = lfanew + 4;
    let section_count = u16::from_le_bytes(bytes[coff + 2..coff + 4].try_into().expect("count"));
    let optional_size =
        u16::from_le_bytes(bytes[coff + 16..coff + 18].try_into().expect("optional")) as usize;
    let table = coff + 20 + optional_size;
    for index in 0..section_count as usize {
        let at = table + index * 40;
        let name = &bytes[at..at + 8];
        let name = name.iter().take_while(|byte| **byte != 0).count();
        if bytes[at..at + name] == *section.as_bytes() {
            bytes[at + 36..at + 40].copy_from_slice(&characteristics.to_le_bytes());
            fs::write(path, &bytes).expect("write pe");
            return;
        }
    }
    panic!("section {section} not found in {}", path.display());
}

/// Reads `SizeOfImage` and `ImageBase` from a PE optional header.
fn pe_layout(path: &Path) -> (u32, u64) {
    let bytes = fs::read(path).expect("read pe");
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().expect("lfanew")) as usize;
    let optional = lfanew + 4 + 20;
    let magic = u16::from_le_bytes(bytes[optional..optional + 2].try_into().expect("magic"));
    let size_of_image =
        u32::from_le_bytes(bytes[optional + 56..optional + 60].try_into().expect("soi"));
    let image_base = if magic == 0x20b {
        u64::from_le_bytes(
            bytes[optional + 24..optional + 32]
                .try_into()
                .expect("base"),
        )
    } else {
        u64::from(u32::from_le_bytes(
            bytes[optional + 28..optional + 32]
                .try_into()
                .expect("base"),
        ))
    };
    (size_of_image, image_base)
}

/// Clears a PE data-directory entry (index counted from the first).
fn clear_data_directory(path: &Path, index: usize) {
    let mut bytes = fs::read(path).expect("read pe");
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().expect("lfanew")) as usize;
    let optional = lfanew + 4 + 20;
    let magic = u16::from_le_bytes(bytes[optional..optional + 2].try_into().expect("magic"));
    let dirs = if magic == 0x20b {
        optional + 112
    } else {
        optional + 96
    };
    let at = dirs + index * 8;
    bytes[at..at + 8].copy_from_slice(&0_u64.to_le_bytes());
    fs::write(path, &bytes).expect("write pe");
}

/// The symbol's RVA: `nm` reports the preferred virtual address, so the
/// image base is subtracted (pure RVAs pass through unchanged).
fn symbol_rva(nm: &str, path: &Path, symbol: &str) -> String {
    let output = Command::new(nm).arg(path).output().expect("nm output");
    assert!(output.status.success(), "nm failed for {}", path.display());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(value), Some(_kind), Some(name)) =
            (fields.next(), fields.next(), fields.next())
        {
            // i386 COFF symbols carry a leading underscore.
            if name == symbol || name == format!("_{symbol}") {
                let value = u64::from_str_radix(value, 16).expect("symbol value");
                let (_, image_base) = pe_layout(path);
                let rva = if value >= image_base {
                    value - image_base
                } else {
                    value
                };
                return rva.to_string();
            }
        }
    }
    panic!("symbol {symbol} not found in {}", path.display());
}

fn main() {
    println!("cargo:rerun-if-changed=fixtures");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let gcc = tool("gcc");
    let dlltool = tool("dlltool");
    let nm = tool("nm");

    let host = out.join("fixture_host.exe");
    run(
        Command::new(&gcc)
            .args(["-O1", "-o"])
            .arg(&host)
            .arg("fixtures/fixture_host.c"),
        "fixture_host",
    );

    let dll = out.join("fixture_dll.dll");
    run(
        Command::new(&gcc)
            .args(["-O1", "-shared", "-o"])
            .arg(&dll)
            .arg("fixtures/fixture_dll.c"),
        "fixture_dll",
    );
    // The supported manual-map class has no exception directory (the source
    // rejects exception-directory images; all i386 images qualify).
    clear_data_directory(&dll, 3);

    // Import library for a DLL that will never exist on the target.
    let missing_def = out.join("missing.def");
    fs::write(
        &missing_def,
        "LIBRARY \"definitely_missing_xyz.dll\"\nEXPORTS\n  missing_fn\n",
    )
    .expect("write missing.def");
    let missing_lib = out.join("libmissing.a");
    run(
        Command::new(&dlltool)
            .arg("-d")
            .arg(&missing_def)
            .arg("-l")
            .arg(&missing_lib)
            .arg("-D")
            .arg("definitely_missing_xyz.dll"),
        "missing import lib",
    );
    let bad_import = out.join("fixture_bad_import.dll");
    run(
        Command::new(&gcc)
            .args(["-O1", "-shared", "-o"])
            .arg(&bad_import)
            .arg("fixtures/fixture_bad_import.c")
            .arg(&missing_lib),
        "fixture_bad_import",
    );
    clear_data_directory(&bad_import, 3);

    // Write-without-read section: IMAGE_SCN_CNT_INITIALIZED_DATA |
    // IMAGE_SCN_MEM_WRITE, no IMAGE_SCN_MEM_READ (0x40000000 cleared).
    let writecopy = out.join("fixture_writecopy.dll");
    run(
        Command::new(&gcc)
            .args(["-O1", "-shared", "-o"])
            .arg(&writecopy)
            .arg("fixtures/fixture_writecopy.c"),
        "fixture_writecopy",
    );
    set_section_characteristics(&writecopy, ".wcopy", 0x8000_0040);
    clear_data_directory(&writecopy, 3);

    // The leak checks rely on the failure fixtures being image-scale (the
    // e2e bound is 3 MiB): a leaked map allocation is unmistakable against
    // Wine's page-scale loader churn and thread stacks.
    for fixture in [&bad_import, &writecopy] {
        let (size_of_image, _) = pe_layout(fixture);
        assert!(
            size_of_image >= 3 * 1024 * 1024,
            "{} is not fixture-scale (SizeOfImage {})",
            fixture.display(),
            size_of_image
        );
    }

    let marker_rva = symbol_rva(&nm, &dll, "g_marker");
    let tls_rva = symbol_rva(&nm, &dll, "g_tls_marker");
    let (_, image_base) = pe_layout(&dll);
    for (key, value) in [
        ("FIXTURE_HOST", host.display().to_string()),
        ("FIXTURE_DLL", dll.display().to_string()),
        ("FIXTURE_BAD_IMPORT", bad_import.display().to_string()),
        ("FIXTURE_WRITECOPY", writecopy.display().to_string()),
        ("FIXTURE_MARKER_RVA", marker_rva),
        ("FIXTURE_TLS_RVA", tls_rva),
        ("FIXTURE_IMAGE_BASE", image_base.to_string()),
    ] {
        println!("cargo:rustc-env={key}={value}");
    }
}
