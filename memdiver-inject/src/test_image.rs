//! Synthetic PE images for tests.
//!
//! The PE32 layout reproduces the fixed offsets of Grimoire's
//! `grimoire-core::testing::ImageSpec` (COFF at 0x80, optional header at
//! 0x98 with data directories at +96, section table at 0x178, sections
//! `.rdata`/`.data`/`.rsrc`) so the ported mapping tests keep identical
//! inputs and assertions. The PE32+ and import fixtures are new.

/// `.rdata` RVA.
pub(crate) const RDATA_RVA: u32 = 0x005E_2000;
/// `.rdata` file offset.
pub(crate) const RDATA_RAW: usize = 0x400;
/// `.rdata` size.
pub(crate) const RDATA_SIZE: usize = 0x1000;
/// `.data` RVA.
pub(crate) const DATA_RVA: u32 = 0x0060_0000;
/// `.data` file offset.
pub(crate) const DATA_RAW: usize = 0x1400;
/// `.data` size.
pub(crate) const DATA_SIZE: usize = 0x400;
/// `.rsrc` RVA.
pub(crate) const RSRC_RVA: u32 = 0x0061_0000;
/// `.rsrc` file offset.
pub(crate) const RSRC_RAW: usize = 0x1800;
/// `.rsrc` size.
pub(crate) const RSRC_SIZE: usize = 0x400;
/// Total PE32 fixture file size.
pub(crate) const FILE_SIZE: usize = 0x1C00;
/// Banner offset inside `.rdata`.
pub(crate) const BANNER_DELTA: usize = 0xA18;

/// Stock banner text (nonzero content for zero-fill assertions).
pub(crate) const BANNER_12340: &[u8] = b"World of WarCraft (build 12340)\0";

/// RVA of the 64-bit relocation target in the PE32+ fixture.
pub(crate) const PE32_PLUS_RELOC_TARGET: u32 = 0x0060_0100;
/// RVA of the TLS directory contents in the PE32+ fixture (inside `.rsrc`).
pub(crate) const PE32_PLUS_TLS_RVA: u32 = 0x0061_0040;
/// RVA of the import address table in the import fixture.
pub(crate) const IMPORT_IAT_RVA: u32 = 0x005E_2200;
/// RVA of the (original) thunk table in the import fixture.
pub(crate) const IMPORT_THUNK_RVA: u32 = 0x005E_2100;

/// What to put into a synthetic PE32 image (the source's `ImageSpec`).
#[derive(Clone, Debug)]
pub(crate) struct ImageSpec {
    /// COFF machine.
    pub machine: u16,
    /// Banner bytes and their offset inside `.rdata`.
    pub banner: Option<(&'static [u8], usize)>,
    /// Whether the resource directory is present.
    pub with_resources: bool,
    /// Raw `(file offset, bytes)` writes applied last.
    pub writes: Vec<(usize, Vec<u8>)>,
}

impl Default for ImageSpec {
    fn default() -> Self {
        Self {
            machine: 0x014C,
            banner: Some((BANNER_12340, BANNER_DELTA)),
            with_resources: true,
            writes: Vec::new(),
        }
    }
}

impl ImageSpec {
    /// Builds the PE32 image bytes.
    pub(crate) fn build(&self) -> Vec<u8> {
        let mut file = vec![0_u8; FILE_SIZE];
        put(&mut file, 0, b"MZ");
        put(&mut file, 0x3C, &0x80_u32.to_le_bytes());
        put(&mut file, 0x80, b"PE\0\0");
        put(&mut file, 0x84, &self.machine.to_le_bytes());
        put(&mut file, 0x86, &3_u16.to_le_bytes());
        put(&mut file, 0x94, &0xE0_u16.to_le_bytes());
        let optional = 0x98;
        put(&mut file, optional, &0x10B_u16.to_le_bytes());
        put(&mut file, optional + 28, &0x0040_0000_u32.to_le_bytes());
        put(&mut file, optional + 56, &0x0062_0000_u32.to_le_bytes());
        put(&mut file, optional + 60, &0x400_u32.to_le_bytes());
        put(&mut file, optional + 92, &16_u32.to_le_bytes());
        if self.with_resources {
            put(&mut file, optional + 96 + 16, &RSRC_RVA.to_le_bytes());
            put(&mut file, optional + 96 + 20, &le32(RSRC_SIZE));
        }
        let table = optional + 0xE0;
        let sections: [(&[u8; 8], u32, usize, usize, u32); 3] = [
            (b".rdata\0\0", RDATA_RVA, RDATA_RAW, RDATA_SIZE, 0x4000_0040),
            (b".data\0\0\0", DATA_RVA, DATA_RAW, DATA_SIZE, 0xC000_0040),
            (b".rsrc\0\0\0", RSRC_RVA, RSRC_RAW, RSRC_SIZE, 0x4000_0040),
        ];
        for (index, (name, rva, raw, size, characteristics)) in sections.into_iter().enumerate() {
            let header = table + index * 40;
            put(&mut file, header, name);
            put(&mut file, header + 8, &le32(size));
            put(&mut file, header + 12, &rva.to_le_bytes());
            put(&mut file, header + 16, &le32(size));
            put(&mut file, header + 20, &le32(raw));
            put(&mut file, header + 36, &characteristics.to_le_bytes());
        }
        if let Some((banner, delta)) = self.banner {
            put(&mut file, RDATA_RAW + delta, banner);
        }
        for (offset, bytes) in &self.writes {
            put(&mut file, *offset, bytes);
        }
        file
    }
}

/// Copies `bytes` to `offset`.
///
/// # Panics
///
/// If the range is outside `file` (test input error).
pub(crate) fn put(file: &mut [u8], offset: usize, bytes: &[u8]) {
    file[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn le32(value: usize) -> [u8; 4] {
    u32::try_from(value).expect("u32 field").to_le_bytes()
}

/// Builds a PE32+ (x64) image with the same sections.
///
/// With `dir64_reloc` the relocation directory holds one DIR64 entry for
/// [`PE32_PLUS_RELOC_TARGET`] (`0x0000_0001_8000_1234` at that address);
/// without it the entry is HIGHLOW (type 3) to exercise the wrong-bitness
/// rejection. The image base is `0x0000_0001_8000_0000`.
pub(crate) fn pe32_plus_file(image_base: u64, dir64_reloc: bool) -> Vec<u8> {
    let mut file = vec![0_u8; FILE_SIZE];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3C, &0x80_u32.to_le_bytes());
    put(&mut file, 0x80, b"PE\0\0");
    put(&mut file, 0x84, &0x8664_u16.to_le_bytes());
    put(&mut file, 0x86, &3_u16.to_le_bytes());
    put(&mut file, 0x94, &0xF0_u16.to_le_bytes());
    put(&mut file, 0x96, &0x2000_u16.to_le_bytes());
    let optional = 0x98;
    put(&mut file, optional, &0x20B_u16.to_le_bytes());
    put(&mut file, optional + 24, &image_base.to_le_bytes());
    put(&mut file, optional + 56, &0x0062_0000_u32.to_le_bytes());
    put(&mut file, optional + 60, &0x400_u32.to_le_bytes());
    put(&mut file, optional + 108, &16_u32.to_le_bytes());
    let directories = optional + 112;
    put(&mut file, directories + 5 * 8, &DATA_RVA.to_le_bytes());
    put(&mut file, directories + 5 * 8 + 4, &10_u32.to_le_bytes());
    let table = optional + 0xF0;
    let sections: [(&[u8; 8], u32, usize, usize, u32); 3] = [
        (b".rdata\0\0", RDATA_RVA, RDATA_RAW, RDATA_SIZE, 0x4000_0040),
        (b".data\0\0\0", DATA_RVA, DATA_RAW, DATA_SIZE, 0xC000_0040),
        (b".rsrc\0\0\0", RSRC_RVA, RSRC_RAW, RSRC_SIZE, 0x4000_0040),
    ];
    for (index, (name, rva, raw, size, characteristics)) in sections.into_iter().enumerate() {
        let header = table + index * 40;
        put(&mut file, header, name);
        put(&mut file, header + 8, &le32(size));
        put(&mut file, header + 12, &rva.to_le_bytes());
        put(&mut file, header + 16, &le32(size));
        put(&mut file, header + 20, &le32(raw));
        put(&mut file, header + 36, &characteristics.to_le_bytes());
    }
    // Relocation block: one entry for PE32_PLUS_RELOC_TARGET.
    let kind = if dir64_reloc { 10_u16 } else { 3_u16 };
    let block = DATA_RAW;
    put(&mut file, block, &DATA_RVA.to_le_bytes());
    put(&mut file, block + 4, &10_u32.to_le_bytes());
    put(&mut file, block + 8, &((kind << 12) | 0x100).to_le_bytes());
    let target = PE32_PLUS_RELOC_TARGET as usize - DATA_RVA as usize + DATA_RAW;
    if dir64_reloc {
        put(&mut file, target, &0x0000_0001_8000_1234_u64.to_le_bytes());
    } else {
        put(&mut file, target, &0x8000_1234_u32.to_le_bytes());
    }
    file
}

/// Builds a PE32 image with one import descriptor:
/// `KERNEL32.dll` with imports by ordinal 5 and by name `ExitProcess`.
pub(crate) fn with_imports() -> Vec<u8> {
    let file = ImageSpec {
        writes: vec![(0x96, 0x2000_u16.to_le_bytes().to_vec())],
        ..ImageSpec::default()
    }
    .build();
    add_imports(
        file,
        IMPORT_THUNK_RVA,
        RDATA_RAW + 0x100,
        &[0x8000_0005, 0x005E_2150, 0],
    )
}

/// Builds a PE32 image whose import thunk table has no terminating zero
/// entry (65536 nonzero slots in a widened `.data`), to exercise
/// `unterminated import thunk`.
pub(crate) fn with_unterminated_thunk() -> Vec<u8> {
    let mut file = ImageSpec {
        writes: vec![(0x96, 0x2000_u16.to_le_bytes().to_vec())],
        ..ImageSpec::default()
    }
    .build();
    // Widen `.data` so 65536 thunk slots (0x40000 bytes) fit: virtual/raw
    // size 0x41000, a larger file, and SizeOfImage 0x800000 to cover the
    // span. `.rsrc` is emptied (both sizes zero) so its copy cannot overwrite
    // the thunk table that now spans into the old `.rsrc` virtual range.
    file.resize(0x42400, 0);
    let table = 0x98 + 0xE0;
    let data_header = table + 40;
    put(&mut file, data_header + 8, &0x41000_u32.to_le_bytes());
    put(&mut file, data_header + 16, &0x41000_u32.to_le_bytes());
    put(&mut file, 0xD0, &0x80_0000_u32.to_le_bytes());
    let rsrc_header = table + 80;
    put(&mut file, rsrc_header + 8, &0_u32.to_le_bytes());
    put(&mut file, rsrc_header + 16, &0_u32.to_le_bytes());
    let thunks = vec![0x8000_0001_u32; MAX_TEST_THUNKS];
    add_imports(file, DATA_RVA, DATA_RAW, &thunks)
}

/// Import slots in [`with_unterminated_thunk`] (the mapper's per-DLL limit).
const MAX_TEST_THUNKS: usize = 65_536;

/// Builds a PE32+ image with one import descriptor (`KERNEL32.dll`, imports
/// by ordinal 5 and by name `ExitProcess`) using 64-bit thunk entries.
pub(crate) fn pe32_plus_with_imports() -> Vec<u8> {
    let mut file = pe32_plus_file(0x0000_0001_8000_0000, true);
    let directories = 0x98 + 112;
    put(&mut file, directories + 8, &RDATA_RVA.to_le_bytes());
    put(&mut file, directories + 12, &40_u32.to_le_bytes());
    let descriptor = RDATA_RAW;
    put(&mut file, descriptor, &IMPORT_THUNK_RVA.to_le_bytes());
    put(&mut file, descriptor + 12, &0x005E_2140_u32.to_le_bytes());
    put(&mut file, descriptor + 16, &IMPORT_IAT_RVA.to_le_bytes());
    put(&mut file, descriptor + 20, &[0; 20]);
    let dll_name = 0x005E_2140_usize - RDATA_RVA as usize + RDATA_RAW;
    put(&mut file, dll_name, b"KERNEL32.dll\0");
    let import_by_name = 0x005E_2150_usize - RDATA_RVA as usize + RDATA_RAW;
    put(&mut file, import_by_name, &[0, 0]);
    put(&mut file, import_by_name + 2, b"ExitProcess\0");
    let thunk_raw = IMPORT_THUNK_RVA as usize - RDATA_RVA as usize + RDATA_RAW;
    put(
        &mut file,
        thunk_raw,
        &0x8000_0000_0000_0005_u64.to_le_bytes(),
    );
    put(&mut file, thunk_raw + 8, &0x5E2150_u64.to_le_bytes());
    put(&mut file, thunk_raw + 16, &0_u64.to_le_bytes());
    file
}

fn add_imports(mut file: Vec<u8>, thunk_rva: u32, thunk_raw: usize, thunks: &[u32]) -> Vec<u8> {
    // Import data directory: the descriptor table at .rdata start, two rows.
    let directories = 0x98 + 96;
    put(&mut file, directories + 8, &RDATA_RVA.to_le_bytes());
    put(&mut file, directories + 12, &40_u32.to_le_bytes());
    // Descriptor: OriginalFirstThunk=thunk_rva, Name=0x5E2140,
    // FirstThunk=IMPORT_IAT_RVA, then a null descriptor.
    let descriptor = RDATA_RAW;
    put(&mut file, descriptor, &thunk_rva.to_le_bytes());
    put(&mut file, descriptor + 12, &0x005E_2140_u32.to_le_bytes());
    put(&mut file, descriptor + 16, &IMPORT_IAT_RVA.to_le_bytes());
    put(&mut file, descriptor + 20, &[0; 20]);
    let dll_name = 0x005E_2140_usize - RDATA_RVA as usize + RDATA_RAW;
    put(&mut file, dll_name, b"KERNEL32.dll\0");
    let import_by_name = 0x005E_2150_usize - RDATA_RVA as usize + RDATA_RAW;
    put(&mut file, import_by_name, &[0, 0]);
    put(&mut file, import_by_name + 2, b"ExitProcess\0");
    for (index, value) in thunks.iter().enumerate() {
        put(&mut file, thunk_raw + index * 4, &value.to_le_bytes());
    }
    file
}
