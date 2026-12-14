//! Pure PE manual-mapping core.
//!
//! Everything in this module is host-testable with no target process: it
//! builds the in-memory image (headers, sections, zero fill), applies base
//! relocations for a chosen base, computes import work lists, extracts TLS
//! information and computes section protections. It is a faithful port of the
//! pure half of Grimoire's `manual_map.rs`; the preserved rejection messages
//! are listed in `reports/inj-i1-design/parity.md` section 4.

use std::fmt;

use memdiver_image::{DataDirectory, Machine, PeImage, Section};
use wide::u8x16;

/// Import table directory.
pub(crate) const DIRECTORY_IMPORT: usize = 1;
/// Exception directory (rejected: registration is unsupported).
pub(crate) const DIRECTORY_EXCEPTION: usize = 3;
/// Base relocation directory.
pub(crate) const DIRECTORY_RELOCATION: usize = 5;
/// TLS directory.
pub(crate) const DIRECTORY_TLS: usize = 9;
/// Delay-import directory (rejected: unsupported).
pub(crate) const DIRECTORY_DELAY_IMPORT: usize = 13;
/// Manual-map image budget (the source's `MAX_IMAGE_BYTES`).
pub(crate) const MAX_IMAGE_BYTES: usize = 256 * 1024 * 1024;
/// Imports accepted per dependency (the source's `MAX_IMPORTS_PER_DLL`).
pub(crate) const MAX_IMPORTS_PER_DLL: usize = 65_536;

/// A mapping rejection, preserving the source's message verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappingError {
    message: String,
}

impl MappingError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The preserved rejection message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for MappingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

/// The parsed PE fields the mapper needs, owned so tests can vary them
/// independently of the file bytes (as the source's tests did over its
/// `PeImage` fields).
#[derive(Clone, Debug)]
pub struct ImageInfo {
    /// COFF machine type.
    pub machine: Machine,
    /// Whether the optional header is PE32+ (magic-derived bitness; kept
    /// separate from `machine` so incoherent pairs can be rejected).
    pub is_64_bit: bool,
    /// Preferred load address.
    pub image_base: u64,
    /// Entry point RVA.
    pub entry_point_rva: u32,
    /// Size of the mapped image.
    pub size_of_image: u32,
    /// Size of the PE headers.
    pub size_of_headers: u32,
    /// COFF characteristics flags.
    pub characteristics: u16,
    /// COFF timestamp.
    pub timestamp: u32,
    /// Section headers.
    pub sections: Vec<Section>,
    /// The sixteen optional-header data directories (absent = zeroed).
    pub data_directories: Vec<DataDirectory>,
}

impl ImageInfo {
    pub(crate) fn parse(file: &[u8]) -> Result<Self, MappingError> {
        let pe = PeImage::parse(file).map_err(|error| MappingError::new(error.to_string()))?;
        let data_directories = (0..16)
            .map(|index| {
                pe.directory(index)
                    .unwrap_or(DataDirectory { rva: 0, size: 0 })
            })
            .collect();
        Ok(Self {
            machine: pe.machine(),
            is_64_bit: pe.is_64_bit(),
            image_base: pe.image_base(),
            entry_point_rva: pe.entry_point(),
            size_of_image: pe.size_of_image(),
            size_of_headers: pe.size_of_headers(),
            characteristics: pe.characteristics(),
            timestamp: pe.timestamp(),
            sections: pe.sections().to_vec(),
            data_directories,
        })
    }

    /// Machine name as the source spelled it in rejections.
    pub(crate) fn machine_name(&self) -> &'static str {
        match self.machine {
            Machine::I386 => "i386",
            Machine::Amd64 => "amd64",
            Machine::Other(0xAA64) => "arm64",
            Machine::Other(_) => "other",
        }
    }

    /// A data directory, present only when both fields are nonzero (the
    /// source's `PeImage::directory` filter).
    pub(crate) fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories
            .get(index)
            .copied()
            .filter(|directory| directory.rva != 0 && directory.size != 0)
    }

    /// Whether this is a 64-bit (PE32+) image (optional-header magic).
    pub(crate) fn is_64_bit(&self) -> bool {
        self.is_64_bit
    }
}

/// TLS index slot and callback table addresses of a mapped image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsInfo {
    /// `AddressOfIndex`: address of the TLS index slot filled by `TlsAlloc`.
    pub index_address: u64,
    /// `AddressOfCallbacks`: the null-terminated callback array.
    pub callbacks: u64,
}

/// One dependency of a mapped image and the imports needed from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPlan {
    /// Dependency DLL name from the import descriptor.
    pub dll: String,
    /// The imports to resolve, in thunk order.
    pub entries: Vec<ImportEntry>,
}

/// One import and the RVA where its resolved address must be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportEntry {
    /// RVA of the IAT slot to patch: `FirstThunk + index * stride`, with a
    /// 4-byte stride on PE32 (the source's `index * 4`) and an 8-byte stride
    /// on PE32+ (DL-006). The writer patches a slot of that width.
    pub iat_offset: u32,
    /// How the import is identified.
    pub kind: ImportKind,
}

/// An imported symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportKind {
    /// Import by ordinal (the source's high-bit form).
    Ordinal(u32),
    /// Import by name.
    Named(String),
}

/// Final page protection for one section (the source's `PAGE_*` selection
/// table, kept as its own enum so the exact seven-case mapping survives).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionProtection {
    /// `PAGE_EXECUTE_READWRITE`.
    ExecuteReadWrite,
    /// `PAGE_EXECUTE_READ`.
    ExecuteRead,
    /// `PAGE_EXECUTE`.
    Execute,
    /// `PAGE_READWRITE`.
    ReadWrite,
    /// `PAGE_READONLY`.
    ReadOnly,
    /// `PAGE_WRITECOPY`.
    WriteCopy,
    /// `PAGE_NOACCESS`.
    NoAccess,
}

/// The source's `section_protection` mapping, bit for bit.
pub fn section_protection(section: &Section) -> SectionProtection {
    let execute = section.characteristics & 0x2000_0000 != 0;
    let read = section.characteristics & 0x4000_0000 != 0;
    let write = section.characteristics & 0x8000_0000 != 0;
    match (execute, read, write) {
        (true, true, true) => SectionProtection::ExecuteReadWrite,
        (true, true, false) => SectionProtection::ExecuteRead,
        (true, false, _) => SectionProtection::Execute,
        (false, true, true) => SectionProtection::ReadWrite,
        (false, true, false) => SectionProtection::ReadOnly,
        (false, false, true) => SectionProtection::WriteCopy,
        (false, false, false) => SectionProtection::NoAccess,
    }
}

/// A mapped PE image: the zero-filled image bytes with headers and sections
/// copied in and relocations applied for `base`.
#[derive(Clone, Debug)]
pub struct MappedImage {
    /// The parsed image fields used for the mapping decisions.
    pub pe: ImageInfo,
    /// The mapped image bytes (headers, sections, zero fill).
    pub bytes: Vec<u8>,
    /// The base address the image was mapped for.
    pub base: u64,
}

impl MappedImage {
    /// Validates `file` and builds the mapped image at `base`.
    ///
    /// Every rejection of the source's `MappedImage::new` is preserved here
    /// (parity list section 4.1). Relocations are applied exactly as in the
    /// source; because `memdiver` allocates at an OS-chosen base, the caller
    /// may pass `0` for a validation pass that intentionally requires a
    /// relocation directory.
    pub fn new(file: &[u8], base: u64) -> Result<Self, MappingError> {
        let pe = ImageInfo::parse(file)?;
        // The accepted set is exactly PE32/i386 and PE32+/amd64 with a
        // matching optional-header magic (review: machine/magic coherence).
        match (pe.machine_name(), pe.is_64_bit) {
            ("i386", false) | ("amd64", true) => {}
            _ => {
                return Err(MappingError::new(
                    "manual mapping requires a PE32 i386 or PE32+ amd64 DLL",
                ));
            }
        }
        if pe.characteristics & 0x2000 == 0 {
            return Err(MappingError::new("the selected image is not a DLL"));
        }
        if pe.directory(DIRECTORY_EXCEPTION).is_some() {
            return Err(MappingError::new(
                "exception-directory registration is unsupported",
            ));
        }
        if pe.directory(DIRECTORY_DELAY_IMPORT).is_some() {
            return Err(MappingError::new("delay imports are unsupported"));
        }
        let size = usize::try_from(pe.size_of_image)
            .map_err(|_| MappingError::new("image size overflow"))?;
        if size == 0 || size > MAX_IMAGE_BYTES {
            return Err(MappingError::new(
                "image size exceeds the manual-map budget",
            ));
        }
        let headers = usize::try_from(pe.size_of_headers)
            .map_err(|_| MappingError::new("header size overflow"))?;
        if headers > size || headers > file.len() {
            return Err(MappingError::new("invalid PE header extent"));
        }
        let mut bytes = vec![0_u8; size];
        bytes[..headers].copy_from_slice(&file[..headers]);
        for section in &pe.sections {
            let start = usize::try_from(section.virtual_address)
                .map_err(|_| MappingError::new("section RVA overflow"))?;
            let loaded = usize::try_from(section.loaded_size())
                .map_err(|_| MappingError::new("section loaded size overflow"))?;
            let loaded_end = start
                .checked_add(loaded)
                .ok_or_else(|| MappingError::new("section loaded extent overflow"))?;
            if loaded_end > bytes.len() {
                return Err(MappingError::new(format!(
                    "section {:?} exceeds the image",
                    section.name()
                )));
            }
            if section.size_of_raw_data == 0 {
                continue;
            }
            let source = section
                .raw_bytes(file)
                .filter(|source| source.len() == section.size_of_raw_data as usize)
                .ok_or_else(|| {
                    MappingError::new(format!("section {:?} is outside the file", section.name()))
                })?;
            let end = start
                .checked_add(source.len())
                .ok_or_else(|| MappingError::new("section extent overflow"))?;
            let destination = bytes.get_mut(start..end).ok_or_else(|| {
                MappingError::new(format!("section {:?} is outside the image", section.name()))
            })?;
            destination.copy_from_slice(source);
        }
        let mut mapped = Self { pe, bytes, base };
        mapped.apply_relocations()?;
        Ok(mapped)
    }

    /// Applies base relocations for `self.base`.
    ///
    /// The source's PE32 behaviour is preserved exactly (types 0 and 3);
    /// per the recorded PE32+ decision, 64-bit images additionally accept
    /// type 10 (DIR64) and reject type 3, 32-bit images reject type 10, so
    /// no rejection is weakened.
    pub fn apply_relocations(&mut self) -> Result<(), MappingError> {
        let delta = i128::from(self.base) - i128::from(self.pe.image_base);
        if delta == 0 {
            return Ok(());
        }
        let directory = self.pe.directory(DIRECTORY_RELOCATION).ok_or_else(|| {
            MappingError::new("the image relocated without a relocation directory")
        })?;
        let start = usize::try_from(directory.rva)
            .map_err(|_| MappingError::new("relocation RVA overflow"))?;
        let size = usize::try_from(directory.size)
            .map_err(|_| MappingError::new("relocation size overflow"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| MappingError::new("relocation extent overflow"))?;
        if end > self.bytes.len() || size < 8 {
            return Err(MappingError::new("invalid relocation directory"));
        }
        let mut offset = start;
        while offset < end {
            let page = read_u32(&self.bytes, offset)?;
            let block = usize::try_from(read_u32(&self.bytes, offset + 4)?)
                .map_err(|_| MappingError::new("relocation block overflow"))?;
            if block < 8
                || block % 2 != 0
                || offset.checked_add(block).is_none_or(|next| next > end)
            {
                return Err(MappingError::new("invalid relocation block size"));
            }
            for entry in (offset + 8..offset + block).step_by(2) {
                // In bounds: the block check above confines entries to
                // `offset + 8 .. offset + block <= end <= self.bytes.len()`.
                let value = u16::from_le_bytes([self.bytes[entry], self.bytes[entry + 1]]);
                let kind = value >> 12;
                let displacement = u32::from(value & 0x0fff);
                match kind {
                    0 => {}
                    3 if !self.pe.is_64_bit() => {
                        let rva = page
                            .checked_add(displacement)
                            .ok_or_else(|| MappingError::new("relocation target overflow"))?;
                        let at = usize::try_from(rva)
                            .map_err(|_| MappingError::new("relocation target overflow"))?;
                        let old = read_u32(&self.bytes, at)?;
                        let relocated = i128::from(old) + delta;
                        let relocated = u32::try_from(relocated).map_err(|_| {
                            MappingError::new("relocated address exceeds the 32-bit image range")
                        })?;
                        write_u32(&mut self.bytes, at, relocated)?;
                    }
                    10 if self.pe.is_64_bit() => {
                        let rva = page
                            .checked_add(displacement)
                            .ok_or_else(|| MappingError::new("relocation target overflow"))?;
                        let at = usize::try_from(rva)
                            .map_err(|_| MappingError::new("relocation target overflow"))?;
                        let old = read_u64(&self.bytes, at)?;
                        let relocated = i128::from(old) + delta;
                        let relocated = u64::try_from(relocated).map_err(|_| {
                            MappingError::new("relocated address exceeds the 64-bit image range")
                        })?;
                        write_u64(&mut self.bytes, at, relocated)?;
                    }
                    other => {
                        return Err(MappingError::new(format!(
                            "unsupported relocation type {other}"
                        )));
                    }
                }
            }
            offset += block;
        }
        Ok(())
    }

    /// Writes a resolved import address into an IAT slot (the source's
    /// `write_u32(&mut image.bytes, iat, address)`; PE32+ slots are 8 bytes,
    /// DL-006).
    #[cfg(windows)]
    pub(crate) fn write_iat_slot(
        &mut self,
        iat_offset: u32,
        value: u64,
    ) -> Result<(), MappingError> {
        let at =
            usize::try_from(iat_offset).map_err(|_| MappingError::new("IAT offset overflow"))?;
        if self.pe.is_64_bit() {
            write_u64(&mut self.bytes, at, value)
        } else {
            write_u32(
                &mut self.bytes,
                at,
                u32::try_from(value).map_err(|_| {
                    MappingError::new("relocated address exceeds the 32-bit image range")
                })?,
            )
        }
    }

    /// Extracts TLS information (the source's `tls()`), using the 24-byte
    /// PE32 or 40-byte PE32+ directory form per machine.
    pub fn tls(&self) -> Result<Option<TlsInfo>, MappingError> {
        let Some(directory) = self.pe.directory(DIRECTORY_TLS) else {
            return Ok(None);
        };
        let at =
            usize::try_from(directory.rva).map_err(|_| MappingError::new("TLS RVA overflow"))?;
        if self.pe.is_64_bit() {
            if directory.size < 40 {
                return Err(MappingError::new("truncated 64-bit TLS directory"));
            }
            // Checked: a crafted near-u32::MAX RVA must error, not overflow
            // `usize` on 32-bit hosts (the primary i686 configuration).
            let index_at = at
                .checked_add(16)
                .ok_or_else(|| MappingError::new("TLS RVA overflow"))?;
            let callbacks_at = at
                .checked_add(24)
                .ok_or_else(|| MappingError::new("TLS RVA overflow"))?;
            let index = read_u64(&self.bytes, index_at)?;
            let callbacks = read_u64(&self.bytes, callbacks_at)?;
            if index == 0 {
                return Err(MappingError::new("the TLS directory has no index slot"));
            }
            Ok(Some(TlsInfo {
                index_address: index,
                callbacks,
            }))
        } else {
            if directory.size < 24 {
                return Err(MappingError::new("truncated 32-bit TLS directory"));
            }
            // Checked: same 32-bit-host overflow rule as above.
            let index_at = at
                .checked_add(8)
                .ok_or_else(|| MappingError::new("TLS RVA overflow"))?;
            let callbacks_at = at
                .checked_add(12)
                .ok_or_else(|| MappingError::new("TLS RVA overflow"))?;
            let index = read_u32(&self.bytes, index_at)?;
            let callbacks = read_u32(&self.bytes, callbacks_at)?;
            if index == 0 {
                return Err(MappingError::new("the TLS directory has no index slot"));
            }
            Ok(Some(TlsInfo {
                index_address: u64::from(index),
                callbacks: u64::from(callbacks),
            }))
        }
    }
}

/// Computes the import work list of a mapped image.
///
/// This is the pure half of the source's `ImportResolver::resolve`: the
/// descriptor/thunk walk with every bounds check and limit preserved
/// (parity list section 4.6). Resolving the entries (loading the dependency
/// in the target and verifying procedures) is mechanism work for the
/// orchestration layer.
pub fn import_plan(image: &MappedImage) -> Result<Vec<ImportPlan>, MappingError> {
    let mut table = ImportTable::new(image)?;
    let mut plans = Vec::new();
    while let Some(descriptor) = table.next_descriptor(image)? {
        plans.push(descriptor.plan(image)?);
    }
    Ok(plans)
}

/// One import descriptor, read but not yet walked. The source loads the
/// dependency in the target and refreshes the module list BEFORE walking its
/// thunk table; keeping the two steps apart preserves that failure order.
pub(crate) struct ImportDescriptor {
    /// The dependency's DLL name.
    pub(crate) dll: String,
    original: u32,
    first: u32,
}

/// A cursor over the import descriptor table (the source's `resolve` walks
/// one descriptor at a time, interleaving dependency loads with the walk;
/// the orchestration layer needs that granularity to preserve the source's
/// failure precedence).
pub(crate) struct ImportTable {
    descriptor: usize,
    end: usize,
}

impl ImportTable {
    /// Validates the import directory bounds (the source's entry checks).
    pub(crate) fn new(image: &MappedImage) -> Result<Self, MappingError> {
        let directory = image
            .pe
            .directory(DIRECTORY_IMPORT)
            .ok_or_else(|| MappingError::new("the runtime has no import directory"))?;
        let descriptor =
            usize::try_from(directory.rva).map_err(|_| MappingError::new("import RVA overflow"))?;
        let end = descriptor
            .checked_add(directory.size as usize)
            .ok_or_else(|| MappingError::new("import directory overflow"))?;
        if end > image.bytes.len() {
            return Err(MappingError::new("import directory is outside the image"));
        }
        Ok(Self { descriptor, end })
    }

    /// Reads the next descriptor (the source's per-descriptor entry checks
    /// and name lookup); `Ok(None)` at the terminator. The thunk table is
    /// walked separately by [`ImportDescriptor::plan`].
    pub(crate) fn next_descriptor(
        &mut self,
        image: &MappedImage,
    ) -> Result<Option<ImportDescriptor>, MappingError> {
        let descriptor = self.descriptor;
        if descriptor + 20 > self.end {
            return Err(MappingError::new("unterminated import descriptor table"));
        }
        let original = read_u32(&image.bytes, descriptor)?;
        let name = read_u32(&image.bytes, descriptor + 12)?;
        let first = read_u32(&image.bytes, descriptor + 16)?;
        if original == 0 && name == 0 && first == 0 {
            return Ok(None);
        }
        let dll = string_at(&image.bytes, name)?.to_owned();
        self.descriptor += 20;
        Ok(Some(ImportDescriptor {
            dll,
            original,
            first,
        }))
    }
}

impl ImportDescriptor {
    /// Plans this dependency's thunk table (the source's per-dependency
    /// walk with every bounds check and limit preserved).
    #[allow(clippy::similar_names)]
    pub(crate) fn plan(&self, image: &MappedImage) -> Result<ImportPlan, MappingError> {
        let dll = self.dll.clone();
        let original = self.original;
        let first = self.first;
        // PE32 thunks are u32 with the ordinal flag at bit 31 and 4-byte IAT
        // slots (the source's walk, preserved exactly). PE32+ thunks are u64
        // with the ordinal flag at bit 63 and 8-byte IAT slots (the recorded
        // additive extension, DL-006).
        let is_64_bit = image.pe.is_64_bit();
        let stride = if is_64_bit { 8_usize } else { 4_usize };
        let mut thunk = if original == 0 { first } else { original };
        let mut terminated = false;
        let mut entries = Vec::new();
        for index in 0..MAX_IMPORTS_PER_DLL {
            let value = if is_64_bit {
                read_u64(&image.bytes, thunk as usize)?
            } else {
                u64::from(read_u32(&image.bytes, thunk as usize)?)
            };
            let iat = (first as usize)
                .checked_add(index * stride)
                .ok_or_else(|| MappingError::new("IAT offset overflow"))?;
            if value == 0 {
                terminated = true;
                break;
            }
            let kind = if is_64_bit {
                if value & 0x8000_0000_0000_0000 != 0 {
                    ImportKind::Ordinal((value & 0xffff) as u32)
                } else {
                    let hint = u32::try_from(value)
                        .map_err(|_| MappingError::new("import name overflow"))?;
                    named_import(&image.bytes, hint)?
                }
            } else if value & 0x8000_0000 != 0 {
                ImportKind::Ordinal((value & 0xffff) as u32)
            } else {
                named_import(&image.bytes, value as u32)?
            };
            // The source validated this range when it wrote the resolved
            // address (`write_u32`); the plan validates it up front with the
            // same messages so the work list can never name an invalid slot.
            let iat_end = iat
                .checked_add(stride)
                .ok_or_else(|| MappingError::new("32-bit field overflow"))?;
            image
                .bytes
                .get(iat..iat_end)
                .ok_or_else(|| MappingError::new("32-bit field is outside the image"))?;
            entries.push(ImportEntry {
                iat_offset: u32::try_from(iat)
                    .map_err(|_| MappingError::new("IAT offset overflow"))?,
                kind,
            });
            thunk = thunk
                .checked_add(stride as u32)
                .ok_or_else(|| MappingError::new("import thunk overflow"))?;
        }
        if !terminated {
            return Err(MappingError::new(format!(
                "unterminated import thunk for {dll}"
            )));
        }
        Ok(ImportPlan { dll, entries })
    }
}

/// The source's named-import handling: hint/`IMAGE_IMPORT_BY_NAME` RVA,
/// name at `+2`, `CString` NUL check.
fn named_import(bytes: &[u8], hint_rva: u32) -> Result<ImportKind, MappingError> {
    let name_rva = hint_rva
        .checked_add(2)
        .ok_or_else(|| MappingError::new("import name overflow"))?;
    let name = string_at(bytes, name_rva)?;
    let name =
        std::ffi::CString::new(name).map_err(|_| MappingError::new("import name contains NUL"))?;
    Ok(ImportKind::Named(name.to_string_lossy().into_owned()))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, MappingError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| MappingError::new("32-bit field overflow"))?;
    let raw = bytes
        .get(offset..end)
        .ok_or_else(|| MappingError::new("32-bit field is outside the image"))?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<(), MappingError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| MappingError::new("32-bit field overflow"))?;
    let target = bytes
        .get_mut(offset..end)
        .ok_or_else(|| MappingError::new("32-bit field is outside the image"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, MappingError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| MappingError::new("64-bit field overflow"))?;
    let raw = bytes
        .get(offset..end)
        .ok_or_else(|| MappingError::new("64-bit field is outside the image"))?;
    let word: [u8; 8] = raw
        .try_into()
        .map_err(|_| MappingError::new("64-bit field is outside the image"))?;
    Ok(u64::from_le_bytes(word))
}

fn write_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<(), MappingError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| MappingError::new("64-bit field overflow"))?;
    let target = bytes
        .get_mut(offset..end)
        .ok_or_else(|| MappingError::new("64-bit field is outside the image"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn first_nul(bytes: &[u8]) -> Option<usize> {
    let (blocks, rest) = bytes.as_chunks::<16>();
    for (index, &block) in blocks.iter().enumerate() {
        let mask = u8x16::from_array(block).simd_eq(u8x16::ZERO).to_bitmask();
        if mask != 0 {
            // The lowest set bit marks the first NUL in this block.
            return Some(index * 16 + mask.trailing_zeros() as usize);
        }
    }
    rest.iter()
        .position(|&byte| byte == 0)
        .map(|offset| blocks.len() * 16 + offset)
}

fn string_at(bytes: &[u8], rva: u32) -> Result<&str, MappingError> {
    let start = usize::try_from(rva).map_err(|_| MappingError::new("string RVA overflow"))?;
    let tail = bytes
        .get(start..)
        .ok_or_else(|| MappingError::new("string is outside the image"))?;
    let length = first_nul(tail).ok_or_else(|| MappingError::new("unterminated image string"))?;
    std::str::from_utf8(&tail[..length]).map_err(|_| MappingError::new("image string is not UTF-8"))
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::test_image::{self, ImageSpec};

    #[test]
    fn first_nul_matches_scalar_search_across_blocks_and_tails() {
        for start in 0..16 {
            for len in 0..=48 {
                let mut data = [0u8; 64];
                let bytes = &mut data[start..start + len];
                bytes.fill(0xff);
                assert_eq!(first_nul(bytes), None);
                for index in 0..len {
                    bytes[index] = 0;
                    assert_eq!(first_nul(bytes), bytes.iter().position(|&b| b == 0));
                    bytes[index] = 0xff;
                }
            }
        }
        assert_eq!(first_nul(b"abc\0def\0ghijklmn\0"), Some(3));
    }

    #[test]
    fn string_at_checks_bounds_and_only_decodes_before_the_first_nul() {
        let bytes = b"\xff0123456789abcd\xc3\xa9\0\xff\0";
        assert_eq!(string_at(bytes, 1).unwrap(), "0123456789abcdé");
        assert_eq!(string_at(bytes, 17).unwrap(), "");
        assert_eq!(
            string_at(bytes, 0).unwrap_err().message(),
            "image string is not UTF-8"
        );
        assert_eq!(
            string_at(&bytes[..17], 1).unwrap_err().message(),
            "unterminated image string"
        );
        assert_eq!(
            string_at(bytes, u32::MAX).unwrap_err().message(),
            "string is outside the image"
        );
    }

    fn dll_file() -> Vec<u8> {
        ImageSpec {
            writes: vec![(0x96, 0x2000_u16.to_le_bytes().to_vec())],
            ..ImageSpec::default()
        }
        .build()
    }

    #[test]
    fn maps_headers_sections_and_zero_fill() {
        let file = dll_file();
        let mapped = MappedImage::new(&file, 0x0040_0000).expect("mapped image");
        assert_eq!(mapped.bytes.len(), 0x620000);
        assert_eq!(&mapped.bytes[..2], b"MZ");
        let rdata = 0x5e2000_usize;
        assert_eq!(&mapped.bytes[rdata..rdata + 4], b"\0\0\0\0");
        assert!(mapped.bytes.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn relocates_highlow_entries_and_rejects_unknown_types() {
        let file = dll_file();
        let mut image = MappedImage::new(&file, 0x0040_0000).expect("base image");
        let reloc_rva = 0x600100_u32;
        let target_rva = 0x600200_u32;
        write_u32(&mut image.bytes, target_rva as usize, 0x1000_0000).expect("target");
        write_u32(&mut image.bytes, reloc_rva as usize, 0x600000).expect("page");
        write_u32(&mut image.bytes, reloc_rva as usize + 4, 10).expect("block size");
        image.bytes[reloc_rva as usize + 8..reloc_rva as usize + 10]
            .copy_from_slice(&0x3200_u16.to_le_bytes());
        image.pe.data_directories[DIRECTORY_RELOCATION].rva = reloc_rva;
        image.pe.data_directories[DIRECTORY_RELOCATION].size = 10;
        image.pe.image_base = 0x1000_0000;
        image.base = 0x1100_0000;
        image.apply_relocations().expect("relocated");
        assert_eq!(
            read_u32(&image.bytes, target_rva as usize).expect("value"),
            0x1100_0000
        );
        image.bytes[reloc_rva as usize + 8..reloc_rva as usize + 10]
            .copy_from_slice(&0x4200_u16.to_le_bytes());
        assert!(image.apply_relocations().is_err());
        image.bytes[reloc_rva as usize + 8..reloc_rva as usize + 10]
            .copy_from_slice(&0x0200_u16.to_le_bytes());
        write_u32(&mut image.bytes, reloc_rva as usize + 4, 9).expect("odd block size");
        assert!(image.apply_relocations().is_err());
        assert!(read_u32(&image.bytes, usize::MAX).is_err());
        assert!(write_u32(&mut image.bytes, usize::MAX, 0).is_err());
    }

    #[test]
    fn rejects_unsupported_pe_features_before_mapping() {
        let file = dll_file();
        let exception = ImageSpec {
            writes: vec![
                (0x96, 0x2000_u16.to_le_bytes().to_vec()),
                (0x98 + 96 + 3 * 8, 0x5e2000_u32.to_le_bytes().to_vec()),
                (0x98 + 96 + 3 * 8 + 4, 1_u32.to_le_bytes().to_vec()),
            ],
            ..ImageSpec::default()
        };
        assert!(MappedImage::new(&exception.build(), 0x0040_0000).is_err());
        let mut delay = exception;
        delay.writes[1] = (0x98 + 96 + 13 * 8, 0x5e2000_u32.to_le_bytes().to_vec());
        delay.writes[2] = (0x98 + 96 + 13 * 8 + 4, 1_u32.to_le_bytes().to_vec());
        assert!(MappedImage::new(&delay.build(), 0x0040_0000).is_err());
        let oversized = ImageSpec {
            writes: vec![
                (0x96, 0x2000_u16.to_le_bytes().to_vec()),
                (0x180, 0x7fff_0000_u32.to_le_bytes().to_vec()),
            ],
            ..ImageSpec::default()
        };
        assert!(MappedImage::new(&oversized.build(), 0x0040_0000).is_err());
        assert!(MappedImage::new(&file, 0x0040_0000).is_ok());
    }

    #[test]
    fn rejects_invalid_tls_and_missing_relocations() {
        let file = dll_file();
        let mut image = MappedImage::new(&file, 0x0040_0000).expect("mapped");
        image.pe.data_directories[DIRECTORY_TLS].rva = 0x5e2000;
        image.pe.data_directories[DIRECTORY_TLS].size = 24;
        assert!(image.tls().is_err());
        image.pe.image_base = 0;
        image.base = 0x1000_0000;
        assert!(image.apply_relocations().is_err());
    }

    #[test]
    fn rejects_images_over_the_budget_and_invalid_header_extents() {
        let over_budget = ImageSpec {
            writes: vec![
                (0x96, 0x2000_u16.to_le_bytes().to_vec()),
                (0xD0, 0x7fff_0000_u32.to_le_bytes().to_vec()),
            ],
            ..ImageSpec::default()
        };
        let error = MappedImage::new(&over_budget.build(), 0x0040_0000).expect_err("over budget");
        assert_eq!(error.message(), "image size exceeds the manual-map budget");
        let zero_image = ImageSpec {
            writes: vec![
                (0x96, 0x2000_u16.to_le_bytes().to_vec()),
                (0xD0, 0_u32.to_le_bytes().to_vec()),
            ],
            ..ImageSpec::default()
        };
        let error = MappedImage::new(&zero_image.build(), 0x0040_0000).expect_err("zero size");
        assert_eq!(error.message(), "image size exceeds the manual-map budget");
        let bad_headers = ImageSpec {
            writes: vec![
                (0x96, 0x2000_u16.to_le_bytes().to_vec()),
                (0xD4, 0x5000_u32.to_le_bytes().to_vec()),
            ],
            ..ImageSpec::default()
        };
        let error = MappedImage::new(&bad_headers.build(), 0x0040_0000).expect_err("headers");
        assert_eq!(error.message(), "invalid PE header extent");
    }

    #[test]
    fn rejects_non_dll_and_unknown_machine() {
        let not_dll = ImageSpec {
            writes: vec![(0x96, 0_u16.to_le_bytes().to_vec())],
            ..ImageSpec::default()
        };
        let error = MappedImage::new(&not_dll.build(), 0x0040_0000).expect_err("not a dll");
        assert_eq!(error.message(), "the selected image is not a DLL");
        let arm = ImageSpec {
            machine: 0xAA64,
            ..ImageSpec::default()
        };
        let error = MappedImage::new(&arm.build(), 0x0040_0000).expect_err("machine");
        assert_eq!(
            error.message(),
            "manual mapping requires a PE32 i386 or PE32+ amd64 DLL"
        );
    }

    #[test]
    fn maps_pe32_plus_and_dir64_entries() {
        let file = test_image::pe32_plus_file(0x0000_0001_8000_0000, true);
        let image = MappedImage::new(&file, 0x0000_0001_9000_0000).expect("x64 mapped");
        assert!(image.pe.is_64_bit());
        // The DIR64 entry written by the fixture relocated by the delta.
        let at = test_image::PE32_PLUS_RELOC_TARGET as usize;
        assert_eq!(
            read_u64(&image.bytes, at).expect("relocated"),
            0x0000_0001_9000_1234
        );
    }

    #[test]
    fn rejects_wrong_bitness_relocation_types() {
        // Type 3 (HIGHLOW) is invalid in a 64-bit image.
        let file = test_image::pe32_plus_file(0x0000_0001_8000_0000, false);
        let error = MappedImage::new(&file, 0x0000_0001_9000_0000).expect_err("highlow in x64");
        assert_eq!(error.message(), "unsupported relocation type 3");
        // Type 10 (DIR64) is invalid in a 32-bit image.
        let mut image = MappedImage::new(&dll_file(), 0x0040_0000).expect("x86 mapped");
        let reloc_rva = 0x600100_u32;
        write_u32(&mut image.bytes, reloc_rva as usize, 0x600000).expect("page");
        write_u32(&mut image.bytes, reloc_rva as usize + 4, 10).expect("block size");
        image.bytes[reloc_rva as usize + 8..reloc_rva as usize + 10]
            .copy_from_slice(&0xA200_u16.to_le_bytes());
        image.pe.data_directories[DIRECTORY_RELOCATION].rva = reloc_rva;
        image.pe.data_directories[DIRECTORY_RELOCATION].size = 10;
        image.pe.image_base = 0x1000_0000;
        image.base = 0x1100_0000;
        let error = image.apply_relocations().expect_err("dir64 in x86");
        assert_eq!(error.message(), "unsupported relocation type 10");
    }

    #[test]
    fn reads_the_pe32_plus_tls_directory() {
        let mut file = test_image::pe32_plus_file(0x0000_0001_8000_0000, true);
        // TLS directory 9 in the PE32+ optional header (directories at +112).
        let directories = 0x98 + 112;
        let tls = directories + DIRECTORY_TLS * 8;
        let tls_rva = test_image::PE32_PLUS_TLS_RVA;
        test_image::put(&mut file, tls, &tls_rva.to_le_bytes());
        test_image::put(&mut file, tls + 4, &40_u32.to_le_bytes());
        let base = test_image::PE32_PLUS_TLS_RVA as usize - test_image::RSRC_RVA as usize
            + test_image::RSRC_RAW;
        test_image::put(
            &mut file,
            base + 16,
            &0x0000_0001_8010_0000_u64.to_le_bytes(),
        );
        test_image::put(
            &mut file,
            base + 24,
            &0x0000_0001_8020_0000_u64.to_le_bytes(),
        );
        let image = MappedImage::new(&file, 0x0000_0001_8000_0000).expect("x64 mapped");
        let tls = image.tls().expect("tls").expect("present");
        assert_eq!(
            tls,
            TlsInfo {
                index_address: 0x0000_0001_8010_0000,
                callbacks: 0x0000_0001_8020_0000,
            }
        );
    }

    #[test]
    fn rejects_truncated_tls_directories_per_form() {
        let mut image = MappedImage::new(&dll_file(), 0x0040_0000).expect("mapped");
        image.pe.data_directories[DIRECTORY_TLS].rva = 0x5e2000;
        image.pe.data_directories[DIRECTORY_TLS].size = 23;
        let error = image.tls().expect_err("truncated 32-bit");
        assert_eq!(error.message(), "truncated 32-bit TLS directory");
        image.pe.machine = Machine::Amd64;
        image.pe.is_64_bit = true;
        image.pe.data_directories[DIRECTORY_TLS].size = 39;
        let error = image.tls().expect_err("truncated 64-bit");
        assert_eq!(error.message(), "truncated 64-bit TLS directory");
        image.pe.data_directories[DIRECTORY_TLS].size = 0;
        assert_eq!(image.tls().expect("no tls"), None);
    }

    #[test]
    fn tls_rva_near_the_address_ceiling_errors_instead_of_panicking() {
        let mut image = MappedImage::new(&dll_file(), 0x0040_0000).expect("mapped");
        image.pe.data_directories[DIRECTORY_TLS].rva = u32::MAX - 8;
        image.pe.data_directories[DIRECTORY_TLS].size = 24;
        assert!(image.tls().is_err());
        image.pe.machine = Machine::Amd64;
        image.pe.is_64_bit = true;
        image.pe.data_directories[DIRECTORY_TLS].size = 40;
        assert!(image.tls().is_err());
    }

    #[test]
    fn section_protection_covers_all_flag_combinations() {
        let section = |characteristics: u32| Section {
            raw_name: *b".test\0\0\0",
            virtual_size: 0x1000,
            virtual_address: 0x1000,
            size_of_raw_data: 0x1000,
            pointer_to_raw_data: 0x200,
            characteristics,
        };
        assert_eq!(
            section_protection(&section(0xE000_0000)),
            SectionProtection::ExecuteReadWrite
        );
        assert_eq!(
            section_protection(&section(0x6000_0000)),
            SectionProtection::ExecuteRead
        );
        assert_eq!(
            section_protection(&section(0x2000_0000)),
            SectionProtection::Execute
        );
        assert_eq!(
            section_protection(&section(0xC000_0000)),
            SectionProtection::ReadWrite
        );
        assert_eq!(
            section_protection(&section(0x4000_0000)),
            SectionProtection::ReadOnly
        );
        assert_eq!(
            section_protection(&section(0x8000_0000)),
            SectionProtection::WriteCopy
        );
        assert_eq!(
            section_protection(&section(0x0000_0000)),
            SectionProtection::NoAccess
        );
    }

    #[test]
    fn import_plan_resolves_names_and_ordinals() {
        let file = test_image::with_imports();
        let image = MappedImage::new(&file, 0x0040_0000).expect("mapped");
        let plans = import_plan(&image).expect("import plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].dll, "KERNEL32.dll");
        assert_eq!(plans[0].entries.len(), 2);
        assert_eq!(
            plans[0].entries[0],
            ImportEntry {
                iat_offset: test_image::IMPORT_IAT_RVA,
                kind: ImportKind::Ordinal(5),
            }
        );
        assert_eq!(
            plans[0].entries[1],
            ImportEntry {
                iat_offset: test_image::IMPORT_IAT_RVA + 4,
                kind: ImportKind::Named("ExitProcess".to_owned()),
            }
        );
    }

    #[test]
    fn import_plan_handles_pe32_plus_thunks() {
        let file = test_image::pe32_plus_with_imports();
        let image = MappedImage::new(&file, 0x0000_0001_8000_0000).expect("x64 mapped");
        let plans = import_plan(&image).expect("import plan");
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].dll, "KERNEL32.dll");
        assert_eq!(plans[0].entries.len(), 2);
        assert_eq!(
            plans[0].entries[0],
            ImportEntry {
                iat_offset: test_image::IMPORT_IAT_RVA,
                kind: ImportKind::Ordinal(5),
            }
        );
        assert_eq!(
            plans[0].entries[1],
            ImportEntry {
                iat_offset: test_image::IMPORT_IAT_RVA + 8,
                kind: ImportKind::Named("ExitProcess".to_owned()),
            }
        );
    }

    #[test]
    fn rejects_incoherent_machine_and_optional_header() {
        // Both incoherent pairs are rejected: memdiver-image rejects them at
        // parse (its optional-header magic check), and MappedImage::new keeps
        // a machine/magic coherence match as defence in depth below it. The
        // contract is "rejected", not which layer's message names it.
        let incoherent = ImageSpec {
            machine: 0x8664,
            ..ImageSpec::default()
        };
        assert!(MappedImage::new(&incoherent.build(), 0x0040_0000).is_err());
        let mut file = test_image::pe32_plus_file(0x0000_0001_8000_0000, true);
        test_image::put(&mut file, 0x84, &0x014C_u16.to_le_bytes());
        assert!(MappedImage::new(&file, 0x0000_0001_8000_0000).is_err());
    }

    #[test]
    fn import_plan_rejects_malformed_tables() {
        // No import directory at all.
        let image = MappedImage::new(&dll_file(), 0x0040_0000).expect("mapped");
        let error = import_plan(&image).expect_err("no imports");
        assert_eq!(error.message(), "the runtime has no import directory");

        // A descriptor row that is not terminated inside the directory.
        let mut file = test_image::with_imports();
        let directories = 0x98 + 96;
        let import = directories + DIRECTORY_IMPORT * 8;
        test_image::put(&mut file, import + 4, &4_u32.to_le_bytes());
        let image = MappedImage::new(&file, 0x0040_0000).expect("mapped");
        let error = import_plan(&image).expect_err("unterminated descriptors");
        assert_eq!(error.message(), "unterminated import descriptor table");

        // A thunk row without its terminating zero entry.
        let image =
            MappedImage::new(&test_image::with_unterminated_thunk(), 0x0040_0000).expect("mapped");
        let error = import_plan(&image).expect_err("unterminated thunk");
        assert_eq!(
            error.message(),
            "unterminated import thunk for KERNEL32.dll"
        );
    }

    #[test]
    fn read_and_write_helpers_reject_out_of_range_offsets() {
        let mut bytes = vec![0_u8; 8];
        assert!(read_u32(&bytes, 5).is_err());
        assert!(write_u32(&mut bytes, 5, 0).is_err());
        assert!(read_u64(&bytes, 1).is_err());
        assert!(write_u64(&mut bytes, 1, 0).is_err());
        assert!(read_u32(&bytes, usize::MAX).is_err());
        assert!(read_u64(&bytes, usize::MAX).is_err());
    }
}
