use goblin::elf::dynamic::{DF_1_NOW, DF_BIND_NOW, DT_BIND_NOW};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK, PT_LOAD, PT_NOTE};
use goblin::elf::reloc::{
    R_386_GLOB_DAT, R_386_JMP_SLOT, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_ARM_GLOB_DAT,
    R_ARM_JUMP_SLOT, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT,
};
use goblin::elf::sym::st_type;
use goblin::elf::{header, section_header, Elf, RelocSection};
use goblin::Object;
use std::collections::HashMap;
use std::fs;

// ===========================================================================
// ELF/PE SYMBOL RESOLUTION - PWNTOOLS-STYLE BINARY CONTEXT
// ===========================================================================

/// Minimal owned ELF header fields preserved on `ElfContext.elf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfHeaderInfo {
    pub e_machine: u16,
    pub e_type: u16,
    pub e_flags: u32,
}

/// Owned ELF metadata preserved on `ElfContext.elf` without leaking the backing buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfMetadata {
    pub entry: u64,
    pub is_64: bool,
    pub little_endian: bool,
    pub header: ElfHeaderInfo,
}

/// RELRO protection level reported by ELF security analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelroLevel {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoadSegment {
    file_offset: u64,
    file_size: u64,
    vaddr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SectionFileRange {
    file_offset: u64,
    file_size: u64,
    vaddr: u64,
}

/// ELF binary context with symbol resolution
#[derive(Debug, Clone)]
pub struct ElfContext {
    pub path: String,
    pub elf: ElfMetadata,
    pub base_addr: u64,
    pub symbols: HashMap<String, u64>,
    pub plt: HashMap<String, u64>,
    pub got: HashMap<String, u64>,
    pub sections: HashMap<String, (u64, u64)>, // name -> (addr, size)

    // Security features
    pub nx: bool,
    pub pie: bool,
    pub canary: bool,
    pub relro: bool,
    pub full_relro: bool,
    pub fortify: bool,

    /// The GNU build ID from the ELF notes, as lower-case hex, when the file
    /// carries one. It identifies the exact build of a shared library, which
    /// is what decides whether a catalogued offset table applies to it.
    pub build_id: Option<String>,

    load_segments: Vec<LoadSegment>,
    section_file_ranges: Vec<SectionFileRange>,
    raw_bytes: Vec<u8>,
}

/// Read the GNU build ID from an ELF image, as lower-case hex.
///
/// The build ID lives in a note: three 32-bit fields (name size, description
/// size, type), then the name padded to four bytes and the description padded
/// to four bytes. Only note type 3 named `GNU` is the build ID. Section
/// headers are tried first because the section names itself; when a file has
/// no section headers, the `PT_NOTE` segments are scanned.
pub fn read_gnu_build_id(buffer: &[u8], elf: &Elf) -> Option<String> {
    for sh in &elf.section_headers {
        if sh.sh_type != section_header::SHT_NOTE {
            continue;
        }
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        if name != ".note.gnu.build-id" {
            continue;
        }
        let start = sh.sh_offset as usize;
        let end = start.checked_add(sh.sh_size as usize)?;
        if let Some(id) = parse_build_id_notes(buffer.get(start..end)?, elf.little_endian) {
            return Some(id);
        }
    }

    for ph in &elf.program_headers {
        if ph.p_type != PT_NOTE {
            continue;
        }
        let start = ph.p_offset as usize;
        let end = start.checked_add(ph.p_filesz as usize)?;
        if let Some(id) = buffer
            .get(start..end)
            .and_then(|notes| parse_build_id_notes(notes, elf.little_endian))
        {
            return Some(id);
        }
    }

    None
}

fn parse_build_id_notes(notes: &[u8], little_endian: bool) -> Option<String> {
    let read_u32 = |bytes: &[u8]| -> Option<u32> {
        let word: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        Some(if little_endian {
            u32::from_le_bytes(word)
        } else {
            u32::from_be_bytes(word)
        })
    };

    let mut pos = 0usize;
    while pos + 12 <= notes.len() {
        let namesz = read_u32(&notes[pos..])? as usize;
        let descsz = read_u32(&notes[pos + 4..])? as usize;
        let note_type = read_u32(&notes[pos + 8..])?;

        let name_start = pos + 12;
        let name_end = name_start.checked_add(namesz)?;
        // The name field is padded to four bytes, and `namesz` already counts
        // the trailing NUL, so the description starts one padded name along.
        let desc_start = name_start.checked_add(align4(namesz))?;
        let desc_end = desc_start.checked_add(descsz)?;
        if desc_end > notes.len() {
            return None;
        }

        // Note type 3 is NT_GNU_BUILD_ID; the name carries the `GNU` owner
        // with its trailing NUL.
        let owner = notes.get(name_start..name_end)?;
        if note_type == 3 && owner.strip_suffix(&[0u8]).unwrap_or(owner) == b"GNU" {
            let desc = notes.get(desc_start..desc_end)?;
            let mut hex = String::with_capacity(desc.len() * 2);
            for byte in desc {
                use std::fmt::Write as _;
                let _ = write!(hex, "{:02x}", byte);
            }
            return Some(hex);
        }

        pos = desc_end.checked_add(align4(descsz))?;
    }

    None
}

fn align4(value: usize) -> usize {
    value.wrapping_add(3) & !3
}

impl ElfContext {
    /// Load an ELF binary and parse all symbols
    ///
    /// # Example
    /// ```no_run
    /// # use talon::elf_tools::ElfContext;
    /// # fn main() -> Result<(), String> {
    /// let elf = ElfContext::load("./vulnerable")?;
    /// let main_addr = elf.symbols.get("main");
    /// let puts_plt = elf.plt.get("puts");
    /// # Ok(())
    /// # }
    /// ```
    pub fn load(path: &str) -> Result<Self, String> {
        log::info!("Loading ELF binary: {}", path);

        let buffer = fs::read(path).map_err(|e| format!("Failed to read file: {}", e))?;
        Self::from_bytes(path, buffer)
    }

    pub(crate) fn from_bytes(path: &str, buffer: Vec<u8>) -> Result<Self, String> {
        let obj = Object::parse(&buffer).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        match obj {
            Object::Elf(elf) => {
                let mut symbols = HashMap::new();
                let mut plt = HashMap::new();
                let mut got = HashMap::new();
                let mut sections = HashMap::new();
                let mut section_file_ranges = Vec::new();
                let mut canary = false;
                let mut fortify = false;

                // Parse static symbols (keep non-zero values in symbol map; check security markers regardless of value)
                for sym in &elf.syms {
                    if let Some(name) = elf.strtab.get_at(sym.st_name) {
                        if !name.is_empty() {
                            if is_canary_symbol(name) {
                                canary = true;
                            }
                            if is_fortify_symbol(name) {
                                fortify = true;
                            }
                            if sym.st_value > 0 {
                                symbols.insert(name.to_string(), sym.st_value);
                            }
                        }
                    }
                }

                // Parse dynamic symbols (dynamic imports have st_value == 0; check canary/fortify before filtering)
                for sym in &elf.dynsyms {
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                        if !name.is_empty() {
                            if is_canary_symbol(name) {
                                canary = true;
                            }
                            if is_fortify_symbol(name) {
                                fortify = true;
                            }
                            if sym.st_value > 0 {
                                symbols.insert(name.to_string(), sym.st_value);
                            }
                        }
                    }
                }

                // Collect sections and identify PLT section layout (.plt.sec preferred over .plt)
                let mut plt_sec_layout: Option<(u64, u64, u64, u64)> = None;
                let mut plt_layout: Option<(u64, u64, u64, u64)> = None;

                for sh in &elf.section_headers {
                    if sh.sh_type != section_header::SHT_NOBITS && sh.sh_size > 0 && sh.sh_addr > 0
                    {
                        section_file_ranges.push(SectionFileRange {
                            file_offset: sh.sh_offset,
                            file_size: sh.sh_size,
                            vaddr: sh.sh_addr,
                        });
                    }
                    if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) {
                        sections.insert(name.to_string(), (sh.sh_addr, sh.sh_size));
                        if name == ".plt.sec" && sh.sh_addr > 0 && sh.sh_size > 0 {
                            let stride =
                                default_plt_entry_size(elf.header.e_machine, sh.sh_entsize);
                            plt_sec_layout = Some((sh.sh_addr, sh.sh_size, 0, stride));
                        } else if name == ".plt" && sh.sh_addr > 0 && sh.sh_size > 0 {
                            let header_sz = default_plt_header_size(elf.header.e_machine);
                            let stride =
                                default_plt_entry_size(elf.header.e_machine, sh.sh_entsize);
                            plt_layout = Some((sh.sh_addr, sh.sh_size, header_sz, stride));
                        }
                    }
                }

                let active_plt = plt_sec_layout.or(plt_layout);

                // Resolve PLT and GOT via DT_JMPREL (`elf.pltrelocs`) first, then section `.rela.plt`/`.rel.plt` fallback.
                let plt_relocs: Vec<_> = if !elf.pltrelocs.is_empty() {
                    elf.pltrelocs.iter().collect()
                } else if let Some(sh_relocs) = find_plt_shdr_relocs(&elf) {
                    sh_relocs.iter().collect()
                } else {
                    Vec::new()
                };

                for (idx, reloc) in plt_relocs.into_iter().enumerate() {
                    if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
                        if let Some(sym_name) = elf.dynstrtab.get_at(sym.st_name) {
                            if !sym_name.is_empty() {
                                if reloc.r_offset > 0 {
                                    got.entry(sym_name.to_string()).or_insert(reloc.r_offset);
                                }
                                if let Some((plt_base, plt_size, header_sz, stride)) = active_plt {
                                    if let Some(entry_off) = (idx as u64)
                                        .checked_mul(stride)
                                        .and_then(|o| header_sz.checked_add(o))
                                    {
                                        if entry_off < plt_size {
                                            plt.entry(sym_name.to_string()).or_insert_with(|| {
                                                plt_base.saturating_add(entry_off)
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Also resolve GOT-bound dynamic relocations (e.g., `-fno-plt` R_*_GLOB_DAT)
                for reloc in elf.dynrelas.iter().chain(elf.dynrels.iter()) {
                    if reloc.r_offset == 0 || reloc.r_sym == 0 {
                        continue;
                    }
                    if !is_got_data_reloc(elf.header.e_machine, reloc.r_type) {
                        continue;
                    }
                    if let Some(sym) = elf.dynsyms.get(reloc.r_sym) {
                        if let Some(sym_name) = elf.dynstrtab.get_at(sym.st_name) {
                            if !sym_name.is_empty()
                                && st_type(sym.st_info) != goblin::elf::sym::STT_SECTION
                            {
                                got.entry(sym_name.to_string()).or_insert(reloc.r_offset);
                            }
                        }
                    }
                }

                // Detect security features
                let nx = elf
                    .program_headers
                    .iter()
                    .any(|ph| ph.p_type == PT_GNU_STACK && (ph.p_flags & PF_X) == 0);

                let pie = elf.header.e_type == header::ET_DYN;

                let relro = elf
                    .program_headers
                    .iter()
                    .any(|ph| ph.p_type == PT_GNU_RELRO);

                let bind_now = elf.dynamic.as_ref().is_some_and(|dynamic| {
                    (dynamic.info.flags & DF_BIND_NOW) != 0
                        || (dynamic.info.flags_1 & DF_1_NOW) != 0
                        || dynamic.dyns.iter().any(|d| d.d_tag == DT_BIND_NOW)
                });
                let full_relro = relro && bind_now;

                let load_segments: Vec<LoadSegment> = elf
                    .program_headers
                    .iter()
                    .filter(|ph| ph.p_type == PT_LOAD && ph.p_filesz > 0)
                    .map(|ph| LoadSegment {
                        file_offset: ph.p_offset,
                        file_size: ph.p_filesz,
                        vaddr: ph.p_vaddr,
                    })
                    .collect();

                let metadata = ElfMetadata {
                    entry: elf.entry,
                    is_64: elf.is_64,
                    little_endian: elf.little_endian,
                    header: ElfHeaderInfo {
                        e_machine: elf.header.e_machine,
                        e_type: elf.header.e_type,
                        e_flags: elf.header.e_flags,
                    },
                };

                let build_id = read_gnu_build_id(&buffer, &elf);

                log::info!(
                    "Loaded ELF: {} symbols, {} PLT entries, {} GOT entries",
                    symbols.len(),
                    plt.len(),
                    got.len()
                );
                log::info!(
                    "Security: NX={}, PIE={}, Canary={}, RELRO={} (Full={}), FORTIFY={}",
                    nx,
                    pie,
                    canary,
                    relro,
                    full_relro,
                    fortify
                );

                Ok(ElfContext {
                    path: path.to_string(),
                    elf: metadata,
                    base_addr: 0,
                    symbols,
                    plt,
                    got,
                    sections,
                    nx,
                    pie,
                    canary,
                    relro,
                    full_relro,
                    fortify,
                    build_id,
                    load_segments,
                    section_file_ranges,
                    raw_bytes: buffer,
                })
            }
            _ => Err("Not an ELF file".to_string()),
        }
    }

    /// Get a symbol address by name
    pub fn symbol(&self, name: &str) -> Option<u64> {
        self.symbols.get(name).copied()
    }

    /// Get a PLT entry address
    pub fn plt_addr(&self, name: &str) -> Option<u64> {
        self.plt.get(name).copied()
    }

    /// Get a GOT entry address
    pub fn got_addr(&self, name: &str) -> Option<u64> {
        self.got.get(name).copied()
    }

    /// Get section info
    pub fn section(&self, name: &str) -> Option<(u64, u64)> {
        self.sections.get(name).copied()
    }

    /// Start and size of the uninitialised data section (`.bss`).
    ///
    /// Returns `None` when the file has no `.bss`, instead of an address that
    /// does not belong to a section.
    pub fn bss(&self) -> Option<(u64, u64)> {
        self.section(".bss")
    }

    /// Bytes of the image that hold `vaddr`, up to `len` of them.
    ///
    /// The slice is bounded by the containing `PT_LOAD` segment and by the
    /// file itself, so a read near a segment end returns what is there rather
    /// than past it.
    pub fn read_vaddr(&self, vaddr: u64, len: usize) -> Option<&[u8]> {
        for seg in &self.load_segments {
            let seg_start = seg.vaddr;
            let seg_end = seg.vaddr.saturating_add(seg.file_size);
            if vaddr < seg_start || vaddr >= seg_end {
                continue;
            }
            let delta = (vaddr - seg_start) as usize;
            let file_start = (seg.file_offset as usize).checked_add(delta)?;
            if file_start >= self.raw_bytes.len() {
                return None;
            }
            let file_end = (seg.file_offset as usize)
                .checked_add(seg.file_size as usize)?
                .min(self.raw_bytes.len())
                .min(file_start.saturating_add(len));
            return self.raw_bytes.get(file_start..file_end);
        }
        None
    }

    /// Find all virtual addresses of a string mapped through `PT_LOAD` segments
    pub fn find_string(&self, search: &str) -> Vec<u64> {
        let mut results = Vec::new();
        let search_bytes = search.as_bytes();
        if search_bytes.is_empty() {
            return results;
        }

        let owned_fallback;
        let data: &[u8] = if !self.raw_bytes.is_empty() {
            &self.raw_bytes
        } else if let Ok(bytes) = std::fs::read(&self.path) {
            owned_fallback = bytes;
            &owned_fallback
        } else {
            return results;
        };

        for (offset, window) in data.windows(search_bytes.len()).enumerate() {
            if window != search_bytes {
                continue;
            }
            let file_off = offset as u64;
            let file_end = file_off.saturating_add(search_bytes.len() as u64);

            if let Some(vaddr) = self.file_range_to_vaddr(file_off, file_end) {
                if !results.contains(&vaddr) {
                    results.push(vaddr);
                }
            }
        }

        if results.is_empty() {
            log::warn!("String '{}' not found in binary", search);
        } else {
            results.sort_unstable();
            results.dedup();
        }
        results
    }

    fn file_range_to_vaddr(&self, file_start: u64, file_end: u64) -> Option<u64> {
        for seg in &self.load_segments {
            let seg_end = seg.file_offset.saturating_add(seg.file_size);
            if file_start >= seg.file_offset && file_end <= seg_end {
                let delta = file_start - seg.file_offset;
                return Some(
                    self.base_addr
                        .saturating_add(seg.vaddr)
                        .saturating_add(delta),
                );
            }
        }
        if self.load_segments.is_empty() {
            for sec in &self.section_file_ranges {
                let sec_end = sec.file_offset.saturating_add(sec.file_size);
                if file_start >= sec.file_offset && file_end <= sec_end {
                    let delta = file_start - sec.file_offset;
                    return Some(
                        self.base_addr
                            .saturating_add(sec.vaddr)
                            .saturating_add(delta),
                    );
                }
            }
        }
        None
    }

    /// Return structured RELRO status (`None`, `Partial`, or `Full`).
    pub fn relro_level(&self) -> RelroLevel {
        if self.full_relro {
            RelroLevel::Full
        } else if self.relro {
            RelroLevel::Partial
        } else {
            RelroLevel::None
        }
    }

    /// Get entry point
    pub fn entry(&self) -> u64 {
        self.elf.entry
    }

    /// Check if binary is 64-bit
    pub fn is_64bit(&self) -> bool {
        self.elf.is_64
    }

    /// Get architecture
    /// The architecture, spelled the way the rest of Talon spells it.
    ///
    /// `Elf(...)`, the exploit block and the ROP engine all say `x86_64`, so a
    /// report from this method says the same thing and two answers about one
    /// binary cannot disagree.
    pub fn arch(&self) -> String {
        match self.elf.header.e_machine {
            header::EM_X86_64 => "x86_64".to_string(),
            header::EM_386 => "i386".to_string(),
            header::EM_ARM => "arm".to_string(),
            header::EM_AARCH64 => "aarch64".to_string(),
            header::EM_RISCV => "riscv".to_string(),
            other => format!("machine 0x{:x}", other),
        }
    }

    /// Display checksec-style security info
    pub fn checksec(&self) -> String {
        let relro_str = match self.relro_level() {
            RelroLevel::Full => "Full RELRO",
            RelroLevel::Partial => "Partial RELRO",
            RelroLevel::None => "No RELRO",
        };
        format!(
            "Arch:     {}\n\
             RELRO:    {}\n\
             Stack:    {}\n\
             NX:       {}\n\
             PIE:      {}\n\
             FORTIFY:  {}",
            self.arch(),
            relro_str,
            if self.canary {
                "Canary found"
            } else {
                "No canary"
            },
            if self.nx { "NX enabled" } else { "NX disabled" },
            if self.pie { "PIE enabled" } else { "No PIE" },
            if self.fortify { "Enabled" } else { "No" }
        )
    }
}

fn is_canary_symbol(name: &str) -> bool {
    name == "__stack_chk_fail"
        || name.starts_with("__stack_chk_fail@")
        || name == "__stack_chk_guard"
        || name.starts_with("__stack_chk_guard@")
        || name == "__intel_security_cookie"
}

fn is_fortify_symbol(name: &str) -> bool {
    let base = name.split('@').next().unwrap_or(name);
    !base.starts_with("__stack_chk_") && base.ends_with("_chk")
}

fn default_plt_header_size(e_machine: u16) -> u64 {
    match e_machine {
        header::EM_AARCH64 | header::EM_RISCV => 32,
        header::EM_ARM => 20,
        _ => 16,
    }
}

fn default_plt_entry_size(e_machine: u16, sh_entsize: u64) -> u64 {
    if sh_entsize > 0 {
        sh_entsize
    } else if e_machine == header::EM_ARM {
        12
    } else {
        16
    }
}

fn find_plt_shdr_relocs<'a>(elf: &'a Elf<'a>) -> Option<&'a RelocSection<'a>> {
    for (sh_idx, relocs) in &elf.shdr_relocs {
        if let Some(sh) = elf.section_headers.get(*sh_idx) {
            if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) {
                if name == ".rela.plt" || name == ".rel.plt" {
                    return Some(relocs);
                }
            }
        }
    }
    None
}

fn is_got_data_reloc(e_machine: u16, r_type: u32) -> bool {
    match e_machine {
        header::EM_X86_64 => r_type == R_X86_64_GLOB_DAT || r_type == R_X86_64_JUMP_SLOT,
        header::EM_386 => r_type == R_386_GLOB_DAT || r_type == R_386_JMP_SLOT,
        header::EM_AARCH64 => r_type == R_AARCH64_GLOB_DAT || r_type == R_AARCH64_JUMP_SLOT,
        header::EM_ARM => r_type == R_ARM_GLOB_DAT || r_type == R_ARM_JUMP_SLOT,
        _ => false,
    }
}

// ----------------------------------------------------------------------------
// HELPER FUNCTIONS
// ----------------------------------------------------------------------------

/// Quick load an ELF file
pub fn elf(path: &str) -> Result<ElfContext, String> {
    ElfContext::load(path)
}

/// Display all symbols
pub fn list_symbols(ctx: &ElfContext) {
    println!("Symbols ({}):", ctx.symbols.len());
    let mut syms: Vec<_> = ctx.symbols.iter().collect();
    syms.sort_by_key(|(_, addr)| **addr);
    for (name, addr) in syms {
        println!("  0x{:016x}  {}", addr, name);
    }
}

/// Display PLT entries
pub fn list_plt(ctx: &ElfContext) {
    println!("PLT ({}):", ctx.plt.len());
    let mut entries: Vec<_> = ctx.plt.iter().collect();
    entries.sort_by_key(|(_, addr)| **addr);
    for (name, addr) in entries {
        println!("  0x{:016x}  {}", addr, name);
    }
}

/// Display GOT entries
pub fn list_got(ctx: &ElfContext) {
    println!("GOT ({}):", ctx.got.len());
    let mut entries: Vec<_> = ctx.got.iter().collect();
    entries.sort_by_key(|(_, addr)| **addr);
    for (name, addr) in entries {
        println!("  0x{:016x}  {}", addr, name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use goblin::elf::dynamic::{
        DT_FLAGS_1, DT_JMPREL, DT_NULL, DT_PLTREL, DT_PLTRELSZ, DT_RELA, DT_STRSZ, DT_STRTAB,
        DT_SYMENT, DT_SYMTAB,
    };
    use goblin::elf::program_header::{PF_R, PF_W, PT_DYNAMIC};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[derive(Clone, Copy)]
    enum RelroMode {
        None,
        Partial,
        FullNowFlag,
        FullDtBindNow,
    }

    fn build_synthetic_elf(
        relro_mode: RelroMode,
        include_canary: bool,
        include_fortify: bool,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x3000];

        // String table at 0x2100 (VA 0x602100)
        let mut dynstr = Vec::new();
        dynstr.push(0);
        let off_unused = dynstr.len() as u32;
        dynstr.extend_from_slice(b"__unused_sym\0");
        let off_canary = dynstr.len() as u32;
        if include_canary {
            dynstr.extend_from_slice(b"__stack_chk_fail\0");
        }
        let off_puts = dynstr.len() as u32;
        dynstr.extend_from_slice(b"puts\0");
        let off_fortify = dynstr.len() as u32;
        if include_fortify {
            dynstr.extend_from_slice(b"__printf_chk\0");
        }
        buf[0x2100..0x2100 + dynstr.len()].copy_from_slice(&dynstr);

        // .dynsym at 0x2180 (VA 0x602180)
        let write_sym = |b: &mut [u8], idx: usize, st_name: u32, st_info: u8, st_value: u64| {
            let off = 0x2180 + idx * 24;
            b[off..off + 4].copy_from_slice(&st_name.to_le_bytes());
            b[off + 4] = st_info;
            b[off + 8..off + 16].copy_from_slice(&st_value.to_le_bytes());
        };
        let global_func = (1u8 << 4) | 2u8; // STB_GLOBAL | STT_FUNC
        write_sym(&mut buf, 1, off_unused, global_func, 0);
        let mut sym_idx = 2usize;
        let canary_sym_idx = if include_canary {
            let idx = sym_idx;
            write_sym(&mut buf, idx, off_canary, global_func, 0);
            sym_idx += 1;
            Some(idx as u64)
        } else {
            None
        };
        let puts_sym_idx = sym_idx as u64;
        write_sym(&mut buf, sym_idx, off_puts, global_func, 0);
        sym_idx += 1;
        let fortify_sym_idx = if include_fortify {
            let idx = sym_idx;
            write_sym(&mut buf, idx, off_fortify, global_func, 0);
            Some(idx as u64)
        } else {
            None
        };

        // .rela.plt at 0x2240 (VA 0x602240)
        let write_rela = |b: &mut [u8], idx: usize, r_offset: u64, r_sym: u64, r_type: u64| {
            let off = 0x2240 + idx * 24;
            b[off..off + 8].copy_from_slice(&r_offset.to_le_bytes());
            let r_info = (r_sym << 32) | (r_type & 0xffff_ffff);
            b[off + 8..off + 16].copy_from_slice(&r_info.to_le_bytes());
        };
        write_rela(
            &mut buf,
            0,
            0x603040,
            puts_sym_idx,
            R_X86_64_JUMP_SLOT as u64,
        );
        let mut rela_count = 1usize;
        if let Some(c_idx) = canary_sym_idx {
            write_rela(
                &mut buf,
                rela_count,
                0x603018,
                c_idx,
                R_X86_64_JUMP_SLOT as u64,
            );
            rela_count += 1;
        }
        if let Some(f_idx) = fortify_sym_idx {
            write_rela(
                &mut buf,
                rela_count,
                0x603028,
                f_idx,
                R_X86_64_JUMP_SLOT as u64,
            );
            rela_count += 1;
        }

        // .dynamic at 0x2000 (VA 0x602000)
        let mut dyn_entries = vec![
            (DT_STRTAB, 0x602100u64),
            (DT_STRSZ, dynstr.len() as u64),
            (DT_SYMTAB, 0x602180u64),
            (DT_SYMENT, 24u64),
            (DT_JMPREL, 0x602240u64),
            (DT_PLTRELSZ, (rela_count * 24) as u64),
            (DT_PLTREL, DT_RELA),
        ];
        match relro_mode {
            RelroMode::None | RelroMode::Partial => {}
            RelroMode::FullNowFlag => dyn_entries.push((DT_FLAGS_1, DF_1_NOW)),
            RelroMode::FullDtBindNow => dyn_entries.push((DT_BIND_NOW, 0)),
        }
        dyn_entries.push((DT_NULL, 0));
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let off = 0x2000 + i * 16;
            buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        // Put target string inside second PT_LOAD at file offset 0x2500 (VA 0x602500)
        // and duplicate at 0x2540 (VA 0x602540)
        buf[0x2500..0x2508].copy_from_slice(b"/bin/sh\0");
        buf[0x2540..0x2548].copy_from_slice(b"/bin/sh\0");

        // .shstrtab at 0x2700
        let mut shstr = vec![0u8];
        let sh_plt_name = shstr.len() as u32;
        shstr.extend_from_slice(b".plt\0");
        let sh_got_name = shstr.len() as u32;
        shstr.extend_from_slice(b".got.plt\0");
        let sh_strtab_name = shstr.len() as u32;
        shstr.extend_from_slice(b".shstrtab\0");
        buf[0x2700..0x2700 + shstr.len()].copy_from_slice(&shstr);

        // ELF Header
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&header::ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&header::EM_X86_64.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[40..48].copy_from_slice(&0x2800u64.to_le_bytes()); // e_shoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize

        let has_relro = !matches!(relro_mode, RelroMode::None);
        let phnum: u16 = if has_relro { 5 } else { 4 };
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

        let write_phdr = |b: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_off: u64,
                          p_vaddr: u64,
                          p_sz: u64| {
            let off = 64 + idx * 56;
            b[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
            b[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&p_off.to_le_bytes());
            b[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 32..off + 40].copy_from_slice(&p_sz.to_le_bytes());
            b[off + 40..off + 48].copy_from_slice(&p_sz.to_le_bytes());
            b[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };

        write_phdr(&mut buf, 0, PT_LOAD, PF_R | PF_X, 0x0000, 0x400000, 0x1800);
        write_phdr(&mut buf, 1, PT_LOAD, PF_R | PF_W, 0x2000, 0x602000, 0x0700);
        write_phdr(
            &mut buf,
            2,
            PT_DYNAMIC,
            PF_R | PF_W,
            0x2000,
            0x602000,
            (dyn_entries.len() * 16) as u64,
        );
        write_phdr(&mut buf, 3, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0);
        if has_relro {
            write_phdr(&mut buf, 4, PT_GNU_RELRO, PF_R, 0x2000, 0x602000, 0x0300);
        }

        let write_shdr = |b: &mut [u8],
                          idx: usize,
                          sh_name: u32,
                          sh_type: u32,
                          sh_flags: u64,
                          sh_addr: u64,
                          sh_off: u64,
                          sh_size: u64,
                          sh_entsize: u64| {
            let off = 0x2800 + idx * 64;
            b[off..off + 4].copy_from_slice(&sh_name.to_le_bytes());
            b[off + 4..off + 8].copy_from_slice(&sh_type.to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&sh_flags.to_le_bytes());
            b[off + 16..off + 24].copy_from_slice(&sh_addr.to_le_bytes());
            b[off + 24..off + 32].copy_from_slice(&sh_off.to_le_bytes());
            b[off + 32..off + 40].copy_from_slice(&sh_size.to_le_bytes());
            b[off + 56..off + 64].copy_from_slice(&sh_entsize.to_le_bytes());
        };
        write_shdr(&mut buf, 1, sh_plt_name, 1, 6, 0x401000, 0x1000, 0x60, 16);
        write_shdr(&mut buf, 2, sh_got_name, 1, 3, 0x603000, 0x2600, 0x60, 8);
        write_shdr(
            &mut buf,
            3,
            sh_strtab_name,
            3,
            0,
            0,
            0x2700,
            shstr.len() as u64,
            0,
        );

        buf
    }

    fn load_temp_elf(bytes: &[u8]) -> ElfContext {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "talon_elf_tools_test_{}_{}.elf",
            std::process::id(),
            id
        ));
        std::fs::write(&path, bytes).expect("write test elf");
        let _guard = TempFileGuard(path.clone());
        ElfContext::load(path.to_str().expect("utf-8 temp path")).expect("load synthetic elf")
    }

    #[test]
    fn test_rela_plt_resolution_canary_and_find_string_va() {
        let elf_bytes = build_synthetic_elf(RelroMode::Partial, true, false);
        let ctx = load_temp_elf(&elf_bytes);

        // Relocation-driven PLT/GOT ignores __unused_sym and preserves exact non-sequential r_offset
        assert_eq!(ctx.plt_addr("puts"), Some(0x401010));
        assert_eq!(ctx.plt_addr("__stack_chk_fail"), Some(0x401020));
        assert_eq!(ctx.plt_addr("__unused_sym"), None);
        assert_eq!(ctx.got_addr("puts"), Some(0x603040));
        assert_eq!(ctx.got_addr("__stack_chk_fail"), Some(0x603018));

        // Dynamic st_value == 0 canary must be detected, and must not false-trigger fortify
        assert!(ctx.canary);
        assert!(!ctx.fortify);
        assert!(ctx.nx);
        assert!(!ctx.pie);

        // File offsets 0x2500 / 0x2540 map through PT_LOAD (vaddr 0x602000 at off 0x2000) -> 0x602500, 0x602540
        // Also works even after TempFileGuard removed the backing file on disk.
        let addrs = ctx.find_string("/bin/sh");
        assert_eq!(addrs, vec![0x602500, 0x602540]);
    }

    #[test]
    fn test_relro_levels_and_fortify_detection() {
        let none_ctx = load_temp_elf(&build_synthetic_elf(RelroMode::None, false, true));
        assert!(!none_ctx.relro);
        assert!(!none_ctx.full_relro);
        assert_eq!(none_ctx.relro_level(), RelroLevel::None);
        assert!(none_ctx.checksec().contains("No RELRO"));
        assert!(!none_ctx.canary);
        assert!(none_ctx.fortify);

        let partial_ctx = load_temp_elf(&build_synthetic_elf(RelroMode::Partial, false, false));
        assert!(partial_ctx.relro);
        assert!(!partial_ctx.full_relro);
        assert_eq!(partial_ctx.relro_level(), RelroLevel::Partial);
        assert!(partial_ctx.checksec().contains("Partial RELRO"));

        let full_flag_ctx =
            load_temp_elf(&build_synthetic_elf(RelroMode::FullNowFlag, false, false));
        assert!(full_flag_ctx.relro);
        assert!(full_flag_ctx.full_relro);
        assert_eq!(full_flag_ctx.relro_level(), RelroLevel::Full);
        assert!(full_flag_ctx.checksec().contains("Full RELRO"));

        let full_dt_ctx =
            load_temp_elf(&build_synthetic_elf(RelroMode::FullDtBindNow, false, false));
        assert!(full_dt_ctx.relro);
        assert!(full_dt_ctx.full_relro);
        assert_eq!(full_dt_ctx.relro_level(), RelroLevel::Full);
    }
}
