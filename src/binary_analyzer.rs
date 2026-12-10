// In-process binary analysis.
//
// This module used to shell out to `file`, `checksec`, `readelf` and `nm` and,
// when those were missing (which is always on Windows), fall back to a fabricated
// report: base address 0x400000, a `.text` section that might not exist, and a
// `main` symbol at 0x400000. Every field below now comes from the object file
// itself through `goblin` and the crate's own ELF context, and a format the
// module cannot read is reported instead of guessed.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::path::Path;

use goblin::elf::header as elf_header;
use goblin::elf::section_header::{SHF_EXECINSTR, SHF_WRITE};
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use goblin::Object;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryAnalysis {
    pub architecture: String,
    pub os: String,
    pub bitness: usize,
    pub endianness: String,
    pub protections: BinaryProtections,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub entry_point: u64,
    pub base_address: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryProtections {
    pub nx: bool,
    pub pie: bool,
    pub relro: RelroLevel,
    pub canary: bool,
    pub aslr: bool,
    pub fortify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RelroLevel {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub permissions: String,
    pub is_writable: bool,
    pub is_executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub symbol_type: String,
    pub is_imported: bool,
}

pub struct BinaryAnalyzer;

impl BinaryAnalyzer {
    pub fn analyze(binary_path: &str) -> Result<BinaryAnalysis, String> {
        if !Path::new(binary_path).exists() {
            return Err(format!("Binary not found: {}", binary_path));
        }

        let bytes = std::fs::read(binary_path)
            .map_err(|e| format!("Failed to read '{}': {}", binary_path, e))?;

        match Object::parse(&bytes) {
            Ok(Object::Elf(elf)) => Self::analyze_elf(binary_path, &elf),
            Ok(Object::PE(pe)) => Self::analyze_pe(&pe),
            Ok(_) => Err(format!(
                "'{}' is not an ELF or PE image; only those two formats are analyzed in-process",
                binary_path
            )),
            Err(err) => {
                let detail = err.to_string();
                let detail = if detail.trim().is_empty() {
                    format!("{:?}", err)
                } else {
                    detail
                };
                Err(format!(
                    "'{}' could not be parsed as an object file: {}",
                    binary_path, detail
                ))
            }
        }
    }

    /// Reads everything from an ELF header, section table and symbol tables.
    ///
    /// The mitigation flags come from the crate's `ElfContext`, which already
    /// checks `PT_GNU_STACK`, `PT_GNU_RELRO`, `DF_1_NOW`, the dynamic canary
    /// symbol and `__*_chk` imports. Reusing it keeps one definition of "PIE" and
    /// "Full RELRO" in the codebase.
    fn analyze_elf(path: &str, elf: &goblin::elf::Elf<'_>) -> Result<BinaryAnalysis, String> {
        use crate::elf_tools::{ElfContext, RelroLevel as ContextRelro};

        let architecture = match elf.header.e_machine {
            elf_header::EM_X86_64 => "x86_64".to_string(),
            elf_header::EM_386 => "i386".to_string(),
            elf_header::EM_ARM => "arm".to_string(),
            elf_header::EM_AARCH64 => "aarch64".to_string(),
            elf_header::EM_RISCV => "riscv".to_string(),
            other => elf_header::machine_to_str(other).to_string(),
        };
        let os = if path.to_ascii_lowercase().ends_with(".so")
            || path.to_ascii_lowercase().contains(".so.")
        {
            "linux (shared library)"
        } else {
            "linux"
        };

        let context = ElfContext::load(path)?;
        let protections = BinaryProtections {
            nx: context.nx,
            pie: context.pie,
            relro: match context.relro_level() {
                ContextRelro::Full => RelroLevel::Full,
                ContextRelro::Partial => RelroLevel::Partial,
                ContextRelro::None => RelroLevel::None,
            },
            canary: context.canary,
            aslr: crate::target_detection::TargetDetector::check_system_aslr(),
            fortify: context.fortify,
        };

        let mut sections = Vec::with_capacity(elf.section_headers.len());
        for header in &elf.section_headers {
            let Some(name) = elf.shdr_strtab.get_at(header.sh_name).map(str::to_string) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let writable = header.sh_flags & u64::from(SHF_WRITE) != 0;
            let executable = header.sh_flags & u64::from(SHF_EXECINSTR) != 0;
            sections.push(Section {
                name,
                address: header.sh_addr,
                size: header.sh_size,
                permissions: format!(
                    "{}{}{}",
                    'R',
                    if writable { 'W' } else { '-' },
                    if executable { 'X' } else { '-' }
                ),
                is_writable: writable,
                is_executable: executable,
            });
        }

        let mut symbols = Vec::new();
        for (table, strings, imported_table) in [
            (&elf.syms, &elf.strtab, false),
            (&elf.dynsyms, &elf.dynstrtab, true),
        ] {
            for symbol in table.iter() {
                let Some(name) = strings.get_at(symbol.st_name) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                // A defined dynamic symbol has an address; an imported one is
                // resolved at load time and carries none in the file.
                let is_imported = imported_table && symbol.st_value == 0;
                symbols.push(Symbol {
                    name: name.to_string(),
                    address: symbol.st_value,
                    symbol_type: if symbol.is_function() {
                        "FUNC".to_string()
                    } else if symbol.st_type() == goblin::elf::sym::STT_OBJECT {
                        "OBJECT".to_string()
                    } else {
                        "NOTYPE".to_string()
                    },
                    is_imported,
                });
            }
        }
        symbols.sort_by(|a, b| a.name.cmp(&b.name).then(a.address.cmp(&b.address)));
        symbols.dedup_by(|a, b| a.name == b.name && a.address == b.address);

        // The lowest load address is what an address in this file is relative to:
        // the absolute image base for an executable, 0 for a position-independent
        // object, whose symbols are already load-relative.
        let base_address = elf
            .program_headers
            .iter()
            .filter(|header| header.p_type == goblin::elf::program_header::PT_LOAD)
            .map(|header| header.p_vaddr)
            .min()
            .unwrap_or(0);

        Ok(BinaryAnalysis {
            architecture,
            os: os.to_string(),
            bitness: if elf.is_64 { 64 } else { 32 },
            endianness: if elf.little_endian { "little" } else { "big" }.to_string(),
            protections,
            sections,
            symbols,
            entry_point: elf.entry,
            base_address,
        })
    }

    /// Reads everything a PE image states about itself.
    ///
    /// A PE has no RELRO and no stack-canary flag, so those report the only
    /// honest answer: the concept does not exist in the format. ASLR and NX are
    /// real bits in `DllCharacteristics`.
    fn analyze_pe(pe: &goblin::pe::PE<'_>) -> Result<BinaryAnalysis, String> {
        const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
        const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;

        let architecture = match pe.header.coff_header.machine {
            0x014c => "i386".to_string(),
            0x8664 => "x86_64".to_string(),
            0x01c0 | 0x01c4 => "arm".to_string(),
            0xaa64 => "aarch64".to_string(),
            other => format!("machine 0x{:04x}", other),
        };

        let characteristics = pe
            .header
            .optional_header
            .map(|optional| optional.windows_fields.dll_characteristics)
            .unwrap_or(0);

        let mut sections = Vec::with_capacity(pe.sections.len());
        for section in &pe.sections {
            let name = String::from_utf8_lossy(&section.name)
                .trim_end_matches('\0')
                .to_string();
            if name.is_empty() {
                continue;
            }
            let writable = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
            let executable = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            let readable = section.characteristics & IMAGE_SCN_MEM_READ != 0;
            sections.push(Section {
                name,
                address: pe.image_base as u64 + section.virtual_address as u64,
                size: section.virtual_size as u64,
                permissions: format!(
                    "{}{}{}",
                    if readable { 'R' } else { '-' },
                    if writable { 'W' } else { '-' },
                    if executable { 'X' } else { '-' }
                ),
                is_writable: writable,
                is_executable: executable,
            });
        }

        let mut symbols = Vec::new();
        for export in &pe.exports {
            if let Some(name) = export.name {
                symbols.push(Symbol {
                    name: name.to_string(),
                    address: pe.image_base as u64 + export.rva as u64,
                    symbol_type: "FUNC".to_string(),
                    is_imported: false,
                });
            }
        }
        for import in &pe.imports {
            symbols.push(Symbol {
                name: import.name.to_string(),
                address: 0,
                symbol_type: "FUNC".to_string(),
                is_imported: true,
            });
        }
        symbols.sort_by(|a, b| a.name.cmp(&b.name));

        Ok(BinaryAnalysis {
            architecture,
            os: "windows".to_string(),
            bitness: if pe.is_64 { 64 } else { 32 },
            endianness: "little".to_string(),
            protections: BinaryProtections {
                // A PE has no PT_GNU_STACK and no RELRO, and no stack-canary bit
                // in its headers: those fields report what the format actually
                // states rather than a scan result that was never performed.
                nx: characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
                pie: characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
                relro: RelroLevel::None,
                canary: false,
                aslr: crate::target_detection::TargetDetector::check_system_aslr(),
                fortify: false,
            },
            sections,
            symbols,
            entry_point: pe.image_base as u64 + pe.entry as u64,
            base_address: pe.image_base as u64,
        })
    }

    pub fn find_dangerous_functions(symbols: &[Symbol]) -> Vec<String> {
        let dangerous = vec![
            "strcpy", "strcat", "gets", "sprintf", "scanf", "system", "exec", "popen", "strcpy",
            "strncpy", "memcpy", "memmove", "read", "fread", "getenv",
        ];

        symbols
            .iter()
            .filter(|s| dangerous.iter().any(|&d| s.name.contains(d)))
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn find_interesting_functions(symbols: &[Symbol]) -> Vec<String> {
        let interesting = vec![
            "main", "system", "execve", "mprotect", "mmap", "strcpy", "gets", "read", "printf",
            "scanf", "malloc", "free", "calloc", "realloc",
        ];

        symbols
            .iter()
            .filter(|s| interesting.iter().any(|&i| s.name.contains(i)))
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn find_writable_sections(sections: &[Section]) -> Vec<String> {
        sections
            .iter()
            .filter(|s| s.is_writable)
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn print_analysis(analysis: &BinaryAnalysis) {
        println!("\nBinary Analysis Report");
        println!("======================");
        println!("Architecture: {}", analysis.architecture);
        println!("OS: {}", analysis.os);
        println!("Bitness: {}-bit", analysis.bitness);
        println!("Endianness: {}", analysis.endianness);
        println!("\nProtections:");
        println!(
            "  NX: {}",
            if analysis.protections.nx {
                "Enabled"
            } else {
                "Disabled"
            }
        );
        println!(
            "  PIE: {}",
            if analysis.protections.pie {
                "Enabled"
            } else {
                "Disabled"
            }
        );
        println!("  RELRO: {:?}", analysis.protections.relro);
        println!(
            "  Canary: {}",
            if analysis.protections.canary {
                "Found"
            } else {
                "Not found"
            }
        );
        println!(
            "  FORTIFY: {}",
            if analysis.protections.fortify {
                "Enabled"
            } else {
                "Disabled"
            }
        );

        println!("\nSections:");
        for section in &analysis.sections {
            println!(
                "  {} @ 0x{:x} (size: 0x{:x}) [{}{}]",
                section.name,
                section.address,
                section.size,
                if section.is_writable { "W" } else { "-" },
                if section.is_executable { "X" } else { "-" }
            );
        }

        let dangerous = Self::find_dangerous_functions(&analysis.symbols);
        if !dangerous.is_empty() {
            println!("\nDangerous Functions Found:");
            for func in dangerous {
                println!("  - {}", func);
            }
        }
    }
}
