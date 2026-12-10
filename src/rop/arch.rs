use crate::rop::error::RopError;
use capstone::prelude::*;
use capstone::Endian;
use goblin::elf::{header as elf_header, Elf};
use goblin::pe::{header as pe_header, PE};
use goblin::Object;
use std::fmt;
use std::str::FromStr;

/// Supported target ISAs for ROP extraction and analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetArch {
    X86,
    X64,
    Arm,
    ArmThumb,
    AArch64,
    RiscV64,
}

impl TargetArch {
    /// Detect target architecture from raw ELF or PE file bytes.
    pub fn detect_from_bytes(bytes: &[u8]) -> Result<Self, RopError> {
        let obj = Object::parse(bytes).map_err(|e| RopError::BinaryParseFailed {
            path: "<memory>".to_string(),
            detail: e.to_string(),
        })?;

        match obj {
            Object::Elf(elf) => Self::from_elf(&elf),
            Object::PE(pe) => Self::from_pe(&pe),
            _ => Err(RopError::UnsupportedArch(
                "only ELF and PE object formats are supported for header auto-detection"
                    .to_string(),
            )),
        }
    }

    /// Map a parsed `goblin::elf::Elf` header to `TargetArch`.
    pub fn from_elf(elf: &Elf<'_>) -> Result<Self, RopError> {
        match elf.header.e_machine {
            elf_header::EM_386 => Ok(TargetArch::X86),
            elf_header::EM_X86_64 => Ok(TargetArch::X64),
            elf_header::EM_ARM => {
                if (elf.entry & 1) != 0 {
                    Ok(TargetArch::ArmThumb)
                } else {
                    Ok(TargetArch::Arm)
                }
            }
            elf_header::EM_AARCH64 => Ok(TargetArch::AArch64),
            elf_header::EM_RISCV => {
                if elf.is_64 {
                    Ok(TargetArch::RiscV64)
                } else {
                    Err(RopError::UnsupportedArch("ELF RISC-V 32-bit".to_string()))
                }
            }
            other => Err(RopError::UnsupportedArch(format!(
                "ELF e_machine=0x{:x} ({})",
                other,
                elf_header::machine_to_str(other)
            ))),
        }
    }

    /// Map a parsed `goblin::pe::PE` COFF header to `TargetArch`.
    pub fn from_pe(pe: &PE<'_>) -> Result<Self, RopError> {
        match pe.header.coff_header.machine {
            pe_header::COFF_MACHINE_X86 => Ok(TargetArch::X86),
            pe_header::COFF_MACHINE_X86_64 => Ok(TargetArch::X64),
            pe_header::COFF_MACHINE_ARM => Ok(TargetArch::Arm),
            pe_header::COFF_MACHINE_ARMNT => Ok(TargetArch::ArmThumb),
            pe_header::COFF_MACHINE_ARM64 => Ok(TargetArch::AArch64),
            other => Err(RopError::UnsupportedArch(format!(
                "PE COFF machine=0x{:x}",
                other
            ))),
        }
    }

    /// Native stack slot / pointer size in bytes.
    pub fn pointer_size(self) -> usize {
        match self {
            TargetArch::X86 | TargetArch::Arm | TargetArch::ArmThumb => 4,
            TargetArch::X64 | TargetArch::AArch64 | TargetArch::RiscV64 => 8,
        }
    }

    /// ABI call-site stack alignment requirement in bytes.
    pub fn stack_alignment(self) -> usize {
        match self {
            TargetArch::X86 => 4,
            TargetArch::Arm | TargetArch::ArmThumb => 8,
            TargetArch::X64 | TargetArch::AArch64 | TargetArch::RiscV64 => 16,
        }
    }

    /// Address scan alignment step in bytes.
    pub fn scan_step(self) -> usize {
        match self {
            TargetArch::X86 | TargetArch::X64 => 1,
            TargetArch::ArmThumb | TargetArch::RiscV64 => 2,
            TargetArch::Arm | TargetArch::AArch64 => 4,
        }
    }

    /// Maximum byte length of a single instruction for backward search bounds.
    pub fn max_insn_bytes(self) -> usize {
        match self {
            TargetArch::X86 | TargetArch::X64 => 15,
            TargetArch::Arm | TargetArch::ArmThumb | TargetArch::AArch64 | TargetArch::RiscV64 => 4,
        }
    }

    /// Build a worker-local Capstone disassembler configured with `detail(true)`.
    pub fn build_capstone(self, big_endian: bool) -> Result<Capstone, RopError> {
        let endian = if big_endian {
            Endian::Big
        } else {
            Endian::Little
        };

        let res = match self {
            TargetArch::X86 => Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode32)
                .syntax(arch::x86::ArchSyntax::Intel)
                .detail(true)
                .build(),
            TargetArch::X64 => Capstone::new()
                .x86()
                .mode(arch::x86::ArchMode::Mode64)
                .syntax(arch::x86::ArchSyntax::Intel)
                .detail(true)
                .build(),
            TargetArch::Arm => Capstone::new()
                .arm()
                .mode(arch::arm::ArchMode::Arm)
                .endian(endian)
                .detail(true)
                .build(),
            TargetArch::ArmThumb => Capstone::new()
                .arm()
                .mode(arch::arm::ArchMode::Thumb)
                .endian(endian)
                .detail(true)
                .build(),
            TargetArch::AArch64 => Capstone::new()
                .arm64()
                .mode(arch::arm64::ArchMode::Arm)
                .endian(endian)
                .detail(true)
                .build(),
            TargetArch::RiscV64 => Capstone::new()
                .riscv()
                .mode(arch::riscv::ArchMode::RiscV64)
                .extra_mode(std::iter::once(arch::riscv::ArchExtraMode::RiscVC))
                .endian(endian)
                .detail(true)
                .build(),
        };

        res.map_err(|e| RopError::DisassemblerInitFailed(e.to_string()))
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            TargetArch::X86 => "x86",
            TargetArch::X64 => "x86_64",
            TargetArch::Arm => "arm",
            TargetArch::ArmThumb => "arm-thumb",
            TargetArch::AArch64 => "aarch64",
            TargetArch::RiscV64 => "riscv64",
        };
        f.write_str(name)
    }
}

impl FromStr for TargetArch {
    type Err = RopError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86" | "i386" | "i686" | "x86-32" | "x86_32" => Ok(TargetArch::X86),
            "x64" | "x86-64" | "x86_64" | "amd64" => Ok(TargetArch::X64),
            "arm" | "arm32" | "armv7" => Ok(TargetArch::Arm),
            "thumb" | "arm-thumb" | "arm_thumb" | "armthumb" => Ok(TargetArch::ArmThumb),
            "arm64" | "aarch64" => Ok(TargetArch::AArch64),
            "riscv" | "riscv64" | "rv64" => Ok(TargetArch::RiscV64),
            _ => Err(RopError::UnsupportedArch(s.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target_arch_parse_and_properties() {
        assert_eq!("x86_64".parse::<TargetArch>(), Ok(TargetArch::X64));
        assert_eq!("i386".parse::<TargetArch>(), Ok(TargetArch::X86));
        assert_eq!("arm64".parse::<TargetArch>(), Ok(TargetArch::AArch64));
        assert_eq!("thumb".parse::<TargetArch>(), Ok(TargetArch::ArmThumb));
        assert_eq!("riscv64".parse::<TargetArch>(), Ok(TargetArch::RiscV64));
        assert!(TargetArch::X64.pointer_size() == 8);
        assert!(TargetArch::X86.pointer_size() == 4);
        assert!(TargetArch::ArmThumb.stack_alignment() == 8);
        assert!(TargetArch::AArch64.stack_alignment() == 16);
        assert_eq!(TargetArch::X86.scan_step(), 1);
        assert_eq!(TargetArch::X64.scan_step(), 1);
        assert_eq!(TargetArch::ArmThumb.scan_step(), 2);
        assert_eq!(TargetArch::Arm.scan_step(), 4);
        assert_eq!(TargetArch::AArch64.scan_step(), 4);
        assert_eq!(TargetArch::RiscV64.scan_step(), 2);
    }

    #[test]
    fn test_detect_from_minimal_elf_headers() {
        // Minimal valid 64-bit little-endian ELF header for AArch64 (EM_AARCH64 = 183)
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        assert_eq!(TargetArch::detect_from_bytes(&elf), Ok(TargetArch::AArch64));

        // Minimal RISC-V 64 ELF header (EM_RISCV = 243)
        elf[18..20].copy_from_slice(&243u16.to_le_bytes());
        assert_eq!(TargetArch::detect_from_bytes(&elf), Ok(TargetArch::RiscV64));
    }
}
