// SYMBOLIC EXECUTION & CONSTRAINT SOLVING ENGINE
// Z3-based symbolic execution for automatic exploit generation

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct SymbolicVar {
    pub name: String,
    pub var_type: SymbolicType,
    pub size: usize,
    pub constraints: Vec<Constraint>,
}

#[derive(Debug, Clone)]
pub enum SymbolicType {
    Int,
    Bytes,
    String,
    Address,
}

#[derive(Debug, Clone)]
pub enum Constraint {
    NotEqual(Vec<u8>),
    Range(i64, i64),
    NoNullBytes,
    Alphanumeric,
    Custom(String),
}

pub struct SymbolicExecutor {
    pub vars: HashMap<String, SymbolicVar>,
    pub constraints: Vec<Constraint>,
    pub target_address: Option<u64>,
}

impl SymbolicExecutor {
    pub fn new() -> Self {
        log::info!("Initializing symbolic execution engine");
        SymbolicExecutor {
            vars: HashMap::new(),
            constraints: Vec::new(),
            target_address: None,
        }
    }

    pub fn add_symbolic_var(&mut self, name: String, var_type: SymbolicType, size: usize) {
        log::info!("Adding symbolic variable: {} (size: {})", name, size);
        let var = SymbolicVar {
            name: name.clone(),
            var_type,
            size,
            constraints: Vec::new(),
        };
        self.vars.insert(name, var);
    }

    pub fn add_constraint(&mut self, var_name: &str, constraint: Constraint) -> Result<(), String> {
        log::info!("Adding constraint to {}: {:?}", var_name, constraint);
        if let Some(var) = self.vars.get_mut(var_name) {
            var.constraints.push(constraint);
            Ok(())
        } else {
            Err(format!("Symbolic variable '{}' not found", var_name))
        }
    }

    pub fn solve_to_reach(
        &mut self,
        target_address: u64,
    ) -> Result<HashMap<String, Vec<u8>>, String> {
        self.target_address = Some(target_address);
        log::warn!(
            "Refusing to answer a path request to 0x{:x}: no symbolic execution engine is linked",
            target_address
        );
        // No path is explored and no input is derived, so any "solution" would be
        // the 0x41 filler this used to return. The ROP solver does real constraint
        // work; this is not it.
        Err(format!(
            "SymbolicExecutor::solve_to_reach(0x{:x}) cannot be answered: this build has no \
             symbolic execution engine, so no path to the address was explored and no input \
             satisfying the constraints exists. Use the ROP solver (rop_solve with \
             rop_constraints) for chain synthesis.",
            target_address
        ))
    }

    fn generate_constrained_input(&self, var: &SymbolicVar) -> Result<Vec<u8>, String> {
        // A satisfiable input has to be solved for. Filling a buffer with one
        // byte and bending it to the constraints looks like a solution and is
        // not one, so the honest answer is that no solver is linked.
        Err(format!(
            "generate_constrained_input() cannot produce an input for a variable of {} bytes \
             with {} constraint(s): this build has no symbolic executor, so nothing here can \
             prove that an input satisfies them. For payload constraints use \
             rop_constraints(bad: [...]) with the ROP builder, which does enforce them.",
            var.size,
            var.constraints.len()
        ))
    }
    /// Which dangerous imports the binary actually has.
    ///
    /// The function list is read from the binary's own symbol and PLT tables,
    /// so it names calls this file really makes. The buffer size and the offset
    /// to the return address are runtime facts and are left empty rather than
    /// filled with a number that was never measured.
    pub fn analyze_binary(&self, binary_path: &str) -> Result<AnalysisResult, String> {
        log::info!("Analyzing binary for symbolic execution: {}", binary_path);

        let context = crate::elf_tools::ElfContext::load(binary_path)?;
        const DANGEROUS: &[&str] = &[
            "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "memcpy", "read", "system",
        ];
        let mut found: Vec<String> = DANGEROUS
            .iter()
            .filter(|name| context.symbols.contains_key(**name) || context.plt.contains_key(**name))
            .map(|name| name.to_string())
            .collect();
        found.sort();

        Ok(AnalysisResult {
            vulnerable_functions: found,
            buffer_sizes: Vec::new(),
            ret_offset: None,
        })
    }
}
pub struct AnalysisResult {
    pub vulnerable_functions: Vec<String>,
    pub buffer_sizes: Vec<usize>,
    pub ret_offset: Option<usize>,
}
