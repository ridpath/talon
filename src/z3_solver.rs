// Z3 SOLVER BINDINGS
// Constraint solving for symbolic execution

use std::collections::HashMap;

pub struct Z3Solver {
    pub constraints: Vec<Z3Constraint>,
    pub variables: HashMap<String, Z3Variable>,
}

#[derive(Debug, Clone)]
pub struct Z3Variable {
    pub name: String,
    pub var_type: Z3Type,
    pub bit_width: usize,
}

#[derive(Debug, Clone)]
pub enum Z3Type {
    BitVector(usize),
    Integer,
    Boolean,
    Array,
}

#[derive(Debug, Clone)]
pub enum Z3Constraint {
    Equal(String, String),
    NotEqual(String, String),
    LessThan(String, String),
    GreaterThan(String, String),
    And(Box<Z3Constraint>, Box<Z3Constraint>),
    Or(Box<Z3Constraint>, Box<Z3Constraint>),
    Not(Box<Z3Constraint>),
    NoNullBytes(String),
    Alphanumeric(String),
    InRange(String, i64, i64),
}

/// The message every solving entry point reports.
///
/// There is no `z3` crate in this build, so the type names below describe an
/// interface rather than a solver. It used to answer anyway: `0x41` filler bytes
/// with a defensive tweak, `true` for any satisfiability question, and
/// `0x41414141` for a model. A caller that acted on those answers built payloads
/// against values that never existed.
fn solver_unavailable(operation: &str) -> String {
    format!(
        "{} cannot be answered: this build has no SMT solver linked (the `z3` crate is not a \
         dependency), so no constraint was solved and no model exists. State the bytes explicitly, \
         or use the ROP solver's constraint support (rop_constraints plus rop_solve), which is \
         enforced during search.",
        operation
    )
}

impl Z3Solver {
    pub fn new() -> Self {
        log::info!("Initializing Z3 solver");
        Z3Solver {
            constraints: Vec::new(),
            variables: HashMap::new(),
        }
    }

    pub fn add_variable(&mut self, name: String, var_type: Z3Type, bit_width: usize) {
        log::info!(
            "Adding Z3 variable: {} ({:?}, {} bits)",
            name,
            var_type,
            bit_width
        );

        self.variables.insert(
            name.clone(),
            Z3Variable {
                name: name.clone(),
                var_type,
                bit_width,
            },
        );
    }

    pub fn add_constraint(&mut self, constraint: Z3Constraint) {
        log::info!("Adding Z3 constraint: {:?}", constraint);
        self.constraints.push(constraint);
    }

    pub fn solve(&self) -> Result<HashMap<String, Vec<u8>>, String> {
        log::warn!(
            "Refusing to answer a solve request: {} constraints for {} variables, no solver linked",
            self.constraints.len(),
            self.variables.len()
        );
        Err(solver_unavailable("Z3Solver::solve"))
    }

    pub fn check_sat(&self) -> Result<bool, String> {
        Err(solver_unavailable("Z3Solver::check_sat"))
    }

    pub fn get_model(&self) -> Result<HashMap<String, i64>, String> {
        Err(solver_unavailable("Z3Solver::get_model"))
    }

    pub fn optimize(&mut self, objective: &str, maximize: bool) -> Result<i64, String> {
        Err(solver_unavailable(&format!(
            "Z3Solver::optimize({}, maximize: {})",
            objective, maximize
        )))
    }

    pub fn push(&mut self) {
        log::debug!("Pushing Z3 context");
    }

    pub fn pop(&mut self) {
        log::debug!("Popping Z3 context");
    }

    pub fn reset(&mut self) {
        log::info!("Resetting Z3 solver");
        self.constraints.clear();
        self.variables.clear();
    }
}

pub fn create_bitvector(name: &str, size: usize) -> Z3Variable {
    Z3Variable {
        name: name.to_string(),
        var_type: Z3Type::BitVector(size),
        bit_width: size,
    }
}

pub fn create_integer(name: &str) -> Z3Variable {
    Z3Variable {
        name: name.to_string(),
        var_type: Z3Type::Integer,
        bit_width: 64,
    }
}

pub fn create_boolean(name: &str) -> Z3Variable {
    Z3Variable {
        name: name.to_string(),
        var_type: Z3Type::Boolean,
        bit_width: 1,
    }
}
