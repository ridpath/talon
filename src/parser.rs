use crate::ast::{
    ASLRBypassSpec, AutoExploitSpec, AutoPatchSpec, BinaryDiffSpec, BinarySimilaritySpec,
    CVEScanSpec, CloudExploitSpec, Command, ContainerEscapeSpec, Control, DebugSpec, DecompileSpec,
    DecompileTarget, DistributeSpec, Expr, FunctionDef, FuzzProtocolSpec, HeapGroomSpec,
    KernelExploitSpec, Literal, MacroDef, MatchArm, MatchBlock, OffensiveCommand,
    SolidityAuditSpec, SymbolicSpec, TimeTravelAction, TimeTravelSpec, TranslationSpec, TryCatch,
    TypeHint, TypedVar, WasmAnalysisSpec,
};
use hex; // For decoding byte arrays
use pest::iterators::Pair;
use pest::Parser;
use pest_derive::Parser;
use std::collections::HashMap;

// Define an enum to support both range-based and iterable-based for loops
#[derive(Debug)]
pub enum ForLoop {
    Range { var: String, start: Expr, end: Expr },
    Iterable { var: String, iterable: Expr },
}

#[derive(Parser)]
#[grammar = "lang.pest"]
pub struct LangParser;

pub fn parse_script(input: &str) -> Result<Vec<Command>, String> {
    // A file saved by Notepad or by PowerShell's own `Set-Content -Encoding
    // UTF8` starts with a byte-order mark. The grammar sees it as an unknown
    // character and reports "expected program" at 1:1, which says nothing about
    // the real cause. It is a marker, not code, so it is removed here.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    // Malformed input is an error, never a crash. The grammar reports most of it
    // as a syntax error; this catches the rest, so an internal invariant that
    // trips on hostile input surfaces as a parse error rather than a Rust panic
    // and a backtrace in the user's terminal.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        parse_script_unchecked(input)
    }))
    .unwrap_or_else(|payload| {
        let detail = payload
            .downcast_ref::<&str>()
            .map(|text| text.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown internal error".to_string());
        Err(format!(
            "[ERROR] Parse Error: the parser could not process this script ({}). The script \
                 was rejected rather than run with a partially parsed program.",
            detail
        ))
    })
}

fn parse_script_unchecked(input: &str) -> Result<Vec<Command>, String> {
    Ok(parse_script_spanned_unchecked(input)?
        .into_iter()
        .map(|(_, command)| command)
        .collect())
}

/// Parse a script and keep the line each statement starts on.
///
/// A runtime error is only useful if it says where it happened. The line is the
/// first line of the statement that failed.
pub fn parse_script_spanned(input: &str) -> Result<Vec<(u32, Command)>, String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        parse_script_spanned_unchecked(input)
    }))
    .unwrap_or_else(|payload| {
        let detail = payload
            .downcast_ref::<&str>()
            .map(|text| text.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown internal error".to_string());
        Err(format!(
            "[ERROR] Parse Error: the parser could not process this script ({}). The script \
             was rejected rather than run with a partially parsed program.",
            detail
        ))
    })
}

fn parse_script_spanned_unchecked(input: &str) -> Result<Vec<(u32, Command)>, String> {
    let pairs = LangParser::parse(Rule::program, input)
        .map_err(|e| {
            let msg = format!("{}", e);
            if msg.contains("expected") {
                format!("[ERROR] Syntax Error: {}\n\nCommon mistakes:\n  - Missing 'end' keyword to close a block\n  - Unclosed string quotes\n  - Missing colon after parameter names\n  - Incorrect indentation", msg)
            } else {
                format!("[ERROR] Parse Error: {}", msg)
            }
        })?;
    let mut commands: Vec<(u32, Command)> = Vec::new();
    for pair in pairs {
        if pair.as_rule() == Rule::program {
            for inner_pair in pair.into_inner() {
                let line = inner_pair.as_span().start_pos().line_col().0 as u32;
                match inner_pair.as_rule() {
                    Rule::statement => {
                        if let Some(stmt_inner) = inner_pair.into_inner().next() {
                            for command in parse_stmt(stmt_inner)? {
                                commands.push((line, command));
                            }
                        }
                    }
                    Rule::command => {
                        for command in parse_command(inner_pair.into_inner().next().unwrap()) {
                            commands.push((line, command));
                        }
                    }
                    Rule::EOI => {}
                    _ => eprintln!("[WARN] Skipped node: {:?}", inner_pair.as_rule()),
                }
            }
        }
    }
    Ok(commands)
}

fn parse_stmt(pair: Pair<Rule>) -> Result<Vec<Command>, String> {
    let line = pair.as_span().start_pos().line_col().0 as u32;
    let commands = parse_stmt_inner(pair)?;
    if LOCATE.with(|flag| flag.get()) {
        // Every statement, nested or not, carries the line it starts on.
        Ok(commands
            .into_iter()
            .map(|inner| Command::Located {
                line,
                inner: Box::new(inner),
            })
            .collect())
    } else {
        Ok(commands)
    }
}

thread_local! {
    /// Whether this parse records the line of every statement.
    ///
    /// Off by default, so `parse_script` returns exactly the tree it always
    /// did and every tool that walks a script is unaffected. `parse_located`
    /// turns it on for the duration of one parse.
    static LOCATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Turns locating back off when it goes out of scope, including on a panic.
struct LocateGuard(bool);

impl LocateGuard {
    fn set(enabled: bool) -> Self {
        let previous = LOCATE.with(|flag| flag.replace(enabled));
        LocateGuard(previous)
    }
}

impl Drop for LocateGuard {
    fn drop(&mut self) {
        LOCATE.with(|flag| flag.set(self.0));
    }
}

/// Parse a script so that every statement carries the line it starts on.
///
/// The interpreter uses this, which is how a failure inside a nested block
/// names the inner statement's line rather than the block's. Any other caller
/// wants [`parse_script`].
pub fn parse_script_located(input: &str) -> Result<Vec<Command>, String> {
    let _guard = LocateGuard::set(true);
    parse_script(input)
}

fn parse_stmt_inner(pair: Pair<Rule>) -> Result<Vec<Command>, String> {
    let span = pair.as_span();
    match pair.as_rule() {
        Rule::include_stmt => {
            let path = pair.into_inner().next()
                .ok_or_else(|| format!("[ERROR] Missing include path at line {}:{}\n\nUsage: include \"path/to/file.talon\"", 
                    span.start_pos().line_col().0, span.start_pos().line_col().1))?
                .as_str().trim_matches('"').to_string();
            Ok(vec![Command::Include { path }])
        }
        Rule::import_stmt => {
            let mut inner = pair.into_inner();
            let module = inner
                .next()
                .ok_or_else(|| {
                    format!(
                        "Missing import module at line {}:{}",
                        span.start_pos().line_col().0,
                        span.start_pos().line_col().1
                    )
                })?
                .as_str()
                .trim_matches('"')
                .to_string();
            let items = inner
                .next()
                .map(|items| items.into_inner().map(|i| i.as_str().to_string()).collect());
            Ok(vec![Command::Import { module, items }])
        }
        Rule::function_def => {
            let mut inner = pair.into_inner();
            let first = inner.next().ok_or_else(|| {
                format!(
                    "Missing function name at line {}:{}",
                    span.start_pos().line_col().0,
                    span.start_pos().line_col().1
                )
            })?;
            let (is_async, name) = if first.as_str() == "async" {
                let name_pair = inner.next().ok_or_else(|| {
                    format!(
                        "Missing function name after async at line {}:{}",
                        span.start_pos().line_col().0,
                        span.start_pos().line_col().1
                    )
                })?;
                (true, name_pair.as_str().to_string())
            } else {
                (false, first.as_str().to_string())
            };
            let mut args = Vec::new();
            while let Some(arg) = inner.peek() {
                if arg.as_rule() == Rule::arg_def {
                    let mut arg_parts = arg.into_inner();
                    let arg_name = arg_parts
                        .next()
                        .ok_or("Missing arg name")?
                        .as_str()
                        .to_string();
                    let next_part = arg_parts.next();
                    let default = if let Some(p) = next_part {
                        if p.as_rule() == Rule::type_hint {
                            arg_parts.next().map(parse_expr)
                        } else {
                            Some(parse_expr(p))
                        }
                    } else {
                        None
                    };
                    args.push((arg_name, default));
                    inner.next();
                } else {
                    break;
                }
            }
            let return_type = if let Some(next) = inner.peek() {
                if next.as_rule() == Rule::type_hint {
                    let r = inner.next().unwrap();
                    Some(match r.as_str() {
                        "int" => TypeHint::Int,
                        "string" => TypeHint::String,
                        "list" => TypeHint::List,
                        "map" => TypeHint::Map,
                        "set" => TypeHint::Set,
                        "bytes" => TypeHint::Bytes,
                        "null" => TypeHint::Null,
                        _ => TypeHint::Unknown,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let mut body = Vec::new();
            for stmt in inner {
                if stmt.as_rule() == Rule::return_stmt {
                    let ret_expr =
                        parse_expr(stmt.into_inner().next().ok_or("Missing return expr")?);
                    body.push(Command::Expr(Expr::Return(Box::new(ret_expr))));
                } else {
                    body.extend(parse_stmt(stmt)?);
                }
            }
            Ok(vec![Command::DefineFunction(FunctionDef {
                name,
                args,
                return_type,
                body,
                is_async,
            })])
        }
        Rule::macro_def => {
            let mut inner = pair.into_inner();
            let name = inner
                .next()
                .ok_or("Missing macro name")?
                .as_str()
                .to_string();
            let mut args = Vec::new();
            while let Some(arg) = inner.peek() {
                if arg.as_rule() == Rule::ident {
                    args.push(arg.as_str().to_string());
                    inner.next();
                } else {
                    break;
                }
            }
            let mut body = Vec::new();
            for stmt in inner {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::DefineMacro(MacroDef { name, args, body })])
        }
        Rule::call_macro => {
            let mut parts = pair.into_inner();
            let name = parts
                .next()
                .ok_or("Missing macro name")?
                .as_str()
                .to_string();
            let args = parts.map(parse_expr).collect();
            Ok(vec![Command::CallMacro { name, args }])
        }
        Rule::call_func => Ok(vec![Command::Expr(parse_expr(pair))]),
        Rule::var_decl => {
            let mut parts = pair.into_inner();
            let name = parts.next().ok_or("Missing var name")?.as_str().to_string();
            let next_part = parts.next().ok_or("Missing var value")?;
            let (type_hint, expr_part) = if next_part.as_rule() == Rule::type_hint {
                let hint = match next_part.as_str() {
                    "int" => TypeHint::Int,
                    "string" => TypeHint::String,
                    "list" => TypeHint::List,
                    "map" => TypeHint::Map,
                    "set" => TypeHint::Set,
                    "bytes" => TypeHint::Bytes,
                    "null" => TypeHint::Null,
                    _ => TypeHint::Unknown,
                };
                (
                    hint,
                    parts.next().ok_or("Missing var value after type hint")?,
                )
            } else {
                (TypeHint::Unknown, next_part)
            };
            let expr = parse_expr(expr_part);
            Ok(vec![Command::TypedDecl(TypedVar {
                name,
                var_type: type_hint,
                value: expr,
            })])
        }
        Rule::const_decl => {
            let mut parts = pair.into_inner();
            let name = parts
                .next()
                .ok_or("Missing const name")?
                .as_str()
                .to_string();
            let expr = parse_expr(parts.next().ok_or("Missing const value")?);
            Ok(vec![Command::ConstDecl { name, value: expr }])
        }
        Rule::destructuring_decl => {
            let mut vars = Vec::new();
            let mut value = None;
            for part in pair.into_inner() {
                if part.as_rule() == Rule::ident {
                    vars.push(part.as_str().to_string());
                } else {
                    value = Some(parse_expr(part));
                }
            }
            let expr = value.ok_or("Missing destructuring value")?;
            Ok(vec![Command::DestructuringDecl { vars, value: expr }])
        }
        Rule::assignment => {
            let mut parts = pair.into_inner();
            let target = parts.next().ok_or("Missing assignment target")?;
            let op = parts
                .next()
                .ok_or("Missing assignment operator")?
                .as_str()
                .to_string();
            // The target is `ident (.key | [key])*`. With no trailing keys it is a
            // plain variable assignment; otherwise it writes through a map/list path.
            let mut target_parts = target.into_inner();
            let name = target_parts
                .next()
                .ok_or("Missing assignment name")?
                .as_str()
                .to_string();
            let mut keys = Vec::new();
            for k in target_parts {
                match k.as_rule() {
                    Rule::dot_key => {
                        let ident = k.into_inner().next().ok_or("Missing dot key")?;
                        keys.push(Expr::Literal(Literal::String(ident.as_str().to_string())));
                    }
                    Rule::bracket_key => {
                        let inner = k.into_inner().next().ok_or("Missing bracket key")?;
                        keys.push(parse_expr(inner));
                    }
                    _ => {}
                }
            }
            let expr = parse_expr(parts.next().ok_or("Missing assignment value")?);

            // Compound assignment (`x += v`, `x -= v`, ...) is shorthand for
            // `x = x OP v`. The operator group was previously swallowed by the
            // grammar, so `x += v` silently behaved as `x = v`; now the op is
            // a named rule and the current value is read back on the right.
            let value = if op == "=" {
                expr
            } else {
                let op_char = &op[..1];
                let current = if keys.is_empty() {
                    Expr::Ident(name.clone())
                } else {
                    let mut base = Expr::Ident(name.clone());
                    for key in &keys {
                        base = Expr::Index {
                            base: Box::new(base),
                            index: Box::new(key.clone()),
                        };
                    }
                    base
                };
                Expr::BinaryOp {
                    op: op_char.to_string(),
                    left: Box::new(current),
                    right: Box::new(expr),
                }
            };

            if keys.is_empty() {
                Ok(vec![Command::Assignment { name, value }])
            } else {
                Ok(vec![Command::IndexAssign {
                    name,
                    keys,
                    value,
                }])
            }
        }
        Rule::struct_def => {
            let mut parts = pair.into_inner();
            let name = parts
                .next()
                .ok_or("Missing struct name")?
                .as_str()
                .to_string();
            // Fields are emitted flat as (ident, type_hint) pairs, so consume
            // them two at a time rather than expecting a grouped field rule.
            let mut fields = Vec::new();
            let mut rest = parts;
            while let Some(fname_pair) = rest.next() {
                let fname = fname_pair.as_str().to_string();
                let ftype = rest
                    .next()
                    .ok_or("Missing field type")?
                    .as_str()
                    .to_string();
                fields.push((fname, ftype));
            }
            Ok(vec![Command::StructDef { name, fields }])
        }
        Rule::exploit_block => {
            let mut parts = pair.into_inner();
            let target = parts
                .next()
                .map(parse_expr)
                .unwrap_or(Expr::Literal(Literal::String(String::new())));
            let mut fields = Vec::new();
            for field in parts {
                if field.as_rule() != Rule::exploit_field {
                    continue;
                }
                let mut halves = field.into_inner();
                let key = match halves.next() {
                    Some(name) => name.as_str().to_string(),
                    None => continue,
                };
                let Some(value_pair) = halves.next() else {
                    continue;
                };
                let (prefix, value) = parse_exploit_value(value_pair);
                fields.push((key, prefix, value));
            }
            Ok(vec![Command::ExploitBlock { target, fields }])
        }

        Rule::if_stmt => {
            let mut parts = pair.into_inner();
            let condition = parse_expr(parts.next().ok_or("Missing if condition")?);
            let mut then_body = Vec::new();
            let mut elif_clauses: Vec<(Expr, Vec<Command>)> = Vec::new();
            let mut else_body = Vec::new();
            for stmt in parts {
                match stmt.as_rule() {
                    Rule::elif_clause => {
                        let mut inner = stmt.into_inner();
                        let cond = parse_expr(inner.next().ok_or("Missing elif condition")?);
                        let mut body = Vec::new();
                        for s in inner {
                            body.extend(parse_stmt(s)?);
                        }
                        elif_clauses.push((cond, body));
                    }
                    Rule::else_stmt => {
                        for inner_stmt in stmt.into_inner() {
                            else_body.extend(parse_stmt(inner_stmt)?);
                        }
                    }
                    _ => then_body.extend(parse_stmt(stmt)?),
                }
            }
            // Desugar each `elif` into a nested if inside the else branch,
            // folding from the back so the chain keeps its written order.
            let mut current_else = else_body;
            for (cond, body) in elif_clauses.into_iter().rev() {
                current_else = vec![Command::Control(Control::If {
                    condition: cond,
                    then_body: body,
                    else_body: current_else,
                })];
            }
            Ok(vec![Command::Control(Control::If {
                condition,
                then_body,
                else_body: current_else,
            })])
        }
        Rule::for_stmt => {
            let mut parts = pair.into_inner();
            let var = parts.next().ok_or("Missing loop var")?.as_str().to_string();
            let next = parts.next().ok_or("Missing for loop part")?;
            let iterable = parse_expr(next);
            let mut body = Vec::new();
            for stmt in parts {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::Control(Control::For {
                var,
                iterable,
                body,
            })])
        }
        Rule::while_stmt => {
            let mut parts = pair.into_inner();
            let condition = parse_expr(parts.next().ok_or("Missing while condition")?);
            let mut body = Vec::new();
            for stmt in parts {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::Control(Control::While { condition, body })])
        }
        Rule::break_stmt => Ok(vec![Command::Control(Control::Break)]),
        Rule::continue_stmt => Ok(vec![Command::Control(Control::Continue)]),
        Rule::parallel_stmt => {
            let mut body = Vec::new();
            for stmt in pair.into_inner() {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::Control(Control::Parallel { body })])
        }
        Rule::parallel_for_stmt => {
            let mut parts = pair.into_inner();
            let var = parts
                .next()
                .ok_or("Missing parallel-for loop var")?
                .as_str()
                .to_string();
            let iterable = parse_expr(parts.next().ok_or("Missing parallel-for iterable")?);
            let mut body = Vec::new();
            for stmt in parts {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::Control(Control::ParallelFor {
                var,
                iterable,
                body,
            })])
        }
        Rule::on_stmt => {
            let mut parts = pair.into_inner();
            // on_kw is an atomic rule and arrives first; skip it.
            while parts
                .peek()
                .map(|p| p.as_rule() == Rule::on_kw)
                .unwrap_or(false)
            {
                parts.next();
            }
            let spec = parts
                .next()
                .ok_or("Missing event after 'on'")?;
            // The spec is `ident ("." ident)* ("(" expr* ")")?`: leading idents
            // name the path (`memory_write` or `session.memory_write`), the rest
            // are the event arguments.
            let mut path = Vec::new();
            let mut args = Vec::new();
            for part in spec.into_inner() {
                match part.as_rule() {
                    Rule::ident => path.push(part.as_str().to_string()),
                    _ => args.push(parse_expr(part)),
                }
            }
            let event_type = match path.last() {
                Some(name) => name.clone(),
                None => return Ok(invalid_command("on: the event name is missing".into())),
            };
            let receiver = if path.len() >= 2 {
                Some(path[0].clone())
            } else {
                None
            };
            let body_pair = parts.next().ok_or("Missing '-> { ... }' after the event")?;
            let mut body = Vec::new();
            for stmt in body_pair.into_inner() {
                body.extend(parse_stmt(stmt)?);
            }
            Ok(vec![Command::OnEvent {
                receiver,
                event_type,
                args,
                body,
            }])
        }
        Rule::race_stmt => {
            let mut parts = pair.into_inner();
            // race_kw arrives first; skip atomic keyword pairs.
            while parts
                .peek()
                .map(|p| p.as_rule() == Rule::race_kw)
                .unwrap_or(false)
            {
                parts.next();
            }
            let body = parts.next().ok_or("Missing '{ ... }' after 'race'")?;
            let mut strategies = Vec::new();
            for strategy in body.into_inner() {
                let mut sp = strategy.into_inner();
                let name = match sp.next() {
                    Some(n) if n.as_rule() == Rule::ident => n.as_str().to_string(),
                    _ => continue,
                };
                let mut strat_body = Vec::new();
                for stmt in sp {
                    strat_body.extend(parse_stmt(stmt)?);
                }
                strategies.push((name, strat_body));
            }
            // winner_kw, then winner_body.
            while parts
                .peek()
                .map(|p| p.as_rule() == Rule::winner_kw)
                .unwrap_or(false)
            {
                parts.next();
            }
            let mut winner = Vec::new();
            if let Some(winner_pair) = parts.next() {
                for stmt in winner_pair.into_inner() {
                    winner.extend(parse_stmt(stmt)?);
                }
            }
            Ok(vec![Command::Race {
                strategies,
                winner,
            }])
        }
        Rule::match_stmt => {
            let mut parts = pair.into_inner();
            let expr = parse_expr(parts.next().ok_or("Missing match expr")?);
            let mut arms = Vec::new();
            for case in parts {
                if case.as_rule() == Rule::case_stmt {
                    let mut case_parts = case.into_inner().peekable();
                    let pattern = parse_expr(case_parts.next().ok_or("Missing case pattern")?);
                    // Only consume the next pair as a guard when it actually is
                    // one; otherwise it is the first body statement and must be
                    // left for the body loop below.
                    let guard = match case_parts.peek() {
                        Some(g) if g.as_rule() == Rule::guard => {
                            let g = case_parts.next().unwrap();
                            Some(parse_expr(g.into_inner().next().unwrap()))
                        }
                        _ => None,
                    };
                    let mut body = Vec::new();
                    for stmt in case_parts {
                        body.extend(parse_stmt(stmt)?);
                    }
                    arms.push(MatchArm {
                        pattern,
                        guard,
                        body,
                    });
                }
            }
            Ok(vec![Command::Match(MatchBlock { expr, arms })])
        }
        Rule::try_catch_stmt => {
            let parts = pair.into_inner();
            let mut try_body = Vec::new();
            let mut catch_var = String::new();
            let mut catch_body = Vec::new();
            let mut in_catch = false;
            for part in parts {
                if part.as_rule() == Rule::catch_stmt {
                    in_catch = true;
                    let mut catch_parts = part.into_inner();
                    catch_var = catch_parts
                        .next()
                        .ok_or("Missing catch var")?
                        .as_str()
                        .to_string();
                    // The handler's statements belong to the catch clause, not
                    // to the whole statement. Reading them from the outer loop
                    // left every catch block empty, so a handler never ran.
                    for statement in catch_parts {
                        catch_body.extend(parse_stmt(statement)?);
                    }
                } else if in_catch {
                    catch_body.extend(parse_stmt(part)?);
                } else {
                    try_body.extend(parse_stmt(part)?);
                }
            }
            Ok(vec![Command::TryCatch(TryCatch {
                try_body,
                catch_var,
                catch_body,
            })])
        }
        Rule::bitwise_op => {
            let mut parts = pair.into_inner();
            let left = parse_expr(parts.next().ok_or("Missing left operand")?);
            let op = parts.next().ok_or("Missing operator")?.as_str().to_string();
            let right = parse_expr(parts.next().ok_or("Missing right operand")?);
            Ok(vec![Command::BitwiseOp { op, left, right }])
        }
        Rule::tool_exec => {
            let mut parts = pair.into_inner();
            let tool = parts
                .next()
                .ok_or("Missing tool name")?
                .as_str()
                .to_string();
            let args = parts.map(parse_expr).collect();
            Ok(vec![Command::ToolExec { tool, args }])
        }
        Rule::expr => Ok(vec![Command::Expr(parse_expr(pair))]),
        Rule::return_stmt => {
            // `return expr` or a bare `return` (which yields null). The keyword
            // rule contributes a marker pair of its own; it is not the expression.
            let ret_expr = match pair
                .into_inner()
                .find(|child| child.as_rule() != Rule::return_kw)
            {
                Some(e) => parse_expr(e),
                None => Expr::Literal(Literal::Null),
            };
            Ok(vec![Command::Expr(Expr::Return(Box::new(ret_expr)))])
        }
        Rule::command => Ok(parse_command(pair.into_inner().next().unwrap())),
        Rule::statement => {
            let inner = pair.into_inner().next();
            if let Some(inner_pair) = inner {
                parse_stmt(inner_pair)
            } else {
                Ok(vec![])
            }
        }
        _ => Ok(vec![]),
    }
}

fn parse_command(pair: Pair<Rule>) -> Vec<Command> {
    match pair.as_rule() {
        Rule::run_cmd => {
            let cmd = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::RunCommand { command: cmd }]
        }
        Rule::load_shellcode_cmd => {
            let path = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::LoadShellcode { path }]
        }
        Rule::execute_shellcode_cmd => vec![Command::ExecuteShellcode],
        Rule::read_file_cmd => {
            let mut parts = pair.into_inner();
            let path = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let var = parts.next().unwrap().as_str().to_string();
            vec![Command::ReadFile { path, var }]
        }
        Rule::write_file_cmd => {
            let mut parts = pair.into_inner();
            let expr = parse_expr(parts.next().unwrap());
            let path = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::WriteFile { data: expr, path }]
        }
        Rule::format_string_cmd => {
            let mut parts = pair.into_inner();
            let target = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let offset = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value as u32,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("format_string: the offset is missing".into()),
            };
            vec![Command::FormatStringExploit { target, offset }]
        }
        Rule::stack_overflow_cmd => {
            let mut parts = pair.into_inner();
            let padding = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value as u32,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("stack_overflow: the padding is missing".into()),
            };
            let addr = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value,
                Some(Err(reason)) => return invalid_command(reason),
                None => {
                    return invalid_command("stack_overflow: the return address is missing".into())
                }
            };
            vec![Command::StackOverflowExploit {
                padding,
                ret_addr: addr,
            }]
        }
        Rule::dump_memory_cmd => {
            let mut parts = pair.into_inner();
            let addr = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("dump_memory: the address is missing".into()),
            };
            let len = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value as u32,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("dump_memory: the length is missing".into()),
            };
            vec![Command::DumpMemory {
                address: addr,
                length: len,
            }]
        }
        Rule::assemble_cmd => {
            let code = pair.into_inner().next().unwrap().as_str().to_string();
            vec![Command::Assemble { code }]
        }
        Rule::beacon_cmd => {
            let mut parts = pair.into_inner();
            let url = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let interval = match parts.next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("beacon: the interval is missing".into()),
            };
            vec![Command::Beacon { url, interval }]
        }
        Rule::download_cmd => {
            let mut parts = pair.into_inner();
            let url = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let path = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::Download { url, path }]
        }
        Rule::encode_base64_cmd => {
            let expr = parse_expr(pair.into_inner().next().unwrap());
            vec![Command::EncodeBase64 { data: expr }]
        }
        Rule::decode_base64_cmd => {
            let expr = parse_expr(pair.into_inner().next().unwrap());
            vec![Command::DecodeBase64 { data: expr }]
        }
        Rule::offensive_cmd => parse_offensive_command(pair),
        Rule::nop_sled_cmd => {
            let length = match pair.into_inner().next().map(|p| token_integer(&p)) {
                Some(Ok(value)) => value as u32,
                Some(Err(reason)) => return invalid_command(reason),
                None => return invalid_command("nop_sled: the length is missing".into()),
            };
            vec![Command::NopSled { length }]
        }
        Rule::heap_spray_cmd => {
            let data = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::HeapSpray { data }]
        }
        Rule::sigrop_chain_cmd => {
            let lib = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::SigropChain { lib }]
        }
        Rule::find_format_offset_cmd => {
            let binary = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::FindFormatOffset { binary }]
        }
        Rule::visualize_heap_cmd => {
            let binary = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            vec![Command::VisualizeHeap { binary }]
        }
        Rule::fuzz_cmd => {
            let mut parts = pair.into_inner();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let seed = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let cycles = parts.next().unwrap().as_str().parse::<u32>().unwrap();
            vec![Command::Fuzz {
                binary,
                seed,
                cycles,
            }]
        }

        Rule::symbolic_cmd => {
            let mut parts = pair.into_inner();
            let var_name = parts.next().unwrap().as_str().to_string();
            let var_type = parts.next().unwrap().as_str().to_string();
            let size = parts.next().and_then(|p| p.as_str().parse::<usize>().ok());
            vec![Command::SymbolicExecution(SymbolicSpec {
                var_name,
                var_type,
                size,
            })]
        }

        Rule::ai_cmd => {
            let mut parts = pair.into_inner();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::AutoExploit(AutoExploitSpec {
                binary,
                target_type: "auto".to_string(),
                constraints: vec![],
                objective: "shell".to_string(),
            })]
        }

        Rule::debug_cmd => {
            let mut parts = pair.into_inner();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::DebugAttach(DebugSpec {
                binary,
                breakpoints: vec![],
                watches: vec![],
                on_break: vec![],
            })]
        }

        Rule::fuzz_advanced_cmd => {
            let mut parts = pair.into_inner();
            let protocol = parts.next().unwrap().as_str().to_string();
            vec![Command::FuzzProtocol(FuzzProtocolSpec {
                protocol,
                grammar: HashMap::new(),
                coverage_guided: true,
                max_iterations: 1000000,
                crash_triage: true,
            })]
        }

        Rule::heap_cmd => {
            let mut parts = pair.into_inner();
            let target_str = parts.next().unwrap().as_str().trim_start_matches("0x");
            let target_addr = match parse_number_literal(target_str) {
                Ok(value) => value as u64,
                Err(reason) => return invalid_command(reason),
            };
            vec![Command::HeapGroom(HeapGroomSpec {
                target_addr,
                spray_size: None,
                spray_count: None,
                free_indices: vec![],
                allocate_size: None,
                allocate_data: None,
            })]
        }

        Rule::gadget_cmd => {
            let path = pair
                .into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string();
            if path.contains("one_gadget") {
                vec![Command::FindOneGadget { libc_path: path }]
            } else {
                vec![Command::FindMagicGadget {
                    pattern: path,
                    constraints: vec![],
                }]
            }
        }

        Rule::kernel_cmd => {
            vec![Command::KernelExploit(KernelExploitSpec {
                auto_detect: true,
                target_cve: None,
                bypass_kaslr: true,
                bypass_smep: true,
                bypass_smap: true,
                disable_selinux: true,
                container_escape: true,
            })]
        }

        Rule::scan_cve_cmd => {
            let mut parts = pair.into_inner();
            let target = parts.next().unwrap().as_str().trim_matches('"').to_string();

            let mut cve_list = Vec::new();
            let mut suggest_exploit = true;
            let mut generate_poc = true;

            for part in parts {
                if part.as_rule() == Rule::assignment {
                    let mut assign_parts = part.into_inner();
                    let key = assign_parts.next().unwrap().as_str();
                    let value_pair = assign_parts.next().unwrap();

                    match key {
                        "check" => {
                            if value_pair.as_rule() == Rule::list {
                                for item in value_pair.into_inner() {
                                    let cve = item.as_str().trim_matches('"').to_string();
                                    cve_list.push(cve);
                                }
                            }
                        }
                        "suggest_exploit" => {
                            suggest_exploit = value_pair.as_str() == "true";
                        }
                        "generate_poc" => {
                            generate_poc = value_pair.as_str() == "true";
                        }
                        _ => {}
                    }
                }
            }

            vec![Command::CVEScan(CVEScanSpec {
                target,
                cve_list,
                suggest_exploit,
                generate_poc,
            })]
        }

        Rule::similarity_cmd => {
            let mut parts = pair.into_inner();
            let reference = parts.next().unwrap().as_str().trim_matches('"').to_string();

            let mut search_in = Vec::new();
            let mut threshold = 0.85;
            let mut output = "text".to_string();

            for part in parts {
                if part.as_rule() == Rule::assignment {
                    let mut assign_parts = part.into_inner();
                    let key = assign_parts.next().unwrap().as_str();
                    let value_pair = assign_parts.next().unwrap();

                    match key {
                        "search_in" => {
                            if value_pair.as_rule() == Rule::list {
                                for item in value_pair.into_inner() {
                                    let pattern = item.as_str().trim_matches('"').to_string();
                                    search_in.push(pattern);
                                }
                            }
                        }
                        "threshold" => {
                            threshold = value_pair.as_str().parse::<f64>().unwrap_or(0.85);
                        }
                        "output" => {
                            output = value_pair.as_str().trim_matches('"').to_string();
                        }
                        _ => {}
                    }
                }
            }

            vec![Command::BinarySimilarity(BinarySimilaritySpec {
                reference,
                search_in,
                threshold,
                output,
            })]
        }

        Rule::chain_cmd => {
            let text = pair.as_str();
            if text.starts_with("connect_to") {
                let mut parts = pair.into_inner();
                let host = parts.next().unwrap().as_str().trim_matches('"').to_string();
                let port = parts.next().unwrap().as_str().parse::<u16>().unwrap_or(0);
                let timeout = parts.next().map(|p| p.as_str().parse::<u64>().unwrap_or(5));
                vec![Command::ChainConnect {
                    host,
                    port,
                    timeout,
                }]
            } else if text.starts_with("send") {
                let mut parts = pair.into_inner();
                let data = parse_expr(parts.next().unwrap());
                vec![Command::ChainSend { data }]
            } else if text.starts_with("receive_until") {
                let mut parts = pair.into_inner();
                let delimiter = parts.next().unwrap().as_str().trim_matches('"').to_string();
                parts.next();
                let max_size = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<usize>()
                    .unwrap_or(4096);
                vec![Command::ChainReceiveUntil {
                    delimiter,
                    max_size,
                }]
            } else if text.starts_with("receive") {
                let mut parts = pair.into_inner();
                let size = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<usize>()
                    .unwrap_or(4096);
                vec![Command::ChainReceive { size }]
            } else if text.starts_with("exploit_leak") {
                let mut parts = pair.into_inner();
                let stage_name = parts.next().unwrap().as_str().trim_matches('"').to_string();
                parts.next();
                let payload = parse_expr(parts.next().unwrap());
                parts.next();
                let offset = parts.next().unwrap().as_str().parse::<usize>().unwrap_or(0);
                parts.next();
                let size = parts.next().unwrap().as_str().parse::<usize>().unwrap_or(8);
                vec![Command::ChainExploitLeak {
                    stage_name,
                    payload,
                    offset,
                    size,
                }]
            } else if text.starts_with("calculate_base") {
                let mut parts = pair.into_inner();
                let leaked_addr = parse_expr(parts.next().unwrap());
                parts.next();
                let offset = match parts.next().map(|p| token_integer(&p)) {
                    Some(Ok(value)) => value,
                    Some(Err(reason)) => return invalid_command(reason),
                    None => return invalid_command("calculate_base: the offset is missing".into()),
                };
                parts.next();
                let name = parts.next().unwrap().as_str().trim_matches('"').to_string();
                vec![Command::ChainCalculateBase {
                    leaked_addr,
                    offset,
                    name,
                }]
            } else if text.starts_with("bruteforce_aslr") {
                let mut parts = pair.into_inner();
                parts.next();
                let attempts = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<usize>()
                    .unwrap_or(1000);
                parts.next();
                let payload = parse_expr(parts.next().unwrap());
                parts.next();
                let offset = parts.next().unwrap().as_str().parse::<usize>().unwrap_or(0);
                vec![Command::ChainBruteforceASLR {
                    attempts,
                    payload,
                    offset,
                }]
            } else if text.starts_with("interactive") {
                vec![Command::ChainInteractive]
            } else if text.starts_with("save_chain_state") {
                let mut parts = pair.into_inner();
                let path = parts.next().unwrap().as_str().trim_matches('"').to_string();
                vec![Command::ChainSaveState { path }]
            } else if text.starts_with("load_chain_state") {
                let mut parts = pair.into_inner();
                let path = parts.next().unwrap().as_str().trim_matches('"').to_string();
                vec![Command::ChainLoadState { path }]
            } else if text.starts_with("chain_summary") {
                vec![Command::ChainPrintSummary]
            } else {
                vec![]
            }
        }

        Rule::safety_cmd => {
            let text = pair.as_str();
            if text.starts_with("set_timeout") {
                let mut parts = pair.into_inner();
                let milliseconds = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<u64>()
                    .unwrap_or(60000);
                vec![Command::SetTimeout { milliseconds }]
            } else if text.starts_with("set_memory_limit") {
                let mut parts = pair.into_inner();
                let megabytes = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<usize>()
                    .unwrap_or(512);
                vec![Command::SetMemoryLimit { megabytes }]
            } else if text.starts_with("set_recursion_limit") {
                let mut parts = pair.into_inner();
                let max_depth = parts
                    .next()
                    .unwrap()
                    .as_str()
                    .parse::<usize>()
                    .unwrap_or(1000);
                vec![Command::SetRecursionLimit { max_depth }]
            } else if text.starts_with("enable_strict_mode") {
                vec![Command::EnableStrictMode]
            } else if text.starts_with("disable_strict_mode") {
                vec![Command::DisableStrictMode]
            } else if text.starts_with("get_safety_stats") {
                vec![Command::GetSafetyStats]
            } else if text.starts_with("reset_safety") {
                vec![Command::ResetSafety]
            } else {
                vec![]
            }
        }

        Rule::solidity_cmd => {
            let mut parts = pair.into_inner();
            let contract_path = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::AuditSolidity(SolidityAuditSpec {
                contract_path,
                detect: vec!["reentrancy".to_string()],
                auto_exploit: true,
            })]
        }

        Rule::distributed_cmd => {
            let mut parts = pair.into_inner();
            let target_range = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::DistributeExploit(DistributeSpec {
                target_range,
                threads: 64,
                exploit_type: "auto".to_string(),
                callback: None,
            })]
        }

        Rule::timetravel_cmd => {
            let mut parts = pair.into_inner();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::TimeTravelDebug(TimeTravelSpec {
                binary,
                record_replay: "rr".to_string(),
                actions: vec![TimeTravelAction::ReverseContinue],
            })]
        }

        Rule::aslr_cmd => {
            let mut parts = pair.into_inner();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::BypassASLR(ASLRBypassSpec {
                binary,
                method: "auto".to_string(),
                leak_gadgets: vec![],
            })]
        }

        Rule::diff_cmd => {
            let mut parts = pair.into_inner();
            let file1 = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let file2 = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::BinaryDiff(BinaryDiffSpec {
                file1,
                file2,
                find_patches: true,
                identify_ndays: true,
            })]
        }

        Rule::wasm_cmd => {
            let mut parts = pair.into_inner();
            let wasm_path = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::AnalyzeWasm(WasmAnalysisSpec {
                wasm_path,
                decompile: true,
                find_vulns: vec![],
            })]
        }

        Rule::container_cmd => {
            let method_str = pair.into_inner().next().unwrap().as_str();
            vec![Command::ContainerEscape(ContainerEscapeSpec {
                method: vec![method_str.to_string()],
                pivot_target: "host".to_string(),
            })]
        }

        Rule::cloud_cmd => {
            let provider = pair.into_inner().next().unwrap().as_str();
            vec![Command::CloudExploit(CloudExploitSpec {
                provider: provider.to_string(),
                ssrf_target: Some("metadata".to_string()),
                extract_creds: true,
                escalate_role: true,
            })]
        }

        Rule::translate_cmd => {
            let mut parts = pair.into_inner();
            let from_arch = parts.next().unwrap().as_str().to_string();
            let to_arch = parts.next().unwrap().as_str().to_string();
            vec![Command::TranslateShellcode(TranslationSpec {
                shellcode: vec![],
                from_arch,
                to_arch,
                optimize: true,
            })]
        }

        Rule::decompile_cmd => {
            let mut parts = pair.into_inner();
            let target_str = parts.next().unwrap().as_str();
            let target = if target_str.starts_with("0x") {
                let addr =
                    u64::from_str_radix(target_str.trim_start_matches("0x"), 16).unwrap_or(0);
                DecompileTarget::Address(addr)
            } else {
                DecompileTarget::Binary(target_str.trim_matches('"').to_string())
            };
            vec![Command::Decompile(DecompileSpec {
                target,
                output_lang: "c".to_string(),
                annotate: true,
            })]
        }

        Rule::patch_cmd => {
            let mut parts = pair.into_inner();
            let file = parts.next().unwrap().as_str().trim_matches('"').to_string();
            vec![Command::AutoPatch(AutoPatchSpec {
                file,
                function: None,
                fix_type: "buffer_overflow".to_string(),
                verify_method: "fuzzing".to_string(),
            })]
        }

        _ => vec![Command::Expr(Expr::Literal(Literal::String(format!(
            "[UNHANDLED COMMAND] {}",
            pair.as_str()
        ))))],
    }
}

fn parse_offensive_command(pair: Pair<Rule>) -> Vec<Command> {
    let mut cmds = vec![];
    let cmd = pair.into_inner().next().unwrap();
    match cmd.as_rule() {
        Rule::ghidra_bridge_cmd => {
            let mut parts = cmd.into_inner();
            let script = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            cmds.push(Command::Offensive(OffensiveCommand::BridgeGhidra {
                script,
                binary,
            }));
        }
        Rule::ida_bridge_cmd => {
            let mut parts = cmd.into_inner();
            let script = parts.next().unwrap().as_str().trim_matches('"').to_string();
            let binary = parts.next().unwrap().as_str().trim_matches('"').to_string();
            cmds.push(Command::Offensive(OffensiveCommand::BridgeIDA {
                script,
                binary,
            }));
        }
        _ => cmds.push(Command::Expr(Expr::Literal(Literal::String(
            "[UNKNOWN offensive_cmd]".into(),
        )))),
    }
    cmds
}

/// Read one `exploit_value` from an intent block.
///
/// A bare word stands for itself as text (`goal: shell`), a quoted string is a
/// string, a number is a number, and a word followed by a string keeps both
/// (`libc: local "./libc.so.6"`).
fn parse_exploit_value(pair: Pair<Rule>) -> (Option<String>, Expr) {
    let inner: Vec<Pair<Rule>> = pair.into_inner().collect();
    if inner.len() >= 2 {
        let word = inner[0].as_str().to_string();
        let text = inner[1].as_str().trim_matches('"');
        warn_on_lossy_escapes(text);
        return (
            Some(word),
            Expr::Literal(Literal::String(unescape_str(text))),
        );
    }
    let Some(only) = inner.first() else {
        return (None, Expr::Literal(Literal::String(String::new())));
    };
    match only.as_rule() {
        // `(expr)` is how a computed value is passed: `base: (leak - offset)`.
        Rule::expr => (None, parse_expr(only.clone())),
        Rule::quoted_string => {
            let raw = only.as_str().trim_matches('"');
            warn_on_lossy_escapes(raw);
            (None, Expr::Literal(Literal::String(unescape_str(raw))))
        }
        Rule::number | Rule::hex_number => match parse_number_literal(only.as_str()) {
            Ok(value) => (None, Expr::Literal(Literal::Number(value))),
            Err(reason) => (None, Expr::Literal(Literal::Invalid(reason))),
        },
        _ => (
            None,
            Expr::Literal(Literal::String(only.as_str().to_string())),
        ),
    }
}

fn parse_expr(pair: Pair<Rule>) -> Expr {
    match pair.as_rule() {
        Rule::expr => parse_pipe(pair.into_inner().next().unwrap()),
        Rule::pipe => parse_pipe(pair),
        Rule::comparison => parse_comparison(pair),
        Rule::literal => {
            let inner = pair.into_inner().next().unwrap();
            match inner.as_rule() {
                Rule::quoted_string => {
                    let raw = inner.as_str().trim_matches('"');
                    warn_on_lossy_escapes(raw);
                    Expr::Literal(Literal::String(unescape_str(raw)))
                }
                Rule::multiline_string => Expr::Literal(Literal::String(
                    inner.as_str().trim_matches('"').replace("\"\"\"", ""),
                )),
                Rule::number => match parse_number_literal(inner.as_str()) {
                    Ok(value) => Expr::Literal(Literal::Number(value)),
                    Err(reason) => Expr::Literal(Literal::Invalid(reason)),
                },
                Rule::bytes_literal => match parse_bytes_literal(inner.as_str()) {
                    Ok(hex) => Expr::Literal(Literal::ByteArray(hex)),
                    Err(reason) => Expr::Literal(Literal::Invalid(reason)),
                },
                Rule::boolean => Expr::Literal(Literal::Boolean(inner.as_str() == "true")),
                Rule::null => Expr::Literal(Literal::Null),
                _ => unreachable!(),
            }
        }
        Rule::ident => Expr::Ident(pair.as_str().to_string()),
        Rule::interpolated_string => {
            let mut parts = Vec::new();
            for part in pair.into_inner() {
                if part.as_rule() == Rule::string_part {
                    parts.push(Expr::Literal(Literal::String(part.as_str().to_string())));
                } else if part.as_rule() == Rule::interp_expr {
                    parts.push(parse_expr(part.into_inner().next().unwrap()));
                }
            }
            Expr::InterpolatedString(parts)
        }
        Rule::list => {
            let items = pair
                .into_inner()
                .map(|item| {
                    if item.as_rule() == Rule::list_item {
                        let inner = item.into_inner().next().unwrap();
                        if inner.as_rule() == Rule::spread_expr {
                            let spread_inner = inner.into_inner().next().unwrap();
                            Expr::Spread(Box::new(parse_expr(spread_inner)))
                        } else {
                            parse_expr(inner)
                        }
                    } else {
                        parse_expr(item)
                    }
                })
                .collect();
            Expr::List(items)
        }
        Rule::map => {
            let mut map = HashMap::new();
            for pair in pair.into_inner() {
                let mut parts = pair.into_inner();
                let key_pair = parts.next().unwrap();
                // Quoted keys are stored without their surrounding quotes so that
                // obj.field and obj["field"] look up the same key.
                let key = if key_pair.as_rule() == Rule::quoted_string {
                    key_pair.as_str().trim_matches('"').to_string()
                } else {
                    key_pair.as_str().to_string()
                };
                let value = parse_expr(parts.next().unwrap());
                map.insert(key, value);
            }
            Expr::Map(map)
        }
        Rule::set => Expr::Set(pair.into_inner().map(parse_expr).collect()),
        Rule::bytes_expr => Expr::Bytes(
            hex::decode(
                pair.into_inner()
                    .next()
                    .unwrap()
                    .as_str()
                    .trim_start_matches("0x"),
            )
            .unwrap_or_default(),
        ),
        Rule::lambda => {
            let mut parts = pair.into_inner();
            let arg = parts.next().unwrap().as_str().to_string();
            let body = Box::new(parse_expr(parts.next().unwrap()));
            Expr::Lambda { arg, body }
        }
        Rule::list_comprehension => {
            let mut parts = pair.into_inner();
            let expr = Box::new(parse_expr(parts.next().unwrap()));
            let var = parts.next().unwrap().as_str().to_string();
            let iterable = Box::new(parse_expr(parts.next().unwrap()));
            Expr::ListComprehension {
                expr,
                var,
                iterable,
            }
        }
        Rule::parallel_for_expr => {
            let mut parts = pair.into_inner();
            let var = parts.next().unwrap().as_str().to_string();
            let iterable = Box::new(parse_expr(parts.next().unwrap()));
            let body = parse_body_stmts(parts);
            Expr::ParallelFor {
                var,
                iterable,
                body,
            }
        }
        Rule::variant => {
            // Grammar `variant` (ident "(" expr? ")") also matches single-argument and
            // nullary function calls in expression position (e.g. `hex(5)`, `cyclic(16)`,
            // `Elf("./vuln")`). Only the Option/Result constructors are genuine enum
            // variants; everything else is a function call.
            let mut parts = pair.into_inner();
            let name = parts.next().unwrap().as_str().to_string();
            let value = parts.next().map(parse_expr);
            const ENUM_VARIANTS: &[&str] = &["Some", "Ok", "Err", "None"];
            if ENUM_VARIANTS.contains(&name.as_str()) {
                Expr::Variant(name, value.map(Box::new))
            } else {
                let args = match value {
                    Some(v) => vec![(None, v)],
                    None => Vec::new(),
                };
                Expr::Call { name, args }
            }
        }
        Rule::env => Expr::Env(
            pair.into_inner()
                .next()
                .unwrap()
                .as_str()
                .trim_matches('"')
                .to_string(),
        ),
        Rule::regex_match => {
            let mut parts = pair.into_inner();
            let regex = parts.next().unwrap().as_str().trim_matches('/').to_string();
            let haystack = Box::new(parse_primary(parts.next().unwrap()));
            Expr::RegexMatch { regex, haystack }
        }
        Rule::await_expr => {
            let expr = Box::new(parse_primary(pair.into_inner().next().unwrap()));
            Expr::Await(expr)
        }
        Rule::call_func => {
            let mut parts = pair.into_inner();
            let name = parts.next().unwrap().as_str().to_string();
            let args = parts
                .map(|p| {
                    if p.as_rule() == Rule::named_arg {
                        let mut arg_parts = p.into_inner();
                        let key = arg_parts.next().unwrap().as_str().to_string();
                        let value = parse_expr(arg_parts.next().unwrap());
                        (Some(key), value)
                    } else {
                        (None, parse_expr(p))
                    }
                })
                .collect();
            Expr::Call { name, args }
        }
        Rule::call_macro => {
            let mut parts = pair.into_inner();
            let name = parts.next().unwrap().as_str().to_string();
            let args = parts.map(parse_expr).collect();
            Expr::MacroCall { name, args }
        }
        Rule::pack_expr => {
            let func_name = pair.as_str().split('(').next().unwrap();
            let size = match func_name {
                "p64" => 64,
                "p32" => 32,
                "p16" => 16,
                "p8" => 8,
                _ => 64,
            };
            let value = Box::new(parse_expr(pair.into_inner().next().unwrap()));
            Expr::Pack { size, value }
        }
        Rule::unpack_expr => {
            let func_name = pair.as_str().split('(').next().unwrap();
            let size = match func_name {
                "u64" => 64,
                "u32" => 32,
                "u16" => 16,
                "u8" => 8,
                _ => 64,
            };
            let data = Box::new(parse_expr(pair.into_inner().next().unwrap()));
            Expr::Unpack { size, data }
        }
        Rule::range => {
            let mut parts = pair.into_inner();
            let start_expr = parse_expr(parts.next().unwrap());
            let end_expr = parse_expr(parts.next().unwrap());

            // Both bounds written as numbers keep the literal form the loop
            // reads directly. A computed bound used to collapse to 0 here, so
            // `for i in 4..n` ran zero times and said nothing; it becomes a
            // `range(4, n)` call instead, which is evaluated for real.
            match (&start_expr, &end_expr) {
                (Expr::Literal(Literal::Number(start)), Expr::Literal(Literal::Number(end))) => {
                    Expr::Literal(Literal::String(format!("{}..{}", start, end)))
                }
                _ => Expr::Call {
                    name: "range".to_string(),
                    args: vec![(None, start_expr), (None, end_expr)],
                },
            }
        }
        Rule::logical_or => parse_logical_or(pair),
        Rule::logical_and => parse_logical_and(pair),
        Rule::bitwise => parse_bitwise(pair),
        Rule::term => parse_term(pair),
        Rule::factor => parse_factor(pair),
        Rule::unary => parse_unary(pair),
        Rule::primary => parse_primary(pair),
        _ => unreachable!("Unexpected expr rule: {:?}", pair.as_rule()),
    }
}

fn parse_pipe(pair: Pair<Rule>) -> Expr {
    let mut stages = Vec::new();
    for p in pair.into_inner() {
        stages.push(parse_logical_or(p));
    }
    if stages.len() == 1 {
        stages.into_iter().next().unwrap()
    } else {
        Expr::Pipe { stages }
    }
}

fn parse_logical_or(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_logical_and(parts.next().unwrap());
    while let Some(next) = parts.next() {
        let right = parse_logical_and(next);
        left = Expr::BinaryOp {
            op: "or".to_string(),
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    left
}

fn parse_logical_and(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_comparison(parts.next().unwrap());
    while let Some(next) = parts.next() {
        let right = parse_comparison(next);
        left = Expr::BinaryOp {
            op: "and".to_string(),
            left: Box::new(left),
            right: Box::new(right),
        };
    }
    left
}

fn parse_comparison(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_bitwise(parts.next().unwrap());
    while let Some(op_pair) = parts.next() {
        if op_pair.as_rule() == Rule::comp_op {
            let right = parse_bitwise(parts.next().unwrap());
            left = Expr::ComparisonOp {
                op: op_pair.as_str().to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        } else {
            left = parse_bitwise(op_pair);
        }
    }
    left
}

fn parse_bitwise(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_term(parts.next().unwrap());
    while let Some(op_pair) = parts.next() {
        if op_pair.as_rule() == Rule::bit_op {
            let right = parse_term(parts.next().unwrap());
            left = Expr::BinaryOp {
                op: op_pair.as_str().to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        } else {
            left = parse_term(op_pair);
        }
    }
    left
}

fn parse_term(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_factor(parts.next().unwrap());
    while let Some(op_pair) = parts.next() {
        if op_pair.as_rule() == Rule::add_op {
            let right = parse_factor(parts.next().unwrap());
            left = Expr::BinaryOp {
                op: op_pair.as_str().to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        } else {
            left = parse_factor(op_pair);
        }
    }
    left
}

fn parse_factor(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner();
    let mut left = parse_unary(parts.next().unwrap());
    while let Some(op_pair) = parts.next() {
        if op_pair.as_rule() == Rule::mul_op {
            let right = parse_unary(parts.next().unwrap());
            left = Expr::BinaryOp {
                op: op_pair.as_str().to_string(),
                left: Box::new(left),
                right: Box::new(right),
            };
        } else {
            left = parse_unary(op_pair);
        }
    }
    left
}

fn parse_unary(pair: Pair<Rule>) -> Expr {
    let mut parts = pair.into_inner().peekable();

    // Optional leading unary operator ("-", "!", "not").
    let unary_op = if parts
        .peek()
        .map(|p| p.as_rule() == Rule::unary_op)
        .unwrap_or(false)
    {
        Some(parts.next().unwrap().as_str().to_string())
    } else {
        None
    };

    let mut base = parse_primary(parts.next().unwrap());

    let mut parts = parts.peekable();
    while let Some(postfix) = parts.next() {
        if postfix.as_rule() == Rule::postfix {
            let inner = postfix.into_inner().next().unwrap();
            match inner.as_rule() {
                // .field / .method - a dot followed by a call is a method call
                // (kept as MethodChain for e.g. .trim()/.split()); otherwise it
                // is field access, which desugars to indexing by a string key so
                // maps read the same via obj.field and obj["field"].
                Rule::ident => {
                    let followed_by_call = parts
                        .peek()
                        .and_then(|p| {
                            if p.as_rule() == Rule::postfix {
                                p.clone().into_inner().next()
                            } else {
                                None
                            }
                        })
                        .map(|i| i.as_rule() == Rule::call_postfix)
                        .unwrap_or(false);
                    if followed_by_call {
                        base = Expr::MethodChain {
                            base: Box::new(base),
                            calls: vec![inner.as_str().to_string()],
                        };
                    } else {
                        base = Expr::Index {
                            base: Box::new(base),
                            index: Box::new(Expr::Literal(Literal::String(
                                inner.as_str().to_string(),
                            ))),
                        };
                    }
                }
                // (args...) - a function/constructor call in expression position
                Rule::call_postfix => {
                    let args: Vec<(Option<String>, Expr)> = inner
                        .into_inner()
                        .map(|p| {
                            if p.as_rule() == Rule::named_arg {
                                let mut arg_parts = p.into_inner();
                                let key = arg_parts.next().unwrap().as_str().to_string();
                                (Some(key), parse_expr(arg_parts.next().unwrap()))
                            } else {
                                (None, parse_expr(p))
                            }
                        })
                        .collect();
                    match base {
                        Expr::Ident(name) => base = Expr::Call { name, args },
                        // `receiver.method(args)`: the `.name` postfix produced
                        // a one-name MethodChain and this call_postfix carries
                        // the operands. Folding them into a MethodCall keeps the
                        // arguments instead of dropping them.
                        Expr::MethodChain {
                            base: receiver,
                            mut calls,
                        } if calls.len() == 1 => {
                            let method = calls.pop().expect("one call");
                            base = Expr::MethodCall {
                                base: receiver,
                                method,
                                args,
                            };
                        }
                        // A call on any other expression has no callable form in
                        // this AST; leave the base unchanged rather than corrupt it.
                        other => base = other,
                    }
                }
                // [index] or [start:end]
                Rule::index_postfix => {
                    let idx = inner.into_inner().next().unwrap();
                    if idx.as_rule() == Rule::slice_range {
                        // Bounds are optional: x[:8], x[8:], x[:] are all valid.
                        let mut range_parts = idx.into_inner();
                        let start = Box::new(
                            range_parts
                                .next()
                                .map(parse_expr)
                                .unwrap_or(Expr::Literal(Literal::Number(0))),
                        );
                        // i64::MIN is the "open end" sentinel (x[8:]) - the interpreter
                        // resolves it to the sequence length.
                        let end = Box::new(
                            range_parts
                                .next()
                                .map(parse_expr)
                                .unwrap_or(Expr::Literal(Literal::Number(i64::MIN))),
                        );
                        base = Expr::Slice {
                            base: Box::new(base),
                            start,
                            end,
                        };
                    } else {
                        base = Expr::Index {
                            base: Box::new(base),
                            index: Box::new(parse_expr(idx)),
                        };
                    }
                }
                _ => {}
            }
        }
    }

    // Apply a leading unary operator by desugaring into existing AST nodes
    // (no dedicated UnaryOp variant exists): -x => 0 - x, !x / not x => x == false.
    match unary_op.as_deref() {
        Some("-") => Expr::BinaryOp {
            op: "-".to_string(),
            left: Box::new(Expr::Literal(Literal::Number(0))),
            right: Box::new(base),
        },
        Some("!") | Some("not") => Expr::ComparisonOp {
            op: "==".to_string(),
            left: Box::new(base),
            right: Box::new(Expr::Literal(Literal::Boolean(false))),
        },
        _ => base,
    }
}

/// Reads an integer token, accepting decimal and `0x` hex.
///
/// The grammar's `number` rule allows both forms, while the statement parsers
/// used `parse::<u32>()`, which panics on `0x10`. Every numeric argument goes
/// through here instead.
fn token_integer(pair: &pest::iterators::Pair<Rule>) -> Result<u64, String> {
    parse_number_literal(pair.as_str()).map(|value| value as u64)
}

/// A command list that carries a parse failure to evaluation time.
///
/// Parser actions return `Vec<Command>` rather than a `Result`, so an
/// unrepresentable argument travels as an invalid literal and is reported when
/// the command runs. That keeps a bad argument an error instead of a panic or a
/// silent zero.
fn invalid_command(reason: String) -> Vec<Command> {
    vec![Command::Expr(Expr::Literal(Literal::Invalid(reason)))]
}

/// Parses a numeric literal into its 64-bit value.
///
/// Hex literals cover the full unsigned range: `0xffffffffffffffff` is the bit
/// pattern of `-1`, not `0`. A literal that does not fit in 64 bits is reported
/// rather than coerced, because a dropped address or payload word is worse than
/// a parse error. A fractional literal keeps its integer part and warns, since
/// Talon numbers are 64-bit integers.
fn parse_number_literal(text: &str) -> Result<i64, String> {
    let trimmed = text.trim();

    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16)
            .map(|value| value as i64)
            .map_err(|_| {
                format!(
                "the hex literal 0x{} does not fit in 64 bits; every address and payload word is a \
                 64-bit value",
                hex
            )
            });
    }

    if let Ok(value) = trimmed.parse::<i64>() {
        return Ok(value);
    }
    // A positive decimal between i64::MAX and u64::MAX keeps its bit pattern.
    if let Ok(value) = trimmed.parse::<u64>() {
        return Ok(value as i64);
    }
    // Talon's numbers are 64-bit integers, so a fractional literal keeps its
    // integer part. Scripts already rely on this (a shipped example calls
    // sleep(0.5)), so it stays, but it is no longer silent: truncation is a
    // defined conversion, not a value dropped on the floor.
    if let Ok(value) = trimmed.parse::<f64>() {
        warn_fractional_literal(trimmed);
        return Ok(value.trunc() as i64);
    }

    Err(format!("the numeric literal {} is not a number", trimmed))
}

/// Warns, once, that a fractional literal lost its fraction.
fn warn_fractional_literal(text: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);

    if WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    let message = format!(
        "the literal {} is fractional and Talon numbers are 64-bit integers, so its fraction is \
         dropped. Use an integer (milliseconds instead of seconds, for example) where the exact \
         value matters.",
        text
    );
    if log::max_level() >= log::Level::Warn {
        log::warn!("{}", message);
    } else {
        eprintln!("[PARSE] warning: {}", message);
    }
}

/// Parses `b"..."` or `hex"..."` into the hex digits of the bytes it denotes.
///
/// The interpreter decodes `Literal::ByteArray` from hex, so this returns hex and
/// every path that already handles byte arrays works unchanged.
fn parse_bytes_literal(text: &str) -> Result<String, String> {
    if let Some(inner) = text.strip_prefix("hex\"") {
        let digits = inner
            .strip_suffix('"')
            .ok_or_else(|| format!("the byte literal {} is missing its closing quote", text))?;
        let cleaned: String = digits
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '_')
            .collect();
        if cleaned.len() % 2 != 0 {
            return Err(format!(
                "hex\"{}\" has an odd number of hex digits, so it is not a whole number of bytes",
                digits
            ));
        }
        if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "hex\"{}\" contains a character that is not a hex digit",
                digits
            ));
        }
        return Ok(cleaned.to_lowercase());
    }

    let inner = text
        .strip_prefix("b\"")
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| format!("the byte literal {} is not of the form b\"...\"", text))?;
    Ok(hex::encode(unescape_bytes(inner)?))
}

/// Turns the body of a `b"..."` literal into bytes.
///
/// Each `\xNN` is exactly one byte, which is what a payload needs; a character
/// written literally contributes its UTF-8 encoding.
fn unescape_bytes(inner: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();

    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buffer = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            continue;
        }

        match chars.next() {
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('0') => out.push(0),
            Some('\\') => out.push(b'\\'),
            Some('"') => out.push(b'"'),
            Some('\'') => out.push(b'\''),
            Some('x') => {
                let hi = chars.next().filter(|d| d.is_ascii_hexdigit());
                let lo = chars.peek().copied().filter(|d| d.is_ascii_hexdigit());
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        chars.next();
                        let byte = u8::from_str_radix(&format!("{}{}", hi, lo), 16)
                            .map_err(|_| format!("\\x{}{} is not a byte", hi, lo))?;
                        out.push(byte);
                    }
                    _ => {
                        return Err(
                            "a \\x escape in a byte literal needs exactly two hex digits, as in \
                             b\"\\x90\""
                                .to_string(),
                        )
                    }
                }
            }
            Some(other) => {
                out.push(b'\\');
                let mut buffer = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
            None => out.push(b'\\'),
        }
    }

    Ok(out)
}

/// Warns, once, when a text string uses a `\xNN` escape above 0x7f.
///
/// A text string is UTF-8, so `\x90` there becomes the two bytes `c2 90` and a
/// payload built from it is wrong. The escape still works the way it always did,
/// but the warning names the literal that produces exactly one byte.
fn warn_on_lossy_escapes(raw: &str) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);

    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            continue;
        }
        if chars.next() != Some('x') {
            continue;
        }
        let hi = chars.next();
        let lo = chars.next();
        let (Some(hi), Some(lo)) = (hi, lo) else {
            continue;
        };
        let Ok(byte) = u8::from_str_radix(&format!("{}{}", hi, lo), 16) else {
            continue;
        };
        if byte < 0x80 {
            continue;
        }
        if WARNED.swap(true, Ordering::Relaxed) {
            return;
        }
        let message = format!(
            "a text string contains the escape \\x{:02x}; a text string is UTF-8, so this becomes \
             two bytes and any payload built from it is wrong. Write raw bytes as b\"\\x{:02x}\" \
             or hex\"{:02x}\" instead.",
            byte, byte, byte
        );
        if log::max_level() >= log::Level::Warn {
            log::warn!("{}", message);
        } else {
            eprintln!("[PARSE] warning: {}", message);
        }
        return;
    }
}

/// Translate the common backslash escape sequences in a string literal.
/// Unknown escapes are left untouched (backslash preserved) so that, e.g.,
/// a Windows path written as "C:\\Users" or even "C:\Users" survives intact.
fn unescape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('x') => {
                // \xNN hex byte (useful for payload literals)
                let hi = chars.peek().copied().filter(|d| d.is_ascii_hexdigit());
                if let Some(hi) = hi {
                    chars.next();
                    let lo = chars.peek().copied().filter(|d| d.is_ascii_hexdigit());
                    if let Some(lo) = lo {
                        chars.next();
                        if let Ok(byte) = u8::from_str_radix(&format!("{}{}", hi, lo), 16) {
                            out.push(byte as char);
                            continue;
                        }
                    }
                    // not a full \xNN - emit what we consumed literally
                    out.push('\\');
                    out.push('x');
                    out.push(hi);
                } else {
                    out.push('\\');
                    out.push('x');
                }
            }
            // Unknown escape: keep the backslash and the following char verbatim.
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn parse_primary(pair: Pair<Rule>) -> Expr {
    match pair.as_rule() {
        Rule::primary => parse_expr(pair.into_inner().next().unwrap()),
        Rule::expr => parse_expr(pair),
        _ => parse_expr(pair),
    }
}

/// Parse a block's worth of statements where the caller cannot return an error
/// (`parse_expr` returns an `Expr`). A statement that fails to parse becomes an
/// invalid literal command, so a bad body surfaces at evaluation time rather
/// than being silently dropped.
fn parse_body_stmts<'a>(pairs: impl Iterator<Item = Pair<'a, Rule>>) -> Vec<Command> {
    pairs
        .flat_map(|stmt| match parse_stmt(stmt) {
            Ok(commands) => commands,
            Err(reason) => vec![Command::Expr(Expr::Literal(Literal::Invalid(reason)))],
        })
        .collect()
}
