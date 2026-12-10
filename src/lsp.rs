//! A language server for `.talon` files.
//!
//! The editor learns from the same table `help` prints: `crate::catalog`. Hover,
//! signature help, completion of functions and of named arguments, and a
//! diagnostic for a named argument that is not in the catalog all read it, so
//! the editor cannot describe something the interpreter does not do.
//!
//! It speaks the Language Server Protocol over standard input and output, one
//! `Content-Length` framed JSON message at a time. The reading, the answering
//! and the decisions are plain functions here, so they are tested without an
//! editor; `serve()` is the only part that touches the pipes.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use crate::catalog;

/// How the editor is told to send changes: the whole file every time.
const FULL_SYNC: i64 = 1;

/// The state one editor keeps for one connection.
pub struct Server {
    documents: HashMap<String, String>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Server {
            documents: HashMap::new(),
        }
    }

    /// The current text of a document the editor opened.
    pub fn document(&self, uri: &str) -> Option<&str> {
        self.documents.get(uri).map(String::as_str)
    }

    /// Answer one message. A notification returns None: the protocol expects no
    /// reply to it.
    pub fn handle(&mut self, message: &Value) -> Option<Value> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();

        let answer = |id: Option<Value>, result: Value| -> Option<Value> {
            id.map(|id| json!({"jsonrpc": "2.0", "id": id, "result": result}))
        };

        match method {
            "initialize" => answer(id, self.capabilities()),
            "initialized" | "exit" | "$/cancelRequest" => None,
            "shutdown" => answer(id, Value::Null),
            "textDocument/didOpen" => {
                if let Some(text) = message
                    .pointer("/params/textDocument/text")
                    .and_then(Value::as_str)
                {
                    let uri = message
                        .pointer("/params/textDocument/uri")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    self.documents.insert(uri.to_string(), text.to_string());
                    return Some(self.diagnostics_notification(uri));
                }
                None
            }
            "textDocument/didChange" => {
                let uri = message
                    .pointer("/params/textDocument/uri")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Some(text) = message
                    .pointer("/params/contentChanges/0/text")
                    .and_then(Value::as_str)
                {
                    self.documents.insert(uri.clone(), text.to_string());
                    return Some(self.diagnostics_notification(&uri));
                }
                None
            }
            "textDocument/hover" => {
                let (uri, line, character) = position_of(message);
                let hover = self
                    .document(&uri)
                    .and_then(|text| hover_at(text, line, character));
                answer(id, hover.unwrap_or(Value::Null))
            }
            "textDocument/completion" => {
                let (uri, line, character) = position_of(message);
                let items = match self.document(&uri) {
                    Some(text) => completion_at(text, line, character),
                    None => completion_items(None),
                };
                answer(id, json!({"isIncomplete": false, "items": items}))
            }
            "textDocument/signatureHelp" => {
                let (uri, line, character) = position_of(message);
                let help = self
                    .document(&uri)
                    .and_then(|text| signature_help_at(text, line, character));
                answer(id, help.unwrap_or(Value::Null))
            }
            _ => {
                // Unknown methods are answered as the protocol asks, so the
                // editor does not wait forever.
                id.map(|id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32601, "message": format!("unknown method '{}'", method)}
                    })
                })
            }
        }
    }

    /// Tell the editor about arguments the catalog does not have.
    fn diagnostics_notification(&self, uri: &str) -> Value {
        let diagnostics: Vec<Value> = self
            .document(uri)
            .map(|text| {
                unknown_named_arguments(text)
                    .iter()
                    .map(|warning| warning.diagnostic())
                    .collect()
            })
            .unwrap_or_default();
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {"uri": uri, "diagnostics": diagnostics}
        })
    }

    fn capabilities(&self) -> Value {
        json!({
            "capabilities": {
                "textDocumentSync": FULL_SYNC,
                "hoverProvider": true,
                "completionProvider": {
                    "triggerCharacters": [".", "(", ",", ":", " "],
                    "resolveProvider": false
                },
                "signatureHelpProvider": {
                    "triggerCharacters": ["(", ","]
                }
            },
            "serverInfo": {"name": "talon", "version": env!("CARGO_PKG_VERSION")}
        })
    }
}

// -- the protocol frames ---------------------------------------------------

/// Read one `Content-Length` framed message. None means the client closed.
pub fn read_message(reader: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut length: Option<usize> = None;
    loop {
        let mut header = String::new();
        let read = reader.read_line(&mut header)?;
        if read == 0 {
            return Ok(None);
        }
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some(rest) = header.strip_prefix("Content-Length:") {
            length = rest.trim().parse::<usize>().ok();
        }
    }
    let length = match length {
        Some(length) => length,
        None => return Ok(None),
    };
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    Ok(Some(String::from_utf8_lossy(&body).to_string()))
}

/// Write one `Content-Length` framed message.
pub fn write_message(writer: &mut impl Write, message: &Value) -> io::Result<()> {
    let body = message.to_string();
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()
}

/// Serve one editor until it closes the pipe.
pub fn serve() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut server = Server::new();

    while let Some(body) = read_message(&mut reader)? {
        let message: Value = match serde_json::from_str(&body) {
            Ok(message) => message,
            // A malformed message is answered with a parse error and the
            // server keeps serving; an editor must not be able to kill it.
            Err(reason) => {
                let error = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": reason.to_string()}
                });
                write_message(&mut writer, &error)?;
                continue;
            }
        };
        let exiting = message.get("method").and_then(Value::as_str) == Some("exit");
        if let Some(reply) = server.handle(&message) {
            write_message(&mut writer, &reply)?;
        }
        if exiting {
            break;
        }
    }
    Ok(())
}

// -- reading the code ------------------------------------------------------

fn is_identifier_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn position_of(message: &Value) -> (String, u32, u32) {
    let uri = message
        .pointer("/params/textDocument/uri")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let line = message
        .pointer("/params/position/line")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let character = message
        .pointer("/params/position/character")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    (uri, line, character)
}

/// The characters of a line, or an empty line when the position is past the end.
fn line_chars(text: &str, line: u32) -> Vec<char> {
    text.lines()
        .nth(line as usize)
        .map(|line| line.chars().collect())
        .unwrap_or_default()
}

/// The identifier under the cursor and the column it starts at.
pub fn word_at(text: &str, line: u32, character: u32) -> Option<(String, u32)> {
    let chars = line_chars(text, line);
    let mut start = (character as usize).min(chars.len());
    while start > 0 && is_identifier_char(chars[start - 1]) {
        start -= 1;
    }
    let mut end = start;
    while end < chars.len() && is_identifier_char(chars[end]) {
        end += 1;
    }
    if end == start {
        return None;
    }
    Some((chars[start..end].iter().collect(), start as u32))
}

/// Everything before the cursor on its line, and on the lines above it.
fn text_before(text: &str, line: u32, character: u32) -> String {
    let mut out = String::new();
    for (index, current) in text.lines().enumerate() {
        if index as u32 > line {
            break;
        }
        if index as u32 == line {
            let taken: String = current.chars().take(character as usize).collect();
            out.push_str(&taken);
            break;
        }
        out.push_str(current);
        out.push('\n');
    }
    out
}

/// The call the cursor sits inside: its name and which argument is being typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    pub name: String,
    pub active_parameter: usize,
}

/// Mark the characters that sit inside a string literal.
///
/// Counted forwards, so an unterminated string (the cursor is inside it while
/// the user types) marks only what follows its opening quote, and the call
/// around it is still found.
fn string_mask(chars: &[char]) -> Vec<bool> {
    let mut mask = vec![false; chars.len()];
    let mut in_string = false;
    for (index, c) in chars.iter().enumerate() {
        if *c == '"' && (index == 0 || chars[index - 1] != '\\') {
            in_string = !in_string;
        }
        mask[index] = in_string;
    }
    mask
}

/// Find the call whose parentheses contain the cursor.
///
/// Brackets and braces are followed as well as parentheses, and a comma inside
/// a string does not start a new argument. A call spread over several lines is
/// still found, because the search walks the whole text before the cursor.
pub fn enclosing_call(text: &str, line: u32, character: u32) -> Option<CallContext> {
    let before = text_before(text, line, character);
    let chars: Vec<char> = before.chars().collect();
    let strings = string_mask(&chars);
    let mut depth: i32 = 0;
    let mut active = 0usize;
    let mut index = chars.len();

    while index > 0 {
        index -= 1;
        if strings[index] || chars[index] == '"' {
            continue;
        }
        match chars[index] {
            ')' | ']' | '}' => depth += 1,
            '(' => {
                // depth counts groups already closed on the way back. At zero
                // this paren is still open, so it is the call around the cursor.
                if depth == 0 {
                    let mut name_end = index;
                    while name_end > 0 && chars[name_end - 1].is_whitespace() {
                        name_end -= 1;
                    }
                    let mut name_start = name_end;
                    while name_start > 0 && is_identifier_char(chars[name_start - 1]) {
                        name_start -= 1;
                    }
                    if name_start == name_end {
                        return None;
                    }
                    let name: String = chars[name_start..name_end].iter().collect();
                    return Some(CallContext {
                        name,
                        active_parameter: active,
                    });
                }
                depth -= 1;
            }
            // A list or a map in an argument: step over it, and keep looking for
            // the call it belongs to.
            '[' | '{' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            ',' if depth == 0 => active += 1,
            _ => {}
        }
    }
    None
}

// -- hover -----------------------------------------------------------------

fn entry_markdown(entry: &catalog::Entry) -> String {
    let (name, signature, description, parameters, returns, examples, category) = *entry;
    let mut text = format!("```talon\n{}\n```\n\n{}\n\n", signature, description);
    text.push_str(&format!("*{}* - returns {}\n", category, returns));
    if !parameters.is_empty() {
        text.push_str("\n**Arguments**\n");
        for parameter in parameters {
            text.push_str(&format!("- `{}`\n", parameter));
        }
    }
    if !examples.is_empty() {
        text.push_str("\n**Example**\n```talon\n");
        text.push_str(&examples.join("\n"));
        text.push_str("\n```\n");
    }
    if name != signature.split('(').next().unwrap_or(name) {
        text.push_str("\nThis is a method: call it on an object, as the signature shows.\n");
    }
    text
}

/// The hover text for the word at a position, if the catalog knows it.
pub fn hover_at(text: &str, line: u32, character: u32) -> Option<Value> {
    let (word, start) = word_at(text, line, character)?;
    let entry = catalog::entry(&word)?;
    Some(json!({
        "contents": {"kind": "markdown", "value": entry_markdown(entry)},
        "range": {
            "start": {"line": line, "character": start},
            "end": {"line": line, "character": start + word.len() as u32}
        }
    }))
}

// -- completion ------------------------------------------------------------

/// The parameter names of a builtin.
fn parameter_names(name: &str) -> Vec<String> {
    match catalog::entry(name) {
        Some((_, _, _, parameters, _, _, _)) => parameters
            .iter()
            .map(|parameter| {
                parameter
                    .split(':')
                    .next()
                    .unwrap_or(parameter)
                    .trim()
                    .to_string()
            })
            .collect(),
        None => Vec::new(),
    }
}

fn completion_item(label: &str, kind: i64, detail: &str, insert: &str) -> Value {
    json!({
        "label": label,
        "kind": kind,
        "detail": detail,
        "insertText": insert,
        "insertTextFormat": 2
    })
}

/// Completion items for the whole language, of one kind.
pub fn completion_items(kind_filter: Option<Filter>) -> Vec<Value> {
    let mut items = Vec::new();
    match kind_filter {
        Some(Filter::Method) => {
            for name in crate::builtins::METHOD_NAMES {
                items.push(completion_item(name, 2, "method", name));
            }
        }
        _ => {
            for entry in catalog::all() {
                let (name, signature, description, _, _, _, category) = *entry;
                items.push(completion_item(name, 3, signature, name));
                if let Some(last) = items.last_mut() {
                    last["documentation"] = json!({
                        "kind": "markdown",
                        "value": format!("{}\n\n*{}*", description, category)
                    });
                }
            }
            for keyword in crate::builtins::KEYWORDS {
                items.push(completion_item(keyword, 14, "keyword", keyword));
            }
        }
    }
    items
}

/// What the cursor position asks to be completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    /// After a dot: a field or a method of an object.
    Method,
    /// Inside a call's parentheses: a named argument, or one of its methods.
    NamedArgument,
    /// Anywhere else: a function or a keyword.
    Function,
}

/// Decide what the cursor is completing.
pub fn completion_context(text: &str, line: u32, character: u32) -> Filter {
    let before = text_before(text, line, character);
    let trimmed = before.trim_end();
    if trimmed.ends_with('.') {
        return Filter::Method;
    }
    if enclosing_call(text, line, character).is_some() {
        return Filter::NamedArgument;
    }
    Filter::Function
}

/// The completion items for a position.
pub fn completion_at(text: &str, line: u32, character: u32) -> Vec<Value> {
    match completion_context(text, line, character) {
        Filter::Function => completion_items(None),
        Filter::Method => completion_items(Some(Filter::Method)),
        Filter::NamedArgument => {
            let mut items = Vec::new();
            if let Some(call) = enclosing_call(text, line, character) {
                if let Some(entry) = catalog::entry(&call.name) {
                    let (_, signature, description, parameters, _, examples, _) = *entry;
                    for parameter in parameters {
                        let name = parameter.split(':').next().unwrap_or(parameter).trim();
                        let kind = parameter.rsplit(':').next().unwrap_or("").trim();
                        items.push(completion_item(
                            name,
                            5,
                            &format!("{}: {}", name, kind),
                            &format!("{}: ", name),
                        ));
                    }
                    if items.is_empty() {
                        // A call with no named arguments still wants its
                        // documentation in the list, so the user sees why.
                        items.push(completion_item(&call.name, 3, signature, signature));
                        if let Some(last) = items.last_mut() {
                            last["documentation"] =
                                json!({"kind": "markdown", "value": description});
                            last["insertText"] = json!(examples.first().copied().unwrap_or(""));
                        }
                    }
                }
            }
            items
        }
    }
}

// -- signature help --------------------------------------------------------

/// The signature of the call the cursor is inside, with the argument it is on.
pub fn signature_help_at(text: &str, line: u32, character: u32) -> Option<Value> {
    let call = enclosing_call(text, line, character)?;
    let (_, signature, description, parameters, returns, _, _) = *catalog::entry(&call.name)?;
    let mut infos = Vec::new();
    for parameter in parameters.iter() {
        let name = parameter.split(':').next().unwrap_or(parameter).trim();
        let kind = parameter.rsplit(':').next().unwrap_or("").trim();
        infos.push(json!({
            "label": parameter,
            "documentation": {"kind": "markdown", "value": format!("`{}` takes a {}", name, kind)}
        }));
    }
    Some(json!({
        "signatures": [{
            "label": format!("{} -> {}", signature, returns),
            "documentation": {"kind": "markdown", "value": description},
            "parameters": infos,
            "activeParameter": call.active_parameter
        }],
        "activeSignature": 0,
        "activeParameter": call.active_parameter
    }))
}

// -- named arguments that are not in the catalog ---------------------------

/// A named argument the catalog does not list, with the nearest real one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgumentWarning {
    pub builtin: String,
    pub typed: String,
    pub suggestion: Option<String>,
    /// Line the argument is on, counted from zero as the protocol does.
    pub line: u32,
    /// Column the argument starts at.
    pub character: u32,
}

impl ArgumentWarning {
    /// The sentence an editor shows under the squiggle.
    pub fn message(&self) -> String {
        match &self.suggestion {
            Some(suggestion) => format!(
                "{} has no named argument '{}'. Did you mean '{}'?",
                self.builtin, self.typed, suggestion
            ),
            None => format!(
                "{} has no named argument '{}'. Its arguments are listed by help(\"{}\").",
                self.builtin, self.typed, self.builtin
            ),
        }
    }

    /// The diagnostic an editor publishes for this warning.
    pub fn diagnostic(&self) -> Value {
        json!({
            "range": {
                "start": {"line": self.line, "character": self.character},
                "end": {"line": self.line, "character": self.character + self.typed.len() as u32}
            },
            "severity": 2,
            "source": "talon",
            "message": self.message()
        })
    }
}

/// Every named argument in the text whose builtin is known and whose name is not.
///
/// This is what lets an editor underline `recvuntill(conn, delimer: b"x")` and
/// point at `delim`, before the script runs and the argument is quietly unused.
pub fn unknown_named_arguments(text: &str) -> Vec<ArgumentWarning> {
    let mut warnings = Vec::new();
    for (index, c) in text.char_indices() {
        if c != '(' {
            continue;
        }
        let before = &text[..index];
        let name_start = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| is_identifier_char(*c))
            .last()
            .map(|(position, _)| position);
        let Some(name_start) = name_start else {
            continue;
        };
        let builtin = &before[name_start..];
        let Some((_, _, _, _parameters, _, _, _)) = catalog::entry(builtin) else {
            continue;
        };
        let known: Vec<String> = parameter_names(builtin);
        if known.is_empty() {
            continue;
        }
        let Some(close) = matching_paren(text, index) else {
            continue;
        };
        for (offset, argument) in split_arguments(&text[index + 1..close]) {
            let trimmed = argument.trim();
            let Some((label, _)) = trimmed.split_once(':') else {
                continue;
            };
            let label = label.trim();
            if label.is_empty() || !label.chars().all(is_identifier_char) || label.starts_with('"')
            {
                continue;
            }
            if known.iter().any(|known| known == label) {
                continue;
            }
            let leading = argument.len() - argument.trim_start().len();
            let (line, character) = line_and_column(text, index + 1 + offset + leading);
            let suggestion = nearest(label, &known);
            warnings.push(ArgumentWarning {
                builtin: builtin.to_string(),
                typed: label.to_string(),
                line,
                character,
                suggestion,
            });
        }
    }
    warnings
}

/// The nearest known name, when it is close enough to be worth naming.
fn nearest<'a>(typed: &str, known: &'a [String]) -> Option<String> {
    let mut best: Option<(usize, &'a String)> = None;
    for candidate in known {
        let distance = levenshtein(typed, candidate);
        if best
            .map(|(best_distance, _)| distance < best_distance)
            .unwrap_or(true)
        {
            best = Some((distance, candidate));
        }
    }
    match best {
        Some((distance, candidate)) if distance <= 3 => Some(candidate.clone()),
        _ => None,
    }
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_string = false;
    for (offset, c) in text[open..].char_indices() {
        if c == '"' {
            in_string = !in_string;
            continue;
        }
        if in_string {
            continue;
        }
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split the inside of a call on its commas, keeping each part's byte offset.
fn split_arguments(text: &str) -> Vec<(usize, &str)> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut in_string = false;
    let mut start = 0usize;
    for (offset, c) in text.char_indices() {
        if c == '"' {
            in_string = !in_string;
            continue;
        }
        if in_string {
            continue;
        }
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push((start, &text[start..offset]));
                start = offset + 1;
            }
            _ => {}
        }
    }
    parts.push((start, &text[start..]));
    parts
}

/// The line and column a byte offset sits at, counted from zero.
fn line_and_column(text: &str, offset: usize) -> (u32, u32) {
    let mut line = 0u32;
    let mut column = 0u32;
    for (position, c) in text.char_indices() {
        if position >= offset {
            break;
        }
        if c == '\n' {
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
    }
    (line, column)
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.iter().enumerate() {
        let mut diagonal = i;
        row[0] = i + 1;
        for (j, b) in right.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = if a == b {
                diagonal
            } else {
                1 + diagonal.min(above).min(row[j])
            };
            diagonal = above;
        }
    }
    row[right.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str =
        "let conn = ssh_connect(\"host\", \"user\", \"pass\")\nlet byte = ord(\"f\")\n";

    #[test]
    fn a_word_is_read_under_the_cursor() {
        let (word, start) = word_at(SCRIPT, 0, 15).expect("a word");
        assert_eq!(word, "ssh_connect");
        assert_eq!(start, 11);
    }

    #[test]
    fn a_position_on_a_space_has_no_word() {
        assert!(word_at(SCRIPT, 1, 10).is_none());
    }

    #[test]
    fn the_enclosing_call_and_its_argument_are_found() {
        let context = enclosing_call(SCRIPT, 0, 42).expect("inside ssh_connect");
        assert_eq!(context.name, "ssh_connect");
        assert_eq!(context.active_parameter, 2);
    }

    #[test]
    fn a_comma_inside_a_string_does_not_start_a_new_argument() {
        let text = "send(conn, b\"a,b\", now)\n";
        let context = enclosing_call(text, 0, text.len() as u32 - 2).expect("inside send");
        assert_eq!(context.active_parameter, 2);
    }

    #[test]
    fn nested_calls_count_their_own_arguments() {
        let text = "print(join(\"a\", \"b\"), repl\n";
        let context = enclosing_call(text, 0, text.len() as u32 - 1).expect("inside print");
        assert_eq!(context.name, "print");
        assert_eq!(context.active_parameter, 1, "the second argument of print");
    }

    #[test]
    fn hover_explains_a_builtin_from_the_catalog() {
        let hover = hover_at(SCRIPT, 1, 12).expect("hover text");
        let value = hover["contents"]["value"].as_str().unwrap();
        assert!(value.contains("ord("), "signature in hover: {}", value);
        assert!(
            value.to_lowercase().contains("byte value"),
            "description: {}",
            value
        );
    }

    #[test]
    fn hover_is_absent_for_a_word_the_catalog_does_not_know() {
        let text = "let x = not_a_builtin_at_all(1)\n";
        assert!(hover_at(text, 0, 10).is_none());
    }

    #[test]
    fn signature_help_names_the_argument_being_typed() {
        let help = signature_help_at(SCRIPT, 0, 42).expect("signature help");
        assert_eq!(help["activeParameter"], 2);
        let label = help["signatures"][0]["label"].as_str().unwrap();
        assert!(label.starts_with("ssh_connect("), "label: {}", label);
    }

    #[test]
    fn completion_after_a_dot_offers_methods_only() {
        let text = "let base = elf.\n";
        assert_eq!(
            completion_context(text, 0, text.len() as u32 - 1),
            Filter::Method
        );
        let items = completion_at(text, 0, text.len() as u32 - 1);
        assert!(items.iter().all(|item| item["detail"] == "method"));
        assert!(!items.is_empty());
    }

    #[test]
    fn completion_inside_a_call_offers_its_named_arguments() {
        let text = "let c = ssh_connect(\"host\", \n";
        let items = completion_at(text, 0, text.len() as u32 - 1);
        let labels: Vec<&str> = items
            .iter()
            .filter_map(|item| item["label"].as_str())
            .collect();
        assert!(labels.contains(&"port"), "labels: {:?}", labels);
    }

    #[test]
    fn completion_elsewhere_offers_functions() {
        let text = "let x = \n";
        let items = completion_at(text, 0, text.len() as u32 - 1);
        assert!(items.iter().any(|item| item["label"] == "cyclic"));
        assert!(items.len() > 100, "the whole catalog is offered");
    }

    #[test]
    fn a_misspelled_named_argument_is_pointed_at_the_right_one() {
        let text = "ssh_connect(\"h\", \"u\", \"p\", prot: 22)\n";
        let warnings = unknown_named_arguments(text);
        assert_eq!(warnings.len(), 1, "warnings: {:?}", warnings);
        assert_eq!(warnings[0].builtin, "ssh_connect");
        assert_eq!(warnings[0].typed, "prot");
        assert_eq!(warnings[0].suggestion.as_deref(), Some("port"));
    }

    #[test]
    fn a_correct_named_argument_is_not_reported() {
        let text = "ssh_connect(\"h\", \"u\", \"p\", port: 22)\n";
        assert!(unknown_named_arguments(text).is_empty());
    }

    #[test]
    fn an_unknown_call_is_not_reported_here() {
        let text = "sparkle(conn, delimer: 1)\n";
        assert!(unknown_named_arguments(text).is_empty());
    }

    #[test]
    fn a_frame_is_read_and_written_back() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let framed = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let mut reader = io::BufReader::new(framed.as_bytes());
        let message = read_message(&mut reader)
            .expect("read")
            .expect("one message");
        assert_eq!(message, body);

        let mut out = Vec::new();
        write_message(
            &mut out,
            &json!({"jsonrpc": "2.0", "id": 1, "result": null}),
        )
        .unwrap();
        let written = String::from_utf8(out).unwrap();
        assert!(
            written.starts_with("Content-Length: "),
            "frame: {}",
            written
        );
        assert!(written.contains(r#""id":1"#));
    }

    #[test]
    fn a_closed_pipe_ends_the_reader() {
        let mut reader = io::BufReader::new(&b""[..]);
        assert!(read_message(&mut reader).expect("read").is_none());
    }

    #[test]
    fn the_server_keeps_documents_and_answers_a_hover() {
        let mut server = Server::new();
        let opened = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": "file:///a.talon", "text": SCRIPT}}
        });
        let diagnostics = server.handle(&opened).expect("a diagnostics notification");
        assert_eq!(diagnostics["method"], "textDocument/publishDiagnostics");
        assert_eq!(
            diagnostics["params"]["diagnostics"]
                .as_array()
                .expect("an array")
                .len(),
            0,
            "a correct script has nothing to report"
        );

        let hover = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "textDocument/hover",
            "params": {"textDocument": {"uri": "file:///a.talon"}, "position": {"line": 1, "character": 12}}
        });
        let reply = server.handle(&hover).expect("a reply");
        assert_eq!(reply["id"], 7);
        assert!(reply["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("ord("));
    }

    #[test]
    fn a_misspelled_named_argument_becomes_a_diagnostic() {
        let mut server = Server::new();
        let text = "ssh_connect(\"h\", \"u\", \"p\", prot: 22)\n";
        let opened = json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": "file:///b.talon", "text": text}}
        });
        let notification = server.handle(&opened).expect("a diagnostics notification");
        let diagnostics = notification["params"]["diagnostics"]
            .as_array()
            .expect("an array");
        assert_eq!(diagnostics.len(), 1);
        let message = diagnostics[0]["message"].as_str().expect("a message");
        assert!(message.contains("prot"), "message: {}", message);
        assert!(message.contains("port"), "message: {}", message);
        assert_eq!(
            diagnostics[0]["range"]["start"]["character"], 27,
            "the column of the word prot"
        );
    }

    #[test]
    fn an_unknown_method_is_answered_with_an_error() {
        let mut server = Server::new();
        let message = json!({"jsonrpc": "2.0", "id": 3, "method": "textDocument/rename"});
        let reply = server.handle(&message).expect("a reply");
        assert_eq!(reply["error"]["code"], -32601);
    }

    #[test]
    fn initialization_announces_hover_completion_and_signatures() {
        let mut server = Server::new();
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
        let reply = server.handle(&message).expect("a reply");
        let capabilities = &reply["result"]["capabilities"];
        assert_eq!(capabilities["hoverProvider"], true);
        assert_eq!(
            capabilities["signatureHelpProvider"]["triggerCharacters"][0],
            "("
        );
        assert!(capabilities["completionProvider"]["triggerCharacters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == ":"));
    }
}
