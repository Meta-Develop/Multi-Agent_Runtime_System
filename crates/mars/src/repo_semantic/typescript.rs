use std::path::{Component, Path, PathBuf};

use super::{
    child_path, symbol_id, AdapterOutput, LanguageAdapter, SemanticDependency,
    SemanticDependencyKind, SemanticImport, SemanticReExport, SemanticScanError,
    SemanticScanErrorKind, SemanticSymbol, SemanticSymbolKind, SourceIndex,
};

const MAX_TS_NESTING_DEPTH: usize = 256;

/// Bounded, deterministic TypeScript/JavaScript adapter.
///
/// Extracts module-level and class-level declarations (`function`, `class`,
/// class methods, `interface`, `type`, `enum`, `namespace`/`module`, exported
/// `const`/`let`/`var` bindings and arrow functions) as well as ES module
/// `import` / `export ... from` edges and CommonJS `require(...)` edges.
pub(super) struct TypeScriptAdapter;

impl LanguageAdapter for TypeScriptAdapter {
    fn language_id(&self) -> &'static str {
        "typescript"
    }

    fn matches(&self, path: &Path) -> bool {
        matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs")
        )
    }

    fn module_path(&self, file: &Path) -> Vec<String> {
        ts_module_path(file)
    }

    fn parse(
        &self,
        file: &Path,
        source: &str,
        repository_files: &[PathBuf],
        output: AdapterOutput<'_>,
    ) {
        parse_typescript(file, source, repository_files, output);
    }
}

fn ts_module_path(file: &Path) -> Vec<String> {
    let mut parts = file
        .components()
        .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
        .collect::<Vec<_>>();
    if let Some(last) = parts.last_mut() {
        for ext in [".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs"] {
            if let Some(stripped) = last.strip_suffix(ext) {
                *last = stripped.to_string();
                break;
            }
        }
    }
    if parts.len() > 1 && parts.last().is_some_and(|last| last == "index") {
        parts.pop();
    }
    if parts.is_empty() {
        parts.push("module".to_string());
    }
    parts
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    StringLit(String),
    Punct(char),
    Arrow,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

impl Token {
    fn is_ident(&self, text: &str) -> bool {
        matches!(&self.kind, TokenKind::Ident(ident) if ident == text)
    }

    fn as_ident(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Ident(ident) => Some(ident.as_str()),
            _ => None,
        }
    }

    fn as_string(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::StringLit(value) => Some(value.as_str()),
            _ => None,
        }
    }

    fn is_punct(&self, ch: char) -> bool {
        matches!(self.kind, TokenKind::Punct(c) if c == ch)
    }
}

fn tokenize(source: &str) -> Result<Vec<Token>, (usize, String)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    let mut tokens = Vec::new();
    let mut brace_depth = 0usize;
    // Track template-literal interpolation brace depths so `}` resumes template lexing.
    let mut template_brace_depths: Vec<usize> = Vec::new();

    while index < len {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        // Line comment
        if byte == b'/' && index + 1 < len && bytes[index + 1] == b'/' {
            index += 2;
            while index < len && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        // Block comment
        if byte == b'/' && index + 1 < len && bytes[index + 1] == b'*' {
            let start = index;
            index += 2;
            let mut closed = false;
            while index + 1 < len {
                if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err((start, "unterminated block comment".to_string()));
            }
            continue;
        }
        // Single or double quoted string
        if byte == b'\'' || byte == b'"' {
            let quote = byte;
            let start = index;
            index += 1;
            let mut value = String::new();
            let mut closed = false;
            while index < len {
                let current = bytes[index];
                if current == b'\\' {
                    if index + 1 < len {
                        value.push(bytes[index + 1] as char);
                        index += 2;
                        continue;
                    }
                    break;
                }
                if current == quote {
                    index += 1;
                    closed = true;
                    break;
                }
                if current == b'\n' || current == b'\r' {
                    break;
                }
                if let Some(ch) = source[index..].chars().next() {
                    value.push(ch);
                    index += ch.len_utf8();
                } else {
                    break;
                }
            }
            if !closed {
                return Err((start, "unterminated string literal".to_string()));
            }
            tokens.push(Token {
                kind: TokenKind::StringLit(value),
                start,
                end: index,
            });
            continue;
        }
        // Template literal
        if byte == b'`' {
            let start = index;
            index += 1;
            let (end_pos, entered_expr) = scan_template_segment(source, index, start)?;
            index = end_pos;
            if entered_expr {
                if template_brace_depths.len() >= MAX_TS_NESTING_DEPTH {
                    return Err((start, "template literal nesting depth exceeded".to_string()));
                }
                brace_depth = brace_depth.saturating_add(1);
                template_brace_depths.push(brace_depth);
            } else {
                tokens.push(Token {
                    kind: TokenKind::StringLit(String::new()),
                    start,
                    end: index,
                });
            }
            continue;
        }
        // Arrow `=>`
        if byte == b'=' && index + 1 < len && bytes[index + 1] == b'>' {
            tokens.push(Token {
                kind: TokenKind::Arrow,
                start: index,
                end: index + 2,
            });
            index += 2;
            continue;
        }
        // Identifier / keyword
        if is_ts_ident_start(source, index) {
            let start = index;
            if let Some(ch) = source[index..].chars().next() {
                index += ch.len_utf8();
            }
            while index < len && is_ts_ident_continue(source, index) {
                if let Some(ch) = source[index..].chars().next() {
                    index += ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Ident(source[start..index].to_string()),
                start,
                end: index,
            });
            continue;
        }
        // Numbers (skip cleanly so `1e-5` doesn't look like ident)
        if byte.is_ascii_digit() {
            index += 1;
            while index < len
                && (bytes[index].is_ascii_alphanumeric()
                    || bytes[index] == b'_'
                    || bytes[index] == b'.')
            {
                index += 1;
            }
            continue;
        }
        // Braces with template-literal resumption
        if byte == b'{' {
            brace_depth = brace_depth.saturating_add(1);
            if brace_depth > MAX_TS_NESTING_DEPTH {
                return Err((index, "block nesting depth exceeded".to_string()));
            }
            tokens.push(Token {
                kind: TokenKind::Punct('{'),
                start: index,
                end: index + 1,
            });
            index += 1;
            continue;
        }
        if byte == b'}' {
            if template_brace_depths.last().copied() == Some(brace_depth) {
                template_brace_depths.pop();
                brace_depth = brace_depth.saturating_sub(1);
                let start = index;
                index += 1;
                let (end_pos, entered_expr) = scan_template_segment(source, index, start)?;
                index = end_pos;
                if entered_expr {
                    brace_depth = brace_depth.saturating_add(1);
                    template_brace_depths.push(brace_depth);
                }
                continue;
            }
            if brace_depth == 0 {
                return Err((index, "unmatched closing brace '}'".to_string()));
            }
            brace_depth -= 1;
            tokens.push(Token {
                kind: TokenKind::Punct('}'),
                start: index,
                end: index + 1,
            });
            index += 1;
            continue;
        }

        if let Some(ch) = source[index..].chars().next() {
            let start = index;
            index += ch.len_utf8();
            if matches!(
                ch,
                '(' | ')' | '[' | ']' | ';' | ',' | ':' | '=' | '.' | '*' | '<' | '>' | '?' | '@'
            ) {
                tokens.push(Token {
                    kind: TokenKind::Punct(ch),
                    start,
                    end: index,
                });
            }
        } else {
            break;
        }
    }

    if brace_depth != 0 || !template_brace_depths.is_empty() {
        return Err((
            len.saturating_sub(1),
            "unclosed block or template literal".to_string(),
        ));
    }
    Ok(tokens)
}

fn scan_template_segment(
    source: &str,
    mut index: usize,
    origin: usize,
) -> Result<(usize, bool), (usize, String)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    while index < len {
        let current = bytes[index];
        if current == b'\\' {
            index = (index + 2).min(len);
            continue;
        }
        if current == b'`' {
            return Ok((index + 1, false));
        }
        if current == b'$' && index + 1 < len && bytes[index + 1] == b'{' {
            return Ok((index + 2, true));
        }
        index += 1;
    }
    Err((origin, "unterminated template literal".to_string()))
}

fn is_ts_ident_start(source: &str, index: usize) -> bool {
    source
        .get(index..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == '_' || ch == '$' || ch.is_alphabetic())
}

fn is_ts_ident_continue(source: &str, index: usize) -> bool {
    source
        .get(index..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == '_' || ch == '$' || ch.is_alphanumeric())
}

fn parse_typescript(
    file: &Path,
    source: &str,
    repository_files: &[PathBuf],
    output: AdapterOutput<'_>,
) {
    let source_index = SourceIndex::new(source);
    let tokens = match tokenize(source) {
        Ok(tokens) => tokens,
        Err((offset, message)) => {
            *output.parse_error = Some(SemanticScanError {
                file: file.to_path_buf(),
                kind: SemanticScanErrorKind::Parse,
                message,
                span: Some(source_index.span_bytes(offset, offset.saturating_add(1))),
            });
            return;
        }
    };
    let module_path = ts_module_path(file);
    parse_scope(
        file,
        &module_path,
        None,
        &tokens,
        0,
        tokens.len(),
        repository_files,
        &source_index,
        0,
        output,
    );
}

#[allow(clippy::too_many_arguments)]
fn parse_scope(
    file: &Path,
    module_path: &[String],
    parent_symbol: Option<&str>,
    tokens: &[Token],
    start: usize,
    end: usize,
    repository_files: &[PathBuf],
    source_index: &SourceIndex,
    depth: usize,
    mut output: AdapterOutput<'_>,
) {
    if depth > MAX_TS_NESTING_DEPTH {
        return;
    }
    let mut i = start;
    while i < end {
        // Skip decorators `@Decorator(...)`
        if tokens[i].is_punct('@') {
            i += 1;
            while i < end && (tokens[i].as_ident().is_some() || tokens[i].is_punct('.')) {
                i += 1;
            }
            if i < end && tokens[i].is_punct('(') {
                i = skip_balanced(tokens, i, end, '(', ')');
            }
            continue;
        }
        if tokens[i].is_punct(';') {
            i += 1;
            continue;
        }

        let stmt_start = i;

        // `import ...`
        if tokens[i].is_ident("import") {
            i = parse_import_statement(
                file,
                module_path,
                tokens,
                i,
                end,
                repository_files,
                source_index,
                &mut output,
            );
            continue;
        }

        // Track leading modifiers (`export`, `default`, `declare`, `abstract`, `async`, `const`)
        let mut is_exported = false;
        let mut is_default = false;
        while i < end {
            if tokens[i].is_ident("export") {
                is_exported = true;
                i += 1;
            } else if tokens[i].is_ident("default") {
                is_default = true;
                i += 1;
            } else if tokens[i].is_ident("declare")
                || tokens[i].is_ident("abstract")
                || tokens[i].is_ident("async")
            {
                i += 1;
            } else {
                break;
            }
        }
        if i >= end {
            break;
        }

        // Re-exports: `export { ... } from "..."` or `export * [as ns] from "..."` or `export type { ... } from "..."`
        if is_exported && !is_default {
            let mut probe = i;
            if probe < end && tokens[probe].is_ident("type") {
                probe += 1;
            }
            if probe < end && (tokens[probe].is_punct('{') || tokens[probe].is_punct('*')) {
                i = parse_reexport_statement(
                    file,
                    module_path,
                    tokens,
                    stmt_start,
                    probe,
                    end,
                    repository_files,
                    source_index,
                    &mut output,
                );
                continue;
            }
        }

        let visibility = if is_exported { "public" } else { "private" }.to_string();

        // `function [*] name(...) { ... }`
        if tokens[i].is_ident("function") {
            let mut pos = i + 1;
            if pos < end && tokens[pos].is_punct('*') {
                pos += 1;
            }
            let name = if pos < end {
                tokens[pos]
                    .as_ident()
                    .map(str::to_string)
                    .or_else(|| is_default.then(|| "default".to_string()))
            } else {
                None
            };
            if let Some(name) = name {
                let stmt_end = find_decl_end(tokens, pos, end);
                let span =
                    source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);
                let qualified_path = child_path(module_path, &name);
                let id = symbol_id(file, SemanticSymbolKind::Function, &qualified_path, span);
                output.symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name,
                    qualified_path,
                    kind: SemanticSymbolKind::Function,
                    visibility,
                    parent_symbol: parent_symbol.map(str::to_string),
                    impl_target: None,
                    impl_trait: None,
                    span,
                });
                i = stmt_end;
                continue;
            }
        }

        // `class Name ... { ... }`
        if tokens[i].is_ident("class") {
            let pos = i + 1;
            let name = if pos < end {
                tokens[pos]
                    .as_ident()
                    .map(str::to_string)
                    .or_else(|| is_default.then(|| "default".to_string()))
            } else {
                None
            };
            if let Some(name) = name {
                if let Some(brace_open) = find_opening_brace(tokens, pos, end) {
                    let brace_close = skip_balanced(tokens, brace_open, end, '{', '}');
                    let span = source_index
                        .span_bytes(tokens[stmt_start].start, tokens[brace_close - 1].end);
                    let qualified_path = child_path(module_path, &name);
                    let class_id =
                        symbol_id(file, SemanticSymbolKind::Struct, &qualified_path, span);
                    output.symbols.push(SemanticSymbol {
                        id: class_id.clone(),
                        file: file.to_path_buf(),
                        name: name.clone(),
                        qualified_path: qualified_path.clone(),
                        kind: SemanticSymbolKind::Struct,
                        visibility,
                        parent_symbol: parent_symbol.map(str::to_string),
                        impl_target: None,
                        impl_trait: None,
                        span,
                    });
                    parse_class_members(
                        file,
                        &qualified_path,
                        &class_id,
                        &name,
                        tokens,
                        brace_open + 1,
                        brace_close.saturating_sub(1),
                        source_index,
                        output.symbols,
                    );
                    i = brace_close;
                    continue;
                }
            }
        }

        // `interface Name ... { ... }`
        if tokens[i].is_ident("interface") {
            if let Some(name) = tokens.get(i + 1).and_then(Token::as_ident) {
                let stmt_end = find_decl_end(tokens, i + 2, end);
                let span =
                    source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);
                let qualified_path = child_path(module_path, name);
                let id = symbol_id(file, SemanticSymbolKind::Trait, &qualified_path, span);
                output.symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name: name.to_string(),
                    qualified_path,
                    kind: SemanticSymbolKind::Trait,
                    visibility,
                    parent_symbol: parent_symbol.map(str::to_string),
                    impl_target: None,
                    impl_trait: None,
                    span,
                });
                i = stmt_end;
                continue;
            }
        }

        // `type Name ... = ...;`
        if tokens[i].is_ident("type") {
            if let Some(name) = tokens.get(i + 1).and_then(Token::as_ident) {
                let stmt_end = find_statement_end(tokens, i + 2, end);
                let span =
                    source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);
                let qualified_path = child_path(module_path, name);
                let id = symbol_id(file, SemanticSymbolKind::TypeAlias, &qualified_path, span);
                output.symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name: name.to_string(),
                    qualified_path,
                    kind: SemanticSymbolKind::TypeAlias,
                    visibility,
                    parent_symbol: parent_symbol.map(str::to_string),
                    impl_target: None,
                    impl_trait: None,
                    span,
                });
                i = stmt_end;
                continue;
            }
        }

        // `[const] enum Name { ... }`
        let enum_pos = if tokens[i].is_ident("const")
            && tokens.get(i + 1).is_some_and(|tok| tok.is_ident("enum"))
        {
            Some(i + 1)
        } else if tokens[i].is_ident("enum") {
            Some(i)
        } else {
            None
        };
        if let Some(enum_idx) = enum_pos {
            if let Some(name) = tokens.get(enum_idx + 1).and_then(Token::as_ident) {
                let stmt_end = find_decl_end(tokens, enum_idx + 2, end);
                let span =
                    source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);
                let qualified_path = child_path(module_path, name);
                let id = symbol_id(file, SemanticSymbolKind::Enum, &qualified_path, span);
                output.symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name: name.to_string(),
                    qualified_path,
                    kind: SemanticSymbolKind::Enum,
                    visibility,
                    parent_symbol: parent_symbol.map(str::to_string),
                    impl_target: None,
                    impl_trait: None,
                    span,
                });
                i = stmt_end;
                continue;
            }
        }

        // `namespace Name { ... }` / `module Name { ... }`
        if tokens[i].is_ident("namespace") || tokens[i].is_ident("module") {
            if let Some(name) = tokens.get(i + 1).and_then(Token::as_ident) {
                if let Some(brace_open) = find_opening_brace(tokens, i + 2, end) {
                    let brace_close = skip_balanced(tokens, brace_open, end, '{', '}');
                    let span = source_index
                        .span_bytes(tokens[stmt_start].start, tokens[brace_close - 1].end);
                    let qualified_path = child_path(module_path, name);
                    let ns_id = symbol_id(file, SemanticSymbolKind::Module, &qualified_path, span);
                    output.symbols.push(SemanticSymbol {
                        id: ns_id.clone(),
                        file: file.to_path_buf(),
                        name: name.to_string(),
                        qualified_path: qualified_path.clone(),
                        kind: SemanticSymbolKind::Module,
                        visibility,
                        parent_symbol: parent_symbol.map(str::to_string),
                        impl_target: None,
                        impl_trait: None,
                        span,
                    });
                    parse_scope(
                        file,
                        &qualified_path,
                        Some(&ns_id),
                        tokens,
                        brace_open + 1,
                        brace_close.saturating_sub(1),
                        repository_files,
                        source_index,
                        depth + 1,
                        AdapterOutput {
                            symbols: output.symbols,
                            imports: output.imports,
                            re_exports: output.re_exports,
                            dependencies: output.dependencies,
                            parse_error: output.parse_error,
                        },
                    );
                    i = brace_close;
                    continue;
                }
            }
        }

        // `const|let|var name = ...`
        if tokens[i].is_ident("const") || tokens[i].is_ident("let") || tokens[i].is_ident("var") {
            let stmt_end = find_statement_end(tokens, i + 1, end);
            let span = source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);
            // Check CommonJS `require("...")` inside this declaration
            if let Some(specifier) = find_require_specifier(tokens, i + 1, stmt_end) {
                let alias = tokens
                    .get(i + 1)
                    .and_then(Token::as_ident)
                    .map(str::to_string);
                record_import(
                    file,
                    module_path,
                    &specifier,
                    alias,
                    false,
                    &visibility,
                    span,
                    repository_files,
                    output.imports,
                    output.dependencies,
                );
            }
            if let Some(name) = tokens.get(i + 1).and_then(Token::as_ident) {
                let is_fn_value = is_function_initializer(tokens, i + 2, stmt_end);
                if is_exported || is_fn_value {
                    let kind = if is_fn_value {
                        SemanticSymbolKind::Function
                    } else {
                        SemanticSymbolKind::Const
                    };
                    let qualified_path = child_path(module_path, name);
                    let id = symbol_id(file, kind, &qualified_path, span);
                    output.symbols.push(SemanticSymbol {
                        id,
                        file: file.to_path_buf(),
                        name: name.to_string(),
                        qualified_path,
                        kind,
                        visibility,
                        parent_symbol: parent_symbol.map(str::to_string),
                        impl_target: None,
                        impl_trait: None,
                        span,
                    });
                }
            }
            i = stmt_end;
            continue;
        }

        // Skip unrecognized statement or block cleanly
        if tokens[i].is_punct('{') {
            i = skip_balanced(tokens, i, end, '{', '}');
        } else {
            i += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_class_members(
    file: &Path,
    class_qualified: &[String],
    class_id: &str,
    class_name: &str,
    tokens: &[Token],
    start: usize,
    end: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) {
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('@') {
            i += 1;
            while i < end && (tokens[i].as_ident().is_some() || tokens[i].is_punct('.')) {
                i += 1;
            }
            if i < end && tokens[i].is_punct('(') {
                i = skip_balanced(tokens, i, end, '(', ')');
            }
            continue;
        }
        if tokens[i].is_punct(';') {
            i += 1;
            continue;
        }
        let member_start = i;
        let mut visibility = "public".to_string();
        while i < end {
            if tokens[i].is_ident("private") {
                visibility = "private".to_string();
                i += 1;
            } else if tokens[i].is_ident("protected") {
                visibility = "protected".to_string();
                i += 1;
            } else if tokens[i].is_ident("public") {
                visibility = "public".to_string();
                i += 1;
            } else if tokens[i].is_ident("static")
                || tokens[i].is_ident("readonly")
                || tokens[i].is_ident("abstract")
                || tokens[i].is_ident("override")
                || tokens[i].is_ident("async")
                || tokens[i].is_ident("declare")
                || tokens[i].is_ident("get")
                || tokens[i].is_ident("set")
                || tokens[i].is_punct('*')
            {
                i += 1;
            } else {
                break;
            }
        }
        if i >= end {
            break;
        }
        if let Some(name) = tokens[i].as_ident() {
            let mut probe = i + 1;
            if probe < end && tokens[probe].is_punct('?') {
                probe += 1;
            }
            // Skip optional generic parameters `<T>`
            if probe < end && tokens[probe].is_punct('<') {
                probe = skip_angles(tokens, probe, end);
            }
            if probe < end && tokens[probe].is_punct('(') {
                let after_params = skip_balanced(tokens, probe, end, '(', ')');
                let member_end = find_decl_end(tokens, after_params, end);
                let span =
                    source_index.span_bytes(tokens[member_start].start, tokens[member_end - 1].end);
                let qualified_path = child_path(class_qualified, name);
                let id = symbol_id(file, SemanticSymbolKind::Method, &qualified_path, span);
                symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name: name.to_string(),
                    qualified_path,
                    kind: SemanticSymbolKind::Method,
                    visibility,
                    parent_symbol: Some(class_id.to_string()),
                    impl_target: Some(class_name.to_string()),
                    impl_trait: None,
                    span,
                });
                i = member_end;
                continue;
            }
        }
        if tokens[i].is_punct('{') {
            i = skip_balanced(tokens, i, end, '{', '}');
        } else {
            i = find_statement_end(tokens, i + 1, end);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_import_statement(
    file: &Path,
    module_path: &[String],
    tokens: &[Token],
    start: usize,
    end: usize,
    repository_files: &[PathBuf],
    source_index: &SourceIndex,
    output: &mut AdapterOutput<'_>,
) -> usize {
    // Dynamic `import(...)` expression is not a static import declaration.
    if tokens.get(start + 1).is_some_and(|tok| tok.is_punct('(')) {
        return start + 1;
    }
    let stmt_end = find_statement_end(tokens, start + 1, end);
    let span = source_index.span_bytes(tokens[start].start, tokens[stmt_end - 1].end);

    // Side-effect import: `import "./side-effect";`
    if let Some(specifier) = tokens.get(start + 1).and_then(Token::as_string) {
        record_import(
            file,
            module_path,
            specifier,
            None,
            false,
            "private",
            span,
            repository_files,
            output.imports,
            output.dependencies,
        );
        return stmt_end;
    }

    // Find `from "specifier"` inside `[start + 1 .. stmt_end]`
    let mut from_idx = None;
    for idx in (start + 1)..stmt_end {
        if tokens[idx].is_ident("from") && tokens.get(idx + 1).and_then(Token::as_string).is_some()
        {
            from_idx = Some(idx);
            break;
        }
    }
    let Some(from_pos) = from_idx else {
        return stmt_end;
    };
    let Some(specifier) = tokens.get(from_pos + 1).and_then(Token::as_string) else {
        return stmt_end;
    };

    let mut glob = false;
    let mut alias = None;
    let mut idx = start + 1;
    if idx < from_pos && tokens[idx].is_ident("type") {
        idx += 1;
    }
    while idx < from_pos {
        if tokens[idx].is_punct('*') {
            glob = true;
            if idx + 2 < from_pos && tokens[idx + 1].is_ident("as") {
                alias = tokens[idx + 2].as_ident().map(str::to_string);
            }
            break;
        }
        idx += 1;
    }
    record_import(
        file,
        module_path,
        specifier,
        alias,
        glob,
        "private",
        span,
        repository_files,
        output.imports,
        output.dependencies,
    );
    stmt_end
}

#[allow(clippy::too_many_arguments)]
fn parse_reexport_statement(
    file: &Path,
    module_path: &[String],
    tokens: &[Token],
    stmt_start: usize,
    body_start: usize,
    end: usize,
    repository_files: &[PathBuf],
    source_index: &SourceIndex,
    output: &mut AdapterOutput<'_>,
) -> usize {
    let stmt_end = find_statement_end(tokens, body_start, end);
    let span = source_index.span_bytes(tokens[stmt_start].start, tokens[stmt_end - 1].end);

    let mut from_idx = None;
    for idx in body_start..stmt_end {
        if tokens[idx].is_ident("from") && tokens.get(idx + 1).and_then(Token::as_string).is_some()
        {
            from_idx = Some(idx);
            break;
        }
    }
    let Some(from_pos) = from_idx else {
        return stmt_end;
    };
    let Some(specifier) = tokens.get(from_pos + 1).and_then(Token::as_string) else {
        return stmt_end;
    };

    let glob = tokens[body_start].is_punct('*');
    let alias = if glob && body_start + 2 < from_pos && tokens[body_start + 1].is_ident("as") {
        tokens[body_start + 2].as_ident().map(str::to_string)
    } else {
        None
    };

    output.re_exports.push(SemanticReExport {
        file: file.to_path_buf(),
        module_path: module_path.to_vec(),
        path: specifier.to_string(),
        alias,
        glob,
        visibility: "public".to_string(),
        span,
    });
    output.dependencies.push(SemanticDependency {
        from_file: file.to_path_buf(),
        from_module: module_path.to_vec(),
        to: specifier.to_string(),
        to_file: resolve_ts_import(file, specifier, repository_files),
        kind: SemanticDependencyKind::Import,
        span,
    });
    stmt_end
}

#[allow(clippy::too_many_arguments)]
fn record_import(
    file: &Path,
    module_path: &[String],
    specifier: &str,
    alias: Option<String>,
    glob: bool,
    visibility: &str,
    span: super::SourceSpan,
    repository_files: &[PathBuf],
    imports: &mut Vec<SemanticImport>,
    dependencies: &mut Vec<SemanticDependency>,
) {
    imports.push(SemanticImport {
        file: file.to_path_buf(),
        module_path: module_path.to_vec(),
        path: specifier.to_string(),
        alias,
        glob,
        visibility: visibility.to_string(),
        span,
    });
    dependencies.push(SemanticDependency {
        from_file: file.to_path_buf(),
        from_module: module_path.to_vec(),
        to: specifier.to_string(),
        to_file: resolve_ts_import(file, specifier, repository_files),
        kind: SemanticDependencyKind::Import,
        span,
    });
}

fn find_require_specifier(tokens: &[Token], start: usize, end: usize) -> Option<String> {
    let mut i = start;
    while i + 3 < end {
        if tokens[i].is_ident("require")
            && tokens[i + 1].is_punct('(')
            && tokens[i + 3].is_punct(')')
        {
            if let Some(spec) = tokens[i + 2].as_string() {
                return Some(spec.to_string());
            }
        }
        i += 1;
    }
    None
}

fn is_function_initializer(tokens: &[Token], start: usize, end: usize) -> bool {
    let mut depth = 0usize;
    let mut saw_eq = false;
    for tok in &tokens[start..end] {
        if tok.is_punct('(') || tok.is_punct('[') || tok.is_punct('{') {
            depth += 1;
        } else if tok.is_punct(')') || tok.is_punct(']') || tok.is_punct('}') {
            depth = depth.saturating_sub(1);
        } else if depth == 0 && !saw_eq && tok.is_punct('=') {
            saw_eq = true;
        } else if saw_eq
            && depth == 0
            && (matches!(tok.kind, TokenKind::Arrow) || tok.is_ident("function"))
        {
            return true;
        }
    }
    false
}

fn find_opening_brace(tokens: &[Token], start: usize, end: usize) -> Option<usize> {
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('{') {
            return Some(i);
        }
        if tokens[i].is_punct(';') {
            return None;
        }
        if tokens[i].is_punct('(') {
            i = skip_balanced(tokens, i, end, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_balanced(tokens, i, end, '[', ']');
            continue;
        }
        i += 1;
    }
    None
}

fn find_decl_end(tokens: &[Token], start: usize, end: usize) -> usize {
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('{') {
            return skip_balanced(tokens, i, end, '{', '}');
        }
        if tokens[i].is_punct(';') {
            return i + 1;
        }
        if tokens[i].is_punct('(') {
            i = skip_balanced(tokens, i, end, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_balanced(tokens, i, end, '[', ']');
            continue;
        }
        i += 1;
    }
    end.max(start.saturating_add(1).min(tokens.len()))
}

fn find_statement_end(tokens: &[Token], start: usize, end: usize) -> usize {
    let mut i = start;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    while i < end {
        if tokens[i].is_punct('(') {
            paren += 1;
        } else if tokens[i].is_punct(')') {
            paren = paren.saturating_sub(1);
        } else if tokens[i].is_punct('[') {
            bracket += 1;
        } else if tokens[i].is_punct(']') {
            bracket = bracket.saturating_sub(1);
        } else if tokens[i].is_punct('{') {
            brace += 1;
        } else if tokens[i].is_punct('}') {
            brace = brace.saturating_sub(1);
            if paren == 0
                && bracket == 0
                && brace == 0
                && !tokens.get(i + 1).is_some_and(continues_after_closing_brace)
            {
                return if tokens.get(i + 1).is_some_and(|tok| tok.is_punct(';')) {
                    i + 2
                } else {
                    i + 1
                };
            }
        } else if paren == 0 && bracket == 0 && brace == 0 && tokens[i].is_punct(';') {
            return i + 1;
        } else if paren == 0
            && bracket == 0
            && brace == 0
            && i > start
            && is_top_level_decl_starter(&tokens[i])
        {
            return i;
        }
        i += 1;
    }
    end
}

fn continues_after_closing_brace(token: &Token) -> bool {
    matches!(
        token.as_ident(),
        Some("from" | "as" | "satisfies" | "extends" | "implements")
    ) || matches!(
        token.kind,
        TokenKind::Punct('=' | ',' | '.' | '(' | '[' | '?' | ':')
    )
}

fn is_top_level_decl_starter(token: &Token) -> bool {
    matches!(
        token.as_ident(),
        Some(
            "import"
                | "export"
                | "function"
                | "class"
                | "interface"
                | "enum"
                | "namespace"
                | "const"
                | "let"
                | "var"
        )
    )
}

fn skip_balanced(tokens: &[Token], start: usize, end: usize, open: char, close: char) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        if tokens[i].is_punct(open) {
            depth += 1;
        } else if tokens[i].is_punct(close) {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    end
}

fn skip_angles(tokens: &[Token], start: usize, end: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('<') {
            depth += 1;
        } else if tokens[i].is_punct('>') {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        } else if tokens[i].is_punct('{') || tokens[i].is_punct(';') {
            return i;
        }
        i += 1;
    }
    end
}

fn resolve_ts_import(
    file: &Path,
    specifier: &str,
    repository_files: &[PathBuf],
) -> Option<PathBuf> {
    if !specifier.starts_with("./") && !specifier.starts_with("../") {
        return None;
    }
    let parent = file.parent().unwrap_or_else(|| Path::new(""));
    let joined = normalize_relative_path(&parent.join(specifier))?;
    let mut candidates = Vec::new();
    candidates.push(joined.clone());
    // TypeScript ESM imports often write `.js`/`.jsx`/`.mjs`/`.cjs` to refer to `.ts`/`.tsx`/`.mts`/`.cts` sources.
    if let Some(stem) = joined.to_str().and_then(|s| {
        s.strip_suffix(".js")
            .or_else(|| s.strip_suffix(".jsx"))
            .or_else(|| s.strip_suffix(".mjs"))
            .or_else(|| s.strip_suffix(".cjs"))
    }) {
        for ext in [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"] {
            candidates.push(PathBuf::from(format!("{stem}{ext}")));
        }
    } else if let Some(base) = joined.to_str() {
        if !base.is_empty() {
            for ext in [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"] {
                candidates.push(PathBuf::from(format!("{base}{ext}")));
            }
        }
        for index_file in [
            "index.ts",
            "index.tsx",
            "index.mts",
            "index.cts",
            "index.js",
            "index.jsx",
            "index.mjs",
            "index.cjs",
        ] {
            candidates.push(joined.join(index_file));
        }
    }
    candidates
        .into_iter()
        .find(|candidate| repository_files.binary_search(candidate).is_ok())
}

fn normalize_relative_path(path: &Path) -> Option<PathBuf> {
    let mut normalized = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop()?;
            }
            Component::Normal(part) => normalized.push(part),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::new();
    for part in normalized {
        out.push(part);
    }
    Some(out)
}
