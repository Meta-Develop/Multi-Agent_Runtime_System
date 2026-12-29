use std::path::{Path, PathBuf};

use super::{
    child_path, symbol_id, AdapterOutput, LanguageAdapter, SemanticDependency,
    SemanticDependencyKind, SemanticImport, SemanticScanError, SemanticScanErrorKind,
    SemanticSymbol, SemanticSymbolKind, SourceIndex,
};

const MAX_GO_NESTING_DEPTH: usize = 256;

/// Bounded, deterministic Go adapter.
///
/// Extracts `package` declarations, top-level `func` declarations, receiver
/// methods (`func (r *Type) Method(...)`), `type` declarations (`struct`,
/// `interface`, type aliases/definitions, including grouped `type ( ... )`),
/// `const`/`var` declarations (single and grouped), and `import` edges.
pub(super) struct GoAdapter;

impl LanguageAdapter for GoAdapter {
    fn language_id(&self) -> &'static str {
        "go"
    }

    fn matches(&self, path: &Path) -> bool {
        path.extension().and_then(|ext| ext.to_str()) == Some("go")
    }

    fn module_path(&self, file: &Path) -> Vec<String> {
        go_dir_module_path(file)
    }

    fn parse(
        &self,
        file: &Path,
        source: &str,
        repository_files: &[PathBuf],
        output: AdapterOutput<'_>,
    ) {
        parse_go(file, source, repository_files, output);
    }
}

fn go_dir_module_path(file: &Path) -> Vec<String> {
    let mut parts = file
        .parent()
        .map(|parent| {
            parent
                .components()
                .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if parts.is_empty() {
        if let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) {
            parts.push(stem.to_string());
        } else {
            parts.push("main".to_string());
        }
    }
    parts
}

fn go_package_module_path(file: &Path, package_name: &str) -> Vec<String> {
    let mut parts = file
        .parent()
        .map(|parent| {
            parent
                .components()
                .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if parts.last().map(String::as_str) != Some(package_name) {
        parts.push(package_name.to_string());
    }
    parts
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GoTokenKind {
    Ident(String),
    StringLit(String),
    Punct(char),
    Newline,
}

#[derive(Debug, Clone)]
struct GoToken {
    kind: GoTokenKind,
    start: usize,
    end: usize,
}

impl GoToken {
    fn is_ident(&self, text: &str) -> bool {
        matches!(&self.kind, GoTokenKind::Ident(ident) if ident == text)
    }

    fn as_ident(&self) -> Option<&str> {
        match &self.kind {
            GoTokenKind::Ident(ident) => Some(ident.as_str()),
            _ => None,
        }
    }

    fn as_string(&self) -> Option<&str> {
        match &self.kind {
            GoTokenKind::StringLit(value) => Some(value.as_str()),
            _ => None,
        }
    }

    fn is_punct(&self, ch: char) -> bool {
        matches!(self.kind, GoTokenKind::Punct(c) if c == ch)
    }

    fn is_newline(&self) -> bool {
        matches!(self.kind, GoTokenKind::Newline)
    }
}

fn tokenize_go(source: &str) -> Result<Vec<GoToken>, (usize, String)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    let mut tokens = Vec::new();
    let mut brace_depth = 0usize;

    while index < len {
        let byte = bytes[index];
        if byte == b'\n' {
            tokens.push(GoToken {
                kind: GoTokenKind::Newline,
                start: index,
                end: index + 1,
            });
            index += 1;
            continue;
        }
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
        // Interpreted string literal `"..."`
        if byte == b'"' {
            let start = index;
            index += 1;
            let mut value = String::new();
            let mut closed = false;
            while index < len {
                let current = bytes[index];
                if current == b'\\' {
                    index += 1;
                    if let Some(escaped) = source.get(index..).and_then(|rest| rest.chars().next())
                    {
                        value.push(escaped);
                        index += escaped.len_utf8();
                        continue;
                    }
                    break;
                }
                if current == b'"' {
                    index += 1;
                    closed = true;
                    break;
                }
                if current == b'\n' {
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
                return Err((start, "unterminated Go string literal".to_string()));
            }
            tokens.push(GoToken {
                kind: GoTokenKind::StringLit(value),
                start,
                end: index,
            });
            continue;
        }
        // Raw string literal `` `...` ``
        if byte == b'`' {
            let start = index;
            index += 1;
            let mut closed = false;
            let content_start = index;
            while index < len {
                if bytes[index] == b'`' {
                    let value = source[content_start..index].to_string();
                    index += 1;
                    tokens.push(GoToken {
                        kind: GoTokenKind::StringLit(value),
                        start,
                        end: index,
                    });
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err((start, "unterminated Go raw string literal".to_string()));
            }
            continue;
        }
        // Rune literal `'...'`
        if byte == b'\'' {
            let start = index;
            index += 1;
            let mut closed = false;
            while index < len {
                let current = bytes[index];
                if current == b'\\' {
                    index += 1;
                    if let Some(escaped) = source.get(index..).and_then(|rest| rest.chars().next())
                    {
                        index += escaped.len_utf8();
                        continue;
                    }
                    break;
                }
                if current == b'\'' {
                    index += 1;
                    closed = true;
                    break;
                }
                if current == b'\n' {
                    break;
                }
                if let Some(ch) = source.get(index..).and_then(|rest| rest.chars().next()) {
                    index += ch.len_utf8();
                } else {
                    break;
                }
            }
            if !closed {
                return Err((start, "unterminated Go rune literal".to_string()));
            }
            continue;
        }
        // Identifier / keyword
        if is_go_ident_start(source, index) {
            let start = index;
            if let Some(ch) = source[index..].chars().next() {
                index += ch.len_utf8();
            }
            while index < len && is_go_ident_continue(source, index) {
                if let Some(ch) = source[index..].chars().next() {
                    index += ch.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(GoToken {
                kind: GoTokenKind::Ident(source[start..index].to_string()),
                start,
                end: index,
            });
            continue;
        }
        // Numbers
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
        if byte == b'{' {
            brace_depth = brace_depth.saturating_add(1);
            if brace_depth > MAX_GO_NESTING_DEPTH {
                return Err((index, "Go block nesting depth exceeded".to_string()));
            }
            tokens.push(GoToken {
                kind: GoTokenKind::Punct('{'),
                start: index,
                end: index + 1,
            });
            index += 1;
            continue;
        }
        if byte == b'}' {
            if brace_depth == 0 {
                return Err((index, "unmatched closing brace '}'".to_string()));
            }
            brace_depth -= 1;
            tokens.push(GoToken {
                kind: GoTokenKind::Punct('}'),
                start: index,
                end: index + 1,
            });
            index += 1;
            continue;
        }
        if let Some(ch) = source[index..].chars().next() {
            let start = index;
            index += ch.len_utf8();
            if matches!(ch, '(' | ')' | '[' | ']' | ';' | ',' | '=' | '.' | '*') {
                tokens.push(GoToken {
                    kind: GoTokenKind::Punct(ch),
                    start,
                    end: index,
                });
            }
        } else {
            break;
        }
    }

    if brace_depth != 0 {
        return Err((len.saturating_sub(1), "unclosed Go block '{'".to_string()));
    }
    Ok(tokens)
}

fn is_go_ident_start(source: &str, index: usize) -> bool {
    source
        .get(index..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == '_' || ch.is_alphabetic())
}

fn is_go_ident_continue(source: &str, index: usize) -> bool {
    source
        .get(index..)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == '_' || ch.is_alphanumeric())
}

fn go_visibility(name: &str) -> String {
    if name.chars().next().is_some_and(char::is_uppercase) {
        "public".to_string()
    } else {
        "private".to_string()
    }
}

fn parse_go(
    file: &Path,
    source: &str,
    repository_files: &[PathBuf],
    mut output: AdapterOutput<'_>,
) {
    let source_index = SourceIndex::new(source);
    let tokens = match tokenize_go(source) {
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

    let mut module_path = go_dir_module_path(file);
    let len = tokens.len();
    let mut i = 0usize;
    let mut saw_package = false;

    while i < len {
        if tokens[i].is_newline() || tokens[i].is_punct(';') {
            i += 1;
            continue;
        }

        // `package foo`
        if tokens[i].is_ident("package") {
            let decl_start = i;
            let next = skip_newlines(&tokens, i + 1);
            if let Some(pkg_name) = tokens.get(next).and_then(GoToken::as_ident) {
                saw_package = true;
                module_path = go_package_module_path(file, pkg_name);
                let span = source_index.span_bytes(tokens[decl_start].start, tokens[next].end);
                let id = symbol_id(file, SemanticSymbolKind::Module, &module_path, span);
                output.symbols.push(SemanticSymbol {
                    id,
                    file: file.to_path_buf(),
                    name: pkg_name.to_string(),
                    qualified_path: module_path.clone(),
                    kind: SemanticSymbolKind::Module,
                    visibility: "public".to_string(),
                    parent_symbol: None,
                    impl_target: None,
                    impl_trait: None,
                    span,
                });
                i = next + 1;
                continue;
            }
        }

        // `import ...`
        if tokens[i].is_ident("import") {
            i = parse_go_import(
                file,
                &module_path,
                &tokens,
                i,
                repository_files,
                &source_index,
                &mut output,
            );
            continue;
        }

        // `func ...`
        if tokens[i].is_ident("func") {
            i = parse_go_func(
                file,
                &module_path,
                &tokens,
                i,
                &source_index,
                output.symbols,
            );
            continue;
        }

        // `type ...`
        if tokens[i].is_ident("type") {
            i = parse_go_type(
                file,
                &module_path,
                &tokens,
                i,
                &source_index,
                output.symbols,
            );
            continue;
        }

        // `const ...` / `var ...`
        if tokens[i].is_ident("const") || tokens[i].is_ident("var") {
            i = parse_go_const_or_var(
                file,
                &module_path,
                &tokens,
                i,
                &source_index,
                output.symbols,
            );
            continue;
        }

        if tokens[i].is_punct('{') {
            i = skip_go_balanced(&tokens, i, len, '{', '}');
        } else {
            i += 1;
        }
    }

    if !saw_package && !source.trim().is_empty() {
        *output.parse_error = Some(SemanticScanError {
            file: file.to_path_buf(),
            kind: SemanticScanErrorKind::Parse,
            message: "Go source file is missing a package declaration".to_string(),
            span: Some(source_index.span_bytes(0, 1)),
        });
    }
}

fn parse_go_import(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    start: usize,
    repository_files: &[PathBuf],
    source_index: &SourceIndex,
    output: &mut AdapterOutput<'_>,
) -> usize {
    let len = tokens.len();
    let i = skip_newlines(tokens, start + 1);
    if i >= len {
        return len;
    }
    if tokens[i].is_punct('(') {
        let close = skip_go_balanced(tokens, i, len, '(', ')');
        let mut cursor = i + 1;
        let inner_end = close.saturating_sub(1);
        while cursor < inner_end {
            if tokens[cursor].is_newline() || tokens[cursor].is_punct(';') {
                cursor += 1;
                continue;
            }
            cursor = parse_single_go_import_spec(
                file,
                module_path,
                tokens,
                cursor,
                inner_end,
                repository_files,
                source_index,
                output,
            );
        }
        return close;
    }
    parse_single_go_import_spec(
        file,
        module_path,
        tokens,
        i,
        len,
        repository_files,
        source_index,
        output,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_single_go_import_spec(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    start: usize,
    end: usize,
    repository_files: &[PathBuf],
    source_index: &SourceIndex,
    output: &mut AdapterOutput<'_>,
) -> usize {
    let mut i = start;
    let mut alias = None;
    let mut glob = false;

    if i < end && tokens[i].is_punct('.') {
        glob = true;
        i += 1;
    } else if i < end && tokens[i].as_ident().is_some() {
        alias = tokens[i].as_ident().map(str::to_string);
        i += 1;
    }

    if let Some(import_path) = tokens.get(i).and_then(GoToken::as_string) {
        let span = source_index.span_bytes(tokens[start].start, tokens[i].end);
        output.imports.push(SemanticImport {
            file: file.to_path_buf(),
            module_path: module_path.to_vec(),
            path: import_path.to_string(),
            alias,
            glob,
            visibility: "private".to_string(),
            span,
        });
        output.dependencies.push(SemanticDependency {
            from_file: file.to_path_buf(),
            from_module: module_path.to_vec(),
            to: import_path.to_string(),
            to_file: resolve_go_import(file, import_path, repository_files),
            kind: SemanticDependencyKind::Import,
            span,
        });
        return i + 1;
    }
    skip_to_line_end(tokens, start, end)
}

fn parse_go_func(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    start: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) -> usize {
    let len = tokens.len();
    let mut i = skip_newlines(tokens, start + 1);
    if i >= len {
        return len;
    }
    let mut receiver_type: Option<String> = None;
    if tokens[i].is_punct('(') {
        let close = skip_go_balanced(tokens, i, len, '(', ')');
        receiver_type = extract_go_receiver_type(tokens, i + 1, close.saturating_sub(1));
        i = skip_newlines(tokens, close);
    }
    let Some(name) = tokens.get(i).and_then(GoToken::as_ident) else {
        return skip_to_line_end(tokens, start + 1, len);
    };
    let end = find_go_func_end(tokens, i + 1, len);
    let span = source_index.span_bytes(tokens[start].start, tokens[end - 1].end);
    let (kind, qualified_path) = match receiver_type.as_deref() {
        Some(recv) => (
            SemanticSymbolKind::Method,
            child_path(&child_path(module_path, recv), name),
        ),
        None => (SemanticSymbolKind::Function, child_path(module_path, name)),
    };
    let id = symbol_id(file, kind, &qualified_path, span);
    symbols.push(SemanticSymbol {
        id,
        file: file.to_path_buf(),
        name: name.to_string(),
        qualified_path,
        kind,
        visibility: go_visibility(name),
        parent_symbol: None,
        impl_target: receiver_type,
        impl_trait: None,
        span,
    });
    end
}

fn extract_go_receiver_type(tokens: &[GoToken], start: usize, end: usize) -> Option<String> {
    // Receiver forms: `(r *Server)`, `(r Server)`, `(*Server)`, `(s *Store[T])`
    // Take the last identifier before any `[` generic type list.
    let mut candidate = None;
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('[') {
            break;
        }
        if let Some(ident) = tokens[i].as_ident() {
            candidate = Some(ident.to_string());
        }
        i += 1;
    }
    candidate
}

fn find_go_func_end(tokens: &[GoToken], start: usize, end: usize) -> usize {
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('(') {
            i = skip_go_balanced(tokens, i, end, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_go_balanced(tokens, i, end, '[', ']');
            continue;
        }
        if tokens[i].is_punct('{') {
            return skip_go_balanced(tokens, i, end, '{', '}');
        }
        if tokens[i].is_newline() || tokens[i].is_punct(';') {
            return i.max(start);
        }
        i += 1;
    }
    end
}

fn parse_go_type(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    start: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) -> usize {
    let len = tokens.len();
    let i = skip_newlines(tokens, start + 1);
    if i >= len {
        return len;
    }
    if tokens[i].is_punct('(') {
        let close = skip_go_balanced(tokens, i, len, '(', ')');
        let inner_end = close.saturating_sub(1);
        let mut cursor = i + 1;
        while cursor < inner_end {
            if tokens[cursor].is_newline() || tokens[cursor].is_punct(';') {
                cursor += 1;
                continue;
            }
            cursor = parse_single_go_type_spec(
                file,
                module_path,
                tokens,
                cursor,
                cursor,
                inner_end,
                source_index,
                symbols,
            );
        }
        return close;
    }
    parse_single_go_type_spec(
        file,
        module_path,
        tokens,
        start,
        i,
        len,
        source_index,
        symbols,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_single_go_type_spec(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    span_start_idx: usize,
    name_idx: usize,
    end: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) -> usize {
    let Some(name) = tokens.get(name_idx).and_then(GoToken::as_ident) else {
        return skip_to_line_end(tokens, name_idx + 1, end);
    };
    let mut probe = name_idx + 1;
    // Skip optional type parameters `[T any]`
    if probe < end && tokens[probe].is_punct('[') {
        probe = skip_go_balanced(tokens, probe, end, '[', ']');
    }
    let is_alias = probe < end && tokens[probe].is_punct('=');
    if is_alias {
        probe += 1;
    }
    let (kind, decl_end) = if !is_alias && probe < end && tokens[probe].is_ident("struct") {
        let end_idx = find_go_type_body_end(tokens, probe + 1, end);
        (SemanticSymbolKind::Struct, end_idx)
    } else if !is_alias && probe < end && tokens[probe].is_ident("interface") {
        let end_idx = find_go_type_body_end(tokens, probe + 1, end);
        (SemanticSymbolKind::Trait, end_idx)
    } else {
        let end_idx = skip_to_line_end(tokens, probe, end);
        (SemanticSymbolKind::TypeAlias, end_idx)
    };
    let last_token_idx = decl_end.saturating_sub(1).max(name_idx);
    let span = source_index.span_bytes(tokens[span_start_idx].start, tokens[last_token_idx].end);
    let qualified_path = child_path(module_path, name);
    let id = symbol_id(file, kind, &qualified_path, span);
    symbols.push(SemanticSymbol {
        id,
        file: file.to_path_buf(),
        name: name.to_string(),
        qualified_path,
        kind,
        visibility: go_visibility(name),
        parent_symbol: None,
        impl_target: None,
        impl_trait: None,
        span,
    });
    decl_end
}

fn find_go_type_body_end(tokens: &[GoToken], start: usize, end: usize) -> usize {
    let mut i = start;
    while i < end {
        if tokens[i].is_punct('{') {
            return skip_go_balanced(tokens, i, end, '{', '}');
        }
        if tokens[i].is_newline() || tokens[i].is_punct(';') {
            return i.max(start);
        }
        i += 1;
    }
    end
}

fn parse_go_const_or_var(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    start: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) -> usize {
    let len = tokens.len();
    let i = skip_newlines(tokens, start + 1);
    if i >= len {
        return len;
    }
    if tokens[i].is_punct('(') {
        let close = skip_go_balanced(tokens, i, len, '(', ')');
        let inner_end = close.saturating_sub(1);
        let mut cursor = i + 1;
        while cursor < inner_end {
            if tokens[cursor].is_newline() || tokens[cursor].is_punct(';') {
                cursor += 1;
                continue;
            }
            cursor = parse_go_value_spec(
                file,
                module_path,
                tokens,
                cursor,
                cursor,
                inner_end,
                source_index,
                symbols,
            );
        }
        return close;
    }
    parse_go_value_spec(
        file,
        module_path,
        tokens,
        start,
        i,
        len,
        source_index,
        symbols,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_go_value_spec(
    file: &Path,
    module_path: &[String],
    tokens: &[GoToken],
    span_start_idx: usize,
    first_ident_idx: usize,
    end: usize,
    source_index: &SourceIndex,
    symbols: &mut Vec<SemanticSymbol>,
) -> usize {
    let mut names = Vec::new();
    let mut i = first_ident_idx;
    while i < end {
        if let Some(ident) = tokens[i].as_ident() {
            names.push((ident.to_string(), i));
            i += 1;
            if i < end && tokens[i].is_punct(',') {
                i += 1;
                continue;
            }
        }
        break;
    }
    let spec_end = skip_go_expr_to_line_end(tokens, i, end);
    let last_idx = spec_end.saturating_sub(1).max(first_ident_idx);
    let span = source_index.span_bytes(tokens[span_start_idx].start, tokens[last_idx].end);
    for (name, _) in names {
        if name == "_" {
            continue;
        }
        let qualified_path = child_path(module_path, &name);
        let id = symbol_id(file, SemanticSymbolKind::Const, &qualified_path, span);
        symbols.push(SemanticSymbol {
            id,
            file: file.to_path_buf(),
            name: name.clone(),
            qualified_path,
            kind: SemanticSymbolKind::Const,
            visibility: go_visibility(&name),
            parent_symbol: None,
            impl_target: None,
            impl_trait: None,
            span,
        });
    }
    spec_end
}

fn skip_newlines(tokens: &[GoToken], mut i: usize) -> usize {
    while i < tokens.len() && tokens[i].is_newline() {
        i += 1;
    }
    i
}

fn skip_to_line_end(tokens: &[GoToken], mut i: usize, end: usize) -> usize {
    while i < end {
        if tokens[i].is_newline() || tokens[i].is_punct(';') {
            return i + 1;
        }
        i += 1;
    }
    end
}

fn skip_go_expr_to_line_end(tokens: &[GoToken], mut i: usize, end: usize) -> usize {
    while i < end {
        if tokens[i].is_punct('{') {
            i = skip_go_balanced(tokens, i, end, '{', '}');
            continue;
        }
        if tokens[i].is_punct('(') {
            i = skip_go_balanced(tokens, i, end, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_go_balanced(tokens, i, end, '[', ']');
            continue;
        }
        if tokens[i].is_newline() || tokens[i].is_punct(';') {
            return i + 1;
        }
        i += 1;
    }
    end
}

fn skip_go_balanced(
    tokens: &[GoToken],
    start: usize,
    end: usize,
    open: char,
    close: char,
) -> usize {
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

fn resolve_go_import(
    file: &Path,
    import_path: &str,
    repository_files: &[PathBuf],
) -> Option<PathBuf> {
    let segments = import_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    if segments.is_empty() {
        return None;
    }
    // Match the longest suffix of the Go import path against directories in `repository_files`
    // containing `.go` files (excluding `_test.go` first, then any `.go` file).
    let mut best_match: Option<(usize, PathBuf)> = None;
    for candidate in repository_files {
        if candidate == file || candidate.extension().and_then(|ext| ext.to_str()) != Some("go") {
            continue;
        }
        let Some(parent) = candidate.parent() else {
            continue;
        };
        let dir_parts = parent
            .components()
            .filter_map(|component| component.as_os_str().to_str())
            .collect::<Vec<_>>();
        if dir_parts.is_empty() {
            continue;
        }
        let matched_len = common_suffix_len(&segments, &dir_parts);
        if matched_len == dir_parts.len() && matched_len > 0 {
            let is_test = candidate
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with("_test.go"));
            let score = matched_len * 2 + usize::from(!is_test);
            if best_match.as_ref().is_none_or(|(best_score, best_path)| {
                score > *best_score || (score == *best_score && candidate < best_path)
            }) {
                best_match = Some((score, candidate.clone()));
            }
        }
    }
    best_match.map(|(_, path)| path)
}

fn common_suffix_len(left: &[&str], right: &[&str]) -> usize {
    left.iter()
        .rev()
        .zip(right.iter().rev())
        .take_while(|(a, b)| a == b)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn go_lexer_handles_escaped_multibyte_utf8_in_strings_and_runes_without_panicking() {
        let src = concat!(
            "package utf8demo\n",
            "const Accent = \"\\é\"\n",
            "const Wide = \"prefix \\日本語 suffix\"\n",
            "const RuneEsc = '\\é'\n",
            "func Greet() string {\n",
            "\treturn Accent + Wide\n",
            "}\n",
        );
        let map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("pkg/utf8demo/demo.go"),
            src.to_string(),
        )]));
        assert!(
            map.errors.is_empty(),
            "multibyte UTF-8 escapes in Go must not panic or error: {:?}",
            map.errors
        );
        assert!(map.symbols.iter().any(|s| s.name == "Accent"));
        assert!(map.symbols.iter().any(|s| s.name == "Wide"));
        assert!(map.symbols.iter().any(|s| s.name == "Greet"));
    }
}
