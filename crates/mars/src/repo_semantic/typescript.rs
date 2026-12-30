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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrevLexeme {
    RegexAllowed,
    RegexAllowedKeyword,
    Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LexMode {
    Code,
    TemplateExpr { brace_depth: usize },
    JsxTag { tag: String },
    JsxChildren { tag: String },
    JsxExpr { brace_depth: usize },
}

fn is_regex_prefix_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "return"
            | "case"
            | "throw"
            | "in"
            | "instanceof"
            | "typeof"
            | "void"
            | "delete"
            | "new"
            | "yield"
            | "await"
            | "of"
            | "else"
            | "do"
            | "export"
            | "default"
    )
}

fn tokenize(source: &str, is_jsx: bool) -> Result<Vec<Token>, (usize, String)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    let mut tokens = Vec::new();
    let mut brace_depth = 0usize;
    let mut type_body_root_brace_depth: Option<usize> = None;
    let mut prev_lexeme = PrevLexeme::RegexAllowed;
    let mut mode_stack: Vec<LexMode> = vec![LexMode::Code];

    while index < len {
        // Handle JSX children text mode cleanly so apostrophes, quotes, slashes,
        // and prose inside `<p>Don't fail</p>` never trigger string/regex lexing.
        if matches!(mode_stack.last(), Some(LexMode::JsxChildren { .. })) {
            let byte = bytes[index];
            if byte == b'{' {
                brace_depth = brace_depth.saturating_add(1);
                if brace_depth > MAX_TS_NESTING_DEPTH || mode_stack.len() >= MAX_TS_NESTING_DEPTH {
                    return Err((index, "JSX expression nesting depth exceeded".to_string()));
                }
                mode_stack.push(LexMode::JsxExpr { brace_depth });
                prev_lexeme = PrevLexeme::RegexAllowed;
                index += 1;
                continue;
            }
            if byte == b'<' {
                if index + 1 < len && bytes[index + 1] == b'/' {
                    // Closing JSX tag `</Tag>` or `</>`
                    index += 2;
                    while index < len && bytes[index] != b'>' {
                        if let Some(ch) = source.get(index..).and_then(|r| r.chars().next()) {
                            index += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                    if index < len && bytes[index] == b'>' {
                        index += 1;
                    }
                    mode_stack.pop();
                    prev_lexeme = PrevLexeme::Value;
                    continue;
                }
                if let Some((tag_name, after_name, is_fragment)) =
                    try_start_jsx_opening_tag(source, index, false)
                {
                    if mode_stack.len() >= MAX_TS_NESTING_DEPTH {
                        return Err((index, "JSX element nesting depth exceeded".to_string()));
                    }
                    index = after_name;
                    if is_fragment {
                        mode_stack.push(LexMode::JsxChildren { tag: tag_name });
                    } else {
                        mode_stack.push(LexMode::JsxTag { tag: tag_name });
                    }
                    continue;
                }
            }
            if let Some(ch) = source.get(index..).and_then(|rest| rest.chars().next()) {
                index += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }

        // Handle JSX opening tag attribute mode `<Tag attr="val" onClick={...}>`
        if matches!(mode_stack.last(), Some(LexMode::JsxTag { .. })) {
            let byte = bytes[index];
            if byte.is_ascii_whitespace() {
                index += 1;
                continue;
            }
            if byte == b'/' && index + 1 < len && bytes[index + 1] == b'>' {
                index += 2;
                mode_stack.pop();
                prev_lexeme = PrevLexeme::Value;
                continue;
            }
            if byte == b'>' {
                index += 1;
                if let Some(LexMode::JsxTag { tag }) = mode_stack.pop() {
                    mode_stack.push(LexMode::JsxChildren { tag });
                }
                continue;
            }
            if byte == b'{' {
                brace_depth = brace_depth.saturating_add(1);
                if brace_depth > MAX_TS_NESTING_DEPTH || mode_stack.len() >= MAX_TS_NESTING_DEPTH {
                    return Err((index, "JSX attribute nesting depth exceeded".to_string()));
                }
                mode_stack.push(LexMode::JsxExpr { brace_depth });
                prev_lexeme = PrevLexeme::RegexAllowed;
                index += 1;
                continue;
            }
            if byte == b'\'' || byte == b'"' {
                let quote = byte;
                let start = index;
                index += 1;
                let mut closed = false;
                while index < len {
                    let current = bytes[index];
                    if current == b'\\' {
                        index += 1;
                        if let Some(escaped) =
                            source.get(index..).and_then(|rest| rest.chars().next())
                        {
                            index += escaped.len_utf8();
                            continue;
                        }
                        break;
                    }
                    if current == quote {
                        index += 1;
                        closed = true;
                        break;
                    }
                    if let Some(ch) = source.get(index..).and_then(|rest| rest.chars().next()) {
                        index += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if !closed {
                    return Err((start, "unterminated JSX attribute string".to_string()));
                }
                continue;
            }
            if let Some(ch) = source.get(index..).and_then(|rest| rest.chars().next()) {
                index += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }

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
        // Regex literal `/pattern/flags` when `/` appears in expression-prefix position
        if byte == b'/'
            && matches!(
                prev_lexeme,
                PrevLexeme::RegexAllowed | PrevLexeme::RegexAllowedKeyword
            )
        {
            if let Some(regex_end) = scan_regex_literal(source, index) {
                index = regex_end;
                prev_lexeme = PrevLexeme::Value;
                continue;
            }
        }
        // JSX element or fragment start in `.tsx` / `.jsx`
        if is_jsx
            && byte == b'<'
            && matches!(
                prev_lexeme,
                PrevLexeme::RegexAllowed | PrevLexeme::RegexAllowedKeyword
            )
            && !is_preceded_by_ts_type_context(
                source,
                &tokens,
                index,
                type_body_root_brace_depth.is_some()
                    && !mode_stack.iter().any(|mode| {
                        matches!(
                            mode,
                            LexMode::JsxTag { .. }
                                | LexMode::JsxChildren { .. }
                                | LexMode::JsxExpr { .. }
                        )
                    }),
            )
        {
            if let Some((tag_name, after_name, is_fragment)) =
                try_start_jsx_opening_tag(source, index, true)
            {
                if mode_stack.len() >= MAX_TS_NESTING_DEPTH {
                    return Err((index, "JSX element nesting depth exceeded".to_string()));
                }
                index = after_name;
                if is_fragment {
                    mode_stack.push(LexMode::JsxChildren { tag: tag_name });
                } else {
                    mode_stack.push(LexMode::JsxTag { tag: tag_name });
                }
                continue;
            }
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
                    index += 1;
                    if let Some(escaped) = source.get(index..).and_then(|rest| rest.chars().next())
                    {
                        value.push(escaped);
                        index += escaped.len_utf8();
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
            prev_lexeme = PrevLexeme::Value;
            continue;
        }
        // Template literal
        if byte == b'`' {
            let start = index;
            index += 1;
            let (end_pos, entered_expr) = scan_template_segment(source, index, start)?;
            index = end_pos;
            if entered_expr {
                if mode_stack.len() >= MAX_TS_NESTING_DEPTH {
                    return Err((start, "template literal nesting depth exceeded".to_string()));
                }
                brace_depth = brace_depth.saturating_add(1);
                mode_stack.push(LexMode::TemplateExpr { brace_depth });
                prev_lexeme = PrevLexeme::RegexAllowed;
            } else {
                tokens.push(Token {
                    kind: TokenKind::StringLit(String::new()),
                    start,
                    end: index,
                });
                prev_lexeme = PrevLexeme::Value;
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
            prev_lexeme = PrevLexeme::RegexAllowed;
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
            let ident = source[start..index].to_string();
            prev_lexeme = if is_regex_prefix_keyword(&ident) {
                PrevLexeme::RegexAllowedKeyword
            } else {
                PrevLexeme::Value
            };
            tokens.push(Token {
                kind: TokenKind::Ident(ident),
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
            prev_lexeme = PrevLexeme::Value;
            continue;
        }
        // Braces with template-literal and JSX-expression resumption
        if byte == b'{' {
            let enters_type_body = is_jsx
                && type_body_root_brace_depth.is_none()
                && matches!(mode_stack.last(), Some(LexMode::Code))
                && is_ts_type_body_open_brace(source, &tokens, index);
            brace_depth = brace_depth.saturating_add(1);
            if brace_depth > MAX_TS_NESTING_DEPTH {
                return Err((index, "block nesting depth exceeded".to_string()));
            }
            if enters_type_body {
                type_body_root_brace_depth = Some(brace_depth);
            }
            tokens.push(Token {
                kind: TokenKind::Punct('{'),
                start: index,
                end: index + 1,
            });
            index += 1;
            prev_lexeme = PrevLexeme::RegexAllowed;
            continue;
        }
        if byte == b'}' {
            if matches!(
                mode_stack.last(),
                Some(LexMode::TemplateExpr { brace_depth: d }) if *d == brace_depth
            ) {
                mode_stack.pop();
                brace_depth = brace_depth.saturating_sub(1);
                let start = index;
                index += 1;
                let (end_pos, entered_expr) = scan_template_segment(source, index, start)?;
                index = end_pos;
                if entered_expr {
                    brace_depth = brace_depth.saturating_add(1);
                    mode_stack.push(LexMode::TemplateExpr { brace_depth });
                    prev_lexeme = PrevLexeme::RegexAllowed;
                } else {
                    prev_lexeme = PrevLexeme::Value;
                }
                continue;
            }
            if matches!(
                mode_stack.last(),
                Some(LexMode::JsxExpr { brace_depth: d }) if *d == brace_depth
            ) {
                mode_stack.pop();
                brace_depth = brace_depth.saturating_sub(1);
                index += 1;
                prev_lexeme = PrevLexeme::Value;
                continue;
            }
            if brace_depth == 0 {
                return Err((index, "unmatched closing brace '}'".to_string()));
            }
            if type_body_root_brace_depth == Some(brace_depth) {
                type_body_root_brace_depth = None;
            }
            brace_depth -= 1;
            tokens.push(Token {
                kind: TokenKind::Punct('}'),
                start: index,
                end: index + 1,
            });
            index += 1;
            prev_lexeme = PrevLexeme::RegexAllowed;
            continue;
        }

        if let Some(ch) = source[index..].chars().next() {
            let start = index;
            index += ch.len_utf8();
            prev_lexeme = if matches!(ch, ')' | ']') {
                PrevLexeme::Value
            } else {
                PrevLexeme::RegexAllowed
            };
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

    if brace_depth != 0 || mode_stack.len() != 1 {
        return Err((
            len.saturating_sub(1),
            "unclosed block, JSX element, or template literal".to_string(),
        ));
    }
    Ok(tokens)
}

/// Scan a JS/TS regular expression literal `/pattern/flags` starting at `start`,
/// respecting character classes `[...]` and UTF-8-safe `\` escapes.
fn scan_regex_literal(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if start >= len || bytes[start] != b'/' {
        return None;
    }
    let mut idx = start + 1;
    let mut in_char_class = false;
    while idx < len {
        let current = bytes[idx];
        if current == b'\n' || current == b'\r' {
            return None;
        }
        if current == b'\\' {
            idx += 1;
            if idx >= len || bytes[idx] == b'\n' || bytes[idx] == b'\r' {
                return None;
            }
            if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                idx += ch.len_utf8();
                continue;
            }
            return None;
        }
        if current == b'[' {
            in_char_class = true;
            idx += 1;
            continue;
        }
        if current == b']' && in_char_class {
            in_char_class = false;
            idx += 1;
            continue;
        }
        if current == b'/' && !in_char_class {
            idx += 1;
            while idx < len && bytes[idx].is_ascii_alphabetic() {
                idx += 1;
            }
            return Some(idx);
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

/// Check whether `<` at `start` begins a JSX opening tag (`<Tag ...>`) or
/// fragment (`<>`), rejecting TypeScript generic parameter lists such as
/// `<T>(value: T) => void`, `<T>(x: T): T;`, `<T,>(x: T) => ...`, or
/// `<T extends Foo>(x: T) => ...`.
fn try_start_jsx_opening_tag(
    source: &str,
    start: usize,
    allow_ts_generics: bool,
) -> Option<(String, usize, bool)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if start >= len || bytes[start] != b'<' {
        return None;
    }
    // Fragment `<>`
    if start + 1 < len && bytes[start + 1] == b'>' {
        return Some((String::new(), start + 2, true));
    }
    let name_start = start + 1;
    if name_start >= len || !is_ts_ident_start(source, name_start) {
        return None;
    }
    let mut idx = name_start;
    while idx < len {
        let b = bytes[idx];
        if b == b'-' || b == b'.' || b == b':' {
            idx += 1;
            continue;
        }
        if is_ts_ident_continue(source, idx) {
            if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                idx += ch.len_utf8();
                continue;
            }
        }
        break;
    }
    let tag_name = source[name_start..idx].to_string();
    if idx >= len {
        return None;
    }
    if allow_ts_generics && is_ts_generic_parameter_list(source, &tag_name, idx) {
        return None;
    }
    let next = bytes[idx];
    // Immediate close `<p>` or `<br/>`
    if next == b'>' || (next == b'/' && idx + 1 < len && bytes[idx + 1] == b'>') {
        return Some((tag_name, idx, false));
    }
    // Reject `<T,>` generic arrow syntax immediately
    if !next.is_ascii_whitespace() {
        return None;
    }
    Some((tag_name, idx, false))
}

fn skip_ts_ws_and_comments(source: &str, mut index: usize) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    while index < len {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index] == b'/' && index + 1 < len && bytes[index + 1] == b'/' {
            index += 2;
            while index < len && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if bytes[index] == b'/' && index + 1 < len && bytes[index + 1] == b'*' {
            index += 2;
            while index + 1 < len {
                if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        break;
    }
    index
}

fn scan_ts_balanced_parens(source: &str, open_paren: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if bytes.get(open_paren) != Some(&b'(') {
        return None;
    }
    let mut idx = open_paren;
    let mut paren_depth = 0usize;
    while idx < len {
        let byte = bytes[idx];
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'/' {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            idx += 2;
            while idx + 1 < len {
                if bytes[idx] == b'*' && bytes[idx + 1] == b'/' {
                    idx += 2;
                    break;
                }
                idx += 1;
            }
            continue;
        }
        if byte == b'\'' || byte == b'"' || byte == b'`' {
            let quote = byte;
            idx += 1;
            while idx < len {
                if bytes[idx] == b'\\' {
                    idx += 1;
                    if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                        idx += ch.len_utf8();
                        continue;
                    }
                    return None;
                }
                if bytes[idx] == quote {
                    idx += 1;
                    break;
                }
                if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                    idx += ch.len_utf8();
                } else {
                    return None;
                }
            }
            continue;
        }
        if byte == b'(' {
            paren_depth = paren_depth.saturating_add(1);
            if paren_depth > MAX_TS_NESTING_DEPTH {
                return None;
            }
            idx += 1;
            continue;
        }
        if byte == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            if paren_depth == 0 {
                return Some(idx);
            }
            idx += 1;
            continue;
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

fn is_preceded_by_ts_type_context(
    source: &str,
    tokens: &[Token],
    lt_index: usize,
    in_ts_type_body: bool,
) -> bool {
    in_ts_type_body
        || is_preceded_by_type_alias_eq(source, tokens, lt_index)
        || is_preceded_by_var_type_annotation(source, tokens, lt_index)
        || is_preceded_by_param_type_annotation(source, tokens, lt_index)
        || is_preceded_by_function_return_type_colon(source, tokens, lt_index)
}

fn is_preceded_by_type_alias_eq(source: &str, tokens: &[Token], target_start: usize) -> bool {
    let Some(eq_idx) = tokens.len().checked_sub(1) else {
        return false;
    };
    if eq_idx == 0 || !tokens[eq_idx].is_punct('=') {
        return false;
    }
    if skip_ts_ws_and_comments(source, tokens[eq_idx].end) != target_start {
        return false;
    }
    if matches!(
        tokens[eq_idx - 1].kind,
        TokenKind::Punct('=' | '!' | '<' | '>')
    ) {
        // `>` is allowed only when closing a type alias parameter list `type Name<...> =`.
        if !tokens[eq_idx - 1].is_punct('>') {
            return false;
        }
    }
    let mut i = eq_idx;
    let mut angle_depth = 0usize;
    let mut brace_depth = 0usize;
    while i > 0 {
        i -= 1;
        let tok = &tokens[i];
        if tok.is_punct('}') {
            if angle_depth == 0 && brace_depth == 0 {
                return false;
            }
            brace_depth += 1;
            continue;
        }
        if tok.is_punct('{') {
            if brace_depth == 0 {
                return false;
            }
            brace_depth -= 1;
            continue;
        }
        if brace_depth > 0 {
            continue;
        }
        if tok.is_punct('>') {
            angle_depth += 1;
            continue;
        }
        if tok.is_punct('<') {
            if angle_depth == 0 {
                return false;
            }
            angle_depth -= 1;
            continue;
        }
        if angle_depth > 0 {
            continue;
        }
        if tok.is_ident("type") {
            let valid_prev = i == 0
                || (!tokens[i - 1].is_punct('.')
                    && !matches!(
                        tokens[i - 1].as_ident(),
                        Some(
                            "const"
                                | "let"
                                | "var"
                                | "function"
                                | "class"
                                | "new"
                                | "return"
                                | "typeof"
                                | "case"
                                | "in"
                                | "of"
                        )
                    ));
            let has_alias_name = tokens.get(i + 1).and_then(Token::as_ident).is_some();
            let valid_before_eq = i + 2 == eq_idx
                || (tokens.get(i + 2).is_some_and(|t| t.is_punct('<'))
                    && tokens[eq_idx - 1].is_punct('>'));
            return valid_prev && has_alias_name && valid_before_eq;
        }
        if matches!(
            tok.kind,
            TokenKind::Punct(';' | '(' | ')' | '[' | ']' | ':' | ',' | '?' | '=')
        ) {
            return false;
        }
    }
    false
}

fn is_preceded_by_var_type_annotation(source: &str, tokens: &[Token], target_start: usize) -> bool {
    let Some(colon_idx) = tokens.len().checked_sub(1) else {
        return false;
    };
    if colon_idx < 2 || !tokens[colon_idx].is_punct(':') {
        return false;
    }
    if skip_ts_ws_and_comments(source, tokens[colon_idx].end) != target_start {
        return false;
    }
    let name_tok = &tokens[colon_idx - 1];
    let decl_tok = &tokens[colon_idx - 2];
    if name_tok.as_ident().is_none() {
        return false;
    }
    if !matches!(decl_tok.as_ident(), Some("const" | "let" | "var")) {
        return false;
    }
    if colon_idx >= 3 && tokens[colon_idx - 3].is_punct('.') {
        return false;
    }
    // Allow optional definite-assignment `!` between the binding name and `:`.
    let after_name = skip_ts_ws_and_comments(source, name_tok.end);
    let after_bang = if source.as_bytes().get(after_name) == Some(&b'!') {
        skip_ts_ws_and_comments(source, after_name + 1)
    } else {
        after_name
    };
    after_bang == tokens[colon_idx].start
}

fn find_enclosing_open_delimiter(tokens: &[Token], mut idx: usize) -> Option<char> {
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    while idx > 0 {
        idx -= 1;
        match tokens[idx].kind {
            TokenKind::Punct(')') => paren_depth += 1,
            TokenKind::Punct('}') => brace_depth += 1,
            TokenKind::Punct(']') => bracket_depth += 1,
            TokenKind::Punct('(') => {
                if paren_depth == 0 {
                    return Some('(');
                }
                paren_depth -= 1;
            }
            TokenKind::Punct('{') => {
                if brace_depth == 0 {
                    return Some('{');
                }
                brace_depth -= 1;
            }
            TokenKind::Punct('[') => {
                if bracket_depth == 0 {
                    return Some('[');
                }
                bracket_depth -= 1;
            }
            _ => {}
        }
    }
    None
}

fn is_preceded_by_param_type_annotation(
    source: &str,
    tokens: &[Token],
    target_start: usize,
) -> bool {
    let Some(colon_idx) = tokens.len().checked_sub(1) else {
        return false;
    };
    if colon_idx < 2 || !tokens[colon_idx].is_punct(':') {
        return false;
    }
    if skip_ts_ws_and_comments(source, tokens[colon_idx].end) != target_start {
        return false;
    }
    // Optional parameter `cb?: <T>...` has `?` immediately before `:`.
    let name_idx = if tokens[colon_idx - 1].is_punct('?') {
        if skip_ts_ws_and_comments(source, tokens[colon_idx - 1].end) != tokens[colon_idx].start {
            return false;
        }
        let Some(idx) = colon_idx.checked_sub(2) else {
            return false;
        };
        if skip_ts_ws_and_comments(source, tokens[idx].end) != tokens[colon_idx - 1].start {
            return false;
        }
        idx
    } else {
        let idx = colon_idx - 1;
        if skip_ts_ws_and_comments(source, tokens[idx].end) != tokens[colon_idx].start {
            return false;
        }
        idx
    };
    if tokens[name_idx].as_ident().is_none() {
        return false;
    }
    let mut before = name_idx;
    while before > 0 {
        let prev = &tokens[before - 1];
        if prev.is_punct('.')
            || matches!(
                prev.as_ident(),
                Some("public" | "private" | "protected" | "readonly" | "override")
            )
        {
            before -= 1;
        } else {
            break;
        }
    }
    if before == 0 {
        return false;
    }
    let delim = &tokens[before - 1];
    if delim.is_punct('(') {
        return true;
    }
    if !delim.is_punct(',') {
        return false;
    }
    find_enclosing_open_delimiter(tokens, before - 1) == Some('(')
}

fn is_preceded_by_function_return_type_colon(
    source: &str,
    tokens: &[Token],
    target_start: usize,
) -> bool {
    let Some(colon_idx) = tokens.len().checked_sub(1) else {
        return false;
    };
    if colon_idx < 3 || !tokens[colon_idx].is_punct(':') {
        return false;
    }
    if skip_ts_ws_and_comments(source, tokens[colon_idx].end) != target_start {
        return false;
    }
    let close_paren = colon_idx - 1;
    if !tokens[close_paren].is_punct(')')
        || skip_ts_ws_and_comments(source, tokens[close_paren].end) != tokens[colon_idx].start
    {
        return false;
    }
    let mut i = close_paren;
    let mut paren_depth = 1usize;
    while i > 0 {
        i -= 1;
        if tokens[i].is_punct(')') {
            paren_depth += 1;
        } else if tokens[i].is_punct('(') {
            paren_depth -= 1;
            if paren_depth == 0 {
                break;
            }
        }
    }
    if paren_depth != 0 || i == 0 {
        return false;
    }
    let mut before = i;
    if tokens[before - 1].is_punct('>') {
        let mut angle_depth = 0usize;
        let mut j = before;
        while j > 0 {
            j -= 1;
            if tokens[j].is_punct('>') {
                angle_depth += 1;
            } else if tokens[j].is_punct('<') {
                angle_depth -= 1;
                if angle_depth == 0 {
                    before = j;
                    break;
                }
            }
        }
    }
    if before == 0 {
        return false;
    }
    if tokens[before - 1].as_ident().is_some() && !tokens[before - 1].is_ident("function") {
        before -= 1;
    }
    if before > 0 && tokens[before - 1].is_punct('*') {
        before -= 1;
    }
    if before == 0 || !tokens[before - 1].is_ident("function") {
        return false;
    }
    before == 1 || !tokens[before - 2].is_punct('.')
}

fn is_preceded_by_interface_header(tokens: &[Token]) -> bool {
    if tokens.len() < 2 {
        return false;
    }
    let mut i = tokens.len();
    let mut angle_depth = 0usize;
    let mut brace_depth = 0usize;
    while i > 0 {
        i -= 1;
        let tok = &tokens[i];
        if tok.is_punct('}') {
            if angle_depth == 0 && brace_depth == 0 {
                return false;
            }
            brace_depth += 1;
            continue;
        }
        if tok.is_punct('{') {
            if brace_depth == 0 {
                return false;
            }
            brace_depth -= 1;
            continue;
        }
        if brace_depth > 0 {
            continue;
        }
        if tok.is_punct('>') {
            angle_depth += 1;
            continue;
        }
        if tok.is_punct('<') {
            if angle_depth == 0 {
                return false;
            }
            angle_depth -= 1;
            continue;
        }
        if angle_depth > 0 {
            continue;
        }
        if tok.is_ident("interface") {
            let valid_prev = i == 0
                || (!tokens[i - 1].is_punct('.')
                    && !matches!(
                        tokens[i - 1].as_ident(),
                        Some(
                            "const"
                                | "let"
                                | "var"
                                | "function"
                                | "class"
                                | "new"
                                | "return"
                                | "typeof"
                                | "case"
                                | "in"
                                | "of"
                        )
                    ));
            let has_name = tokens.get(i + 1).and_then(Token::as_ident).is_some();
            return valid_prev && has_name;
        }
        if matches!(
            tok.kind,
            TokenKind::Punct(';' | '(' | ')' | '[' | ']' | ':' | '?' | '=')
        ) {
            return false;
        }
    }
    false
}

fn is_ts_type_body_open_brace(source: &str, tokens: &[Token], brace_start: usize) -> bool {
    is_preceded_by_interface_header(tokens)
        || is_preceded_by_type_alias_eq(source, tokens, brace_start)
        || is_preceded_by_var_type_annotation(source, tokens, brace_start)
        || is_preceded_by_param_type_annotation(source, tokens, brace_start)
        || is_preceded_by_function_return_type_colon(source, tokens, brace_start)
}

fn is_jsx_url_double_slash(bytes: &[u8], idx: usize) -> bool {
    // Scheme-prefixed URLs such as `https://example.com` or `file:///path`.
    if idx > 0 && bytes[idx - 1] == b':' {
        return true;
    }
    // Protocol-relative URLs such as `//example.com/path` or `//localhost:3000`,
    // distinguishing them from comments like `// </T>`, `/// </T>`, or `//TODO: </T>`.
    let mut i = idx + 2;
    let start = i;
    let mut has_dot = false;
    let mut has_port = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b';' | b'<') {
            break;
        }
        if b == b'.' && i > start && bytes.get(i + 1).is_some_and(u8::is_ascii_alphanumeric) {
            has_dot = true;
        } else if b == b':' && i > start && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            has_port = true;
        } else if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':') {
            return false;
        }
        i += 1;
    }
    i > start && (has_dot || has_port)
}

fn skip_ts_block_comment_non_nested(source: &str, start: usize) -> Option<usize> {
    let rel_end = source.get(start + 2..)?.find("*/")?;
    let between = &source[start + 2..start + 2 + rel_end];
    if between.contains("/*") {
        return None;
    }
    Some(start + 2 + rel_end + 2)
}

fn skip_ts_quoted_string(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let quote = *bytes.get(start)?;
    let mut idx = start + 1;
    while idx < bytes.len() {
        let current = bytes[idx];
        if current == b'\\' {
            idx += 1;
            if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                idx += ch.len_utf8();
                continue;
            }
            return None;
        }
        if current == quote {
            return Some(idx + 1);
        }
        if current == b'\n' || current == b'\r' {
            return None;
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

fn skip_ts_braced_block(source: &str, open_brace: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let mut idx = open_brace + 1;
    let mut brace_depth = 1usize;
    let mut template_expr_braces: Vec<usize> = Vec::new();
    while idx < len {
        let byte = bytes[idx];
        if byte == b'/'
            && idx + 1 < len
            && bytes[idx + 1] == b'/'
            && !is_jsx_url_double_slash(bytes, idx)
        {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            if let Some(next) = skip_ts_block_comment_non_nested(source, idx) {
                idx = next;
                continue;
            }
            idx += 2;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            if let Some(next) = skip_ts_quoted_string(source, idx) {
                idx = next;
                continue;
            }
            // Fall through by one byte so apostrophes inside nested JSX text
            // (e.g. `{cond ? <p>don't</p> : null}`) do not abort brace matching.
            idx += 1;
            continue;
        }
        if byte == b'`' {
            let (next, entered_expr) = scan_template_segment(source, idx + 1, idx).ok()?;
            idx = next;
            if entered_expr {
                brace_depth = brace_depth.saturating_add(1);
                if brace_depth > MAX_TS_NESTING_DEPTH {
                    return None;
                }
                template_expr_braces.push(brace_depth);
            }
            continue;
        }
        if byte == b'{' {
            brace_depth = brace_depth.saturating_add(1);
            if brace_depth > MAX_TS_NESTING_DEPTH {
                return None;
            }
            idx += 1;
            continue;
        }
        if byte == b'}' {
            if template_expr_braces.last() == Some(&brace_depth) {
                template_expr_braces.pop();
                brace_depth -= 1;
                let (next, entered_expr) = scan_template_segment(source, idx + 1, idx).ok()?;
                idx = next;
                if entered_expr {
                    brace_depth = brace_depth.saturating_add(1);
                    if brace_depth > MAX_TS_NESTING_DEPTH {
                        return None;
                    }
                    template_expr_braces.push(brace_depth);
                }
                continue;
            }
            brace_depth -= 1;
            idx += 1;
            if brace_depth == 0 {
                return Some(idx);
            }
            continue;
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

fn scan_nested_jsx_tag_end(source: &str, after_name: usize) -> Option<(usize, bool)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut idx = after_name;
    while idx < len {
        let byte = bytes[idx];
        if byte == b'{' {
            idx = skip_ts_braced_block(source, idx)?;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            let quote = byte;
            idx += 1;
            let mut closed = false;
            while idx < len {
                let current = bytes[idx];
                if current == b'\\' {
                    idx += 1;
                    if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                        idx += ch.len_utf8();
                        continue;
                    }
                    return None;
                }
                if current == quote {
                    idx += 1;
                    closed = true;
                    break;
                }
                if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
                    idx += ch.len_utf8();
                } else {
                    return None;
                }
            }
            if !closed {
                return None;
            }
            continue;
        }
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'>' {
            return Some((idx + 2, true));
        }
        if byte == b'>' {
            return Some((idx + 1, false));
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

fn skip_ts_non_prose_quoted_string(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let quote = *bytes.get(start)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    if start > 0 {
        let prev = bytes[start - 1];
        // Avoid skipping English contractions/possessives/unit marks in JSX prose (`don't`, `5"`).
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$' || prev >= 0x80 {
            return None;
        }
    }
    let end = skip_ts_quoted_string(source, start)?;
    if let Some(&next) = bytes.get(end) {
        if next.is_ascii_alphanumeric() || next == b'_' || next == b'$' || next >= 0x80 {
            return None;
        }
    }
    Some(end)
}

fn skip_ts_template_literal(source: &str, start: usize) -> Option<usize> {
    if source.as_bytes().get(start) != Some(&b'`') {
        return None;
    }
    let mut idx = start + 1;
    let mut depth = 0usize;
    loop {
        let (next, entered_expr) = scan_template_segment(source, idx, start).ok()?;
        idx = next;
        if !entered_expr {
            return Some(idx);
        }
        depth = depth.saturating_add(1);
        if depth > MAX_TS_NESTING_DEPTH {
            return None;
        }
        let open_brace = idx.checked_sub(1)?;
        idx = skip_ts_braced_block(source, open_brace)?;
    }
}

fn is_html_entity_semicolon(bytes: &[u8], semi_idx: usize) -> bool {
    if semi_idx == 0 {
        return false;
    }
    let min_start = semi_idx.saturating_sub(16);
    let mut i = semi_idx;
    while i > min_start {
        i -= 1;
        let b = bytes[i];
        if b == b'&' {
            let entity = &bytes[i + 1..semi_idx];
            if entity.is_empty() {
                return false;
            }
            if entity[0] == b'#' {
                if entity.len() >= 3 && matches!(entity[1], b'x' | b'X') {
                    return entity[2..].iter().all(u8::is_ascii_hexdigit);
                }
                return entity.len() >= 2 && entity[1..].iter().all(u8::is_ascii_digit);
            }
            return entity.iter().all(u8::is_ascii_alphanumeric);
        }
        if !(b.is_ascii_alphanumeric() || b == b'#') {
            return false;
        }
    }
    false
}

fn scan_ts_ident_at(source: &str, start: usize) -> Option<(&str, usize)> {
    if !is_ts_ident_start(source, start) {
        return None;
    }
    let mut end = start;
    while end < source.len() && is_ts_ident_continue(source, end) {
        let ch = source.get(end..)?.chars().next()?;
        end += ch.len_utf8();
    }
    Some((source.get(start..end)?, end))
}

fn is_semicolon_followed_by_ts_statement_boundary(source: &str, semi_idx: usize) -> bool {
    let bytes = source.as_bytes();
    if is_html_entity_semicolon(bytes, semi_idx) {
        return false;
    }
    let len = bytes.len();
    let mut idx = semi_idx + 1;
    let mut saw_newline = false;
    while idx < len {
        let byte = bytes[idx];
        if byte == b' ' || byte == b'\t' {
            idx += 1;
            continue;
        }
        if byte == b'\n' || byte == b'\r' {
            saw_newline = true;
            idx += 1;
            break;
        }
        if byte == b'/'
            && idx + 1 < len
            && bytes[idx + 1] == b'/'
            && !is_jsx_url_double_slash(bytes, idx)
        {
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            if idx < len {
                saw_newline = true;
                idx += 1;
            }
            break;
        }
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            if let Some(next) = skip_ts_block_comment_non_nested(source, idx) {
                if source.get(idx..next).is_some_and(|s| s.contains('\n')) {
                    saw_newline = true;
                    idx = next;
                    break;
                }
                idx = next;
                continue;
            }
            return false;
        }
        break;
    }
    let next = skip_ts_ws_and_comments(source, idx);
    if next >= len {
        return true;
    }
    if !saw_newline {
        return false;
    }
    let Some((kw, kw_end)) = scan_ts_ident_at(source, next) else {
        return false;
    };
    let after_kw = skip_ts_ws_and_comments(source, kw_end);
    match kw {
        "const" | "let" | "var" => {
            if matches!(bytes.get(after_kw), Some(b'{' | b'[')) {
                return true;
            }
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            let after_bang = if bytes.get(after_name) == Some(&b'!') {
                skip_ts_ws_and_comments(source, after_name + 1)
            } else {
                after_name
            };
            matches!(bytes.get(after_bang), Some(b'=' | b':' | b';'))
        }
        "export" => {
            if matches!(bytes.get(after_kw), Some(b'{' | b'*')) {
                return true;
            }
            scan_ts_ident_at(source, after_kw).is_some_and(|(next_kw, _)| {
                matches!(
                    next_kw,
                    "const"
                        | "let"
                        | "var"
                        | "function"
                        | "class"
                        | "interface"
                        | "type"
                        | "enum"
                        | "default"
                        | "declare"
                        | "async"
                        | "abstract"
                        | "namespace"
                )
            })
        }
        "declare" => scan_ts_ident_at(source, after_kw).is_some_and(|(next_kw, _)| {
            matches!(
                next_kw,
                "const"
                    | "let"
                    | "var"
                    | "function"
                    | "class"
                    | "interface"
                    | "type"
                    | "enum"
                    | "namespace"
                    | "module"
                    | "global"
                    | "abstract"
                    | "async"
            )
        }),
        "import" => {
            if matches!(bytes.get(after_kw), Some(b'"' | b'\'' | b'{' | b'*')) {
                return true;
            }
            if let Some((first, first_end)) = scan_ts_ident_at(source, after_kw) {
                if first == "type" {
                    return true;
                }
                let after_first = skip_ts_ws_and_comments(source, first_end);
                if bytes.get(after_first) == Some(&b',') {
                    return true;
                }
                return scan_ts_ident_at(source, after_first)
                    .is_some_and(|(word, _)| word == "from");
            }
            false
        }
        "function" => {
            if matches!(bytes.get(after_kw), Some(b'*' | b'(')) {
                return true;
            }
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            matches!(bytes.get(after_name), Some(b'(' | b'<'))
        }
        "async" => scan_ts_ident_at(source, after_kw).is_some_and(|(word, _)| word == "function"),
        "class" => {
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            matches!(bytes.get(after_name), Some(b'{' | b'<'))
                || scan_ts_ident_at(source, after_name)
                    .is_some_and(|(word, _)| matches!(word, "extends" | "implements"))
        }
        "interface" => {
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            matches!(bytes.get(after_name), Some(b'{' | b'<'))
                || scan_ts_ident_at(source, after_name).is_some_and(|(word, _)| word == "extends")
        }
        "type" => {
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            matches!(bytes.get(after_name), Some(b'=' | b'<'))
        }
        "enum" => {
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            bytes.get(after_name) == Some(&b'{')
        }
        "namespace" => {
            let Some((_, name_end)) = scan_ts_ident_at(source, after_kw) else {
                return false;
            };
            let after_name = skip_ts_ws_and_comments(source, name_end);
            matches!(bytes.get(after_name), Some(b'{' | b'.'))
        }
        _ => false,
    }
}

fn has_matching_jsx_closing_tag_in_statement(source: &str, start: usize, tag_name: &str) -> bool {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut idx = start;
    let mut tag_depth = 1usize;
    while idx < len {
        let byte = bytes[idx];
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'/' {
            if is_jsx_url_double_slash(bytes, idx) {
                idx += 2;
                continue;
            }
            idx += 2;
            while idx < len && bytes[idx] != b'\n' {
                idx += 1;
            }
            continue;
        }
        if byte == b'/' && idx + 1 < len && bytes[idx + 1] == b'*' {
            if let Some(next) = skip_ts_block_comment_non_nested(source, idx) {
                idx = next;
                continue;
            }
            idx += 2;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            if let Some(next) = skip_ts_non_prose_quoted_string(source, idx) {
                idx = next;
                continue;
            }
            idx += 1;
            continue;
        }
        if byte == b'`' {
            if let Some(next) = skip_ts_template_literal(source, idx) {
                idx = next;
                continue;
            }
            idx += 1;
            continue;
        }
        if byte == b';'
            && tag_depth == 1
            && is_semicolon_followed_by_ts_statement_boundary(source, idx)
        {
            return false;
        }
        if byte == b'{' {
            let Some(next) = skip_ts_braced_block(source, idx) else {
                return false;
            };
            idx = next;
            continue;
        }
        if byte == b'}' {
            return false;
        }
        if byte == b'<' && idx + 1 < len && bytes[idx + 1] == b'/' {
            let mut close_name_start = idx + 2;
            while close_name_start < len && bytes[close_name_start].is_ascii_whitespace() {
                close_name_start += 1;
            }
            if let Some(after_tag) = source
                .get(close_name_start..)
                .and_then(|rest| rest.strip_prefix(tag_name))
            {
                let trimmed = after_tag.trim_start_matches(|c: char| c.is_ascii_whitespace());
                if trimmed.starts_with('>') {
                    tag_depth -= 1;
                    if tag_depth == 0 {
                        return true;
                    }
                    let gt_offset = after_tag.len() - trimmed.len();
                    idx = close_name_start + tag_name.len() + gt_offset + 1;
                    continue;
                }
            }
            idx += 2;
            continue;
        }
        if byte == b'<' {
            if let Some(after_tag) = source
                .get(idx + 1..)
                .and_then(|rest| rest.strip_prefix(tag_name))
            {
                let after_name = idx + 1 + tag_name.len();
                match after_tag.as_bytes().first().copied() {
                    Some(b'>') => {
                        tag_depth = tag_depth.saturating_add(1);
                        if tag_depth > MAX_TS_NESTING_DEPTH {
                            return false;
                        }
                        idx = after_name + 1;
                        continue;
                    }
                    Some(b'/') if after_tag.as_bytes().get(1) == Some(&b'>') => {
                        idx = after_name + 2;
                        continue;
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        let Some((next, is_self_closing)) =
                            scan_nested_jsx_tag_end(source, after_name)
                        else {
                            return false;
                        };
                        if !is_self_closing {
                            tag_depth = tag_depth.saturating_add(1);
                            if tag_depth > MAX_TS_NESTING_DEPTH {
                                return false;
                            }
                        }
                        idx = next;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        if let Some(ch) = source.get(idx..).and_then(|rest| rest.chars().next()) {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn is_ts_generic_parameter_list(source: &str, tag_name: &str, after_name: usize) -> bool {
    let rest_idx = skip_ts_ws_and_comments(source, after_name);
    let rest = source.get(rest_idx..).unwrap_or("");
    if rest.starts_with(',') || rest.starts_with('=') {
        return true;
    }
    if let Some(after_extends) = rest.strip_prefix("extends") {
        let starts_ident = after_extends
            .chars()
            .next()
            .is_some_and(|ch| ch == '_' || ch == '$' || ch.is_alphanumeric());
        if !starts_ident {
            let after_kw = skip_ts_ws_and_comments(source, rest_idx + "extends".len());
            if let Some(next_byte) = source.as_bytes().get(after_kw) {
                if *next_byte != b'>' && *next_byte != b'/' {
                    return true;
                }
            }
        }
    }
    // Type parameter variance/const modifiers: `<const T>`, `<in T>`, `<out T>`, `<in out T>`
    if matches!(tag_name, "const" | "in" | "out") && is_ts_ident_start(source, rest_idx) {
        let mut probe = rest_idx;
        while probe < source.len() && is_ts_ident_continue(source, probe) {
            if let Some(ch) = source.get(probe..).and_then(|s| s.chars().next()) {
                probe += ch.len_utf8();
            } else {
                break;
            }
        }
        if tag_name == "in" && source.get(rest_idx..probe) == Some("out") {
            let next_ident = skip_ts_ws_and_comments(source, probe);
            if is_ts_ident_start(source, next_ident) {
                probe = next_ident;
                while probe < source.len() && is_ts_ident_continue(source, probe) {
                    if let Some(ch) = source.get(probe..).and_then(|s| s.chars().next()) {
                        probe += ch.len_utf8();
                    } else {
                        break;
                    }
                }
            }
        }
        let after_param = skip_ts_ws_and_comments(source, probe);
        let tail = source.get(after_param..).unwrap_or("");
        if tail.starts_with('>')
            || tail.starts_with(',')
            || tail.starts_with('=')
            || tail.starts_with("extends")
        {
            return true;
        }
    }
    // Single generic parameter `<T>` followed by `(...) => ...` or `(...): ...`
    // (generic function types, generic interface/type call signatures, generic arrows).
    if rest.starts_with('>') {
        let after_gt = skip_ts_ws_and_comments(source, rest_idx + 1);
        if source.as_bytes().get(after_gt) == Some(&b'(') {
            if let Some(close_paren) = scan_ts_balanced_parens(source, after_gt) {
                let after_paren = skip_ts_ws_and_comments(source, close_paren + 1);
                let tail = source.get(after_paren..).unwrap_or("");
                if tail.starts_with("=>") || tail.starts_with(':') {
                    return !has_matching_jsx_closing_tag_in_statement(
                        source,
                        after_paren,
                        tag_name,
                    );
                }
            }
        }
    }
    false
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
            index += 1;
            if let Some(escaped) = source.get(index..).and_then(|rest| rest.chars().next()) {
                index += escaped.len_utf8();
            }
            continue;
        }
        if current == b'`' {
            return Ok((index + 1, false));
        }
        if current == b'$' && index + 1 < len && bytes[index + 1] == b'{' {
            return Ok((index + 2, true));
        }
        if let Some(ch) = source.get(index..).and_then(|rest| rest.chars().next()) {
            index += ch.len_utf8();
        } else {
            break;
        }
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
    let is_jsx = matches!(
        file.extension().and_then(|ext| ext.to_str()),
        Some("tsx" | "jsx")
    );
    let tokens = match tokenize(source, is_jsx) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn ts_lexer_handles_escaped_multibyte_utf8_without_panicking() {
        let src = concat!(
            "export const accent = \"\\é\";\n",
            "export const singleAccent = '\\é';\n",
            "export const tmpl = `hello \\é \\日本語 ${1 + 1}`;\n",
            "export function greet(): string { return accent + singleAccent + tmpl; }\n",
        );
        let map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/utf8.ts"),
            src.to_string(),
        )]));
        assert!(
            map.errors.is_empty(),
            "multibyte UTF-8 escapes in TS must not panic or error: {:?}",
            map.errors
        );
        assert!(map.symbols.iter().any(|s| s.name == "accent"));
        assert!(map.symbols.iter().any(|s| s.name == "greet"));
    }

    #[test]
    fn ts_lexer_handles_regex_literals_character_classes_division_and_jsx_text() {
        let ts_src = concat!(
            "export const q = /'/g;\n",
            "export const r = /[{]/;\n",
            "export const complex = /[\\/{']/g;\n",
            "export function ratio(a: number, b: number): number { return a / b / 2; }\n",
        );
        let ts_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/patterns.ts"),
            ts_src.to_string(),
        )]));
        assert!(
            ts_map.errors.is_empty(),
            "regex literals must not fail or unbalance braces: {:?}",
            ts_map.errors
        );
        assert!(ts_map.symbols.iter().any(|s| s.name == "q"));
        assert!(ts_map.symbols.iter().any(|s| s.name == "r"));
        assert!(ts_map.symbols.iter().any(|s| s.name == "complex"));
        assert!(ts_map.symbols.iter().any(|s| s.name == "ratio"));

        let tsx_src = concat!(
            "export function View() {\n",
            "  const q = /'/g;\n",
            "  const r = /[{]/;\n",
            "  return <div className=\"card\"><p>Don't fail</p><span>{q.source}{r.source}</span></div>;\n",
            "}\n",
            "export function Helper(): number { return 42; }\n",
        );
        let tsx_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/View.tsx"),
            tsx_src.to_string(),
        )]));
        assert!(
            tsx_map.errors.is_empty(),
            "TSX with apostrophes in JSX text and regexes must parse cleanly: {:?}",
            tsx_map.errors
        );
        assert!(tsx_map.symbols.iter().any(|s| s.name == "View"));
        assert!(tsx_map.symbols.iter().any(|s| s.name == "Helper"));
    }

    #[test]
    fn tsx_lexer_parses_generic_function_types_call_signatures_and_jsx_elements_together() {
        let tsx_src = concat!(
            "export type Select = <T>(value: T) => void;\n",
            "export type Pair = <T, U>(first: T, second: U) => [T, U];\n",
            "export type Constrained = <T extends { id: string }>(item: T) => T;\n",
            "export interface Fn {\n",
            "  <T>(x: T): T;\n",
            "}\n",
            "const id = <T,>(x: T) => x;\n",
            "export function View() {\n",
            "  return <Button onClick={() => id(1)}><p>Don't fail</p></Button>;\n",
            "}\n",
            "export function ParenthesizedText() {\n",
            "  return <p>(optional)</p>;\n",
            "}\n",
            "export function ColonText() {\n",
            "  return <p>(note): Don't fail</p>;\n",
            "}\n",
        );
        let tsx_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/GenericView.tsx"),
            tsx_src.to_string(),
        )]));
        assert!(
            tsx_map.errors.is_empty(),
            "TSX generic function types and interface call signatures must not misparse as unclosed JSX: {:?}",
            tsx_map.errors
        );
        for expected in [
            "Select",
            "Pair",
            "Constrained",
            "Fn",
            "id",
            "View",
            "ParenthesizedText",
            "ColonText",
        ] {
            assert!(
                tsx_map.symbols.iter().any(|s| s.name == expected),
                "expected symbol '{expected}' to be extracted from TSX file; got {:?}",
                tsx_map
                    .symbols
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn tsx_jsx_text_with_paren_prefix_semicolons_apostrophes_and_urls_is_not_misread_as_generic() {
        let tsx_src = concat!(
            "export function AmpersandAndApostrophe() {\n",
            "  return <p>(note): a &amp; don't</p>;\n",
            "}\n",
            "export function HttpsUrlAndSemicolon() {\n",
            "  return <p>(note): https://example.com; ok</p>;\n",
            "}\n",
            "export function ArrowTextWithUrlAndApostrophe() {\n",
            "  return <p>(note) => https://example.com; don't</p>;\n",
            "}\n",
            "export function ProtocolRelativeUrl() {\n",
            "  return <p>(note): //example.com/path; ok</p>;\n",
            "}\n",
            "export function LiteralBlockCommentAndUnclosed() {\n",
            "  return <p>(note): /* literal */ don't; /* ok</p>;\n",
            "}\n",
            "export function BracedClosingBraceAndUrl() {\n",
            "  return <p>(note): {\"}\"}; https://example.com</p>;\n",
            "}\n",
            "export function BracedNestedJsxApostropheAndUrl(flag: boolean) {\n",
            "  return <p>(note): {flag ? <p>don't</p> : <p>https://example.com</p>}; ok</p>;\n",
            "}\n",
            "export function NestedSameTagAndSelfClosing() {\n",
            "  return <p>(note): <p>inner</p> <p className=\"x\" /> https://example.com; don't</p>;\n",
            "}\n",
            "export function InsideJsxExpression(flag: boolean) {\n",
            "  return <div>{flag && <p>(note): a &amp; don't; https://example.com</p>}</div>;\n",
            "}\n",
            "export function FirstSecondSemicolon() {\n",
            "  return <p>(note): first; second</p>;\n",
            "}\n",
            "export const type = <p>(note): a &amp; don't</p>;\n",
            "export function TrailingHelper(): number {\n",
            "  return 1;\n",
            "}\n",
        );
        let tsx_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/JsxTextRegression.tsx"),
            tsx_src.to_string(),
        )]));
        assert!(
            tsx_map.errors.is_empty(),
            "TSX JSX text starting with (..): or (..) => containing ;, apostrophes, or // URLs must parse cleanly: {:?}",
            tsx_map.errors
        );
        for expected in [
            "AmpersandAndApostrophe",
            "HttpsUrlAndSemicolon",
            "ArrowTextWithUrlAndApostrophe",
            "ProtocolRelativeUrl",
            "LiteralBlockCommentAndUnclosed",
            "BracedClosingBraceAndUrl",
            "BracedNestedJsxApostropheAndUrl",
            "NestedSameTagAndSelfClosing",
            "InsideJsxExpression",
            "FirstSecondSemicolon",
            "type",
            "TrailingHelper",
        ] {
            assert!(
                tsx_map.symbols.iter().any(|s| s.name == expected),
                "expected symbol '{expected}' to be extracted from TSX file; got {:?}",
                tsx_map
                    .symbols
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn tsx_generics_stay_disambiguated_even_with_later_matching_tags_strings_or_comments() {
        let tsx_src = concat!(
            "export type Select = <T>(value: T) => void;\n",
            "const closingLiteral = \"</T>\";\n",
            "// </T>\n",
            "export type GenericAlias<A extends { id: string }> = <T>(value: T) => A;\n",
            "export interface Fn {\n",
            "  <T>(x: T): T; // </T>\n",
            "}\n",
            "export interface Multi {\n",
            "  <T>(x: T): { a: T; b: string };\n",
            "}\n",
            "export const arrowComma = <T,>(x: T) => x;\n",
            "export const arrowPlain = <T>(x: T) => x; // </T>\n",
            "export const arrowBlock = <T>(x: T) => { return <T>x</T>; };\n",
            "export const arrowObj = <T>(x: T) => ({ a: <T>x</T> });\n",
            "export const arrowLaterSameTag = <T>(x: T) => x;\n",
            "export const el = <T>hello</T>;\n",
            "export function AfterGenerics() {\n",
            "  return <p>(note): https://example.com; don't</p>;\n",
            "}\n",
        );
        let tsx_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/GenericsRegression.tsx"),
            tsx_src.to_string(),
        )]));
        assert!(
            tsx_map.errors.is_empty(),
            "TSX generic function types, interface call signatures, and generic arrows must continue to parse cleanly: {:?}",
            tsx_map.errors
        );
        for expected in [
            "Select",
            "GenericAlias",
            "Fn",
            "Multi",
            "arrowComma",
            "arrowPlain",
            "arrowBlock",
            "arrowObj",
            "arrowLaterSameTag",
            "el",
            "AfterGenerics",
        ] {
            assert!(
                tsx_map.symbols.iter().any(|s| s.name == expected),
                "expected symbol '{expected}' to be extracted from TSX file; got {:?}",
                tsx_map
                    .symbols
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn tsx_generic_function_type_annotations_do_not_match_later_string_or_template_closing_tags() {
        let tsx_src = concat!(
            "declare const declaredFn: <T>(x: T) => T;\n",
            "const closingDouble = \"</T>\";\n",
            "export const annotatedFn: <T>(x: T) => T = (x) => x;\n",
            "const closingAfterAnnotated = \"</T>\";\n",
            "export const annotatedReturnsClosingTag: <T>(x: T) => T = (x) => \"</T>\" as unknown as T;\n",
            "export interface Mapper {\n",
            "  fn: <T>(x: T) => T;\n",
            "  tag: \"</T>\";\n",
            "}\n",
            "const closingAfterInterface = \"</T>\";\n",
            "export function run(cb: <T>(x: T) => T) {\n",
            "  return \"</T>\";\n",
            "}\n",
            "export function runWithDefault(cb: <T>(x: T) => T, label = \"</T>\") {\n",
            "  return cb(label);\n",
            "}\n",
            "export function makeMapper(): <T>(x: T) => T {\n",
            "  return (x) => x;\n",
            "}\n",
            "const closingAfterReturnType = \"</T>\";\n",
            "declare const unionGeneric: null | <T>(x: T) => T;\n",
            "const closingTemplate = `</T>`;\n",
            "export const arrowFollowedBySingleQuote = <T>(x: T) => x;\n",
            "const closingSingle = '</T>';\n",
            "export function MultilineSemicolonJsx() {\n",
            "  return <p>(note): foo;\n",
            "bar</p>;\n",
            "}\n",
            "export function AmpersandAndSemicolonJsx() {\n",
            "  return <p>(note): a &amp; don't; ok</p>;\n",
            "}\n",
            "export function UrlAndSemicolonJsx() {\n",
            "  return <p>(note): https://example.com; ok</p>;\n",
            "}\n",
            "export function ObjectAndTernaryJsx(cond: boolean, fn: (n: number) => number) {\n",
            "  const obj = { a: 1, view: <p>(note): a &amp; don't; ok</p> };\n",
            "  return cond ? fn(1) : <p>(note): a &amp; don't; ok</p>;\n",
            "}\n",
            "interface Props { name: string }\n",
            "export class Greeting extends React.Component<Props> {\n",
            "  render() {\n",
            "    return <p>Don't stop</p>;\n",
            "  }\n",
            "}\n",
        );
        let tsx_map = crate::repo_semantic::scan_snapshot_sources(&BTreeMap::from([(
            PathBuf::from("web/src/GenericAnnotationsRegression.tsx"),
            tsx_src.to_string(),
        )]));
        assert!(
            tsx_map.errors.is_empty(),
            "TSX generic function type annotations and multiline/semicolon JSX must parse cleanly: {:?}",
            tsx_map.errors
        );
        for expected in [
            "annotatedFn",
            "annotatedReturnsClosingTag",
            "Mapper",
            "run",
            "runWithDefault",
            "makeMapper",
            "arrowFollowedBySingleQuote",
            "MultilineSemicolonJsx",
            "AmpersandAndSemicolonJsx",
            "UrlAndSemicolonJsx",
            "ObjectAndTernaryJsx",
            "Props",
            "Greeting",
        ] {
            assert!(
                tsx_map.symbols.iter().any(|s| s.name == expected),
                "expected symbol '{expected}' to be extracted from TSX file; got {:?}",
                tsx_map
                    .symbols
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }
}
