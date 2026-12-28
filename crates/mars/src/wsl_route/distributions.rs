//! Shared parsing of `wsl.exe --list --verbose` and WSL2 selection.
//!
//! Used by Windows doctor and by the native route, so both refuse missing,
//! ambiguous and WSL1 distributions identically before any guest code runs.

/// Decodes WSL output. Older WSL emits UTF-16LE lists, sometimes without a
/// BOM; `WSL_UTF8=1` and guest programs emit UTF-8.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn decode_output(bytes: &[u8]) -> Result<String, String> {
    let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
        let bytes = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
        if !bytes.len().is_multiple_of(2) {
            return Err("invalid UTF-16 WSL observation".into());
        }
        let units: Vec<_> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| "invalid UTF-16 WSL observation")?
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|_| "invalid UTF-8 WSL observation")?
    };
    if text.contains('\0') {
        return Err("NUL in WSL observation".into());
    }
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}

/// Formats the bounded failure detail of a probe that exited with `code`.
/// `wsl.exe` writes its failure diagnostics (for example "no installed
/// distributions" or the optional-component error code) to stderr, so that
/// stream is preferred; stdout is the fallback, and both are combined when
/// both carry text. Each stream is decoded with [`decode_output`] rules
/// (UTF-8 or legacy UTF-16LE), stripped of control characters, and the
/// combined detail is capped at 256 chars. An over-long detail is classified
/// whole first: a complete canonical "no installed distributions" diagnostic
/// becomes a fixed summary, and anything else is cut from the front with a
/// trailing `...`, so it cannot read as a complete canonical body. A non-empty
/// stream that cannot be decoded is marked beside any decoded text, so partial
/// evidence never reads as a complete diagnostic.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn format_probe_failure_detail(code: u32, stdout: &[u8], stderr: &[u8]) -> String {
    let mut undecodable = false;
    let mut sanitize = |bytes: &[u8]| -> Option<String> {
        let Ok(text) = decode_output(bytes) else {
            undecodable |= !bytes.is_empty();
            return None;
        };
        let text: String = text.chars().filter(|c| !c.is_control()).collect();
        let text = text.trim();
        if text.is_empty() {
            None
        } else {
            Some(text.to_owned())
        }
    };
    let mut parts = Vec::with_capacity(2);
    if let Some(error) = sanitize(stderr) {
        parts.push(error);
    }
    if let Some(output) = sanitize(stdout) {
        parts.push(output);
    }
    if undecodable && !parts.is_empty() {
        parts.push("(undecodable stream)".to_owned());
    }
    let combined = parts.join(" ");
    let detail = if combined.chars().count() <= 256 {
        combined
    } else if !undecodable
        && super::managed_distro::is_complete_no_distributions_diagnostic(&combined)
    {
        "Windows Subsystem for Linux has no installed distributions. \
         Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"
            .to_owned()
    } else {
        let mut detail: String = combined.chars().take(253).collect();
        detail.push_str("...");
        detail
    };
    let detail = detail.trim();
    if detail.is_empty() {
        format!("WSL probe exited with status {code}")
    } else {
        format!("WSL probe exited with status {code}: {detail}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Distribution {
    pub(crate) name: String,
    pub(crate) version: u8,
    pub(crate) default: bool,
}

/// State labels and the header are localized by WSL. Only the final numeric
/// version is interpreted here; running state comes from --running --quiet.
pub(crate) fn distributions(text: &str) -> Result<Vec<Distribution>, String> {
    let mut result = Vec::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let default = line.starts_with('*');
        let line = line.trim_start_matches('*').trim();
        let Some(version) = line
            .split_whitespace()
            .next_back()
            .and_then(|value| value.parse::<u8>().ok())
        else {
            // Only the initial table header may lack a numeric final column.
            if result.is_empty() && !default {
                continue;
            }
            return Err("unrecognized WSL distribution table".into());
        };
        // Columns have variable padding; split the remaining state column
        // from the name without assuming the name has no spaces.
        let prefix = line[..line.len() - version.to_string().len()].trim_end();
        let name_end = prefix
            .rfind(char::is_whitespace)
            .ok_or("WSL distribution state column is missing")?;
        let name = prefix[..name_end].trim_end();
        if name.is_empty() || name.chars().any(char::is_control) || version == 0 {
            return Err("invalid WSL distribution row".into());
        }
        result.push(Distribution {
            name: name.to_owned(),
            version,
            default,
        });
    }
    Ok(result)
}

/// Selects exactly one installed distribution by exact name (or the WSL
/// default when `selected` is `None`) and requires WSL2.
pub(crate) fn select_wsl2(
    installed: Vec<Distribution>,
    selected: Option<&str>,
) -> Result<Distribution, String> {
    let mut matches = installed.into_iter().filter(|distro| match selected {
        Some(name) => distro.name == name,
        None => distro.default,
    });
    let distro = matches
        .next()
        .ok_or_else(|| "selected/default WSL distribution is unavailable".to_owned())?;
    if matches.next().is_some() {
        return Err("ambiguous WSL distribution selection; guest probe skipped".into());
    }
    if distro.version != 2 {
        return Err(format!(
            "{} uses WSL{}; WSL2 is required",
            distro.name, distro.version
        ));
    }
    Ok(distro)
}
