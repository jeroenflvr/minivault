use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::{detect, files};

pub const FILE_NAME: &str = "minivault.toml";
pub const PLACEHOLDER: &str = "<encrypted>";
const SETTINGS: &str = "config";

pub struct Config {
    pub path: PathBuf,
    pub doc: DocumentMut,
}

pub fn home_path() -> Result<PathBuf> {
    Ok(files::home()?.join(format!(".{FILE_NAME}")))
}

/// Finds the config: an explicit path, then `./minivault.toml`, then `~/.minivault.toml`.
pub fn locate(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let local = PathBuf::from(FILE_NAME);
    if local.is_file() {
        return Ok(local);
    }
    home_path()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let Some(data) = files::read_optional(path)? else {
            bail!("{} not found; run `minivault init` first", path.display());
        };
        let text = String::from_utf8(data)
            .map_err(|_| anyhow!("{} is not valid UTF-8", path.display()))?;
        Self::parse(path, &text)
    }

    pub fn parse(path: &Path, text: &str) -> Result<Self> {
        // The parser's own Display quotes the offending line, which may hold a secret.
        let doc: DocumentMut = text.parse().map_err(|e: toml_edit::TomlError| {
            let offset = e.span().map_or(0, |s| s.start.min(text.len()));
            let line = 1 + text.bytes().take(offset).filter(|b| *b == b'\n').count();
            anyhow!(
                "{}, line {line}: invalid TOML\nhint: text values need quotes, e.g. user = \"admin\", and each key may appear once per section",
                path.display()
            )
        })?;
        check_supported(doc.as_table(), "")?;
        Ok(Self {
            path: path.to_path_buf(),
            doc,
        })
    }

    pub fn setting(&self, name: &str) -> Result<Option<&str>> {
        match self.doc.get(SETTINGS).and_then(|s| s.get(name)) {
            None => Ok(None),
            Some(item) => match item.as_str() {
                Some(value) if !value.is_empty() => Ok(Some(value)),
                _ => bail!("[{SETTINGS}] {name} must be a non-empty string"),
            },
        }
    }

    pub fn set_setting(&mut self, name: &str, value: &str) -> Result<()> {
        self.doc
            .entry(SETTINGS)
            .or_insert_with(toml_edit::table)
            .as_table_like_mut()
            .with_context(|| format!("{SETTINGS} must be a section"))?
            .insert(name, toml_edit::value(value));
        Ok(())
    }

    pub fn path_setting(&self, name: &str) -> Result<PathBuf> {
        let value = self.setting(name)?.with_context(|| {
            format!(
                "[{SETTINGS}] {name} is missing in {}; run `minivault init` to add it",
                self.path.display()
            )
        })?;
        files::resolve(value, self.path.parent().unwrap_or(Path::new("")))
    }

    pub fn has_section(&self, name: &str) -> bool {
        name != SETTINGS && self.doc.get(name).is_some_and(Item::is_table_like)
    }

    /// All values outside `[config]`, addressed by dotted name.
    pub fn values(&self) -> Vec<(String, Value)> {
        fn walk(table: &dyn TableLike, prefix: &str, out: &mut Vec<(String, Value)>) {
            for (key, item) in table.iter() {
                let id = join(prefix, key);
                if id == SETTINGS {
                    continue;
                }
                if let Some(child) = item.as_table_like() {
                    walk(child, &id, out);
                } else if let Some(value) = item.as_value() {
                    out.push((id, value.clone()));
                }
            }
        }
        let mut out = Vec::new();
        walk(self.doc.as_table(), "", &mut out);
        out
    }

    /// Replaces every clear-text secret with the placeholder and returns what was replaced.
    /// `known` reports names that are already stored encrypted and so must stay encrypted.
    pub fn extract_secrets(&mut self, known: &dyn Fn(&str) -> bool) -> Vec<(String, String)> {
        fn walk(
            table: &mut dyn TableLike,
            prefix: &str,
            known: &dyn Fn(&str) -> bool,
            out: &mut Vec<(String, String)>,
        ) {
            for (key, item) in table.iter_mut() {
                let id = join(prefix, key.get());
                if id == SETTINGS {
                    continue;
                }
                if let Some(child) = item.as_table_like_mut() {
                    walk(child, &id, known, out);
                } else if let Some(value) = item.as_value_mut()
                    && value.as_str() != Some(PLACEHOLDER)
                    && (known(&id) || is_secret(key.get(), value))
                {
                    out.push((id, text(value)));
                    let decor = value.decor().clone();
                    *value = PLACEHOLDER.into();
                    *value.decor_mut() = decor;
                }
            }
        }
        let mut out = Vec::new();
        walk(self.doc.as_table_mut(), "", known, &mut out);
        out
    }

    pub fn remove(&mut self, id: &str) -> bool {
        fn walk(table: &mut dyn TableLike, prefix: &str, id: &str) -> bool {
            let keys: Vec<String> = table.iter().map(|(k, _)| k.to_string()).collect();
            for key in keys {
                let current = join(prefix, &key);
                if current == SETTINGS {
                    continue;
                }
                let Some(item) = table.get_mut(&key) else {
                    continue;
                };
                if let Some(child) = item.as_table_like_mut() {
                    if walk(child, &current, id) {
                        return true;
                    }
                } else if current == id {
                    table.remove(&key);
                    return true;
                }
            }
            false
        }
        walk(self.doc.as_table_mut(), "", id)
    }

    pub fn save(&self) -> Result<()> {
        files::write_atomic(&self.path, self.doc.to_string().as_bytes())
    }
}

/// The value as shown to users: strings verbatim, everything else as TOML.
pub fn text(value: &Value) -> String {
    match value.as_str() {
        Some(s) => s.to_string(),
        None => value.clone().decorated("", "").to_string(),
    }
}

/// Rejects arrays of tables: their entries have no stable name to store a secret under.
fn check_supported(table: &dyn TableLike, prefix: &str) -> Result<()> {
    for (key, item) in table.iter() {
        let id = join(prefix, key);
        if item.is_array_of_tables() {
            bail!("[[{id}]] is not supported; use named sections such as [{id}.first]");
        }
        if let Some(child) = item.as_table_like() {
            check_supported(child, &id)?;
        }
    }
    Ok(())
}

fn is_secret(name: &str, value: &Value) -> bool {
    match value {
        Value::Boolean(_) => false,
        Value::String(s) if s.value().is_empty() => false,
        Value::String(s) => detect::is_secret_name(name) || detect::is_secret_value(s.value()),
        Value::Array(items) => {
            !items.is_empty()
                && (detect::is_secret_name(name) || items.iter().any(|v| is_secret("", v)))
        }
        Value::InlineTable(table) => table.iter().any(|(k, v)| is_secret(k, v)),
        _ => detect::is_secret_name(name),
    }
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}
