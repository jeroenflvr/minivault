use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use age::{pq, secrecy::ExposeSecret};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value as Json, json};

use crate::{
    config::{self, Config, PLACEHOLDER},
    files,
};

const COMMON: &str = "common";
const FORMAT_VERSION: u64 = 1;

/// Values by dotted name; `None` marks a placeholder whose secret is not in the store.
pub type Entries = BTreeMap<String, Option<String>>;

pub struct Vault {
    config: Config,
    store_path: PathBuf,
    identity: pq::Identity,
    secrets: BTreeMap<String, String>,
    /// Holds the lock that serializes concurrent minivault processes.
    _key_file: File,
}

impl Vault {
    /// Opens the vault and moves any clear-text secrets from the config into the store.
    pub fn open(path: &Path) -> Result<Self> {
        let key_path = Config::load(path)?.path_setting("vault_key")?;
        let (key_file, identity) = open_key(&key_path)?;
        // Another process may have rewritten the config while we waited for the lock.
        let config = Config::load(path)?;
        let store_path = config.path_setting("vault_file")?;
        let secrets = match files::read_optional(&store_path)? {
            Some(data) => decrypt(&identity, &data)
                .with_context(|| format!("cannot open vault {}", store_path.display()))?,
            None => BTreeMap::new(),
        };
        let mut vault = Self {
            config,
            store_path,
            identity,
            secrets,
            _key_file: key_file,
        };
        vault.sync()?;
        Ok(vault)
    }

    fn sync(&mut self) -> Result<()> {
        let secrets = &self.secrets;
        let found = self.config.extract_secrets(&|id| secrets.contains_key(id));
        if found.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = found.iter().map(|(id, _)| id.clone()).collect();
        self.secrets.extend(found);
        // Store first: a crash in between leaves clear text to retry, never a lost secret.
        self.save_store()?;
        self.config.save()?;
        for id in ids {
            eprintln!("encrypted {id}");
        }
        Ok(())
    }

    fn save_store(&self) -> Result<()> {
        let data = json!({ "version": FORMAT_VERSION, "secrets": self.secrets });
        let encrypted = age::encrypt(&self.identity.to_public(), &serde_json::to_vec(&data)?)
            .map_err(|e| anyhow!("encryption failed: {e}"))?;
        files::write_atomic(&self.store_path, &encrypted)
    }

    pub fn get(&self, id: &str) -> Result<String> {
        let mut entries = self.all();
        if !entries.contains_key(id)
            && let Some((section, _)) = id.split_once('.')
            && self.has_section(section, &entries)
        {
            entries = self.entries(Some(section))?;
        }
        match entries.remove(id) {
            Some(Some(value)) => Ok(value),
            Some(None) => bail!(
                "{id} is marked {PLACEHOLDER} but is not in {}; set it again in {}",
                self.store_path.display(),
                self.config.path.display()
            ),
            None => bail!("{id} not found; `minivault list` shows the available keys"),
        }
    }

    /// Everything readable with `get`. With a section, this includes what it inherits
    /// from `[common]`.
    pub fn entries(&self, section: Option<&str>) -> Result<Entries> {
        let all = self.all();
        let Some(section) = section else {
            return Ok(all);
        };
        if !self.has_section(section, &all) {
            bail!("section [{section}] not found");
        }
        let mut selected = Entries::new();
        for source in [COMMON, section] {
            for (id, value) in &all {
                if let Some((s, rest)) = id.split_once('.')
                    && s == source
                {
                    selected.insert(format!("{section}.{rest}"), value.clone());
                }
            }
        }
        Ok(selected)
    }

    fn all(&self) -> Entries {
        let mut all: Entries = self
            .config
            .values()
            .into_iter()
            .map(|(id, value)| {
                let text = config::text(&value);
                (id, (text != PLACEHOLDER).then_some(text))
            })
            .collect();
        for (id, secret) in &self.secrets {
            all.insert(id.clone(), Some(secret.clone()));
        }
        all
    }

    fn has_section(&self, section: &str, entries: &Entries) -> bool {
        self.config.has_section(section)
            || entries
                .keys()
                .any(|id| id.split_once('.').is_some_and(|(s, _)| s == section))
    }

    pub fn delete(&mut self, id: &str) -> Result<()> {
        let in_store = self.secrets.remove(id).is_some();
        let in_config = self.config.remove(id);
        if !in_store && !in_config {
            self.get(id)?;
            let rest = id.split_once('.').map_or(id, |(_, rest)| rest);
            bail!("{id} is inherited; delete {COMMON}.{rest} instead");
        }
        // Config first: a crash in between leaves an entry that can be deleted again.
        if in_config {
            self.config.save()?;
        }
        if in_store {
            self.save_store()?;
        }
        Ok(())
    }
}

pub fn generate_key(path: &Path) -> Result<()> {
    let identity = pq::Identity::generate();
    let text = format!(
        "# minivault key: keep it private and back it up\n# public key: {}\n{}\n",
        identity.to_public(),
        identity.to_string().expose_secret()
    );
    files::write_new(path, text.as_bytes())
}

fn open_key(path: &Path) -> Result<(File, pq::Identity)> {
    let mut file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => anyhow!(
            "key {} not found; restore it, or run `minivault init` for a new vault",
            path.display()
        ),
        _ => anyhow!("cannot read key {}: {e}", path.display()),
    })?;
    file.lock()
        .with_context(|| format!("cannot lock {}", path.display()))?;
    warn_if_exposed(path);
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("cannot read key {}", path.display()))?;
    let identity = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(|l| l.parse().ok())
        .with_context(|| {
            format!(
                "{} does not contain a post-quantum age key (AGE-SECRET-KEY-PQ-1...)",
                path.display()
            )
        })?;
    Ok((file, identity))
}

#[cfg(unix)]
fn warn_if_exposed(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path
        .metadata()
        .is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    {
        eprintln!(
            "warning: {0} is accessible by other users; run: chmod 600 {0}",
            path.display()
        );
    }
}

#[cfg(not(unix))]
fn warn_if_exposed(_: &Path) {}

fn decrypt(identity: &pq::Identity, data: &[u8]) -> Result<BTreeMap<String, String>> {
    let plain = age::decrypt(identity, data).map_err(|e| anyhow!("{e}"))?;
    let json: Json = serde_json::from_slice(&plain).context("unexpected vault contents")?;
    if json["version"] != FORMAT_VERSION {
        bail!("unsupported vault version {}", json["version"]);
    }
    json["secrets"]
        .as_object()
        .context("unexpected vault contents")?
        .iter()
        .map(|(id, value)| {
            let value = value.as_str().context("unexpected vault contents")?;
            Ok((id.clone(), value.to_string()))
        })
        .collect()
}
