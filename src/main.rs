mod config;
mod detect;
mod files;
mod vault;

use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use config::Config;
use vault::Vault;

const ABOUT: &str = "A lightweight age-encrypted vault for config files";

const LONG_ABOUT: &str = "\
A lightweight age-encrypted vault for config files.

Settings live in minivault.toml, grouped in sections such as [dev] and [prod].
Whenever minivault reads that file, it moves clear-text passwords, tokens and
other secrets into an age-encrypted vault and leaves \"<encrypted>\" in their place.";

const AFTER_HELP: &str = "\
Adding and updating values:
  Edit minivault.toml. To change a secret, type the new value over \"<encrypted>\".
  It is encrypted the next time you run list, get, dump, delete or init.

Common values:
  Keys in [common] apply to every section that does not define them itself.

Config file, first match wins:
  --config <FILE>, ./minivault.toml, ~/.minivault.toml

Examples:
  minivault init                     Create ~/.minivault.toml and a key
  minivault get dev.grafana_pass     Print one value
  minivault list prod                List the keys available in [prod]
  minivault dump dev --json          Print [dev] as JSON, secrets included
  minivault delete dev.grafana_pass  Delete a key and its secret";

#[derive(Parser)]
#[command(version, about = ABOUT, long_about = LONG_ABOUT, after_help = AFTER_HELP)]
struct Cli {
    /// Config file to use
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the config file and encryption key
    ///
    /// Asks for file locations and offers defaults. Existing values are kept;
    /// only missing settings and a missing key are added.
    Init {
        /// Create ./minivault.toml with its own vault instead of ~/.minivault.toml
        #[arg(long, conflicts_with = "config")]
        local: bool,
        /// Accept all defaults without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// Print a single value, decrypted
    ///
    /// Falls back to [common] when the section does not define the key.
    Get {
        /// Key to read, e.g. dev.grafana_pass
        #[arg(value_name = "SECTION.KEY")]
        key: String,
    },
    /// List keys, never values
    List {
        /// Only this section, including keys inherited from [common]
        section: Option<String>,
    },
    /// Print all keys and values, with secrets decrypted
    Dump {
        /// Only this section, including keys inherited from [common]
        section: Option<String>,
        /// Print a JSON object
        #[arg(long)]
        json: bool,
    },
    /// Delete a key from the config file and the vault
    Delete {
        /// Key to delete, e.g. dev.grafana_pass
        #[arg(value_name = "SECTION.KEY")]
        key: String,
    },
    /// Print the version
    Version,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}

fn run(cli: Cli) -> Result<()> {
    let mut out = io::stdout().lock();
    match cli.command {
        Command::Version => writeln!(out, "minivault {}", env!("CARGO_PKG_VERSION"))?,
        Command::Init { local, yes } => init(&mut out, cli.config, local, yes)?,
        Command::Get { key } => writeln!(out, "{}", open(cli.config)?.get(&key)?)?,
        Command::List { section } => {
            for id in open(cli.config)?.entries(section.as_deref())?.keys() {
                writeln!(out, "{id}")?;
            }
        }
        Command::Dump { section, json } => {
            let entries = open(cli.config)?.entries(section.as_deref())?;
            for (id, _) in entries.iter().filter(|(_, v)| v.is_none()) {
                eprintln!("warning: {id} is not in the vault; set it again in the config file");
            }
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&entries)?)?;
            } else {
                for (id, value) in entries {
                    if let Some(value) = value {
                        writeln!(out, "{id} = {}", toml_edit::Value::from(value))?;
                    }
                }
            }
        }
        Command::Delete { key } => {
            open(cli.config)?.delete(&key)?;
            eprintln!("deleted {key}");
        }
    }
    out.flush()?;
    Ok(())
}

fn open(config: Option<PathBuf>) -> Result<Vault> {
    Vault::open(&config::locate(config)?)
}

fn init(out: &mut impl Write, explicit: Option<PathBuf>, local: bool, yes: bool) -> Result<()> {
    let path = match explicit {
        Some(path) => path,
        None if local => PathBuf::from(config::FILE_NAME),
        None => config::home_path()?,
    };
    let exists = path.exists();
    let mut config = if exists {
        writeln!(out, "Using existing {}", path.display())?;
        Config::load(&path)?
    } else {
        Config::parse(&path, "")?
    };

    let default_store = if local {
        ".minivault_store"
    } else {
        "~/.minivault_store"
    };
    let mut changed = false;
    for (name, label, default) in [
        ("vault_file", "Vault file", default_store),
        ("vault_key", "Key file", "~/.minivault_key"),
    ] {
        if config.setting(name)?.is_none() {
            let value = if yes {
                default.to_string()
            } else {
                ask(out, label, default)?
            };
            config.set_setting(name, &value)?;
            changed = true;
        }
    }

    let store = config.path_setting("vault_file")?;
    let key = config.path_setting("vault_key")?;
    if store == key {
        bail!("the vault file and key file must be different");
    }
    if key.exists() {
        writeln!(out, "Using existing key {}", key.display())?;
    } else if store.exists() {
        bail!(
            "{} exists but its key {} does not; restore the key or move the vault file away",
            store.display(),
            key.display()
        );
    } else {
        vault::generate_key(&key)?;
        writeln!(out, "Created key {}", key.display())?;
    }

    if !exists {
        let text = format!(
            "{}\n# Applies to every section that does not define the key itself.\n[common]\n\n[dev]\n\n[prod]\n",
            config.doc
        );
        files::write_new(&path, text.as_bytes())?;
        writeln!(out, "Created {}", path.display())?;
    } else if changed {
        config.save()?;
        writeln!(out, "Updated {}", path.display())?;
    }

    Vault::open(&path)?;
    writeln!(
        out,
        "\nAdd your settings to {}, then run `minivault list`.\nBack up {}: without it the vault cannot be decrypted.",
        path.display(),
        key.display()
    )?;
    Ok(())
}

fn ask(out: &mut impl Write, label: &str, default: &str) -> Result<String> {
    write!(out, "{label} [{default}]: ")?;
    out.flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let answer = answer.trim();
    Ok(if answer.is_empty() { default } else { answer }.to_string())
}
