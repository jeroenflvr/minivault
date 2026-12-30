use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use tempfile::TempDir;

struct Env {
    home: TempDir,
    work: TempDir,
}

impl Env {
    fn empty() -> Self {
        Self {
            home: TempDir::new().unwrap(),
            work: TempDir::new().unwrap(),
        }
    }

    /// A home directory with an initialized vault and the given sections.
    fn new(sections: &str) -> Self {
        let env = Self::empty();
        env.ok(&["init", "--yes"]);
        env.set_sections(sections);
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn config(&self) -> String {
        fs::read_to_string(self.path(".minivault.toml")).unwrap()
    }

    /// Replaces everything after the `[config]` section.
    fn set_sections(&self, sections: &str) {
        let config = self.config();
        let settings: String = config
            .lines()
            .take(3)
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(self.path(".minivault.toml"), settings + sections).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_minivault"))
            .args(args)
            .current_dir(self.work.path())
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn err(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} succeeded");
        String::from_utf8(output.stderr).unwrap()
    }
}

#[test]
fn encrypts_reads_updates_and_deletes() {
    let env = Env::new("[dev]\ngrafana_user = \"admin\"\ngrafana_pass = \"hunter2\" # keep me\n");

    assert_eq!(env.ok(&["list"]), "dev.grafana_pass\ndev.grafana_user\n");
    let config = env.config();
    assert!(config.contains("grafana_pass = \"<encrypted>\" # keep me"));
    assert!(config.contains("grafana_user = \"admin\""));
    let store = fs::read(env.path(".minivault_store")).unwrap();
    assert!(!store.windows(7).any(|w| w == b"hunter2"));
    assert_eq!(env.ok(&["get", "dev.grafana_pass"]), "hunter2\n");

    fs::write(
        env.path(".minivault.toml"),
        config.replace("<encrypted>", "changed"),
    )
    .unwrap();
    assert_eq!(env.ok(&["get", "dev.grafana_pass"]), "changed\n");
    assert!(!env.config().contains("changed"));
    assert_eq!(
        env.ok(&["dump"]),
        "dev.grafana_pass = \"changed\"\ndev.grafana_user = \"admin\"\n"
    );

    env.ok(&["delete", "dev.grafana_pass"]);
    assert!(!env.config().contains("grafana_pass"));
    assert_eq!(env.ok(&["list"]), "dev.grafana_user\n");
    env.err(&["get", "dev.grafana_pass"]);
}

#[test]
fn sections_inherit_from_common() {
    let env = Env::new(
        "[common]\nurl = \"c\"\napi_key = \"k\"\n[dev]\nurl = \"d\"\n[dev.db]\npassword = 1234\n[prod]\n",
    );

    assert_eq!(env.ok(&["get", "dev.url"]), "d\n");
    assert_eq!(env.ok(&["get", "prod.url"]), "c\n");
    assert_eq!(env.ok(&["get", "prod.api_key"]), "k\n");
    assert_eq!(env.ok(&["get", "dev.db.password"]), "1234\n");
    assert_eq!(
        env.ok(&["list", "dev"]),
        "dev.api_key\ndev.db.password\ndev.url\n"
    );
    assert!(env.err(&["get", "prd.url"]).contains("not found"));
    assert!(
        env.err(&["delete", "prod.url"])
            .contains("delete common.url")
    );

    let json: serde_json::Value =
        serde_json::from_str(&env.ok(&["dump", "prod", "--json"])).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"prod.api_key": "k", "prod.url": "c"})
    );
}

#[test]
fn key_once_encrypted_stays_encrypted() {
    let env = Env::new("[dev]\nheader = \"ghp_abcdefghijklmnopqrstuvwxyz\"\n");
    env.ok(&["list"]);
    env.set_sections("[dev]\nheader = \"plain\"\n");
    assert_eq!(env.ok(&["get", "dev.header"]), "plain\n");
    assert!(env.config().contains("header = \"<encrypted>\""));
}

#[test]
fn local_config_wins_and_has_its_own_store() {
    let env = Env::new("[dev]\npass = \"home\"\n");
    env.ok(&["list"]);
    env.ok(&["init", "--local", "--yes"]);
    let local = env.work.path().join("minivault.toml");
    let text = fs::read_to_string(&local).unwrap();
    fs::write(&local, text.replace("[dev]", "[dev]\npass = \"local\"")).unwrap();

    assert_eq!(env.ok(&["get", "dev.pass"]), "local\n");
    let home = env.path(".minivault.toml");
    assert_eq!(
        env.ok(&["get", "dev.pass", "--config", home.to_str().unwrap()]),
        "home\n"
    );
}

#[test]
fn init_never_replaces_the_key_of_an_existing_vault() {
    let env = Env::new("[dev]\npass = \"x\"\n");
    env.ok(&["list"]);
    let key = fs::read(env.path(".minivault_key")).unwrap();
    env.ok(&["init", "--yes"]);
    assert_eq!(fs::read(env.path(".minivault_key")).unwrap(), key);

    fs::remove_file(env.path(".minivault_key")).unwrap();
    assert!(env.err(&["init", "--yes"]).contains("restore the key"));
    assert!(!env.path(".minivault_key").exists());
}

#[test]
fn init_adds_settings_to_a_handwritten_config() {
    let env = Env::empty();
    fs::write(env.path(".minivault.toml"), "[dev]\npass = \"x\"\n").unwrap();
    env.ok(&["init", "--yes"]);
    assert!(!env.config().contains("\"x\""));
    assert_eq!(env.ok(&["get", "dev.pass"]), "x\n");
}

#[test]
fn invalid_toml_is_reported_without_leaking_the_line() {
    let env = Env::new("[dev]\npass = hunter2\n");
    let error = env.err(&["list"]);
    assert!(
        error.contains("line 5") && error.contains("need quotes"),
        "{error}"
    );
    assert!(!error.contains("hunter2"));
}

#[test]
fn concurrent_runs_keep_all_changes() {
    let env = Env::new("[dev]\na_pass = \"1\"\nb_pass = \"2\"\n");
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| env.ok(&["list"]));
        }
        s.spawn(|| env.ok(&["delete", "dev.a_pass"]));
    });
    assert_eq!(env.ok(&["dump"]), "dev.b_pass = \"2\"\n");
}

#[cfg(unix)]
#[test]
fn created_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new("[dev]\npass = \"x\"\n");
    env.ok(&["list"]);
    for name in [".minivault.toml", ".minivault_key", ".minivault_store"] {
        let mode = fs::metadata(env.path(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}
