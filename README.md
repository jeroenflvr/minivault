# minivault

A lightweight vault for config files. Keep your settings in `minivault.toml`;
minivault moves passwords and tokens into an [age](https://age-encryption.org)-encrypted
JSON file.

## Install

Linux (amd64, arm64) and macOS (arm64):

```sh
curl -fsSL https://raw.githubusercontent.com/jeroenflvr/minivault/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/jeroenflvr/minivault/main/install.ps1 | iex
```

The scripts download the latest release, verify its checksum and install to `~/.local/bin`
or `%LOCALAPPDATA%\Programs\minivault`. No admin rights are needed. Run them again to update.
Set `MINIVAULT_VERSION` or `MINIVAULT_INSTALL_DIR` to override the defaults:

```sh
curl -fsSL https://raw.githubusercontent.com/jeroenflvr/minivault/main/install.sh | MINIVAULT_VERSION=0.1.0 sh
```

## Quick start

```sh
minivault init    # creates ~/.minivault.toml and ~/.minivault_key
```

Add your settings to `~/.minivault.toml`. Text values need quotes:

```toml
[config]
vault_file = "~/.minivault_store"
vault_key = "~/.minivault_key"

[common]
grafana_url = "http://mygrafana:3000/"

[dev]
grafana_user = "admin"
grafana_pass = "my_secret_admin_password"
```

The next command encrypts `grafana_pass` and replaces it with `"<encrypted>"`:

```console
$ minivault get dev.grafana_pass
encrypted dev.grafana_pass
admin
```

The `encrypted ...` line goes to stderr, so `$(minivault get dev.grafana_pass)` is safe in scripts.

## Commands

| Command | Purpose |
| --- | --- |
| `init [--local] [--yes]` | Create the config file and key |
| `get SECTION.KEY` | Print one value |
| `list [SECTION]` | List keys without values |
| `dump [SECTION] [--json]` | Print all values, **including decrypted secrets** |
| `delete SECTION.KEY` | Delete a key and its secret |
| `version` | Print the version |

To change a secret, type the new value over `"<encrypted>"`. Removing the line by hand
does not delete the secret; use `delete`.

Keys in `[common]` apply to every section that does not define them itself, so
`get dev.grafana_url` works in the example above.

## Which config file is used

`--config FILE`, then `./minivault.toml`, then `~/.minivault.toml`. Relative paths in
`[config]` start from the config file's directory. Give each config file its own
`vault_file`: secrets are stored by name, so files sharing a vault overwrite each other.
`init --local` does this for you.

## What counts as a secret

- Keys with names such as `pass`, `password`, `token`, `pat`, `secret`, `credentials` or
  `api_key`, except names ending in words like `url`, `file` or `user` (`token_url`).
- Values that look like known tokens (GitHub, GitLab, AWS, Slack, Grafana, JWT, ...),
  private keys, or URLs containing a password.
- Any key that was encrypted before.

Comments and the `[config]` section are not checked. Anything else stays in clear text, so
check the file after adding a secret with an unusual name.

## Security

- The key file is protected only by its file permissions. Anyone who can read it can
  decrypt the vault. Back it up: without it, the secrets are lost.
- A secret is in clear text on disk from when you save the file until the next minivault
  command. Editor backups and git history may keep it longer.
- Files are standard age files with a post-quantum key, so `rage -d -i ~/.minivault_key
  ~/.minivault_store` (0.13 or later) also works.

## Development

Requires Rust and [go-task](https://taskfile.dev).

```sh
task build
task run -- list dev
task test
task release   # commits, tags and pushes the version in Cargo.toml
```

To release, raise `version` in `Cargo.toml` and run `task release`.

Pushing a tag makes GitHub Actions publish binaries for Linux (amd64, arm64),
macOS (arm64) and Windows (amd64).
