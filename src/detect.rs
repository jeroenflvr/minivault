//! Decides which config values are secrets.

/// Words that mark a key as secret wherever they appear in it.
const SECRET_WORDS: &[&str] = &[
    "pass",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "pat",
    "credential",
    "credentials",
    "creds",
    "apikey",
];

/// Endings that mark run-together words such as `dbpassword` as secret.
const SECRET_ENDINGS: &[&str] = &["password", "passwd", "secret", "token", "apikey"];

/// Words that make a following `key` secret (`api_key`, `privateKey`, ...).
const SECRET_KEY_QUALIFIERS: &[&str] = &[
    "api",
    "access",
    "private",
    "secret",
    "encryption",
    "signing",
    "auth",
    "account",
];

/// A key ending in one of these describes a secret rather than holding one.
const DESCRIPTIVE_SUFFIXES: &[&str] = &[
    "url", "uri", "file", "path", "name", "user", "username", "ttl", "expiry", "timeout",
];

const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "xoxr-",
    "xapp-",
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "AIza",
    "ya29.",
    "npm_",
    "pypi-",
    "dop_v1_",
    "hf_",
    "hvs.",
    "glsa_",
    "glc_",
    "AGE-SECRET-KEY-",
];

pub fn is_secret_name(name: &str) -> bool {
    let words = words(name);
    if words
        .last()
        .is_some_and(|w| DESCRIPTIVE_SUFFIXES.contains(&w.as_str()))
    {
        return false;
    }
    words.iter().any(|w| {
        SECRET_WORDS.contains(&w.as_str()) || SECRET_ENDINGS.iter().any(|s| w.ends_with(s))
    }) || words
        .windows(2)
        .any(|w| w[1] == "key" && SECRET_KEY_QUALIFIERS.contains(&w[0].as_str()))
}

pub fn is_secret_value(value: &str) -> bool {
    (value.contains("-----BEGIN ") && value.contains("PRIVATE KEY"))
        || has_url_password(value)
        || value
            .split(|c: char| c.is_whitespace() || "\"'`,;=&?".contains(c))
            .any(is_token)
}

/// Splits on separators and camelCase boundaries, lowercases, and drops trailing digits.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut boundary = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            words.push(String::new());
            boundary = false;
            continue;
        }
        if c.is_uppercase() && boundary {
            words.push(String::new());
        }
        boundary = !c.is_uppercase();
        if let Some(word) = words.last_mut() {
            word.extend(c.to_lowercase());
        }
    }
    words
        .iter()
        .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

fn is_token(word: &str) -> bool {
    let aws = (word.starts_with("AKIA") || word.starts_with("ASIA"))
        && word.len() == 20
        && word
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    let jwt = word.starts_with("eyJ") && word.len() >= 30 && word.matches('.').count() == 2;
    let prefixed = word.len() >= 20 && TOKEN_PREFIXES.iter().any(|p| word.starts_with(p));
    aws || jwt || prefixed
}

/// Matches `scheme://user:password@host`.
fn has_url_password(value: &str) -> bool {
    value.split("://").skip(1).any(|rest| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names() {
        for name in [
            "grafana_pass",
            "DB_PASSWORD",
            "dbpassword",
            "githubToken",
            "gitlab-pat",
            "api_key",
            "apiKey",
            "APIKEY",
            "aws_secret_access_key",
            "password2",
        ] {
            assert!(is_secret_name(name), "{name}");
        }
        for name in [
            "grafana_user",
            "url",
            "path",
            "patch",
            "compass",
            "monkey",
            "key",
            "token_url",
            "password_file",
        ] {
            assert!(!is_secret_name(name), "{name}");
        }
    }

    #[test]
    fn secret_values() {
        for value in [
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "Bearer glsa_abcdefghijklmnopqrstuvwxyz",
            "AKIAIOSFODNN7EXAMPLE",
            "postgres://app:hunter2@db:5432/app",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
        ] {
            assert!(is_secret_value(value), "{value}");
        }
        for value in [
            "admin",
            "http://192.168.0.219:3000/",
            "https://user@host/a:b@c",
            "sk-short",
        ] {
            assert!(!is_secret_value(value), "{value}");
        }
    }
}
