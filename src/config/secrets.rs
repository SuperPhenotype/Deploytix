//! Filling in the secrets a config leaves out, so an install runs whether or
//! not anyone is at the keyboard.
//!
//! Each missing secret is looked for in turn, and the first source that has
//! it wins:
//!
//! | secret            | sources, in order                                                        |
//! |-------------------|--------------------------------------------------------------------------|
//! | LUKS passphrase   | config, `DEPLOYTIX_ENCRYPTION_PASSWORD`, prompt, **generated**           |
//! | user password     | config, `DEPLOYTIX_USER_PASSWORD`, prompt, **generated**                 |
//! | root password     | config, `DEPLOYTIX_ROOT_PASSWORD`, prompt, **generated** (not with `lock_root`) |
//! | Wi-Fi passphrase  | config, `DEPLOYTIX_WIFI_PASSWORD`, this host's saved networks, prompt    |
//!
//! A prompt is only shown when there is a terminal to show it on. A generated
//! secret exists nowhere else, so it is written back into the config file
//! ([`write_back`]) and shown when the install finishes.

use super::DeploymentConfig;
use crate::utils::error::{DeploytixError, Result};
use crate::utils::prompt::prompt_password;
use std::io::Read;
use std::path::Path;
use tracing::{info, warn};

pub const ENV_ENCRYPTION_PASSWORD: &str = "DEPLOYTIX_ENCRYPTION_PASSWORD";
pub const ENV_USER_PASSWORD: &str = "DEPLOYTIX_USER_PASSWORD";
pub const ENV_ROOT_PASSWORD: &str = "DEPLOYTIX_ROOT_PASSWORD";
pub const ENV_WIFI_PASSWORD: &str = "DEPLOYTIX_WIFI_PASSWORD";
/// Passphrase of the existing home container in a recovery install.
pub const ENV_HOME_PASSWORD: &str = "DEPLOYTIX_HOME_PASSWORD";

/// Where a secret that was missing from the config came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSource {
    Environment,
    Prompt,
    /// A network this machine already knows (iwd, NetworkManager, wpa_supplicant).
    HostNetwork,
    /// Made up by deploytix: it exists nowhere else.
    Generated,
}

/// What [`DeploymentConfig::resolve_missing_secrets`] filled in. `None` means
/// the config already had it (or it is not needed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretSources {
    pub encryption_password: Option<SecretSource>,
    pub user_password: Option<SecretSource>,
    pub root_password: Option<SecretSource>,
    pub wifi_password: Option<SecretSource>,
}

impl SecretSources {
    pub fn any_generated(&self) -> bool {
        self.encryption_password == Some(SecretSource::Generated)
            || self.user_password == Some(SecretSource::Generated)
            || self.root_password == Some(SecretSource::Generated)
    }
}

/// Whether a prompt can be shown. dialoguer draws on, and requires, stderr
/// being a terminal; it reads from the controlling tty, so piped stdin is fine.
fn can_prompt() -> bool {
    use std::io::IsTerminal;
    std::io::stderr().is_terminal()
}

fn from_env(var: &str) -> Option<String> {
    std::env::var(var).ok().filter(|v| !v.is_empty())
}

/// Letters that sit on the same key on QWERTY, QWERTZ and AZERTY. GRUB
/// reads a LUKS passphrase with a US layout whatever the keyboard is, so a
/// generated passphrase avoids a/q/w/z/y/m (they move), digits (shifted on
/// AZERTY) and punctuation, and look-alikes (i, l, o). Groups are separated by
/// spaces, which are the same key everywhere.
const SAFE_LETTERS: &[u8] = b"bcdefghjknprstuvx";

/// A random passphrase of `groups` groups of four [`SAFE_LETTERS`]. Seven
/// groups carry about 114 bits.
pub fn generate_passphrase(groups: usize) -> Result<String> {
    let mut out = String::with_capacity(groups * 5);
    let mut urandom = std::fs::File::open("/dev/urandom")?;
    let n = SAFE_LETTERS.len() as u8;
    // Rejection sampling: bytes past the largest multiple of n are thrown
    // away so every letter is equally likely.
    let limit = u8::MAX - (u8::MAX % n);
    let mut buf = [0u8; 64];
    let mut picked = 0;
    while picked < groups * 4 {
        urandom.read_exact(&mut buf)?;
        for &b in &buf {
            if b >= limit || picked == groups * 4 {
                continue;
            }
            if picked > 0 && picked % 4 == 0 {
                out.push(' ');
            }
            out.push(SAFE_LETTERS[(b % n) as usize] as char);
            picked += 1;
        }
    }
    Ok(out)
}

impl DeploymentConfig {
    /// Fill in every secret the install needs that the config leaves out,
    /// from the sources in the [module docs](self). Never fails for want of
    /// a terminal: what cannot be found is generated (passwords) or left out
    /// with a warning (a Wi-Fi network deploytix has no passphrase for).
    ///
    /// The result is also kept in `self.secret_sources`, which the installer
    /// reads to show generated secrets at the end.
    pub fn resolve_missing_secrets(&mut self) -> Result<SecretSources> {
        let mut sources = SecretSources::default();

        if self.disk.encryption && self.disk.encryption_password.is_none() {
            let (secret, source) =
                resolve_password(ENV_ENCRYPTION_PASSWORD, "Encryption password", 7)?;
            self.disk.encryption_password = Some(secret);
            sources.encryption_password = Some(source);
        }

        if self.user.password.is_empty() {
            let (secret, source) = resolve_password(
                ENV_USER_PASSWORD,
                &format!("Password for user {}", self.user.name),
                4,
            )?;
            self.user.password = secret;
            sources.user_password = Some(source);
        }

        if !self.user.lock_root && self.user.root_password.as_deref().unwrap_or("").is_empty() {
            let (secret, source) = resolve_password(ENV_ROOT_PASSWORD, "Root password", 4)?;
            self.user.root_password = Some(secret);
            sources.root_password = Some(source);
        }

        if let Some(ssid) = self.network.wifi_ssid.clone() {
            if self.network.wifi_password.is_none() {
                sources.wifi_password = self.resolve_wifi_password(&ssid)?;
            }
        }

        self.secrets_redacted = false;
        self.secret_sources = sources.clone();
        Ok(sources)
    }

    /// An SSID without a passphrase normally means an open network. But if
    /// this machine has a passphrase saved for it, it is not open, and that
    /// passphrase is the one that works. A config from a build that redacted
    /// secrets had one removed, so there the user is asked as well, and if
    /// nothing turns up the network is left unconfigured rather than written
    /// as open (which could never connect).
    fn resolve_wifi_password(&mut self, ssid: &str) -> Result<Option<SecretSource>> {
        if let Some(psk) = from_env(ENV_WIFI_PASSWORD) {
            self.network.wifi_password = Some(psk);
            return Ok(Some(SecretSource::Environment));
        }
        if let Some(psk) = host_wifi::lookup(ssid) {
            info!(
                "Using the passphrase this machine has saved for Wi-Fi '{}'",
                ssid
            );
            self.network.wifi_password = Some(psk);
            return Ok(Some(SecretSource::HostNetwork));
        }
        if !self.secrets_redacted {
            return Ok(None); // an open network
        }
        if can_prompt() {
            let psk = dialoguer::Password::with_theme(&dialoguer::theme::ColorfulTheme::default())
                .with_prompt(format!(
                    "Wi-Fi passphrase for '{}' (leave empty for an open network)",
                    ssid
                ))
                .allow_empty_password(true)
                .interact()
                .map_err(|_| DeploytixError::UserCancelled)?;
            if psk.is_empty() {
                return Ok(None);
            }
            self.network.wifi_password = Some(psk);
            return Ok(Some(SecretSource::Prompt));
        }
        warn!(
            "No passphrase for Wi-Fi '{}' (set {} or save the network on this machine); \
             installing without a Wi-Fi profile. Connect after first boot with `iwctl`.",
            ssid, ENV_WIFI_PASSWORD
        );
        self.network.wifi_ssid = None;
        Ok(None)
    }
}

fn resolve_password(env: &str, prompt: &str, groups: usize) -> Result<(String, SecretSource)> {
    if let Some(v) = from_env(env) {
        return Ok((v, SecretSource::Environment));
    }
    if can_prompt() {
        return Ok((prompt_password(prompt, true)?, SecretSource::Prompt));
    }
    Ok((generate_passphrase(groups)?, SecretSource::Generated))
}

/// Store generated secrets in the config file they were missing from, so the
/// next install from it uses the same ones and the only copy is not the
/// terminal scrollback. Edits only those keys; comments and layout stay.
/// The file is rewritten owner-only.
pub fn write_back(path: &Path, config: &DeploymentConfig) -> Result<()> {
    let sources = &config.secret_sources;
    let text = std::fs::read_to_string(path)?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| DeploytixError::ConfigError(format!("{}: {}", path.display(), e)))?;
    let mut set = |table: &str, key: &str, value: &str| {
        if !doc.contains_table(table) {
            doc[table] = toml_edit::table();
        }
        doc[table][key] = toml_edit::value(value);
    };
    if sources.encryption_password == Some(SecretSource::Generated) {
        if let Some(pw) = &config.disk.encryption_password {
            set("disk", "encryption_password", pw);
        }
    }
    if sources.user_password == Some(SecretSource::Generated) {
        set("user", "password", &config.user.password);
    }
    if sources.root_password == Some(SecretSource::Generated) {
        if let Some(pw) = &config.user.root_password {
            set("user", "root_password", pw);
        }
    }
    // Set rather than removed: removing a key also drops the comment lines
    // above it, which belong to the user.
    if doc.contains_key("secrets_redacted") {
        doc["secrets_redacted"] = toml_edit::value(false);
    }
    crate::utils::secret::write_private(path, doc.to_string())?;
    Ok(())
}

/// The lines to show at the end of an install for the secrets deploytix made
/// up, or nothing when it made none up.
pub fn generated_summary(config: &DeploymentConfig) -> Vec<String> {
    let s = &config.secret_sources;
    let mut lines = Vec::new();
    if s.encryption_password == Some(SecretSource::Generated) {
        if let Some(pw) = &config.disk.encryption_password {
            lines.push(format!("  Disk encryption passphrase:  {}", pw));
        }
    }
    if s.user_password == Some(SecretSource::Generated) {
        lines.push(format!(
            "  Password for {}:  {}",
            config.user.name, config.user.password
        ));
    }
    if s.root_password == Some(SecretSource::Generated) {
        if let Some(pw) = &config.user.root_password {
            lines.push(format!("  Password for root:  {}", pw));
        }
    }
    lines
}

/// Reading the Wi-Fi passphrase this machine has saved for an SSID.
pub mod host_wifi {
    use std::path::Path;

    /// The saved passphrase (or 64-hex pre-shared key) for `ssid`, from iwd,
    /// NetworkManager or wpa_supplicant, whichever has it first.
    pub fn lookup(ssid: &str) -> Option<String> {
        lookup_in(Path::new("/"), ssid)
    }

    pub(crate) fn lookup_in(root: &Path, ssid: &str) -> Option<String> {
        iwd(root, ssid)
            .or_else(|| network_manager(root, ssid))
            .or_else(|| wpa_supplicant(root, ssid))
    }

    /// iwd's file stem for an SSID: the SSID itself when it is only
    /// alphanumerics, '-', '_' and ' ', otherwise `=` and the hex bytes.
    pub fn iwd_file_stem(ssid: &str) -> String {
        let simple = ssid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '));
        if simple {
            ssid.to_string()
        } else {
            let hex: String = ssid.bytes().map(|b| format!("{:02x}", b)).collect();
            format!("={}", hex)
        }
    }

    fn iwd(root: &Path, ssid: &str) -> Option<String> {
        let path = root
            .join("var/lib/iwd")
            .join(format!("{}.psk", iwd_file_stem(ssid)));
        let text = std::fs::read_to_string(path).ok()?;
        ini_value(&text, "Passphrase").or_else(|| ini_value(&text, "PreSharedKey"))
    }

    fn network_manager(root: &Path, ssid: &str) -> Option<String> {
        let dir = root.join("etc/NetworkManager/system-connections");
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            if ini_value(&text, "ssid").as_deref() == Some(ssid) {
                if let Some(psk) = ini_value(&text, "psk") {
                    return Some(psk);
                }
            }
        }
        None
    }

    fn wpa_supplicant(root: &Path, ssid: &str) -> Option<String> {
        let dir = root.join("etc/wpa_supplicant");
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            for block in text.split("network=").skip(1) {
                let block = block.split('}').next().unwrap_or("");
                let mut found_ssid = None;
                let mut psk = None;
                for line in block.lines().map(str::trim) {
                    if let Some(v) = line.strip_prefix("ssid=") {
                        found_ssid = Some(v.trim_matches('"').to_string());
                    } else if let Some(v) = line.strip_prefix("psk=") {
                        psk = Some(v.trim_matches('"').to_string());
                    }
                }
                if found_ssid.as_deref() == Some(ssid) && psk.is_some() {
                    return psk;
                }
            }
        }
        None
    }

    /// `key=value` from an ini-style file, any section.
    fn ini_value(text: &str, key: &str) -> Option<String> {
        text.lines().find_map(|l| {
            let (k, v) = l.trim().split_once('=')?;
            (k.trim() == key).then(|| v.trim().to_string())
        })
    }
}

/// A 64-character hex string is a WPA pre-shared key (already derived from
/// the passphrase and SSID), not a passphrase, which is 8 to 63 characters.
pub fn is_raw_psk(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_passphrase_shape() {
        let p = generate_passphrase(7).unwrap();
        let groups: Vec<_> = p.split(' ').collect();
        assert_eq!(groups.len(), 7);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert!(p.bytes().all(|b| b == b' ' || SAFE_LETTERS.contains(&b)));
        assert_ne!(p, generate_passphrase(7).unwrap());
    }

    #[test]
    fn write_back_keeps_comments_and_adds_generated() {
        let dir = std::env::temp_dir().join(format!("dtx-wb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.toml");
        std::fs::write(
            &path,
            "# my notes\nsecrets_redacted = true\n[disk]\ndevice = \"/dev/sdz\" # target\n\
             [user]\nname = \"me\"\n",
        )
        .unwrap();
        let mut c = DeploymentConfig::sample();
        c.disk.encryption_password = Some("gen luks".into());
        c.user.password = "typed".into();
        c.secret_sources.encryption_password = Some(SecretSource::Generated);
        c.secret_sources.user_password = Some(SecretSource::Prompt);
        write_back(&path, &c).unwrap();
        let out = std::fs::read_to_string(&path).unwrap();
        assert!(out.contains("# my notes"));
        assert!(out.contains("# target"));
        assert!(out.contains("encryption_password = \"gen luks\""));
        assert!(!out.contains("typed"), "only generated secrets are written");
        assert!(out.contains("secrets_redacted = false"));
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn fake_root() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("dtx-wifi-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn finds_iwd_passphrase_and_hex_stem() {
        let root = fake_root();
        let iwd = root.join("var/lib/iwd");
        std::fs::create_dir_all(&iwd).unwrap();
        std::fs::write(iwd.join("home.psk"), "[Security]\nPassphrase=hunter2222\n").unwrap();
        std::fs::write(
            iwd.join(format!("{}.psk", host_wifi::iwd_file_stem("café"))),
            "[Security]\nPreSharedKey=abcd\n",
        )
        .unwrap();
        assert_eq!(
            host_wifi::lookup_in(&root, "home").as_deref(),
            Some("hunter2222")
        );
        assert_eq!(host_wifi::lookup_in(&root, "café").as_deref(), Some("abcd"));
        assert_eq!(host_wifi::lookup_in(&root, "other"), None);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn finds_network_manager_and_wpa_supplicant() {
        let root = fake_root();
        let nm = root.join("etc/NetworkManager/system-connections");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::write(
            nm.join("x.nmconnection"),
            "[wifi]\nssid=office\n\n[wifi-security]\nkey-mgmt=wpa-psk\npsk=nm-secret\n",
        )
        .unwrap();
        let wpa = root.join("etc/wpa_supplicant");
        std::fs::create_dir_all(&wpa).unwrap();
        std::fs::write(
            wpa.join("wpa_supplicant-wlan0.conf"),
            "ctrl_interface=/run/wpa\nnetwork={\n  ssid=\"cabin\"\n  psk=\"wpa-secret\"\n}\n",
        )
        .unwrap();
        assert_eq!(
            host_wifi::lookup_in(&root, "office").as_deref(),
            Some("nm-secret")
        );
        assert_eq!(
            host_wifi::lookup_in(&root, "cabin").as_deref(),
            Some("wpa-secret")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn raw_psk_detection() {
        assert!(is_raw_psk(&"a1".repeat(32)));
        assert!(!is_raw_psk("hunter2222"));
        assert!(!is_raw_psk(&"g".repeat(64)));
    }
}
