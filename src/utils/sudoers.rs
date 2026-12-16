//! sudoers drop-ins: the wheel rule, the session switcher's one command, and
//! the temporary `pacman` grant an AUR build needs.
//!
//! Every file goes under `/etc/sudoers.d`, is created 0440 and is checked
//! with `visudo -cf` before it is left in place: one malformed drop-in breaks
//! sudo for everyone, so a file that fails the check is removed again.

use crate::utils::command::CommandRunner;
use crate::utils::error::{DeploytixError, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tracing::{info, warn};

/// Grants the wheel group sudo.
pub const WHEEL_DROPIN: &str = "/etc/sudoers.d/10-deploytix-wheel";
/// Lets the desktop user restart greetd to switch sessions.
pub const SESSION_SWITCH_DROPIN: &str = "/etc/sudoers.d/20-deploytix-session-switch";
/// Present only while deploytix runs an AUR build.
pub const BUILD_DROPIN: &str = "/etc/sudoers.d/99-deploytix-build";

/// The wheel rule: sudo asks for the user's password unless `nopasswd`.
pub fn wheel_rule(nopasswd: bool) -> &'static str {
    if nopasswd {
        "%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n"
    } else {
        "%wheel ALL=(ALL:ALL) ALL\n"
    }
}

/// The session switcher runs exactly `sudo setsid /usr/bin/deploytix-restart-greetd`
/// with no terminal to type a password on (it is started from inside the
/// gamescope or desktop session it is about to end). Only that command line
/// is allowed; the helper takes no arguments and is root-owned.
pub fn session_switch_rule(user: &str) -> String {
    format!("{user} ALL=(root) NOPASSWD: /usr/bin/setsid /usr/bin/deploytix-restart-greetd\n")
}

/// yay and paru build as the user and call `sudo pacman` to install what
/// they built, with nobody there to type a password. This lets them, for
/// the length of deploytix's own build only.
pub fn build_rule(user: &str) -> String {
    format!("{user} ALL=(root) NOPASSWD: /usr/bin/pacman\n")
}

/// Whether a sudoers file pulls in `/etc/sudoers.d` (`@includedir`, or the
/// older `#includedir` spelling, which is a directive, not a comment).
pub fn includes_sudoers_d(sudoers: &str) -> bool {
    sudoers.lines().any(|l| {
        let l = l.trim_start();
        l.starts_with("@includedir /etc/sudoers.d") || l.starts_with("#includedir /etc/sudoers.d")
    })
}

/// Write `content` to `dropin` (an absolute path in the system at `root`,
/// `/` for this machine), 0440, and check it with `visudo -cf`.
///
/// `/etc/sudoers` itself is never edited; one that does not include
/// `/etc/sudoers.d` is an error rather than a silent no-op.
pub fn write_dropin(cmd: &CommandRunner, root: &str, dropin: &str, content: &str) -> Result<()> {
    if cmd.is_dry_run() {
        println!("  [dry-run] Would write {} ({})", dropin, content.trim());
        return Ok(());
    }
    let host_path = |p: &str| format!("{}{}", root.trim_end_matches('/'), p);

    let sudoers_path = host_path("/etc/sudoers");
    let sudoers = fs::read_to_string(&sudoers_path).map_err(|e| {
        DeploytixError::ConfigError(format!(
            "cannot read {sudoers_path} to check that it includes /etc/sudoers.d: {e}"
        ))
    })?;
    if !includes_sudoers_d(&sudoers) {
        return Err(DeploytixError::ConfigError(format!(
            "{sudoers_path} does not include /etc/sudoers.d; not editing it in place. \
             Add `@includedir /etc/sudoers.d`."
        )));
    }

    fs::create_dir_all(host_path("/etc/sudoers.d"))?;
    let path = host_path(dropin);
    crate::utils::secret::write_private(&path, content)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o440))?;

    let check = format!("visudo -cf {}", dropin);
    let checked = if root == "/" {
        cmd.run("visudo", &["-cf", dropin]).map(|_| ())
    } else {
        cmd.run_in_chroot(root, &check).map(|_| ())
    };
    if let Err(e) = checked {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(())
}

/// The temporary `pacman` grant for `user` in the system at `root`, removed
/// when this is dropped, whether the build succeeded or not.
pub struct BuildGrant {
    path: Option<String>,
}

impl BuildGrant {
    pub fn new(cmd: &CommandRunner, root: &str, user: &str) -> Result<Self> {
        if cmd.is_dry_run() {
            return Ok(Self { path: None });
        }
        write_dropin(cmd, root, BUILD_DROPIN, &build_rule(user))?;
        info!("Allowed {} to run pacman through sudo for this build", user);
        Ok(Self {
            path: Some(format!("{}{}", root.trim_end_matches('/'), BUILD_DROPIN)),
        })
    }
}

impl Drop for BuildGrant {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            if let Err(e) = fs::remove_file(&path) {
                warn!("Could not remove the temporary sudo grant {}: {}", path, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudoers_includedir_detection() {
        assert!(includes_sudoers_d(
            "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n"
        ));
        assert!(includes_sudoers_d("#includedir /etc/sudoers.d\n"));
        assert!(!includes_sudoers_d("## @includedir /etc/sudoers.d\n"));
        assert!(!includes_sudoers_d(""));
    }

    #[test]
    fn wheel_asks_for_a_password_unless_told_not_to() {
        assert_eq!(wheel_rule(false), "%wheel ALL=(ALL:ALL) ALL\n");
        assert!(wheel_rule(true).contains("NOPASSWD: ALL"));
    }

    #[test]
    fn narrow_rules_name_one_command() {
        assert_eq!(
            session_switch_rule("deck"),
            "deck ALL=(root) NOPASSWD: /usr/bin/setsid /usr/bin/deploytix-restart-greetd\n"
        );
        assert_eq!(
            build_rule("deck"),
            "deck ALL=(root) NOPASSWD: /usr/bin/pacman\n"
        );
    }
}
