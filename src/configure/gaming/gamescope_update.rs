//! Gamescope update utility
//!
//! `gamescope-git` on deployed systems is the Deploytix fork (Bazzite's
//! handheld patches on Valve's gamescope) built with a specific set of meson
//! options (installed during basestrap from the custom \[deploytix\]
//! repository).  Updating it through the AUR replaces it with the upstream
//! Valve build, compiled with different options, which breaks the Steam
//! gamescope session.
//!
//! The update path ships in the `deploytix-git` package (`pkg/PKGBUILD`), so a
//! `deploytix update` also updates it — see [`PACKAGED_PATHS`]:
//! - `deploytix-update-gamescope` — merges Valve's new commits into the fork's
//!   branch (stopping, with nothing changed, when git cannot merge them on its
//!   own), builds it with the canonical PKGBUILD (and thus the exact same
//!   meson options) every time, runs the built gamescope with its own Vulkan
//!   layer off-screen as a test, and pushes the merge to the fork. On a
//!   mutable system it also installs the package; on an immutable one it hands
//!   over to `deploytix gamescope`.
//! - The canonical PKGBUILD at `/usr/share/deploytix/gamescope/PKGBUILD`
//!   (kept in sync with `vendor/gamescope/pkg/PKGBUILD`; only the source URL
//!   differs — the public https remote, or the updater's merged source cache
//!   through `DEPLOYTIX_GAMESCOPE_SOURCE`, instead of a local `git+file://`).
//! - A pacman `PreTransaction` hook that aborts any gamescope
//!   install/upgrade deploytix did not start.
//!
//! This module adds the one piece that is per-system configuration rather than
//! a file: `IgnorePkg = gamescope-git` in the target's `pacman.conf`, so
//! `pacman -Syu` / `yay -Syu` never try to replace the package on their own.
//!
//! ## Immutable deployments
//! The update is [`crate::immutable::gamescope`], behind `deploytix gamescope`
//! and *Update gamescope* in the Deploytix Update app: it runs the script as
//! the desktop user to build (`--build-only`) and push (`--publish`), and
//! installs the package in between as a transactional update. Build
//! dependencies are never synced there (`/usr` is read-only); missing ones are
//! reported up front with the `deploytix update` command that adds them.
//!
//! The guard hook applies inside the update chroot. `artix-chroot` gives the
//! chroot an empty `/run`, so the go-ahead flag lives in the shared `/var`
//! ([`crate::immutable::gamescope::GUARD_FLAG`]) and holds the boot id and the
//! raising process's PID; the guard honours it only while a deploytix process
//! with that PID is running in the same boot.

use crate::config::DeploymentConfig;
use crate::utils::command::CommandRunner;
use crate::utils::error::Result;
use tracing::info;

/// The updater's files, as `deploytix-git` installs them.
///
/// Installs made before the package shipped them wrote these paths directly,
/// so no package owns them there and the first `deploytix-git` that does would
/// stop at pacman's "exists in filesystem" check. `deploytix update` therefore
/// lets pacman overwrite exactly these paths (see `immutable::update::pacman_cmds`).
pub const PACKAGED_PATHS: &[&str] = &[
    "/usr/bin/deploytix-update-gamescope",
    "/usr/share/deploytix/gamescope/PKGBUILD",
    "/usr/share/deploytix/gamescope/gamescope-guard.sh",
    "/usr/share/libalpm/hooks/deploytix-gamescope-guard.hook",
];

/// Keep pacman from replacing the Deploytix gamescope on a system upgrade.
///
/// Only meaningful on gaming deployments — `gamescope-git` is installed
/// during basestrap when `install_gaming` is enabled.
pub fn setup_gamescope_update(
    cmd: &CommandRunner,
    config: &DeploymentConfig,
    install_root: &str,
) -> Result<()> {
    if !config.packages.install_gaming {
        return Ok(());
    }

    if cmd.is_dry_run() {
        println!("  [dry-run] Would add 'IgnorePkg = gamescope-git' to /etc/pacman.conf");
        return Ok(());
    }

    // Keep pacman/yay from ever replacing the custom build on -Syu.  The
    // PreTransaction hook already blocks explicit installs; IgnorePkg makes
    // routine system upgrades skip the package silently instead of failing.
    cmd.run_in_chroot(
        install_root,
        "grep -q '^IgnorePkg *= *gamescope-git' /etc/pacman.conf || \
         sed -i '/^\\[options\\]/a IgnorePkg = gamescope-git' /etc/pacman.conf",
    )?;
    info!("  Added IgnorePkg = gamescope-git to pacman.conf");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every path the overwrite list names is one `pkg/PKGBUILD` installs, so
    /// the list cannot let pacman overwrite anything the package doesn't own.
    #[test]
    fn packaged_paths_are_the_ones_the_package_installs() {
        let pkgbuild = include_str!("../../../pkg/PKGBUILD");
        for path in PACKAGED_PATHS {
            assert!(
                pkgbuild.contains(&format!("\"$pkgdir{path}\"")),
                "{path} is not installed by pkg/PKGBUILD"
            );
        }
    }
}
