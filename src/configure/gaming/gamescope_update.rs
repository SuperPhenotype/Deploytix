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
//!   layer off-screen as a test, installs it, and pushes the merge to the fork.
//! - The canonical PKGBUILD at `/usr/share/deploytix/gamescope/PKGBUILD`
//!   (kept in sync with `vendor/gamescope/pkg/PKGBUILD`; only the source URL
//!   differs — the public https remote, or the updater's merged source cache
//!   through `DEPLOYTIX_GAMESCOPE_SOURCE`, instead of a local `git+file://`).
//! - A desktop entry so the update can be launched from the application menu
//!   (hidden where gamescope is not installed).
//! - A pacman `PreTransaction` hook that aborts any gamescope
//!   install/upgrade not initiated by the update utility.
//!
//! This module adds the one piece that is per-system configuration rather than
//! a file: `IgnorePkg = gamescope-git` in the target's `pacman.conf`, so
//! `pacman -Syu` / `yay -Syu` never try to replace the package on their own.
//!
//! ## Immutable deployments
//! The update utility detects the read-only root at runtime (either backend's
//! marker — `/.deploytix-pair` or `/boot/deploytix-slots.conf` — or a
//! read-only `/usr`) and adapts, so a system migrated to immutable after
//! install still works:
//! - it installs the rebuilt package with `deploytix update <pkgfile>`, which
//!   stages it into a new snapshot set / inactive slot for the next reboot,
//!   rather than `pacman -U` against the read-only live root;
//! - it never tries to sync build dependencies (`pacman -S`, `makepkg
//!   --syncdeps`), which cannot write to `/usr`. Missing ones are reported up
//!   front with the `deploytix update` command that adds them.
//!
//! The guard hook still applies inside the update chroot. `artix-chroot`
//! gives the chroot an empty `/run`, so the utility's go-ahead flag lives in
//! the shared `/var` (`/var/lib/deploytix/gamescope-update-in-progress`) and
//! holds the boot id and the utility's PID; the guard honours it only while
//! that process is running in the same boot.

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
    "/usr/share/applications/deploytix-update-gamescope.desktop",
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
