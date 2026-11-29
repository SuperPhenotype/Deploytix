//! Updating the Deploytix gamescope on an immutable system.
//!
//! The one implementation behind `deploytix gamescope` and the updater's
//! *Update gamescope* action. It runs in three steps:
//!
//! 1. **Build**, as the desktop user (makepkg refuses root, and the merge is
//!    pushed with that user's git credentials): `deploytix-update-gamescope
//!    --build-only` merges Valve's new commits into the fork's branch, builds
//!    the package with the canonical PKGBUILD and tests it. Its output streams
//!    to the attached console. It exits [`EXIT_UP_TO_DATE`] when the installed
//!    build is already the latest and [`EXIT_CONFLICT`] when the merge needs a
//!    person; otherwise it names the package on a [`PACKAGE_MARKER`] line.
//! 2. **Install**, as root: the package goes through the active backend's
//!    `update`, a new snapshot set or slot like any other update, with the
//!    gamescope guard's go-ahead flag raised for exactly that transaction
//!    (see [`GuardFlag`]).
//! 3. **Publish**, as the desktop user: `--publish` pushes the merge to the
//!    fork, so the fork's branch holds what is installed. A failed push is
//!    reported and retried on the next run; it never fails the update.
//!
//! The script stays the single implementation of fetching, merging, building,
//! testing and pushing (it is also what a mutable system runs on its own);
//! this module adds the user switch and the transactional install.

use crate::aur::capability::{self, BuildUser};
use crate::immutable::backend;
use crate::immutable::update::UpdateOptions;
use crate::utils::command::CommandRunner;
use crate::utils::console::failure_summary;
use crate::utils::error::{DeploytixError, Result};
use std::process::Command;
use tracing::{info, warn};

/// The build script, shipped in `deploytix-git`.
pub const BUILDER: &str = "/usr/bin/deploytix-update-gamescope";

/// The go-ahead the `deploytix-gamescope-guard` pacman hook looks for.
///
/// Under `/var` because the hook runs inside the update chroot, which shares
/// the host's `/var` but gets an empty `/run` from `artix-chroot`. It holds
/// the boot id and the PID of the process that raised it; the hook honours it
/// only while that process is running in the same boot, so one a crash leaves
/// behind is inert.
pub const GUARD_FLAG: &str = "/var/lib/deploytix/gamescope-update-in-progress";

/// Prefix of the line the build step names its package on.
pub const PACKAGE_MARKER: &str = "deploytix-gamescope-package: ";

/// Build-step exit status: already built from the latest commit.
pub const EXIT_UP_TO_DATE: i32 = 10;

/// Build-step exit status: Valve's changes conflict with the fork's patches.
pub const EXIT_CONFLICT: i32 = 3;

/// How to run the update.
#[derive(Default)]
pub struct GamescopeOptions {
    /// The transaction's own options (sets to keep, reboot afterwards).
    pub update: UpdateOptions,
    /// Rebuild and reinstall even when the installed build is the latest.
    pub force: bool,
}

/// How a run ended, when it did not fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing to do: the installed gamescope is built from the latest commit.
    UpToDate,
    /// A dry run: the build step was only shown, so nothing is known.
    DryRun,
    /// The package was installed into a new set, active after a reboot.
    Staged { package: String },
}

impl Outcome {
    /// One line for the user.
    pub fn summary(&self) -> String {
        match self {
            Self::UpToDate => "gamescope is already built from the latest commit.".to_string(),
            Self::DryRun => "Dry run: nothing was built or installed.".to_string(),
            Self::Staged { package } => {
                format!("{} staged. Reboot to activate it.", package_name(package))
            }
        }
    }
}

/// Merge, build, test, install and publish gamescope. See the module docs.
pub fn run(cmd: &CommandRunner, user: &BuildUser, opts: &GamescopeOptions) -> Result<Outcome> {
    let mut args = vec!["--build-only"];
    if opts.force {
        args.push("--force");
    }
    info!("[gamescope] Building as {}", user.name);
    let Some(build) = cmd.run_streaming(as_user(user, &args)?, &label(user, &args))? else {
        return Ok(Outcome::DryRun);
    };
    if build.cancelled {
        return Err(DeploytixError::UserCancelled);
    }
    let package = match build.status.code() {
        Some(0) => package_from(&build.transcript).ok_or_else(|| {
            DeploytixError::ConfigError(format!(
                "{BUILDER} finished without naming the package it built."
            ))
        })?,
        Some(EXIT_UP_TO_DATE) => return Ok(Outcome::UpToDate),
        Some(EXIT_CONFLICT) => {
            return Err(DeploytixError::ConfigError(
                "Valve's gamescope changes conflict with the fork's patches, so they need \
                 to be merged by hand. Nothing was built or installed; the conflicting \
                 files are listed in the output above."
                    .to_string(),
            ))
        }
        _ => {
            return Err(DeploytixError::CommandFailed {
                command: label(user, &args),
                stderr: failure_summary(&build.transcript),
            })
        }
    };

    {
        let _flag = GuardFlag::raise()?;
        backend::active().update(cmd, std::slice::from_ref(&package), &opts.update)?;
    }

    let publish = cmd.run_streaming(as_user(user, &["--publish"])?, &label(user, &["--publish"]));
    match publish {
        Ok(Some(run)) if !run.status.success() => {
            warn!("[gamescope] Pushing the merge to the fork failed; it is retried next run")
        }
        Err(e) => warn!("[gamescope] Pushing the merge to the fork failed: {e}"),
        _ => {}
    }
    Ok(Outcome::Staged { package })
}

/// The build script run as `user`, with the session it needs: its own home
/// and cache, its runtime directory (gamescope's test creates a Wayland
/// socket there) and its session bus (git's credential helper reaches the
/// keyring over it; see [`session_bus_of`]).
fn as_user(user: &BuildUser, args: &[&str]) -> Result<Command> {
    let home = capability::home_of(user).ok_or_else(|| {
        DeploytixError::ConfigError(format!("No home directory found for {}.", user.name))
    })?;
    let runtime = format!("/run/user/{}", user.uid);
    let bus = session_bus_of(user.uid, std::path::Path::new("/proc"))
        .unwrap_or_else(|| format!("unix:path={runtime}/bus"));
    let mut c = Command::new("runuser");
    c.env_clear()
        .args(["-u", &user.name, "--", "env"])
        .arg(format!("HOME={home}"))
        .arg(format!("USER={}", user.name))
        .arg(format!("LOGNAME={}", user.name))
        .arg("PATH=/usr/local/bin:/usr/bin:/bin")
        .arg(format!("XDG_RUNTIME_DIR={runtime}"))
        .arg(format!("DBUS_SESSION_BUS_ADDRESS={bus}"))
        .arg(BUILDER)
        .args(args);
    Ok(c)
}

/// The session bus `uid`'s desktop session uses, read from its processes.
///
/// A session started without a per-user bus (no `/run/user/<uid>/bus`) gets
/// one at an address only its processes know, typically a socket under
/// `/tmp`. The address most of the user's processes carry is the session's;
/// `None` when none carries one.
fn session_bus_of(uid: u32, proc: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mut seen: std::collections::BTreeMap<String, usize> = Default::default();
    for entry in std::fs::read_dir(proc).ok()?.flatten() {
        let is_pid = entry
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit());
        if !is_pid || entry.metadata().map(|m| m.uid()).ok() != Some(uid) {
            continue;
        }
        let Ok(environ) = std::fs::read(entry.path().join("environ")) else {
            continue;
        };
        if let Some(addr) = environ
            .split(|b| *b == 0)
            .filter_map(|v| v.strip_prefix(b"DBUS_SESSION_BUS_ADDRESS="))
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .find(|v| !v.is_empty())
        {
            *seen.entry(addr).or_default() += 1;
        }
    }
    seen.into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(addr, _)| addr)
}

fn label(user: &BuildUser, args: &[&str]) -> String {
    format!("runuser -u {} -- {BUILDER} {}", user.name, args.join(" "))
}

/// The package the build step named, from its output.
fn package_from(transcript: &str) -> Option<String> {
    transcript
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(PACKAGE_MARKER))
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
}

/// `gamescope-git r2919.a18b7d5` from a package file path.
fn package_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file.split(".pkg.tar").next().unwrap_or(file);
    // name-pkgver-pkgrel-arch
    let mut parts: Vec<&str> = stem.rsplitn(4, '-').collect();
    parts.reverse();
    match parts.as_slice() {
        [name, ver, _rel, _arch] => format!("{name} {ver}"),
        _ => stem.to_string(),
    }
}

/// The guard's go-ahead, raised for one transaction and removed on drop.
struct GuardFlag;

impl GuardFlag {
    fn raise() -> Result<Self> {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        if let Some(dir) = std::path::Path::new(GUARD_FLAG).parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(
            GUARD_FLAG,
            format!("{} {}\n", boot.trim(), std::process::id()),
        )?;
        Ok(Self)
    }
}

impl Drop for GuardFlag {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(GUARD_FLAG);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_package_is_read_from_the_marker_line() {
        let t = "==> Finished making\n  -> Test passed.\n\
                 deploytix-gamescope-package: /home/u/.cache/deploytix/gamescope-update/gamescope-git-r2919.a18b7d5-1-x86_64.pkg.tar.zst\n\
                 ==> Finished.\n";
        assert_eq!(
            package_from(t).as_deref(),
            Some("/home/u/.cache/deploytix/gamescope-update/gamescope-git-r2919.a18b7d5-1-x86_64.pkg.tar.zst")
        );
        assert_eq!(package_from("no marker here"), None);
    }

    #[test]
    fn a_package_is_named_by_name_and_version() {
        assert_eq!(
            package_name("/x/gamescope-git-r2919.a18b7d5-1-x86_64.pkg.tar.zst"),
            "gamescope-git r2919.a18b7d5"
        );
    }

    /// The guard script and this module must agree on the flag's path.
    #[test]
    fn the_guard_reads_the_flag_this_module_raises() {
        let guard = include_str!("../resources/gamescope_update/gamescope-guard.sh");
        assert!(guard.contains(&format!("flag={GUARD_FLAG}")));
        let script = include_str!("../resources/gamescope_update/deploytix-update-gamescope.sh");
        assert!(script.contains(&format!("GUARD_FLAG=\"{GUARD_FLAG}\"")));
        assert!(script.contains(PACKAGE_MARKER.trim_end()));
    }

    /// The build runs as the user, never as root, and with that user's session.
    #[test]
    fn the_build_runs_as_the_desktop_user() {
        let user = BuildUser {
            name: "superphenotype".into(),
            uid: 1000,
            source: capability::BuildUserSource::Pkexec,
        };
        let c = match as_user(&user, &["--build-only"]) {
            Ok(c) => c,
            // No such uid on the machine running the tests.
            Err(_) => return,
        };
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into()).collect();
        assert_eq!(c.get_program(), "runuser");
        assert_eq!(&args[..3], ["-u", "superphenotype", "--"]);
        assert!(args.contains(&"XDG_RUNTIME_DIR=/run/user/1000".to_string()));
        assert!(args
            .iter()
            .any(|a| a.starts_with("DBUS_SESSION_BUS_ADDRESS=")));
        assert_eq!(
            args[args.len() - 2..],
            [BUILDER.to_string(), "--build-only".to_string()]
        );
    }

    /// The bus most of the user's processes carry wins; other users' and
    /// processes without one are ignored.
    #[test]
    fn the_session_bus_is_read_from_the_users_processes() {
        let dir = std::env::temp_dir().join(format!("gs-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |pid: &str, environ: &[u8]| {
            std::fs::create_dir_all(dir.join(pid)).unwrap();
            std::fs::write(dir.join(pid).join("environ"), environ).unwrap();
        };
        write(
            "10",
            b"HOME=/h\0DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-a\0",
        );
        write("11", b"DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-a\0");
        write("12", b"DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-b\0");
        write("13", b"PATH=/usr/bin\0");
        write("self", b"DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/dbus-c\0");
        let uid = nix::unistd::getuid().as_raw();
        assert_eq!(
            session_bus_of(uid, &dir).as_deref(),
            Some("unix:path=/tmp/dbus-a")
        );
        assert_eq!(session_bus_of(uid.wrapping_add(4242), &dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
