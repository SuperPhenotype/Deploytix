//! Putting `/opt` and friends back when a transaction is discarded.
//!
//! # The problem
//!
//! [`WRITABLE_BIND_PATHS`] (`/opt`, `/srv`, `/root`) live on the shared `@var`,
//! not in the set being built, so what pacman does there takes effect at once
//! and outlives the set. Throwing a set away used to leave them as the failed
//! transaction had made them:
//!
//! - files of the new package versions stayed, owned by no package once the
//!   set's database was gone, and the next update stopped at "conflicting
//!   files: … exists in filesystem";
//! - files of the installed versions that the upgrade had replaced or deleted
//!   stayed replaced or deleted, under the system still running them.
//!
//! # The fix
//!
//! Before the transaction, [`SharedFiles::save`] hard-links every file a
//! package owns there into [`SAVE_DIR`], on the same filesystem. pacman unlinks
//! a file before extracting its replacement, so the link keeps the old
//! contents, for no space and no copying. [`SharedFiles::restore`] then compares
//! inodes: a file that is still the same one is left alone, anything else is
//! linked back, and files only the failed transaction's packages own go.
//!
//! Files no package owns are never touched. That includes whatever the user or
//! a program wrote there while the transaction ran.
//!
//! A transaction that is killed outright (power loss, SIGKILL) is not undone:
//! the next one cannot tell how far it got, so it only drops the stale links.

use crate::immutable::pacman_db::DB_MOUNT;
use crate::immutable::WRITABLE_BIND_PATHS;
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Where the links live. Must be on the filesystem (and btrfs subvolume) of the
/// bind sources, which is the shared `/var`.
const SAVE_DIR: &str = "/var/lib/deploytix/shared-files";

/// The package-owned files under the shared paths, as they were before a
/// transaction.
pub struct SharedFiles {
    /// The directory the bind sources are found under: `/`, or a test's.
    root: PathBuf,
    save_dir: PathBuf,
    /// Sources of the owned entries, relative to `root`: `var/opt/zen/zen`.
    /// Directories keep pacman's trailing slash off; see [`owned_sources`].
    owned: BTreeSet<PathBuf>,
}

/// What [`SharedFiles::restore`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// Files put back to what they were.
    pub restored: usize,
    /// Files of the discarded packages that were removed.
    pub removed: usize,
    /// Files that could not be put right.
    pub failed: usize,
}

/// The shared entries in one package's `files` entry of the pacman database, as
/// paths of their bind sources relative to `/`. The bind mount points
/// themselves are left out.
///
/// ```text
/// %FILES%
/// opt/
/// opt/zen/zen
///
/// %BACKUP%
/// ```
fn owned_sources(entry: &str) -> impl Iterator<Item = PathBuf> + '_ {
    entry
        .lines()
        .skip_while(|l| *l != "%FILES%")
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|line| {
            WRITABLE_BIND_PATHS.iter().find_map(|(source, mount)| {
                let rest = line
                    .strip_prefix(mount.trim_start_matches('/'))?
                    .strip_prefix('/')?
                    .trim_end_matches('/');
                // pacman would never record such a path, but these get deleted.
                if rest.is_empty() || rest.split('/').any(|c| c == "..") {
                    return None;
                }
                Some(Path::new(source.trim_start_matches('/')).join(rest))
            })
        })
}

/// The shared entries that the packages of the set mounted at `target` own.
///
/// Reads the database's files rather than asking `pacman -Ql` in the chroot: it
/// still has to work after a Ctrl-C, when [`CommandRunner`] refuses to run
/// anything. An unreadable database is an error, never an empty answer: "owns
/// nothing" would make every file look new.
///
/// [`CommandRunner`]: crate::utils::command::CommandRunner
pub fn owned_in(target: &str) -> io::Result<BTreeSet<PathBuf>> {
    let mut owned = BTreeSet::new();
    let mut packages = 0;
    for entry in std::fs::read_dir(format!("{target}{DB_MOUNT}/local"))? {
        let entry = entry?.path();
        if !entry.is_dir() {
            continue; // ALPM_DB_VERSION
        }
        match std::fs::read(entry.join("files")) {
            Ok(text) => owned.extend(owned_sources(&String::from_utf8_lossy(&text))),
            // Being written when pacman was stopped.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
        packages += 1;
    }
    if packages == 0 {
        return Err(io::Error::other("the package database is empty"));
    }
    Ok(owned)
}

/// Create `rel` under `to_root` with each directory's mode and owner taken from
/// its counterpart under `from_root`. Existing directories are left alone.
fn mirror_dirs(from_root: &Path, to_root: &Path, rel: &Path) -> io::Result<()> {
    let mut at = PathBuf::new();
    for part in rel.components() {
        at.push(part);
        let to = to_root.join(&at);
        if to.symlink_metadata().is_ok() {
            continue;
        }
        let meta = from_root.join(&at).metadata()?;
        std::fs::create_dir(&to)?;
        chown(&to, Some(meta.uid()), Some(meta.gid()))?;
        std::fs::set_permissions(&to, meta.permissions())?;
    }
    Ok(())
}

impl SharedFiles {
    /// Remember the package-owned files under the shared paths. `target` is the
    /// mounted set, before its transaction.
    ///
    /// Best effort: without it the transaction still runs, as it always did, so
    /// a failure here warns instead of blocking the update.
    pub fn save(target: &str) -> Option<Self> {
        let saved = owned_in(target)
            .and_then(|owned| Self::save_in(Path::new("/"), Path::new(SAVE_DIR), owned));
        match saved {
            Ok(saved) => Some(saved),
            Err(e) => {
                warn!(
                    "[immutable] Could not save the packaged files in /opt and /srv ({}); \
                     if this transaction fails, they will not be put back",
                    e
                );
                let _ = std::fs::remove_dir_all(SAVE_DIR);
                None
            }
        }
    }

    fn save_in(root: &Path, save_dir: &Path, owned: BTreeSet<PathBuf>) -> io::Result<Self> {
        if save_dir.symlink_metadata().is_ok() {
            std::fs::remove_dir_all(save_dir)?;
        }
        if let Some(parent) = save_dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // The links include setuid files, so nobody else gets in.
        std::fs::DirBuilder::new().mode(0o700).create(save_dir)?;
        let mut skipped = 0;
        for rel in &owned {
            let live = root.join(rel);
            let Ok(meta) = live.symlink_metadata() else {
                continue; // already missing: nothing to put back
            };
            if meta.is_dir() {
                mirror_dirs(root, save_dir, rel)?;
                continue;
            }
            if let Some(parent) = rel.parent() {
                mirror_dirs(root, save_dir, parent)?;
            }
            // linkat() without AT_SYMLINK_FOLLOW: a symlink is linked itself.
            if let Err(e) = std::fs::hard_link(&live, save_dir.join(rel)) {
                debug!("[immutable] Could not link {}: {}", live.display(), e);
                skipped += 1;
            }
        }
        if skipped > 0 {
            warn!(
                "[immutable] {} packaged file(s) in /opt and /srv could not be saved and \
                 will not be put back if this transaction fails",
                skipped
            );
        }
        Ok(Self {
            root: root.to_path_buf(),
            save_dir: save_dir.to_path_buf(),
            owned,
        })
    }

    /// The transaction's set is kept: drop the links.
    pub fn forget(self) {
        if let Err(e) = std::fs::remove_dir_all(&self.save_dir) {
            warn!(
                "[immutable] Could not remove {}: {}",
                self.save_dir.display(),
                e
            );
        }
    }

    /// The transaction's set is discarded: put the shared files back.
    ///
    /// `after` is what the discarded set's packages owned ([`owned_in`],
    /// read while it was still mounted). Without it the new files cannot be
    /// told from the user's own, so only the old ones are restored.
    pub fn restore(self, after: Option<&BTreeSet<PathBuf>>) -> Restored {
        let mut done = Restored::default();
        let fail = |path: &Path, e: io::Error| {
            warn!("[immutable] Could not put back {}: {}", path.display(), e);
        };

        // pacman refuses to install over a file no package owns, so an entry
        // only the discarded packages own was created by the transaction.
        // Children sort after their directory: in reverse, a directory is empty
        // by the time it is reached, unless something else put files in it.
        let new = after
            .into_iter()
            .flatten()
            .rev()
            .filter(|rel| !self.owned.contains(*rel));
        for rel in new {
            let live = self.root.join(rel);
            let Ok(meta) = live.symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                let _ = std::fs::remove_dir(&live);
                continue;
            }
            match std::fs::remove_file(&live) {
                Ok(()) => done.removed += 1,
                Err(e) => {
                    done.failed += 1;
                    fail(&live, e);
                }
            }
        }

        for rel in &self.owned {
            let saved = self.save_dir.join(rel);
            let Ok(old) = saved.symlink_metadata() else {
                continue;
            };
            let live = self.root.join(rel);
            let result = if old.is_dir() {
                mirror_dirs(&self.save_dir, &self.root, rel).map(|()| false)
            } else {
                self.relink(rel, &saved, &old, &live)
            };
            match result {
                Ok(true) => done.restored += 1,
                Ok(false) => {}
                Err(e) => {
                    done.failed += 1;
                    fail(&live, e);
                }
            }
        }

        if done.restored + done.removed > 0 {
            info!(
                "[immutable] Put the shared files back: {} restored, {} removed",
                done.restored, done.removed
            );
        }
        if done.failed > 0 {
            // They are the only copy of what could not be restored.
            warn!(
                "[immutable] {} shared file(s) could not be put back; the originals are in {} \
                 until the next update",
                done.failed,
                self.save_dir.display()
            );
        } else {
            self.forget();
        }
        done
    }

    /// Make `live` the saved file again; `Ok(false)` if it still is.
    fn relink(
        &self,
        rel: &Path,
        saved: &Path,
        old: &std::fs::Metadata,
        live: &Path,
    ) -> io::Result<bool> {
        if let Ok(now) = live.symlink_metadata() {
            if (now.dev(), now.ino()) == (old.dev(), old.ino()) {
                return Ok(false);
            }
        }
        let parent = rel.parent().unwrap_or(Path::new(""));
        mirror_dirs(&self.save_dir, &self.root, parent)?;
        // Link beside it, then rename: a program using the file never finds it
        // missing or half there.
        let mut name = std::ffi::OsString::from(".deploytix-restore-");
        name.push(old.ino().to_string());
        let tmp = self.root.join(parent).join(name);
        let _ = std::fs::remove_file(&tmp);
        std::fs::hard_link(saved, &tmp)?;
        std::fs::rename(&tmp, live).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// What a package listing these absolute paths owns.
    fn owned(paths: &str) -> BTreeSet<PathBuf> {
        let files = paths.lines().map(|l| l.trim_start_matches('/'));
        let files: Vec<_> = files.collect();
        let entry = format!("%FILES%\n{}\n\n%BACKUP%\nopt/no 0\n", files.join("\n"));
        owned_sources(&entry).collect()
    }

    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("deploytix-shared-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("var/opt")).unwrap();
            Self(dir)
        }
        fn path(&self, rel: &str) -> PathBuf {
            self.0.join("var/opt").join(rel)
        }
        /// Write as pacman does: unlink, then create.
        fn write(&self, rel: &str, text: &str) {
            let p = self.path(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let _ = fs::remove_file(&p);
            fs::write(p, text).unwrap();
        }
        fn read(&self, rel: &str) -> Option<String> {
            fs::read_to_string(self.path(rel)).ok()
        }
        fn save(&self, listing: &str) -> SharedFiles {
            SharedFiles::save_in(&self.0, &self.0.join("var/saved"), owned(listing)).unwrap()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_entries_below_the_shared_paths_are_taken() {
        let owned = owned(
            "/usr/bin/zen\n/opt/\n/opt/zen/\n/opt/zen/zen\n/optional/x\n/srv/http/\n/opt/../etc/passwd",
        );
        let got: Vec<_> = owned.iter().map(|p| p.to_str().unwrap()).collect();
        assert_eq!(got, ["var/opt/zen", "var/opt/zen/zen", "var/srv/http"]);
    }

    /// The 2026-12-16 failure: the repositories' upgrade went through, an AUR
    /// build after it failed, and the next update hit "exists in filesystem".
    #[test]
    fn a_discarded_upgrade_is_undone() {
        let t = Tree::new("upgrade");
        t.write("intel/tbb/2023.0/libtbb.so.12", "old lib");
        symlink("libtbb.so.12", t.path("intel/tbb/2023.0/libtbb.so")).unwrap();
        t.write("zen/zen", "1.25");
        t.write("zen/same", "unchanged");
        let before = "/opt/intel/\n/opt/intel/tbb/\n/opt/intel/tbb/2023.0/\n\
                      /opt/intel/tbb/2023.0/libtbb.so\n/opt/intel/tbb/2023.0/libtbb.so.12\n\
                      /opt/zen/\n/opt/zen/zen\n/opt/zen/same\n";
        let same = fs::metadata(t.path("zen/same")).unwrap().ino();
        let saved = t.save(before);

        fs::remove_dir_all(t.path("intel/tbb/2023.0")).unwrap();
        t.write("intel/tbb/2023.2/libtbb.so.12", "new lib");
        t.write("zen/zen", "1.26");
        t.write("zen/profile", "the user's own");
        let after = owned(
            "/opt/intel/\n/opt/intel/tbb/\n/opt/intel/tbb/2023.2/\n\
             /opt/intel/tbb/2023.2/libtbb.so.12\n/opt/zen/\n/opt/zen/zen\n/opt/zen/same\n",
        );

        let done = saved.restore(Some(&after));
        assert_eq!(
            done,
            Restored {
                restored: 3,
                removed: 1,
                failed: 0
            }
        );
        assert!(!t.path("intel/tbb/2023.2").exists(), "new version left");
        assert_eq!(t.read("intel/tbb/2023.0/libtbb.so").unwrap(), "old lib");
        assert!(t.path("intel/tbb/2023.0/libtbb.so").is_symlink());
        assert_eq!(t.read("zen/zen").unwrap(), "1.25");
        assert_eq!(t.read("zen/profile").unwrap(), "the user's own");
        assert_eq!(fs::metadata(t.path("zen/same")).unwrap().ino(), same);
        assert!(!t.0.join("var/saved").exists(), "links left behind");
    }

    #[test]
    fn a_new_directory_with_foreign_files_stays() {
        let t = Tree::new("foreign");
        let saved = t.save("/opt/none\n");
        t.write("app/bin", "new package");
        t.write("app/notes", "not the package's");
        saved.restore(Some(&owned("/opt/app/\n/opt/app/bin\n")));
        assert!(!t.path("app/bin").exists());
        assert_eq!(t.read("app/notes").unwrap(), "not the package's");
    }

    #[test]
    fn without_the_new_listing_only_old_files_are_restored() {
        let t = Tree::new("unknown");
        t.write("app/bin", "old");
        let saved = t.save("/opt/app/\n/opt/app/bin\n");
        t.write("app/bin", "new");
        t.write("app/extra", "new");
        let done = saved.restore(None);
        assert_eq!((done.restored, done.removed), (1, 0));
        assert_eq!(t.read("app/bin").unwrap(), "old");
        assert!(t.path("app/extra").exists());
    }

    #[test]
    fn modes_and_directories_come_back() {
        let t = Tree::new("modes");
        t.write("app/lib/sandbox", "x");
        fs::set_permissions(t.path("app/lib"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(
            t.path("app/lib/sandbox"),
            fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        let saved = t.save("/opt/app/\n/opt/app/lib/\n/opt/app/lib/sandbox\n");
        fs::remove_dir_all(t.path("app")).unwrap();
        saved.restore(Some(&BTreeSet::new()));
        let mode = |p: &str| fs::metadata(t.path(p)).unwrap().mode() & 0o7777;
        assert_eq!(mode("app/lib"), 0o750);
        assert_eq!(mode("app/lib/sandbox"), 0o4755);
    }

    #[test]
    fn the_database_is_read_and_an_empty_one_is_an_error() {
        let t = Tree::new("db");
        let target = t.0.to_str().unwrap();
        assert!(owned_in(target).is_err());
        let local = t.0.join("var/lib/pacman/local");
        fs::create_dir_all(local.join("zen-1.25-1")).unwrap();
        fs::write(local.join("ALPM_DB_VERSION"), "9\n").unwrap();
        assert!(owned_in(target).is_err());
        fs::write(local.join("zen-1.25-1/files"), "%FILES%\nopt/\nopt/zen\n").unwrap();
        assert_eq!(owned_in(target).unwrap(), owned("/opt/zen"));
    }

    #[test]
    fn a_kept_transaction_only_drops_the_links() {
        let t = Tree::new("kept");
        t.write("app/bin", "old");
        let saved = t.save("/opt/app/\n/opt/app/bin\n");
        t.write("app/bin", "new");
        saved.forget();
        assert_eq!(t.read("app/bin").unwrap(), "new");
        assert!(!t.0.join("var/saved").exists());
    }
}
