//! What a ZFS install needs in the target beyond its datasets: a hostid that
//! matches the pools, the pool cache, and a boot-time import service.
//!
//! A pool records the hostid of the system that last imported it. The pools
//! are created on the live system, so unless the installed system has the
//! same `/etc/hostid` it sees them as "last accessed by another system" and
//! refuses to import them without `-f`. [`ensure_host_hostid`] makes sure the
//! live system has a hostid before any pool exists, and [`copy_hostid`] gives
//! the target that same id.
//!
//! The initramfs imports `rpool` (its `zfs` hook reads `root=ZFS=` from the
//! kernel command line), but nothing imports `bpool`, so a ZFS `/boot` never
//! mounted after the first boot. The `zfs-import` service imports every
//! remaining pool from `/etc/zfs/zpool.cache` (falling back to a device scan)
//! before the fstab mounts run, on each of the four init systems.

use crate::config::InitSystem;
use crate::utils::command::CommandRunner;
use crate::utils::error::{DeploytixError, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tracing::info;

/// Name of the import service on every init system.
pub const IMPORT_SERVICE: &str = "zfs-import";

/// The import script, shared by all four service definitions.
pub const IMPORT_SCRIPT_PATH: &str = "/usr/lib/deploytix/zfs-import";

/// Where the pool cache lives in the installed system.
pub const ZPOOL_CACHE: &str = "/etc/zfs/zpool.cache";

const IMPORT_SCRIPT: &str = r#"#!/bin/sh
# Import the ZFS pools the initramfs did not (installed by Deploytix).
#
# The initramfs imports the root pool. Anything else — the boot pool in
# particular — has to be imported before the fstab mounts run, or its legacy
# mountpoints cannot be mounted.
modprobe zfs 2>/dev/null
if [ -s /etc/zfs/zpool.cache ]; then
    zpool import -N -a -c /etc/zfs/zpool.cache && exit 0
fi
exec zpool import -N -a -d /dev/disk/by-id
"#;

/// A file or symlink the import service consists of, relative to `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceEntry {
    File {
        path: String,
        content: String,
        mode: u32,
    },
    Link {
        path: String,
        target: String,
    },
}

fn file(path: &str, content: &str, mode: u32) -> ServiceEntry {
    ServiceEntry::File {
        path: path.to_string(),
        content: content.to_string(),
        mode,
    }
}

fn link(path: &str, target: &str) -> ServiceEntry {
    ServiceEntry::Link {
        path: path.to_string(),
        target: target.to_string(),
    }
}

/// Every file and link that defines and enables the import service on `init`.
///
/// Each one is ordered the way that init's own `lvm2` service is, since
/// activating a volume manager and importing a pool have the same
/// constraint: after udev has settled, before the fstab mounts.
pub fn import_service_entries(init: &InitSystem) -> Vec<ServiceEntry> {
    let mut entries = vec![file(IMPORT_SCRIPT_PATH, IMPORT_SCRIPT, 0o755)];
    match init {
        // runit's stage 1 runs `/usr/lib/rc/sv.d/<name> start` for each
        // `/etc/rc/sysinit/NN-<name>` in order: 33 is udev-settle, 60 is
        // mount-all. lvm2-runit uses 34.
        InitSystem::Runit => {
            entries.push(file(
                "/usr/lib/rc/sv.d/zfs-import",
                "#!/bin/bash\n\
                 \n\
                 . /usr/lib/rc/functions\n\
                 \n\
                 case \"$1\" in\n\
                 \x20   start)\n\
                 \x20       stat_busy \"Importing ZFS pools\"\n\
                 \x20       /usr/lib/deploytix/zfs-import >/dev/null || stat_die\n\
                 \x20       add_daemon zfs-import\n\
                 \x20       stat_done\n\
                 \x20       ;;\n\
                 \x20   *)\n\
                 \x20       echo \"usage: $0 {start}\"\n\
                 \x20       exit 1\n\
                 \x20       ;;\n\
                 esac\n",
                0o755,
            ));
            entries.push(link(
                "/etc/rc/sysinit/35-zfs-import",
                "/usr/lib/rc/sv.d/zfs-import",
            ));
        }
        // Same placement as lvm2-openrc: before the fsck and local mounts.
        InitSystem::OpenRC => {
            entries.push(file(
                "/etc/init.d/zfs-import",
                "#!/usr/bin/openrc-run\n\
                 \n\
                 description=\"Import ZFS pools\"\n\
                 \n\
                 depend() {\n\
                 \x20   before checkfs fsck localmount\n\
                 \x20   after modules udev-settle\n\
                 }\n\
                 \n\
                 start() {\n\
                 \x20   ebegin \"Importing ZFS pools\"\n\
                 \x20   /usr/lib/deploytix/zfs-import\n\
                 \x20   eend $?\n\
                 }\n",
                0o755,
            ));
            entries.push(link(
                "/etc/runlevels/boot/zfs-import",
                "/etc/init.d/zfs-import",
            ));
        }
        // Same placement as lvm2-s6: a dependency of mount-filesystems, the
        // oneshot that runs `mount -a`. Being its dependency is what pulls
        // the service into the boot set; no separate enable is needed.
        InitSystem::S6 => {
            entries.push(file("/etc/s6/adminsv/zfs-import/type", "oneshot\n", 0o644));
            entries.push(file(
                "/etc/s6/adminsv/zfs-import/up",
                "#!/usr/bin/execlineb -P\n/usr/lib/deploytix/zfs-import\n",
                0o755,
            ));
            entries.push(file(
                "/etc/s6/adminsv/zfs-import/dependencies.d/udevadm",
                "",
                0o644,
            ));
            entries.push(file(
                "/etc/s6/adminsv/zfs-import/dependencies.d/modules",
                "",
                0o644,
            ));
            entries.push(file(
                "/etc/s6/adminsv/mount-filesystems/dependencies.d/zfs-import",
                "",
                0o644,
            ));
        }
        // Same placement as lvm2-dinit: after the devices, before the
        // filesystem targets. boot.d is what makes dinit start it at all.
        InitSystem::Dinit => {
            entries.push(file(
                "/etc/dinit.d/zfs-import",
                "type       = scripted\n\
                 command    = /usr/lib/deploytix/zfs-import\n\
                 log-type   = buffer\n\
                 restart    = false\n\
                 depends-on = early-devices.target\n\
                 before     = early-fs-pre.target\n",
                0o644,
            ));
            entries.push(link(
                "/etc/dinit.d/boot.d/zfs-import",
                "/etc/dinit.d/zfs-import",
            ));
        }
    }
    entries
}

/// Write and enable the import service in `install_root`.
pub fn install_import_service(
    cmd: &CommandRunner,
    init: &InitSystem,
    install_root: &str,
) -> Result<()> {
    let entries = import_service_entries(init);
    if cmd.is_dry_run() {
        for entry in &entries {
            match entry {
                ServiceEntry::File { path, .. } => println!("  [dry-run] Would write {}", path),
                ServiceEntry::Link { path, target } => {
                    println!("  [dry-run] Would link {} -> {}", path, target)
                }
            }
        }
        return Ok(());
    }

    for entry in &entries {
        match entry {
            ServiceEntry::File {
                path,
                content,
                mode,
            } => {
                let dest = format!("{}{}", install_root, path);
                if let Some(parent) = Path::new(&dest).parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, content)?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(*mode))?;
            }
            ServiceEntry::Link { path, target } => {
                let dest = format!("{}{}", install_root, path);
                if let Some(parent) = Path::new(&dest).parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::symlink_metadata(&dest).is_ok() {
                    fs::remove_file(&dest)?;
                }
                std::os::unix::fs::symlink(target, &dest)?;
            }
        }
    }

    // s6 compiles its service database from the definition stores, so the
    // new definition has to be synced in before the boot database is built.
    if *init == InitSystem::S6 {
        crate::configure::services::sync_service_repository(cmd, init, install_root)?;
    }

    info!("Installed and enabled the {} service", IMPORT_SERVICE);
    Ok(())
}

/// Give the live system a hostid if it has none.
///
/// Must run before the first `zpool create`: a pool records the hostid of the
/// system that created it, and [`copy_hostid`] later hands that same id to
/// the target. OpenZFS reads `/etc/hostid` when it needs the id, so writing
/// it now takes effect for the pools created after it.
pub fn ensure_host_hostid(cmd: &CommandRunner) -> Result<()> {
    if Path::new("/etc/hostid").exists() {
        return Ok(());
    }
    info!("Live system has no /etc/hostid; generating one for the ZFS pools");
    cmd.run("zgenhostid", &[])
        .map(|_| ())
        .map_err(|e| DeploytixError::FilesystemError(format!("zgenhostid failed: {}", e)))
}

/// Copy the live system's hostid into the target, so it matches the pools.
pub fn copy_hostid(cmd: &CommandRunner, install_root: &str) -> Result<()> {
    let dest = format!("{}/etc/hostid", install_root);
    if cmd.is_dry_run() {
        println!("  [dry-run] Would copy /etc/hostid to {}", dest);
        return Ok(());
    }
    fs::create_dir_all(format!("{}/etc", install_root))?;
    fs::copy("/etc/hostid", &dest).map_err(|e| {
        DeploytixError::FilesystemError(format!(
            "Failed to copy /etc/hostid into the target: {}",
            e
        ))
    })?;
    Ok(())
}

/// Point every pool's cache file into the target and mark the root dataset
/// bootable.
///
/// Setting `cachefile` writes the cache at that path straight away, which is
/// how the target gets a `zpool.cache` naming exactly these pools; the
/// initramfs build picks it up from there. `bootfs` is not needed while the
/// kernel command line names the dataset, but `root=zfs` then still works.
pub fn record_pools_in_target(
    cmd: &CommandRunner,
    pools: &[String],
    install_root: &str,
) -> Result<()> {
    let cache = format!("{}{}", install_root, ZPOOL_CACHE);
    if !cmd.is_dry_run() {
        fs::create_dir_all(format!("{}/etc/zfs", install_root))?;
    }
    for pool in pools {
        cmd.run("zpool", &["set", &format!("cachefile={}", cache), pool])
            .map_err(|e| {
                DeploytixError::FilesystemError(format!(
                    "Failed to set the cache file of ZFS pool {}: {}",
                    pool, e
                ))
            })?;
    }
    cmd.run(
        "zpool",
        &[
            "set",
            &format!("bootfs={}", crate::disk::formatting::ZFS_ROOT_DATASET),
            crate::disk::formatting::ZFS_RPOOL_NAME,
        ],
    )
    .map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to set bootfs on rpool: {}", e))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(init: &InitSystem) -> Vec<String> {
        import_service_entries(init)
            .into_iter()
            .map(|e| match e {
                ServiceEntry::File { path, .. } | ServiceEntry::Link { path, .. } => path,
            })
            .collect()
    }

    #[test]
    fn every_init_gets_the_shared_script_and_an_enabled_service() {
        for (init, enabler) in [
            (InitSystem::Runit, "/etc/rc/sysinit/35-zfs-import"),
            (InitSystem::OpenRC, "/etc/runlevels/boot/zfs-import"),
            (
                InitSystem::S6,
                "/etc/s6/adminsv/mount-filesystems/dependencies.d/zfs-import",
            ),
            (InitSystem::Dinit, "/etc/dinit.d/boot.d/zfs-import"),
        ] {
            let p = paths(&init);
            assert!(p.contains(&IMPORT_SCRIPT_PATH.to_string()), "{init:?}");
            assert!(p.contains(&enabler.to_string()), "{init:?}: {p:?}");
        }
    }

    /// runit runs `/usr/lib/rc/sv.d/<name>` for `/etc/rc/sysinit/NN-<name>`,
    /// in order: the import has to sort after udev-settle (33) and before
    /// mount-all (60).
    #[test]
    fn runit_import_runs_between_udev_settle_and_mount_all() {
        let p = paths(&InitSystem::Runit);
        let link = p
            .iter()
            .find(|p| p.starts_with("/etc/rc/sysinit/"))
            .unwrap();
        let order: u32 = link["/etc/rc/sysinit/".len()..][..2].parse().unwrap();
        assert!(order > 33 && order < 60, "{link}");
        assert!(p.contains(&"/usr/lib/rc/sv.d/zfs-import".to_string()));
    }

    #[test]
    fn openrc_and_dinit_order_the_import_before_the_mounts() {
        let find = |init: &InitSystem, path: &str| {
            import_service_entries(init)
                .into_iter()
                .find_map(|e| match e {
                    ServiceEntry::File {
                        path: p, content, ..
                    } if p == path => Some(content),
                    _ => None,
                })
                .unwrap()
        };
        assert!(find(&InitSystem::OpenRC, "/etc/init.d/zfs-import")
            .contains("before checkfs fsck localmount"));
        assert!(find(&InitSystem::Dinit, "/etc/dinit.d/zfs-import")
            .contains("before     = early-fs-pre.target"));
    }

    #[test]
    fn the_script_prefers_the_cache_and_imports_without_mounting() {
        assert!(IMPORT_SCRIPT.contains("-c /etc/zfs/zpool.cache"));
        assert!(IMPORT_SCRIPT.contains("zpool import -N -a"));
    }

    #[test]
    fn install_writes_into_the_target_root() {
        let dir = std::env::temp_dir().join(format!("deploytix-zfs-import-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.to_string_lossy().to_string();
        let cmd = CommandRunner::new(false);
        install_import_service(&cmd, &InitSystem::Dinit, &root).unwrap();
        assert!(dir.join("usr/lib/deploytix/zfs-import").is_file());
        assert_eq!(
            fs::read_link(dir.join("etc/dinit.d/boot.d/zfs-import")).unwrap(),
            Path::new("/etc/dinit.d/zfs-import")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_pools_sets_each_cache_file_and_bootfs() {
        let (cmd, rx) = crate::utils::command::recording_dry_run();
        record_pools_in_target(&cmd, &["bpool".into(), "rpool".into()], "/install").unwrap();
        let cmds = crate::utils::command::recorded_commands(&rx);
        assert_eq!(
            cmds,
            vec![
                "zpool set cachefile=/install/etc/zfs/zpool.cache bpool",
                "zpool set cachefile=/install/etc/zfs/zpool.cache rpool",
                "zpool set bootfs=rpool/ROOT rpool",
            ]
        );
    }
}
