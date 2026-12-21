//! Filesystem formatting

use crate::config::Filesystem;
use crate::disk::detection::partition_path;
use crate::disk::layouts::{ComputedLayout, SubvolumeDef};
use crate::utils::command::CommandRunner;
use crate::utils::error::{DeploytixError, Result};
use std::fs;
use tracing::info;

/// Format a partition with the specified filesystem
pub fn format_partition(
    cmd: &CommandRunner,
    partition: &str,
    filesystem: &Filesystem,
    label: Option<&str>,
) -> Result<()> {
    info!("Formatting {} as {}", partition, filesystem);

    // Clear stale filesystem/LUKS signatures so the kernel probes the new
    // filesystem correctly.  mkfs tools write their superblock at offsets
    // above 0 (btrfs at 64 KiB, ext4 at 1 KiB), leaving an old LUKS2 header
    // at byte 0 intact, which causes `mount` to see crypto_LUKS instead.
    let _ = cmd.run("wipefs", &["-a", partition]);

    let label_args: Vec<&str> = match (filesystem, label) {
        (Filesystem::Ext4, Some(l)) => vec!["-L", l],
        (Filesystem::Btrfs, Some(l)) => vec!["-L", l],
        (Filesystem::Xfs, Some(l)) => vec!["-L", l],
        (Filesystem::F2fs, Some(l)) => vec!["-l", l],
        _ => vec![],
    };

    let result = match filesystem {
        Filesystem::Ext4 => {
            let mut args = vec!["-F"];
            args.extend(&label_args);
            args.push(partition);
            cmd.run("mkfs.ext4", &args)
        }
        Filesystem::Btrfs => {
            let compat_args = btrfs_runtime_compat_args();
            let mut args = vec!["-f"];
            args.extend(&label_args);
            args.extend(compat_args.iter().map(|s| s.as_str()));
            args.push(partition);
            cmd.run("mkfs.btrfs", &args)
        }
        Filesystem::Xfs => {
            let mut args = vec!["-f"];
            args.extend(&label_args);
            args.push(partition);
            cmd.run("mkfs.xfs", &args)
        }
        Filesystem::F2fs => {
            let mut args = vec!["-f"];
            args.extend(&label_args);
            args.push(partition);
            cmd.run("mkfs.f2fs", &args)
        }
        Filesystem::Zfs => {
            // A ZFS data area is one pool (`rpool`), created by the mount
            // step across the single collapsed data partition. Creating a
            // pool per partition here is what used to leave ROOT/USR/VAR/HOME
            // imported as four pools, so the later `zpool create rpool` on
            // ROOT's vdev failed. Nothing should reach this arm any more.
            return Err(DeploytixError::FilesystemError(format!(
                "{} cannot be formatted as ZFS on its own: ZFS data lives in the {} pool",
                partition, ZFS_RPOOL_NAME
            )));
        }
    };

    result.map(|_| ()).map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to format {}: {}", partition, e))
    })
}

/// Extra `mkfs.btrfs -O` arguments that keep the new filesystem mountable by
/// the running kernel.  btrfs-progs >= 6.7 enables `block-group-tree` by
/// default, but kernels older than 6.1 cannot mount such a filesystem
/// ("cannot mount read-write because of unsupported optional features (0x8)").
/// The installer must mount what it formats, so the feature is disabled when
/// the running kernel lacks it (e.g. installing from an older host or live
/// environment).  The installed system's own kernel is newer and unaffected.
fn btrfs_runtime_compat_args() -> Vec<String> {
    let mkfs_knows_feature = std::process::Command::new("mkfs.btrfs")
        .args(["-O", "list-all"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout).contains("block-group-tree")
                || String::from_utf8_lossy(&o.stderr).contains("block-group-tree")
        })
        .unwrap_or(false);
    if !mkfs_knows_feature {
        return Vec::new();
    }

    // Once the btrfs module is loaded the kernel advertises its mountable
    // features under /sys/fs/btrfs/features; fall back to a version check
    // when the directory is absent.
    let features_dir = std::path::Path::new("/sys/fs/btrfs/features");
    let kernel_supports = if features_dir.is_dir() {
        features_dir.join("block_group_tree").exists()
    } else {
        kernel_at_least(6, 1)
    };

    if kernel_supports {
        Vec::new()
    } else {
        info!("Running kernel lacks btrfs block-group-tree support; disabling it for mkfs.btrfs");
        vec!["-O".into(), "^block-group-tree".into()]
    }
}

/// Whether the running kernel version is at least `major.minor`.
/// Returns true when the version cannot be determined (keep mkfs defaults).
fn kernel_at_least(major: u32, minor: u32) -> bool {
    let release = match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(r) => r,
        Err(_) => return true,
    };
    let mut parts = release.trim().split(['.', '-']);
    let maj: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min) >= (major, minor)
}

/// Format the EFI partition as FAT32
pub fn format_efi(cmd: &CommandRunner, partition: &str) -> Result<()> {
    info!("Formatting {} as FAT32 (EFI)", partition);

    let _ = cmd.run("wipefs", &["-a", partition]);
    cmd.run("mkfs.vfat", &["-F32", "-n", "EFI", partition])
        .map(|_| ())
        .map_err(|e| {
            DeploytixError::FilesystemError(format!("Failed to format EFI partition: {}", e))
        })
}
/// Format the /boot filesystem partition with the configured boot filesystem.
///
/// The /boot partition stores the kernel, initramfs, and GRUB configuration.
/// It must NOT be confused with the raw BIOS Boot partition (core.img area),
/// which carries no filesystem and must never be formatted.
/// In standalone GRUB mode the .efi binary is placed on the EFI (FAT32)
/// partition; the /boot partition is still needed for kernel/initramfs files.
///
/// When `boot_filesystem` is ZFS, a dedicated boot pool (`bpool`) is created
/// with a restricted feature set that GRUB can read.
pub fn format_boot_partition(
    cmd: &CommandRunner,
    partition: &str,
    boot_filesystem: &Filesystem,
) -> Result<()> {
    info!("Formatting {} as {} (BOOT)", partition, boot_filesystem);
    if *boot_filesystem == Filesystem::Zfs {
        return create_zfs_boot_pool(cmd, partition);
    }
    format_partition(cmd, partition, boot_filesystem, Some("BOOT")).map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to format BOOT partition: {}", e))
    })
}

/// Format a swap partition
pub fn format_swap(cmd: &CommandRunner, partition: &str, label: Option<&str>) -> Result<()> {
    info!("Formatting {} as swap", partition);

    let _ = cmd.run("wipefs", &["-a", partition]);
    let mut args = vec![];
    if let Some(l) = label {
        args.extend(["-L", l]);
    }
    args.push(partition);

    cmd.run("mkswap", &args).map(|_| ()).map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to format swap partition: {}", e))
    })
}

/// Format all partitions according to the layout.
///
/// `filesystem` applies to data partitions; `boot_filesystem` applies to the
/// /boot partition (`is_boot_fs`).  The EFI partition is always FAT32.
///
/// `is_bios_boot` is purely a GPT attribute (LegacyBIOSBootable, the
/// "Bootable" flag in fdisk/sfdisk expert mode) and has NO effect on
/// formatting.  The /boot partition carries *both* `is_bios_boot` and
/// `is_boot_fs`; its filesystem is determined by `boot_filesystem`.
/// A standalone `is_bios_boot` partition (without `is_boot_fs`) is raw
/// storage for GRUB core.img and is never formatted.
pub fn format_all_partitions(
    cmd: &CommandRunner,
    device: &str,
    layout: &ComputedLayout,
    filesystem: &Filesystem,
    boot_filesystem: &Filesystem,
) -> Result<()> {
    info!(
        "Formatting {} partitions on {} (data fs: {}, boot fs: {})",
        layout.partitions.len(),
        device,
        filesystem,
        boot_filesystem,
    );

    for part in &layout.partitions {
        let part_path = partition_path(device, part.number);

        // A pinned partition is preserved from the table that was already on
        // the disk. Its whole purpose is that its contents survive, so it is
        // never formatted — for the encrypted case the same rule is applied
        // to the mapped container by the installer.
        if part.pinned.is_some() {
            info!(
                "Preserving {} ({}) — pinned from the existing table, not formatting",
                part_path, part.name
            );
            continue;
        }

        if part.is_efi {
            format_efi(cmd, &part_path)?;
        } else if part.is_bios_boot && !part.is_boot_fs {
            // Standalone BIOS Boot partition: raw area for GRUB core.img.
            // Only the GPT LegacyBIOSBootable attribute is set (by sfdisk);
            // no filesystem is ever applied.
            info!(
                "Skipping {} (BIOS Boot partition, raw — no filesystem)",
                part_path
            );
        } else if part.is_swap {
            format_swap(cmd, &part_path, Some(&part.name))?;
        } else if part.is_luks {
            // LUKS partitions are handled separately by the encryption module
            info!(
                "Skipping {} (LUKS partition, formatted by encryption module)",
                part_path
            );
        } else if part.is_boot_fs {
            // /boot filesystem: kernel, initramfs, and GRUB config live here.
            // Formatted with the chosen boot filesystem (not the data filesystem).
            format_boot_partition(cmd, &part_path, boot_filesystem)?;
        } else if *filesystem == Filesystem::Zfs {
            // The ZFS data partition is the vdev of `rpool`, which the mount
            // step creates (with its datasets) in one go.
            info!(
                "Skipping {} ({}): it becomes the {} vdev in the mount step",
                part_path, part.name, ZFS_RPOOL_NAME
            );
        } else {
            format_partition(cmd, &part_path, filesystem, Some(&part.name))?;
        }
    }

    // Flush all pending writes and let udev update device metadata before
    // the caller tries to mount.  On virtual block devices (NBD, loop) the
    // kernel page-cache may not have been flushed to the backing store yet.
    let _ = cmd.run("sync", &[]);
    let _ = cmd.run("udevadm", &["settle"]);

    info!("All partitions formatted successfully");
    Ok(())
}

/// Get the UUID of a formatted partition
pub fn get_partition_uuid(partition: &str) -> Result<String> {
    let output = std::process::Command::new("blkid")
        .args(["-s", "UUID", "-o", "value", partition])
        .output()
        .map_err(|e| DeploytixError::FilesystemError(e.to_string()))?;

    if !output.status.success() {
        return Err(DeploytixError::FilesystemError(format!(
            "Failed to get UUID for {}",
            partition
        )));
    }

    let uuid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if uuid.is_empty() {
        return Err(DeploytixError::FilesystemError(format!(
            "blkid returned empty UUID for {}",
            partition
        )));
    }
    Ok(uuid)
}

/// Get all partition UUIDs for a layout
#[allow(dead_code)]
pub fn get_all_uuids(
    device: &str,
    layout: &ComputedLayout,
) -> Result<Vec<(String, String, Option<String>)>> {
    // Returns (partition_path, uuid, mount_point)
    let mut results = Vec::new();

    for part in &layout.partitions {
        let part_path = partition_path(device, part.number);
        let uuid = get_partition_uuid(&part_path)?;
        results.push((part_path, uuid, part.mount_point.clone()));
    }

    Ok(results)
}

/// Default ZFS data pool name.
pub const ZFS_RPOOL_NAME: &str = "rpool";
/// Default ZFS boot pool name.
pub const ZFS_BPOOL_NAME: &str = "bpool";
/// Default root dataset under the data pool.
pub const ZFS_ROOT_DATASET: &str = "rpool/ROOT";
/// Default boot dataset under the boot pool.
pub const ZFS_BOOT_DATASET: &str = "bpool/BOOT";

/// Create a ZFS data pool (`rpool`) on a device with production-ready defaults.
///
/// The pool is created with `mountpoint=none` so that all mounts are handled
/// via legacy mountpoints in fstab. Datasets are created separately by
/// [`create_zfs_datasets`].
pub fn create_zfs_pool(cmd: &CommandRunner, device: &str) -> Result<()> {
    info!("Creating ZFS data pool ({}) on {}", ZFS_RPOOL_NAME, device);

    cmd.run(
        "zpool",
        &[
            "create",
            "-f",
            "-o",
            "ashift=12",
            "-O",
            "mountpoint=none",
            "-O",
            "atime=off",
            "-O",
            "compression=zstd",
            "-O",
            "xattr=sa",
            "-O",
            "acltype=posixacl",
            ZFS_RPOOL_NAME,
            device,
        ],
    )
    .map(|_| ())
    .map_err(|e| {
        DeploytixError::FilesystemError(format!(
            "Failed to create ZFS pool {}: {}",
            ZFS_RPOOL_NAME, e
        ))
    })
}

/// Create a ZFS boot pool (`bpool`) with a GRUB-compatible feature set.
///
/// GRUB's ZFS driver supports only a subset of pool features. The boot pool
/// restricts features to those GRUB can read, ensuring the kernel and
/// initramfs are always accessible at early boot.
fn create_zfs_boot_pool(cmd: &CommandRunner, device: &str) -> Result<()> {
    info!("Creating ZFS boot pool ({}) on {}", ZFS_BPOOL_NAME, device);

    // GRUB-compatible feature flags — enable only the features GRUB's ZFS
    // driver can handle. Everything else stays disabled so the boot pool
    // remains readable by the bootloader.
    cmd.run(
        "zpool",
        &[
            "create",
            "-f",
            "-d",
            "-o",
            "ashift=12",
            "-o",
            "feature@async_destroy=enabled",
            "-o",
            "feature@bookmarks=enabled",
            "-o",
            "feature@embedded_data=enabled",
            "-o",
            "feature@empty_bpobj=enabled",
            "-o",
            "feature@enabled_txg=enabled",
            "-o",
            "feature@extensible_dataset=enabled",
            "-o",
            "feature@filesystem_limits=enabled",
            "-o",
            "feature@hole_birth=enabled",
            "-o",
            "feature@large_blocks=enabled",
            "-o",
            "feature@lz4_compress=enabled",
            "-o",
            "feature@spacemap_histogram=enabled",
            "-O",
            "mountpoint=none",
            "-O",
            "compression=lz4",
            "-O",
            "atime=off",
            ZFS_BPOOL_NAME,
            device,
        ],
    )
    .map(|_| ())
    .map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to create ZFS boot pool: {}", e))
    })?;

    // Create the boot dataset with legacy mountpoint
    cmd.run(
        "zfs",
        &["create", "-o", "mountpoint=legacy", ZFS_BOOT_DATASET],
    )
    .map(|_| ())
    .map_err(|e| {
        DeploytixError::FilesystemError(format!("Failed to create ZFS boot dataset: {}", e))
    })
}

/// One dataset of the data pool and where it is mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsDataset {
    /// Full dataset name, e.g. `rpool/home`.
    pub name: String,
    /// Mount point in the installed system, e.g. `/home`.
    pub mount_point: String,
}

/// The datasets of the data pool for the configured mount points.
///
/// `/` is `rpool/ROOT`; every other mount point is the same path under the
/// pool (`/usr` is `rpool/usr`, `/var/lib/machines` is
/// `rpool/var/lib/machines`). A configured `/var` also gets `rpool/var/log`,
/// as it always has, so logs can be excluded from snapshots of `/var`. The
/// list is sorted parents first, which is the order they must be mounted in.
///
/// This used to be a fixed table (`/`, `/home`, `/var`, `/var/log`), so a
/// configured `/usr` got no dataset: `/usr` landed on `rpool/ROOT` while the
/// initramfs was still told to mount a separate `/usr`.
pub fn zfs_datasets<'a>(mount_points: impl IntoIterator<Item = &'a str>) -> Vec<ZfsDataset> {
    let mut datasets: Vec<ZfsDataset> = Vec::new();
    let mut push = |mount_point: &str| {
        let mount_point = if mount_point == "/" {
            "/".to_string()
        } else {
            format!("/{}", mount_point.trim_matches('/'))
        };
        if datasets.iter().any(|d| d.mount_point == mount_point) {
            return;
        }
        let name = if mount_point == "/" {
            ZFS_ROOT_DATASET.to_string()
        } else {
            format!("{}{}", ZFS_RPOOL_NAME, mount_point)
        };
        datasets.push(ZfsDataset { name, mount_point });
    };

    let mount_points: Vec<&str> = mount_points.into_iter().collect();
    push("/");
    for mp in &mount_points {
        push(mp);
    }
    if mount_points
        .iter()
        .any(|mp| mp.trim_end_matches('/') == "/var")
    {
        push("/var/log");
    }

    datasets.sort_by_key(|d| crate::disk::layouts::mount_depth(&d.mount_point));
    datasets
}

/// Create the datasets under an existing data pool.
///
/// `-p` creates any missing parent (`rpool/var/lib` for
/// `rpool/var/lib/machines` with no `/var` dataset); such a parent inherits
/// the pool's `mountpoint=none` and is never mounted.
pub fn create_zfs_datasets(cmd: &CommandRunner, datasets: &[ZfsDataset]) -> Result<()> {
    info!("Creating ZFS datasets under {}", ZFS_RPOOL_NAME);

    for ds in datasets {
        cmd.run(
            "zfs",
            &["create", "-p", "-o", "mountpoint=legacy", &ds.name],
        )
        .map_err(|e| {
            DeploytixError::FilesystemError(format!(
                "Failed to create ZFS dataset {} ({}): {}",
                ds.name, ds.mount_point, e
            ))
        })?;
        info!("Created dataset {} → {}", ds.name, ds.mount_point);
    }

    Ok(())
}

/// Mount the datasets under the given install root, parents first.
pub fn mount_zfs_datasets(
    cmd: &CommandRunner,
    datasets: &[ZfsDataset],
    install_root: &str,
) -> Result<()> {
    info!("Mounting ZFS datasets to {}", install_root);

    let mut ordered: Vec<&ZfsDataset> = datasets.iter().collect();
    ordered.sort_by_key(|d| crate::disk::layouts::mount_depth(&d.mount_point));

    for ds in ordered {
        let target = if ds.mount_point == "/" {
            install_root.to_string()
        } else {
            format!("{}{}", install_root, ds.mount_point)
        };

        if !cmd.is_dry_run() {
            fs::create_dir_all(&target)?;
        }

        cmd.run("mount", &["-t", "zfs", &ds.name, &target])
            .map_err(|e| {
                DeploytixError::FilesystemError(format!(
                    "Failed to mount ZFS dataset {}: {}",
                    ds.name, e
                ))
            })?;
        info!("Mounted {} to {}", ds.name, target);
    }

    Ok(())
}

/// Mount the ZFS boot dataset at `<install_root>/boot`.
pub fn mount_zfs_boot(cmd: &CommandRunner, install_root: &str) -> Result<()> {
    let target = format!("{}/boot", install_root);
    info!(
        "Mounting ZFS boot dataset {} to {}",
        ZFS_BOOT_DATASET, target
    );

    if !cmd.is_dry_run() {
        fs::create_dir_all(&target)?;
    }

    cmd.run("mount", &["-t", "zfs", ZFS_BOOT_DATASET, &target])
        .map(|_| ())
        .map_err(|e| {
            DeploytixError::FilesystemError(format!("Failed to mount ZFS boot dataset: {}", e))
        })
}

/// Export the given ZFS pools, in order.
///
/// Only pools this run created are passed in: exporting by a fixed name list
/// could take a pool of the same name that belongs to the host. A pool that
/// stays imported on the live system is also recorded there as in use, and
/// the installed system then has to force-import it, so a failed export
/// fails the install.
pub fn export_zfs_pools(cmd: &CommandRunner, pools: &[String]) -> Result<()> {
    for pool in pools {
        info!("Exporting ZFS pool {}", pool);
        cmd.run("zpool", &["export", pool]).map_err(|e| {
            DeploytixError::FilesystemError(format!("Failed to export ZFS pool {}: {}", pool, e))
        })?;
    }
    Ok(())
}

/// The names of the ZFS pools currently imported on this host.
///
/// Empty when `zpool` is not installed or the module is not loaded: then no
/// pool can be imported either.
pub fn imported_zfs_pools() -> Vec<String> {
    std::process::Command::new("zpool")
        .args(["list", "-H", "-o", "name"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `path` is already a btrfs subvolume.
///
/// Probes with `btrfs subvolume show`, which succeeds only for a real
/// subvolume — a plain directory of the same name returns non-zero, so a
/// leftover directory is not mistaken for a subvolume. Run directly rather
/// than through [`CommandRunner`] so an expected "not a subvolume" answer is
/// not recorded as a failed command.
fn subvolume_exists(path: &str) -> bool {
    std::process::Command::new("btrfs")
        .args(["subvolume", "show", path])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Create btrfs subvolumes on a device
///
/// Follows the canonical BTRFS subvolume setup order:
/// 1. Mount the raw BTRFS filesystem to the filesystem mountpoint
/// 2. Create each subvolume inside the mountpoint (prefixed with @)
/// 3. Unmount from the filesystem mountpoint
pub fn create_btrfs_subvolumes(
    cmd: &CommandRunner,
    device: &str,
    subvolumes: &[SubvolumeDef],
    fs_mount: &str,
) -> Result<()> {
    info!(
        "Creating btrfs subvolumes on {} (mounted at {})",
        device, fs_mount,
    );

    if cmd.is_dry_run() {
        println!("  [dry-run] mount -t btrfs {} {}", device, fs_mount);
        for sv in subvolumes {
            println!(
                "  [dry-run] btrfs subvolume create {}/{}",
                fs_mount, sv.name
            );
        }
        println!("  [dry-run] umount {}", fs_mount);
        return Ok(());
    }

    // Create filesystem mountpoint
    fs::create_dir_all(fs_mount)?;

    // Mount the raw btrfs filesystem to its mountpoint.  Pass -t btrfs
    // explicitly to bypass libblkid autodetection, which may read a stale
    // udev cache that still records the old crypto_LUKS type from a prior
    // installation (common on NBD/loop devices with write-back caching).
    cmd.run("mount", &["-t", "btrfs", device, fs_mount])?;

    // Create each subvolume inside the filesystem mountpoint, skipping any
    // that is already there. `btrfs subvolume create` fails with EEXIST, so
    // without this probe the call cannot run against a filesystem that has
    // been laid out before — which is exactly what a recovery install that
    // adopts an existing volume presents.
    for sv in subvolumes {
        let subvol_path = format!("{}/{}", fs_mount, sv.name);
        if subvolume_exists(&subvol_path) {
            info!("Reusing existing subvolume: {}", sv.name);
            continue;
        }
        cmd.run("btrfs", &["subvolume", "create", &subvol_path])
            .map_err(|e| {
                DeploytixError::FilesystemError(format!(
                    "Failed to create subvolume {}: {}",
                    sv.name, e
                ))
            })?;
        info!("Created subvolume: {}", sv.name);
    }

    // Unmount from filesystem mountpoint
    cmd.run("umount", &[fs_mount])?;

    info!("All subvolumes created successfully");
    Ok(())
}

/// Mount btrfs subvolumes for installation
pub fn mount_btrfs_subvolumes(
    cmd: &CommandRunner,
    device: &str,
    subvolumes: &[SubvolumeDef],
    install_root: &str,
) -> Result<()> {
    info!("Mounting btrfs subvolumes to {}", install_root);

    if cmd.is_dry_run() {
        for sv in subvolumes {
            println!(
                "  [dry-run] mount -t btrfs -o subvol={},{} {} {}{}",
                sv.name, sv.mount_options, device, install_root, sv.mount_point
            );
        }
        return Ok(());
    }

    // Sort subvolumes by mount point depth (root first)
    let mut sorted_subvolumes = subvolumes.to_vec();
    sorted_subvolumes.sort_by_key(|sv| crate::disk::layouts::mount_depth(&sv.mount_point));

    for sv in &sorted_subvolumes {
        let target = format!("{}{}", install_root, sv.mount_point);
        fs::create_dir_all(&target)?;

        let options = format!("subvol={},{}", sv.name, sv.mount_options);
        // Pass -t btrfs explicitly: same reason as create_btrfs_subvolumes —
        // bypasses stale blkid/udev cache that may report crypto_LUKS.
        cmd.run("mount", &["-t", "btrfs", "-o", &options, device, &target])
            .map_err(|e| {
                DeploytixError::FilesystemError(format!("Failed to mount {}: {}", sv.name, e))
            })?;
        info!("Mounted {} to {}", sv.name, target);
    }

    info!("All subvolumes mounted successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeploymentConfig;
    use crate::disk::layouts::{compute_layout_from_config, ZFS_DATA_LABEL};
    use crate::utils::command::{recorded_commands, recording_dry_run};

    fn zfs_disk(boot: Filesystem) -> crate::config::DiskConfig {
        let mut c = DeploymentConfig::sample();
        c.disk.filesystem = Filesystem::Zfs;
        c.disk.boot_filesystem = boot;
        c.disk.encryption = false;
        c.disk.use_lvm_thin = false;
        c.disk.use_subvolumes = false;
        c.disk.partitions = crate::config::default_partitions();
        c.disk
    }

    #[test]
    fn zfs_datasets_follow_the_configured_mount_points() {
        let ds = zfs_datasets(["/", "/usr", "/var", "/home"]);
        let pairs: Vec<(&str, &str)> = ds
            .iter()
            .map(|d| (d.name.as_str(), d.mount_point.as_str()))
            .collect();
        assert_eq!(pairs[0], ("rpool/ROOT", "/"));
        for expected in [
            ("rpool/usr", "/usr"),
            ("rpool/var", "/var"),
            ("rpool/home", "/home"),
            ("rpool/var/log", "/var/log"),
        ] {
            assert!(
                pairs.contains(&expected),
                "{expected:?} missing from {pairs:?}"
            );
        }
        // Parents before children.
        let var = pairs.iter().position(|p| p.1 == "/var").unwrap();
        let log = pairs.iter().position(|p| p.1 == "/var/log").unwrap();
        assert!(var < log);
    }

    #[test]
    fn root_only_zfs_gets_only_the_root_dataset() {
        let ds = zfs_datasets(["/"]);
        assert_eq!(ds.len(), 1);
        assert_eq!(ds[0].name, ZFS_ROOT_DATASET);
    }

    /// The regression: every data partition was `zpool create`d under its own
    /// label (ROOT, USR, VAR, HOME) and those pools stayed imported, so the
    /// mount step's `zpool create rpool` on ROOT's vdev failed.
    #[test]
    fn formatting_a_zfs_layout_creates_no_data_pools() {
        let disk = zfs_disk(Filesystem::Ext4);
        let layout = compute_layout_from_config(&disk, 100 * 1024).unwrap();
        let (cmd, rx) = recording_dry_run();
        format_all_partitions(
            &cmd,
            "/dev/sdz",
            &layout,
            &Filesystem::Zfs,
            &Filesystem::Ext4,
        )
        .unwrap();
        let cmds = recorded_commands(&rx);
        assert!(
            !cmds.iter().any(|c| c.starts_with("zpool create")),
            "{cmds:#?}"
        );
        assert!(cmds.iter().any(|c| c.starts_with("mkfs.vfat")));
        assert!(cmds
            .iter()
            .any(|c| c.starts_with("mkfs.ext4") && c.contains("BOOT")));
    }

    #[test]
    fn a_zfs_boot_creates_the_boot_pool_once_and_nothing_else() {
        let disk = zfs_disk(Filesystem::Zfs);
        let layout = compute_layout_from_config(&disk, 100 * 1024).unwrap();
        let (cmd, rx) = recording_dry_run();
        format_all_partitions(
            &cmd,
            "/dev/sdz",
            &layout,
            &Filesystem::Zfs,
            &Filesystem::Zfs,
        )
        .unwrap();
        let creates: Vec<String> = recorded_commands(&rx)
            .into_iter()
            .filter(|c| c.starts_with("zpool create"))
            .collect();
        assert_eq!(creates.len(), 1, "{creates:#?}");
        assert!(creates[0].contains(ZFS_BPOOL_NAME));
    }

    #[test]
    fn the_zfs_layout_has_one_data_partition_spanning_the_rest() {
        let disk = zfs_disk(Filesystem::Ext4);
        let layout = compute_layout_from_config(&disk, 100 * 1024).unwrap();
        let data: Vec<_> = layout
            .partitions
            .iter()
            .filter(|p| !p.is_efi && !p.is_boot_fs && !p.is_swap)
            .collect();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0].name, ZFS_DATA_LABEL);
        assert_eq!(
            data[0].size_mib, 0,
            "the pool takes the remainder of the disk"
        );
        assert!(!layout.uses_subvolumes());
    }

    /// The probe must answer "not a subvolume" rather than panicking or
    /// erroring for anything that is not one — a plain directory, a missing
    /// path, or a host without btrfs-progs installed. Answering `false`
    /// wrongly costs one failed `subvolume create`; answering `true` wrongly
    /// would silently skip creating a subvolume the install needs.
    #[test]
    fn probe_reports_false_for_paths_that_are_not_subvolumes() {
        assert!(!subvolume_exists("/nonexistent/path/@home"));
        assert!(!subvolume_exists("/tmp"));
    }

    /// Confirms the probe distinguishes a real subvolume from a plain
    /// directory of the same name. Ignored by default: it needs a mounted
    /// btrfs filesystem, which many CI kernels lack.
    ///
    /// ```sh
    /// truncate -s 256M /tmp/btr.img && mkfs.btrfs -q /tmp/btr.img
    /// mkdir -p /tmp/btrmnt && mount -o loop /tmp/btr.img /tmp/btrmnt
    /// btrfs subvolume create /tmp/btrmnt/@home && mkdir /tmp/btrmnt/plaindir
    /// cargo test --lib probe_distinguishes_subvolume_from_directory -- --ignored
    /// ```
    #[test]
    #[ignore = "needs a mounted btrfs filesystem at /tmp/btrmnt"]
    fn probe_distinguishes_subvolume_from_directory() {
        assert!(subvolume_exists("/tmp/btrmnt/@home"));
        assert!(!subvolume_exists("/tmp/btrmnt/plaindir"));
    }
}
