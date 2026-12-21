//! Chroot and mount operations

use crate::config::Filesystem;
use crate::disk::detection::partition_path;
use crate::disk::formatting::{
    create_btrfs_subvolumes, create_zfs_datasets, create_zfs_pool, mount_btrfs_subvolumes,
    mount_zfs_boot, mount_zfs_datasets, ZfsDataset, ZFS_BPOOL_NAME, ZFS_RPOOL_NAME,
};
use crate::disk::layouts::{
    is_root_partition, mount_depth, volume_subvolumes, ComputedLayout, PartitionDef, SubvolumeDef,
    ZFS_DATA_LABEL,
};
use crate::utils::command::CommandRunner;
use crate::utils::error::Result;
use tracing::{info, warn};

/// Mount all partitions according to the layout
/// Handles regular partitions, btrfs subvolume layouts, and ZFS dataset layouts
pub fn mount_partitions(
    cmd: &CommandRunner,
    device: &str,
    layout: &ComputedLayout,
    install_root: &str,
    boot_filesystem: &Filesystem,
) -> Result<()> {
    mount_partitions_inner(cmd, device, layout, install_root, boot_filesystem)
}

fn mount_partitions_inner(
    cmd: &CommandRunner,
    device: &str,
    layout: &ComputedLayout,
    install_root: &str,
    boot_filesystem: &Filesystem,
) -> Result<()> {
    // Check if this layout uses btrfs subvolumes
    if layout.uses_subvolumes() {
        return mount_partitions_with_subvolumes(
            cmd,
            device,
            layout,
            install_root,
            boot_filesystem,
        );
    }

    info!(
        "Mounting {} partitions from {} to {}",
        layout.partitions.len(),
        device,
        install_root
    );

    // Mount each partition, parents before children
    for part in plain_mount_order(layout) {
        let part_path = partition_path(device, part.number);
        let mount_point = part.mount_point.as_ref().unwrap();

        // Btrfs boot: create @boot subvolume and mount with subvol=@boot
        if part.is_boot_fs && *boot_filesystem == Filesystem::Btrfs {
            mount_boot_btrfs_subvolume(cmd, &part_path, install_root)?;
            continue;
        }

        // Construct full mount path
        let full_mount = if mount_point == "/" {
            install_root.to_string()
        } else {
            format!("{}{}", install_root, mount_point)
        };

        // Create mount point directory
        if !cmd.is_dry_run() {
            std::fs::create_dir_all(&full_mount)?;
        }

        info!("Mounting {} to {}", part_path, full_mount);
        cmd.run("mount", &[&part_path, &full_mount])?;
    }

    // Enable swap partitions
    for part in &layout.partitions {
        if part.is_swap {
            let part_path = partition_path(device, part.number);
            info!("Enabling swap on {}", part_path);
            cmd.run("swapon", &[&part_path])?;
        }
    }

    Ok(())
}

/// The partitions of a plain (no subvolume, no LVM, no LUKS) layout in the
/// order they must be mounted: `/` first, then its children, then theirs.
///
/// Swap and unmounted partitions are left out.
pub(crate) fn plain_mount_order(layout: &ComputedLayout) -> Vec<&PartitionDef> {
    let mut order: Vec<&PartitionDef> = layout
        .partitions
        .iter()
        .filter(|p| p.mount_point.is_some() && !p.is_swap)
        .collect();
    order.sort_by_key(|p| mount_depth(p.mount_point.as_deref().unwrap_or("/")));
    order
}

/// Create the data pool and its datasets, then mount everything.
///
/// `rpool` is created on the single ZFS data partition the layout collapsed
/// the data area into, with one dataset per configured mount point. The boot
/// pool, when `/boot` is ZFS, already exists: `format_boot_partition` created
/// it. `/boot` is mounted before the ESP, so `/boot/efi` exists on the boot
/// filesystem that fstab mounts at boot; it is also created on the root
/// dataset underneath, so the ESP still has a mount point if `/boot` is ever
/// missing.
///
/// Every pool this run imported ends up recorded in the target's
/// `zpool.cache`, and the target gets the live system's hostid — the one the
/// pools were created under.
pub fn mount_partitions_zfs(
    cmd: &CommandRunner,
    device: &str,
    layout: &ComputedLayout,
    datasets: &[ZfsDataset],
    boot_filesystem: &Filesystem,
    install_root: &str,
) -> Result<()> {
    info!("Setting up ZFS pools and datasets on {}", device);

    let data_part = layout
        .partitions
        .iter()
        .find(|p| p.name == ZFS_DATA_LABEL)
        .ok_or_else(|| {
            crate::utils::error::DeploytixError::ConfigError(
                "No ZFS data partition found in the layout".to_string(),
            )
        })?;
    let data_path = partition_path(device, data_part.number);

    create_zfs_pool(cmd, &data_path)?;
    create_zfs_datasets(cmd, datasets)?;

    if !cmd.is_dry_run() {
        std::fs::create_dir_all(install_root)?;
    }
    mount_zfs_datasets(cmd, datasets, install_root)?;

    // The ESP's mount point on the root dataset, under wherever /boot mounts.
    if !cmd.is_dry_run() {
        std::fs::create_dir_all(format!("{}/boot/efi", install_root))?;
    }

    // /boot, before the ESP that mounts inside it.
    if *boot_filesystem == Filesystem::Zfs {
        mount_zfs_boot(cmd, install_root)?;
    } else if let Some(boot) = layout.partitions.iter().find(|p| p.is_boot_fs) {
        let boot_dev = partition_path(device, boot.number);
        if *boot_filesystem == Filesystem::Btrfs {
            mount_boot_btrfs_subvolume(cmd, &boot_dev, install_root)?;
        } else {
            cmd.run("mount", &[&boot_dev, &format!("{}/boot", install_root)])?;
        }
    }

    if let Some(efi) = layout.partitions.iter().find(|p| p.is_efi) {
        let efi_dev = partition_path(device, efi.number);
        let efi_mount = format!("{}/boot/efi", install_root);
        if !cmd.is_dry_run() {
            std::fs::create_dir_all(&efi_mount)?;
        }
        cmd.run("mount", &[&efi_dev, &efi_mount])?;
    }

    // The target's identity has to match the pools before its initramfs is
    // built: the hostid the pools were created under, and a cache naming them.
    crate::configure::zfs::copy_hostid(cmd, install_root)?;
    let mut pools = Vec::new();
    if *boot_filesystem == Filesystem::Zfs {
        pools.push(ZFS_BPOOL_NAME.to_string());
    }
    pools.push(ZFS_RPOOL_NAME.to_string());
    crate::configure::zfs::record_pools_in_target(cmd, &pools, install_root)?;

    for part in &layout.partitions {
        if part.is_swap {
            let part_path = partition_path(device, part.number);
            info!("Enabling swap on {}", part_path);
            cmd.run("swapon", &[&part_path])?;
        }
    }

    Ok(())
}

/// Mount partitions for layouts using btrfs subvolumes
/// Creates subvolumes on the ROOT partition and mounts them.
/// When `boot_filesystem` is Btrfs, also creates an @boot subvolume on the
/// separate BOOT partition (format → mount → create subvol → unmount → remount
/// with subvol=@boot).
fn mount_partitions_with_subvolumes(
    cmd: &CommandRunner,
    device: &str,
    layout: &ComputedLayout,
    install_root: &str,
    boot_filesystem: &Filesystem,
) -> Result<()> {
    let subvolumes = layout.subvolumes.as_ref().unwrap();
    info!("Setting up btrfs subvolumes on {} (root partition)", device);

    // Find the root partition, by what it mounts rather than its label
    let root_part = layout
        .partitions
        .iter()
        .find(|p| is_root_partition(p))
        .ok_or_else(|| {
            crate::utils::error::DeploytixError::ConfigError(
                "No ROOT partition found for subvolume layout".to_string(),
            )
        })?;

    let root_path = partition_path(device, root_part.number);

    // Create subvolumes on the ROOT partition
    // This temporarily mounts the raw btrfs, creates subvolumes, then unmounts
    // /run, not /tmp: on a deployed immutable host (dm-verity root) /tmp is
    // inside the read-only image, so an install started from one could not
    // create this mount point at all.
    let temp_mount = crate::utils::paths::runtime_path("btrfs-setup");
    let temp_mount = temp_mount.as_str();
    create_btrfs_subvolumes(cmd, &root_path, subvolumes, temp_mount)?;

    // Now mount the subvolumes to their final locations
    mount_btrfs_subvolumes(cmd, &root_path, subvolumes, install_root)?;

    // Handle BOOT partition — must be mounted before EFI (/boot/efi is inside /boot)
    if let Some(boot_part) = layout.partitions.iter().find(|p| p.is_boot_fs) {
        let boot_path = partition_path(device, boot_part.number);

        if *boot_filesystem == Filesystem::Btrfs {
            // BOOT partition is btrfs: create @boot subvolume, then mount it
            mount_boot_btrfs_subvolume(cmd, &boot_path, install_root)?;
        } else {
            // Non-btrfs boot: plain mount
            let full_mount = format!("{}/boot", install_root);
            if !cmd.is_dry_run() {
                std::fs::create_dir_all(&full_mount)?;
            }
            info!("Mounting {} to {}", boot_path, full_mount);
            cmd.run("mount", &[&boot_path, &full_mount])?;
        }
    }

    // Mount remaining partitions (EFI, swap, and other btrfs data partitions),
    // parents first. Data partitions that carry a per-partition btrfs
    // subvolume (subvolume_name.is_some()) are mounted via `subvol=@name`
    // instead of a raw filesystem mount.
    let mut rest: Vec<&PartitionDef> = layout
        .partitions
        .iter()
        .filter(|p| !is_root_partition(p) && !p.is_boot_fs)
        .collect();
    rest.sort_by_key(|p| mount_depth(p.mount_point.as_deref().unwrap_or("/")));

    for part in rest {
        if part.is_swap {
            let part_path = partition_path(device, part.number);
            info!("Enabling swap on {}", part_path);
            cmd.run("swapon", &[&part_path])?;
        } else if let Some(ref mount_point) = part.mount_point {
            let part_path = partition_path(device, part.number);

            if let Some(ref subvol_name) = part.subvolume_name {
                // Btrfs partition with a dedicated subvolume (plus @log on
                // /var, so logs can be excluded from snapshots of /var).
                let part_subvols = volume_subvolumes(layout, mount_point);
                let temp_mount = crate::utils::paths::runtime_path(&format!(
                    "btrfs-{}",
                    subvol_name.trim_start_matches('@')
                ));
                create_btrfs_subvolumes(cmd, &part_path, &part_subvols, &temp_mount)?;
                mount_btrfs_subvolumes(cmd, &part_path, &part_subvols, install_root)?;
            } else {
                // Non-btrfs (or plain-mount) partition.
                let full_mount = format!("{}{}", install_root, mount_point);
                if !cmd.is_dry_run() {
                    std::fs::create_dir_all(&full_mount)?;
                }
                info!("Mounting {} to {}", part_path, full_mount);
                cmd.run("mount", &[&part_path, &full_mount])?;
            }
        }
    }

    Ok(())
}

/// Setup and mount a btrfs boot partition with an @boot subvolume.
///
/// When the boot filesystem is btrfs, the partition needs a subvolume:
/// 1. Mount the raw btrfs partition to a temporary mountpoint
/// 2. Create the @boot subvolume
/// 3. Unmount from the temporary mountpoint
/// 4. Remount with subvol=@boot at <install_root>/boot
pub fn mount_boot_btrfs_subvolume(
    cmd: &CommandRunner,
    boot_device: &str,
    install_root: &str,
) -> Result<()> {
    info!(
        "Setting up btrfs @boot subvolume on {} for {}",
        boot_device, install_root
    );
    let boot_subvol = vec![SubvolumeDef {
        name: "@boot".to_string(),
        mount_point: "/boot".to_string(),
        mount_options: crate::disk::layouts::BTRFS_MOUNT_OPTIONS.to_string(),
    }];
    let boot_temp = crate::utils::paths::runtime_path("btrfs-boot");
    let boot_temp = boot_temp.as_str();
    create_btrfs_subvolumes(cmd, boot_device, &boot_subvol, boot_temp)?;
    mount_btrfs_subvolumes(cmd, boot_device, &boot_subvol, install_root)?;
    Ok(())
}

/// Unmount all partitions
pub fn unmount_all(cmd: &CommandRunner, install_root: &str) -> Result<()> {
    info!("Unmounting all partitions from {}", install_root);

    // Swap is not touched here: `swapoff -a` would also take the host's own
    // swap away. The installer switches off exactly the swaps it enabled.

    // Get list of mounted filesystems under install_root
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut mount_points: Vec<&str> = mounts
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[1].starts_with(install_root) {
                Some(parts[1])
            } else {
                None
            }
        })
        .collect();

    // Sort by depth (deepest first for proper unmounting)
    mount_points.sort_by_key(|b| std::cmp::Reverse(mount_depth(b)));

    // Unmount each
    for mp in mount_points {
        info!("Unmounting {}", mp);
        if let Err(e) = cmd.run("umount", &[mp]) {
            warn!("Failed to unmount {}: {} (trying lazy unmount)", mp, e);
            if let Err(e2) = cmd.run("umount", &["-l", mp]) {
                warn!("Lazy unmount also failed for {}: {}", mp, e2);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::layouts::partition_types;

    fn part(number: u32, name: &str, mount_point: &str) -> PartitionDef {
        PartitionDef {
            number,
            name: name.to_string(),
            size_mib: 1024,
            type_guid: partition_types::LINUX_FILESYSTEM.to_string(),
            mount_point: Some(mount_point.to_string()),
            is_swap: false,
            is_efi: name == "EFI",
            is_luks: false,
            is_bios_boot: name == "BOOT",
            is_boot_fs: name == "BOOT",
            attributes: None,
            subvolume_name: None,
            pinned: None,
        }
    }

    /// One pool for the whole data area, created on the collapsed ZFS
    /// partition; `/boot` mounted before the ESP inside it.
    #[test]
    fn the_zfs_mount_step_creates_one_rpool_and_mounts_boot_before_the_esp() {
        use crate::utils::command::{recorded_commands, recording_dry_run};
        let mut cfg = crate::config::DeploymentConfig::sample();
        cfg.disk.filesystem = Filesystem::Zfs;
        cfg.disk.boot_filesystem = Filesystem::Ext4;
        cfg.disk.encryption = false;
        cfg.disk.use_lvm_thin = false;
        cfg.disk.partitions = crate::config::default_partitions();
        let layout =
            crate::disk::layouts::compute_layout_from_config(&cfg.disk, 100 * 1024).unwrap();
        let zfs_part = layout
            .partitions
            .iter()
            .find(|p| p.name == ZFS_DATA_LABEL)
            .unwrap()
            .number;
        let datasets = crate::disk::formatting::zfs_datasets(
            cfg.disk.partitions.iter().map(|p| p.mount_point.as_str()),
        );

        let (cmd, rx) = recording_dry_run();
        mount_partitions_zfs(
            &cmd,
            "/dev/sdz",
            &layout,
            &datasets,
            &Filesystem::Ext4,
            "/install",
        )
        .unwrap();
        let cmds = recorded_commands(&rx);

        let creates: Vec<&String> = cmds
            .iter()
            .filter(|c| c.starts_with("zpool create"))
            .collect();
        assert_eq!(creates.len(), 1, "{cmds:#?}");
        assert!(
            creates[0].ends_with(&format!("rpool /dev/sdz{}", zfs_part)),
            "{}",
            creates[0]
        );
        assert!(cmds
            .iter()
            .any(|c| c.contains("zfs create -p -o mountpoint=legacy rpool/usr")));

        let pos = |suffix: &str| {
            cmds.iter()
                .position(|c| c.starts_with("mount ") && c.ends_with(suffix))
                .unwrap_or_else(|| panic!("no mount onto {suffix}: {cmds:#?}"))
        };
        let root = pos("rpool/ROOT /install");
        let boot = pos(" /install/boot");
        let efi = pos(" /install/boot/efi");
        assert!(root < boot && boot < efi, "{cmds:#?}");
        assert!(cmds
            .iter()
            .any(|c| c == "zpool set cachefile=/install/etc/zfs/zpool.cache rpool"));
    }

    /// The layout vec is EFI, BOOT, ROOT — the order every computed layout
    /// uses. Counting slashes put `/` and `/boot` at the same depth and kept
    /// that order, so `/boot` was mounted first and then covered by `/`.
    #[test]
    fn plain_mount_order_mounts_root_before_boot_before_efi() {
        let layout = ComputedLayout {
            partitions: vec![
                part(1, "EFI", "/boot/efi"),
                part(2, "BOOT", "/boot"),
                part(3, "ROOT", "/"),
            ],
            total_mib: 100_000,
            subvolumes: None,
            planned_thin_volumes: None,
        };
        let order: Vec<&str> = plain_mount_order(&layout)
            .iter()
            .map(|p| p.mount_point.as_deref().unwrap())
            .collect();
        assert_eq!(order, vec!["/", "/boot", "/boot/efi"]);
    }

    #[test]
    fn plain_mount_order_puts_root_first_among_siblings() {
        let layout = ComputedLayout {
            partitions: vec![
                part(1, "EFI", "/boot/efi"),
                part(2, "BOOT", "/boot"),
                part(3, "USR", "/usr"),
                part(4, "VAR", "/var"),
                part(5, "ROOT", "/"),
                part(6, "HOME", "/home"),
            ],
            total_mib: 100_000,
            subvolumes: None,
            planned_thin_volumes: None,
        };
        let order: Vec<&str> = plain_mount_order(&layout)
            .iter()
            .map(|p| p.mount_point.as_deref().unwrap())
            .collect();
        assert_eq!(order[0], "/");
        assert_eq!(order.last(), Some(&"/boot/efi"));
    }
}
