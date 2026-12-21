//! Partition layout definitions and sizing calculations
//!
//! Ported from Disk-Populater.sh
//!
//! Layouts define the *partition table* only. Storage features (encryption,
//! LVM thin, subvolumes) are applied as layers by the installer pipeline.

use crate::config::{CustomPartitionEntry, DiskConfig, Filesystem, SwapType};
use crate::disk::detection::get_ram_mib;
use crate::utils::error::{DeploytixError, Result};

/// GPT partition type GUIDs
#[allow(dead_code)]
pub mod partition_types {
    pub const EFI: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    pub const BIOS_BOOT: &str = "21686148-6449-6E6F-744E-656564454649";
    pub const LINUX_SWAP: &str = "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F";
    pub const LINUX_ROOT_X86_64: &str = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709";
    pub const LINUX_USR_X86_64: &str = "8484680C-9521-48C6-9C11-B0720656F69E";
    pub const LINUX_VAR: &str = "4D21B016-B534-45C2-A9FB-5C16E091FD2D";
    pub const LINUX_HOME: &str = "933AC7E1-2EB4-4F13-B844-0E14E2AEF915";
    pub const LINUX_FILESYSTEM: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
    /// "Solaris /usr & Apple ZFS" (`BF01`), the type OpenZFS gives a vdev.
    pub const ZFS: &str = "6A898CC3-1DD2-11B2-99A6-080020736631";
}

/// GPT label of the single partition a ZFS layout's data area collapses into.
pub const ZFS_DATA_LABEL: &str = "ZFS";

/// Btrfs subvolume definition
#[derive(Debug, Clone)]
pub struct SubvolumeDef {
    /// Subvolume name (e.g., "@", "@home")
    pub name: String,
    /// Mount point (e.g., "/", "/home")
    pub mount_point: String,
    /// Mount options
    pub mount_options: String,
}

/// Mount options for btrfs data subvolumes.
///
/// No `defaults`: it is an fstab placeholder, not a mount option. These
/// strings end up on the kernel command line too — grub-btrfs copies a
/// snapshot's fstab options into `rootflags=` — and the kernel refuses a
/// `rootflags=defaults,...` it does not understand (grub-btrfs issue 405),
/// so snapshot menu entries could not boot.
pub const BTRFS_MOUNT_OPTIONS: &str = "noatime,compress=zstd";

/// Create standard btrfs subvolume definitions
/// Following the common convention: @=root, @home, @usr, @var, @log
pub fn standard_subvolumes() -> Vec<SubvolumeDef> {
    let default_opts = BTRFS_MOUNT_OPTIONS.to_string();
    vec![
        SubvolumeDef {
            name: "@".to_string(),
            mount_point: "/".to_string(),
            mount_options: default_opts.clone(),
        },
        SubvolumeDef {
            name: "@home".to_string(),
            mount_point: "/home".to_string(),
            mount_options: default_opts.clone(),
        },
        SubvolumeDef {
            name: "@usr".to_string(),
            mount_point: "/usr".to_string(),
            mount_options: default_opts.clone(),
        },
        SubvolumeDef {
            name: "@var".to_string(),
            mount_point: "/var".to_string(),
            mount_options: default_opts.clone(),
        },
        SubvolumeDef {
            name: "@log".to_string(),
            mount_point: "/var/log".to_string(),
            mount_options: default_opts,
        },
    ]
}

/// Create btrfs subvolume definitions for a multi-volume encrypted container.
///
/// Unlike `standard_subvolumes()` (which places all subvolumes on a single
/// ROOT partition), multi-volume layouts distribute subvolumes across
/// separate encrypted containers:
/// - Root: @ (→ /)
/// - Usr:  @usr (→ /usr)
/// - Var:  @var (→ /var), @log (→ /var/log)
/// - Home: @home (→ /home)
pub fn multi_volume_subvolumes(volume_name: &str) -> Vec<SubvolumeDef> {
    let default_opts = BTRFS_MOUNT_OPTIONS.to_string();
    match volume_name {
        "Root" => vec![SubvolumeDef {
            name: "@".to_string(),
            mount_point: "/".to_string(),
            mount_options: default_opts,
        }],
        "Var" => vec![
            SubvolumeDef {
                name: "@var".to_string(),
                mount_point: "/var".to_string(),
                mount_options: default_opts.clone(),
            },
            SubvolumeDef {
                name: "@log".to_string(),
                mount_point: "/var/log".to_string(),
                mount_options: default_opts,
            },
        ],
        other => {
            let name_lower = other.to_lowercase();
            vec![SubvolumeDef {
                name: format!("@{}", name_lower),
                mount_point: format!("/{}", name_lower),
                mount_options: default_opts,
            }]
        }
    }
}

/// An exact on-disk extent carried over from a partition table that already
/// exists, rather than computed by the sequential allocator.
///
/// A recovery install preserves the HOME partition by pinning it: the new
/// table is written with this partition's original start and length, byte
/// for byte, so rewriting the table is a no-op for that partition's
/// contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedExtent {
    /// First LBA, from the existing table.
    pub start_sector: u64,
    /// Length in sectors, from the existing table.
    pub size_sectors: u64,
    /// The partition's original GPT UUID, carried over so anything that
    /// resolves it by PARTUUID keeps working across the reinstall.
    pub part_uuid: Option<String>,
}

impl PinnedExtent {
    /// One past the last sector of this extent.
    pub fn end_sector(&self) -> u64 {
        self.start_sector + self.size_sectors
    }
}

/// Whether two half-open sector ranges share any sector.
pub fn extents_overlap(a_start: u64, a_size: u64, b_start: u64, b_size: u64) -> bool {
    a_start < b_start + b_size && b_start < a_start + a_size
}

/// A single partition definition
#[derive(Debug, Clone)]
pub struct PartitionDef {
    /// Partition number (1-based)
    pub number: u32,
    /// Partition name/label
    pub name: String,
    /// Size in MiB (0 = remainder of disk)
    pub size_mib: u64,
    /// GPT type GUID
    pub type_guid: String,
    /// Mount point (e.g., "/", "/boot", etc.)
    pub mount_point: Option<String>,
    /// Whether this is a swap partition
    pub is_swap: bool,
    /// Whether this is the EFI partition
    pub is_efi: bool,
    /// Whether this is a LUKS container partition
    pub is_luks: bool,
    /// Whether this is a BIOS Boot partition
    pub is_bios_boot: bool,
    /// Whether this is a BIOS FileSystem Partition
    pub is_boot_fs: bool,
    /// Additional attributes (e.g., LegacyBIOSBootable)
    pub attributes: Option<String>,
    /// Btrfs subvolume name for this partition (e.g. "@" for root, "@usr" for /usr).
    /// When Some, a subvolume is created on this btrfs partition and it is mounted via
    /// `subvol=<name>` instead of as a raw filesystem.
    /// Set unconditionally for all data partitions when the filesystem is btrfs.
    pub subvolume_name: Option<String>,
    /// When set, this partition is preserved from an existing table: the
    /// sfdisk script emits this exact extent instead of placing the
    /// partition sequentially, and the partition is not wiped or formatted.
    pub pinned: Option<PinnedExtent>,
}

/// Planned thin volume definition (saved when LVM thin collapses partitions)
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PlannedThinVolume {
    /// Volume name (e.g., "root", "home")
    pub name: String,
    /// Virtual size string for lvcreate (e.g., "50G")
    pub virtual_size: String,
    /// Mount point (e.g., "/", "/home")
    pub mount_point: String,
}

/// Computed partition layout for a specific disk
#[derive(Debug, Clone)]
pub struct ComputedLayout {
    pub partitions: Vec<PartitionDef>,
    pub total_mib: u64,
    /// Btrfs subvolumes (None for layouts without subvolumes)
    pub subvolumes: Option<Vec<SubvolumeDef>>,
    /// When LVM thin is applied, the data partitions are collapsed into a
    /// single LVM PV partition and the original volumes are stored here
    /// as planned thin volumes.
    #[allow(dead_code)]
    pub planned_thin_volumes: Option<Vec<PlannedThinVolume>>,
}

impl ComputedLayout {
    /// Check if this layout uses btrfs subvolumes
    pub fn uses_subvolumes(&self) -> bool {
        self.subvolumes.is_some() && !self.subvolumes.as_ref().unwrap().is_empty()
    }

    /// Check if this layout has LVM thin provisioning
    #[allow(dead_code)]
    pub fn uses_lvm_thin(&self) -> bool {
        self.planned_thin_volumes.is_some()
    }
}

/// System partition sizes
pub const EFI_MIB: u64 = 512;
pub const BOOT_MIB: u64 = 2048;

/// Swap limits
const SWAP_MIN_MIB: u64 = 4096; // 4 GiB
const SWAP_MAX_MIB: u64 = 20480; // 20 GiB

/// Alignment in MiB
const ALIGN_MIB: u64 = 4;

/// Align value down to alignment boundary
fn floor_align(value: u64, align: u64) -> u64 {
    (value / align) * align
}

/// Clamp value between min and max
fn clamp(value: u64, min: u64, max: u64) -> u64 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

/// Calculate swap size based on RAM
fn calculate_swap_mib(ram_mib: u64) -> u64 {
    let swap = 2 * ram_mib;
    floor_align(clamp(swap, SWAP_MIN_MIB, SWAP_MAX_MIB), ALIGN_MIB)
}

/// Nesting depth of a mount point: `/` is 0, `/boot` and `/usr` are 1,
/// `/boot/efi` and `/var/log` are 2.
///
/// Every mount sort keys on this. Counting slashes instead puts `/` and
/// `/boot` at the same depth (both contain one), and a stable sort then mounts
/// them in layout order — EFI, BOOT, then the data partitions — so `/boot` was
/// mounted before `/` covered it, and the kernel, initramfs and `grub.cfg`
/// landed on the root filesystem instead of the boot partition fstab mounts.
pub fn mount_depth(mount_point: &str) -> usize {
    let trimmed = mount_point.trim_matches('/');
    if trimmed.is_empty() {
        0
    } else {
        trimmed.split('/').filter(|c| !c.is_empty()).count()
    }
}

/// Get all LUKS partition definitions from layout
pub fn get_luks_partitions(layout: &ComputedLayout) -> Vec<&PartitionDef> {
    layout.partitions.iter().filter(|p| p.is_luks).collect()
}

/// True for the partition carrying `/`.
///
/// Keyed by mount point, never by label alone: a custom layout may call its
/// root partition anything. Subvolume layouts clear the root partition's
/// `mount_point` (it mounts via `subvol=@`), and mark it with
/// `subvolume_name = "@"` instead, so it stays identifiable. The `ROOT`
/// label is only a fallback for a partition whose mount point was cleared by
/// something that did not leave that mark.
pub fn is_root_partition(part: &PartitionDef) -> bool {
    match part.mount_point.as_deref() {
        Some(mp) => mp == "/",
        None => {
            part.subvolume_name.as_deref() == Some("@")
                || (part.name.eq_ignore_ascii_case("ROOT")
                    && !part.is_efi
                    && !part.is_boot_fs
                    && !part.is_swap)
        }
    }
}

/// Where a data partition is mounted in the installed system: `/` for the
/// root partition (whose `mount_point` a subvolume layout clears), its own
/// `mount_point` otherwise.
pub fn data_mount_point(part: &PartitionDef) -> Option<String> {
    if is_root_partition(part) {
        Some("/".to_string())
    } else {
        part.mount_point.clone()
    }
}

/// Name of the LUKS volume for a data volume at `mount_point` labelled
/// `label`: its `Crypt-<name>` mapper, crypttab entry and keyfile
/// (`crypt<name>.key`) all derive from it.
///
/// Keyed by mount point for the volumes the boot path knows by name — `/` is
/// always `Root`, `/home` always `Home` — so a root labelled `System` still
/// opens as `Crypt-Root`, and a `/home` labelled `USERS` is still mounted at
/// `/home`. Other volumes take the title-cased label.
pub fn luks_volume_name_for(mount_point: Option<&str>, label: &str) -> String {
    match mount_point {
        Some("/") => "Root".to_string(),
        Some("/usr") => "Usr".to_string(),
        Some("/var") => "Var".to_string(),
        Some("/home") => "Home".to_string(),
        _ => {
            let lower = label.to_lowercase();
            let mut chars = lower.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        }
    }
}

/// [`luks_volume_name_for`] for a partition of a computed layout.
pub fn luks_volume_name(part: &PartitionDef) -> String {
    luks_volume_name_for(data_mount_point(part).as_deref(), &part.name)
}

/// The btrfs subvolumes a data volume carries, and where each is mounted.
///
/// The root volume carries whatever the layout planned for it: just `@` when
/// the other mount points have volumes of their own, the full standard set
/// (`@`, `@home`, `@usr`, `@var`, `@log`) when `/` is the only one. Any other
/// volume carries one subvolume for its own mount point, keeping the full
/// path (`/var/lib/machines` stays `/var/lib/machines`), plus `@log` on
/// `/var`.
pub fn volume_subvolumes(layout: &ComputedLayout, mount_point: &str) -> Vec<SubvolumeDef> {
    let opts = BTRFS_MOUNT_OPTIONS.to_string();
    if mount_point == "/" {
        return layout
            .subvolumes
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                vec![SubvolumeDef {
                    name: "@".to_string(),
                    mount_point: "/".to_string(),
                    mount_options: opts.clone(),
                }]
            });
    }
    let mut svols = vec![SubvolumeDef {
        name: mount_point_to_subvol_name(mount_point),
        mount_point: mount_point.to_string(),
        mount_options: opts.clone(),
    }];
    if mount_point == "/var" {
        svols.push(SubvolumeDef {
            name: "@log".to_string(),
            mount_point: "/var/log".to_string(),
            mount_options: opts,
        });
    }
    svols
}

/// Derive the btrfs subvolume name for a given mount point.
///
/// Convention: `@` for root, `@<last-component>` for everything else.
/// Examples: "/" → "@", "/usr" → "@usr", "/home" → "@home", "/var/log" → "@log"
pub fn mount_point_to_subvol_name(mount_point: &str) -> String {
    if mount_point == "/" {
        "@".to_string()
    } else {
        let component = mount_point
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("data");
        format!("@{}", component)
    }
}

/// Compute partition layout from user-defined entries.
///
/// Always prepends EFI + Boot. Swap is prepended only when
/// `use_swap_partition` is true. User entries follow as data partitions.
/// Exactly one entry may have `size_mib = 0` (remainder of disk).
pub fn compute_layout_from_entries(
    disk_mib: u64,
    encryption: bool,
    use_swap_partition: bool,
    entries: &[CustomPartitionEntry],
) -> Result<ComputedLayout> {
    let ram_mib = get_ram_mib();
    let swap_mib = if use_swap_partition {
        calculate_swap_mib(ram_mib)
    } else {
        0
    };

    // Validate: at most one remainder partition
    let remainder_count = entries.iter().filter(|e| e.size_mib == 0).count();
    if remainder_count > 1 {
        return Err(DeploytixError::ConfigError(
            "Only one custom partition may specify size_mib = 0 (remainder)".to_string(),
        ));
    }

    // Calculate reserved space for system partitions
    let reserved_mib = EFI_MIB + BOOT_MIB + swap_mib;

    // Calculate total fixed size from user entries
    let fixed_total: u64 = entries.iter().map(|e| e.size_mib).sum();

    // Validate disk has enough space
    let min_required = reserved_mib + fixed_total + if remainder_count == 0 { 0 } else { 1024 }; // 1GiB minimum for remainder
    if disk_mib < min_required {
        return Err(DeploytixError::DiskTooSmall {
            size_mib: disk_mib,
            required_mib: min_required,
        });
    }

    // Build system partitions
    let mut partitions = vec![
        PartitionDef {
            number: 1,
            name: "EFI".to_string(),
            size_mib: EFI_MIB,
            type_guid: partition_types::EFI.to_string(),
            mount_point: Some("/boot/efi".to_string()),
            is_swap: false,
            is_efi: true,
            is_luks: false,
            is_bios_boot: false,
            is_boot_fs: false,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        },
        PartitionDef {
            number: 2,
            name: "BOOT".to_string(),
            size_mib: BOOT_MIB,
            type_guid: partition_types::LINUX_FILESYSTEM.to_string(),
            mount_point: Some("/boot".to_string()),
            is_swap: false,
            is_efi: false,
            is_luks: false,
            is_bios_boot: true,
            is_boot_fs: true,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        },
    ];

    let mut next_part_num: u32 = 3;

    // Optional swap partition
    if use_swap_partition {
        partitions.push(PartitionDef {
            number: next_part_num,
            name: "SWAP".to_string(),
            size_mib: swap_mib,
            type_guid: partition_types::LINUX_SWAP.to_string(),
            mount_point: None,
            is_swap: true,
            is_efi: false,
            is_luks: false,
            is_bios_boot: false,
            is_boot_fs: false,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        });
        next_part_num += 1;
    }

    // Add user-defined partitions
    for entry in entries {
        let label = entry.effective_label();
        let is_luks = entry.is_encrypted(encryption);

        // Determine GPT type GUID based on mount point
        let type_guid = match entry.mount_point.as_str() {
            "/" => partition_types::LINUX_ROOT_X86_64,
            "/usr" => partition_types::LINUX_USR_X86_64,
            "/var" => partition_types::LINUX_VAR,
            "/home" => partition_types::LINUX_HOME,
            _ => partition_types::LINUX_FILESYSTEM,
        }
        .to_string();

        // Align size (remainder stays 0)
        let size_mib = if entry.size_mib > 0 {
            floor_align(entry.size_mib, ALIGN_MIB)
        } else {
            0
        };

        partitions.push(PartitionDef {
            number: next_part_num,
            name: label,
            size_mib,
            type_guid,
            mount_point: Some(entry.mount_point.clone()),
            is_swap: false,
            is_efi: false,
            is_luks,
            is_bios_boot: false,
            is_boot_fs: false,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        });
        next_part_num += 1;
    }

    Ok(ComputedLayout {
        partitions,
        total_mib: disk_mib,
        subvolumes: None,
        planned_thin_volumes: None,
    })
}

/// Whether a btrfs layout puts every subvolume on the root partition: true
/// when `/` is the only data partition, which is what makes
/// `compute_layout_from_config` plan the full standard set (`@usr` included)
/// on it. Read by the initramfs builder too, so the `usr` hook follows the
/// layout actually computed rather than the `use_subvolumes` flag.
pub fn btrfs_root_only(disk_config: &DiskConfig) -> bool {
    disk_config.filesystem == Filesystem::Btrfs
        && disk_config.partitions.iter().all(|p| p.mount_point == "/")
}

/// Whether the layout for `disk_config` mounts a separate `/usr` — its own
/// partition, or `@usr` on a root-only btrfs layout — which the initramfs
/// must mount before it hands over to `/sbin/init` (Artix is usr-merged).
pub fn separate_usr(disk_config: &DiskConfig) -> bool {
    disk_config
        .partitions
        .iter()
        .any(|p| p.mount_point == "/usr")
        || btrfs_root_only(disk_config)
}

/// Compute partition layout for a disk from a `DiskConfig`.
///
/// The layout defines the partition table only. Encryption flags (`is_luks`)
/// are applied as a post-processing step so that the same layout function
/// works regardless of whether encryption is enabled.
///
/// When `use_lvm_thin` is true, `apply_lvm_thin_to_layout` is called
/// automatically to collapse data partitions into a single LVM PV.
pub fn compute_layout_from_config(
    disk_config: &DiskConfig,
    disk_mib: u64,
) -> Result<ComputedLayout> {
    let use_swap_partition = disk_config.swap_type == SwapType::Partition;

    let mut layout = compute_layout_from_entries(
        disk_mib,
        disk_config.encryption,
        use_swap_partition,
        &disk_config.partitions,
    )?;

    // Encryption flags on data partitions are already set, per entry, by
    // compute_layout_from_entries (`CustomPartitionEntry::is_encrypted`): on
    // by default under global encryption, off for an entry that says
    // `encryption = false`. Nothing here may force them back on. When LVM
    // thin is active, encryption is applied to the single LVM PV partition
    // by apply_lvm_thin_to_layout instead.

    // Apply btrfs subvolumes unconditionally when the filesystem is btrfs.
    //
    // Each data partition gets its own named subvolume (e.g. "@" for root,
    // "@usr" for /usr, "@var" for /var, "@home" for /home).  The boot
    // partition always gets "@boot" via `mount_boot_btrfs_subvolume` when
    // `boot_filesystem == Btrfs` (which is derived automatically).
    //
    // When the layout has only a ROOT partition and no other data partitions,
    // `standard_subvolumes()` is used so that @home / @usr / @var / @log all
    // live inside a single btrfs filesystem — the traditional single-device
    // subvolume layout.  When separate data partitions exist (the default),
    // each partition receives exactly one subvolume so that snapshots and
    // rollbacks can be applied per-partition without interference.
    if disk_config.filesystem == Filesystem::Btrfs {
        if btrfs_root_only(disk_config) {
            // Single-partition layout: all subvolumes live on ROOT.
            layout.subvolumes = Some(standard_subvolumes());
        } else {
            // Multi-partition layout: ROOT gets only "@"; every other data
            // partition gets its own "@<name>" subvolume.
            layout.subvolumes = Some(vec![SubvolumeDef {
                name: "@".to_string(),
                mount_point: "/".to_string(),
                mount_options: BTRFS_MOUNT_OPTIONS.to_string(),
            }]);
            let default_opts = BTRFS_MOUNT_OPTIONS.to_string();
            for part in &mut layout.partitions {
                if part.is_efi || part.is_boot_fs || part.is_swap || part.is_bios_boot {
                    continue;
                }
                if let Some(ref mp) = part.mount_point.clone() {
                    if mp != "/" {
                        part.subvolume_name = Some(mount_point_to_subvol_name(mp));
                        // For /var, also record @log under the same partition
                        // subvolume (handled at mount time via separate SubvolumeDef).
                        let _ = default_opts.as_str(); // suppress unused warning
                    }
                }
            }
        }

        // Clear the ROOT partition's mount_point so it is mounted via its
        // subvolume rather than as a raw filesystem, and mark it with `@` so
        // it stays identifiable whatever it is labelled.
        for part in &mut layout.partitions {
            if part.mount_point.as_deref() == Some("/") && !part.is_efi && !part.is_boot_fs {
                part.mount_point = None;
                part.subvolume_name = Some("@".to_string());
            }
        }
    }

    // Apply LVM thin: collapse data partitions into a single LVM PV
    if disk_config.use_lvm_thin {
        layout = apply_lvm_thin_to_layout(layout, disk_config.encryption)?;
    }

    // ZFS: collapse data partitions into the single vdev of `rpool`. The
    // configured mount points become datasets of that pool (see
    // `formatting::zfs_datasets`), so the pool spans the whole data area
    // instead of the 20 GiB the ROOT entry asked for.
    if disk_config.filesystem == Filesystem::Zfs && !disk_config.use_lvm_thin {
        layout = apply_zfs_to_layout(layout);
    }

    Ok(layout)
}

/// Name of the thin LV mounted at `/`.
///
/// LVs are named after their partition's label (`os` for a `/` labelled
/// `OS`), so the root LV is found by mount point. `root` when the layout
/// has no thin volumes planned.
pub fn root_thin_volume_name(layout: &ComputedLayout) -> String {
    layout
        .planned_thin_volumes
        .as_ref()
        .and_then(|vols| vols.iter().find(|v| v.mount_point == "/"))
        .map(|v| v.name.clone())
        .unwrap_or_else(|| "root".to_string())
}

/// Replace a layout's data partitions with one ZFS partition that takes the
/// rest of the disk.
///
/// System partitions (EFI, boot, swap) are kept as they are.
pub fn apply_zfs_to_layout(layout: ComputedLayout) -> ComputedLayout {
    let mut partitions: Vec<PartitionDef> = layout
        .partitions
        .into_iter()
        .filter(|p| p.is_efi || p.is_boot_fs || p.is_swap || p.is_bios_boot)
        .collect();

    let number = partitions.iter().map(|p| p.number).max().unwrap_or(0) + 1;
    partitions.push(PartitionDef {
        number,
        name: ZFS_DATA_LABEL.to_string(),
        size_mib: 0,
        type_guid: partition_types::ZFS.to_string(),
        mount_point: None,
        is_swap: false,
        is_efi: false,
        is_luks: false,
        is_bios_boot: false,
        is_boot_fs: false,
        attributes: None,
        subvolume_name: None,
        pinned: None,
    });

    ComputedLayout {
        partitions,
        total_mib: layout.total_mib,
        subvolumes: None,
        planned_thin_volumes: None,
    }
}

/// Transform a layout by collapsing data partitions into a single LVM PV partition.
///
/// System partitions (EFI, Boot, Swap) are preserved. Data partitions are
/// removed from the partition table and recorded as `planned_thin_volumes`
/// to be created as thin LVs inside the LVM PV.
pub fn apply_lvm_thin_to_layout(
    layout: ComputedLayout,
    encryption: bool,
) -> Result<ComputedLayout> {
    // Separate system partitions from data partitions
    let mut system_parts: Vec<PartitionDef> = Vec::new();
    let mut planned_volumes: Vec<PlannedThinVolume> = Vec::new();

    for part in layout.partitions {
        if part.is_efi || part.is_boot_fs || part.is_swap || part.is_bios_boot {
            system_parts.push(part);
        } else {
            // Data partition: convert to a planned thin volume.
            // mount_point may be Some("/home") or None (cleared by subvolumes
            // for the ROOT partition).  Derive the mount point from the name
            // when it has been cleared.
            let mount_point =
                data_mount_point(&part).unwrap_or_else(|| format!("/{}", part.name.to_lowercase()));

            // Convert data partition sizes to virtual thin volume sizes
            let virtual_size = if part.size_mib == 0 {
                // Remainder partition gets a generous virtual size
                "200G".to_string()
            } else if part.size_mib >= 1024 {
                format!("{}G", part.size_mib / 1024)
            } else {
                format!("{}M", part.size_mib)
            };

            planned_volumes.push(PlannedThinVolume {
                name: part.name.to_lowercase(),
                virtual_size,
                mount_point,
            });
        }
    }

    // Determine next partition number after system partitions
    let next_part_num = system_parts.iter().map(|p| p.number).max().unwrap_or(0) + 1;

    // Add the LVM PV partition (takes remainder of disk)
    system_parts.push(PartitionDef {
        number: next_part_num,
        name: "LVM".to_string(),
        size_mib: 0, // Remainder
        type_guid: partition_types::LINUX_FILESYSTEM.to_string(),
        mount_point: None,
        is_swap: false,
        is_efi: false,
        is_luks: encryption, // Only LUKS-encrypted when encryption is enabled
        is_bios_boot: false,
        is_boot_fs: false,
        attributes: None,
        subvolume_name: None,
        pinned: None,
    });

    Ok(ComputedLayout {
        partitions: system_parts,
        total_mib: layout.total_mib,
        // Each thin LV is its own filesystem, formatted and mounted whole: no
        // `@` is ever created on them. Carrying the btrfs subvolume plan over
        // kept `uses_subvolumes()` true, and the unencrypted GRUB path then
        // booted with `rootflags=subvol=@` — a subvolume that does not exist.
        subvolumes: None,
        planned_thin_volumes: Some(planned_volumes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Pure math helpers ────────────────────────────────────────────────────

    fn part(name: &str, mount_point: Option<&str>) -> PartitionDef {
        PartitionDef {
            number: 1,
            name: name.to_string(),
            size_mib: 0,
            type_guid: partition_types::LINUX_FILESYSTEM.to_string(),
            mount_point: mount_point.map(|s| s.to_string()),
            is_swap: false,
            is_efi: false,
            is_luks: false,
            is_bios_boot: false,
            is_boot_fs: false,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        }
    }

    fn lvm_btrfs_disk(encryption: bool) -> crate::config::DiskConfig {
        let mut c = crate::config::DeploymentConfig::sample();
        c.disk.filesystem = Filesystem::Btrfs;
        c.disk.use_lvm_thin = true;
        c.disk.encryption = encryption;
        c.disk.partitions = crate::config::default_partitions();
        c.disk
    }

    /// LVs are whole filesystems; nothing creates `@` on them.
    #[test]
    fn lvm_thin_on_btrfs_has_no_subvolume_plan() {
        for encryption in [false, true] {
            let layout =
                compute_layout_from_config(&lvm_btrfs_disk(encryption), 100 * 1024).unwrap();
            assert!(!layout.uses_subvolumes(), "encryption = {encryption}");
            assert!(layout.partitions.iter().all(|p| p.subvolume_name.is_none()));
            assert!(layout.uses_lvm_thin());
        }
    }

    /// The regression: `apply_encryption_flags` set `is_luks` on every data
    /// partition after the entries had already decided, so an entry's
    /// `encryption = false` was silently overwritten.
    #[test]
    fn a_partition_that_opts_out_of_encryption_stays_plain() {
        let mut c = crate::config::DeploymentConfig::sample();
        c.disk.encryption = true;
        c.disk.use_lvm_thin = false;
        c.disk.partitions = crate::config::default_partitions();
        c.disk.partitions.push(crate::config::CustomPartitionEntry {
            mount_point: "/srv".into(),
            label: None,
            size_mib: 4096,
            encryption: Some(false),
        });
        let layout = compute_layout_from_config(&c.disk, 200 * 1024).unwrap();
        let srv = layout
            .partitions
            .iter()
            .find(|p| p.mount_point.as_deref() == Some("/srv"))
            .unwrap();
        assert!(!srv.is_luks);
        for mp in ["/usr", "/var", "/home"] {
            let p = layout
                .partitions
                .iter()
                .find(|p| p.mount_point.as_deref() == Some(mp))
                .unwrap();
            assert!(p.is_luks, "{mp} keeps the global default");
        }
    }

    #[test]
    fn the_root_lv_is_found_by_mount_point_not_label() {
        let mut c = crate::config::DeploymentConfig::sample();
        c.disk.use_lvm_thin = true;
        c.disk.encryption = false;
        c.disk.partitions = crate::config::default_partitions();
        c.disk.partitions[0].label = Some("OS".into());
        let layout = compute_layout_from_config(&c.disk, 100 * 1024).unwrap();
        assert_eq!(root_thin_volume_name(&layout), "os");
        let planned = layout.planned_thin_volumes.as_ref().unwrap();
        assert!(planned
            .iter()
            .any(|v| v.name == "os" && v.mount_point == "/"));
    }

    #[test]
    fn mount_depth_treats_root_as_zero() {
        assert_eq!(mount_depth("/"), 0);
        assert_eq!(mount_depth("/boot"), 1);
        assert_eq!(mount_depth("/usr"), 1);
        assert_eq!(mount_depth("/boot/efi"), 2);
        assert_eq!(mount_depth("/var/log"), 2);
        assert_eq!(mount_depth("/var/lib/machines/"), 3);
        assert_eq!(mount_depth(""), 0);
    }

    #[test]
    fn is_root_partition_matches_mount_point_or_label() {
        // Raw (non-subvolume) layout: mount_point identifies root.
        assert!(is_root_partition(&part("ROOT", Some("/"))));
        // Custom label, mount_point still present.
        assert!(is_root_partition(&part("SYSTEM", Some("/"))));
        // Subvolume layout clears mount_point; the label is the only handle.
        assert!(is_root_partition(&part("ROOT", None)));
        assert!(is_root_partition(&part("root", None)), "case-insensitive");

        assert!(!is_root_partition(&part("HOME", Some("/home"))));
        assert!(!is_root_partition(&part("USR", None)));
    }

    /// A subvolume layout clears root's mount point and marks it with `@`;
    /// that mark is the handle, whatever the label.
    #[test]
    fn is_root_partition_identifies_a_custom_labelled_subvolume_root() {
        let mut p = part("SYSTEM", None);
        p.subvolume_name = Some("@".to_string());
        assert!(is_root_partition(&p));
        // A /home labelled ROOT is not root: the mount point decides.
        assert!(!is_root_partition(&part("ROOT", Some("/home"))));
    }

    fn btrfs_disk(labels: &[(&str, &str)]) -> crate::config::DiskConfig {
        let mut c = crate::config::DeploymentConfig::sample();
        c.disk.filesystem = Filesystem::Btrfs;
        c.disk.use_lvm_thin = false;
        c.disk.encryption = false;
        for (mp, label) in labels {
            if let Some(e) = c.disk.partitions.iter_mut().find(|e| e.mount_point == *mp) {
                e.label = Some(label.to_string());
            }
        }
        c.disk
    }

    #[test]
    fn a_btrfs_root_labelled_system_is_still_the_root() {
        let disk = btrfs_disk(&[("/", "System")]);
        let layout = compute_layout_from_config(&disk, 100 * 1024).unwrap();
        let roots: Vec<_> = layout
            .partitions
            .iter()
            .filter(|p| is_root_partition(p))
            .collect();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].name, "System");
        assert_eq!(data_mount_point(roots[0]).as_deref(), Some("/"));
    }

    #[test]
    fn luks_volume_names_follow_the_mount_point() {
        assert_eq!(luks_volume_name_for(Some("/"), "System"), "Root");
        assert_eq!(luks_volume_name_for(Some("/home"), "USERS"), "Home");
        assert_eq!(luks_volume_name_for(Some("/opt"), "OPT"), "Opt");
        assert_eq!(
            luks_volume_name_for(Some("/var/lib/machines"), "MACHINES"),
            "Machines"
        );
    }

    #[test]
    fn volume_subvolumes_keep_the_full_mount_path() {
        let layout = make_layout(vec![]);
        let sv = volume_subvolumes(&layout, "/var/lib/machines");
        assert_eq!(sv.len(), 1);
        assert_eq!(sv[0].mount_point, "/var/lib/machines");
        assert_eq!(sv[0].name, "@machines");
        let var: Vec<_> = volume_subvolumes(&layout, "/var")
            .into_iter()
            .map(|s| s.mount_point)
            .collect();
        assert_eq!(var, vec!["/var", "/var/log"]);
    }

    /// Root-only layouts plan the whole standard set on the root volume.
    #[test]
    fn the_root_volume_carries_the_layouts_subvolume_plan() {
        let mut layout = make_layout(vec![]);
        layout.subvolumes = Some(standard_subvolumes());
        let mps: Vec<String> = volume_subvolumes(&layout, "/")
            .into_iter()
            .map(|s| s.mount_point)
            .collect();
        assert!(mps.contains(&"/usr".to_string()) && mps.contains(&"/home".to_string()));
    }

    #[test]
    fn btrfs_mount_options_do_not_contain_defaults() {
        for sv in standard_subvolumes() {
            assert!(
                !sv.mount_options.split(',').any(|o| o == "defaults"),
                "{}",
                sv.mount_options
            );
        }
        let layout = make_layout(vec![]);
        for sv in volume_subvolumes(&layout, "/var") {
            assert!(!sv.mount_options.split(',').any(|o| o == "defaults"));
        }
    }

    #[test]
    fn floor_align_rounds_down_to_nearest_multiple() {
        assert_eq!(floor_align(0, 4), 0);
        assert_eq!(floor_align(3, 4), 0);
        assert_eq!(floor_align(4, 4), 4);
        assert_eq!(floor_align(7, 4), 4);
        assert_eq!(floor_align(1023, 1024), 0);
        assert_eq!(floor_align(1024, 1024), 1024);
        assert_eq!(floor_align(2047, 1024), 1024);
        assert_eq!(floor_align(2048, 1024), 2048);
    }

    #[test]
    fn clamp_returns_value_within_range() {
        assert_eq!(clamp(50, 0, 100), 50);
        assert_eq!(clamp(0, 10, 100), 10, "below min should clamp up");
        assert_eq!(clamp(200, 0, 100), 100, "above max should clamp down");
        assert_eq!(clamp(0, 0, 100), 0, "equal to min should be unchanged");
        assert_eq!(clamp(100, 0, 100), 100, "equal to max should be unchanged");
    }

    #[test]
    fn calculate_swap_mib_doubles_ram_within_bounds() {
        // 512 MiB RAM -> 2*512 = 1024, below SWAP_MIN_MIB (4096), so clamped up
        let small = calculate_swap_mib(512);
        assert_eq!(small, floor_align(SWAP_MIN_MIB, ALIGN_MIB));

        // 8 GiB RAM -> 2*8192 = 16384, within bounds
        let typical = calculate_swap_mib(8192);
        assert_eq!(typical, floor_align(16384, ALIGN_MIB));

        // 64 GiB RAM -> 2*65536 = 131072, above SWAP_MAX_MIB (20480), clamped down
        let large = calculate_swap_mib(65536);
        assert_eq!(large, floor_align(SWAP_MAX_MIB, ALIGN_MIB));
    }

    #[test]
    fn calculate_swap_mib_result_is_always_aligned() {
        for ram in [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            let swap = calculate_swap_mib(ram);
            assert_eq!(
                swap % ALIGN_MIB,
                0,
                "swap for RAM={} must be 4 MiB aligned",
                ram
            );
        }
    }

    // ── Layout query helpers ─────────────────────────────────────────────────

    fn make_partition(number: u32, name: &str, is_luks: bool) -> PartitionDef {
        PartitionDef {
            number,
            name: name.to_string(),
            size_mib: 1024,
            type_guid: String::new(),
            mount_point: Some(format!("/{}", name.to_lowercase())),
            is_swap: false,
            is_efi: false,
            is_luks,
            is_bios_boot: false,
            is_boot_fs: false,
            attributes: None,
            subvolume_name: None,
            pinned: None,
        }
    }

    fn make_layout(partitions: Vec<PartitionDef>) -> ComputedLayout {
        ComputedLayout {
            total_mib: 100_000,
            partitions,
            subvolumes: None,
            planned_thin_volumes: None,
        }
    }

    #[test]
    fn get_luks_partitions_returns_only_encrypted_partitions() {
        let layout = make_layout(vec![
            make_partition(1, "EFI", false),
            make_partition(2, "ROOT", true),
            make_partition(3, "HOME", true),
        ]);
        let luks = get_luks_partitions(&layout);
        assert_eq!(luks.len(), 2);
        assert!(luks.iter().all(|p| p.is_luks));
        assert_eq!(luks[0].name, "ROOT");
        assert_eq!(luks[1].name, "HOME");
    }

    #[test]
    fn get_luks_partitions_empty_when_no_encryption() {
        let layout = make_layout(vec![
            make_partition(1, "EFI", false),
            make_partition(2, "ROOT", false),
        ]);
        assert!(get_luks_partitions(&layout).is_empty());
    }

    #[test]
    fn standard_subvolumes_includes_root_and_home() {
        let svols = standard_subvolumes();
        let mounts: Vec<&str> = svols.iter().map(|s| s.mount_point.as_str()).collect();
        assert!(mounts.contains(&"/"), "must include root subvolume");
        assert!(mounts.contains(&"/home"), "must include /home subvolume");
        assert!(mounts.contains(&"/usr"), "must include /usr subvolume");
        assert!(!svols.is_empty());
    }

    #[test]
    fn standard_subvolumes_each_have_non_empty_fields() {
        for sv in standard_subvolumes() {
            assert!(!sv.name.is_empty(), "subvolume name must not be empty");
            assert!(
                sv.mount_point.starts_with('/'),
                "mount_point must start with /"
            );
            assert!(
                !sv.mount_options.is_empty(),
                "mount_options must not be empty"
            );
        }
    }
}

/// Print layout summary
pub fn print_layout_summary(layout: &ComputedLayout) {
    println!("\nPartition layout (total: {} MiB):", layout.total_mib);
    println!("{:<6} {:<10} {:>10} {:<20}", "NUM", "NAME", "SIZE", "MOUNT");
    println!("{}", "-".repeat(50));

    for part in &layout.partitions {
        let size_str = if part.size_mib == 0 {
            "remainder".to_string()
        } else {
            format!("{} MiB", part.size_mib)
        };

        println!(
            "{:<6} {:<10} {:>10} {:<20}",
            part.number,
            part.name,
            size_str,
            part.mount_point.as_deref().unwrap_or("-")
        );
    }
    println!();
}
