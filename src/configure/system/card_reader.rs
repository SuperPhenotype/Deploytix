//! SD card reader power management
//!
//! Ships a udev rule that keeps Realtek PCIe card readers (`rtsx_pci`, as on
//! the Legion Go family) and the card in them out of runtime suspend.
//!
//! Left at the kernel default (`power/control = auto`) the inserted card
//! autosuspends three seconds after its last I/O and the reader follows it.
//! These readers do not always wake again: the kernel logs
//! `mmcN: error -110 doing runtime resume`, drops the card and enumerates it
//! afresh. A filesystem mounted from the card loses its device in the middle
//! of I/O, so ext4 aborts its journal and shuts down. Any process that still
//! holds the old mount (a Steam pressure-vessel container, for one) keeps
//! the dead filesystem registered under the device name, and every later
//! mount of the card fails until that process exits.
//!
//! Holding the card's `power/control` at `on` keeps it awake, and its
//! runtime-PM reference keeps the reader above it awake too. The reader is
//! pinned on as well, so it stays awake while the slot is empty and is
//! already running when a card goes in.
//!
//! The rule matches only devices driven by `rtsx_pci` and is inert on any
//! other hardware, so it is written on every install. Updates rewrite it in
//! the set they build (see [`refresh`]), which is how an install made before
//! the rule existed gets it.

use crate::utils::command::CommandRunner;
use crate::utils::error::Result;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use tracing::{info, warn};

/// Path of the shipped rule, relative to the install root.
pub const RULES_PATH: &str = "etc/udev/rules.d/60-deploytix-card-reader-power.rules";

/// udev rules that keep Realtek PCIe card readers and their cards awake.
const CARD_READER_RULES: &str = r#"# SD card reader power management (installed by Deploytix)
#
# Keeps Realtek PCIe card readers (driver rtsx_pci) and the card in them out
# of runtime suspend. These readers can fail to wake ("mmcN: error -110 doing
# runtime resume"); the card is then dropped and enumerated again, and a
# filesystem mounted from it is shut down in the middle of I/O.

# "bind" as well as "add": a device's driver is not bound yet when its "add"
# event runs, so the DRIVER match below can only succeed on "bind".
ACTION!="add|bind|change", GOTO="deploytix_card_reader_end"

# The reader itself: keep it powered while the slot is empty, so it is
# already running when a card is inserted.
SUBSYSTEM=="pci", DRIVER=="rtsx_pci", TEST=="power/control", ATTR{power/control}="on"

# The inserted card. Its runtime-PM reference also keeps the reader above it
# awake.
SUBSYSTEM=="mmc", SUBSYSTEMS=="platform", DRIVERS=="rtsx_pci_sdmmc", TEST=="power/control", ATTR{power/control}="on"

LABEL="deploytix_card_reader_end"
"#;

/// Write the card reader udev rule into `install_root`.
pub fn install(cmd: &CommandRunner, install_root: &str) -> Result<()> {
    if cmd.is_dry_run() {
        println!("  [dry-run] Would write /{}", RULES_PATH);
        return Ok(());
    }

    let rules_path = Path::new(install_root).join(RULES_PATH);
    if let Some(parent) = rules_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&rules_path, CARD_READER_RULES)?;
    fs::set_permissions(&rules_path, fs::Permissions::from_mode(0o644))?;
    info!("  Written udev rule: /{}", RULES_PATH);
    Ok(())
}

/// Rewrite the rule in the set an update is building.
///
/// Every transaction does this, so a deploytix update that changes the rule,
/// or an install that predates it, gets the current rule on its next boot.
/// Best-effort: a missing udev rule is a reason to warn, not to discard the
/// set.
pub fn refresh(cmd: &CommandRunner, target: &str) {
    if let Err(e) = install(cmd, target) {
        warn!("  Could not write /{}: {}", RULES_PATH, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both rules must hold `power/control` at `on`, and only on devices of
    /// the Realtek PCIe driver family.
    #[test]
    fn rules_pin_runtime_pm_on_for_rtsx_only() {
        assert_eq!(
            CARD_READER_RULES
                .matches(r#"ATTR{power/control}="on""#)
                .count(),
            2
        );
        assert!(CARD_READER_RULES.contains(r#"DRIVER=="rtsx_pci""#));
        assert!(CARD_READER_RULES.contains(r#"DRIVERS=="rtsx_pci_sdmmc""#));
        for line in CARD_READER_RULES
            .lines()
            .filter(|l| l.contains("ATTR{power/control}"))
        {
            assert!(line.contains("rtsx_pci"), "rule not scoped to rtsx: {line}");
        }
    }

    /// `DRIVER==` is unset on a device's `add` event; the rule must also
    /// run on `bind`, or the reader itself is never matched.
    #[test]
    fn rules_run_on_bind() {
        assert!(CARD_READER_RULES.contains(r#"ACTION!="add|bind|change""#));
    }

    /// Both the `GOTO` and its `LABEL` must be present or udev refuses to
    /// load the whole file.
    #[test]
    fn the_goto_has_a_matching_label() {
        assert!(CARD_READER_RULES.contains(r#"GOTO="deploytix_card_reader_end""#));
        assert!(CARD_READER_RULES.contains(r#"LABEL="deploytix_card_reader_end""#));
    }

    /// The rule must land at the documented path inside the install root,
    /// world-readable so udev can load it, and a refresh must overwrite an
    /// outdated copy.
    #[test]
    fn install_and_refresh_write_the_rule_into_the_target_root() {
        let root =
            std::env::temp_dir().join(format!("deploytix-card-reader-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let root_str = root.to_string_lossy().to_string();
        let path = root.join(RULES_PATH);

        let cmd = CommandRunner::new(false);
        install(&cmd, &root_str).expect("install");
        assert_eq!(
            fs::read_to_string(&path).expect("rule written"),
            CARD_READER_RULES
        );
        let mode = fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);

        fs::write(&path, "# outdated\n").expect("overwrite");
        refresh(&cmd, &root_str);
        assert_eq!(
            fs::read_to_string(&path).expect("rule rewritten"),
            CARD_READER_RULES
        );

        let _ = fs::remove_dir_all(&root);
    }

    /// A dry run must not touch the target.
    #[test]
    fn dry_run_writes_nothing() {
        let root =
            std::env::temp_dir().join(format!("deploytix-card-reader-dry-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cmd = CommandRunner::new(true);
        install(&cmd, &root.to_string_lossy()).expect("dry run");
        assert!(!root.join(RULES_PATH).exists());
    }
}
