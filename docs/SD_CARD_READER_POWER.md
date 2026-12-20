# SD card reader power management

Deploytix installs `/etc/udev/rules.d/60-deploytix-card-reader-power.rules`,
which keeps Realtek PCIe card readers (driver `rtsx_pci`, as on the Lenovo
Legion Go family) and the card in them out of runtime suspend.

## Symptom

The SD card disappears minutes into a session and will not mount again until
reboot. The kernel log shows:

```
mmc0: error -110 doing runtime resume
mmc0: card 59b4 removed
EXT4-fs (mmcblk0p1): shut down requested (2)
Aborting journal on device mmcblk0p1-8.
...
sysfs: cannot create duplicate filename '/fs/ext4/mmcblk0p1'
EXT4-fs (mmcblk0p1): mount failed
```

## Cause

With `power/control = auto` the card autosuspends 3 s after its last I/O and
the reader follows. The reader sometimes fails to resume (`-110`, timeout), so
the card is removed and enumerated again. The mounted filesystem loses its
device mid-I/O and shuts down.

The remount then fails because something still holds the old mount: a Steam
client started before the drop keeps it inside its pressure-vessel container.
Those mounts are locked (the container's mount namespace belongs to an
unprivileged user namespace), so even root cannot unmount them from outside.
The dead ext4 instance stays registered under `mmcblk0p1`, and every new mount
of the same device collides with it. The fix is to close Steam, then
`e2fsck -f` the card and mount it.

## The rule

| Device | Match | Effect |
|---|---|---|
| Reader (PCI) | `SUBSYSTEM=="pci", DRIVER=="rtsx_pci"` | `power/control=on` |
| Card (mmc) | `SUBSYSTEM=="mmc"`, parent `DRIVERS=="rtsx_pci_sdmmc"` | `power/control=on` |

The rule runs on `add|bind|change`: a device's driver is not bound when its
`add` event runs, so the reader's `DRIVER==` match only succeeds on `bind`.
The rule is inert on hardware without an `rtsx_pci` reader, so it is written
on every install (installer step `CardReaderPower`).

Existing installs get it from `deploytix update`: both backends call
`configure::card_reader::refresh` on the set or slot being built, which
rewrites the file from the running binary. It takes effect on the next boot.

## Verify

```
udevadm verify /etc/udev/rules.d/60-deploytix-card-reader-power.rules
cat /sys/bus/pci/drivers/rtsx_pci/*/power/control     # on
cat /sys/bus/mmc/devices/mmc*/power/control           # on
```

Source: `src/configure/system/card_reader.rs`.
