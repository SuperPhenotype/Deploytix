#!/bin/bash
# PreTransaction pacman hook body (deploytix-gamescope-guard.hook).
#
# Lets a gamescope install/upgrade proceed only when deploytix started it:
# `deploytix gamescope` or the Deploytix Update app (immutable::gamescope) on
# an immutable system, deploytix-update-gamescope on a mutable one.  They raise
# the flag file below around their install step; only root can write it.
# Anything else — `yay -Syu`, `yay -S gamescope-git`, a manual `pacman -U` of
# an AUR-built package — is aborted: those builds use the upstream Valve
# source and different meson options, and break the Steam gamescope session
# on Deploytix systems.
#
# The flag lives under /var because on an immutable system this hook runs
# inside the `deploytix update` chroot, which shares the host's /var but gets
# a fresh /run from artix-chroot.  /var survives a reboot, so the flag holds
# the boot id and the PID of the process that raised it, and counts only while
# a deploytix process with that PID is running in this boot: one left behind
# by a crash is ignored.

flag=/var/lib/deploytix/gamescope-update-in-progress
if [[ -r "$flag" ]]; then
    read -r boot pid _ < "$flag" || true
    if [[ "$boot" == "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" &&
          "$pid" =~ ^[0-9]+$ ]] &&
       tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'deploytix'; then
        exit 0
    fi
fi

cat >&2 <<'EOF'
:: gamescope on this system is a Deploytix-managed build (Bazzite fork,
   custom meson options). Replacing it with an AUR or repo build breaks
   the Steam gamescope session (Steam fails to launch in game mode).

   To update gamescope, use "Update gamescope" in the Deploytix Update app,
   or run:

       deploytix-update-gamescope
EOF
exit 1
