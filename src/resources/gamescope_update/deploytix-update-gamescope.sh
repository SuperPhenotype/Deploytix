#!/usr/bin/env bash
# deploytix-update-gamescope — update the Deploytix gamescope
#
# gamescope on Deploytix systems is the Deploytix fork (Bazzite's handheld
# patches on Valve's gamescope) built with a specific set of meson options
# (see /usr/share/deploytix/gamescope/PKGBUILD).  Updating it through the AUR
# replaces it with the upstream Valve build, compiled with different options,
# which breaks the Steam gamescope session (Steam fails to launch in game mode).
#
# This tool is the only supported way to update gamescope on a Deploytix
# system: a pacman PreTransaction hook (deploytix-gamescope-guard) aborts any
# gamescope install/upgrade not initiated by this script.  Each run:
#
#   1. fetches the fork's branch and Valve's master into a source cache;
#   2. merges Valve's new commits into the fork's branch.  A merge git cannot
#      complete on its own (the fork's patches and Valve's changes touch the
#      same lines) stops the update: nothing is built or installed, and the
#      conflicting files are listed for a manual merge;
#   3. builds the package with the canonical PKGBUILD (the same meson options
#      every time) from that merged source;
#   4. tests the built package before installing it: its gamescope, with its
#      own Vulkan layer, runs a Vulkan client off-screen (headless backend)
#      until the client has presented its frames.  A build that fails this is
#      not installed;
#   5. installs it;
#   6. pushes the merge to the fork, so the fork's branch always holds what is
#      installed.  A push that fails (no credentials for the fork) is reported
#      and retried on the next run; the installed build is unaffected.
#
# ── Immutable installs ──────────────────────────────────────────────────────
# On an immutable deployment (immutable_root = true, either the btrfs
# snapshot-set backend or the LVM A/B dm-verity backend) / and /usr are
# read-only, so pacman cannot install anything into the running system.  This
# script detects that and adapts:
#
#   * the package is installed with `deploytix update <pkgfile>`, which builds
#     a new snapshot set / inactive slot and takes effect on the next reboot,
#     instead of `pacman -U` against the live root;
#   * build dependencies are never installed on the fly — they cannot be — so
#     missing ones are reported with the `deploytix update` command that adds
#     them, rather than failing deep inside makepkg.
#
# git, makepkg and the test only write to the user's cache under $HOME, which
# is a shared writable subvolume on both backends.
#
# Usage:
#   deploytix-update-gamescope [--check] [--force] [--pause]
#
#   --check   Only report whether an update is available (exit 0 = update
#             available, exit 10 = already up to date); merge, build and
#             install nothing.
#   --force   Rebuild and reinstall even if already at the latest commit.
#   --pause   Wait for Enter before exiting, so the result stays readable in
#             a terminal window that closes on exit (the menu entry uses it).
#
# Every run except --check writes its output to
# ~/.cache/deploytix/gamescope-update.log as well.
#
# Exit status 3 means Valve's changes conflict with the fork's patches.

set -euo pipefail

PKGNAME="gamescope-git"
PKGBUILD_SRC="/usr/share/deploytix/gamescope/PKGBUILD"
GUARD_FLAG="/run/deploytix/gamescope-update-in-progress"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/deploytix"
BUILD_DIR="$CACHE_DIR/gamescope-update"
LOG="$CACHE_DIR/gamescope-update.log"
SRC_DIR="$CACHE_DIR/gamescope-src"
REMOTE="https://github.com/SuperPhenotype/gamescope.git"
BRANCH="gamescope-ba"
UPSTREAM="https://github.com/ValveSoftware/gamescope.git"
UPSTREAM_BRANCH="master"

# A credential prompt would hang a run started from the application menu;
# fail the network step instead and report it.
export GIT_TERMINAL_PROMPT=0

# Immutable-backend markers.  These are the same signals deploytix itself
# dispatches on: immutable::update::ensure_immutable() checks the pairing
# marker, immutable::lvm_ab::detect() checks the slot state file.
PAIR_MARKER="/.deploytix-pair"
LVM_AB_STATE="/boot/deploytix-slots.conf"

msg()  { printf '\033[1;34m==>\033[0m \033[1m%s\033[0m\n' "$*"; }
msg2() { printf '  \033[1;32m->\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==> WARNING:\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m==> ERROR:\033[0m %s\n' "$*" >&2; }

usage() {
    cat <<'EOF'
Usage: deploytix-update-gamescope [--check] [--force] [--pause]

Merges Valve's latest gamescope changes into the Deploytix fork, builds it
with the exact meson options used at install time, tests the build, installs
it, and pushes the merge to the fork. A merge with conflicts stops the update
before anything is built or installed.
Do NOT update gamescope through the AUR — that build breaks the Steam
gamescope session.

On an immutable installation the rebuilt package is installed with
`deploytix update`, so it becomes active on the next reboot.

Options:
  --check   Only report whether an update is available (exit 0 = update
            available, exit 10 = already up to date); change nothing.
  --force   Rebuild and reinstall even if already at the latest commit.
  --pause   Wait for Enter before exiting.
  --help    Show this help.
EOF
}

CHECK_ONLY=0
FORCE=0
PAUSE=0
for arg in "$@"; do
    case "$arg" in
        --check) CHECK_ONLY=1 ;;
        --force) FORCE=1 ;;
        --pause) PAUSE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) err "unknown option: $arg"; usage >&2; exit 2 ;;
    esac
done

# ── Exit handling ───────────────────────────────────────────────────────────
# One handler for every exit path: it drops the guard flag if it is raised
# (see the install step), states how the run ended, and with --pause waits
# for Enter so a terminal opened from the menu doesn't close on the result.
GUARD_RAISED=0
on_exit() {
    local rc=$?
    if (( GUARD_RAISED )); then
        sudo rm -f "$GUARD_FLAG" || true
        GUARD_RAISED=0
    fi
    if (( ! CHECK_ONLY )); then
        echo
        if (( rc == 0 )); then
            msg "Finished."
        else
            err "The gamescope update did not complete (exit $rc). The installed gamescope is unchanged."
        fi
        msg2 "Log: $LOG"
    fi
    if (( PAUSE )); then
        printf '\nPress Enter to close this window.'
        { read -r _ < /dev/tty; } 2>/dev/null || true
    fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if (( ! CHECK_ONLY )); then
    mkdir -p "$CACHE_DIR"
    exec > >(tee "$LOG") 2>&1
fi

# ── Immutable detection ─────────────────────────────────────────────────────
# Either backend marker means the running / and /usr are read-only and pacman
# must not be pointed at them.  A read-only /usr without a marker is treated as
# immutable too: whatever put it there, `pacman -U` would fail against it.
is_immutable() {
    [[ -e "$PAIR_MARKER" || -e "$LVM_AB_STATE" ]] && return 0
    local opts
    opts="$(findmnt -no OPTIONS --target /usr 2>/dev/null || true)"
    [[ ",$opts," == *,ro,* ]]
}

IMMUTABLE=0
if is_immutable; then
    IMMUTABLE=1
fi

# Packages that must already be installed, because on an immutable system we
# cannot add them mid-build.  Reports them all at once with the command that
# installs them, rather than failing one at a time.
#
# $@ = package names.  Returns 1 (and prints guidance) if any are unsatisfied.
require_preinstalled() {
    local missing
    # `pacman -T` prints the arguments it cannot satisfy, one per line, and
    # exits 127 when there is at least one.  Anything else is a real error.
    missing="$(pacman -T "$@" 2>/dev/null || true)"
    [[ -z "$missing" ]] && return 0

    err "missing build prerequisites on a read-only system:"
    printf '      %s\n' $missing >&2
    err ""
    err "This is an immutable installation, so they cannot be installed into"
    err "the running system.  Add them transactionally and reboot first:"
    err ""
    err "    sudo deploytix update ${missing//$'\n'/ }"
    err "    sudo reboot"
    err ""
    err "then run deploytix-update-gamescope again."
    return 1
}

if [[ $EUID -eq 0 ]]; then
    err "run as a regular user — makepkg refuses to run as root."
    err "sudo is invoked internally for dependency sync and package install."
    exit 1
fi

if [[ ! -r "$PKGBUILD_SRC" ]]; then
    err "canonical PKGBUILD not found at $PKGBUILD_SRC"
    err "this system does not appear to be a Deploytix gaming deployment."
    exit 1
fi

# git is needed for the merge and by makepkg to fetch sources.
if ! command -v git >/dev/null; then
    if (( IMMUTABLE )); then
        require_preinstalled git || exit 1
    else
        msg "git is not installed; installing it (sudo)..."
        sudo pacman -S --needed --noconfirm git
    fi
fi

# ── Source cache: the fork's branch with Valve's changes merged in ───────────
SRC_GIT=(git -C "$SRC_DIR")
ORIGIN_REF="refs/remotes/origin/$BRANCH"
UPSTREAM_REF="refs/remotes/upstream/$UPSTREAM_BRANCH"

# Brings the cache to the fork's branch and fetches Valve's master beside it.
# A merge an earlier run made but could not push is kept, as long as the fork
# has not moved since; otherwise the fork's branch wins and the merge is
# simply made again.
sync_source() {
    if [[ ! -d "$SRC_DIR/.git" ]]; then
        msg "Cloning $REMOTE..."
        rm -rf "$SRC_DIR"
        mkdir -p "$CACHE_DIR"
        git clone --quiet --branch "$BRANCH" "$REMOTE" "$SRC_DIR"
    fi
    "${SRC_GIT[@]}" remote set-url origin "$REMOTE"
    if ! "${SRC_GIT[@]}" remote get-url upstream >/dev/null 2>&1; then
        "${SRC_GIT[@]}" remote add upstream "$UPSTREAM"
    fi
    "${SRC_GIT[@]}" remote set-url upstream "$UPSTREAM"

    msg "Fetching $REMOTE ($BRANCH) and $UPSTREAM ($UPSTREAM_BRANCH)..."
    if ! "${SRC_GIT[@]}" fetch --quiet origin "+refs/heads/$BRANCH:$ORIGIN_REF" ||
       ! "${SRC_GIT[@]}" fetch --quiet upstream "+refs/heads/$UPSTREAM_BRANCH:$UPSTREAM_REF"; then
        err "could not fetch gamescope sources (network down?)"
        exit 1
    fi

    # Clear anything an interrupted run left behind.
    "${SRC_GIT[@]}" merge --abort >/dev/null 2>&1 || true
    local start="$ORIGIN_REF"
    if "${SRC_GIT[@]}" rev-parse --verify -q "refs/heads/$BRANCH" >/dev/null &&
       "${SRC_GIT[@]}" merge-base --is-ancestor "$ORIGIN_REF" "refs/heads/$BRANCH"; then
        start="refs/heads/$BRANCH"
    fi
    "${SRC_GIT[@]}" checkout --quiet --force -B "$BRANCH" "$start"
    "${SRC_GIT[@]}" reset --quiet --hard
    "${SRC_GIT[@]}" clean -ffdq
}

# Number of Valve commits the branch does not have yet.
upstream_pending() {
    "${SRC_GIT[@]}" rev-list --count "HEAD..$UPSTREAM_REF"
}

# Merges Valve's new commits.  Exits with status 3, leaving the cache as it
# was, when git cannot complete the merge on its own.
merge_upstream() {
    local pending="$1"
    msg "Merging $pending new commit(s) from Valve's gamescope..."
    local ident=()
    if [[ -z "$("${SRC_GIT[@]}" config user.email || true)" ]]; then
        ident=(-c "user.name=Deploytix gamescope updater" -c "user.email=deploytix@localhost")
    fi
    if "${SRC_GIT[@]}" "${ident[@]}" merge --quiet --no-ff --no-edit \
           -m "Merge ValveSoftware/gamescope $UPSTREAM_BRANCH into $BRANCH" "$UPSTREAM_REF" \
           >/dev/null 2>&1; then
        msg2 "Merged cleanly: $("${SRC_GIT[@]}" rev-parse --short HEAD)"
        return 0
    fi
    local conflicts
    conflicts="$("${SRC_GIT[@]}" diff --name-only --diff-filter=U || true)"
    "${SRC_GIT[@]}" merge --abort >/dev/null 2>&1 || true
    err "Valve's changes conflict with the fork's patches; gamescope was not changed."
    if [[ -n "$conflicts" ]]; then
        err "Conflicting files:"
        printf '      %s\n' $conflicts >&2
    fi
    err ""
    err "Merge $UPSTREAM ($UPSTREAM_BRANCH) into $REMOTE ($BRANCH) by hand,"
    err "push it, and run deploytix-update-gamescope again."
    exit 3
}

# Pushes a merge the fork does not have yet.  Never fails the run: the build
# is already installed, and the merge stays in the cache for the next run.
publish_merge() {
    if "${SRC_GIT[@]}" merge-base --is-ancestor HEAD "$ORIGIN_REF"; then
        return 0
    fi
    msg "Pushing the merge to $REMOTE ($BRANCH)..."
    if "${SRC_GIT[@]}" push --quiet origin "$BRANCH:refs/heads/$BRANCH"; then
        "${SRC_GIT[@]}" update-ref "$ORIGIN_REF" HEAD
        msg2 "The fork's $BRANCH now matches the installed build."
    else
        warn "could not push to $REMOTE (no write access or network down)."
        warn "The merge is kept in $SRC_DIR and pushed on the next run."
    fi
}

installed_ver="$(pacman -Q "$PKGNAME" 2>/dev/null | awk '{print $2}' || true)"
if [[ -n "$installed_ver" ]]; then
    msg2 "Installed: $PKGNAME $installed_ver"
else
    msg2 "$PKGNAME is not currently installed"
fi

sync_source
pending="$(upstream_pending)"
if (( pending > 0 )) && ! (( CHECK_ONLY )); then
    merge_upstream "$pending"
    pending=0
fi

# pkgver embeds `git rev-parse --short HEAD`, whose width follows core.abbrev
# and grows with the object count.  Compare against the installed hash's own
# length rather than assuming 7, so the check keeps working as the repo grows.
installed_hash="${installed_ver#*.}"   # r2513.754b539-1 -> 754b539-1
installed_hash="${installed_hash%%-*}" #                 -> 754b539
abbrev_len="${#installed_hash}"
(( abbrev_len >= 7 && abbrev_len <= 40 )) || abbrev_len=7
head_full="$("${SRC_GIT[@]}" rev-parse HEAD)"
head_short="${head_full:0:abbrev_len}"
msg2 "Source: $BRANCH at $head_short"

up_to_date=0
if [[ -n "$installed_ver" && "$installed_hash" == "$head_short" ]] && (( pending == 0 )); then
    up_to_date=1
fi

if (( CHECK_ONLY )); then
    if (( up_to_date )); then
        msg "gamescope is up to date ($installed_ver)"
        exit 10
    fi
    if (( pending > 0 )); then
        msg "gamescope update available: $pending new commit(s) from Valve to merge"
    else
        msg "gamescope update available ($BRANCH: $head_short)"
    fi
    exit 0
fi

if (( up_to_date )) && ! (( FORCE )); then
    msg "gamescope is already built from the latest commit ($head_short); nothing to do."
    msg2 "Use --force to rebuild anyway."
    publish_merge
    exit 0
fi

# Checked after --check (a read-only query needs none of this) but before the
# build, so a misconfigured system fails in a second rather than after a
# full gamescope compile.
if (( IMMUTABLE )) && ! command -v deploytix >/dev/null; then
    err "immutable system detected but the 'deploytix' binary is not on PATH."
    err "it is required to install packages transactionally; cannot continue."
    exit 1
fi

# The pre-install test runs a Vulkan client under the new gamescope.
TEST_DEPS=(vulkan-tools libarchive)

# ── Build with the canonical PKGBUILD (exact same meson options) ─────────────
msg "Building gamescope from $BRANCH ($head_short) with the Deploytix build configuration..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
cp "$PKGBUILD_SRC" "$BUILD_DIR/PKGBUILD"
cd "$BUILD_DIR"

# The PKGBUILD builds from the fork on GitHub unless pointed elsewhere; point it
# at the merged cache, so what is built is what was merged.
export DEPLOYTIX_GAMESCOPE_SOURCE="file://$SRC_DIR"

if (( IMMUTABLE )); then
    # No dependency syncing is possible against a read-only /usr, so check the
    # full set up front and hand back one actionable command.  base-devel is a
    # group rather than a package, so its members that makepkg actually needs
    # are listed explicitly.
    msg "Verifying build prerequisites (read-only system, nothing will be installed)..."
    mapfile -t pkgbuild_deps < <(
        bash -c 'source "$1"; printf "%s\n" "${depends[@]}" "${makedepends[@]}"' \
             _ "$BUILD_DIR/PKGBUILD"
    )
    require_preinstalled \
        binutils fakeroot gcc make patch \
        "${pkgbuild_deps[@]}" "${TEST_DEPS[@]}" || exit 1
    msg2 "All build prerequisites present."

    # --syncdeps would shell out to `pacman -S`; deps are verified above.
    makepkg --force --cleanbuild --noconfirm
else
    # base-devel is assumed present by makepkg (AUR convention) but is not
    # guaranteed on every deployment; --needed makes this a no-op when it is.
    msg2 "Ensuring build and test prerequisites..."
    sudo pacman -S --needed --noconfirm base-devel "${TEST_DEPS[@]}"

    # --syncdeps pulls makedepends via sudo pacman; --cleanbuild guarantees a
    # pristine srcdir so stale build artifacts can never leak into the package.
    makepkg --syncdeps --force --cleanbuild --noconfirm
fi

# BUILD_DIR was wiped above, so any package here is from this run.  Exclude
# split debug packages in case makepkg.conf has OPTIONS=(debug).
pkgfile="$(find "$BUILD_DIR" -maxdepth 1 -name "${PKGNAME}-*.pkg.tar.*" \
           ! -name "*-debug-*" | head -n1)"
if [[ -z "$pkgfile" ]]; then
    err "makepkg completed but no ${PKGNAME} package was produced in $BUILD_DIR"
    exit 1
fi

# ── Test the package before installing it ────────────────────────────────────
# gamescope and its Vulkan layer talk over a private protocol that changes
# between versions, so the test runs the package's gamescope with the
# package's own layer (the installed one may be older).  VK_IMPLICIT_LAYER_PATH
# replaces the loader's implicit-layer search, so no other layer is loaded.
# vkcube exits 0 once it has presented its frames; a gamescope that cannot
# start, a layer that cannot create a swapchain, or frames that never complete
# all fail the test (the last by the timeout).
smoke_test() {
    local root="$BUILD_DIR/test-root" layers="$BUILD_DIR/test-layers"
    local manifest="VkLayer_FROG_gamescope_wsi.x86_64.json" log="$BUILD_DIR/test.log"
    rm -rf "$root" "$layers"
    mkdir -p "$root" "$layers"
    bsdtar -xf "$pkgfile" -C "$root" usr
    sed "s#\"library_path\": *\"/usr/lib/#\"library_path\": \"$root/usr/lib/#" \
        "$root/usr/share/vulkan/implicit_layer.d/$manifest" > "$layers/$manifest"
    if ! grep -q "\"$root/usr/lib/" "$layers/$manifest"; then
        err "the package's Vulkan layer manifest has an unexpected library path."
        return 1
    fi

    local rc=0
    timeout 90 env -u WAYLAND_DISPLAY -u DISPLAY \
        PATH="$root/usr/bin:$PATH" VK_IMPLICIT_LAYER_PATH="$layers" \
        "$root/usr/bin/gamescope" --backend headless -W 1280 -H 800 -r 60 \
        -- vkcube --c 300 > "$log" 2>&1 || rc=$?
    if (( rc != 0 )); then
        if (( rc == 124 )); then
            err "the test client did not finish under the new gamescope within 90 seconds."
        else
            err "the new gamescope failed its test (exit $rc)."
        fi
        err "Last lines of $log:"
        tail -n 15 "$log" >&2 || true
        return 1
    fi
    return 0
}

msg "Testing the build (off-screen Vulkan client under the new gamescope)..."
if ! smoke_test; then
    err "the new build was not installed; the current gamescope is unchanged."
    exit 1
fi
msg2 "Test passed."

# ── Install — raise the guard flag so the pacman hook lets this through ──────
# The flag must never outlive this script: if it lingered (e.g. Ctrl-C while
# pacman is waiting or running), the guard hook would wave through the AUR
# gamescope installs it exists to block.  The EXIT trap removes it on every
# exit path (on_exit); the INT/TERM traps convert those signals into an exit
# so the EXIT trap is guaranteed to run.  (/run is tmpfs, so even an unkillable
# SIGKILL leaves the flag behind only until reboot.)
#
# On an immutable system the guard hook runs inside the chroot that
# `deploytix update` sets up; deploytix binds the host's /run/deploytix into it
# (immutable::HOST_RUNTIME_BINDS), so the flag below is visible there and the
# transaction is let through.
msg "Installing $(basename "$pkgfile")..."
sudo mkdir -p "$(dirname "$GUARD_FLAG")"
GUARD_RAISED=1
sudo touch "$GUARD_FLAG"
rc=0
if (( IMMUTABLE )); then
    # Builds a new snapshot set (btrfs) or inactive slot (LVM A/B), installs
    # into it with `pacman -U`, and repoints the boot pointer.  The running
    # system is untouched; a failure discards the half-built set.
    sudo deploytix update "$pkgfile" || rc=$?
else
    sudo pacman -U --noconfirm "$pkgfile" || rc=$?
fi
sudo rm -f "$GUARD_FLAG"
GUARD_RAISED=0
if (( rc != 0 )); then
    if (( IMMUTABLE )); then
        err "deploytix update failed (exit $rc); the running system is unchanged."
    else
        err "pacman -U failed (exit $rc); the previous gamescope remains installed."
    fi
    exit "$rc"
fi

publish_merge

# Step out of BUILD_DIR before removing it, or every subshell below inherits a
# deleted cwd and bash warns about getcwd.
cd /
rm -rf "$BUILD_DIR"
if (( IMMUTABLE )); then
    msg "gamescope update staged successfully."
    msg2 "Reboot to activate it (roll back with \`deploytix rollback\` if needed)."
else
    msg "gamescope updated successfully: $(pacman -Q "$PKGNAME")"
    msg2 "Restart the gamescope session (or reboot) to pick up the new build."
fi
