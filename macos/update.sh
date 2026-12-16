#!/bin/bash
# Keeps Switchboard up to date on macOS.
#   bash macos/update.sh              check once: pull, build, install and launch
#   bash macos/update.sh --now        same, but also retry a failed build and replace an app in use
#   bash macos/update.sh --install    check every five minutes in the background
#   bash macos/update.sh --uninstall  stop checking
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
repo=$PWD
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export GIT_TERMINAL_PROMPT=0
label=org.software-kvm.Switchboard.update
plist="$HOME/Library/LaunchAgents/$label.plist"
state="$HOME/Library/Application Support/Switchboard/update"
app="$HOME/Applications/Switchboard.app"
old="$state/previous.app"
staged="$state/Switchboard.app"
log="$state/update.log"
build_log="$state/build.log"
now=
# Commits that only touch other files need no new build.
inputs=(src assets Cargo.toml Cargo.lock build.ps1 macos/Info.plist macos/build.sh)

say() {
    echo "$1"
    # Skip repeats, so an idle updater does not grow the log.
    [[ "$(tail -n 1 "$log" 2>/dev/null)" == *"  $1" ]] && return
    { tail -n 200 "$log" 2>/dev/null; echo "$(date '+%Y-%m-%d %H:%M:%S')  $1"; } > "$log.new"
    mv "$log.new" "$log"
}
get() { cat "$state/$1" 2>/dev/null; }
put() { printf '%s\n' "$2" > "$state/$1"; }
clear_build() { [[ -L "$repo/target" ]] || rm -rf "${repo:?}/target"; }
pids() { pgrep -U "$UID" -x Switchboard; }

update_source() {
    local head ready short built
    [[ "$(git branch --show-current)" == main ]] || { say 'Waiting: the project is not on main.'; return; }
    [[ -z "$(git status --porcelain)" ]] || { say 'Waiting: the project has uncommitted changes.'; return; }
    git fetch --quiet origin main 2>/dev/null || { say 'Waiting: GitHub could not be reached.'; return; }
    git merge --ff-only --quiet origin/main >/dev/null 2>&1
    head=$(git rev-parse HEAD)
    [[ "$head" == "$(git rev-parse origin/main)" ]] || { say 'Waiting: local commits are not on GitHub.'; return; }

    ready=$(get staged)
    [[ -n "$ready" ]] || ready=$(get installed)
    if [[ -n "$ready" && ( -d "$app" || -d "$staged" ) ]]; then
        git diff --quiet "$ready" "$head" -- "${inputs[@]}" 2>/dev/null && return
    fi
    [[ -z "$now" && "$(get failed)" == "$head" ]] && return
    pgrep -U "$UID" -x 'cargo|rustc' >/dev/null && { say 'Waiting: another Rust build is running.'; return; }

    short=${head:0:7}
    say "Building $short."
    # Keep the old build until an installed copy exists to fall back on.
    [[ -d "$app" ]] && clear_build
    built=target/release/signed/Switchboard.app
    if ! nice -n 10 bash macos/build.sh > "$build_log" 2>&1 || [[ ! -d "$built" ]]; then
        put failed "$head"
        say "Build $short failed; the current app stays. See $build_log"
        return
    fi
    rm -rf "$staged"
    mv "$built" "$staged" || { say 'Update stopped: could not store the new build.'; return; }
    put staged "$head"
    clear_build
    say "Built $short and cleared the build files."
}

# LaunchServices starts the app, so it outlives this script.
launch() {
    open -n "$app" || return 1
    sleep 8
    pgrep -U "$UID" -f "^$app/Contents/MacOS/Switchboard\$" >/dev/null
}

install_build() {
    local commit short pid
    commit=$(get staged)
    [[ -n "$commit" && -d "$staged" ]] || return 0
    short=${commit:0:7}
    # The app reconnects by itself, so only shared input has to wait. Versions
    # that do not report it cannot reconnect either.
    for pid in $(pids); do
        [[ "$(cat "$state/../activity" 2>/dev/null)" == "idle $pid" ]] && continue
        if [[ -z "$now" ]] && lsof -a -nP -p "$pid" -iTCP -sTCP:ESTABLISHED >/dev/null 2>&1; then
            say "Update $short is ready. It installs when Switchboard is not in use."
            return
        fi
    done
    for pid in $(pids); do kill "$pid" 2>/dev/null; done
    for _ in {1..10}; do pids >/dev/null || break; sleep 0.5; done
    for pid in $(pids); do kill -9 "$pid" 2>/dev/null; done

    mkdir -p "$(dirname "$app")"
    rm -rf "$old"
    if [[ -d "$app" ]]; then mv "$app" "$old" || { say 'Update stopped: could not replace the app.'; return; }; fi
    mv "$staged" "$app" || { say 'Update stopped: could not install the app.'; return; }
    rm -f "$state/staged"
    if launch; then
        put installed "$commit"
        rm -rf "$old"
        clear_build
        say "Installed and launched $short."
        return
    fi
    put failed "$commit"
    if [[ -d "$old" ]]; then
        rm -rf "$app"
        mv "$old" "$app"
        launch
        say "Update $short did not stay open; went back to the previous app."
    else
        say "Update $short did not stay open."
    fi
}

turn_on() {
    mkdir -p "$(dirname "$plist")"
    launchctl bootout "gui/$UID/$label" 2>/dev/null
    rm -f "$plist"
    plutil -create xml1 "$plist" &&
        plutil -insert Label -string "$label" "$plist" &&
        plutil -insert ProgramArguments -json '[]' "$plist" &&
        plutil -insert ProgramArguments.0 -string /bin/bash "$plist" &&
        plutil -insert ProgramArguments.1 -string "$repo/macos/update.sh" "$plist" &&
        plutil -insert StartInterval -integer 300 "$plist" &&
        plutil -insert RunAtLoad -bool true "$plist" &&
        launchctl bootstrap "gui/$UID" "$plist" || { echo 'Could not turn on automatic updates.' >&2; return 1; }
    echo "Checking for updates every five minutes. Log: $log"
}

# In a function, so a pull can replace this file while it runs.
main() {
    mkdir -p "$state"
    case "${1:-}" in
        --install) turn_on; return ;;
        --uninstall)
            launchctl bootout "gui/$UID/$label" 2>/dev/null
            rm -f "$plist"
            echo 'Automatic updates are off. The installed app stays.'
            return ;;
        --now) now=1 ;;
        '') ;;
        *) echo "Unknown option: $1" >&2; return 2 ;;
    esac
    # shlock ignores a lock whose process is gone.
    if ! shlock -f "$state/lock" -p $$; then echo 'An update is already running.'; return; fi
    trap 'rm -f "$state/lock"' EXIT
    update_source
    install_build
}
main "$@"
exit
