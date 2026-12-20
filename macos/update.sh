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
# The app's own folder, where it looks for requests.
requests="$HOME/Library/Application Support/Switchboard"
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
drop() { rm -f "$state/$1"; }
# Only the installed app is ever asked to quit, never a copy from elsewhere.
pids() { pgrep -U "$UID" -f "^$app/Contents/MacOS/Switchboard\$"; }
elsewhere() {
    local pid path
    for pid in $(pgrep -U "$UID" -x '[Ss]witchboard'); do
        path=$(ps -o comm= -p "$pid")
        [[ -z "$path" || "$path" == "$app/Contents/MacOS/Switchboard" ]] || { echo "$path"; return; }
    done
}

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
    drop staged
    rm -rf "$staged"
    mv "$built" "$staged" || { say 'Update stopped: could not store the new build.'; return; }
    put staged "$head"
    clear_build
    say "Built $short and cleared the build files."
}

# Succeeds if the app took the request, which it shows by deleting the file.
request() {
    local file="$requests/$1.$2"
    : > "$file" || return 1
    for _ in {1..40}; do
        [[ -e "$file" ]] || return 0
        kill -0 "$2" 2>/dev/null || break
        sleep 0.25
    done
    # rm fails if the app took the request just now, so only one side wins.
    ! rm "$file" 2>/dev/null
}

# LaunchServices starts the app, so it outlives this script.
launch() {
    open -n "$app" || return 1
    for _ in {1..60}; do
        sleep 0.25
        pids >/dev/null && return 0
    done
    return 1
}

# Waits up to $2 seconds for a process to end.
ended() {
    local i
    for ((i = 0; i < $2 * 4; i++)); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.25
    done
    return 1
}

# Fails if the app is in use. The app decides, so input cannot be shared meanwhile.
stop_app() {
    local pid verb=quit
    [[ -n "$now" ]] && verb=quitnow
    for pid in $(pids); do
        if ! request "$verb" "$pid" && kill -0 "$pid" 2>/dev/null; then
            # In use, stuck, or a version that does not know requests.
            [[ -z "$now" ]] && lsof -a -nP -p "$pid" -iTCP -sTCP:ESTABLISHED >/dev/null 2>&1 && return 1
            kill "$pid" 2>/dev/null
        fi
        ended "$pid" 10 || { kill -9 "$pid" 2>/dev/null; ended "$pid" 5; }
    done
    return 0
}

# Succeeds if the new app still runs and answers after half a minute.
works() {
    local pid alive
    pids >/dev/null || launch || return 1
    pid=$(pids | head -n 1)
    [[ -n "$pid" ]] || return 1
    ended "$pid" 3 && return 1
    alive="$requests/alive.$pid"
    : > "$alive"
    if ended "$pid" 27; then
        # The app removes the file when the user quits it.
        ! rm "$alive" 2>/dev/null
        return
    fi
    rm -f "$alive"
    request check "$pid"
}

# Keeps the new app if it works. Otherwise goes back to the previous one.
confirm_build() {
    local commit=$1 short=${1:0:7} pid
    if works; then
        put installed "$commit"
        drop installing
        rm -rf "$old"
        clear_build
        say "Installed and launched $short."
        return
    fi
    put failed "$commit"
    for pid in $(pids); do kill -9 "$pid" 2>/dev/null; ended "$pid" 5; done
    if [[ ! -d "$old" ]]; then
        drop installing
        say "Update $short did not work, and there is no previous app."
        return
    fi
    if ! { rm -rf "$app" && mv "$old" "$app"; }; then
        say "Update $short did not work, and the previous app could not be put back yet."
        return
    fi
    if launch; then say "Update $short did not work; went back to the previous app."
    else say "Update $short did not work; the previous app is back but did not start."; fi
    drop installing
}

# Finishes or undoes an install that was cut short. `installing` holds its commit
# from before the app is asked to quit until the new one is confirmed.
restore_app() {
    local commit restored=
    [[ -d "$staged" ]] || drop staged
    if [[ ! -d "$app" && -d "$old" ]]; then
        mv "$old" "$app" || { say 'Update stopped: could not put the previous app back.'; return 1; }
        restored=1
        say 'Put the previous app back after an interrupted update.'
    fi
    commit=$(get installing)
    [[ -n "$commit" ]] || return 0
    [[ -d "$app" ]] || { drop installing; return 0; }
    if [[ ! -d "$staged" ]]; then
        # Without a previous copy, a failed commit has already been undone.
        if [[ -z "$restored" ]] && [[ "$(get failed)" != "$commit" || -d "$old" ]]; then
            confirm_build "$commit"
            return 0
        fi
        put failed "$commit"
    fi
    pids >/dev/null || launch
    drop installing
    return 0
}

install_build() {
    local commit short other
    commit=$(get staged)
    [[ -n "$commit" && -d "$staged" ]] || return 0
    short=${commit:0:7}
    other=$(elsewhere)
    [[ -z "$other" ]] || { say "Update $short is ready. It installs once you quit the copy running from $other."; return; }
    # From here on, `failed` means that this install was given up.
    drop failed
    put installing "$commit"
    if ! stop_app; then
        drop installing
        say "Update $short is ready. It installs when Switchboard is not in use."
        return
    fi
    mkdir -p "$(dirname "$app")"
    # The previous copy is only removed while there is an app to take its place.
    if ! { [[ ! -d "$app" ]] || { rm -rf "$old" && mv "$app" "$old"; }; } || ! mv "$staged" "$app"; then
        [[ ! -d "$app" && -d "$old" ]] && mv "$old" "$app"
        put failed "$commit"
        drop staged
        [[ -d "$app" ]] && launch
        drop installing
        say "Update $short could not be installed; the current app stays."
        return
    fi
    drop staged
    confirm_build "$commit"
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
    restore_app || return 1
    update_source
    install_build
}
main "$@"
exit
