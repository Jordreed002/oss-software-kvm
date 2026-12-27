#!/bin/bash
# Keeps Switchboard up to date on macOS.
#   bash macos/update.sh              check once: pull, build, install and launch
#   bash macos/update.sh --now        same, but also retry a failed build and request quit even when in use
#   bash macos/update.sh --install    check every five minutes in the background
#   bash macos/update.sh --uninstall  stop checking
set -uo pipefail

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
    [[ "$(tail -n 1 "$log" 2>/dev/null)" == *"  $1" ]] && return 0
    put status "$(date '+%Y-%m-%d %H:%M:%S')  $1" || return 1
    { tail -n 200 "$log" 2>/dev/null; echo "$(date '+%Y-%m-%d %H:%M:%S')  $1"; } > "$log.new"
    mv "$log.new" "$log"
}
get() { [[ ! -f "$state/$1" ]] || cat "$state/$1"; }
put() { printf '%s\n' "$2" > "$state/$1.new" && mv -f "$state/$1.new" "$state/$1"; }
drop() { rm -f "$state/$1"; }

# A single snapshot for stop, launch and health checks. comm excludes
# arguments such as --minimized. Unknown paths and multiple copies block us.
installed_pid() {
    local ids pid path found=
    ids=$(pgrep -U "$UID" -x '[Ss]witchboard') || { [[ $? == 1 ]] && return 0; return 1; }
    for pid in $ids; do
        path=$(ps -ww -o comm= -p "$pid") || return 1
        [[ "$path" == "$app/Contents/MacOS/Switchboard" && -z "$found" ]] || return 1
        found=$pid
    done
    echo "$found"
}
no_app() {
    local current
    current=$(installed_pid) && [[ -z "$current" ]]
}

# A launchd check can run behind loginwindow. The app's health reply needs
# a responsive UI and a display. An unavailable desktop is inconclusive.
desktop_ready() {
    local locked ready
    locked=$(/usr/sbin/ioreg -a -n Root -d1 | /usr/bin/plutil -extract IOConsoleLocked raw -) || return 1
    [[ "$locked" == false ]] || return 1
    ready=$(/usr/bin/osascript -l JavaScript - "$UID" 2>/dev/null <<'JXA'
ObjC.import('CoreGraphics')
ObjC.import('Foundation')
function run(argv) {
    const session = ObjC.castRefToObject($.CGSessionCopyCurrentDictionary())
    function value(key) {
        const entry = session.objectForKey(key)
        return entry.isNil() ? '' : ObjC.unwrap(entry.description)
    }
    const display = $.CGMainDisplayID()
    return value('kCGSSessionUserIDKey') === argv[0] &&
        value('kCGSSessionOnConsoleKey') === '1' &&
        value('kCGSessionLoginDoneKey') === '1' &&
        value('CGSSessionScreenIsLocked') !== '1' &&
        display !== 0 && !!$.CGDisplayIsActive(display) && !$.CGDisplayIsAsleep(display)
}
JXA
    ) || return 1
    [[ "$ready" == true ]]
}

clean_main() {
    local branch dirty
    branch=$(git branch --show-current) && [[ "$branch" == main ]] &&
        dirty=$(git status --porcelain) && [[ -z "$dirty" ]]
}
current_head() {
    local ref rev
    [[ "$1" =~ ^[a-f0-9]{40}$ ]] && clean_main || return 1
    for ref in HEAD origin/main FETCH_HEAD; do
        rev=$(git rev-parse --verify "$ref") && [[ "$rev" == "$1" ]] || return 1
    done
}

signed_digest() {
    local bundle=$1 requirement digest
    [[ -d "$bundle" && ! -L "$bundle" && -x "$bundle/Contents/MacOS/Switchboard" ]] || return 1
    requirement=$(cat "$requests/signing.requirement") && [[ -n "$requirement" ]] || return 1
    codesign --verify --strict -R="$requirement" "$bundle" 2>/dev/null || return 1
    digest=$(shasum -a 256 < "$bundle/Contents/MacOS/Switchboard") || return 1
    printf '%s' "${digest%% *}"
}
valid_stage() {
    local digest
    [[ "$(get staged)" == "$1" ]] && digest=$(get staged.sha256) &&
        [[ "$digest" =~ ^[0-9a-f]{64}$ && "$digest" == "$(signed_digest "$staged")" ]]
}

build_snapshot() (
    local dir built digest
    dir=$(mktemp -d "$state/build.XXXXXXXX") || exit 1
    trap '[[ "$dir" == "$state"/build.???????? && ! -L "$dir" ]] && rm -rf -- "$dir"' EXIT
    git clone --quiet --local --no-hardlinks --no-checkout -- "$repo" "$dir" &&
        git -C "$dir" checkout --quiet --detach "$1" || exit 1
    built="$dir/target/release/signed/Switchboard.app"
    nice -n 10 bash "$dir/macos/build.sh" && [[ -x "$built/Contents/MacOS/Switchboard" ]] || exit 1
    digest=$(signed_digest "$built") && drop staged && rm -rf -- "$staged" &&
        mv "$built" "$staged" && put staged.sha256 "$digest" && put staged "$1"
)

update_source() {
    local head ready short
    clean_main || { say 'Waiting for a clean checkout on main.'; return; }
    git fetch --quiet origin main 2>/dev/null && clean_main ||
        { say 'Waiting for a successful fetch on clean main.'; return; }
    git merge --ff-only --quiet origin/main >/dev/null 2>&1 &&
        head=$(git rev-parse HEAD) && current_head "$head" ||
        { say 'Waiting for local and fetched main to match.'; return; }
    short=${head:0:7}
    if [[ -z "$now" && "$(get failed)" == "$head" ]]; then
        if [[ -d "$app" ]]; then say "Skipping failed $short. Use --now to retry."
        else say "Recovery required. $short failed and no previous app exists."; fi
        return
    fi
    if [[ ! -d "$app" ]]; then drop installed || return 1; fi
    if [[ "$(get staged)" == "$head" ]]; then
        if valid_stage "$head"; then install_build "$head"; return; fi
        drop staged && drop staged.sha256 && say "Discarded incomplete staging information for $short." || return 1
    fi
    ready=$(get installed)
    if [[ "$ready" =~ ^[a-f0-9]{40}$ && -x "$app/Contents/MacOS/Switchboard" ]]; then
        git diff --quiet "$ready" "$head" -- "${inputs[@]}" 2>/dev/null && return 0
    fi
    say "Building $short." || return 1
    if ! build_snapshot "$head" > "$build_log" 2>&1; then
        put failed "$head" && say "Build $short failed. See build.log."
        return
    fi
    install_build "$head"
}

# Succeeds if the app took the request, which it shows by deleting the file.
request() {
    local file="$requests/$1.$2" polls=40 i
    # Health depends on a UI round trip, saved settings and displays.
    [[ "$1" != check ]] || polls=120
    : > "$file" || return 2
    for ((i = 0; i < polls; i++)); do
        [[ -e "$file" ]] || return 0
        kill -0 "$2" 2>/dev/null || break
        sleep 0.25
    done
    # rm fails if the app took the request just now, so only one side wins.
    if rm "$file" 2>/dev/null; then return 1; fi
    [[ ! -e "$file" && -x "$requests" ]]
}

# Don't ask LaunchServices for a second instance.
launch() {
    local pid
    no_app || return 2
    open "$app" || return 1
    for _ in {1..60}; do
        sleep 0.25
        pid=$(installed_pid) || return 2
        [[ -z "$pid" ]] || { echo "$pid"; return 0; }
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

stop_app() {
    local pid verb=quit
    [[ -n "$now" ]] && verb=quitnow
    pid=$(installed_pid) || return 1
    if [[ -n "$pid" ]]; then
        request "$verb" "$pid" && ended "$pid" 10 || return 1
    fi
    no_app
}

# 0 = healthy or clean exit, 1 = failed, 2 = inconclusive, 3 = desktop
# unavailable. Keep the exit marker through observation and the UI check.
works() {
    local pid alive current result=0
    desktop_ready || return 3
    pid=$(installed_pid) || return 2
    if [[ -z "$pid" ]]; then
        pid=$(launch) || {
            result=$?
            desktop_ready || return 3
            return "$result"
        }
    fi
    alive="$requests/alive.$pid"
    : > "$alive" || return 2
    if ended "$pid" 30; then
        [[ ! -e "$alive" ]] && return 0
        result=1
    elif ! current=$(installed_pid) || [[ "$current" != "$pid" ]]; then
        result=2
    elif ! desktop_ready; then
        result=3
    else
        request check "$pid" || result=$?
        if ! kill -0 "$pid" 2>/dev/null; then
            [[ ! -e "$alive" ]] && return 0
            result=1
        elif ! current=$(installed_pid) || [[ "$current" != "$pid" ]]; then
            result=2
        elif [[ "$result" == 1 ]]; then
            # A relock during the UI round trip is not evidence of a bad
            # build. Leave installing and previous.app for the next check.
            if desktop_ready; then
                say 'Switchboard did not answer the startup check on an active desktop.'
            else
                result=3
            fi
        fi
    fi
    rm -f "$alive" || return 2
    return "$result"
}

repair_login() {
    local login="$HOME/Library/LaunchAgents/com.switchboard.login.plist" args target temp
    [[ -x "$app/Contents/MacOS/Switchboard" && -f "$login" && ! -L "$login" ]] || return 0
    [[ "$(plutil -extract Label raw "$login")" == com.switchboard.login ]] || return 0
    args=$(plutil -extract ProgramArguments json "$login") || return 1
    target=$(plutil -extract ProgramArguments.0 raw "$login") || return 1
    if [[ "$target" == /usr/bin/open ]]; then
        target=$(plutil -extract ProgramArguments.3 raw "$login") || return 1
        [[ "$target" == "$repo"/target/*/Switchboard.app &&
           "$(plutil -extract ProgramArguments.1 raw "$login")" == -g &&
           "$(plutil -extract ProgramArguments.2 raw "$login")" == -a &&
           "$(plutil -extract ProgramArguments.4 raw "$login")" == --args &&
           "$(plutil -extract ProgramArguments raw "$login")" == 6 &&
           "$(plutil -extract ProgramArguments.5 raw "$login")" == --minimized ]] || return 0
    else
        [[ "$target" == "$repo"/target/*/[Ss]witchboard &&
           "$(plutil -extract ProgramArguments raw "$login")" == 2 &&
           "$(plutil -extract ProgramArguments.1 raw "$login")" == --minimized ]] || return 0
    fi
    [[ "$target" != */../* ]] || return 0
    temp=$(mktemp "$login.XXXXXXXX") || return 1
    cp "$login" "$temp" &&
        plutil -replace ProgramArguments -json '["/usr/bin/open","-g","-a","","--args","--minimized"]' "$temp" &&
        plutil -replace ProgramArguments.3 -string "$app" "$temp" &&
        [[ -f "$login" && "$(plutil -extract ProgramArguments json "$login")" == "$args" ]] &&
        mv -f "$temp" "$login" || { rm -f "$temp"; return 1; }
}

# Persist rollback before moving either copy. When previous.app is gone,
# the original is already back in place and only its health check remains.
resume_rollback() {
    local commit=$1 short=${1:0:7} mode health=0
    mode=$(get rollback) && put failed "$commit" || return 1
    if [[ ! -d "$app" && ! -d "$old" ]]; then mode=first; fi
    if [[ -d "$old" || "$mode" == first ]]; then
        stop_app || { say "Recovery required for $short. Quit Switchboard to finish rollback."; return; }
        if [[ -d "$app" ]]; then
            rm -rf -- "$state/rejected.app" && mv "$app" "$state/rejected.app" || return 1
        fi
        if [[ "$mode" == first ]]; then
            drop installed && drop installing && drop rollback &&
                say "Recovery required. $short failed and no previous app exists."
            return
        fi
        mv "$old" "$app" || return 1
    fi
    if [[ -d "$app" ]]; then
        works || health=$?
    else
        health=1
    fi
    if [[ "$health" == 3 ]]; then
        say "Rollback of $short is waiting for an unlocked, awake display to verify the previous app."
        return
    elif [[ "$health" != 0 ]]; then
        say "Recovery required after $short. Check the previous app before retrying."
        return
    fi
    drop installing && drop rollback && say "Rolled back $short. The previous app passed its health check."
}

confirm_build() {
    local commit=$1 short=${1:0:7} mode=first
    local health=0
    works || health=$?
    if [[ "$health" == 3 ]]; then
        say "Verification of $short deferred. Waiting for an unlocked, awake display."
        return
    elif [[ "$health" == 2 ]]; then
        say "Verification of $short deferred. Waiting for a single installed copy."
        return
    fi
    if [[ "$health" == 0 ]]; then
        put installed "$commit" || return 1
        if [[ "$(get failed)" == "$commit" ]]; then drop failed || return 1; fi
        drop installing && say "Installed $short and verified startup." && repair_login
        return
    fi
    [[ ! -d "$old" ]] || mode=restore
    put rollback "$mode" && resume_rollback "$commit"
}

restore_app() {
    local commit
    commit=$(get installing) || return 1
    if [[ -z "$commit" ]]; then
        [[ ! -f "$state/installing" ]] || return 1
        drop preparing && drop rollback || return 1
        if [[ ! -d "$app" && -d "$old" ]]; then
            no_app && mv "$old" "$app" && drop installed &&
                say 'Restored a previous app after finding an empty install directory.' || return 1
        fi
        return 0
    fi
    [[ "$commit" =~ ^[a-f0-9]{40}$ ]] || return 1
    if [[ -f "$state/rollback" ]]; then resume_rollback "$commit"; return; fi
    if [[ "$(get preparing)" == "$commit" || -d "$staged" ]]; then
        if [[ ! -d "$app" && -d "$old" ]]; then
            no_app && mv "$old" "$app" || return 1
        fi
        if [[ -d "$app" ]]; then
            local health=0
            works || health=$?
            if [[ "$health" == 3 ]]; then
                say 'Restored app verification deferred. Waiting for an unlocked, awake display.'
                return
            elif [[ "$health" == 2 ]]; then
                say 'Restored app verification deferred. Quit other copies of Switchboard.'
                return
            elif [[ "$health" != 0 ]]; then
                say 'Recovery required. Restored app did not respond.'
                return
            fi
        fi
        if [[ ! -d "$staged" ]]; then drop staged && drop staged.sha256 || return 1; fi
        drop installing && drop preparing && say "Interrupted before installing ${commit:0:7}. Source will be checked again."
        return
    fi
    drop staged && drop staged.sha256 || return 1
    if [[ -d "$app" && "$(get installed)" == "$commit" ]]; then
        drop installing && say "Finished recording verified install ${commit:0:7}."
        return
    fi
    if [[ ! -d "$app" || "$(get failed)" == "$commit" ]]; then
        local mode=restore
        if [[ ! -d "$app" && ! -d "$old" ]]; then mode=first; fi
        put rollback "$mode" && resume_rollback "$commit"
        return
    fi
    confirm_build "$commit"
}

install_build() {
    local commit=$1 short=${1:0:7} running
    valid_stage "$commit" || return 0
    current_head "$commit" || { say "Staged $short is waiting for clean, matching main."; return; }
    # An explicit retry has produced a verified stage. If the screen locks
    # while it builds, the next automatic check can resume it without --now.
    if [[ -n "$now" && "$(get failed)" == "$commit" ]]; then drop failed || return 1; fi
    running=$(installed_pid) || { say "Staged $short is waiting for other Switchboard copies to quit."; return; }
    desktop_ready || { say "Staged $short is waiting for an unlocked, awake display."; return; }
    # A missing stage before the backup move cannot be the installed candidate.
    put preparing "$commit" && put installing "$commit" || return 1
    if ! stop_app; then
        drop installing && drop preparing && say "Staged $short is waiting for Switchboard to acknowledge quit and exit."
        return
    fi
    # A lock during graceful shutdown leaves the original in place. Reopen
    # it in the background only if it was running. Keep the preparation
    # journal so restore_app can verify it after unlock, even if open fails.
    if ! desktop_ready; then
        if [[ -n "$running" ]] && no_app; then
            open -g "$app" || { say "Installation of $short paused. Waiting to reopen the previous app."; return; }
        fi
        say "Installation of $short paused. Waiting for an unlocked, awake display."
        return
    fi
    if ! { current_head "$commit" && valid_stage "$commit" && no_app &&
        { [[ ! -d "$app" ]] || { rm -rf -- "$old" && mv "$app" "$old"; }; } &&
        drop preparing && no_app && mv "$staged" "$app"; }; then
        say "Interrupted while installing $short." || true
        restore_app
        return
    fi
    drop staged && drop staged.sha256 && confirm_build "$commit"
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
    cd "$(dirname "$0")/.." || return 1
    repo=$PWD
    mkdir -p "$state" || return 1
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
    mkdir -p "$(dirname "$app")" || return 1
    local volume
    volume=$(stat -f %d "$state") || return 1
    if [[ "$volume" != "$(stat -f %d "$(dirname "$app")")" ]]; then
        say 'Recovery required. Updates need the app and backup on the same volume.'
        return 0
    fi
    if [[ -f "$state/installing" ]]; then restore_app; return; fi
    restore_app && repair_login && update_source
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@" || { say "Update stopped. Check update.log and recovery files."; exit 1; }
fi
