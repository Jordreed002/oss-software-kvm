#!/bin/bash
# Exercise the real transaction functions. No login agent, Git remote or GUI.
set -eo pipefail
HOME=$(mktemp -d)
trap 'rm -rf -- "${HOME:?}"' EXIT
source "$(dirname "$0")/../macos/update.sh"
mkdir -p "$state" "$(dirname "$app")"
: > "$log"
a=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
make_app() {
    mkdir -p "$1/Contents/MacOS"
    printf '#!/bin/bash\n%s\n' "$2" > "$1/Contents/MacOS/Switchboard"
    chmod +x "$1/Contents/MacOS/Switchboard"
}
open() { echo 'unexpected launch' >&2; return 1; }
desktop_ready() { return 0; } # The simulated desktop is independent of the host console.
sleep() { :; }
fake_ids=42
fake_path="$app/Contents/MacOS/Switchboard"
pgrep() { [[ -n "$fake_ids" ]] || return 1; echo "$fake_ids"; }
ps() {
    # The full command line includes a login argument.
    if [[ "$*" == *comm=* ]]; then echo "$fake_path"; else echo "$fake_path --minimized"; fi
}
kill() { [[ "$1" == -0 ]] || exit 1; }
[[ "$(installed_pid)" == 42 ]]
if stop_app; then exit 1; fi
[[ ! -e "$requests/quit.42" ]]
fake_ids='42 43'
if installed_pid; then exit 1; fi
fake_ids=42
fake_path=/dev/other/switchboard
if installed_pid; then exit 1; fi
fake_path="$app/Contents/MacOS/Switchboard"
poll=0
sleep() {
    poll=$((poll + 1))
    if [[ "$poll" == 55 ]]; then rm "$requests/check.42"; fi
}
request check 42
race=
request() {
    if [[ -n "$race" && "$1" == check ]]; then fake_ids='42 43'; fi
    [[ "$1" == quit || -n "${responsive:-}" ]]
}
if stop_app; then exit 1; fi
if works; then exit 1; else [[ $? == 1 ]]; fi
put installing "$a"
put failed "$b"
race=yes
confirm_build "$a"
[[ "$(get installing)" == "$a" && "$(get failed)" == "$b" && ! -e "$state/rollback" ]]
confirm_build "$a"
[[ "$(get installing)" == "$a" && "$(get failed)" == "$b" && ! -e "$state/rollback" ]]
race=
fake_ids=42
responsive=yes
confirm_build "$a"
[[ "$(get installed)" == "$a" && ! -e "$state/installing" && "$(get failed)" == "$b" ]]
drop installed
drop failed
responsive=
clean_exit=
ended() {
    [[ "$2" == 30 ]] || return 1
    if [[ -n "$clean_exit" ]]; then rm "$requests/alive.$1"; fi
    return 0
}
if works; then exit 1; else [[ $? == 1 ]]; fi
clean_exit=yes
works

make_app "$app" original
make_app "$staged" candidate
printf 'fixture requirement' > "$requests/signing.requirement"
codesign() {
    [[ "$*" == *'fixture requirement'* && -z "${invalid_signature:-}" ]]
}
if ! command -v shasum >/dev/null; then
    shasum() { sha256sum; }
fi
put staged.sha256 "$(signed_digest "$staged")"
put staged "$a"
fake_head=$b
remote=$b
fake_branch=main
fake_dirty=
offline=
git() {
    case "$1" in
        branch) echo "$fake_branch" ;;
        status) echo "$fake_dirty" ;;
        fetch) [[ -z "$offline" ]] ;;
        merge|clone|-C) return 0 ;;
        rev-parse)
            if [[ "$2" == HEAD || "$3" == HEAD ]]; then echo "$fake_head"
            else echo "$remote"; fi ;;
        *) return 1 ;;
    esac
}
nice() { return 1; }
update_source
[[ "$(get failed)" == "$b" ]]
if compgen -G "$state/build.????????" >/dev/null; then exit 1; fi
fake_head=$a
if current_head "$a"; then exit 1; fi
remote=$a
fake_branch=topic
if current_head "$a"; then exit 1; fi
fake_branch=main
fake_dirty=modified
if current_head "$a"; then exit 1; fi
fake_dirty=
offline=1
update_source
[[ "$(get status)" == *fetch* ]]
offline=
remote=$b
install_build "$a"
[[ ! -f "$state/installing" && "$(get failed)" == "$b" ]]
remote=$a
install_build "$a"
[[ -d "$staged" && "$(get failed)" == "$b" ]]

works() { [[ "$healthy" == yes ]]; }
fake_ids=
healthy=yes
put preparing "$a"
put installing "$a"
mv "$staged" "$state/missing.app"
restore_app
[[ -z "$(get installed)$(get staged)$(get preparing)" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
mv "$state/missing.app" "$staged"
put staged "$a"
put staged.sha256 "$(signed_digest "$staged")"
make_app "$staged" different
install_build "$a"
[[ ! -e "$state/installing" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
make_app "$staged" candidate
invalid_signature=yes
if valid_stage "$a"; then exit 1; fi
invalid_signature=
valid_stage "$a"
# Fail the replacement and the warning log. Immediate restore must still run.
mv() {
    if [[ "$1" == "$staged" || ( "$1" == "$log.new" && ! -d "$app" ) ]]; then return 1; fi
    command mv "$@"
}
install_build "$a"
unset -f mv
[[ -d "$staged" && ! -e "$state/installing" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
put installing "$a"
mv "$app" "$old"
healthy=no
restore_app
[[ "$(get installing)" == "$a" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
fake_ids=42
restore_app
[[ "$(get installing)" == "$a" ]]
healthy=yes
fake_ids=
restore_app
[[ -d "$staged" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
put installing "$a"
mv "$app" "$old"
mv "$staged" "$app"
healthy=no
fake_ids=42
restore_app
[[ -d "$old" && -d "$app" && "$(get rollback)" == restore ]]
fake_ids=
mv "$app" "$state/rejected.app"
restore_app
[[ "$(get status)" == *'Recovery required'* && "$(get installing)" == "$a" ]]
[[ "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == original ]]
healthy=yes
restore_app
[[ ! -f "$state/installing" && ! -f "$state/rollback" && "$(get failed)" == "$a" ]]
fake_head=$b
remote=$b
make_app "$staged" good
put staged.sha256 "$(signed_digest "$staged")"
put staged "$b"
install_build "$b"
[[ "$(get installed)" == "$b" && "$(tail -n 1 "$old/Contents/MacOS/Switchboard")" == original ]]

# Exercise plutil where it is available (macOS).
if [[ "$OSTYPE" == darwin* ]]; then
    login="$HOME/Library/LaunchAgents/com.switchboard.login.plist"
    [[ ! -e "$login" ]]
    mkdir -p "$(dirname "$login")"
    plutil -create xml1 "$login"
    plutil -insert Label -string com.switchboard.login "$login"
    plutil -insert ProgramArguments -json '["","--minimized"]' "$login"
    plutil -replace ProgramArguments.0 -string "$repo/target/release/switchboard" "$login"
    repair_login
    [[ "$(plutil -extract ProgramArguments.3 raw "$login")" == "$app" ]]
fi
put installing "$b"
healthy=no
restore_app
[[ ! -f "$state/installing" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == good ]]
mv "$old" "$state/separate.app"
drop installed
put installing "$b"
restore_app
[[ ! -f "$state/installing" && "$(get failed)" == "$b" && "$(get status)" == *'no previous'* ]]
put installing "$a"
restore_app
[[ -z "$(get installing)$(get rollback)" && "$(get failed)" == "$a" ]]
healthy=yes
make_app "$staged" repaired
put staged.sha256 "$(signed_digest "$staged")"
put staged "$b"
install_build "$b"
[[ "$(get installed)" == "$b" && "$(tail -n 1 "$app/Contents/MacOS/Switchboard")" == repaired ]]
echo 'macOS installer fixtures passed.'
