#!/bin/bash
# check_roblox.sh: is my Roblox modified, and is MacSploit on this Mac?
#
# Read-only. It never runs Roblox or MacSploit and changes nothing; it only reads
# signatures (codesign), load commands (otool) and file names.
#
#   bash check_roblox.sh                         # checks /Applications/Roblox.app
#   bash check_roblox.sh /path/to/Roblox.app     # checks another copy
#
# Exit status: 0 = nothing found, 1 = problems found, 2 = could not check.
#
# What "genuine" means here (Roblox 0.749, December 2026):
#   - signed by Roblox Corporation, Team ID 2CFABCH843, signature verifies
#   - hardened runtime on (stops other developers' libraries being loaded)
#   - every library inside the app is signed by the same team
# MacSploit breaks all three: it adds LC_LOAD_DYLIB @rpath/macsploit.dylib to RobloxPlayer
# and re-signs it ad hoc. Any other injector that patches the app breaks them too.
# It also checks two Mac-wide settings that let injectors in without touching the app:
# SIP (csrutil status) and the DisableLibraryValidation preference that amfid reads.

ROBLOX_TEAM="2CFABCH843"
APP="${1:-/Applications/Roblox.app}"
HERE="$(cd "$(dirname "$0")" && pwd)"
problems=0

if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else R= G= Y= B= N=; fi
ok()   { echo "  ${G}OK${N}    $*"; }
bad()  { echo "  ${R}FOUND${N} $*"; problems=$((problems + 1)); }
note() { echo "  ${Y}NOTE${N}  $*"; }

team_of() { codesign -dv "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p'; }

# ------------------------------------------------------------------------------------------
echo "${B}1. Roblox app: $APP${N}"
EXE="$APP/Contents/MacOS/RobloxPlayer"
if [ ! -f "$EXE" ]; then
    echo "  Roblox is not installed at this path (no $EXE)."
    [ "$#" -gt 0 ] && exit 2
else
    if codesign --verify --deep --strict "$APP" 2>/dev/null; then
        ok "signature verifies"
    else
        bad "signature does NOT verify: files were changed after Roblox signed them"
    fi

    info="$(codesign -dv "$APP" 2>&1)"
    team="$(sed -n 's/^TeamIdentifier=//p' <<<"$info")"
    if [ "$team" = "$ROBLOX_TEAM" ]; then
        ok "signed by Roblox Corporation ($ROBLOX_TEAM)"
    elif grep -q 'Signature=adhoc' <<<"$info"; then
        bad "ad-hoc signature, no developer: the app was re-signed locally (MacSploit does this)"
    else
        bad "signed by '${team:-nobody}', not Roblox ($ROBLOX_TEAM)"
    fi

    if grep -Eq 'flags=0x[0-9a-f]*\(.*runtime' <<<"$info"; then
        ok "hardened runtime on"
    else
        bad "hardened runtime OFF: macOS will load libraries from anyone into Roblox"
    fi

    # Libraries RobloxPlayer asks dyld to load, other than Apple's own.
    libs="$(otool -L "$EXE" 2>/dev/null | tail -n +2 | awk '{print $1}' | grep -vE '^/(System|usr/lib)/')"
    if grep -qi 'macsploit' <<<"$libs"; then
        bad "RobloxPlayer loads $(grep -i macsploit <<<"$libs" | head -1): patched by MacSploit"
    fi
    # Every library file inside the bundle must be signed by Roblox.
    foreign=0
    while IFS= read -r lib; do
        [ -z "$lib" ] && continue
        t="$(team_of "$lib")"
        if [ "$t" != "$ROBLOX_TEAM" ]; then
            bad "library not signed by Roblox: ${lib#"$APP/"} (team: ${t:-none})"
            foreign=1
        fi
    done < <(find "$APP/Contents" -type f -name '*.dylib' 2>/dev/null)
    [ "$foreign" = 0 ] && ok "all libraries in the app are signed by Roblox"
    [ -n "$libs" ] && note "non-Apple libraries RobloxPlayer loads: $(tr '\n' ' ' <<<"$libs")"
fi
roblox_bad=0
[ "$problems" -gt 0 ] && roblox_bad=1

# ------------------------------------------------------------------------------------------
echo
echo "${B}2. MacSploit on this Mac${N}"
found_app=0
while IFS= read -r p; do
    [ -z "$p" ] && continue
    bad "MacSploit app: $p"
    found_app=1
done < <( { mdfind 'kMDItemCFBundleIdentifier == "com.jadxv.macsploit"' 2>/dev/null
            [ -d /Applications/MacSploit.app ] && echo /Applications/MacSploit.app; } | sort -u)
[ "$found_app" = 0 ] && ok "no MacSploit app found"

data=0
for d in "$HOME/Documents/Macsploit" \
         "$HOME/Library/Application Support/com.jadxv.macsploit" \
         "$HOME/Library/Caches/com.jadxv.macsploit" \
         "$HOME/Library/WebKit/com.jadxv.macsploit" \
         "$HOME/Library/Preferences/com.jadxv.macsploit.plist" \
         "$HOME/Library/Saved Application State/com.jadxv.macsploit.savedState"; do
    if [ -e "$d" ]; then bad "MacSploit data: $d"; data=1; fi
done
[ "$data" = 0 ] && ok "no MacSploit data folders"

# ------------------------------------------------------------------------------------------
echo
echo "${B}3. Your Roblox account${N}"
acc=""
for f in "$HOME/Documents/Macsploit/accounts.dat"; do [ -f "$f" ] && acc="$f"; done
exported="$(mdfind -name 'macsploit-accounts.json' 2>/dev/null | head -5)"
if [ -n "$acc" ] || [ -n "$exported" ]; then
    [ -n "$acc" ] && bad "saved Roblox logins: $acc"
    while IFS= read -r f; do [ -n "$f" ] && bad "exported Roblox logins (cookies, unencrypted JSON): $f"; done <<<"$exported"
    echo "        These hold your .ROBLOSECURITY cookie. MacSploit's encryption key is derived"
    echo "        from your macOS username, so anything that can read the file can log in as you."
    echo "        Fix: on roblox.com, Settings > Security > 'Log out of all other sessions',"
    echo "        then change your password, then delete the files above."
else
    ok "no MacSploit login files"
fi

# ------------------------------------------------------------------------------------------
echo
echo "${B}4. Device-ID spoofing${N}"
spoof="$(mdfind -name 'ms-hwid-spoofer' 2>/dev/null; mdfind -name 'ms-uuid-spoofer' 2>/dev/null)"
if [ -n "$spoof" ]; then
    while IFS= read -r f; do [ -n "$f" ] && bad "MacSploit device-ID spoof file: $f"; done <<<"$spoof"
else
    ok "no MacSploit spoof files"
fi
if defaults read com.roblox.RobloxPlayer DeviceIdV2 >/dev/null 2>&1; then
    ok "Roblox's DeviceIdV2 preference is present"
else
    note "Roblox has no DeviceIdV2 preference (normal if Roblox was never opened; MacSploit's spoof_hwid deletes it)"
fi

# ------------------------------------------------------------------------------------------
# amfid only honours DisableLibraryValidation in this plist when SIP's debugging protection
# (CSR_ALLOW_TASK_FOR_PID) is off or the Mac is Apple-internal. With both, every app on the Mac
# loads unsigned libraries. With SIP off, an injector can also attach to Roblox while it runs
# and never touch the app on disk, so section 1 would not see it.
echo
echo "${B}5. Mac-wide protections${N}"
LV_PLIST=/Library/Preferences/com.apple.security.libraryvalidation.plist
sip="$(csrutil status 2>/dev/null)"
sip_open=0
if grep -q 'status: enabled' <<<"$sip"; then
    ok "System Integrity Protection is on"
elif grep -q 'status: disabled' <<<"$sip"; then
    sip_open=1
    bad "System Integrity Protection is OFF: programs can attach to Roblox and inject code while it runs"
elif grep -Eq 'Debugging Restrictions: disabled|Apple Internal: enabled' <<<"$sip"; then
    sip_open=1
    bad "System Integrity Protection is only partly on (debugging restrictions off): programs can attach to Roblox while it runs"
elif [ -n "$sip" ]; then
    ok "System Integrity Protection is on (custom configuration, debugging restrictions kept)"
else
    note "could not read System Integrity Protection status (csrutil)"
fi
lv_off=0
if [ -f "$LV_PLIST" ]; then
    v="$(defaults read "$LV_PLIST" DisableLibraryValidation 2>/dev/null)"
    case "$v" in 1|true|YES|yes) lv_off=1 ;; esac
fi
if [ "$lv_off" = 1 ] && [ "$sip_open" = 1 ]; then
    bad "library validation is switched off for EVERY app ($LV_PLIST): any app will load unsigned libraries"
elif [ "$lv_off" = 1 ]; then
    note "$LV_PLIST disables library validation. It is ignored while SIP is on, but takes effect if SIP is turned off"
else
    ok "library validation is not switched off Mac-wide"
fi

# ------------------------------------------------------------------------------------------
if command -v yara >/dev/null && [ -f "$HERE/macsploit.yar" ]; then
    echo
    echo "${B}6. YARA scan (macsploit.yar)${N}"
    targets=()
    [ -d "$APP" ] && targets+=("$APP")
    [ -d /Applications/MacSploit.app ] && targets+=(/Applications/MacSploit.app)
    # One target per call: YARA 4 reads every argument but the last as a rules file.
    for t in "${targets[@]}"; do
        if ! hits="$(yara -r "$HERE/macsploit.yar" "$t" 2>&1)"; then
            note "yara could not scan $t: $(head -1 <<<"$hits")"
        elif [ -n "$hits" ]; then
            while IFS= read -r h; do bad "yara: $h"; done <<<"$hits"
            [ "$t" = "$APP" ] && roblox_bad=1
        else
            ok "no rule matched in $t"
        fi
    done
fi

# ------------------------------------------------------------------------------------------
echo
if [ "$problems" = 0 ]; then
    echo "${G}${B}Nothing found.${N} Roblox is the genuine, unmodified app."
    exit 0
fi
echo "${R}${B}$problems problem(s) found.${N} What to do:"
step=1
echo "  $step. Quit Roblox and MacSploit."; step=$((step + 1))
if [ "$roblox_bad" = 1 ]; then
    echo "  $step. Roblox is modified: delete $APP and reinstall it from roblox.com."
    step=$((step + 1))
else
    echo "  $step. Roblox itself is genuine: no need to reinstall it."; step=$((step + 1))
fi
if [ "$found_app" = 1 ] || [ "$data" = 1 ] || [ -n "$spoof" ]; then
    echo "  $step. Delete the MacSploit app, data and spoof files listed above."; step=$((step + 1))
fi
if [ -n "$acc" ] || [ -n "$exported" ]; then
    echo "  $step. On roblox.com: log out all other sessions, then change your password."; step=$((step + 1))
fi
if [ "$lv_off" = 1 ] && [ "$sip_open" = 1 ]; then
    echo "  $step. Remove the Mac-wide library-validation switch: sudo rm $LV_PLIST"; step=$((step + 1))
fi
if [ "$sip_open" = 1 ]; then
    echo "  $step. Turn SIP back on, unless you turned it off on purpose: start up in Recovery,"
    echo "     open Terminal, run 'csrutil enable', restart."
fi
exit 1
