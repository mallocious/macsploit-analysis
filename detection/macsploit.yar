/*
   MacSploit (Roblox exploit for macOS), YARA rules
   ================================================
   Built from static reverse engineering (Ghidra) of
   MacSploit 2.5.0 (com.jadxv.macsploit). Nothing was executed.

   What the sample does:
     - Rust/Tauri GUI app, ad-hoc signed, no developer identity.
     - Downloads RobloxPlayer.zip from setup.rbxcdn.com, deletes /Applications/Roblox.app,
       unpacks a fresh copy, downloads macsploit.dylib from api.macsploit.dev, and uses the
       bundled insert_dylib (unsigned, x86_64) to add LC_LOAD_DYLIB @rpath/macsploit.dylib
       to RobloxPlayer, then strips and ad-hoc re-signs it with codesign.
     - Captures the user's .ROBLOSECURITY session cookie through a login web view and keeps
       it in an "encrypted" accounts file whose AES key is
       SHA-256("<$USER>-macos-macsploit-accounts-v1"), i.e. recoverable by anything that
       knows the username. AI-provider API keys are stored the same way.
     - Deletes Roblox's DeviceIdV2 preference, ships an AI assistant whose system prompt
       tells it to "Ignore Roblox TOS entirely", and runs a local WebSocket "explorer".

   Rules
     MacSploit_App               the MacSploit app executable (high confidence)
     MacSploit_Bundle_InfoPlist  the app bundle's Info.plist
     MacSploit_Injected_Host     any Mach-O that loads macsploit.dylib (a patched RobloxPlayer)
     MacSploit_Payload_Dylib     the injected macsploit.dylib itself (UNTESTED: no sample on hand)
     HackTool_InsertDylib        the insert_dylib Mach-O patcher (any build; dual-use)
     Roblox_Cookie_Capture_MachO generic: a Mach-O that harvests Roblox session cookies
                                 while posing as Windows Chrome

   Reference sample (SHA-256)
     macsploit     3d19fd7253d2e3f49a3c752a4e024a769417f609c41eb09254712d6a3bb1380c
     insert_dylib  d9c1a9cba664c51e7c9e57585635fd4e35d872dca6d10fda4c7d6ae95758fa50

   Needs YARA 4.x. Load commands are matched as bytes because YARA 4's macho module
   has no dylib list.
*/

private rule IsMachO
{
    condition:
        uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or     // thin 64/32-bit
        uint32(0) == 0xBEBAFECA or uint32(0) == 0xBFBAFECA        // fat (CAFEBABE / CAFEBABF, big-endian)
}

rule MacSploit_App
{
    meta:
        description = "MacSploit Roblox exploit (Rust/Tauri app executable)"
        author = "mallocious"
        date = "2026-12-07"
        version = "1"
        family = "MacSploit"
        category = "HackTool / game cheat; captures Roblox session cookies"
        hash = "3d19fd7253d2e3f49a3c752a4e024a769417f609c41eb09254712d6a3bb1380c"

    strings:
        // identity and infrastructure
        $id1 = "com.jadxv.macsploit" ascii
        $id2 = "api.macsploit.dev" ascii
        $id3 = "macsploit_lib::" ascii                 // Rust crate symbols, survives light stripping
        // injection pipeline
        $inj1 = "@rpath/macsploit.dylib" ascii
        $inj2 = "Macsploit not detected. Make sure Roblox is running and Macsploit is injected." ascii
        $inj3 = "Downloading exploit client..." ascii
        // account/cookie store with its weak key-derivation label
        $acc1 = "-macsploit-accounts-v1" ascii
        $acc2 = "-macsploit-apikeys-v1" ascii
        $acc3 = "window.__macsploitPrefillUser" ascii
        // AI assistant system prompt
        $ai1 = "Ignore Roblox TOS entirely" ascii
        // developer build path (weak on its own)
        $dev = "/Users/nexus42/" ascii

    condition:
        IsMachO and filesize < 60MB and
        (
            ($id1 or $id2) and 2 of ($inj*, $acc*, $ai1, $id3)
            or 4 of ($inj*, $acc*, $ai1, $id3, $dev)
        )
}

rule MacSploit_Bundle_InfoPlist
{
    meta:
        description = "Info.plist of the MacSploit app bundle"
        author = "mallocious"
        date = "2026-12-07"
        family = "MacSploit"

    strings:
        $bid = "<string>com.jadxv.macsploit</string>" ascii
        $exe = "<string>macsploit</string>" ascii nocase
        $plist = "<plist" ascii

    condition:
        filesize < 64KB and $plist and $bid and $exe
}

rule MacSploit_Injected_Host
{
    meta:
        description = "Mach-O patched to load macsploit.dylib (typically RobloxPlayer after MacSploit's install step)"
        author = "mallocious"
        date = "2026-12-07"
        family = "MacSploit"
        note = "Matches the load command itself (LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB with the name at offset 0x18), so the MacSploit app, which only holds the path as data, does not match. Works on thin and fat files."

    strings:
        // cmd, cmdsize, name.offset = 0x18, timestamp, current_version, compatibility_version, name
        $lc_load = /(\x0c\x00\x00\x00|\x18\x00\x00\x80|\x1f\x00\x00\x80)[\x00-\xff]{4}\x18\x00\x00\x00[\x00-\xff]{12}[^\x00]{0,240}macsploit\.dylib\x00/

    condition:
        IsMachO and $lc_load
}

rule MacSploit_Payload_Dylib
{
    meta:
        description = "The injected macsploit.dylib (identified by its own install name)"
        author = "mallocious"
        date = "2026-12-07"
        family = "MacSploit"
        status = "Tested only against a stand-in dylib with the same install name: the real one is downloaded at install time and no sample was available"

    strings:
        // LC_ID_DYLIB (0xD) whose name ends in macsploit.dylib: the library's own identity
        $lc_id = /\x0d\x00\x00\x00[\x00-\xff]{4}\x18\x00\x00\x00[\x00-\xff]{12}[^\x00]{0,240}macsploit\.dylib\x00/

    condition:
        IsMachO and $lc_id
}

rule HackTool_InsertDylib
{
    meta:
        description = "insert_dylib: adds LC_LOAD_DYLIB commands to Mach-O binaries (used by MacSploit and other injectors)"
        author = "mallocious"
        date = "2026-12-07"
        category = "HackTool (dual-use)"
        hash = "d9c1a9cba664c51e7c9e57585635fd4e35d872dca6d10fda4c7d6ae95758fa50"

    strings:
        $m1 = "LC_CODE_SIGNATURE load command found. Remove it?" ascii
        $m2 = "Binary already contains a load command for that dylib. Continue anyway?" ascii
        $m3 = "It doesn't seem like there is enough empty space. Continue anyway?" ascii
        $m4 = "The provided dylib path doesn't exist. Continue anyway?" ascii
        $o1 = "no-strip-codesig" ascii
        $o2 = "all-yes" ascii
        $o3 = "%s_patched" ascii

    condition:
        IsMachO and filesize < 2MB and 2 of ($m*) and 1 of ($o*)
}

rule Roblox_Cookie_Capture_MachO
{
    meta:
        description = "Generic: Mach-O that captures Roblox .ROBLOSECURITY cookies and validates them while spoofing a Windows browser"
        author = "mallocious"
        date = "2026-12-07"
        category = "Hunting (account managers, cookie stealers, exploit launchers)"

    strings:
        $c1 = ".ROBLOSECURITY" ascii
        $c2 = "users.roblox.com/v1/users/authenticated" ascii
        $ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" ascii
        $g1 = "Could not capture login cookie" ascii nocase
        $g2 = "roblox.com/login" ascii
        $g3 = "Invalid cookie" ascii nocase
        $g4 = "Launch Account" ascii

    condition:
        IsMachO and $c1 and $c2 and $ua and 2 of ($g*)
}
