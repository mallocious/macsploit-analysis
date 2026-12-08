# MacSploit detection kit

Detection for MacSploit, a Roblox exploit for macOS, and for Roblox clients modified by it or by
similar injectors. Built from static reverse engineering of MacSploit 2.5.0 with Ghidra.
Nothing was executed.

| File | What it is |
|------|------------|
| [macsploit.yar](macsploit.yar) | YARA rules (YARA 4.x, no modules needed) |
| [check_roblox.sh](check_roblox.sh) | A read-only checker for one Mac: "Is my Roblox modified? Is MacSploit here? Are my logins at risk?" |

## check_roblox.sh

```bash
bash detection/check_roblox.sh
```

It checks:

1. **Roblox's integrity.** The signature must verify, be signed by Roblox Corporation
   (`2CFABCH843`), and have the hardened runtime on. RobloxPlayer must not load macsploit.dylib, and
   every library inside the app must be signed by Roblox. This catches any injector that patches the
   app on disk, not only MacSploit.
2. **The MacSploit app and its data folders.**
3. **Saved or exported Roblox logins** (`accounts.dat`, `macsploit-accounts.json`). These hold the
   `.ROBLOSECURITY` cookie under a key anyone who knows your macOS username can derive.
4. **Device-ID spoofing leftovers.**
5. **Mac-wide protections.** System Integrity Protection must be on (or at least keep its
   debugging restrictions), and library validation must not be switched off for the whole Mac
   (`DisableLibraryValidation` in `/Library/Preferences/com.apple.security.libraryvalidation.plist`).
   amfid only honours that preference while SIP is off, so the two together let every app load
   unsigned libraries. With SIP off, an injector can also attach to Roblox while it runs without
   touching the app on disk. MacSploit needs neither, but other injectors do.
6. **A YARA scan**, if `yara` is installed.

It only reads files: it never runs Roblox or MacSploit and changes nothing. Exit status: 0 nothing
found, 1 problems found, 2 could not check. Each problem comes with what to do about it.

Tested 2026-12-07 on macOS 26 against:

- the genuine Roblox 0.749.0.7491426: clean
- a stand-in patched bundle (ad-hoc signed, `@rpath/macsploit.dylib` load command, unsigned
  dylib): flagged by all five integrity checks plus 2 YARA rules
- a home folder with a MacSploit `accounts.dat`: flagged, with the log-out advice
- SIP on, off, and partly off (debugging restrictions disabled), each with and without the
  library-validation preference (simulated `csrutil` output): flagged only when the
  combination actually weakens the Mac, with how to undo it

## macsploit.yar

| Rule | Matches | Tested against |
|------|---------|----------------|
| `MacSploit_App` | the MacSploit executable | real sample (hash in the file) |
| `MacSploit_Bundle_InfoPlist` | MacSploit's Info.plist | real sample |
| `MacSploit_Injected_Host` | any Mach-O with a load command for `macsploit.dylib` (a patched RobloxPlayer); thin and fat | stand-in |
| `MacSploit_Payload_Dylib` | the injected `macsploit.dylib`, by its own install name | stand-in only: the real one is downloaded at install time |
| `HackTool_InsertDylib` | the `insert_dylib` Mach-O patcher (dual-use) | real sample |
| `Roblox_Cookie_Capture_MachO` | generic: Mach-O that captures Roblox session cookies while posing as Windows Chrome | real sample |

False positives: 0 matches over about 562,000 files on the analysis Mac (system, applications, home).

```bash
yara -r detection/macsploit.yar /Applications
```

YARA 4 accepts only one target per call; every earlier argument is read as a rules file.

## Reporting

Found a newer MacSploit version, or a false positive? Open an issue with the file's SHA-256
and where it came from. Please don't upload the MacSploit binaries themselves.
