# MacSploit analysis

A static reverse-engineering analysis of **MacSploit 2.5.0**, a Roblox exploit for macOS: what it
does, exactly how it injects itself into Roblox, and how to detect it. MacSploit was never run;
everything comes from reading the binaries with Ghidra.

## The short version

MacSploit replaces your Roblox app with a modified copy:

1. It downloads a fresh Roblox client and a library called `macsploit.dylib` from its developer's
   server.
2. It uses the open-source tool [insert_dylib](https://github.com/Tyilo/insert_dylib) to add one
   entry to Roblox's list of libraries to load: `@rpath/macsploit.dylib`.
3. It removes Roblox Corporation's code signature and re-signs the app "ad hoc". That also
   drops the hardened runtime, the macOS protection that would have refused a library from
   another developer.

From then on, macOS loads MacSploit's library into Roblox every time you play. Whatever
MacSploit's server sent at install time runs with full access to the game.

It also captures your Roblox login cookie (`.ROBLOSECURITY`) and stores it under an encryption
key derived from your Mac username, so anything that can read the file can log in as you. It
deletes Roblox's device ID to dodge bans.

No persistence, hiding or file upload was found. It's a cheat tool with real account risks, not
classic malware.

## What's here

| Path | What it is |
|------|------------|
| [WHAT_IT_DOES.txt](WHAT_IT_DOES.txt) | The full write-up: install flow, script protocol, accounts, ban evasion, AI assistant, endpoints |
| [injector/](injector/) | The injection rebuilt into readable, commented C (insert_dylib) and Rust (MacSploit's installer) |
| [detection/](detection/) | YARA rules and `check_roblox.sh`, a read-only checker for one Mac |

## Is my Mac affected?

```bash
bash detection/check_roblox.sh
```

It checks that Roblox is still signed by Roblox (team `2CFABCH843`) with the hardened runtime on,
and that it loads no library Roblox didn't sign. It also looks for MacSploit's app, data, saved
cookies and spoof files, and checks that System Integrity Protection is on and library validation
hasn't been switched off for the whole Mac. It only reads files and changes nothing.

If you used MacSploit: on roblox.com, log out of all other sessions (Settings, Security) and
change your password. Then delete `/Applications/MacSploit.app` and `~/Documents/Macsploit`, and
reinstall Roblox from roblox.com.

## Samples

| File | SHA-256 |
|------|---------|
| `MacSploit.app/Contents/MacOS/macsploit` (arm64, Rust/Tauri) | `3d19fd7253d2e3f49a3c752a4e024a769417f609c41eb09254712d6a3bb1380c` |
| `MacSploit.app/Contents/Resources/update/insert_dylib` (x86_64) | `d9c1a9cba664c51e7c9e57585635fd4e35d872dca6d10fda4c7d6ae95758fa50` |

The injected `macsploit.dylib` is downloaded at install time and was not available, so what it
does inside Roblox is not covered.

## Notes

- The full Ghidra decompilation is not published. It is MacSploit's own code, and everything
  useful in it is described in the write-up and the injector files.
- The readable C and Rust are for understanding the technique, not for building anything. They
  are not meant to compile.
- Not affiliated with Roblox Corporation or the MacSploit developers.

## License

[MIT](LICENSE). The YARA rules and the checker can be reused in your own detection tools.
