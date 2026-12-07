# MacSploit's injector, explained

Read in this order:

1. **[1_insert_dylib_readable.c](1_insert_dylib_readable.c)**: the part that changes Roblox.
   `insert_dylib()` adds the "load macsploit.dylib" entry; `check_load_commands()` strips
   Roblox's signature. Cleaned up from the decompiled code, with comments on every step.
2. **[2_update_readable.rs](2_update_readable.rs)**: MacSploit's own Rust code that downloads
   Roblox and the payload, runs `insert_dylib`, and re-signs Roblox ad hoc (the bypass).

Every function names the address it came from in the original binaries (SHA-256 hashes in
[../WHAT_IT_DOES.txt](../WHAT_IT_DOES.txt)), so each step can be checked in Ghidra or any
other disassembler.

These files are for understanding the technique. They are not meant to compile, and parts marked
`[inferred]` come from strings rather than decompiled logic.

## Summary

```
RobloxPlayer header:  ncmds = N            ->  ncmds = N + 1
load commands:        ... LC_CODE_SIGNATURE ->  ... LC_LOAD_DYLIB "@rpath/macsploit.dylib"
signature:            Roblox Corp, hardened runtime  ->  ad hoc, no hardened runtime
result:               dyld loads macsploit.dylib into Roblox at every launch
```

## Is my Roblox patched?

Genuine Roblox shows `TeamIdentifier=2CFABCH843`, a `runtime` flag, and no macsploit:

```bash
codesign -dv /Applications/Roblox.app 2>&1 | grep -E 'TeamIdentifier|flags|Signature'
```

```bash
otool -L /Applications/Roblox.app/Contents/MacOS/RobloxPlayer | grep -i macsploit
```

```bash
yara -r detection/macsploit.yar /Applications/Roblox.app
```

Or run the full checker: `bash detection/check_roblox.sh`.

If it ever does show as patched, delete Roblox.app and reinstall it from roblox.com; that fully
undoes the change.
