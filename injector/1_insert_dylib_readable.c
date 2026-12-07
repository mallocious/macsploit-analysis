/*
 * insert_dylib, annotated
 * =======================
 * This is the part of MacSploit that actually changes Roblox. It ships inside
 * MacSploit.app/Contents/Resources/update/insert_dylib (unsigned, x86_64).
 *
 * Source of this file: Ghidra's decompilation of that binary (SHA-256
 * d9c1a9cba664c51e7c9e57585635fd4e35d872dca6d10fda4c7d6ae95758fa50), rewritten by hand with real
 * names, the byte-swapping folded into one macro, and the compiler's stack-probe
 * noise removed. Each function header gives the address it came from so you can
 * check it in Ghidra or any other disassembler.
 *
 * Its messages and options are the same as the open-source insert_dylib by Tyilo
 * (https://github.com/Tyilo/insert_dylib, MIT license), so MacSploit appears to ship that
 * tool unchanged rather than something it wrote itself. For the real source, read that.
 *
 * Overview
 * --------
 * Every macOS program starts with a header followed by a list of "load commands".
 * One kind, LC_LOAD_DYLIB, means "before running me, load this library". macOS's
 * loader (dyld) obeys that list before the program's own main() runs.
 *
 * So the whole injection is:
 *   1. remove Roblox's code signature        (check_load_commands)
 *   2. append one LC_LOAD_DYLIB entry naming "@rpath/macsploit.dylib"   (insert_dylib)
 *   3. bump the counters in the header so the entry is read   (insert_dylib)
 *   4. cut the old signature off the end of the file          (main: ftruncate)
 * MacSploit then re-signs the result ad hoc (see 2_update_readable.rs).
 *
 * No Roblox code is modified, and no memory is patched at runtime: the library
 * simply gets loaded like any other library Roblox depends on.
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mach-o/loader.h>   /* struct mach_header, load_command, dylib_command, ... */

/* Fields are stored in the file's byte order. If the magic is the byte-swapped one
 * (0xCEFAEDFE / 0xCFFAEDFE / 0xBEBAFECA) every field has to be swapped. All the
 * "x >> 0x18 | (x & 0xff0000) >> 8 | ..." blocks in the decompiled code are this. */
static bool is_swapped(uint32_t magic)
{
    return magic == MH_CIGAM || magic == MH_CIGAM_64 || magic == 0xBEBAFECA;
}
#define FIX32(value, magic) (is_swapped(magic) ? __builtin_bswap32(value) : (value))

/* Command-line flags (globals in the binary: _weak_flag, _codesig_flag, ...). */
static int weak_flag;      /* --weak: use LC_LOAD_WEAK_DYLIB instead            */
static int codesig_flag;   /* 0 = ask, 1 = --strip-codesig, 2 = --no-strip-codesig */
static int yes_flag;       /* --all-yes: answer every question with "yes"       */

/* Helpers from the binary, summarised:
 *   ask(question)          prints the question and reads y/n; returns true at once
 *                          when --all-yes is set (MacSploit always sets it).
 *   fpeek(buf, n, 1, f)    fread() then seek back: look without moving.
 *   read_load_command(f,n) malloc(n) + fpeek: copy the current command.
 *   fbzero(f, off, n)      overwrite n bytes at off with zeros.               */
bool  ask(const char *question, ...);
size_t fpeek(void *buf, size_t size, size_t n, FILE *f);
void *read_load_command(FILE *f, uint32_t cmdsize);
void  fbzero(FILE *f, off_t offset, size_t len);


/* ------------------------------------------------------------------------------
 * check_load_commands  @ 0x1000024ff
 * Walk the existing commands once. Two jobs:
 *   a) refuse to add the same library twice,
 *   b) strip LC_CODE_SIGNATURE, Roblox's Apple signature.
 * Why (b) matters: the signature covers the header and the load commands. Adding
 * a command breaks it, and macOS kills a binary whose signature does not verify.
 * Removing it lets MacSploit sign the file again with its own throwaway signature.
 * ------------------------------------------------------------------------------ */
bool check_load_commands(FILE *f, struct mach_header *mh, off_t header_offset,
                         off_t commands_offset, const char *dylib_path, off_t *slice_size)
{
    fseeko(f, commands_offset, SEEK_SET);
    uint32_t ncmds = FIX32(mh->ncmds, mh->magic);

    /* Remembered while walking, needed when the signature is found. */
    off_t linkedit32_pos = -1, linkedit64_pos = -1;   /* the __LINKEDIT segment command */
    struct segment_command    linkedit32;
    struct segment_command_64 linkedit64;
    off_t symtab_pos = -1;                            /* the LC_SYMTAB command          */
    uint32_t symtab_size = 0;

    for (uint32_t i = 0; i < ncmds; i++) {
        struct load_command lc;
        fpeek(&lc, sizeof lc, 1, f);                  /* look at cmd + cmdsize */
        uint32_t cmd     = FIX32(lc.cmd, mh->magic);
        uint32_t cmdsize = FIX32(lc.cmdsize, mh->magic);

        switch (cmd) {

        case LC_LOAD_DYLIB:                           /* 0x0C */
        case LC_LOAD_WEAK_DYLIB: {                    /* 0x80000018 */
            /* (a) Is this library already in the list? */
            struct dylib_command *dc = read_load_command(f, cmdsize);
            const char *name = (char *)dc + FIX32(dc->dylib.name.offset, mh->magic);
            bool same = strcmp(name, dylib_path) == 0;
            free(dc);
            if (same && !ask("Binary already contains a load command for that dylib. Continue anyway?"))
                return false;
            break;
        }

        case LC_SEGMENT:                              /* 0x01, 32-bit */
        case LC_SEGMENT_64: {                         /* 0x19, 64-bit */
            /* __LINKEDIT is the last segment; the signature blob lives at its end.
             * Remember where it is so it can be shrunk after the blob is removed. */
            void *seg = read_load_command(f, cmdsize);
            if (strcmp(((struct segment_command *)seg)->segname, "__LINKEDIT") == 0) {
                if (cmd == LC_SEGMENT)  { linkedit32_pos = ftello(f); memcpy(&linkedit32, seg, sizeof linkedit32); }
                else                    { linkedit64_pos = ftello(f); memcpy(&linkedit64, seg, sizeof linkedit64); }
            }
            free(seg);
            break;
        }

        case LC_SYMTAB:                               /* 0x02 */
            /* The string table sits right before the signature; it may need trimming. */
            symtab_pos  = ftello(f);
            symtab_size = cmdsize;
            break;

        case LC_CODE_SIGNATURE: {                     /* 0x1D: (b) the signature */
            if (i != ncmds - 1) {
                puts("LC_CODE_SIGNATURE is not the last load command, so couldn't remove.");
                break;
            }
            if (codesig_flag == 2) return true;                       /* --no-strip-codesig */
            if (codesig_flag == 0 && !ask("LC_CODE_SIGNATURE load command found. Remove it?"))
                return true;
            /* MacSploit passes --strip-codesig, so it always gets here. */

            struct linkedit_data_command *sig = read_load_command(f, cmdsize);
            fbzero(f, ftello(f), cmdsize);            /* 1. erase the command itself      */
            uint32_t dataoff  = FIX32(sig->dataoff,  mh->magic);   /* where the blob is   */
            uint32_t datasize = FIX32(sig->datasize, mh->magic);   /* how big it is       */
            free(sig);

            /* 2. If the blob is the very last thing in the file, cut it off:
             *    shrink the file (*slice_size, applied later by ftruncate), the
             *    __LINKEDIT segment and, if needed, the string table. Otherwise
             *    just overwrite the blob with zeros. The three "Warning: ..."
             *    messages in the binary are the cases where it cannot cut cleanly. */
            bool truncated = false;
            uint64_t le_fileoff = 0, le_filesize = 0;
            if (linkedit32_pos != -1)      { le_fileoff = FIX32(linkedit32.fileoff, mh->magic); le_filesize = FIX32(linkedit32.filesize, mh->magic); }
            else if (linkedit64_pos != -1) { le_fileoff = linkedit64.fileoff; le_filesize = linkedit64.filesize; /* swapped with 64-bit swaps in the binary */ }
            else fprintf(stderr, "Warning: __LINKEDIT segment not found.\n");

            if (linkedit32_pos != -1 || linkedit64_pos != -1) {
                if (le_fileoff + le_filesize != (uint64_t)*slice_size)
                    fprintf(stderr, "Warning: __LINKEDIT segment is not at the end of the file, so codesign will not work on the patched binary.\n");
                else if (dataoff + datasize != le_fileoff + le_filesize)
                    fprintf(stderr, "Warning: Codesignature is not at the end of __LINKEDIT segment, so codesign will not work on the patched binary.\n");
                else {
                    *slice_size -= datasize;              /* the file gets shorter */
                    /* trim the string table if it ran up to the signature
                     * (allowed slack: 16 bytes of alignment padding) */
                    if (symtab_pos == -1)
                        fprintf(stderr, "Warning: LC_SYMTAB load command not found. codesign might not work on the patched binary.\n");
                    else { /* re-read LC_SYMTAB, strsize -= overlap, write it back */ }
                    le_filesize -= datasize;              /* __LINKEDIT gets shorter */
                    /* vmsize = filesize rounded up to a 4 KB page; write the segment back */
                    truncated = true;
                }
            }
            if (!truncated)
                fbzero(f, header_offset + dataoff, datasize);

            /* 3. One command fewer in the header. */
            mh->ncmds      = FIX32(ncmds - 1, mh->magic);
            mh->sizeofcmds = FIX32(FIX32(mh->sizeofcmds, mh->magic) - cmdsize, mh->magic);
            return true;
        }
        }
        fseeko(f, cmdsize, SEEK_CUR);                 /* next command */
    }
    return true;
}


/* ------------------------------------------------------------------------------
 * insert_dylib  @ 0x100002e4e
 * Adds one "load this library" entry. This is the injection itself.
 * ------------------------------------------------------------------------------ */
bool insert_dylib(FILE *f, off_t header_offset, const char *dylib_path, off_t *slice_size)
{
    /* 1. Read the header: magic, cpu type, ncmds, sizeofcmds, ... (0x1C bytes). */
    struct mach_header header;
    fseeko(f, header_offset, SEEK_SET);
    fread(&header, sizeof header, 1, f);

    if (header.magic != MH_MAGIC && header.magic != MH_CIGAM &&
        header.magic != MH_MAGIC_64 && header.magic != MH_CIGAM_64) {
        printf("Unknown magic: 0x%x\n", header.magic);
        return false;
    }
    /* 64-bit headers have 4 extra reserved bytes: 0x20 instead of 0x1C. */
    size_t header_size = (header.magic == MH_MAGIC_64 || header.magic == MH_CIGAM_64)
                         ? sizeof(struct mach_header_64) : sizeof(struct mach_header);

    /* 2. Strip the signature first (see above). */
    if (!check_load_commands(f, &header, header_offset, header_offset + header_size,
                             dylib_path, slice_size))
        return true;   /* user said "no"; MacSploit never says no */

    /* 3. Build the new command. In memory it looks like:
     *
     *    offset  size  field                       value
     *    0x00    4     cmd                         0xC  (LC_LOAD_DYLIB)
     *    0x04    4     cmdsize                     0x18 + path rounded up to 8
     *    0x08    4     dylib.name.offset           0x18 (the path follows the struct)
     *    0x0C    4     dylib.timestamp             0
     *    0x10    4     dylib.current_version       0
     *    0x14    4     dylib.compatibility_version 0
     *    0x18    n     "@rpath/macsploit.dylib\0" + zero padding
     *
     * The YARA rule MacSploit_Injected_Host in detection/macsploit.yar matches exactly
     * this byte layout. */
    size_t path_len        = strlen(dylib_path);
    size_t padded_path_len = (path_len + 8) & ~(size_t)7;  /* room for '\0', 8-aligned */

    struct dylib_command dc;
    dc.cmd                         = FIX32(weak_flag ? LC_LOAD_WEAK_DYLIB : LC_LOAD_DYLIB, header.magic);
    dc.cmdsize                     = FIX32((uint32_t)(sizeof dc + padded_path_len), header.magic);
    dc.dylib.name.offset           = FIX32((uint32_t)sizeof dc, header.magic);
    dc.dylib.timestamp             = 0;
    dc.dylib.current_version       = 0;
    dc.dylib.compatibility_version = 0;
    uint32_t added_size = (uint32_t)(sizeof dc + padded_path_len);

    /* 4. Go to the first byte after the last existing command and make sure that
     *    space is unused (all zeros). Compilers leave padding between the load
     *    commands and the first section's code; the new command goes there. */
    uint32_t old_sizeofcmds = FIX32(header.sizeofcmds, header.magic);
    fseeko(f, header_offset + header_size + old_sizeofcmds, SEEK_SET);

    char *space = malloc(added_size);
    fread(space, added_size, 1, f);
    for (uint32_t i = 0; i < added_size; i++) {
        if (space[i] != 0) {
            if (!ask("It doesn't seem like there is enough empty space. Continue anyway?")) {
                free(space);
                return false;
            }
            break;
        }
    }
    free(space);
    fseeko(f, -(off_t)added_size, SEEK_CUR);           /* back to the start of the gap */

    /* 5. Write the command, then the path. */
    char *name = calloc(padded_path_len, 1);
    memcpy(name, dylib_path, path_len);
    fwrite(&dc, sizeof dc, 1, f);
    fwrite(name, padded_path_len, 1, f);
    free(name);

    /* 6. Tell the header about it: one more command, that many more bytes. */
    header.ncmds      = FIX32(FIX32(header.ncmds, header.magic) + 1, header.magic);
    header.sizeofcmds = FIX32(old_sizeofcmds + added_size, header.magic);
    fseeko(f, header_offset, SEEK_SET);
    fwrite(&header, sizeof header, 1, f);

    return true;
    /* From now on, every launch of this binary makes dyld resolve
     * "@rpath/macsploit.dylib" and load it before Roblox's own code runs. */
}


/* ------------------------------------------------------------------------------
 * main  @ 0x100003197  (outline; argument parsing and messages omitted)
 * MacSploit runs:  insert_dylib @rpath/macsploit.dylib <RobloxPlayer> --strip-codesig --all-yes
 * ------------------------------------------------------------------------------
 *   parse options with getopt_long (--weak --inplace --overwrite --strip-codesig
 *                                    --no-strip-codesig --all-yes)
 *   if the dylib path does not exist on disk: ask(...)   // "@rpath/..." never exists; --all-yes
 *   unless --inplace: copyfile(target, "<target>_patched") and patch the copy
 *   open the file "r+" and read the magic
 *   if FAT (universal, 0xCAFEBABE):
 *       for each architecture slice:
 *           insert_dylib(f, slice.offset, dylib, &slice.size)
 *           shrink the slice size in the fat header
 *       "Added %s to all archs in %s"
 *   else:
 *       insert_dylib(f, 0, dylib, &file_size)
 *   ftruncate(file, new size)        // physically cuts the old signature off
 *   "Added LC_LOAD_DYLIB to <target>_patched"
 */
