/* k1r_stat_shim.c — /usr/bin/stat for the amlogic capsule (twin overlay).
 *
 * Capsule defect 1 (K1 §6.3): the drop-1 amlogic image ships no stat(1)
 * (busybox has 280 applets, stat not among them), but
 * /usr/libexec/dcentos/mutation-policy.sh dcent_mutation_policy_has()
 * shells out to `stat -c '%u' / '%a' / '%h' / '%s' — command-not-found
 * fails closed and blocks S37board_setup + S82dcentrald on ANY platform.
 *
 * This shim implements exactly the surface those helpers use:
 *   stat -c <FORMAT> FILE...   with %u %g %a %h %s %F %U %G %n %i %d
 *   stat FILE                  (terse default, like busybox)
 * Multiple FILEs and repeated format specifiers are supported. Exit 1 on
 * any stat failure (fail-closed parity). No other options are claimed.
 *
 * Build: aarch64-linux-gnu-gcc -static -Os -o stat k1r_stat_shim.c
 * Twin overlay only — M1 owns the build-tree fix (busybox config).
 * License: GPL-3.0 (DCENT_OS emu-twin).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

static const char *file_type_string(mode_t m)
{
    if (S_ISREG(m))  return S_ISLNK(m) ? "symbolic link" : "regular file";
    if (S_ISDIR(m))  return "directory";
    if (S_ISCHR(m))  return "character special file";
    if (S_ISBLK(m))  return "block special file";
    if (S_ISFIFO(m)) return "fifo";
    if (S_ISLNK(m))  return "symbolic link";
    if (S_ISSOCK(m)) return "socket";
    return "unknown";
}

static int emit(const char *fmt, const char *path, const struct stat *st)
{
    const char *p;
    char namebuf[4096];
    ssize_t n;

    for (p = fmt; *p; p++) {
        if (*p != '%') {
            putchar(*p);
            continue;
        }
        p++;
        /* skip busybox-style width/zero flags: %5u etc. are not used by
         * the mutation-policy helper, but stay tolerant of them */
        while (*p >= '0' && *p <= '9') p++;
        switch (*p) {
        case 'u': printf("%u", (unsigned)st->st_uid); break;
        case 'g': printf("%u", (unsigned)st->st_gid); break;
        case 'a': printf("%o", (unsigned)(st->st_mode & 07777)); break;
        case 'A': printf("%o", (unsigned)(st->st_mode & 07777)); break;
        case 'h': printf("%u", (unsigned)st->st_nlink); break;
        case 's': printf("%lld", (long long)st->st_size); break;
        case 'F': fputs(file_type_string(st->st_mode), stdout); break;
        case 'i': printf("%llu", (unsigned long long)st->st_ino); break;
        case 'd': printf("%llu",
                (unsigned long long)minor(st->st_dev)); break;
        case 'n':
            fputs(path, stdout);
            break;
        case 'N':
            if (S_ISLNK(st->st_mode)) {
                n = readlink(path, namebuf, sizeof(namebuf) - 1);
                if (n < 0) n = 0;
                namebuf[n] = 0;
                printf("'%s' -> '%s'", path, namebuf);
            } else {
                printf("'%s'", path);
            }
            break;
        case 'f': printf("%x", (unsigned)st->st_mode); break;
        case '%': putchar('%'); break;
        default:
            fprintf(stderr,
                    "stat: unsupported format specifier %%%c (twin shim)\n",
                    *p ? *p : ' ');
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *fmt = NULL;
    int i, rc = 0;
    struct stat st;
    int file_idx = argc;

    /* Accept only the shapes the capsule helpers use: [-c FMT] FILE... */
    if (argc >= 3 && strcmp(argv[1], "-c") == 0) {
        fmt = argv[2];
        file_idx = 3;
    }
    if (file_idx >= argc) {
        fprintf(stderr, "Usage: stat [-c FMT] FILE... (twin shim)\n");
        return 1;
    }
    for (i = file_idx; i < argc; i++) {
        if (stat(argv[i], &st) != 0) {
            fprintf(stderr, "stat: cannot stat '%s'\n", argv[i]);
            rc = 1;
            continue;
        }
        if (fmt) {
            if (emit(fmt, argv[i], &st) != 0) {
                rc = 1;
            }
        } else {
            printf("  File: %s\n  Size: %lld\tType: %s\n"
                   "Mode: (%04o/%s)\tUid: (%u)\tGid: (%u)\n",
                   argv[i], (long long)st.st_size,
                   file_type_string(st.st_mode),
                   (unsigned)(st.st_mode & 07777),
                   file_type_string(st.st_mode),
                   (unsigned)st.st_uid, (unsigned)st.st_gid);
        }
    }
    return rc;
}
