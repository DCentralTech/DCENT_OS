/* SPDX-License-Identifier: GPL-3.0-only
 * Actual adapter source, authored syscall endpoints, ordinary RAM medium.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "mapped_mtd_io.h"

static struct {
    struct stat status;
    struct mtd_info_user info;
    uint8_t bad[BBB_PART_BLOCKS];
    unsigned reads, writes, erases, modes, locks, stats;
    unsigned corrected, failed, add_corrected, hidden_failed;
    unsigned fail_stats_at, read_interrupts;
    int uid, flags, mode_error, lock_error, bbt_error;
    int short_read, short_write, read_error, write_error, erase_error;
    int swap_after_write;
    unsigned bbt_count, change_bbt_at;
} n;
static uint8_t *medium;
static void reset(void)
{
    memset(&n,0,sizeof(n));
    n.status.st_mode=S_IFCHR|0600; n.status.st_uid=0; n.status.st_nlink=1;
    n.status.st_dev=2; n.status.st_ino=27; n.status.st_rdev=makedev(90,22);
    n.info.type=MTD_NANDFLASH; n.info.size=BBB_PART_BLOCKS*BBB_BLOCK_BYTES;
    n.info.erasesize=BBB_BLOCK_BYTES; n.info.writesize=BBB_PAGE_BYTES;
    n.info.flags=MTD_WRITEABLE;
    n.flags=O_RDWR;
}
static int fake_fstat(int fd,struct stat *out) { assert(fd==37); *out=n.status; return 0; }
static uid_t fake_geteuid(void) { return (uid_t)n.uid; }
static int fake_fcntl(int fd,int request,...) { assert(fd==37 && request==F_GETFL); return n.flags; }
static int fake_flock(int fd,int request)
{
    assert(fd==37 && request==(LOCK_EX|LOCK_NB)); n.locks++;
    if(n.lock_error) { errno=EWOULDBLOCK;return -1; } return 0;
}
static int fake_ioctl(int fd,unsigned long request,...)
{
    assert(fd==37);
    va_list args;va_start(args,request);
    if(request==MTDFILEMODE) {
        int mode=va_arg(args,int);va_end(args);
        assert(mode==MTD_FILE_MODE_NORMAL);n.modes++;
        if(n.mode_error){errno=EINVAL;return -1;}return 0;
    }
    void *out=va_arg(args,void *);va_end(args);
    if(request==MEMGETINFO){memcpy(out,&n.info,sizeof(n.info));return 0;}
    if(request==ECCGETSTATS){
        if(++n.stats==n.fail_stats_at){errno=EIO;return -1;}
        struct mtd_ecc_stats stats={0};stats.corrected=n.corrected;stats.failed=n.failed;
        memcpy(out,&stats,sizeof(stats));errno=0;return 0;
    }
    if(request==MEMGETBADBLOCK){
        int64_t offset=*(int64_t *)out;
        assert(offset>=0 && offset%BBB_BLOCK_BYTES==0 && offset<BBB_PART_BLOCKS*BBB_BLOCK_BYTES);
        if(n.bbt_error){errno=EIO;return -1;}
        if(++n.bbt_count==n.change_bbt_at)n.bad[0]=1;
        return n.bad[offset/BBB_BLOCK_BYTES];
    }
    assert(request==MEMERASE);
    struct erase_info_user *erase=out;
    assert(erase->length==BBB_BLOCK_BYTES && erase->start%BBB_BLOCK_BYTES==0 &&
           erase->start<BBB_PART_BLOCKS*BBB_BLOCK_BYTES && !n.bad[erase->start/BBB_BLOCK_BYTES]);
    n.erases++;memset(medium+erase->start,255,BBB_BLOCK_BYTES);
    if(n.erase_error){errno=n.erase_error;return -1;}return 0;
}
static ssize_t fake_pread(int fd,void *out,size_t size,off_t offset)
{
    assert(fd==37 && size==BBB_PAGE_BYTES && offset>=0 && offset%BBB_PAGE_BYTES==0 &&
           offset<=BBB_PART_BLOCKS*BBB_BLOCK_BYTES-BBB_PAGE_BYTES);
    n.reads++;
    if(n.read_interrupts){n.read_interrupts--;errno=EINTR;return -1;}
    if(n.read_error){errno=n.read_error;return -1;}
    n.corrected+=n.add_corrected;n.failed+=n.hidden_failed;
    size_t count=n.short_read ? size/2 : size;
    memcpy(out,medium+offset,count);return (ssize_t)count;
}
static ssize_t fake_pwrite(int fd,const void *in,size_t size,off_t offset)
{
    assert(fd==37 && size==BBB_PAGE_BYTES && offset>=0 && offset%BBB_PAGE_BYTES==0 &&
           offset<=BBB_PART_BLOCKS*BBB_BLOCK_BYTES-BBB_PAGE_BYTES);
    n.writes++;
    size_t count=n.short_write ? size/2 : size;
    memcpy(medium+offset,in,count);
    if(n.swap_after_write)n.status.st_ino++;
    if(n.write_error){errno=n.write_error;return -1;}
    return (ssize_t)count;
}
#define fstat fake_fstat
#define geteuid fake_geteuid
#define fcntl fake_fcntl
#define flock fake_flock
#define ioctl fake_ioctl
#define pread fake_pread
#define pwrite fake_pwrite
/* The exact target mtd_fops has no fsync member; VFS returns EINVAL.
 * Reject accidental reintroduction of unsupported flush calls at compile time.
 */
#pragma GCC poison fsync fdatasync syncfs sync
#include "mapped_mtd_io.c"
#undef fstat
#undef geteuid
#undef fcntl
#undef flock
#undef ioctl
#undef pread
#undef pwrite

static void bind_ok(struct bbb_mtd_adapter *a,struct bbb_map_io *io)
{
    assert(!bbb_mtd_bind(a,37,&n.status));assert(!bbb_mtd_callbacks(a,io));
}
int main(void)
{
    unsigned cases=0;
    medium=malloc(BBB_PART_BLOCKS*BBB_BLOCK_BYTES);assert(medium);
    memset(medium,0x2a,BBB_PART_BLOCKS*BBB_BLOCK_BYTES);
    struct bbb_mtd_adapter a;
    struct bbb_map_io io;
    uint8_t page[BBB_PAGE_BYTES],map[BBB_PART_BLOCKS];
    memset(page,0x51,sizeof(page));
    reset();bind_ok(&a,&io);assert(n.modes==1 && n.locks==1);cases++;
    n.add_corrected=3;assert(!io.read(io.context,0,page) && a.corrected_bits==3);cases++;
    n.hidden_failed=1;assert(io.read(io.context,0,page)==-1 && errno==EBADMSG);cases++;
    reset();bind_ok(&a,&io);n.fail_stats_at=n.stats+1;
    assert(io.read(io.context,0,page)==-1 && !n.reads);cases++;
    reset();bind_ok(&a,&io);n.fail_stats_at=n.stats+2;
    assert(io.read(io.context,0,page)==-1 && n.reads==1);cases++;
    reset();bind_ok(&a,&io);n.short_read=1;
    assert(io.read(io.context,0,page)==-1 && errno==EIO);cases++;
    reset();bind_ok(&a,&io);n.read_interrupts=1;
    assert(!io.read(io.context,0,page) && n.reads==2);cases++;
    reset();bind_ok(&a,&io);n.read_interrupts=99;
    assert(io.read(io.context,0,page)==-1 && errno==EINTR && n.reads==8);cases++;
    reset();bind_ok(&a,&io);n.read_error=EACCES;
    assert(io.read(io.context,0,page)==-1 && errno==EACCES);cases++;
    reset();bind_ok(&a,&io);n.short_write=1;
    assert(io.program(io.context,0,page)==-1 && errno==EIO && n.writes==1);cases++;
    reset();bind_ok(&a,&io);n.write_error=EINTR;
    assert(io.program(io.context,0,page)==-1 && errno==EINTR && n.writes==1);cases++;
    reset();bind_ok(&a,&io);n.bad[0]=1;
    assert(io.program(io.context,0,page)==-1 && !n.writes);cases++;
    n.bbt_error=1;assert(io.observe(io.context,map)==-1 && map[0]==2);cases++;
    reset();bind_ok(&a,&io);n.erase_error=EINTR;
    assert(io.erase(io.context,0)==-1 && errno==EINTR && n.erases==1);cases++;
    reset();bind_ok(&a,&io);n.status.st_rdev++;
    assert(io.program(io.context,0,page)==-1 && !n.writes);cases++;
    reset();bind_ok(&a,&io);
    assert(io.read(io.context,1,page)==-1 && !n.reads);
    assert(io.program(io.context,BBB_PART_BLOCKS*BBB_BLOCK_BYTES,page)==-1 && !n.writes);cases++;
    reset();n.uid=1000;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound && errno==EPERM);cases++;
    reset();n.flags=O_RDONLY;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound);cases++;
    reset();n.flags=O_RDWR|O_APPEND;
    assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound && errno==EINVAL && !n.locks);cases++;
    reset();n.info.writesize=4096;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound);cases++;
    reset();n.mode_error=1;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound && n.locks==1 && n.modes==1);cases++;
    reset();n.lock_error=1;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound);cases++;
    reset();n.fail_stats_at=1;assert(bbb_mtd_bind(&a,37,&n.status)==-1 && !a.bound);cases++;
    reset();bind_ok(&a,&io);n.failed=UINT32_MAX;n.hidden_failed=1;
    assert(io.read(io.context,0,page)==-1 && errno==EBADMSG);cases++;
    reset();bind_ok(&a,&io);n.swap_after_write=1;
    assert(io.program(io.context,0,page)==-1 && errno==ESTALE && n.writes==1);cases++;
    reset();bind_ok(&a,&io);assert(!bbb_mtd_recheck(&a));n.info.erasesize*=2;
    assert(bbb_mtd_recheck(&a)==-1 && !n.erases && !n.writes);cases++;
    reset();bind_ok(&a,&io);n.status.st_ino++;
    assert(bbb_mtd_recheck(&a)==-1 && errno==ESTALE);cases++;
    reset();n.status.st_mode=S_IFREG|0600;assert(bbb_mtd_bind(&a,37,&n.status)==-1);cases++;
    reset();n.status.st_nlink=2;assert(bbb_mtd_bind(&a,37,&n.status)==-1);cases++;

    /* Actual mapped core runs over this actual adapter, using only fake syscalls. */
    reset();n.bad[0]=n.bad[64]=1;bind_ok(&a,&io);
    memset(medium,0x2a,BBB_PART_BLOCKS*BBB_BLOCK_BYTES);
    struct bbb_map_plan plan;
    struct bbb_map_progress progress;
    assert(!io.observe(io.context,map) && !bbb_map_prepare(&plan,map));
    uint8_t *before=malloc(BBB_PAYLOAD_BYTES),*after=malloc(BBB_PAYLOAD_BYTES);
    assert(before && after);memset(before,0x2a,BBB_PAYLOAD_BYTES);memset(after,0x51,BBB_PAYLOAD_BYTES);
    assert(!bbb_map_replace(&plan,before,BBB_PAYLOAD_BYTES,after,BBB_PAYLOAD_BYTES,&io,&progress));
    assert(!bbb_mtd_recheck(&a) && n.erases==256 && n.writes==16384);
    for(unsigned block=0;block<BBB_PART_BLOCKS;block++){
        int touched=0;
        for(unsigned logical=0;logical<BBB_PAYLOAD_BLOCKS;logical++)if(plan.physical[logical]==block)touched=1;
        for(unsigned at=0;at<BBB_BLOCK_BYTES;at++)assert(medium[block*BBB_BLOCK_BYTES+at]==(touched?0x51:0x2a));
    }
    cases++;
    assert(!bbb_map_replace(&plan,after,BBB_PAYLOAD_BYTES,before,BBB_PAYLOAD_BYTES,&io,&progress));
    assert(!bbb_mtd_recheck(&a));
    for(unsigned i=0;i<BBB_PART_BLOCKS*BBB_BLOCK_BYTES;i++)assert(medium[i]==0x2a);
    cases++;
    free(after);free(before);free(medium);
    printf("%u MTD adapter cases passed; fake syscalls and RAM only\n",cases);
    return 0;
}
