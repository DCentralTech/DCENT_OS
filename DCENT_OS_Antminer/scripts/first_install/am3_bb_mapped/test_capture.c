/* SPDX-License-Identifier: GPL-3.0-only
 * Authored HOST syscall endpoints, no real MTD, mount or target execution. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main legacy_rw_main
#include "test_mtd_io.c"
#undef main
#include <linux/magic.h>
#include <sys/mman.h>
#include <sys/vfs.h>
#include "capture_file.h"

static struct {
    struct stat st;
    int flags, fs_type, map_error, unmap_error, fail_stat_at;
    unsigned checks, mappings, unmappings, swap_at, time_at;
} o;
static uint8_t *ram;
static void output_reset(void)
{
    memset(&o,0,sizeof(o));
    o.st.st_mode=S_IFREG|0600;o.st.st_uid=0;o.st.st_gid=0;o.st.st_nlink=1;
    o.st.st_size=BBB_PAYLOAD_BYTES;o.st.st_blocks=BBB_PAYLOAD_BYTES/512;o.st.st_dev=3;o.st.st_ino=38;
    o.flags=O_RDWR;o.fs_type=TMPFS_MAGIC;
    memset(ram,0xa5,BBB_PAYLOAD_BYTES);
}
static int output_fstat(int fd,struct stat *st)
{
    assert(fd==38);o.checks++;
    if(o.fail_stat_at==(int)o.checks){errno=EIO;return -1;}
    if(o.swap_at==o.checks)o.st.st_ino++;
    if(o.time_at==o.checks)o.st.st_mtime++;
    *st=o.st;return 0;
}
static int output_fcntl(int fd,int cmd,...)
{ assert(fd==38 && cmd==F_GETFL);return o.flags; }
static int output_fstatfs(int fd,struct statfs *fs)
{ assert(fd==38);memset(fs,0,sizeof(*fs));fs->f_type=o.fs_type;return 0; }
static void *output_mmap(void *address,size_t length,int prot,int flags,int fd,off_t offset)
{
    assert(!address && length==BBB_PAYLOAD_BYTES && prot==(PROT_READ|PROT_WRITE) &&
           flags==MAP_SHARED && fd==38 && !offset);o.mappings++;
    if(o.map_error){errno=ENOMEM;return MAP_FAILED;}return ram;
}
static int output_munmap(void *address,size_t length)
{
    assert(address==ram && length==BBB_PAYLOAD_BYTES);o.unmappings++;
    if(o.unmap_error){errno=EIO;return -1;}return 0;
}
#define fstat output_fstat
#define fcntl output_fcntl
#define fstatfs output_fstatfs
#define mmap output_mmap
#define munmap output_munmap
/* A new capture-file API must not acquire or mutate NAND/namespace state. */
#pragma GCC poison open openat close unlink unlinkat ioctl pwrite fsync fdatasync syncfs sync fork execve mount
#include "capture_file.c"
#undef fstat
#undef fcntl
#undef fstatfs
#undef mmap
#undef munmap

static void capture_ready(struct bbb_mtd_adapter *a,struct bbb_map_plan *plan)
{
    reset();output_reset();n.flags=O_RDONLY;
    memset(medium,0x2a,BBB_PART_BLOCKS*BBB_BLOCK_BYTES);
    assert(!bbb_mtd_capture_bind(a,37,&n.status));
    struct bbb_map_io io;uint8_t map[BBB_PART_BLOCKS];
    assert(!bbb_mtd_capture_callbacks(a,&io) && !io.erase && !io.program);
    assert(!io.observe(io.context,map) && !bbb_map_prepare(plan,map));
}
static void invalidated(struct bbb_mtd_adapter *a,struct bbb_map_io old)
{
    struct bbb_map_io io=old;uint8_t page[BBB_PAGE_BYTES];
    assert(!a->bound && !a->access && a->fd==-1);
    assert(bbb_mtd_callbacks(a,&io)==-1 && !io.read && !io.erase && !io.program);
    io=old;assert(bbb_mtd_capture_callbacks(a,&io)==-1 && !io.read && !io.erase && !io.program);
    assert(erase_block(a,0)==-1 && program_page(a,0,page)==-1 && !n.writes && !n.erases);
    unsigned reads=n.reads;assert(old.read(old.context,0,page)==-1 && n.reads==reads);
}
int main(void)
{
    /* The normal test owner runs the existing31 RW cases separately. */
    medium=malloc(BBB_PART_BLOCKS*BBB_BLOCK_BYTES);ram=malloc(BBB_PAYLOAD_BYTES);
    assert(medium && ram);
    struct bbb_mtd_adapter a;struct bbb_map_plan plan;struct bbb_map_io io,old;
    struct bbb_capture_observation report;uint8_t page[BBB_PAGE_BYTES];unsigned cases=0;

    capture_ready(&a,&plan);n.add_corrected=1;o.time_at=2;
    assert(!bbb_capture_to_tmpfs(&a,&plan,38,&report) && report.complete_candidate &&
           report.core_result==BBB_MAP_OK && report.captured_pages==16384 &&
           report.corrected_bits_after-report.corrected_bits_before==16384 &&
           o.unmappings==1 && !n.writes && !n.erases);
    for(unsigned i=0;i<BBB_PAYLOAD_BYTES;i++){assert(ram[i]==0x2a);}cases++;

    capture_ready(&a,&plan);n.info.flags=0;
    assert(!bbb_capture_to_tmpfs(&a,&plan,38,&report) && report.complete_candidate);cases++;
    capture_ready(&a,&plan);assert(bbb_mtd_callbacks(&a,&io)==-1 && !io.erase && !io.read);
    assert(erase_block(&a,0)==-1 && program_page(&a,0,page)==-1 && !n.writes && !n.erases);cases++;
    reset();bind_ok(&a,&old);n.flags=O_RDONLY;assert(!bbb_mtd_capture_bind(&a,37,&n.status));
    assert(old.erase(old.context,0)==-1 && old.program(old.context,0,page)==-1 && !n.writes && !n.erases);cases++;

    int rejected_flags[]={O_RDWR,O_WRONLY,O_PATH,O_RDONLY|O_APPEND};
    for(unsigned i=0;i<sizeof(rejected_flags)/sizeof(rejected_flags[0]);i++){
        reset();bind_ok(&a,&old);n.flags=rejected_flags[i];
        assert(bbb_mtd_capture_bind(&a,37,&n.status)==-1);invalidated(&a,old);cases++;
    }
    reset();bind_ok(&a,&old);n.flags=O_RDONLY;
    assert(bbb_mtd_capture_bind(&a,37,NULL)==-1);invalidated(&a,old);cases++;
    reset();bind_ok(&a,&old);n.flags=O_RDONLY;n.uid=1000;
    assert(bbb_mtd_capture_bind(&a,37,&n.status)==-1);invalidated(&a,old);cases++;
    reset();bind_ok(&a,&old);n.flags=O_RDONLY;n.mode_error=1;
    assert(bbb_mtd_capture_bind(&a,37,&n.status)==-1);invalidated(&a,old);cases++;
    reset();n.flags=O_RDONLY;assert(!bbb_mtd_capture_bind(&a,37,&n.status));
    assert(!bbb_mtd_capture_callbacks(&a,&old));n.flags=O_RDONLY;
    assert(bbb_mtd_bind(&a,37,&n.status)==-1);invalidated(&a,old);cases++;

    capture_ready(&a,&plan);n.hidden_failed=1;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate &&
           report.core_result==BBB_MAP_READ && !report.captured_pages && o.unmappings==1);cases++;
    capture_ready(&a,&plan);n.short_read=1;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && o.unmappings==1);cases++;
    capture_ready(&a,&plan);n.read_error=EIO;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate);cases++;
    capture_ready(&a,&plan);n.change_bbt_at=n.bbt_count+768*2+1;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate &&
           report.captured_pages==16384 && report.core_result==BBB_MAP_CHANGED && o.unmappings==1);cases++;
    capture_ready(&a,&plan);plan.bad[0]=2;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !o.mappings && !n.reads);cases++;
    capture_ready(&a,&plan);memset(plan.bad,1,sizeof(plan.bad));
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !o.mappings && !n.reads);cases++;

    for(unsigned defect=0;defect<11;defect++){
        capture_ready(&a,&plan);
        switch(defect){
        case 0:o.st.st_mode=S_IFCHR|0600;break;
        case 1:o.st.st_uid=1000;break;
        case 2:o.st.st_gid=1000;break;
        case 3:o.st.st_nlink=2;break;
        case 4:o.st.st_size--;break;
        case 5:o.st.st_mode=S_IFREG|0644;break;
        case 6:o.flags=O_RDONLY;break;
        case 7:o.flags=O_RDWR|O_APPEND;break;
        case 8:o.flags=O_PATH;break;
        case 9:o.fs_type=0xef53;break;
        case 10:o.st.st_blocks=0;break;
        }
        assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && !o.mappings && !n.reads);cases++;
    }
    capture_ready(&a,&plan);o.map_error=1;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && !o.unmappings && !n.reads);cases++;
    capture_ready(&a,&plan);o.unmap_error=1;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && o.unmappings==1);cases++;
    for(unsigned at=2;at<=3;at++){
        capture_ready(&a,&plan);o.swap_at=at;
        assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && o.unmappings==1);cases++;
    }
    capture_ready(&a,&plan);o.fail_stat_at=2;
    assert(bbb_capture_to_tmpfs(&a,&plan,38,&report)==-1 && !report.complete_candidate && o.unmappings==1);cases++;
    assert(!n.writes && !n.erases);
    free(ram);free(medium);
    printf("%u capture-only HOST shim cases passed; no real MTD/mount/target\n",cases);
    return 0;
}
