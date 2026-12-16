/* SPDX-License-Identifier: GPL-3.0-only
 * New helper-boundary tests only: real helper and unchanged mapped libraries,
 * fake inherited NAND/sysfs and RAM mapping. No device paths are opened.
 * Link with --wrap for: open,close,read,fstat,fcntl,flock,ioctl,geteuid,
 * fopen,access,pread,pwrite,mmap,munmap,fstatfs,__read_chk. Do not link libraries twice.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <mtd/mtd-user.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <unistd.h>
#include "capture_file.h"

#ifdef BBB_CAPTURE_INTEGRATION_HELPER
static int integration_source_fd = -1, integration_output_fd = -1, integration_coordinator_fd = -1;
#define SOURCE_FD integration_source_fd
#define OUTPUT_FD integration_output_fd
#define COORDINATOR_FD integration_coordinator_fd
#define FAKE_FD_BASE 1048576
int __real_fstat(int, struct stat *);
int __real_fcntl(int, int, ...);
int __real_flock(int, int);
int __real_close(int);
int __real_open(const char *, int, ...);
uid_t __real_geteuid(void);
int __real_fstatfs(int, struct statfs *);
void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_munmap(void *, size_t);
#else
enum { SOURCE_FD = 10, OUTPUT_FD = 11, COORDINATOR_FD = 42 };
#define FAKE_FD_BASE 100
#endif
struct fake_file { unsigned char data[256]; size_t length, at; int used, directory; ino_t inode; };
static struct fake_file files[128];
static uint8_t bad_blocks[BBB_PART_BLOCKS];
static unsigned char *output_bytes;
static unsigned data_reads, map_calls, maps, unmaps, source_lock_calls, unlocks, descriptor_closes;
static int source_flags, source_bad_dev, nonroot, bad_offset, nonram, mounted_nand, attached_ubi;
static unsigned nand_io_size;
static int wrong_recovery_model, wrong_recovery_compatible;
static int alias_report, short_allocation, map_drift, ecc_failure, unmap_failure, flush_failure;
static int coordinator_held, source_held, mapping_live, report_error, helper_status;
static uint32_t failed_reads;
#ifndef BBB_CAPTURE_INTEGRATION_HELPER
static jmp_buf helper_jump;
#endif
static char report_text[8192], error_text[2048];
static size_t report_length, error_length;

#ifndef BBB_CAPTURE_INTEGRATION_HELPER
static int helper_printf(const char *format, ...);
static int helper_fprintf(FILE *stream, const char *format, ...);
static int helper_fflush(FILE *stream);
static int helper_ferror(FILE *stream);
_Noreturn static void helper_exit(int status);
#endif

#ifndef BBB_CAPTURE_INTEGRATION_HELPER
#define printf helper_printf
#define fprintf helper_fprintf
#define fflush helper_fflush
#define ferror helper_ferror
#define exit helper_exit
#endif
#define main capture_helper_main
#include "../am3_bb_mapped_capture.c"
#undef main
#ifndef BBB_CAPTURE_INTEGRATION_HELPER
#undef exit
#undef ferror
#undef fflush
#undef fprintf
#undef printf
#endif

/* Existing libraries are included unchanged, so link-wrap intercepts their
 * system calls without renaming the public struct's read/program members. */
#include "mapped_writer.c"
#include "mapped_mtd_io.c"
#include "capture_file.c"

static void output_stat(struct stat *st)
{
    memset(st, 0, sizeof(*st));
    st->st_dev = 4; st->st_ino = OUTPUT_FD; st->st_mode = S_IFREG | 0600;
    st->st_nlink = 1; st->st_size = BBB_PAYLOAD_BYTES;
    st->st_blocks = BBB_PAYLOAD_BYTES / 512 - (short_allocation ? 1 : 0);
}
int __wrap_fstat(int fd, struct stat *st)
{
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    if (fd == SOURCE_FD || fd == OUTPUT_FD || fd < 3) return __real_fstat(fd, st);
#endif
    if (fd == OUTPUT_FD || (alias_report && fd == STDOUT_FILENO)) {
        output_stat(st); return 0;
    }
    memset(st, 0, sizeof(*st)); st->st_dev = 1; st->st_nlink = 1;
    if (fd == SOURCE_FD) {
        st->st_ino = SOURCE_FD; st->st_mode = S_IFCHR | 0600;
        st->st_rdev = makedev(90, source_bad_dev ? 24 : 22); return 0;
    }
    if (fd >= FAKE_FD_BASE && fd < FAKE_FD_BASE+128 && files[fd-FAKE_FD_BASE].used) {
        struct fake_file *f = &files[fd-FAKE_FD_BASE];
        st->st_ino = f->inode; st->st_mode = f->directory ? S_IFDIR | 0755 : S_IFREG | 0600;
        return 0;
    }
    if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
        st->st_dev = 3; st->st_ino = (ino_t)fd; st->st_mode = S_IFIFO | 0600; return 0;
    }
    assert(!"unexpected fstat descriptor"); return -1;
}
int __wrap_fcntl(int fd, int command, ...)
{
    assert(command == F_GETFL);
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    if (fd == SOURCE_FD || fd == OUTPUT_FD) return __real_fcntl(fd, command);
#endif
    if (fd == SOURCE_FD) return source_flags;
    if (fd == OUTPUT_FD) return O_RDWR;
    assert(!"unexpected fcntl descriptor"); return -1;
}
int __wrap_flock(int fd, int operation)
{
    if (operation & LOCK_UN) { ++unlocks; return -1; }
    assert(fd == SOURCE_FD && operation == (LOCK_EX | LOCK_NB));
    ++source_lock_calls;
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    int result = __real_flock(fd, operation); if (!result) source_held = 1; return result;
#else
    source_held = 1; return 0;
#endif
}
uid_t __wrap_geteuid(void) {
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    return __real_geteuid();
#else
    return nonroot ? 1000 : 0;
#endif
}
int __wrap_close(int fd)
{
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    if (fd < FAKE_FD_BASE || fd >= FAKE_FD_BASE+128) {
        if (fd == SOURCE_FD || fd == OUTPUT_FD || fd == COORDINATOR_FD) ++descriptor_closes;
        return __real_close(fd);
    }
#endif
    if (fd == SOURCE_FD || fd == OUTPUT_FD || fd == COORDINATOR_FD) {
        ++descriptor_closes;
        if (fd == COORDINATOR_FD) coordinator_held = 0;
        return 0;
    }
    assert(fd >= FAKE_FD_BASE && fd < FAKE_FD_BASE+128 && files[fd-FAKE_FD_BASE].used);
    files[fd-FAKE_FD_BASE].used = 0; return 0;
}

static int ordinary(const void *bytes, size_t size, int directory, ino_t inode)
{
    for (unsigned i = 0; i < 128; i++) if (!files[i].used) {
        assert(size <= sizeof(files[i].data)); memset(&files[i], 0, sizeof(files[i]));
        if (size) memcpy(files[i].data, bytes, size);
        files[i].length = size; files[i].used = 1; files[i].directory = directory; files[i].inode = inode;
        return (int)i + FAKE_FD_BASE;
    }
    assert(!"fake descriptor table exhausted"); return -1;
}
int __wrap_open(const char *path, int flags, ...)
{
    static const uint32_t offsets[12] = {0,0x20000,0x40000,0x60000,0x80000,0x240000,
                                       0x260000,0x280000,0x800000,0x1c00000,0x1e00000,0x2000000};
    unsigned char nand_reg[12] = {0};
    static const unsigned char gpmc_reg[8] = {0x50,0,0,0,1,0,0,0};
    static const unsigned char ranges[16] = {0,0,0,0,0,0,0,0,8,0,0,0,0x10,0,0,0};
    const char *node = "/sys/firmware/devicetree/base/ocp/gpmc@50000000/nand@0,0";
    char suffix[80], text[80], extra; unsigned part;
    assert((flags & O_ACCMODE) == O_RDONLY);
    if (flags & O_DIRECTORY) {
        if (!strcmp(path,node)) return ordinary(NULL,0,1,1);
        if (sscanf(path,"/sys/class/mtd/mtd%u/%79s%c",&part,suffix,&extra)==2 && part<12) {
            if (!strcmp(suffix,"device")) return ordinary(NULL,0,1,2);
            if (!strcmp(suffix,"device/of_node")) return ordinary(NULL,0,1,1);
        }
        assert(!"unexpected directory lookup");
    }
    if (sscanf(path,"/sys/class/mtd/mtd%u/%79s%c",&part,suffix,&extra)==2 && part<12 && !strcmp(suffix,"offset")) {
        int n=snprintf(text,sizeof(text),"%u\n",offsets[part]+((bad_offset && part==11)?BBB_BLOCK_BYTES:0));
        assert(n>0 && (size_t)n<sizeof(text)); return ordinary(text,(size_t)n,0,3);
    }
    if (!strcmp(path,"/sys/class/mtd/mtd11/name")) return ordinary("nvdata\n",7,0,4);
    if (!strcmp(path,"/sys/class/mtd/mtd11/dev")) {
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
        struct stat st; assert(!__real_fstat(SOURCE_FD,&st));
        int n=snprintf(text,sizeof(text),"%u:%u\n",major(st.st_rdev),minor(st.st_rdev));
        assert(n>0 && (size_t)n<sizeof(text)); return ordinary(text,(size_t)n,0,5);
#else
        return ordinary("90:22\n",6,0,5);
#endif
    }
    if (!strcmp(path,"/etc/dcentos/board_target")) return ordinary("am3-bb-s19jpro\n",14,0,6);
    if (!strcmp(path,"/sys/firmware/devicetree/base/ocp/gpmc@50000000/nand@0,0/reg")) {
        nand_reg[11] = nand_io_size;
        return ordinary(nand_reg,sizeof(nand_reg),0,7);
    }
    if (!strcmp(path,"/sys/firmware/devicetree/base/model")) {
        static const char model[] = "DCENT BBCtrl S19j NAND RAM recovery";
        static const char other[] = "TI AM335x BeagleBone";
        return wrong_recovery_model ? ordinary(other,sizeof(other),0,12) : ordinary(model,sizeof(model),0,12);
    }
    if (!strcmp(path,"/sys/firmware/devicetree/base/compatible")) {
        static const char compatible[] = "ti,am335x-bone\0ti,am33xx";
        static const char other[] = "ti,am335x-bone\0ti,foreign";
        return wrong_recovery_compatible ? ordinary(other,sizeof(other),0,13) : ordinary(compatible,sizeof(compatible),0,13);
    }
    if (!strcmp(path,"/sys/firmware/devicetree/base/ocp/gpmc@50000000/reg")) return ordinary(gpmc_reg,sizeof(gpmc_reg),0,8);
    if (!strcmp(path,"/sys/firmware/devicetree/base/ocp/gpmc@50000000/ranges")) return ordinary(ranges,sizeof(ranges),0,9);
    if (!strcmp(path,"/sys/firmware/devicetree/base/ocp/gpmc@50000000/compatible")) return ordinary("ti,am3352-gpmc",sizeof("ti,am3352-gpmc"),0,10);
    if (!strcmp(path,"/sys/class/ubi/ubi0/mtd_num") && attached_ubi) return ordinary("11\n",3,0,11);
    assert(!"unexpected open path"); return -1;
}
ssize_t __wrap_read(int fd, void *buffer, size_t size)
{
    assert(fd>=FAKE_FD_BASE && fd<FAKE_FD_BASE+128 && files[fd-FAKE_FD_BASE].used);
    struct fake_file *f=&files[fd-FAKE_FD_BASE]; size_t left=f->length-f->at;
    if (size>left) size=left;
    memcpy(buffer,f->data+f->at,size); f->at+=size; return (ssize_t)size;
}
/* Fortified known-size reads must stay inside the same authored endpoint.
 * Keep the capacity contract; never disable fortification to bypass the fake. */
ssize_t __wrap___read_chk(int fd, void *buffer, size_t size, size_t capacity)
{
    assert(size <= capacity);
    return __wrap_read(fd, buffer, size);
}
int __wrap_access(const char *path, int mode)
{
    assert(mode==F_OK && !strncmp(path,"/sys/class/ubi/ubi",18));
    if (attached_ubi && !strcmp(path,"/sys/class/ubi/ubi0/mtd_num")) return 0;
    errno=ENOENT; return -1;
}
FILE *__wrap_fopen(const char *path, const char *mode)
{
    static char mtd[] = "dev: size erasesize name\n"
      "mtd0: 00020000 00020000 \"spl\"\n"
      "mtd1: 00020000 00020000 \"spl_backup1\"\n"
      "mtd2: 00020000 00020000 \"spl_backup2\"\n"
      "mtd3: 00020000 00020000 \"spl_backup3\"\n"
      "mtd4: 001c0000 00020000 \"u-boot\"\n"
      "mtd5: 00020000 00020000 \"bootenv\"\n"
      "mtd6: 00020000 00020000 \"fdt\"\n"
      "mtd7: 00500000 00020000 \"kernel\"\n"
      "mtd8: 01400000 00020000 \"root\"\n"
      "mtd9: 00200000 00020000 \"config\"\n"
      "mtd10: 00200000 00020000 \"sig\"\n"
      "mtd11: 06000000 00020000 \"nvdata\"\n";
    static char mounts[256];
    assert(!strcmp(mode,"r"));
    if (!strcmp(path,"/proc/mtd")) return fmemopen(mtd,strlen(mtd),"r");
    assert(!strcmp(path,"/proc/mounts"));
    int n=snprintf(mounts,sizeof(mounts),"rootfs / %s rw 0 0\n/dev/mmcblk0p2 /mnt/recovery-data ext4 rw 0 0\n%s",
                   nonram?"ext4":"rootfs",mounted_nand?"/dev/mtdblock11 /bad jffs2 rw 0 0\n":"");
    assert(n>0 && (size_t)n<sizeof(mounts)); return fmemopen(mounts,(size_t)n,"r");
}
int __wrap_ioctl(int fd, unsigned long request, ...)
{
    assert(fd==SOURCE_FD); va_list ap; va_start(ap,request);
    if (request==MTDFILEMODE) { int mode=va_arg(ap,int); va_end(ap); assert(mode==MTD_FILE_MODE_NORMAL); return 0; }
    if (request==MEMGETINFO) {
        struct mtd_info_user *info=va_arg(ap,struct mtd_info_user *);va_end(ap);
        memset(info,0,sizeof(*info)); info->type=MTD_NANDFLASH;
        info->size=BBB_PART_BLOCKS*BBB_BLOCK_BYTES; info->erasesize=BBB_BLOCK_BYTES; info->writesize=BBB_PAGE_BYTES; return 0;
    }
    if (request==ECCGETSTATS) {
        struct mtd_ecc_stats *stats=va_arg(ap,struct mtd_ecc_stats *);va_end(ap);
        memset(stats,0,sizeof(*stats)); stats->failed=failed_reads; return 0;
    }
    if (request==MEMGETBADBLOCK) {
        int64_t offset=*va_arg(ap,int64_t *);va_end(ap);assert(offset>=0 && offset%BBB_BLOCK_BYTES==0);
        unsigned block=(unsigned)(offset/BBB_BLOCK_BYTES); assert(block<BBB_PART_BLOCKS); ++map_calls;
        if (map_drift && data_reads==BBB_PAYLOAD_BYTES/BBB_PAGE_BYTES) bad_blocks[3]=1;
        return bad_blocks[block];
    }
    va_end(ap);assert(!"write or unknown ioctl attempted"); return -1;
}
ssize_t __wrap_pread(int fd, void *buffer, size_t size, off_t offset)
{
    assert(fd==SOURCE_FD && source_held && coordinator_held && size==BBB_PAGE_BYTES && offset>=0 && offset%BBB_PAGE_BYTES==0);
    unsigned block=(unsigned)((uint64_t)offset/BBB_BLOCK_BYTES); assert(block<BBB_PART_BLOCKS && !bad_blocks[block]);
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    uint32_t physical_page=(uint32_t)((uint64_t)offset/BBB_PAGE_BYTES);
    for (size_t i=0;i<size;i++) ((unsigned char *)buffer)[i]=(unsigned char)(17u*physical_page+29u*(uint32_t)i+0x53u);
    for (unsigned i=0;i<4;i++) ((unsigned char *)buffer)[i]=(unsigned char)(physical_page>>(8u*i));
#else
    memset(buffer,(int)(block&255),size); ((unsigned char *)buffer)[1]=(unsigned char)(block>>8);
#endif
    ++data_reads;
    if (ecc_failure && data_reads==1) ++failed_reads;
    return (ssize_t)size;
}
ssize_t __wrap_pwrite(int fd, const void *buffer, size_t size, off_t offset)
{
    (void)fd;(void)buffer;(void)size;(void)offset;assert(!"NAND write attempted");return -1;
}
void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset)
{
    assert(!address && length==BBB_PAYLOAD_BYTES && protection==(PROT_READ|PROT_WRITE) && flags==MAP_SHARED && fd==OUTPUT_FD && offset==0);
    assert(!output_bytes);
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    output_bytes=__real_mmap(address,length,protection,flags,fd,offset);
    if(output_bytes==MAP_FAILED){output_bytes=NULL;return MAP_FAILED;}
#else
    output_bytes=calloc(1,length); assert(output_bytes);
#endif
    ++maps;mapping_live=1;return output_bytes;
}
int __wrap_munmap(void *address, size_t length)
{
    assert(address==output_bytes && length==BBB_PAYLOAD_BYTES && mapping_live);++unmaps;
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    int result=__real_munmap(address,length);if(!result)mapping_live=0;return result;
#else
    if(unmap_failure){errno=EIO;return -1;} mapping_live=0;return 0;
#endif
}
int __wrap_fstatfs(int fd, struct statfs *fs)
{
    assert(fd==OUTPUT_FD);
#ifdef BBB_CAPTURE_INTEGRATION_HELPER
    return __real_fstatfs(fd,fs);
#else
    memset(fs,0,sizeof(*fs));fs->f_type=TMPFS_MAGIC;return 0;
#endif
}

#ifndef BBB_CAPTURE_INTEGRATION_HELPER
static int append(char *text,size_t capacity,size_t *used,const char *format,va_list arguments)
{
    int n=vsnprintf(text+*used,capacity-*used,format,arguments);
    if(n<0 || (size_t)n>=capacity-*used){report_error=1;return -1;}
    *used+=(size_t)n;return n;
}
static int helper_printf(const char *format,...)
{
    va_list ap;va_start(ap,format);int n=append(report_text,sizeof(report_text),&report_length,format,ap);va_end(ap);return n;
}
static int helper_fprintf(FILE *stream,const char *format,...)
{
    assert(stream==stderr);va_list ap;va_start(ap,format);int n=append(error_text,sizeof(error_text),&error_length,format,ap);va_end(ap);return n;
}
static int helper_fflush(FILE *stream)
{
    assert(stream==stdout);if(flush_failure || report_error){errno=EIO;return EOF;}return 0;
}
static int helper_ferror(FILE *stream) { return stream==stdout?report_error:ferror(stream); }
_Noreturn static void helper_exit(int status) { helper_status=status;longjmp(helper_jump,1); }

#endif

static void reset(void)
{
    free(output_bytes);output_bytes=NULL;memset(files,0,sizeof(files));memset(bad_blocks,0,sizeof(bad_blocks));bad_blocks[1]=1;
    data_reads=map_calls=maps=unmaps=source_lock_calls=unlocks=descriptor_closes=0;
    source_flags=O_RDONLY;source_bad_dev=nonroot=bad_offset=nonram=mounted_nand=attached_ubi=0;
    nand_io_size=0;wrong_recovery_model=wrong_recovery_compatible=0;
    alias_report=short_allocation=map_drift=ecc_failure=unmap_failure=flush_failure=0;
    coordinator_held=1;source_held=mapping_live=report_error=helper_status=0;failed_reads=0;
    report_length=error_length=0;memset(report_text,0,sizeof(report_text));memset(error_text,0,sizeof(error_text));
}
#ifndef BBB_CAPTURE_INTEGRATION_HELPER
static int invoke(const char *source,const char *output)
{
    char *argv[]={"am3-bb-mapped-capture","--source-fd",(char *)source,"--output-fd",(char *)output,NULL};
    if(setjmp(helper_jump)==0)helper_status=capture_helper_main(5,argv);
    assert(coordinator_held && !unlocks && !descriptor_closes);
    return helper_status;
}
static void refused_before_read(void)
{
    assert(invoke("10","11")==1 && data_reads==0 && !report_length && error_length);
}
static void ok(unsigned number,const char *name) { printf("ok %u - %s\n",number,name); }
int main(void)
{
    puts("1..16");
    reset();assert(invoke("10","11")==0);assert(data_reads==16384 && maps==1 && unmaps==1 && !mapping_live && source_lock_calls==1);
    assert(output_bytes[0]==0 && output_bytes[BBB_BLOCK_BYTES]==2 && output_bytes[255u*BBB_BLOCK_BYTES+1]==1);
    assert(strstr(report_text,"\"bad_map\":[0,1,0,") && strstr(report_text,"\"final_map\":[0,1,0,") && strstr(report_text,"\"physical_blocks\":[0,2,3,") &&
           strstr(report_text,"\"captured_pages\":16384") && strstr(report_text,"\"nand_write_authorized\":false,\"durable_backup\":false,\"reboot_performed\":false}"));
    assert(!error_length && report_length<8192);ok(1,"existing-bad-block capture and exact read-only report");
    reset();assert(invoke("2","11")==1 && !data_reads);reset();assert(invoke("010","11")==1 && !data_reads);
    reset();assert(invoke("10","10")==1 && !data_reads);ok(2,"canonical distinct inherited descriptors only");
    reset();nonroot=1;refused_before_read();ok(3,"root required before device capture");
    reset();bad_offset=1;refused_before_read();ok(4,"exact physical partition offset retained");
    reset();nonram=1;refused_before_read();reset();mounted_nand=1;refused_before_read();reset();attached_ubi=1;refused_before_read();ok(5,"RAM root detached NAND and UBI gates");
    reset();source_flags=O_RDWR;refused_before_read();reset();source_bad_dev=1;refused_before_read();ok(6,"read-only source flags and sysfs descriptor identity");
    reset();alias_report=1;refused_before_read();ok(7,"output cannot alias report stream through duplicate fd");
    reset();short_allocation=1;refused_before_read();assert(!maps);ok(8,"fully allocated tmpfs output required");
    reset();map_drift=1;assert(invoke("10","11")==1 && data_reads==16384 && unmaps==1 && !report_length);ok(9,"full page count after map drift never produces success");
    reset();ecc_failure=1;assert(invoke("10","11")==1 && data_reads==1 && unmaps==1 && !report_length);ok(10,"hidden ECC failure rejects capture");
    reset();unmap_failure=1;assert(invoke("10","11")==1 && data_reads==16384 && unmaps==1 && !report_length);ok(11,"successful core cannot bypass failed unmap");
    reset();flush_failure=1;assert(invoke("10","11")==1 && data_reads==16384 && report_length && error_length);ok(12,"report output failure refuses even complete RAM bytes");
    reset();nand_io_size=4;
    if (invoke("10","11") != 0) {
        fprintf(stderr,"current first-party DT fixture rejected before %u NAND reads: %s",data_reads,error_text);
        return 1;
    }
    assert(data_reads==16384 && maps==1 && unmaps==1 && !mapping_live && source_lock_calls==1);
    assert(strstr(report_text,"\"nand_write_authorized\":false,\"durable_backup\":false,\"reboot_performed\":false}"));
    ok(13,"four-byte NAND I/O and exact recovery identity preserve read-only capture");
    reset();nand_io_size=4;wrong_recovery_model=1;refused_before_read();ok(14,"four-byte NAND I/O with other model rejected");
    reset();nand_io_size=4;wrong_recovery_compatible=1;refused_before_read();ok(15,"four-byte NAND I/O with other compatible tuple rejected");
    reset();nand_io_size=8;refused_before_read();ok(16,"other NAND I/O size rejected");
    free(output_bytes);return 0;
}

#else
/* Integration-only fixture mode. Production helper/libs are unchanged. Actual
 * inherited fd and tmpfs/mmap operations are NOT mocked. Source MTD bytes,
 * sysfs and /proc runtime observations remain authored hardware stand-ins. */
static struct stat coordinator_before;
static void coordinator_present_and_locked(void)
{
    struct rlimit limit;
    assert(!getrlimit(RLIMIT_NOFILE,&limit) && limit.rlim_cur<=1024);
    int found=-1;
    for(int fd=3;fd<(int)limit.rlim_cur;fd++) {
        if(fd==SOURCE_FD || fd==OUTPUT_FD)continue;
        struct stat st;
        if(__real_fstat(fd,&st)) { assert(errno==EBADF); continue; }
        assert(found<0 && S_ISREG(st.st_mode) && (st.st_mode&07777)==0600 &&
               st.st_uid==0 && st.st_gid==0 && st.st_nlink==1 && st.st_size==0);
        assert((__real_fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDWR &&
               (__real_fcntl(fd,F_GETFD)&FD_CLOEXEC)==0);
        found=fd;
    }
    assert(found>=3);
    if(COORDINATOR_FD<0) {
        COORDINATOR_FD=found;assert(!__real_fstat(found,&coordinator_before));
    } else {
        struct stat now;assert(found==COORDINATOR_FD && !__real_fstat(found,&now));
        assert(now.st_dev==coordinator_before.st_dev && now.st_ino==coordinator_before.st_ino &&
               now.st_mode==coordinator_before.st_mode && now.st_uid==0 && now.st_gid==0 &&
               now.st_nlink==1 && now.st_size==0);
    }
    char path[80];int n=snprintf(path,sizeof(path),"/proc/self/fd/%d",found);
    assert(n>0 && (size_t)n<sizeof(path));
    int probe=__real_open(path,O_RDWR|O_CLOEXEC);assert(probe>=3);
    errno=0;assert(__real_flock(probe,LOCK_EX|LOCK_NB)==-1 && (errno==EWOULDBLOCK || errno==EAGAIN));
    assert(!__real_close(probe));
}
int main(int argc,char **argv)
{
    reset();
    if(argc!=5)return capture_helper_main(argc,argv);
    SOURCE_FD=descriptor(argv[2]);OUTPUT_FD=descriptor(argv[4]);
    assert(SOURCE_FD!=OUTPUT_FD && __real_geteuid()==0);
    struct stat source,output;
    assert(!__real_fstat(SOURCE_FD,&source) && S_ISCHR(source.st_mode) &&
           source.st_uid==0 && source.st_nlink==1);
    assert(!__real_fstat(OUTPUT_FD,&output) && S_ISREG(output.st_mode));
    memset(bad_blocks,0,sizeof(bad_blocks));bad_blocks[0]=bad_blocks[2]=bad_blocks[767]=1;
    coordinator_present_and_locked();
    int result=capture_helper_main(argc,argv);
    if(!result) {
        assert(data_reads==16384 && maps==1 && unmaps==1 && !mapping_live && source_lock_calls==1 &&
               !descriptor_closes && !unlocks);
        coordinator_present_and_locked();
        struct stat after;
        assert(!__real_fstat(OUTPUT_FD,&after) && after.st_dev==output.st_dev && after.st_ino==output.st_ino &&
               after.st_mode==output.st_mode && after.st_uid==0 && after.st_gid==0 &&
               after.st_nlink==1 && after.st_size==BBB_PAYLOAD_BYTES);
    }
    return result;
}
#endif
