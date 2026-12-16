/* SPDX-License-Identifier: GPL-3.0-only
 * Read-only inherited-FD BB mapped capture. No discovery, NAND writes, backup,
 * restore, capsule, network or reboot authority. Parent owns both descriptors,
 * exclusion and RAM output until child reap and independent output validation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <mtd/mtd-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "am3_bb_mapped/capture_file.h"
#define ERASE BBB_BLOCK_BYTES
#define PAGE BBB_PAGE_BYTES
struct part { const char *name; uint32_t size, offset; };
static const struct part parts[] = {
    {"spl",ERASE,0}, {"spl_backup1",ERASE,0x20000}, {"spl_backup2",ERASE,0x40000},
    {"spl_backup3",ERASE,0x60000}, {"u-boot",0x1c0000,0x80000}, {"bootenv",ERASE,0x240000},
    {"fdt",ERASE,0x260000}, {"kernel",0x500000,0x280000}, {"root",0x1400000,0x800000},
    {"config",0x200000,0x1c00000}, {"sig",0x200000,0x1e00000}, {"nvdata",0x6000000,0x2000000}
};
static void die(const char *message) {
    fprintf(stderr, "am3-bb-mapped-capture: %s (errno=%d)\n", message, errno);
    exit(1);
}
static void text_file(const char *path,char *out,size_t size) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    ssize_t got=fd<0 ? -1 : read(fd,out,size-1);
    if(got<=0 || got==(ssize_t)size-1) die("identity text unavailable/oversize");
    out[got]='\0'; if(out[got-1]=='\n') out[got-1]='\0';
    if(close(fd)) die("identity close");
}
static struct stat directory_identity(const char *path) {
    /* These are kernel-owned sysfs links. Following them is intentional. */
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_DIRECTORY);
    struct stat st;
    if(fd<0 || fstat(fd,&st) || !S_ISDIR(st.st_mode) || close(fd)) die("NAND parent unavailable");
    return st;
}
static void same_directory(struct stat first,struct stat second) {
    if(first.st_dev!=second.st_dev || first.st_ino!=second.st_ino) die("NAND parent/controller differs");
}
static void property(const char *path,const unsigned char *expected,size_t size) {
    unsigned char value[64];
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    ssize_t got=fd<0 ? -1 : read(fd,value,sizeof(value));
    if(got!=(ssize_t)size || memcmp(value,expected,size) || close(fd)) die("exact NAND controller property differs");
}
static void nand_resource_check(void) {
    static const unsigned char legacy_reg[12]={0};
    static const unsigned char recovery_reg[12]={0,0,0,0,0,0,0,0,0,0,0,4};
    static const unsigned char recovery_model[]="DCENT BBCtrl S19j NAND RAM recovery";
    static const unsigned char recovery_compatible[]="ti,am335x-bone\0ti,am33xx";
    unsigned char value[64];
    int fd=open("/sys/firmware/devicetree/base/ocp/gpmc@50000000/nand@0,0/reg",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) die("NAND I/O resource unavailable");
    ssize_t got=read(fd,value,sizeof(value));
    if(close(fd) || got!=(ssize_t)sizeof(legacy_reg)) die("exact NAND controller property differs");
    if(!memcmp(value,legacy_reg,sizeof(legacy_reg))) return;
    /* Linux 5.4 RAM recovery uses a four-byte resource for this same chip. */
    if(memcmp(value,recovery_reg,sizeof(recovery_reg))) die("exact NAND controller property differs");
    property("/sys/firmware/devicetree/base/model",recovery_model,sizeof(recovery_model));
    property("/sys/firmware/devicetree/base/compatible",recovery_compatible,sizeof(recovery_compatible));
}
static void physical_layout_check(void) {
    /* Linux v5.4 mtdpart.c exports the actual registered parent-relative
       offset, including command-line partitions. Never reconstruct it by
       adding sizes: the held map has a 0x780000..0x800000 gap. Linux 3.8
       without this attribute is refused; its DT labels alone are not proof.
       All partitions must directly belong to this one NAND chip, not to a
       nested MTD master whose offset would change the physical address. */
    const char *nand="/sys/firmware/devicetree/base/ocp/gpmc@50000000/nand@0,0";
    struct stat node=directory_identity(nand), parent={0};
    char path[256],value[128];
    for(unsigned i=0;i<12;i++) {
        snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/offset",i);
        text_file(path,value,sizeof(value));
        char *end; errno=0;
        unsigned long long offset=strtoull(value,&end,10);
        if(!*value || strspn(value,"0123456789")!=strlen(value) || *end || errno || offset!=parts[i].offset)
            die("exact BB physical partition offset differs");
        snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/device",i);
        struct stat current=directory_identity(path);
        if(i) same_directory(parent,current); else parent=current;
        snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/device/of_node",i);
        same_directory(node,directory_identity(path));
    }
    static const unsigned char gpmc_reg[8]={0x50,0,0,0,1,0,0,0};
    static const unsigned char ranges[16]={0,0,0,0,0,0,0,0,8,0,0,0,0x10,0,0,0};
    nand_resource_check();
    property("/sys/firmware/devicetree/base/ocp/gpmc@50000000/reg",gpmc_reg,sizeof(gpmc_reg));
    property("/sys/firmware/devicetree/base/ocp/gpmc@50000000/ranges",ranges,sizeof(ranges));
    property("/sys/firmware/devicetree/base/ocp/gpmc@50000000/compatible",
             (const unsigned char *)"ti,am3352-gpmc",sizeof("ti,am3352-gpmc"));
}
static void layout_check(unsigned selected,int writing) {
    FILE *file=fopen("/proc/mtd","r");
    char line[512],name[256],extra,path[128],value[128];
    unsigned row=0,index,size,erase;
    if(!file || !fgets(line,sizeof(line),file) || strncmp(line,"dev:",4)) die("MTD header");
    while(fgets(line,sizeof(line),file)) {
        if(row>=12 || sscanf(line,"mtd%u: %x %x \"%255[^\"]\" %c",
            &index,&size,&erase,name,&extra)!=4 || index!=row ||
            strcmp(name,parts[row].name) || size!=parts[row].size || erase!=ERASE)
            die("exact BB partition map differs");
        row++;
    }
    if(ferror(file) || fclose(file) || row!=12) die("MTD inventory");
    physical_layout_check();
    if(!writing) return;
    text_file("/etc/dcentos/board_target",value,sizeof(value));
    if(strcmp(value,"am3-bb-s19jpro")) die("exact BB recovery target required");
    file=fopen("/proc/mounts","r");
    char source[256],mount[256],type[64],options[256];
    unsigned root_count=0;
    if(!file) die("mount inventory");
    while(fgets(line,sizeof(line),file)) {
        if(!strchr(line,'\n') || sscanf(line,"%255s %255s %63s %255s",source,mount,type,options)!=4)
            die("mount entry invalid");
        if(!strcmp(mount,"/")) {
            root_count++;
            if(strcmp(type,"rootfs") && strcmp(type,"ramfs") && strcmp(type,"tmpfs"))
                die("replace requires independent RAM recovery root");
        }
        /* Both touched partitions must be detached before either is changed.
           Resolving every allowed spelling conservatively avoids mtd aliases. */
        if(strstr(source,"mtd") || !strncmp(source,"ubi",3) || !strncmp(source,"/dev/ubi",8))
            die("NAND filesystem remains mounted");
    }
    if(ferror(file) || fclose(file) || root_count!=1) die("RAM root mount absent/ambiguous");
    for(unsigned ubi=0;ubi<32;ubi++) {
        snprintf(path,sizeof(path),"/sys/class/ubi/ubi%u/mtd_num",ubi);
        if(access(path,F_OK)) continue;
        text_file(path,value,sizeof(value));
        char *end; unsigned long attached=strtoul(value,&end,10);
        if(!*value || *end || attached==5 || attached==11 || attached==selected)
            die("destination attached to UBI or attachment is invalid");
    }
}

static int descriptor(const char *text)
{
    char *end;
    errno = 0;
    if (!text || !*text || *text == '0' || strspn(text, "0123456789") != strlen(text))
        die("canonical inherited descriptor >=3 required");
    unsigned long value = strtoul(text, &end, 10);
    if (*end || errno || value < 3 || value > INT_MAX)
        die("canonical inherited descriptor >=3 required");
    return (int)value;
}
static void source_identity(int fd, struct stat *authenticated)
{
    struct mtd_info_user info;
    char value[128], extra;
    unsigned maj, min;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY || (flags & (O_PATH | O_APPEND)) ||
        fstat(fd, authenticated) || !S_ISCHR(authenticated->st_mode) ||
        authenticated->st_uid || authenticated->st_nlink != 1 ||
        ioctl(fd, MEMGETINFO, &info) || info.type != MTD_NANDFLASH ||
        info.size != BBB_PART_BLOCKS * ERASE || info.erasesize != ERASE || info.writesize != PAGE)
        die("authenticated inherited O_RDONLY nvdata descriptor required");
    text_file("/sys/class/mtd/mtd11/name", value, sizeof(value));
    if (strcmp(value, "nvdata")) die("nvdata device label differs");
    text_file("/sys/class/mtd/mtd11/dev", value, sizeof(value));
    if (sscanf(value, "%u:%u%c", &maj, &min, &extra) != 2 ||
        major(authenticated->st_rdev) != maj || minor(authenticated->st_rdev) != min)
        die("nvdata device identity differs");
}
static void distinct_output(int output)
{
    struct stat file, other;
    if (fstat(output, &file)) die("inherited output descriptor unavailable");
    for (int fd = STDOUT_FILENO; fd <= STDERR_FILENO; fd++) {
        if (fstat(fd, &other)) die("report descriptor unavailable");
        if (file.st_dev == other.st_dev && file.st_ino == other.st_ino)
            die("RAM capture output aliases report descriptor");
    }
}
int main(int argc, char **argv)
{
    if (argc != 5 || strcmp(argv[1], "--source-fd") || strcmp(argv[3], "--output-fd"))
        die("usage: am3-bb-mapped-capture --source-fd N --output-fd M");
    if (geteuid()) die("root required");
    int source = descriptor(argv[2]), output = descriptor(argv[4]);
    if (source == output) die("distinct inherited descriptors required");
    distinct_output(output);
    /* The copied existing predicate is ALWAYS invoked with recovery checks on.
     * This flag selects no write: the helper never acquires an RW NAND FD. */
    layout_check(11, 1);
    struct stat authenticated;
    struct bbb_mtd_adapter adapter;
    struct bbb_map_io io;
    struct bbb_map_plan plan;
    struct bbb_capture_observation report;
    uint8_t bad[BBB_PART_BLOCKS];
    source_identity(source, &authenticated);
    if (bbb_mtd_capture_bind(&adapter, source, &authenticated) ||
        bbb_mtd_capture_callbacks(&adapter, &io)) die("capture-only descriptor binding failed");
    if (!io.observe || !io.read || io.erase || io.program) die("read-only callback contract differs");
    /* Recheck runtime/layout while the borrowed descriptor's exclusive lease
     * is held. Never unlock or explicitly close the parent's descriptors. */
    layout_check(11, 1);
    memset(bad, 2, sizeof(bad));
    if (io.observe(io.context, bad) || bbb_map_prepare(&plan, bad))
        die("known stable map with256 good blocks required");
    int capture = bbb_capture_to_tmpfs(&adapter, &plan, output, &report);
    if (capture || report.complete_candidate != 1 || report.core_result != BBB_MAP_OK ||
        report.captured_pages != BBB_PAYLOAD_BYTES / PAGE ||
        memcmp(report.final_map, bad, sizeof(bad))) die("complete unmapped capture candidate required");
    layout_check(11, 1);
    if (bbb_mtd_recheck(&adapter)) die("final source descriptor differs");
    distinct_output(output);
    printf("{\"schema\":\"dcentos.bbctrl-mapped-capture-helper/v1\","
           "\"capture_returncode\":0,\"complete_candidate\":1,\"core_result\":0,\"captured_pages\":%u,"
           "\"corrected_bits_before\":%" PRIu64 ",\"corrected_bits_after\":%" PRIu64 ",\"bad_map\":[",
           report.captured_pages, report.corrected_bits_before, report.corrected_bits_after);
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++) printf("%s%u", i ? "," : "", (unsigned)bad[i]);
    printf("],\"final_map\":[");
    for (unsigned i = 0; i < BBB_PART_BLOCKS; i++) printf("%s%u", i ? "," : "", (unsigned)report.final_map[i]);
    printf("],\"physical_blocks\":[");
    for (unsigned i = 0; i < BBB_PAYLOAD_BLOCKS; i++) printf("%s%u", i ? "," : "", (unsigned)plan.physical[i]);
    printf("],\"nand_write_authorized\":false,\"durable_backup\":false,\"reboot_performed\":false}\n");
    if (fflush(stdout) || ferror(stdout)) die("report output failed; discard capture");
    return 0;
}
