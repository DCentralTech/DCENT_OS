/* Test-only ordinary-file syscall boundary for the repository regression.
 * Never build this wrapper as the production helper. It returns correct bytes
 * while independently reporting ECC status changes; no real MTD is used. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int fixture_open(const char *,int,...);
static FILE *fixture_fopen(const char *,const char *);
static int fixture_access(const char *,int);
static int fixture_stat(int,struct stat *);
static int fixture_ioctl(int,unsigned long,void *);
static int fixture_close(int);
static ssize_t fixture_pread(int,void *,size_t,off_t);
static ssize_t fixture_pwrite(int,const void *,size_t,off_t);
static uid_t fixture_uid(void) { return 0; }
#define open fixture_open
#define fopen fixture_fopen
#define access fixture_access
#define fstat fixture_stat
#define ioctl fixture_ioctl
#define close fixture_close
#define pread fixture_pread
#define pwrite fixture_pwrite
#define geteuid fixture_uid
#define main am2_production_main
/* System headers are already loaded. Avoid a reviewer/test-wrapper-only
 * _POSIX_C_SOURCE redefinition warning without modifying subject Source. */
#undef _POSIX_C_SOURCE
#include "am2_nand_window.c"
#undef main
#undef open
#undef fopen
#undef access
#undef fstat
#undef ioctl
#undef close
#undef pread
#undef pwrite
#undef geteuid

static const char *fixture_root;
static const struct part *fixture_parts;
static unsigned fixture_count;
static int descriptor_part[4096];
static unsigned device_reads,ecc_observations,erased;
static uint32_t ecc_failed,ecc_corrected;
static off_t window_end,second_copy;
static char translated[4096];
static int fault(const char *name) {
    const char *value=getenv("AM2_ECC_FAULT");
    return value && !strcmp(value,name);
}
static const char *map_path(const char *path) {
    if(!strncmp(path,"/dev/",5) || !strncmp(path,"/proc/",6) ||
       !strncmp(path,"/sys/",5)) {
        int n=snprintf(translated,sizeof(translated),"%s%s",fixture_root,path);
        if(n<0 || n>=(int)sizeof(translated)) abort();
        return translated;
    }
    return path;
}
static void event(const char *name,unsigned part,off_t offset) {
    char path[4096];
    int n=snprintf(path,sizeof(path),"%s/events",fixture_root);
    if(n<0 || n>=(int)sizeof(path)) abort();
    FILE *file=fopen(path,"a");
    if(!file || fprintf(file,"%s mtd%u %lld\n",name,part,(long long)offset)<0 || fclose(file)) abort();
}
static void access_event(unsigned part,int flags) {
    char path[4096];
    int n=snprintf(path,sizeof(path),"%s/access-events",fixture_root);
    if(n<0 || n>=(int)sizeof(path)) abort();
    FILE *file=fopen(path,"a");
    if(!file || fprintf(file,"open mtd%u access=%d\n",part,flags&O_ACCMODE)<0 || fclose(file)) abort();
}
static int fixture_open(const char *path,int flags,...) {
    mode_t mode=0;
    if(flags&O_CREAT) {
        va_list args; va_start(args,flags); mode=(mode_t)va_arg(args,int); va_end(args);
    }
    unsigned part; char extra;
    int is_part=sscanf(path,"/dev/mtd%u%c",&part,&extra)==1 && part<fixture_count;
    const char *mapped=map_path(path);
    struct stat before;
    /* These checks use the real libc calls, before the subject's fstat mock.
       A supplied device, directory, FIFO or symlink is not a NAND fixture. */
    if(is_part && (lstat(mapped,&before) || !S_ISREG(before.st_mode))) {
        errno=EPERM; return -1;
    }
    int fd=open(mapped,flags,mode);
    if(fd>=4096) abort();
    if(fd>=0 && is_part) {
        struct stat opened;
        if(fstat(fd,&opened) || !S_ISREG(opened.st_mode) ||
           opened.st_dev!=before.st_dev || opened.st_ino!=before.st_ino) {
            close(fd); errno=EPERM; return -1;
        }
    }
    if(fd>=0) descriptor_part[fd]=is_part ? (int)part+1 : 0;
    if(fd>=0 && is_part) access_event(part,flags);
    return fd;
}
static FILE *fixture_fopen(const char *path,const char *mode) { return fopen(map_path(path),mode); }
static int fixture_access(const char *path,int mode) { return access(map_path(path),mode); }
static int fixture_stat(int fd,struct stat *st) {
    int result=fstat(fd,st);
    if(!result && fd>=0 && fd<4096 && descriptor_part[fd]) {
        st->st_mode=(st->st_mode&~S_IFMT)|S_IFCHR;
        st->st_rdev=makedev(90,2*(descriptor_part[fd]-1));
    }
    return result;
}
static int fixture_ioctl(int fd,unsigned long request,void *arg) {
    if(fd<0 || fd>=4096 || !descriptor_part[fd]) { errno=ENOTTY; return -1; }
    unsigned part=(unsigned)descriptor_part[fd]-1;
    if(request==ECCGETSTATS) {
        ecc_observations++;
        if((fault("stats-before") && ecc_observations==1) ||
           (fault("stats-after") && ecc_observations==2) ||
           (fault("readback-stats-before") && erased && ecc_observations%2==1) ||
           (fault("readback-stats-after") && erased && ecc_observations%2==0)) {
            errno=EIO; return -1;
        }
        struct mtd_ecc_stats *stats=arg;
        memset(stats,0,sizeof(*stats)); stats->failed=ecc_failed; stats->corrected=ecc_corrected;
        return 0;
    }
    if(request==MEMGETINFO) {
        struct mtd_info_user *info=arg;
        memset(info,0,sizeof(*info)); info->type=MTD_NANDFLASH;
        info->size=fixture_parts[part].size; info->erasesize=ERASE; info->writesize=PAGE;
        return 0;
    }
    if(request==MEMGETBADBLOCK) return fault("bad-block") ? 1 : 0;
    if(request==MEMERASE) {
        struct erase_info_user *erase=arg;
        if(erase->start%ERASE || erase->length!=ERASE ||
           erase->start>fixture_parts[part].size-ERASE) abort();
        unsigned char bytes[ERASE]; memset(bytes,255,ERASE);
        if(pwrite(fd,bytes,ERASE,erase->start)!=(ssize_t)ERASE) abort();
        event("erase",part,erase->start); erased++;
        return 0;
    }
    abort();
}
static ssize_t fixture_pwrite(int fd,const void *buf,size_t size,off_t offset) {
    if(fd>=0 && fd<4096 && descriptor_part[fd]) {
        if(size>PAGE) abort();
        event("write",(unsigned)descriptor_part[fd]-1,offset);
    }
    return pwrite(fd,buf,size,offset);
}
static ssize_t fixture_pread(int fd,void *buf,size_t size,off_t offset) {
    ssize_t got=pread(fd,buf,size,offset);
    if(got>0 && fd>=0 && fd<4096 && descriptor_part[fd]) {
        device_reads++;
        if(fault("corrected")) ecc_corrected++;
        if((fault("failed-first") && device_reads==1) ||
           (fault("failed-second-copy") && offset>=second_copy) ||
           (fault("failed-last") && offset==window_end-PAGE) ||
           (fault("readback-first") && erased && device_reads==1) ||
           (fault("readback-tail") && erased && offset==PAGE*2) ||
           (fault("readback-last") && erased && offset==window_end-PAGE) ||
           fault("failed-wrap")) ecc_failed++;
    }
    return got;
}
static int fixture_close(int fd) {
    if(fd>=0 && fd<4096) descriptor_part[fd]=0;
    return close(fd);
}
int main(int argc,char **argv) {
    fixture_root=getenv("AM2_ECC_FIXTURE_ROOT");
    if(!fixture_root || !*fixture_root || argc<3) return 65;
    if(!strcmp(argv[2],"stock8")) { fixture_parts=stock8; fixture_count=8; second_copy=24*MIB+ERASE; }
    else if(!strcmp(argv[2],"dual10")) { fixture_parts=dual10; fixture_count=10; second_copy=ERASE; }
    else return 65;
    if(argc>=4 && (!strcmp(argv[1],"read") || !strcmp(argv[1],"write"))) {
        for(size_t i=0;i<sizeof(windows)/sizeof(windows[0]);i++)
            if(!strcmp(argv[2],windows[i].layout) && !strcmp(argv[3],windows[i].name))
                window_end=(off_t)windows[i].offset+windows[i].size;
    }
    if(fault("preexisting-failed")) ecc_failed=7;
    if(fault("failed-wrap")) ecc_failed=UINT32_MAX;
    return am2_production_main(argc,argv);
}
