/* SPDX-License-Identifier: GPL-3.0-only
 * First-party finite user-mode oracle. The guard is called as a pure function
 * over owned anonymous RAM containing pinned files, never as firmware entry.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "boot-inputs.h"

struct state {
 uint64_t mismatch;
 int64_t guard_rc;
 uint64_t x18_after;
 uint64_t sp_after;
 uint64_t sp_before;
 uint64_t fpcr_after;
 uint64_t fpsr_after;
};
extern uint64_t dcent_abi_call(void *entry, int argc, char *const argv[], struct state *state);
struct row { const char *name; uintptr_t address; size_t bytes; };
static const struct row inputs[] = {
 {"Image", DCENT_KERNEL_ADDRESS, DCENT_KERNEL_BYTES},
 {"ramdisk.uimage", DCENT_RAMDISK_ADDRESS, DCENT_RAMDISK_BYTES},
 {"final.dtb", DCENT_FDT_ADDRESS, DCENT_FDT_BYTES}
};

static void load(const char *name, uintptr_t address, size_t bytes, int executable) {
 size_t base = address & ~(size_t)4095;
 size_t count = (address + bytes - base + 4095) & ~(size_t)4095;
 if (!bytes || count > 64 * 1024 * 1024) exit(91);
 void *mapped = mmap((void *)base, count, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
 if (mapped == MAP_FAILED) exit(92);
 int fd = open(name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
 if (fd < 0) exit(93);
 struct stat metadata;
 if (fstat(fd, &metadata) || !S_ISREG(metadata.st_mode) || metadata.st_size != (off_t)bytes) exit(94);
 size_t done = 0;
 while (done < bytes) {
  ssize_t result = read(fd, (void *)(address + done), bytes - done);
  if (result <= 0) exit(95);
  done += (size_t)result;
 }
 if (close(fd)) exit(96);
 if (executable && mprotect(mapped, count, PROT_READ | PROT_EXEC)) exit(97);
}

int main(int argc, char **argv) {
 if (argc != 3 || chdir(argv[1])) return 90;
 for (unsigned int i = 0; i < 3; ++i) load(inputs[i].name, inputs[i].address, inputs[i].bytes, 0);
 struct stat guard;
 if (stat(argv[2], &guard) || !S_ISREG(guard.st_mode) || guard.st_size <= 0 || guard.st_size >= 65536) return 98;
 load(argv[2], 0x07800000, (size_t)guard.st_size, 1);
 static const int64_t expected[] = {0, 11, 12, 13, 10};
 uint64_t mismatches = 0;
 char *args[] = {(char *)"guard", NULL};
 for (unsigned int test = 0; test < 5; ++test) {
  unsigned char *changed = NULL;
  if (test > 0 && test < 4) {
   const struct row *row = &inputs[test - 1];
   changed = (unsigned char *)(row->address + row->bytes - 1);
   *changed ^= 1;
  }
  struct state state = {0};
  uint64_t result = dcent_abi_call((void *)0x07800000, test == 4 ? 0 : 1, args, &state);
  if (changed) *changed ^= 1;
  if (result != state.mismatch || state.guard_rc != expected[test]) return 99;
  mismatches |= state.mismatch;
  printf("{\"case\":%u,\"mask\":%" PRIu64 ",\"guard_return\":%" PRId64
         ",\"x18_after\":\"0x%016" PRIx64 "\",\"sp_before\":%" PRIu64
         ",\"sp_after\":%" PRIu64 ",\"fpcr\":%" PRIu64 ",\"fpsr\":%" PRIu64 "}\n",
         test, state.mismatch, state.guard_rc, state.x18_after, state.sp_before,
         state.sp_after, state.fpcr_after, state.fpsr_after);
 }
 if (!mismatches) return 0;
 return mismatches == 1 ? 42 : 43;
}
