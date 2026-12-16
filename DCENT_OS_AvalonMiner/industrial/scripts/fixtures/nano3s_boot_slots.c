/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <string.h>
#include <libfdt.h>
#include "nano3s_loaded_slots.h"

static void check(void *dtb, int node, const char *property, const char *want)
{
    int len;
    const char *value = fdt_getprop(dtb, node, property, &len);
    if (want) {
        assert(value != NULL && len == 2 && !strcmp(value, want));
    } else {
        assert(value == NULL && len == -FDT_ERR_NOTFOUND);
    }
}

int main(void)
{
    char dtb[2048] __attribute__((aligned(8)));
    const char *u = "dcent,loaded-uboot-slot", *l = "dcent,loaded-linux-slot";
    assert(fdt_create_empty_tree(dtb, sizeof dtb) == 0);
    nano3s_publish_slots(dtb, NANO3S_UBOOT_TAG_A, 'A');
    assert(fdt_path_offset(dtb, "/chosen") == -FDT_ERR_NOTFOUND);
    int chosen = fdt_add_subnode(dtb, 0, "chosen");
    assert(chosen >= 0);
    for (int ui = 0; ui < 2; ++ui) {
        for (int li = 0; li < 2; ++li) {
            char ub = nano3s_slot_from_offset(ui ? 0x300000 : 0x100000, 0x100000, 0x300000);
            char linux_slot = nano3s_slot_from_offset(li ? 0x1600000 : 0xe00000, 0xe00000, 0x1600000);
            nano3s_publish_slots(dtb, nano3s_slot_tag(ub), linux_slot);
            check(dtb, chosen, u, ui ? "B" : "A");
            check(dtb, chosen, l, li ? "B" : "A");
        }
    }
    assert(nano3s_slot_from_offset(1, 0x100000, 0x300000) == 0);
    assert(nano3s_slot_tag(0) == 0);
    nano3s_publish_slots(dtb, 0xdeadbeef, 'B');
    check(dtb, chosen, u, NULL);
    check(dtb, chosen, l, NULL);
    assert(fdt_setprop_string(dtb, chosen, u, "A") == 0);
    assert(fdt_setprop_string(dtb, chosen, l, "B") == 0);
    nano3s_publish_slots(dtb, NANO3S_UBOOT_TAG_A, 0);
    check(dtb, chosen, u, NULL);
    check(dtb, chosen, l, NULL);
    return 0;
}
