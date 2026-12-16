# SPDX-License-Identifier: GPL-3.0-only
"""Conservative bounds derived from Linux5.4.242 ARM compressed/head.S.

This models the fixed configuration's address arithmetic, not resident loader
reservations, MMU/boot state or physical hardware execution.
"""


def dtb_workspace(total, *, atag_compat):
    if not 40 <= total <= 1024*1024:
        raise ValueError("bounded complete DTB length required")
    literal = (total+7)&~7
    if not atag_compat:
        return literal
    # head.S: add half, round to8, THEN clamp32KiB..1MiB. atags_to_fdt
    # can expand totalsize to that space; the subsequent reload uses it.
    grown = (total+(total >> 1)+7)&~7
    return max(literal, min(max(grown, 32768), 1048576))


def envelope(*, load, ram_start, ram_bytes, image_bytes, kernel_text, kernel_end,
             compressed_start, compressed_end, dtb_bytes, atag_compat):
    if (not 0 < ram_bytes <= 0x100000000 or not 0 < image_bytes or
            not kernel_end > kernel_text or compressed_end <= compressed_start or
            any(v < 0 or v >= 0x100000000 for v in
                (load, ram_start, kernel_text, kernel_end, compressed_start, compressed_end))):
        raise ValueError("bounded ordered ARM32 ranges required")
    output = (load & 0xf8000000)+0x8000
    span = kernel_end-kernel_text
    if image_bytes > span:
        raise ValueError("Image exceeds linked kernel extent")
    stack_top_offset = ((compressed_end+7)&~7)-compressed_start+4096
    dtb_max = dtb_workspace(dtb_bytes, atag_compat=atag_compat)
    workspace_end = load+stack_top_offset+dtb_max+65536
    # head.S also adds16KiB in the self-overwrite comparison. Retain that
    # conservative margin separately from the actual64KiB malloc reservation.
    comparison_end = workspace_end+16384
    ram_end = ram_start+ram_bytes
    output_end = output+span
    valid = (ram_end <= 0x100000000 and ram_start <= output-16384 and
             output_end <= load < workspace_end <= comparison_end <= ram_end)
    return {"fits": valid, "ram_start": ram_start, "ram_end": ram_end,
            "load": load, "output": output, "output_image_end": output+image_bytes,
            "output_end_including_bss": output_end,
            "stack_bytes": 4096, "malloc_bytes": 65536,
            "appended_dtb_literal_bytes": dtb_bytes, "appended_dtb_workspace_max": dtb_max,
            "compressed_workspace_end": workspace_end,
            "self_overwrite_comparison_end_with_16KiB_margin": comparison_end,
            "loader_reservations_known": False, "physical_boot_validated": False}
