#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Independently check actual kernel bodies, initramfs, wrappers and RAM bounds."""
import argparse
import hashlib
import json
import lzma
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from memory_envelope import envelope

ROOT = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(ROOT/'projects/dcent-toolbox/src'))
from dcent_toolbox.core.flattened_device_tree import parse_fdt


def sha(data):
    return hashlib.sha256(data).hexdigest()


def symbols(path, cross):
    result = subprocess.run([cross+'nm', '-n', str(path)], capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError('GNU nm failed')
    values = {}
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            values[parts[2]] = int(parts[0], 16)
    return values


def validate(job, cross):
    inputs = {name: job/name for name in ('build/arch/arm/boot/Image', 'build/arch/arm/boot/zImage',
              'build/arch/arm/boot/compressed/piggy_data', 'build/usr/initramfs_data.cpio.xz',
              'build/.config', 'build/vmlinux', 'build/arch/arm/boot/compressed/vmlinux',
              'rootfs.cpio', 'devicetree.dtb', 'zImage-dtb-2048.bin', 'uImage-embedded-dev')}
    before = {name: sha(path.read_bytes()) for name, path in inputs.items()}
    image, zimage = inputs['build/arch/arm/boot/Image'].read_bytes(), inputs['build/arch/arm/boot/zImage'].read_bytes()
    piggy = inputs['build/arch/arm/boot/compressed/piggy_data'].read_bytes()
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    decoded = decoder.decompress(piggy, max_length=64*1024*1024)
    if (not decoder.eof or decoded != image or len(decoder.unused_data) != 4 or
            struct.unpack('<I', decoder.unused_data)[0] != len(image) or zimage.count(piggy) != 1):
        raise ValueError('actual zImage compressed payload does not rejoin Image')
    cpio = inputs['rootfs.cpio'].read_bytes()
    packed = inputs['build/usr/initramfs_data.cpio.xz'].read_bytes()
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    expanded = decoder.decompress(packed, max_length=96*1024*1024)
    if not decoder.eof or decoder.unused_data or expanded != cpio or image.count(packed) != 1:
        raise ValueError('actual embedded stream differs from exact CPIO')
    config = inputs['build/.config'].read_bytes()
    ikconfigs = []
    position = 0
    while True:
        position = image.find(b'IKCFG_ST', position)
        if position < 0:
            break
        decoder = zlib.decompressobj(31)
        try:
            text = decoder.decompress(image[position+8:], 1024*1024)
            consumed = len(image[position+8:])-len(decoder.unused_data)
            if decoder.eof and image[position+8+consumed:position+8+consumed+8] == b'IKCFG_ED':
                ikconfigs.append((position, text))
        except zlib.error:
            pass
        position += 8
    if len(ikconfigs) != 1 or ikconfigs[0][1] != config:
        raise ValueError('actual Image IKCONFIG differs from resolved configuration')
    dtb = inputs['devicetree.dtb'].read_bytes()
    fdt = parse_fdt(dtb)
    if fdt.reservations or any(n.path == '/reserved-memory' or n.path.startswith('/reserved-memory/') for n in fdt.nodes):
        raise ValueError('this exact development DTB reservation assumptions changed')
    memory = [p.value for n in fdt.nodes
              if any(p.name == 'device_type' and p.value == b'memory\0' for p in n.properties)
              for p in n.properties if p.name == 'reg']
    if memory != [struct.pack('>II', 0x80000000, 0x10000000)]:
        raise ValueError('exact declared RAM map differs')
    if struct.unpack_from('<III', zimage, 36) != (0x016f2818, 0, len(zimage)):
        raise ValueError('zImage header does not rejoin full body')
    joined = zimage+dtb
    padded = inputs['zImage-dtb-2048.bin'].read_bytes()
    if padded != joined+bytes((-len(joined)) % 2048) or len(joined) >= 32*1024*1024:
        raise ValueError('appended tree/padding/package budget differs')
    wrapped = inputs['uImage-embedded-dev'].read_bytes()
    magic, header_crc, timestamp, size, load, entry, crc = struct.unpack_from('>7I', wrapped)
    if (magic != 0x27051956 or timestamp or size != len(joined) or
            load != 0x84000000 or entry != load or wrapped[28:32] != bytes((5, 2, 2, 0)) or
            zlib.crc32(wrapped[:4]+bytes(4)+wrapped[8:64]) != header_crc or
            zlib.crc32(wrapped[64:]) != crc or wrapped[64:] != joined):
        raise ValueError('legacy development wrapper CRC/body/address differs')
    kernel = symbols(inputs['build/vmlinux'], cross)
    compressed = symbols(inputs['build/arch/arm/boot/compressed/vmlinux'], cross)
    for key in ('AUTO_ZRELADDR', 'ARM_APPENDED_DTB', 'ARM_ATAG_DTB_COMPAT', 'BLK_DEV_INITRD',
                'RD_XZ', 'INITRAMFS_COMPRESSION_XZ', 'AEABI', 'VFP', 'CPU_V7'):
        if f'CONFIG_{key}=y\n'.encode() not in config:
            raise ValueError('required actual config absent: '+key)
    bounds = envelope(load=load, ram_start=0x80000000, ram_bytes=0x10000000,
                      image_bytes=len(image), kernel_text=kernel['_text'], kernel_end=kernel['_end'],
                      compressed_start=compressed['_start'], compressed_end=compressed['_end'],
                      dtb_bytes=len(dtb), atag_compat=True)
    if not bounds['fits']:
        raise ValueError('corrected development memory envelope exceeded')
    after = {name: sha(path.read_bytes()) for name, path in inputs.items()}
    if before != after:
        raise ValueError('artifact changed during independent validation')
    return {'returncode': 0, 'input_sha256': before, 'all_inputs_unchanged': True,
            'actual_Image_bytes': len(image), 'actual_zImage_bytes': len(zimage),
            'actual_CPIO_bytes': len(cpio), 'CPIO_sha256': sha(cpio),
            'actual_IKCONFIG_Image_offset': ikconfigs[0][0],
            'actual_initramfs_Image_offset': image.index(packed),
            'actual_piggy_zImage_offset': zimage.index(piggy),
            'corrected_memory_envelope': bounds,
            'supersedes': 'gen2 literal-DTB-only workspace arithmetic; compilation/body/config proof retained',
            'dtb_memreserve': [], 'dtb_reserved_memory_nodes': [],
            'resident_loader_reservations_known': False, 'physical_boot_validated': False,
            'target_execution': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--job', type=Path, required=True)
    parser.add_argument('--cross-compile', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = validate(args.job, args.cross_compile)
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
        out.write('\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
