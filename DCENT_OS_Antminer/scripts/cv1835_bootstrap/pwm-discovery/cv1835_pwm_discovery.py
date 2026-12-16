#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 D-Central Technologies
"""Read CV1835 PWM sysfs metadata and supplied snapshots; never acquire MMIO."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

PINMUX_BASE = 0x03001000
PINMUX_BYTES = 4096
COMPATIBLE = 'cvitek,cvi-pwm'
RESOURCES = (0x03060000, 0x03061000, 0x03062000, 0x03063000)
# Exact held CV1835 utility + same-tree CV1835 headers; no adjacent SoC tables.
PADS = (
    ('UART2_RTS', 0xd0, 'PWM_8', 1, 'XGPIOB_18'),
    ('UART2_CTS', 0xe4, 'PWM_9', 1, 'XGPIOB_19'),
    ('SPI0_SDI', 0xa8, 'PWM_15', 2, 'XGPIOB_8'),
    ('SPI0_SDO', 0xac, 'PWM_14', 2, 'XGPIOB_10'),
    ('SPI0_SCK', 0xb0, 'PWM_12', 2, 'XGPIOB_7'),
    ('SPI0_CS_X', 0xb4, 'PWM_13', 2, 'XGPIOB_9'),
    ('IIC2_SCL', 0xb8, 'PWM_14', 1, 'XGPIOB_11'),
    ('IIC2_SDA', 0xc8, 'PWM_15', 1, 'XGPIOB_13'),
)
FAN_ROLES = {0x03062000: {0: 'rear FAN2/FAN4 output', 1: 'front FAN1/FAN3 output'},
             0x03063000: {0: 'stock FAN3 tach', 1: 'stock FAN1 tach',
                          2: 'stock FAN4 tach', 3: 'stock FAN2 tach'}}


def regular_bytes(path, limit, root=None):
    """Bound regular-file reads, permitting sysfs links only inside its root."""
    path = Path(path)
    if root is not None:
        path = path.resolve(strict=True)
        try:
            path.relative_to(root)
        except ValueError as error:
            raise ValueError('metadata link escapes selected sysfs root') from error
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('only regular metadata/snapshot files are accepted')
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError('only regular metadata/snapshot files are accepted')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            value = stream.read(limit + 1)
        if len(value) > limit:
            raise ValueError('metadata/snapshot exceeds explicit byte bound')
        return value
    finally:
        os.close(descriptor)


def optional_bytes(root, path, limit=4096):
    try:
        return regular_bytes(path, limit, root)
    except FileNotFoundError:
        return None


def scalar(root, path):
    value = regular_bytes(path, 4, root)
    if len(value) != 4:
        raise ValueError('DT scalar must contain one big-endian cell')
    return int.from_bytes(value, 'big')


def describe_node(root, node):
    node = node.resolve(strict=True)
    try:
        node.relative_to(root)
    except ValueError as error:
        raise ValueError('DT node escapes selected sysfs root') from error
    compatible = regular_bytes(node / 'compatible', 256, root)
    if not compatible.endswith(b'\0') or COMPATIBLE.encode() not in compatible.split(b'\0'):
        raise ValueError('not the exact held PWM compatible')
    if scalar(root, node.parent / '#address-cells') != 2 or scalar(root, node.parent / '#size-cells') != 2:
        raise ValueError('only exact held flat 2-address/2-size cell layout is interpreted')
    raw = regular_bytes(node / 'reg', 16, root)
    if len(raw) != 16:
        raise ValueError('expected exactly one 64-bit address/size tuple')
    address, size = int.from_bytes(raw[:8], 'big'), int.from_bytes(raw[8:], 'big')
    if address not in RESOURCES or size != 4096:
        raise ValueError('resource differs from held CV1835 PWM declarations')
    status = optional_bytes(root, node / 'status')
    return {'address': address, 'size': size, 'compatible': COMPATIBLE,
            'pwm_cells': scalar(root, node / '#pwm-cells'),
            'dt_node': str(node.resolve().relative_to(root)),
            'status': 'okay' if status is None else status.rstrip(b'\0').decode('ascii'),
            'has_pinctrl_0': optional_bytes(root, node / 'pinctrl-0') is not None}


def decimal(root, path):
    value = regular_bytes(path, 32, root).decode('ascii').strip()
    if not re.fullmatch(r'[0-9]+', value):
        raise ValueError('expected unsigned decimal sysfs metadata')
    return int(value)


def discover(sysfs_root):
    root = Path(sysfs_root).resolve(strict=True)
    result = {'sysfs_root': str(root), 'declared': [], 'registered': [], 'diagnostics': [],
              'routes': [], 'physical_initial_state': 'unknown', 'runtime_admission': False}
    tree = root / 'firmware/devicetree/base'
    if tree.is_dir():
        entries = sorted(tree.iterdir())
        if len(entries) > 1024:
            raise ValueError('flat DT entry budget exceeded')
        for node in entries:
            if not node.name.startswith('pwm@'):
                continue
            try:
                result['declared'].append(describe_node(root, node))
            except (OSError, ValueError, UnicodeError) as error:
                result['diagnostics'].append({'node': node.name, 'error': str(error)})
    else:
        result['diagnostics'].append({'state': 'DT metadata unavailable',
                                      'next': 'supply a mounted/copied sysfs tree with exact DT properties'})
    chips = sorted((root / 'class/pwm').glob('pwmchip*'))
    if len(chips) > 64:
        raise ValueError('PWM provider entry budget exceeded')
    for chip in chips:
        if not re.fullmatch(r'pwmchip[0-9]+', chip.name):
            continue
        try:
            record = describe_node(root, chip / 'device/of_node')
            count = decimal(root, chip / 'npwm')
            if count != 4:
                raise ValueError('provider channel count differs from held four-channel controller')
            record.update({'sysfs_path': str(chip.relative_to(root)), 'npwm': count, 'channels': []})
            for channel in range(count):
                path = chip / ('pwm' + str(channel))
                state = {'local_channel': channel, 'exported': path.is_dir()}
                if state['exported']:
                    state['state'] = {}
                    for name in ('period', 'duty_cycle', 'enable'):
                        try:
                            state['state'][name] = decimal(root, path / name)
                        except (OSError, ValueError, UnicodeError) as error:
                            state['state'][name] = {'unavailable': str(error)}
                record['channels'].append(state)
            result['registered'].append(record)
        except (OSError, ValueError, UnicodeError) as error:
            result['diagnostics'].append({'provider': chip.name, 'error': str(error),
                                          'next': 'inspect device/of_node and npwm; no export/write was attempted'})
    for address, roles in FAN_ROLES.items():
        matches = [r for r in result['registered'] if r['address'] == address and r['status'] in ('okay', 'ok')]
        if len(matches) != 1:
            result['diagnostics'].append({'address': hex(address),
                                          'state': 'provider not registered' if not matches else 'ambiguous provider registration',
                                          'next': 'check driver registration/deferred probe and exact resource; do not infer unsupported silicon'})
            continue
        for channel, role in roles.items():
            result['routes'].append({'address': hex(address), 'local_channel': channel,
                                     'role': role, 'sysfs_path': matches[0]['sysfs_path'],
                                     'basis': 'held stock role; registered provider resource, not global chip index'})
    try:
        deferred = optional_bytes(root, root / 'kernel/debug/devices_deferred', 16384)
        result['deferred_probe_metadata'] = 'unavailable' if deferred is None else deferred.decode('utf-8', errors='replace')
    except (OSError, ValueError) as error:
        result['deferred_probe_metadata'] = {'unavailable': str(error)}
    return result


def interpret_snapshot(path, expected_sha256, base, endian):
    if base != PINMUX_BASE or endian != 'little':
        raise ValueError('snapshot requires explicit exact CV1835 base 0x03001000 and little endianness')
    if not expected_sha256 or not re.fullmatch(r'[0-9a-f]{64}', expected_sha256):
        raise ValueError('explicit lowercase snapshot SHA-256 is required')
    data = regular_bytes(path, PINMUX_BYTES)
    if len(data) != PINMUX_BYTES:
        raise ValueError('snapshot must contain exactly 4096 bytes from the stated base')
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise ValueError('supplied snapshot SHA-256 differs')
    pads = []
    for name, offset, function, selector, gpio in PADS:
        raw = int.from_bytes(data[offset:offset + 4], 'little')
        selected = raw & 7
        pads.append({'pin': name, 'offset': hex(offset), 'address': hex(base + offset),
                     'raw_u32': hex(raw), 'selector_mask': 7, 'selector': selected,
                     'upper_bits_uninterpreted': hex(raw & ~7),
                     'matches_pwm_selector': selected == selector,
                     'function': function if selected == selector else gpio if selected == 3 else 'other/uninterpreted'})
    tach = pads[2:6]
    policy = ('stock PWM tach selectors' if all(p['matches_pwm_selector'] for p in tach)
              else 'Braiins GPIO tach selectors' if all(p['selector'] == 3 for p in tach)
              else 'mixed/other tach selectors')
    return {'path': str(Path(path)), 'sha256': actual, 'bytes': len(data), 'base': hex(base),
            'endianness': endian, 'pads': pads, 'tach_selector_policy': policy,
            'output_pad_selectors_match_stock': all(p['matches_pwm_selector'] for p in pads[:2]),
            'origin': 'caller-supplied bytes; acquisition/physical freshness not established',
            'pwm_oe_r44_polarity_reset_state': 'not present in pinmux window; unknown',
            'runtime_admission': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sysfs-root', type=Path, default=Path('/sys'))
    parser.add_argument('--pad-snapshot', type=Path)
    parser.add_argument('--pad-snapshot-sha256')
    parser.add_argument('--pad-snapshot-base', type=lambda text: int(text, 0))
    parser.add_argument('--pad-snapshot-endian', choices=('little', 'big'))
    args = parser.parse_args()
    try:
        result = discover(args.sysfs_root)
        if args.pad_snapshot:
            result['pad_snapshot'] = interpret_snapshot(args.pad_snapshot, args.pad_snapshot_sha256,
                                                        args.pad_snapshot_base, args.pad_snapshot_endian)
        elif any(value is not None for value in (args.pad_snapshot_sha256, args.pad_snapshot_base, args.pad_snapshot_endian)):
            raise ValueError('snapshot metadata requires --pad-snapshot')
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, UnicodeError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
