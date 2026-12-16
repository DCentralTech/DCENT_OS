#!/usr/bin/env python3
"""Prepare the CV service manifest or package it with its external signature."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys
import os
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "dcent-toolbox" / "src"))
from dcent_toolbox.core.cv1835_release_candidate import (
    CHANNELS, MAX_DAEMON, PRODUCT_ORIGINS, ServicePayload, pinned_compiled_authority,
)
from dcent_toolbox.core.cv1835_service_route import product_identity
from dcent_toolbox.core.native_sd_image import read_regular_snapshot


def add_arguments(parser):
    parser.add_argument("--product", required=True, choices=tuple(PRODUCT_ORIGINS))
    parser.add_argument("--starting-firmware", required=True)
    parser.add_argument("--channel", required=True, choices=CHANNELS)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--signature", type=Path, help="External raw manifest signature for final packaging")


def produce(args):
    if PRODUCT_ORIGINS[args.product] != args.starting_firmware:
        raise ValueError("unregistered CV product and starting firmware")
    daemon = read_regular_snapshot(args.daemon, MAX_DAEMON, label="CV service daemon")
    payload = ServicePayload(product_identity(args.product, args.starting_firmware), args.channel,
                             daemon, (HERE / "entry").read_bytes(), (HERE / "defaults.toml").read_bytes())
    data = payload.manifest()
    if args.signature is not None:
        key = pinned_compiled_authority(payload.daemon)
        signature = read_regular_snapshot(args.signature, 64, label="CV external detached signature")
        data = payload.pack(signature, key)
    # Publish only complete products. A second producer never replaces an output.
    with tempfile.NamedTemporaryFile(dir=args.output.parent) as temp:
        temp.write(data)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, args.output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_arguments(parser)
    try:
        produce(parser.parse_args(argv))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
