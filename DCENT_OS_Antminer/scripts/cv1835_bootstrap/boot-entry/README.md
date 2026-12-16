# CV1835 offline boot entry

`boot_entry.py` inventories a hash-pinned TF-A FIP and FIT. For the exact held
2022-10-31 S19 XP BL33 bytes, it reports the compiled normal-entry configuration
name, separate signature verification requirement and unknown saved environment.
Unknown bootloader identities retain structural observations without a route claim.

The `align` action creates a separate `sdboot.itb` and receipt under a new output
directory. It copies the original `dcentos` configuration properties into
`config@cv1835_miner_emmc`, retaining the original default, configuration and every
original property byte, component payload, load/entry address and reservation.
It requires verified component hashes and excludes signed or external-data FITs.
The original candidate is never edited. Host `fdtput` is required for alignment;
inspection uses Python's standard library and the existing repository parsers.

```sh
python3 boot_entry.py inspect --fip /path/fip.bin --fip-sha256 FULL_SHA256 \
  --fit /path/kernel_rootfs.fit --fit-sha256 FULL_SHA256
python3 boot_entry.py align --fip /path/fip.bin --fip-sha256 FULL_SHA256 \
  --fit /path/kernel_rootfs.fit --fit-sha256 FULL_SHA256 \
  --output-directory /path/new-private-directory
python3 -m unittest -v test_boot_entry.py
```

This resolves one observed configuration-selection mismatch. It does not produce
vendor signature material, authenticate an image, select SD boot, establish
physical memory placement, or prove acceptance by a physical board. The held
compiled `sdboot` sequence also invokes an eFuse-related trust transition and
external `cvi_verify`; neither is executed or reproduced here. GPIO, PWM and
bootloader state are outside this tool. Source/evidence and the actual derivative
are recorded in .

[Support D-Central's open-source mining work](https://d-central.tech/fund/)
