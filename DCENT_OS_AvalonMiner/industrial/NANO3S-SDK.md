# Avalon Nano 3S SDK integration

DCENT_OS Avalon uses Canaan SDK 1.1.2 alpha for the Nano 3S `N_MM1v1_X1` / `MM319` board. Canaan’s Linux miner processes own Stratum, A3197S UART, rail control, fans, thermal shutdown, and watchdog. The D-Central Yocto layer adds the DCENT_OS dashboard and a local diagnostics command. Toolbox recognizes the SDK’s version and stats responses and uses token-authenticated HTTPS for pool configuration, work mode, and reboot. [Pinned Canaan SDK](https://github.com/Canaan-Creative/canaan_sdk_for_linux/tree/07fe73fae805007c8d84a268dfbbcb6ed669658f)

## Build a lab image

The D-Central builder runs BitBake and the Canaan packager natively by default. Use an unprivileged x86-64 Linux account and reserve about 50 GB for SDK sources, toolchains, and output. Ubuntu 22.04 is the SDK's build environment. Canaan documents a Pseudo packaging failure with glibc 2.39, so a complete build on newer Ubuntu releases still needs verification. [Canaan host dependencies](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/docker/Dockerfile) · [Yocto Langdale host support](https://docs.yoctoproject.org/langdale/ref-manual/system-requirements.html)

On Ubuntu 22.04, install the host prerequisites and enable the SDK locale.

```sh
sudo apt-get install build-essential git wget curl ca-certificates cmake libssl-dev \
  gawk diffstat texinfo chrpath socat cpio bison flex quilt repo dwarves libtinfo5 \
  xz-utils lz4 zstd file unzip debianutils iputils-ping libacl1 liblzo2-2 \
  busybox-static fakeroot locales python-is-python3 python3-venv \
  python3-git python3-jinja2 python3-pexpect python3-subunit python3-cryptography
sudo locale-gen en_US.UTF-8
```

The builder uses DCENT_Toolbox’s artifact parsers. From an exported firmware checkout, install a Toolbox version that includes the K230 AUP and KDIMG parsers.

Run these commands from the DCENT_OS Avalon project directory.

```sh
git clone https://github.com/Canaan-Creative/canaan_sdk_for_linux.git ~/canaan_sdk_for_linux
git -C ~/canaan_sdk_for_linux checkout --detach 07fe73fae805007c8d84a268dfbbcb6ed669658f
python3 -m venv --system-site-packages ~/canaan_sdk_for_linux/build/.pack-venv
~/canaan_sdk_for_linux/build/.pack-venv/bin/python -m pip install pycryptodome==3.23.0
python3 scripts/build_nano3s_sdk.py --sdk ~/canaan_sdk_for_linux --check-host
python3 scripts/build_nano3s_sdk.py \
  --sdk ~/canaan_sdk_for_linux --setup --output ~/nano3s-sdk-lab
```

Use `--check-host` by itself to list missing native prerequisites before checkout, and `--check-sdk` to verify the checkout. Setup downloads and SHA-256 checks the XuanTie Yocto layer archive and compiler archives, then runs Canaan's pinned submodule and layer setup. It reuses archives placed in `.xuantie-yocto-src/` and `build/yocto/xuantie-build/downloads/` in the SDK checkout. After the first build, omit `--setup` and pick a new output directory. The upstream container build is available with `--docker`.

A successful build emits the verified `.kdimg.gz`, matching `.aup`, and `build.json` with the build mode, SDK commit, layer hashes, and artifact hashes. The verifier checks the SDK NAND geometry and reserved space, matching copies of SPL, both erased RTT regions, the AUP signature, exact seeded U-Boot settings, and payload bytes shared by the full image and the OTA package. It verifies the rootfs, app, and data UBI volume identities, geometry, and header and volume-table checksums.

The verifier also checks the SDK's K230 boot envelopes and payload digests for SPL, U-Boot and Linux in both slots.

After copying a bundle, run the offline verifier against the same pinned SDK checkout. It checks the receipt hashes and repeats the image checks without accessing a miner.

```sh
python3 scripts/build_nano3s_sdk.py \
  --sdk ~/canaan_sdk_for_linux --verify-bundle ~/nano3s-sdk-lab
```

These development images use Canaan’s publicly available OTA key. The layer removes the SSH server and debug image features. Production requires release signing and hardware qualification. [Canaan signing-key contract](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/docs/miner/KEYS.md)

## Diagnostics and management

- Open the miner's HTTPS web interface and sign in to reach the DCENT_OS dashboard. Its overview shows core hashrate, PSU output, and calculated efficiency. The authenticated stats route supplies ASIC temperatures. Pool configuration and firmware upgrade use the SDK's existing management pages.
- On the SDK image, run `dcent-nano3s-status` for the local mining summary, or pass `version`, `estats`, or `pools` for the corresponding JSON response.
- Toolbox discovery and telemetry use the SDK’s read-only TCP port 4028. Pool writes save up to three slots together. The new configuration takes effect when the miner restarts.
- For Toolbox writes, set `DCENT_AVALON_SDK_CERT` to the PEM certificate for the individual miner, acquired through a trusted channel. Export the public certificate block from Canaan’s `miner-web.pem`, which also holds the device’s private key. Supply the web password through Toolbox’s existing credential input. The write path uses HTTPS on port 8443.

## NAND and hardware qualification

The SDK uses distinct A/B slots for Linux, rootfs, and app. The held Nano 3S factory generation has a different NAND map. A static REA scan of the retained April 2, 2026 factory AUP found an RTT uImage signature alongside Linux. The SDK reserves both RTT slots and fills them with `0xFF`. An SDK `.aup` applies only to the corresponding SDK layout and installed OTA key. The SDK boot chain also refuses its hash-only boot images when the board's OTP secure-boot bit is set. Initial installation and factory recovery need a hardware test with the full image and a recovery artifact for the exact board. [SDK boot layout](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/docs/BOOT.md)

Qualification requires a real Nano 3S boot, chip enumeration, temperature and fan telemetry, accepted pool shares, and a verified factory restore. Avalon Q, the original Nano 3, and the K210 boards need their own hardware and image evidence.

Canaan's pinned OTA selects the new slot after staging succeeds. The DCENT_OS lab overlay also verifies the programmed bytes from each inactive partition before queuing its slot selector. The readback skips bad blocks in the same order as the writer and checks the NAND ECC result. An incomplete read or mismatched byte aborts the upgrade before selector commit. The unattended update path still needs boot-health confirmation and automatic rollback after a failed boot. [OTA readback tests](scripts/test_nano3s_ota_readback.sh) · [SDK OTA and slot selection](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/docs/CROSS-LAYER-RULES.md#miner-aup-ota)

Rehearse full-image installation and A/B update interruption against verified SDK bundles in a temporary file. [Offline installation and OTA rehearsal](NANO3S-OTA-REHEARSAL.md)

## Support development

[D-Central Open Source Bitcoin Mining Fund](https://d-central.tech/fund/)
