# SPDX-License-Identifier: GPL-3.0-only
# DCENT_OS BCB100 diagnostic SD handoff. Compile with mkimage -T script.

# Pinned Hush treats an unescaped newline as a command separator.
if test "${boot_device}" != mmc || test "${boot_instance}" != 1; then
    echo DCENT_OS BCB100 refused non-SD boot context
    exit 1
fi
if test "${devtype}" != mmc || test "${devnum}" != 1 || test "${distro_bootpart}" != 4; then
    echo DCENT_OS BCB100 refused non-SD boot context
    exit 1
fi

if part number mmc 1 rootfs dcent_rootpart && itest.l ${dcent_rootpart} == 4 && part uuid mmc 1:4 dcent_rootuuid; then
    if test -z "${dcent_rootuuid}" || test "${dcent_rootuuid}" = 00000000-0000-0000-0000-000000000000; then
        echo DCENT_OS BCB100 SD root identity unavailable
        exit 1
    fi
else
    echo DCENT_OS BCB100 SD root identity unavailable
    exit 1
fi
echo DCENT_OS BCB100 SD root PARTUUID=${dcent_rootuuid}

if fdt addr ${fdtcontroladdr} && fdt get value dcent_compatible / compatible; then
    if test "${dcent_compatible}" = braiins,stm32mp157c-ii1-am2; then
        setenv dcent_dtb stm32mp157c-ii1-am2.dtb
    elif test "${dcent_compatible}" = braiins,stm32mp157c-ii1-am2_p03_a12; then
        setenv dcent_dtb stm32mp157c-ii1-am2_p03_a12.dtb
    else
        echo DCENT_OS BCB100 unsupported control board revision
        exit 1
    fi
else
    echo DCENT_OS BCB100 control board identity unavailable
    exit 1
fi

# Sizes are hexadecimal. The pinned STM32MP1 addresses reserve 32 MiB for
# zImage and 1 MiB for the FDT below the loaded script.
if size mmc 1:4 /boot/zImage && itest.l ${filesize} -ge 30 && itest.l ${filesize} -le 2000000; then
    setenv dcent_kernel_size ${filesize}
else
    echo DCENT_OS BCB100 SD zImage invalid or unavailable
    exit 1
fi
if load mmc 1:4 ${kernel_addr_r} /boot/zImage ${dcent_kernel_size} && itest.l ${filesize} == ${dcent_kernel_size}; then
    setexpr dcent_magic_addr ${kernel_addr_r} + 24
    setexpr dcent_zstart_addr ${kernel_addr_r} + 28
    setexpr dcent_zend_addr ${kernel_addr_r} + 2c
    setexpr.l dcent_zstart *${dcent_zstart_addr} + 0
    setexpr.l dcent_zend *${dcent_zend_addr} + 0
    setexpr dcent_zspan ${dcent_zend} - ${dcent_zstart}
else
    echo DCENT_OS BCB100 SD zImage invalid or unavailable
    exit 1
fi
if itest.l *${dcent_magic_addr} != 016f2818 || itest.l ${dcent_zend} -le ${dcent_zstart}; then
    echo DCENT_OS BCB100 SD zImage invalid or unavailable
    exit 1
fi
if itest.l ${dcent_zspan} -lt 30 || itest.l ${dcent_zspan} -gt ${dcent_kernel_size}; then
    echo DCENT_OS BCB100 SD zImage invalid or unavailable
    exit 1
fi
echo DCENT_OS BCB100 SD zImage loaded

if size mmc 1:4 /boot/${dcent_dtb} && itest.l ${filesize} -ge 28 && itest.l ${filesize} -le 100000; then
    setenv dcent_dtb_size ${filesize}
else
    echo DCENT_OS BCB100 SD device tree invalid or unavailable
    exit 1
fi
if load mmc 1:4 ${fdt_addr_r} /boot/${dcent_dtb} ${dcent_dtb_size} && itest.l ${filesize} == ${dcent_dtb_size} && fdt addr ${fdt_addr_r}; then
    if fdt header get dcent_fdt_totalsize totalsize && itest.l ${dcent_fdt_totalsize} == ${dcent_dtb_size}; then
        if fdt get value dcent_linux_compatible / compatible && test "${dcent_linux_compatible}" = "${dcent_compatible}"; then
            echo DCENT_OS BCB100 SD device tree ${dcent_dtb} loaded
        else
            echo DCENT_OS BCB100 SD device tree invalid or unavailable
            exit 1
        fi
    else
        echo DCENT_OS BCB100 SD device tree invalid or unavailable
        exit 1
    fi
else
    echo DCENT_OS BCB100 SD device tree invalid or unavailable
    exit 1
fi

# Keep Linux's partition search compatible with U-Boot's selected SD GPT.
# The kernel can then use a valid backup when the primary fails its checks.
setenv bootargs "console=ttySTM0,115200 root=PARTUUID=${dcent_rootuuid} rootfstype=squashfs rootwait rootwait=60 ro gpt"
echo DCENT_OS BCB100 handing off to Linux
bootz ${kernel_addr_r} - ${fdt_addr_r}
echo DCENT_OS BCB100 Linux handoff returned
exit 1
