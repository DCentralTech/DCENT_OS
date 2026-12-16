/*
 *  Class-D twin wiring on the QEMU 6.2 'virt' machine (DCENT emu-twin, K1R).
 *  Fresh file; instantiated from a one-line hook in hw/arm/virt.c (own copy).
 *
 *  K1R2 IRQ FIX (2026-10-08, wave8/k1r2-classd-irq.md): the GIC's qdev
 *  gpio-in INDEX for an SPI is the SPI NUMBER ITSELF — gic_init_irqs_and_mmio
 *  lays out gpio-in as [0..N-1] SPIs and gic_set_irq() resolves index i to
 *  GIC irq i+32 (hw/intc/arm_gic_common.c:129-144, hw/intc/arm_gic.c:382-395;
 *  virt.c's own devices pass a15irqmap[] SPI numbers directly, e.g. UART=1
 *  -> index 1 -> GIC irq 33, matching the DTB). K1R's original wiring used
 *  qdev_get_gpio_in(gic, spi + 32), an off-by-32: the cadence adapters
 *  landed on GIC irqs 164/165 while the guest DTB (SPI 100/101) binds the
 *  cdns-i2c driver to irqs 132/133 — completions delivered to lines nothing
 *  listens on. Pointer-equality checks passed because the connection itself
 *  was always live; only the INDEX was wrong. Fix: pass the SPI number
 *  directly (no +32).
 *
 *  Surfaces (all disclosed twin seams — see wave8/k1r-classd-march.md §2):
 *
 *   - THREE Meson UARTs at the REAL amlogic chain-UART addresses
 *     0xffd24000 / 0xffd23000 / 0xff804000 (donor DTB truth), created ONLY
 *     when the matching chardev ("chainS1"/"chainS2"/"chainS3") exists, so
 *     console-only runs stay untouched. IRQ SPIs 110/111/112 = the DTB
 *     interrupt numbers (0x6e/0x6f/0x70). GED order (connect before
 *     realize; the model has instance-time sysbus irq init).
 *
 *   - TWO Cadence I2C controllers (cdns.i2c-r1p10, the F1 6.2 port of the
 *     Xilinx fork model) at 0x0b000000 (bus 0 — EMPTY, the protected
 *     service spawn target) and 0x0b001000 (bus 1 — management).
 *     IRQ SPIs 100/101 = the DTB interrupt numbers (0x64/0x65).
 *     Connect-after-realize (the model inits its sysbus irq in realize;
 *     the 6.2 link-property mechanism stores the GIC line pointer directly
 *     into s->irq — pointer-verified by K1R, and the order is not the bug).
 *
 *   - Bus-1 slaves (match the HAL contract + the in-image
 *     hashboard_decoded.json roster of the .78 capture):
 *       at24c-identity @ 0x50 (romfile slot0), 0x51 (slot1), 0x52 (slot2)
 *         — images are the in-tree RE fixtures (CRC5-valid BHB5690x pages);
 *       tmp105 @ 0x49/0x4d (slot1 inlet/outlet), 0x4a/0x4e (slot2) — the
 *         four channels the native thermal admission requires for a
 *         two-chain population; ~40 C;
 *       dcent.apw12-pmbus @ 0x1f — ACK + STATUS_WORD diagnostic.
 *
 *  EEPROM romfile paths are FIXED host paths under the twin scratch dir
 *  (/root/dcent-k1r-qemu/eeprom/), staged by the harness before QEMU starts.
 *
 *  Copyright (C) 2026 D-Central Technologies
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "hw/arm/virt.h"
#include "hw/irq.h"
#include "hw/i2c/i2c.h"
#include "hw/qdev-core.h"
#include "hw/sensor/tmp105.h"
#include "sysemu/sysemu.h"
#include "chardev/char.h"
#include "qapi/error.h"

#define K1R_EEPROM_DIR "/root/dcent-k1r-qemu/eeprom/"

static void k1r_wire_meson_uart(DeviceState *gic, const char *chardev_id,
                                hwaddr base, unsigned spi)
{
    Chardev *chr = qemu_chr_find(chardev_id);
    DeviceState *dev;

    if (!chr) {
        return; /* no chardev — this UART stays absent (honest absence) */
    }
    dev = qdev_new("amlogic,meson-uart");
    qdev_prop_set_chr(dev, "chardev", chr);
    /* GED order: connect BEFORE realize (model has instance-time
     * sysbus irq init). K1R2: gpio index = SPI number (no +32). */
    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 0, qdev_get_gpio_in(gic, spi));
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, base);
}

static DeviceState *k1r_wire_cadence_i2c(DeviceState *gic, hwaddr base,
                                         unsigned spi)
{
    DeviceState *dev = qdev_new("cdns.i2c-r1p10");

    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, base);
    /* K1R2 FIX: gpio index = SPI number. SPI 100/101 -> GIC irq 132/133,
     * exactly the DTB interrupts the guest cdns-i2c driver binds. */
    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 0, qdev_get_gpio_in(gic, spi));
    fprintf(stderr, "K1R2WIRE i2c@%llx spi=%u gic_irq=%u line=%p\n",
            (unsigned long long)base, spi, spi + 32,
            qdev_get_gpio_in(gic, spi));
    return dev;
}

static void k1r_attach_at24(I2CBus *bus, uint8_t addr, const char *romfile)
{
    I2CSlave *slave = i2c_slave_new("at24c-identity", addr);
    qdev_prop_set_string(DEVICE(slave), "romfile", romfile);
    i2c_slave_realize_and_unref(slave, bus, &error_fatal);
}

static void k1r_attach_tmp105(I2CBus *bus, uint8_t addr, int milli_c)
{
    I2CSlave *slave = i2c_slave_new(TYPE_TMP105, addr);
    i2c_slave_realize_and_unref(slave, bus, &error_fatal);
    object_property_set_int(OBJECT(slave), "temperature", milli_c,
                            &error_abort);
}

void dcent_classd_wire(VirtMachineState *vms)
{
    DeviceState *gic = DEVICE(vms->gic);
    DeviceState *i2c0, *i2c1;
    DeviceState *pwm;
    I2CBus *bus1;

    /* Chain UARTs: donor addresses; DTB aliases serial1/2/3 pin the tty
     * line numbers; chardev presence gates each instance. SPI numbers are
     * the DTB interrupt numbers (110/111/112). */
    k1r_wire_meson_uart(gic, "chainS1", 0xffd24000, 110);
    k1r_wire_meson_uart(gic, "chainS2", 0xffd23000, 111);
    k1r_wire_meson_uart(gic, "chainS3", 0xff804000, 112);

    /* Fan PWM: storage model (the driver's clock mux reads REG_MISC). */
    pwm = qdev_new("amlogic,meson-gxbb-pwm");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(pwm), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(pwm), 0, 0x0b002000);

    /* I2C: bus 0 empty (protected spawn), bus 1 management. SPI 100/101. */
    i2c0 = k1r_wire_cadence_i2c(gic, 0x0b000000, 100);
    i2c1 = k1r_wire_cadence_i2c(gic, 0x0b001000, 101);
    bus1 = I2C_BUS(qdev_get_child_bus(i2c1, "i2c"));

    /* Hashboard EEPROMs — read-only RE fixture pages (BHB5690x, 05 11). */
    k1r_attach_at24(bus1, 0x50, K1R_EEPROM_DIR "slot0.bin");
    k1r_attach_at24(bus1, 0x51, K1R_EEPROM_DIR "slot1.bin");
    k1r_attach_at24(bus1, 0x52, K1R_EEPROM_DIR "slot2.bin");

    /* Thermal: the four channels a two-chain population requires. */
    k1r_attach_tmp105(bus1, 0x49, 40000);
    k1r_attach_tmp105(bus1, 0x4d, 41000);
    k1r_attach_tmp105(bus1, 0x4a, 40500);
    k1r_attach_tmp105(bus1, 0x4e, 41500);

    /* PSU: APW12 PMBus at 0x1f (enable ACKs + STATUS_WORD diagnostic). */
    i2c_slave_create_simple(bus1, "dcent.apw12-pmbus", 0x1f);

    (void)i2c0;
}
