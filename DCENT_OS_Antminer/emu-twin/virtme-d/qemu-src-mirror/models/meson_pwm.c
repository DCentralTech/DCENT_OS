/*
 *  Amlogic Meson PWM storage model (DCENT emu-twin, class D) — fresh, K1R.
 *
 *  The 5.4 pwm-meson driver registers a clock MUX per channel whose parent
 *  selection is READ FROM REG_MISC_AB/CD (clk_mux), so an unmodeled region
 *  (reads 0xffffffff) selects an out-of-range parent and the divisor math
 *  collapses. This model is a plain u32 storage: writes are stored, reads
 *  return the stored value, reset value 0 (parent 0 = xtal, the benign
 *  path). No PWM waveform is generated — the twin's fan contract is
 *  satisfied by the kernel's shadow-state sysfs readback (disclosed seam:
 *  no electrical PWM exists).
 *
 *  Register map (5.4 drivers/pwm/pwm-meson.c): 0x00 REG_MISC_AB,
 *  0x04 REG_MISC_CD, 0x08 REG_AB, 0x0c REG_CD.
 *
 *  Copyright (C) 2026 D-Central Technologies
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "qemu/module.h"
#include "migration/vmstate.h"

#define TYPE_MESON_PWM "amlogic,meson-gxbb-pwm"
#define MESON_PWM(obj) \
    OBJECT_CHECK(MesonPwmState, (obj), TYPE_MESON_PWM)

#define MESON_PWM_REGS 4

typedef struct MesonPwmState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    uint32_t regs[MESON_PWM_REGS];
} MesonPwmState;

static uint64_t meson_pwm_read(void *opaque, hwaddr offset, unsigned size)
{
    MesonPwmState *s = MESON_PWM(opaque);

    if (offset < MESON_PWM_REGS * 4) {
        return s->regs[offset / 4];
    }
    return 0;
}

static void meson_pwm_write(void *opaque, hwaddr offset, uint64_t value,
                            unsigned size)
{
    MesonPwmState *s = MESON_PWM(opaque);

    if (offset < MESON_PWM_REGS * 4) {
        s->regs[offset / 4] = value & 0xffffffffu;
    }
}

static const MemoryRegionOps meson_pwm_ops = {
    .read = meson_pwm_read,
    .write = meson_pwm_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static void meson_pwm_realize(DeviceState *dev, Error **errp)
{
    MesonPwmState *s = MESON_PWM(dev);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);

    memory_region_init_io(&s->iomem, OBJECT(dev), &meson_pwm_ops, s,
                          TYPE_MESON_PWM, 0x1000);
    sysbus_init_mmio(sbd, &s->iomem);
}

static void meson_pwm_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = meson_pwm_realize;
    dc->desc = "Amlogic Meson PWM storage (emu-twin; no waveform)";
}

static const VMStateDescription meson_pwm_vmstate = {
    .name = TYPE_MESON_PWM,
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (VMStateField[]) {
        VMSTATE_UINT32_ARRAY(regs, MesonPwmState, MESON_PWM_REGS),
        VMSTATE_END_OF_LIST()
    }
};

static const TypeInfo meson_pwm_info = {
    .name = TYPE_MESON_PWM,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MesonPwmState),
    .class_init = meson_pwm_class_init,
};

static void meson_pwm_register_types(void)
{
    type_register_static(&meson_pwm_info);
}

type_init(meson_pwm_register_types)
