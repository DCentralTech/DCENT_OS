/*
 *  Amlogic Meson UART model (DCENT emu-twin, class D) — fresh model, K1R.
 *
 *  Register contract = Linux 5.4 drivers/tty/serial/meson_uart.c (mainline,
 *  GPL-2.0; interface facts only, clean-room implementation):
 *
 *    0x00 WFIFO  — TX byte write (driver writes when STATUS !TX_FULL)
 *    0x04 RFIFO  — RX byte read (valid when STATUS !RX_EMPTY)
 *    0x08 CONTROL — TX_EN BIT12 / RX_EN BIT13 / RX_INT_EN BIT27 / TX_INT_EN
 *                  BIT28 / TX_RST BIT22 / RX_RST BIT23 (instant in this
 *                  model — FIFOs never latch errors)
 *    0x0c STATUS — RX_EMPTY BIT20 (set = no RX byte), TX_FULL BIT21 (never),
 *                  TX_EMPTY BIT22 (always), XMIT_BUSY BIT25 (never)
 *    0x10 MISC   — IRQ thresholds (stored; thresholds unused — the model
 *                  raises the IRQ whenever an enabled condition holds)
 *    0x14 REG5   — baud divisor (stored; chardev transport ignores baud)
 *
 *  IRQ: level; asserted while (CONTROL.RX_INT_EN && rx pending). The TX
 *  term is intentionally absent (K1R2): the real IP asserts TX only while
 *  a transmission is in flight, and this model's TX is instantaneous —
 *  TX_INT_EN alone (which the 5.4 driver leaves set at startup) must not
 *  assert the line or the port storms forever (march9 lockup).
 *
 *  Chardev: backend bytes land in a small RX fifo; guest WFIFO writes go
 *  straight out. This is the twin transport for the BM13xx chain wire
 *  (chain_server.py --connect attaches to the chardev socket).
 *
 *  Copyright (C) 2026 D-Central Technologies
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "hw/irq.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-properties-system.h"
#include "hw/sysbus.h"
#include "chardev/char-fe.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "migration/vmstate.h"

#define TYPE_MESON_UART "amlogic,meson-uart"
#define MESON_UART(obj) \
    OBJECT_CHECK(MesonUartState, (obj), TYPE_MESON_UART)

#define MESON_UART_MEM 0x18
#define MESON_RX_FIFO 64

/* CONTROL bits (driver names, 5.4 meson_uart.c) */
#define CTL_TX_EN     (1u << 12)
#define CTL_RX_EN     (1u << 13)
#define CTL_TX_RST    (1u << 22)
#define CTL_RX_RST    (1u << 23)
#define CTL_RX_INT_EN (1u << 27)
#define CTL_TX_INT_EN (1u << 28)
/* STATUS bits */
#define ST_RX_EMPTY   (1u << 20)
#define ST_TX_FULL    (1u << 21)
#define ST_TX_EMPTY   (1u << 22)
#define ST_XMIT_BUSY  (1u << 25)

typedef struct MesonUartState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    qemu_irq irq;
    CharBackend chr;

    uint32_t control;
    uint32_t misc;
    uint32_t reg5;

    uint8_t rx[MESON_RX_FIFO];
    uint32_t rx_head, rx_tail, rx_len;
} MesonUartState;

static void meson_uart_update_irq(MesonUartState *s)
{
    bool rx_irq = (s->control & CTL_RX_INT_EN) && s->rx_len > 0;
    /* K1R2 TX-IRQ law (2026-10-08): the real IP asserts the TX interrupt
     * only while a transmission is in flight (XMIT_BUSY); TX_INT_EN alone
     * at an idle FIFO must NOT assert the line. The 5.4 driver enables
     * TX_INT_EN unconditionally in meson_uart_startup() and its ISR only
     * clears it via stop_tx/start_tx's stopped path — with an empty circ
     * buffer nothing ever clears it, so the old model law
     * (tx_irq = TX_INT_EN) produced a permanent level IRQ = IRQ storm =
     * system lockup the moment the daemon opened a chain tty (march9
     * freeze). This model's TX is instantaneous (WFIFO write -> chardev
     * write_all returns before the guest could observe XMIT_BUSY), so the
     * in-flight window is empty and the TX term is never true. */
    qemu_set_irq(s->irq, rx_irq);
}

static uint32_t meson_uart_status(MesonUartState *s)
{
    return ST_TX_EMPTY | (s->rx_len ? 0 : ST_RX_EMPTY);
}

static void meson_uart_rx_push(MesonUartState *s, uint8_t byte)
{
    if (s->rx_len == MESON_RX_FIFO) {
        return; /* overflow dropped — the chain wire is flow-controlled by
                   the daemon's read cadence; chardev backpressure applies */
    }
    s->rx[s->rx_head] = byte;
    s->rx_head = (s->rx_head + 1) % MESON_RX_FIFO;
    s->rx_len++;
    meson_uart_update_irq(s);
}

static uint8_t meson_uart_rx_pop(MesonUartState *s)
{
    uint8_t byte = s->rx[s->rx_tail];
    s->rx_tail = (s->rx_tail + 1) % MESON_RX_FIFO;
    s->rx_len--;
    meson_uart_update_irq(s);
    return byte;
}

static uint64_t meson_uart_read(void *opaque, hwaddr offset, unsigned size)
{
    MesonUartState *s = MESON_UART(opaque);

    switch (offset) {
    case 0x04: /* RFIFO */
        if (s->rx_len) {
            return meson_uart_rx_pop(s);
        }
        return 0;
    case 0x08:
        return s->control;
    case 0x0c:
        return meson_uart_status(s);
    case 0x10:
        return s->misc;
    case 0x14:
        return s->reg5;
    case 0x00: /* WFIFO is write-only; RAZ */
    default:
        return 0;
    }
}

static void meson_uart_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size)
{
    MesonUartState *s = MESON_UART(opaque);

    switch (offset) {
    case 0x00: /* WFIFO */
        if (s->control & CTL_TX_EN) {
            uint8_t byte = value & 0xff;
            if (qemu_chr_fe_backend_connected(&s->chr)) {
                qemu_chr_fe_write_all(&s->chr, &byte, 1);
            }
        }
        break;
    case 0x08:
        s->control = value & 0xffffffffu;
        if (s->control & (CTL_TX_RST | CTL_RX_RST)) {
            /* Instant reset in this model: FIFOs are dropped on RX_RST. */
            if (s->control & CTL_RX_RST) {
                s->rx_head = s->rx_tail = s->rx_len = 0;
            }
            s->control &= ~(CTL_TX_RST | CTL_RX_RST);
        }
        meson_uart_update_irq(s);
        break;
    case 0x10:
        s->misc = value & 0xffffffffu;
        break;
    case 0x14:
        s->reg5 = value & 0xffffffffu;
        break;
    default:
        break;
    }
}

static const MemoryRegionOps meson_uart_ops = {
    .read = meson_uart_read,
    .write = meson_uart_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static int meson_uart_can_receive(void *opaque)
{
    MesonUartState *s = MESON_UART(opaque);
    return MESON_RX_FIFO - s->rx_len;
}

static void meson_uart_receive(void *opaque, const uint8_t *buf, int size)
{
    MesonUartState *s = MESON_UART(opaque);
    int i;
    for (i = 0; i < size; i++) {
        meson_uart_rx_push(s, buf[i]);
    }
}

static void meson_uart_event(void *opaque, QEMUChrEvent event)
{
    /* Backend disconnect/hup: nothing to model (the chain wire is a socket
     * that may attach late — chain_server.py --connect retries 120 s). */
}

static void meson_uart_instance_init(Object *obj)
{
    /* sysbus irq/mmio init at INSTANCE time (the virt board's create_ged
     * order: connect BEFORE realize — required for the GIC gpio routing
     * on this board shape; see wave8/k1r-classd-march.md §3.5). */
    MesonUartState *s = MESON_UART(obj);
    SysBusDevice *sbd = SYS_BUS_DEVICE(obj);

    memory_region_init_io(&s->iomem, obj, &meson_uart_ops, s,
                          TYPE_MESON_UART, MESON_UART_MEM);
    sysbus_init_mmio(sbd, &s->iomem);
    sysbus_init_irq(sbd, &s->irq);
}

static void meson_uart_realize(DeviceState *dev, Error **errp)
{
    MesonUartState *s = MESON_UART(dev);

    qemu_chr_fe_set_handlers(&s->chr, meson_uart_can_receive,
                             meson_uart_receive, meson_uart_event, NULL,
                             s, NULL, true);
}

static Property meson_uart_properties[] = {
    DEFINE_PROP_CHR("chardev", MesonUartState, chr),
    DEFINE_PROP_END_OF_LIST(),
};

static const VMStateDescription meson_uart_vmstate = {
    .name = TYPE_MESON_UART,
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (VMStateField[]) {
        VMSTATE_UINT32(control, MesonUartState),
        VMSTATE_UINT32(misc, MesonUartState),
        VMSTATE_UINT32(reg5, MesonUartState),
        VMSTATE_UINT8_ARRAY(rx, MesonUartState, MESON_RX_FIFO),
        VMSTATE_UINT32(rx_head, MesonUartState),
        VMSTATE_UINT32(rx_tail, MesonUartState),
        VMSTATE_UINT32(rx_len, MesonUartState),
        VMSTATE_END_OF_LIST()
    }
};

static void meson_uart_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = meson_uart_realize;
    device_class_set_props(dc, meson_uart_properties);
    set_bit(DEVICE_CATEGORY_INPUT, dc->categories);
    dc->desc = "Amlogic Meson UART (emu-twin chain transport)";
    dc->vmsd = &meson_uart_vmstate;
}

static const TypeInfo meson_uart_info = {
    .name = TYPE_MESON_UART,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MesonUartState),
    .instance_init = meson_uart_instance_init,
    .class_init = meson_uart_class_init,
};

static void meson_uart_register_types(void)
{
    type_register_static(&meson_uart_info);
}

type_init(meson_uart_register_types)
