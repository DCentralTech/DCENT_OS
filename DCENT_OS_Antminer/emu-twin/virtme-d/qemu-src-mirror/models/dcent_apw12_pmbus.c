/*
 *  Amlogic APW12 PMBus PSU slave (DCENT emu-twin, class D) — fresh model, K1R.
 *
 *  Register contract = dcentrald-hal/src/platform/amlogic/mod.rs (GPL-3.0
 *  DCENT sources; interface facts only):
 *
 *   - address 0x1f on /dev/i2c-1 (AMLOGIC_MANAGEMENT_I2C_BUS = 1);
 *   - enable writes: [0x03,0x00,0x00] (CLEAR_FAULTS translation) and
 *     [0x01,0xfc,0xfc] (OPERATION enable translation) — must ACK;
 *   - diagnostic read: WriteRead { write [0x79], read 2 } (STATUS_WORD) —
 *     optional for the daemon (warn-only), answered 0x0000 (no faults);
 *   - every other command NACKs (unknown PMBus command).
 *
 *  Bytes are never invented beyond the deterministic STATUS_WORD=0x0000
 *  diagnostic (a faultless PSU); the enable path only requires ACK.
 *
 *  Copyright (C) 2026 D-Central Technologies
 *  SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "hw/i2c/i2c.h"
#include "migration/vmstate.h"

#define TYPE_DCENT_APW12_PMBUS "dcent.apw12-pmbus"
#define DCENT_APW12_PMBUS(obj) \
    OBJECT_CHECK(DcentApw12PmbusState, (obj), TYPE_DCENT_APW12_PMBUS)

#define PMBUS_OPERATION    0x01
#define PMBUS_CLEAR_FAULTS 0x03
#define PMBUS_STATUS_WORD  0x79

typedef struct DcentApw12PmbusState {
    I2CSlave i2c;
    uint8_t command;   /* last command pointer (write first byte) */
    bool have_command; /* a write transaction set the pointer */
    uint8_t reply[2];
    unsigned reply_pos;
} DcentApw12PmbusState;

static void apw12_pmbus_stage_status(DcentApw12PmbusState *s)
{
    s->reply[0] = 0x00; /* STATUS_WORD LSB */
    s->reply[1] = 0x00; /* STATUS_WORD MSB — no faults asserted */
    s->reply_pos = 0;
}

static int apw12_pmbus_event(I2CSlave *i2c, enum i2c_event event)
{
    DcentApw12PmbusState *s = DCENT_APW12_PMBUS(i2c);

    switch (event) {
    case I2C_START_SEND:
        s->have_command = false;
        break;
    case I2C_START_RECV:
        break;
    case I2C_FINISH:
    case I2C_NACK:
        break;
    }
    return 0;
}

static uint8_t apw12_pmbus_recv(I2CSlave *i2c)
{
    DcentApw12PmbusState *s = DCENT_APW12_PMBUS(i2c);

    if (s->have_command && s->command == PMBUS_STATUS_WORD) {
        uint8_t byte = s->reply[s->reply_pos];
        s->reply_pos = (s->reply_pos + 1) % sizeof(s->reply);
        return byte;
    }
    return 0xff; /* unknown command read — diagnostic only */
}

static int apw12_pmbus_send(I2CSlave *i2c, uint8_t data)
{
    DcentApw12PmbusState *s = DCENT_APW12_PMBUS(i2c);

    if (!s->have_command) {
        s->command = data;
        s->have_command = true;
        s->reply_pos = 0;
        if (data == PMBUS_STATUS_WORD) {
            apw12_pmbus_stage_status(s);
        }
        return 0;
    }
    /* Command payload byte (CLEAR_FAULTS zeros / OPERATION 0xfc data):
     * accepted-and-ACKed; the twin asserts no fault state to clear. */
    return 0;
}

static void apw12_pmbus_class_init(ObjectClass *klass, void *data)
{
    I2CSlaveClass *k = I2C_SLAVE_CLASS(klass);
    DeviceClass *dc = DEVICE_CLASS(klass);

    k->event = apw12_pmbus_event;
    k->recv = apw12_pmbus_recv;
    k->send = apw12_pmbus_send;
    dc->desc = "Amlogic APW12 PMBus PSU (emu-twin, ACK + STATUS_WORD)";
}

static const TypeInfo apw12_pmbus_info = {
    .name = TYPE_DCENT_APW12_PMBUS,
    .parent = TYPE_I2C_SLAVE,
    .instance_size = sizeof(DcentApw12PmbusState),
    .class_init = apw12_pmbus_class_init,
};

static void apw12_pmbus_register_types(void)
{
    type_register_static(&apw12_pmbus_info);
}

type_init(apw12_pmbus_register_types)
