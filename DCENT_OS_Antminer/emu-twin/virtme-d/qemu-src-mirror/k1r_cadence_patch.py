from pathlib import Path
Q=chr(34); CR=chr(13); LF=chr(10)
p = Path("/root/dcent-k1r-qemu/src/hw/i2c/cadence_i2c.c")
t = p.read_text()
old_r = "    sysbus_init_mmio(sbd, &s->iomem);" + CR + LF + "    sysbus_init_irq(sbd, &s->irq);" + CR + LF
assert old_r in t, "realize anchor"
t = t.replace(old_r, "", 1)
anchor = "static void cadence_i2c_realize(DeviceState *dev, Error **errp)"
inst = ("static void cadence_i2c_instance_init(Object *obj)" + CR + LF +
        "{" + CR + LF +
        "    CadenceI2CState *s = CADENCE_I2C(obj);" + CR + LF +
        "    SysBusDevice *sbd = SYS_BUS_DEVICE(obj);" + CR + LF + CR + LF +
        "    /* K1R: instance-time sysbus init (GED connect-before-realize order) */" + CR + LF +
        "    memory_region_init_io(&s->iomem, obj, &cadence_i2c_ops, s," + CR + LF +
        "                          TYPE_CADENCE_I2C, R_MAX * 4);" + CR + LF +
        "    sysbus_init_mmio(sbd, &s->iomem);" + CR + LF +
        "    sysbus_init_irq(sbd, &s->irq);" + CR + LF +
        "}" + CR + LF + CR + LF)
assert anchor in t, "realize fn"
t = t.replace(anchor, inst + anchor, 1)
old_ti = "    .name = TYPE_CADENCE_I2C," + CR + LF + "    .parent = TYPE_SYS_BUS_DEVICE,"
assert old_ti in t, "typeinfo"
t = t.replace(old_ti, old_ti + CR + LF + "    .instance_init = cadence_i2c_instance_init,", 1)
p.write_text(t)
print("cadence instance_init added")
