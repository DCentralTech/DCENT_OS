from pathlib import Path
p = Path("/root/dcent-k1r-qemu/src/hw/arm/virt_classd_wiring.c")
t = p.read_text()
for a,b in [("chainS3" + chr(34) + ", 0xff804000, 202", "chainS3" + chr(34) + ", 0xff804000, 112"),
            ("0x0b000000, 210", "0x0b000000, 100"),
            ("0x0b001000, 211", "0x0b001000, 101")]:
    assert a in t, a
    t = t.replace(a, b)
LF = chr(10)
old = ('    DeviceState *dev = qdev_new("cdns.i2c-r1p10");' + LF + LF +
       '    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);' + LF +
       '    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, base);' + LF +
       '    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 0,' + LF +
       '                       qdev_get_gpio_in(gic, spi + 32));')
new = ('    DeviceState *dev = qdev_new("cdns.i2c-r1p10");' + LF + LF +
       '    /* GED order: connect BEFORE realize (instance-time sysbus irq init) */' + LF +
       '    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 0,' + LF +
       '                       qdev_get_gpio_in(gic, spi + 32));' + LF +
       '    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);' + LF +
       '    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, base);')
assert old in t, "wiring anchor"
t = t.replace(old, new, 1)
p.write_text(t)
print("wiring i2c connect-before-realize")
