"""Check decoded XIL relay and board-control MMIO from a single boot.

The external adapter identifies the peripheral, offset and access site from
the bus observation. Admission and the independent PSU observation are inputs
to the caller. An empty stream cannot establish a successful capture.
"""
RELAY = 0x41220000
STAGES = ("pre-rail-probe", "pre-enum")
# Pin the measured cold reset fixture separately from read/write expectations.
def verify_mmio(accesses, *, initial, boot_id, image_sha256):
    import re
    if not boot_id or not re.fullmatch(r"[0-9a-f]{64}", image_sha256):
        raise ValueError("missing observer identity")
    if any(type(initial.get(k)) is not int or not 0 <= initial[k] < 2**32
           for k in ("data", "tri", "mode")):
        raise ValueError("invalid initial MMIO model")
    rows = iter(accesses)

    def expect(site, peripheral, offset, direction, value):
        row = next(rows, None)
        if row is None or (row["boot_id"], row["image_sha256"]) != (boot_id, image_sha256):
            raise ValueError("missing or crossed MMIO capture")
        if (row["site"], row["peripheral"], row["offset"], row["direction"]) != (
                site, peripheral, offset, direction) or type(row["value"]) is not int or row["value"] != value:
            raise ValueError("unexpected MMIO access at " + site)

    data, tri = initial["data"], initial["tri"]
    for site in STAGES:
        expect(site, RELAY, 0, "read", data)
        expect(site, RELAY, 4, "read", tri)
        data |= 3
        tri &= ~3
        expect(site, RELAY, 0, "write", data)
        expect(site, RELAY, 4, "write", tri)
        expect(site, RELAY, 0, "read", data)
        expect(site, RELAY, 4, "read", tri)
    mode = initial["mode"]
    expect("pre-enum", "board-control", 4, "read", mode)
    expect("pre-enum", "board-control", 4, "write", mode | 0x100)
    expect("pre-enum", "board-control", 4, "read", mode | 0x100)
    if next(rows, None) is not None:
        raise ValueError("extra relay or board-control access")
    return {"evidence_class": "S", "relay_sites": list(STAGES), "data": data, "tri": tri,
            "board_control_mode": mode | 0x100}
