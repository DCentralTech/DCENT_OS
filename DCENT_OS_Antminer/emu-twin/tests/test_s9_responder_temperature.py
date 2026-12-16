"""TWIN-only raw BM1387/LM90 wire transactions; no socket, guest or hardware.

Literal wire expectations follow the held Rust driver/protocol/LM90 Sources.
Sensor bytes below are synthetic fixtures, not temperature measurements.
"""
from pathlib import Path
import sys
import unittest

QEMU_DIR = Path(__file__).resolve().parents[1] / "qemu"
sys.path.insert(0, str(QEMU_DIR))
import s9_responder  # noqa: E402

assert Path(s9_responder.__file__).resolve() == QEMU_DIR / "s9_responder.py"


def write_reg(reg, value, chip=0):
    return bytes((0x48, 0x09, chip, reg)) + value.to_bytes(4, "big")


def read_reg(reg, chip=0):
    return bytes((0x44, 0x05, chip, reg))


def request(sensor_reg, slave=0x98):
    return write_reg(0x20, (1 << 24) | (slave << 16) | (sensor_reg << 8))


class TemperatureResponderTests(unittest.TestCase):
    def model(self, registers=None, busy=1):
        if registers is None:
            # Recognized TI TMP451/461 tuple, standard-mode classic LM90 map.
            registers = {0xFE: 0x55, 0xFF: 0x00, 0x03: 0x00,
                         0x01: 0xF6, 0x10: 0x40, 0x00: 0x19}
        r = s9_responder.Bm1387Responder(
            log_fn=lambda *_: None, sensor_registers={0x98: registers},
            i2c_busy_reads=busy)
        self.assertEqual(r.feed(write_reg(0x1C, 0x402041E0)), b"")
        return r

    def completed(self, r, sensor_reg, expected):
        self.assertEqual(r.feed(request(sensor_reg)), b"")
        self.assertEqual(r.feed(read_reg(0x20)),
                         bytes((0x81, 0x98, sensor_reg, 0, 0, 0, 0, 0)))
        self.assertEqual(r.feed(read_reg(0x20)),
                         bytes((0, 0x98, sensor_reg, expected, 0, 0, 0, 0)))

    def test_lock_bit_belongs_only_to_pll_not_misc(self):
        # This existing constructor/API also exercises the old preimage bug.
        r = s9_responder.Bm1387Responder(log_fn=lambda *_: None)
        self.assertEqual(r.feed(write_reg(0x0C, 0x00500221)), b"")
        self.assertEqual(r.feed(read_reg(0x0C)), bytes.fromhex("8050022100000000"))
        self.assertEqual(r.feed(write_reg(0x1C, 0x40200180)), b"")
        self.assertEqual(r.feed(read_reg(0x1C)), bytes.fromhex("4020018000000000"))

    def test_default_absence_does_not_echo_a_zero_sensor_reply(self):
        # No new constructor arguments: old blanket-PLL behavior fails here.
        r = s9_responder.Bm1387Responder(log_fn=lambda *_: None)
        self.assertEqual(r.feed(write_reg(0x1C, 0x402041E0)), b"")
        self.assertEqual(r.feed(request(0xFE)), b"")
        for _ in range(50):
            self.assertEqual(r.feed(read_reg(0x20)), b"")

    def test_busy_then_exact_sensor_identity_echo(self):
        self.completed(self.model(), 0xFE, 0x55)

    def test_full_driver_register_order_keeps_raw_fraction_and_signed_bytes(self):
        r = self.model()
        # Driver: manufacturer, device, config, remote high/low, local.
        for sensor_reg, expected in ((0xFE, 0x55), (0xFF, 0), (0x03, 0),
                                     (0x01, 0xF6), (0x10, 0x40), (0x00, 0x19)):
            self.completed(r, sensor_reg, expected)
        # No model-side float decode; Rust owns signed/range/fault policy.

    def test_fragmented_write_and_poll_keep_one_transaction(self):
        r = self.model()
        cmd = request(0xFE)
        self.assertEqual(r.feed(cmd[:7]), b"")
        self.assertEqual(r.feed(cmd[7:]), b"")
        poll = read_reg(0x20)
        self.assertEqual(r.feed(poll[:3]), b"")
        self.assertEqual(r.feed(poll[3:]), bytes.fromhex("8198fe0000000000"))
        self.assertEqual(r.feed(poll), bytes.fromhex("0098fe5500000000"))

    def test_zero_is_present_data_but_unknown_register_is_no_reply(self):
        r = self.model({0x00: 0})
        self.completed(r, 0x00, 0)
        self.assertEqual(r.feed(request(0x02)), b"")
        self.assertEqual(r.feed(read_reg(0x20)), b"")

    def test_extended_config_is_not_silently_normalized(self):
        # RANGE mask is raw0x04; actual driver must refuse that mode.
        self.completed(self.model({0x03: 0x04}), 0x03, 0x04)

    def test_absent_slave_unsupported_write_and_nonzero_chip_are_no_reply(self):
        r = self.model()
        for slave, chip in ((0x9A, 0), (0x99, 0), (0x98, 4)):
            command = (1 << 24) | (slave << 16) | (0xFE << 8)
            self.assertEqual(r.feed(write_reg(0x20, command, chip)), b"")
            self.assertEqual(r.feed(read_reg(0x20, chip)), b"")

    def test_misc_window_required_and_close_discards_pending_read(self):
        r = self.model()
        self.assertEqual(r.feed(request(0xFE)), b"")
        # Exact existing production mining-mode triple write; no synthetic ACK.
        for _ in range(3):
            self.assertEqual(r.feed(write_reg(0x1C, 0x40200180)), b"")
        self.assertEqual(r.feed(read_reg(0x20)), b"")
        self.assertEqual(r.feed(request(0xFE)), b"")
        self.assertEqual(r.feed(read_reg(0x20)), b"")
        self.assertEqual(r.feed(read_reg(0x1C)), bytes.fromhex("4020018000000000"))

    def test_stuck_busy_cannot_be_mistaken_for_fifty_poll_success(self):
        r = self.model(busy=None)
        self.assertEqual(r.feed(request(0xFE)), b"")
        observed = []
        for _ in range(50):
            response = r.feed(read_reg(0x20))
            self.assertEqual(response, bytes.fromhex("8198fe0000000000"))
            observed.append(int.from_bytes(response[:4], "big") & 0x80000000)
        self.assertEqual(len(observed), 50)
        self.assertTrue(all(observed))

    def test_zero_busy_and_repeated_completion_do_not_rearm(self):
        r = self.model(busy=0)
        self.assertEqual(r.feed(request(0xFE)), b"")
        for _ in range(3):
            self.assertEqual(r.feed(read_reg(0x20)), bytes.fromhex("0098fe5500000000"))

    def test_sensor_register_fixture_is_copied_and_validated(self):
        registers = {0xFE: 0x55}
        r = self.model(registers)
        registers[0xFE] = 0xAA
        self.completed(r, 0xFE, 0x55)
        for bad in (-1, 51, True):
            with self.assertRaises(ValueError):
                s9_responder.Bm1387Responder(i2c_busy_reads=bad)
        for bad in (-1, 256, True):
            with self.assertRaises(ValueError):
                s9_responder.Bm1387Responder(sensor_registers={0x98: {0xFE: bad}})

    def test_chain_inactive_discards_pending_i2c_without_extra_reply(self):
        r = self.model()
        self.assertEqual(r.feed(request(0xFE)), b"")
        self.assertEqual(r.feed(bytes.fromhex("55050000")), b"")
        self.assertEqual(r.feed(read_reg(0x20)), b"")


if __name__ == "__main__":
    unittest.main()
