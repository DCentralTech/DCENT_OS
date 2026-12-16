//! Class S. Record final FPGA register operations during a pending register
//! read and during protected reads, typed PIC traffic and a failed PIC flush.
use dcentrald_common::bm1393_native::Bm1393PicCommand;
use dcentrald_common::s9se_fpga as reg;
use dcentrald_hal::platform::c43_bm1393::transport::{C43Registers, C43Transport};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Wire {
    values: BTreeMap<u32, u32>,
    requests: Vec<u32>,
    fifo: VecDeque<[u32; 2]>,
    replies: VecDeque<u8>,
    broadcast_reads: usize,
}

#[derive(Default)]
struct Registers(Mutex<Wire>);

impl C43Registers for Registers {
    fn read(&self, offset: u32) -> Result<u32, String> {
        let mut wire = self.0.lock().unwrap();
        Ok(match offset {
            0x08 => 0xff,
            0x18 => wire.fifo.len() as u32,
            0x10 => wire.fifo.front().ok_or("unexpected FIFO metadata read")?[0],
            0x14 => wire.fifo.pop_front().ok_or("unexpected FIFO data read")?[1],
            _ => *wire.values.get(&offset).unwrap_or(&0),
        })
    }

    fn write(&self, offset: u32, value: u32) -> Result<(), String> {
        let mut wire = self.0.lock().unwrap();
        let readback = match offset {
            0x30 => {
                wire.requests.push(value);
                let addr = ((value >> 20) & 15) << 3 | ((value >> 16) & 7);
                let byte = match (addr, value & reg::IIC_READ_BIT != 0) {
                    (0x50..=0x57, true) => (value >> 8) as u8,
                    (0x20..=0x27, false) => 0,
                    (0x20..=0x27, true) => wire.replies.pop_front().ok_or("extra PIC read")?,
                    _ => return Err("unexpected IIC destination or AT24 write".into()),
                };
                0x8000_0000 | u32::from(byte)
            }
            0xc0 if value >> 31 == 1 => {
                assert_eq!(wire.values.get(&0xc4), Some(&0x5205_0000));
                wire.broadcast_reads += 1;
                // Same pending register-zero request. Only the middle record
                // has CRC error bit 6 set. None of these are nonce returns.
                wire.fifo.extend([[0, 0x1393_0000], [4 << 16 | 0x40, 0x1393_0000],
                                  [8 << 16, 0x1393_0000]]);
                value & !0x8080_0000
            }
            _ => value,
        };
        wire.values.insert(offset, readback);
        Ok(())
    }
}

#[tokio::test]
async fn crc_flagged_reply_in_pending_register_read_is_discarded() {
    let registers = Arc::new(Registers::default());
    let owner = C43Transport::new(registers.clone(), vec![0]).unwrap();
    assert_eq!(owner.coverage(0).await.unwrap(), vec![(0, 0x1393), (8, 0x1393)]);
    assert!(owner.returns(16).await.unwrap().is_empty());
    assert_eq!(registers.0.lock().unwrap().broadcast_reads, 1);
}

#[tokio::test]
async fn at24_reads_pic_writes_and_error_flush_use_distinct_addresses() {
    for chain in 0..8u8 {
        let registers = Arc::new(Registers::default());
        let owner = C43Transport::new(registers.clone(), vec![chain]).unwrap();
        let factory = owner.read_factory(chain).await.unwrap();
        assert_eq!(*factory, std::array::from_fn(|index| index as u8));
        registers.0.lock().unwrap().replies.extend([0x15, 1, 0x15, 0]);
        owner.pic(chain, Bm1393PicCommand::Enable(false)).await.unwrap();
        assert!(owner.pic(chain, Bm1393PicCommand::Enable(false)).await.is_err());
        let wire = registers.0.lock().unwrap();
        let (reads, pic) = wire.requests.split_at(256);
        for (index, word) in reads.iter().enumerate() {
            assert_eq!(*word, reg::pack_zynq_iic(0x50 | chain, 0, true, true, index as u8, 0));
        }
        let (frame, reply_len) = Bm1393PicCommand::Enable(false).wire().unwrap();
        let mut expected = Vec::new();
        for _ in 0..2 {
            expected.extend(frame.iter().map(|byte| reg::pack_zynq_iic(0x20 | chain, 0, false, false, 0, *byte)));
            expected.extend((0..reply_len).map(|_| reg::pack_zynq_iic(0x20 | chain, 0, true, false, 0, 0)));
        }
        expected.extend([reg::pack_zynq_iic(0x20 | chain, 0, false, false, 0, 0); 16]);
        assert_eq!(pic, expected);
    }
}
