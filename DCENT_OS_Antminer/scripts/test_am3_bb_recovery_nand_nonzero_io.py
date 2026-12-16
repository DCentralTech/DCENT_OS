"""Genuine producer regression draft; Root supplies real donor and compiled DTB pair.
No framework/helper replacement; no device/contact/boot qualification.
"""
from pathlib import Path
import os,struct,unittest,zipfile
import build_am3_bbctrl_recovery_dtb as producer
NAND='/ocp/gpmc@50000000/nand@0,0'

def encode(tree):
    """Independent minimal FDT encoder for structural fault injection."""
    strings, body, offsets = bytearray(), bytearray(), {}

    def padded(data):
        return data.ljust((len(data)+3)//4*4, b"\0")

    def node(path):
        name = "" if path == "/" else path.rsplit("/", 1)[1]
        body.extend(struct.pack(">I", 1)+padded(name.encode()+b"\0"))
        for key, value in tree[path].items():
            if key not in offsets:
                offsets[key] = len(strings)
                strings.extend(key.encode()+b"\0")
            body.extend(struct.pack(">III", 3, len(value), offsets[key])+padded(value))
        for child in tree:
            if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                node(child)
        body.extend(struct.pack(">I", 2))

    node("/")
    body.extend(struct.pack(">I", 9))
    total = 56+len(body)+len(strings)
    return (struct.pack(">10I", 0xd00dfeed, total, 56, 56+len(body), 40,
                        17, 16, 0, len(strings), len(body))+bytes(16)+body+strings)

class NonzeroNandIOTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        donor=os.environ.get('DCENT_BB_RECOVERY_DONOR_ZIP');dtb=os.environ.get('DCENT_BB_RECOVERY_DTB')
        if not donor or not dtb:raise unittest.SkipTest('Root-admitted genuine donor and fresh compiled per-mode DTB required')
        with zipfile.ZipFile(Path(donor)) as source:cls.donor=source.read('devicetree.dtb')
        cls.recovery=Path(dtb).read_bytes();cls.tree=producer.nodes(cls.recovery)

    def mutate(self,path,key,value):
        tree=producer.nodes(self.recovery);tree[path][key]=value;return encode(tree)

    def test_genuine_compiled_pair_source_comparison(self):
        receipt=producer.compare(self.donor,self.recovery)
        self.assertEqual(receipt['source_comparison'],'verified')
        self.assertFalse(receipt['physical_boot_validated'])
        self.assertFalse(receipt['mining_carrier_equivalence'])

    def test_nand_io_window_is_exactly_four_bytes(self):
        self.assertEqual(self.tree[NAND]['reg'],struct.pack('>III',0,0,4))

    def test_zero_length_nand_io_window_refused(self):
        with self.assertRaisesRegex(ValueError,'NAND source property differs: reg'):
            producer.compare(self.donor,self.mutate(NAND,'reg',bytes(12)))

    def test_normalization_receipt_is_explicit(self):
        receipt=producer.compare(self.donor,self.recovery)
        rows=[x for x in receipt['changes']if x.get('property')==NAND+':reg']
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['before'],bytes(12).hex())
        self.assertEqual(rows[0]['after'],struct.pack('>III',0,0,4).hex())
        self.assertIn('I/O resource',rows[0]['reason'])

    def test_wrong_cs_offset_or_length_refused(self):
        for cells in ((1,0,4),(0,4,4),(0,0,8)):
            with self.subTest(cells=cells),self.assertRaises(ValueError):
                producer.compare(self.donor,self.mutate(NAND,'reg',struct.pack('>III',*cells)))

    def test_ecc_and_pad_controls_still_refuse(self):
        pads=next(path for path in self.tree if path.endswith('/bb-recovery-nand'))
        for path,key,value in ((NAND,'ti,nand-ecc-opt',b'bch4\0'),(pads,'pinctrl-single,pins',bytes(len(self.tree[pads]['pinctrl-single,pins'])))):
            with self.subTest(property=key),self.assertRaises(ValueError):producer.compare(self.donor,self.mutate(path,key,value))

    def test_unpinned_donor_still_refused(self):
        with self.assertRaisesRegex(ValueError,'source digest'):producer.compare(self.recovery,self.recovery)

if __name__=='__main__':unittest.main()
