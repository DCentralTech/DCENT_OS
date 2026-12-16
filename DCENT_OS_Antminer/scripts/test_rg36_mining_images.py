"""Exercise the real reset producer followed by RG-36 archive/roster controls."""
import copy
from pathlib import Path

import pytest

from provision_recovery_defaults import provision


def test_rg36_factory_bytes_and_independent_stream_coverage(tmp_path):
    scripts = Path(__file__).resolve().parent
    src = scripts.parent / 'br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentrald.toml'
    etc = tmp_path / 'etc'
    etc.mkdir()
    (etc / 'dcentos-version').write_text('0.11.0\n')
    (etc / 'dcentrald.toml').write_bytes(src.read_bytes())
    provision(tmp_path)
    raw = (tmp_path / 'usr/share/dcentos/default-dcentrald.toml').read_bytes()
    import tomllib
    assert tomllib.loads(raw.decode())['mining']['enabled'] is True

    import check_rg36_mining_images as gate
    files = {gate.PRIMARY: src.read_bytes(), gate.RESET: raw, gate.LAUNCHER: b'fixture launcher'}
    gate.check_configs(files, persistent_xil=False, board='am1-s9')
    for key in (gate.RESET, gate.PRIMARY, gate.LAUNCHER):
        with pytest.raises(ValueError):
            gate.check_configs({k: v for k, v in files.items() if k != key}, persistent_xil=False, board='am1-s9')
    for key in ('url', 'worker'):
        bad = raw.replace(f'{key} = ""'.encode(), f'{key} = "unexpected"'.encode(), 1)
        assert bad != raw
        with pytest.raises(ValueError, match='factory pool'):
            gate.check_configs({**files, gate.RESET: bad, gate.PRIMARY: bad}, persistent_xil=False, board='am1-s9')

    rows = [dict(board_target=owner, revision='r1', starting_firmware='stock', route_kind='sd') for owner in sorted(gate.STREAMS)]
    roster = dict(schema='dcentos-a7-source-obligations/v1',
                  boards={r['board_target']: {r['board_target']: ['r1']} for r in rows}, unmapped={})
    mappings = {r['board_target']: {'cases': [dict(r, source_board=r['board_target'], source_revision='r1')],
                                    'resolved_scope': []} for r in rows}
    gate.compare_roster(roster, mappings, rows)
    for row in rows:
        with pytest.raises(ValueError, match='mandatory tuple missing'):
            gate.compare_roster(roster, mappings, [r for r in rows if r != row])
    changed = copy.deepcopy(mappings)
    changed['B8']['cases'][0]['route_kind'] = 'ota'
    with pytest.raises(ValueError, match='mandatory tuple missing'):
        gate.compare_roster(roster, changed, rows)
