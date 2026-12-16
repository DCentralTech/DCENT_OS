#!/usr/bin/env python3
"""RG-36, release mining intent and the effective installed default."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
import tomllib

ROSTER = Path(__file__).resolve().parents[1] / 'docs/release/a7-mandatory-mining-targets.json'
STREAMS = {'B1', 'B4', 'B5', 'B6', 'B8', 'B9'}
PRIMARY = 'etc/dcentrald.toml'
RESET = 'usr/share/dcentos/default-dcentrald.toml'
XIL = 'etc/dcentrald/xil_override.toml'
DIAGNOSTIC = 'etc/dcentrald.management-only.toml'
LAUNCHER = 'etc/init.d/S82dcentrald'
OPTIONAL = (XIL, DIAGNOSTIC, 'data/dcentrald.toml', 'etc/dcentrald/dcentrald.toml')
TUPLE = ('board_target', 'revision', 'starting_firmware', 'route_kind')


def need(condition, message):
    if not condition:
        raise ValueError(message)


def compare_roster(roster, mappings, channel_rows):
    """Mappings come from WP-32's independently frozen, digest-bound owner receipts."""
    need(roster['schema'] == 'dcentos-a7-source-obligations/v1'
         and set(roster['boards']) == STREAMS == set(mappings), 'incomplete mandatory source streams')
    published = {tuple(row[k] for k in TUPLE) for row in channel_rows}
    for owner, boards in roster['boards'].items():
        record = mappings[owner]
        need(boards and record['cases'], f'{owner}: missing mandatory cases')
        seen = set()
        for case in record['cases']:
            key = (case['source_board'], case['source_revision'])
            dest = tuple(case[k] for k in TUPLE)
            need(all(isinstance(k, str) and k.strip() for k in dest)
                 and dest in published, f'{owner}: mandatory tuple missing from CHANNELS: {dest}')
            seen.add(key)
        required = {(board, rev) for board, revs in boards.items() for rev in (revs or [''])}
        need(required <= seen, f'{owner}: unmapped mandatory board/revision: {sorted(required - seen)}')
        for question in roster['unmapped'].get(owner, []):
            need(question in record['resolved_scope'], f'{owner}: unresolved source inventory: {question}')


def check_configs(files, *, persistent_xil, board):
    need(PRIMARY in files and RESET in files and LAUNCHER in files, f'{board}: missing root, reset or launcher')
    for path, raw in files.items():
        if path == LAUNCHER:
            continue
        cfg = tomllib.loads(raw.decode('utf-8'))
        diagnostic = path == DIAGNOSTIC and board == 'am3-bb-s19jpro'
        need(cfg.get('mining', {}).get('enabled') is (not diagnostic), f'{board} {path}: mining intent')
        pool = cfg.get('pool', {})
        need(pool.get('url') == '' and pool.get('worker') == '' and not pool.get('sv2_url')
             and not {'failover1', 'failover2'}.intersection(pool), f'{board} {path}: factory pool')
        for section in ('donation', 'job_declaration'):
            need(cfg.get(section, {}).get('enabled', False) is False, f'{board} {path}: factory {section}')
    effective = XIL if persistent_xil else PRIMARY
    need(effective in files and files[RESET] == files[effective], f'{board}: reset differs from {effective}')
    if persistent_xil:
        psu = tomllib.loads(files[XIL].decode())['power']['psu_override']
        need(psu['enabled'] is True and psu['model'] == 'APW3' and psu['voltage_v'] == 12.8,
             'persistent XIL: effective PSU override differs')
    for path in ('data/dcentrald.toml', 'etc/dcentrald/dcentrald.toml'):
        if path in files:
            need(files[path] == files[effective], f'{board} {path}: divergent first-boot override')


def check_freeze(args):
    import check_release_gates as gates

    index_path = args.receipts / 'MINING-FREEZE.json'
    gates.freeze_readiness(index_path, args.freeze)
    frozen = gates.doc(index_path)
    raw_roster = ROSTER.read_bytes()
    need(hashlib.sha256(raw_roster).hexdigest() == frozen['mandatory_roster_sha256'], 'independent roster pin differs')
    mappings = {}
    for owner in STREAMS:
        proof_path, proof = gates.retained_document(args.receipts, frozen['predecessors'][owner])
        _, mapping = gates.retained_document(proof_path.parent, proof['checks']['release_cases'])
        need(mapping['source_commit'] == args.freeze and mapping['owner'] == owner, 'foreign release mapping')
        for question in gates.decode_doc(raw_roster)['unmapped'].get(owner, []):
            record = mapping['resolved_scope'][question]
            _, resolution = gates.retained_document(proof_path.parent, record)
            need(resolution['owner'] == owner and resolution['source_commit'] == args.freeze
                 and resolution['obligation'] == question and resolution['independent_reviewer'].strip()
                 and resolution['cases'] and all(case in mapping['cases'] for case in resolution['cases']),
                 f'{owner}: missing reviewed scope disposition')
        mappings[owner] = mapping
    _, planned = gates.retained_document(args.receipts, frozen['planned_routes'])
    need(planned['source_commit'] == args.freeze and planned['rows'], 'missing independent planned routes')
    roster = gates.decode_doc(raw_roster)
    compare_roster(roster, mappings, planned['rows'])
    return roster, mappings, planned['rows']


def check_stage(args, rows):
    import check_release_gates as gates
    import release_runtime_exports as exports
    from release_producer import get_producer

    need(args.freeze and args.receipts and args.channels and args.staging, 'freeze, receipts, channels and staging required')
    roster, mappings, planned = check_freeze(args)
    compare_roster(roster, mappings, rows)
    need({tuple(row[k] for k in TUPLE) for row in planned} == {tuple(row[k] for k in TUPLE) for row in rows},
         'published mining routes differ from independent freeze plan')
    pins = gates.staged_pins(args)
    keys = ('board_target', 'sha256', 'source_commit')
    need({tuple(r[k] for k in keys) for r in rows} == {tuple(p[k] for k in keys) for p in pins},
         'authenticated staging differs from CHANNELS')
    if str(exports.TOOLBOX) not in sys.path:
        sys.path.insert(0, str(exports.TOOLBOX))
    from dcent_toolbox.core.squashfs_files import SquashfsFiles

    limit = 1024 * 1024
    names = dict.fromkeys((PRIMARY, RESET, LAUNCHER, *OPTIONAL), limit)

    def read_fs(fs):
        return {name: fs.read(name, limit) for name in names if name not in OPTIONAL or fs.find(name) is not None}

    for pin in pins:
        signed_owners = pin['mining_owners']
        need(isinstance(signed_owners, list) and signed_owners, 'signed v2 mining owners required')
        observed_owners = set()
        files = exports.read_artifact_root(args.staging / pin['path'], get_producer(pin['producer']),
            lambda raw: exports.cpio_files(raw, expected=names, optional=OPTIONAL),
            lambda raw: read_fs(SquashfsFiles(raw)),
            lambda raw, board: read_fs(exports.ext2_filesystem(raw, board)))
        # A digest-bound route receipt must identify the launcher that actually
        # selected this config in the observed boot. Source presence alone cannot.
        for row in rows:
            if tuple(row[k] for k in keys) != tuple(pin[k] for k in keys):
                continue
            need(row['hashes'] is True, 'non-mining release image')
            for planned in row['mining_owners']:
                expected = {k: planned[k] for k in ('dispatch', 'operation', 'energizing_owner', 'rg17_cut_receipt_sha256')}
                expected.update(revision=row['revision'], install_route=row['route_kind'], channel=row['channel'],
                                evidence_class=row['evidence_class'], image_sha256=row['sha256'])
                matches = [i for i, owner in enumerate(signed_owners) if all(owner[k] == v for k, v in expected.items())]
                need(len(matches) == 1, 'reviewed release owner differs from signed manifest')
                observed_owners.update(matches)
                cut = expected['rg17_cut_receipt_sha256']
                if cut is not None:
                    proof_record = planned['rg17_receipt']
                    need(proof_record['sha256'] == cut, 'signed cut differs from retained observation')
                    _, receipt = gates.retained_document(args.receipts, proof_record)
                    need(receipt['gate'] == 17 and receipt['source_commit'] == args.freeze
                         and gates.tuple_key(receipt) == gates.tuple_key(row)
                         and receipt['energizing_owner'] == expected['energizing_owner']
                         and receipt['verified_cut'] is True, 'missing effective cut on the signed owner')
                if planned['operation'] == 'mining':
                    need((cut is None) is row['crash_cut_gap'], 'normal mining gap differs from signed owner')
            xil = pin['producer'] == 'am2-s19jpro' and pin.get('hardware_recipe') == 'am2-s19j-xil-loki'
            check_configs(files, persistent_xil=xil, board=row['board_target'])
            need(row['launcher_sha256'] == hashlib.sha256(files[LAUNCHER]).hexdigest()
                 and row['initial_config'] == ('/' + XIL if xil else '/' + PRIMARY),
                 'effective startup selection differs from release tuple')
        need(observed_owners == set(range(len(signed_owners))), 'signed owner missing from reviewed routes')
    return pins


def run_gate(args):
    import check_release_gates as gates
    snapshot = gates.channel_file(args).read_bytes()
    rows = gates.channels(args, snapshot)
    check_stage(args, rows)
    return gates.evidence(args, snapshot)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('staging', 'channels', 'receipts'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--freeze', required=True)
    args = p.parse_args(argv)
    args.rg, args.fixture, args.ml_root, args.bench = 36, False, None, None
    try:
        # Some release entry points intentionally run Python in isolated mode.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import check_release_gates as gates
        try:
            print(run_gate(args))
        except gates.Blocked as exc:
            print(f'RG-36 blocked: {exc}', file=sys.stderr)
            return 77
    except ImportError as exc:
        print(f'RG-36 blocked: release readers unavailable: {exc}', file=sys.stderr)
        return 77
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f'RG-36 blocked: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
