#!/usr/bin/env python3
"""Independent schematic-backed DS4432U/TPS40305 transfer model (WP-26b / B7).

KCL at FB: VDD = VFB * (1 + R14/R15) - Iout * R14. The MSB (0x80) selects
current sourced into FB (lowering VOUT below VNOM). Each LSB is
Vrfs / (16 * R16). These are nominal schematic predictions (evidence class I,
measured=false), independent of the Rust firmware encoder.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import tempfile
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

SHEETS = {
    "0e88195030b1c9091bd00933de661cd4e7ff87ac532d7fc5349e3f88a03725df": "Max rev 2 drawing",
    "51022b0112e44c2656c2925aee08016a822b9ffc89d72886961e304f1abbefcf": "Ultra 205 drawing",
}
DRAWING_KEYS = {
    "0e88195030b1c9091bd00933de661cd4e7ff87ac532d7fc5349e3f88a03725df": "max",
    "51022b0112e44c2656c2925aee08016a822b9ffc89d72886961e304f1abbefcf": "ultra",
}
VFB_MV = 600
VRFS_MV = 997
CEILING_MV = 1600
DEFAULT_REQUESTS_MV = (
    0,
    850,
    1000,
    1100,
    1200,
    1300,
    1400,
    1499,
    1500,
    1501,
    1502,
    1503,
    1550,
    1600,
    1601,
)
INSPECTION_CODES = (0x00, 0x80, 0x90, 0xC6, 0xB7, 0x7F, 0xFF)


def _parse_sexp(text: str) -> list[Any]:
    tokens = re.findall(r'"(?:\\.|[^"\\])*"|\(|\)|[^\s()]+', text)
    stack: list[list[Any]] = [[]]
    for tok in tokens:
        if tok == "(":
            node: list[Any] = []
            stack[-1].append(node)
            stack.append(node)
        elif tok == ")":
            if len(stack) <= 1:
                raise ValueError("malformed KiCad schematic s-expression")
            stack.pop()
        elif tok.startswith('"'):
            stack[-1].append(tok[1:-1].replace('\\"', '"'))
        else:
            stack[-1].append(tok)
    if len(stack) != 1 or not stack[0]:
        raise ValueError("unclosed KiCad schematic s-expression")
    return stack[0][0]


def _children(node: list[Any], tag: str) -> list[list[Any]]:
    return [c for c in node[1:] if isinstance(c, list) and c and c[0] == tag]


def _props(sym: list[Any]) -> dict[str, str]:
    return {p[1]: p[2] for p in _children(sym, "property") if len(p) >= 3}


def _xform_pin(px: float, py: float, sx: float, sy: float, rot: float, mirror: str | None) -> tuple[float, float]:
    x, y = px, py
    if mirror == "x":
        y = -y
    elif mirror == "y":
        x = -x
    rad = math.radians(rot)
    c = round(math.cos(rad))
    s = round(math.sin(rad))
    rx = x * c - y * s
    ry = x * s + y * c
    return (round(sx + rx, 3), round(sy - ry, 3))


def _on_segment(pt: tuple[float, float], a: tuple[float, float], b: tuple[float, float]) -> bool:
    x, y = pt
    x1, y1 = a
    x2, y2 = b
    if abs((x2 - x1) * (y - y1) - (y2 - y1) * (x - x1)) > 1e-2:
        return False
    return (
        min(x1, x2) - 1e-2 <= x <= max(x1, x2) + 1e-2
        and min(y1, y2) - 1e-2 <= y <= max(y1, y2) + 1e-2
    )


def _parse_ohms(raw_value: str) -> int:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(k?)", raw_value.strip())
    if not match:
        raise ValueError(f"unsupported resistance value {raw_value!r}")
    ohms = int(Decimal(match[1]) * (1000 if match[2] else 1))
    if ohms <= 0:
        raise ValueError(f"non-positive resistance {raw_value!r}")
    return ohms


class _SheetGraph:
    def __init__(self, text: str) -> None:
        self.tree = _parse_sexp(text)
        self.title_block: dict[str, str] = {}
        for tb in _children(self.tree, "title_block"):
            for item in tb[1:]:
                if isinstance(item, list) and len(item) >= 2 and isinstance(item[0], str):
                    self.title_block[item[0]] = str(item[1])

        self.lib_pins: dict[str, list[tuple[str, str, float, float]]] = {}
        for ls in _children(self.tree, "lib_symbols"):
            for sym in _children(ls, "symbol"):
                lib_id = str(sym[1])
                pins: list[tuple[str, str, float, float]] = []

                def collect(n: list[Any]) -> None:
                    for pin in _children(n, "pin"):
                        at = _children(pin, "at")[0]
                        pname = _children(pin, "name")[0][1]
                        pnum = _children(pin, "number")[0][1]
                        pins.append((str(pname), str(pnum), float(at[1]), float(at[2])))
                    for sub in _children(n, "symbol"):
                        collect(sub)

                collect(sym)
                self.lib_pins[lib_id] = pins

        self.parent: dict[Any, Any] = {}
        self.wires: list[tuple[tuple[float, float], tuple[float, float]]] = []
        for w in _children(self.tree, "wire"):
            pts = _children(_children(w, "pts")[0], "xy")
            p1 = (round(float(pts[0][1]), 3), round(float(pts[0][2]), 3))
            p2 = (round(float(pts[1][1]), 3), round(float(pts[1][2]), 3))
            self.wires.append((p1, p2))
            self.union(("pt", p1), ("pt", p2))

        for j in _children(self.tree, "junction"):
            at = _children(j, "at")[0]
            jp = (round(float(at[1]), 3), round(float(at[2]), 3))
            for a, b in self.wires:
                if _on_segment(jp, a, b):
                    self.union(("pt", jp), ("pt", a))

        for tag in ("label", "global_label", "hierarchical_label"):
            for lb in _children(self.tree, tag):
                at = _children(lb, "at")[0]
                pt = (round(float(at[1]), 3), round(float(at[2]), 3))
                net_name = str(lb[1])
                # In KiCad, same-sheet labels share a local net by name.
                self.union(("pt", pt), ("net", net_name))
                for a, b in self.wires:
                    if _on_segment(pt, a, b):
                        self.union(("pt", pt), ("pt", a))

        self.placed_symbols: dict[str, dict[str, Any]] = {}
        self.placed_pins: dict[tuple[str, str, str], tuple[float, float]] = {}
        for sym in _children(self.tree, "symbol"):
            props = _props(sym)
            ref = props.get("Reference", "")
            val = props.get("Value", "")
            lib_id = str(_children(sym, "lib_id")[0][1])
            at = _children(sym, "at")[0]
            sx, sy = float(at[1]), float(at[2])
            rot = float(at[3]) if len(at) > 3 else 0.0
            mir = _children(sym, "mirror")
            mirror = str(mir[0][1]) if mir else None
            on_board = any(c == ["on_board", "yes"] for c in sym[1:] if isinstance(c, list))
            dnp_no = any(c == ["dnp", "no"] for c in sym[1:] if isinstance(c, list))

            if ref and not ref.startswith("#"):
                if ref in self.placed_symbols and ref in {"R14", "R15", "R16", "U9", "U10"}:
                    raise ValueError(f"duplicate {ref}")
                self.placed_symbols[ref] = {
                    "reference": ref,
                    "value": val,
                    "lib_id": lib_id,
                    "on_board": on_board,
                    "dnp_no": dnp_no,
                }
            for pname, pnum, px, py in self.lib_pins.get(lib_id, []):
                pt = _xform_pin(px, py, sx, sy, rot, mirror)
                if lib_id.startswith("power:"):
                    self.union(("pt", pt), ("net", val))
                if ref:
                    self.placed_pins[(ref, pnum, pname)] = pt

        # Hierarchical sheet pins on root sheets
        self.sheet_pins: dict[tuple[str, str], tuple[float, float]] = {}
        for sh in _children(self.tree, "sheet"):
            sprops = _props(sh)
            sfile = sprops.get("Sheetfile", "")
            for sp in _children(sh, "pin"):
                at = _children(sp, "at")[0]
                pt = (round(float(at[1]), 3), round(float(at[2]), 3))
                self.sheet_pins[(sfile, str(sp[1]))] = pt
                for a, b in self.wires:
                    if _on_segment(pt, a, b):
                        self.union(("pt", pt), ("pt", a))

    def find(self, item: Any) -> Any:
        self.parent.setdefault(item, item)
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, a: Any, b: Any) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb

    def pin_net(self, ref: str, *, pnum: str | None = None, pname: str | None = None) -> Any:
        for (r, num, nm), pt in self.placed_pins.items():
            if r == ref and (pnum is None or num == pnum) and (pname is None or nm == pname):
                return self.find(("pt", pt))
        return None


def resistors(text: str) -> dict[str, int]:
    """Extract placed R14, R15, R16 resistance values (ohms) from a KiCad sheet."""
    values: dict[str, int] = {}
    for symbol in text.split("\n\t(symbol\n")[1:]:
        symbol = symbol.partition("\n\t)")[0]
        ref = re.search(r'\(property "Reference" "(R14|R15|R16)"', symbol)
        if not ref:
            continue
        value = re.search(r'\(property "Value" "(\d+(?:\.\d+)?)(k?)"', symbol)
        if not value or "(on_board yes)" not in symbol or "(dnp no)" not in symbol:
            raise ValueError(f"{ref[1]} lacks a placed resistance")
        if ref[1] in values:
            raise ValueError(f"duplicate {ref[1]}")
        values[ref[1]] = int(Decimal(value[1]) * (1000 if value[2] else 1))
    if set(values) != {"R14", "R15", "R16"} or min(values.values()) <= 0:
        raise ValueError("missing placed R14/R15/R16")
    return values


def trace_power_connectivity(text: str) -> dict[str, Any]:
    """Trace placed U10/U9/R14/R15/R16 connectivity on a power.kicad_sch sheet."""
    graph = _SheetGraph(text)
    for req in ("U9", "U10", "R14", "R15", "R16"):
        info = graph.placed_symbols.get(req)
        if not info or not info["on_board"] or not info["dnp_no"]:
            raise ValueError(f"missing placed {req}")

    u10_out0 = graph.pin_net("U10", pname="OUT0")
    u10_fs0 = graph.pin_net("U10", pname="FS0")
    u9_fb = graph.pin_net("U9", pname="FB")
    r14_nets = {graph.pin_net("R14", pnum="1"), graph.pin_net("R14", pnum="2")}
    r15_nets = {graph.pin_net("R15", pnum="1"), graph.pin_net("R15", pnum="2")}
    r16_nets = {graph.pin_net("R16", pnum="1"), graph.pin_net("R16", pnum="2")}
    vout_net = graph.find(("net", "VOUT"))
    gnd_net = graph.find(("net", "GND"))

    if u10_out0 is None or u9_fb is None or u10_out0 != u9_fb:
        raise ValueError("U10.OUT0 is detached from U9.FB feedback junction")
    if u10_out0 not in r14_nets or u10_out0 not in r15_nets:
        raise ValueError("R14/R15 feedback divider is detached from U10.OUT0/U9.FB")
    if vout_net not in r14_nets:
        raise ValueError("R14 upper terminal is not connected to VOUT")
    if gnd_net not in r15_nets:
        raise ValueError("R15 lower terminal is not connected to GND")
    if u10_fs0 is None or u10_fs0 not in r16_nets:
        raise ValueError("U10.FS0 is detached from R16")
    if gnd_net not in r16_nets:
        raise ValueError("R16 return terminal is not connected to GND")

    return {
        "u9_value": graph.placed_symbols["U9"]["value"],
        "u10_value": graph.placed_symbols["U10"]["value"],
        "out0_to_u9_fb": True,
        "out0_to_r14_r15_junction": True,
        "r14_to_vout": True,
        "r15_to_gnd": True,
        "fs0_to_r16": True,
        "r16_to_gnd": True,
        "sheet_title": graph.title_block.get("title", ""),
        "sheet_rev": graph.title_block.get("rev", ""),
        "sheet_date": graph.title_block.get("date", ""),
    }


def trace_adc_sense_hierarchy(power_path: Path) -> dict[str, Any]:
    """Follow VOUT/VDD from power.kicad_sch through root sheet to ESP32 ADC1_CH1 (GPIO2)."""
    parent = power_path.parent
    esp_path = parent / "esp32.kicad_sch"
    root_candidates = [
        p
        for p in sorted(parent.glob("*.kicad_sch"))
        if p.name not in {"power.kicad_sch", "esp32.kicad_sch", "fan.kicad_sch"}
        and not p.name.startswith("bm13")
    ]
    if not esp_path.is_file() or not root_candidates:
        return {
            "status": "unresolved-power-sheet-only",
            "verified": False,
            "adc_gpio": 2,
            "adc_channel": "ADC1_CH1",
            "scale_ratio": None,
            "detail": "sibling root and esp32.kicad_sch sheets not present alongside power.kicad_sch",
        }

    root_path = root_candidates[0]
    root_raw = root_path.read_bytes()
    esp_raw = esp_path.read_bytes()
    root_graph = _SheetGraph(root_raw.decode().replace("\r\n", "\n"))
    esp_graph = _SheetGraph(esp_raw.decode().replace("\r\n", "\n"))

    # Verify root sheet connects power.kicad_sch VOUT/VDD to esp32.kicad_sch VDD
    pwr_out_pt = root_graph.sheet_pins.get(("power.kicad_sch", "VOUT")) or root_graph.sheet_pins.get(
        ("power.kicad_sch", "VDD")
    )
    esp_vdd_pt = root_graph.sheet_pins.get(("esp32.kicad_sch", "VDD"))
    root_connected = (
        pwr_out_pt is not None
        and esp_vdd_pt is not None
        and root_graph.find(("pt", pwr_out_pt)) == root_graph.find(("pt", esp_vdd_pt))
    )

    esp_vdd_net = esp_graph.find(("net", "VDD"))
    io2_pin = None
    io2_connected = False
    for (ref, pnum, pname), pt in esp_graph.placed_pins.items():
        if "GPIO2/" in pname or pname in {"GPIO2", "IO2"}:
            io2_pin = f"{ref}.{pnum} ({pname})"
            if esp_graph.find(("pt", pt)) == esp_vdd_net:
                io2_connected = True
                break

    verified = root_connected and io2_connected
    return {
        "status": "verified-direct-1to1" if verified else "broken-sense-trace",
        "verified": verified,
        "adc_gpio": 2,
        "adc_channel": "ADC1_CH1",
        "adc_pin": io2_pin,
        "scale_ratio": 1.0 if verified else None,
        "root_sheet": root_path.name,
        "root_sheet_sha256": hashlib.sha256(root_raw).hexdigest(),
        "esp_sheet": esp_path.name,
        "esp_sheet_sha256": hashlib.sha256(esp_raw).hexdigest(),
        "root_power_to_esp_vdd": root_connected,
        "esp_vdd_to_gpio2": io2_connected,
    }


def upstream_reference_4750_3320() -> dict[str, Any]:
    """Upstream ESP-Miner DS4432U.c reference model (RA=4750, RB=3320, RFS=80000, Vnom=1.451V)."""
    ra = 4750.0
    rb = 3320.0
    vfb = 0.6
    ifs = 0.000098921
    vnom = 1.451
    rows = []
    for mv in (1000, 1200, 1451, 1550, 1600):
        vout = mv / 1000.0
        change = abs(((vfb / rb) - ((vout - vfb) / ra)) / ifs * 127.0)
        mag = math.ceil(change)
        if mag >= 128:
            rows.append({"request_mv": mv, "reason": "magnitude overflow"})
        else:
            code = mag | (0x80 if vout < vnom else 0)
            rows.append({"request_mv": mv, "out0_hex": f"{code:02x}"})
    return {
        "source": "ESP-Miner main/power/DS4432U.c",
        "ra_ohm": 4750,
        "rb_ohm": 3320,
        "rfs_ohm": 80000,
        "vnom_mv": 1451,
        "vectors": rows,
    }


def model(
    path: Path,
    tolerance_mv: int,
    *,
    require_sense_trace: bool = False,
    allow_unreviewed_digest: bool = False,
) -> dict[str, Any]:
    raw = path.read_bytes()
    text = raw.decode().replace("\r\n", "\n")
    parts = resistors(text)
    connectivity = trace_power_connectivity(text)
    digest = hashlib.sha256(raw).hexdigest()
    if not allow_unreviewed_digest and digest not in SHEETS:
        raise ValueError("unreviewed schematic digest")
    if not 0 < tolerance_mv <= 20:
        raise ValueError("model tolerance must be in (0, 20] mV")

    sense_trace = trace_adc_sense_hierarchy(path)
    if require_sense_trace and not sense_trace["verified"]:
        raise ValueError(f"ADC VCORE sense trace failed: {sense_trace['status']}")

    nominal = VFB_MV * (1 + Fraction(parts["R14"], parts["R15"]))
    step = Fraction(VRFS_MV * parts["R14"], 16 * parts["R16"])

    def forward(code: int) -> Fraction:
        return nominal + (-1 if code & 0x80 else 1) * (code & 127) * step

    def vector(mv: int) -> dict[str, Any]:
        magnitude = round(abs(mv - nominal) / step)
        if mv <= 0 or mv > CEILING_MV or magnitude > 127:
            return {"request_mv": mv, "reason": "outside command or DAC range"}
        code = magnitude | (128 if mv < nominal else 0)
        predicted = forward(code)
        if abs(predicted - mv) > tolerance_mv or predicted > CEILING_MV:
            return {"request_mv": mv, "reason": "prediction outside tolerance or ceiling"}
        err_uv = round((predicted - mv) * 1000)
        return {
            "request_mv": mv,
            "out0_hex": f"{code:02x}",
            "predicted_uv": round(predicted * 1000),
            "error_uv": err_uv,
        }

    return dict(
        drawing=SHEETS.get(digest, f"unreviewed ({path.name})"),
        drawing_key=DRAWING_KEYS.get(digest, "custom"),
        schematic_sha256=digest,
        resistance_ohm=parts,
        evidence="nominal schematic model",
        evidence_class="I",
        measured=False,
        feedback_reference_mv=VFB_MV,
        assumed_fs_reference_mv=VRFS_MV,
        nominal_uv=round(1000 * nominal),
        lsb_uv=round(1000 * step),
        tolerance_mv=tolerance_mv,
        connectivity=connectivity,
        adc_sense_trace=sense_trace,
        upstream_reference_4750_3320=upstream_reference_4750_3320(),
        inspection_uv={f"{code:02x}": round(1000 * forward(code)) for code in INSPECTION_CODES},
        vectors=[vector(mv) for mv in DEFAULT_REQUESTS_MV],
    )


def verify_vectors_tsv(models_by_key: dict[str, dict[str, Any]], tsv_path: Path, tolerance_mv: int) -> None:
    lines = tsv_path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "drawing\trequest_mv\tout0_hex\tpredicted_uv":
        raise ValueError(f"unexpected TSV header in {tsv_path}")
    checked = 0
    for lineno, line in enumerate(lines[1:], start=2):
        if not line.strip():
            continue
        drawing, req_s, code_s, pred_s = line.split("\t")
        if drawing not in models_by_key:
            continue
        req_mv = int(req_s)
        vec_map = {row["request_mv"]: row for row in models_by_key[drawing]["vectors"]}
        if req_mv not in vec_map:
            raise ValueError(f"{tsv_path}:{lineno}: request {req_mv} not in model table")
        row = vec_map[req_mv]
        if code_s == "refused":
            if "out0_hex" in row or pred_s != "-":
                raise ValueError(f"{tsv_path}:{lineno}: expected refusal for {drawing} {req_mv} mV")
        else:
            if row.get("out0_hex") != code_s:
                raise ValueError(
                    f"{tsv_path}:{lineno}: {drawing} {req_mv} mV code {code_s} != model {row.get('out0_hex')}"
                )
            if str(row.get("predicted_uv")) != pred_s:
                raise ValueError(
                    f"{tsv_path}:{lineno}: {drawing} {req_mv} mV predicted_uv {pred_s} != model {row.get('predicted_uv')}"
                )
            if abs(int(pred_s) - req_mv * 1000) > tolerance_mv * 1000:
                raise ValueError(f"{tsv_path}:{lineno}: error exceeds {tolerance_mv} mV")
        checked += 1
    if checked == 0:
        raise ValueError(f"no matching drawing rows verified in {tsv_path}")


def run_self_test(sample_paths: list[Path], tolerance_mv: int) -> None:
    """Positive and mutated-input self-checks proving parser/net-tracer failure detection."""
    if not sample_paths:
        raise ValueError("self-test requires at least one --sch schematic")
    base_path = sample_paths[0]
    raw = base_path.read_bytes()
    text = raw.decode().replace("\r\n", "\n")

    # 1. Missing refdes R14 must fail with 'missing placed'
    try:
        resistors(text.replace('"Reference" "R14"', '"Reference" "R999"'))
    except ValueError as exc:
        if "missing placed" not in str(exc):
            raise ValueError(f"unexpected missing-refdes error: {exc}") from exc
    else:
        raise ValueError("self-test failed: missing R14 was accepted")

    # 2. Mutated R16 value must fail digest check
    with tempfile.TemporaryDirectory() as tmp:
        mutated = Path(tmp) / "power.kicad_sch"
        m_text = text.replace('"Value" "80.6k"', '"Value" "75k"').replace('"Value" "80k"', '"Value" "75k"')
        if m_text == text:
            raise ValueError("self-test setup failed: R16 literal not found")
        mutated.write_text(m_text, encoding="utf-8")
        try:
            model(mutated, tolerance_mv)
        except ValueError as exc:
            if "unreviewed schematic digest" not in str(exc):
                raise ValueError(f"unexpected digest error: {exc}") from exc
        else:
            raise ValueError("self-test failed: mutated R16 passed digest gate")

    # 3. Detached OUT0 label must fail connectivity trace
    detached = text.replace('(label "OUT0"', '(label "OUT_BROKEN"', 1)
    if detached == text:
        raise ValueError("self-test setup failed: OUT0 label not found")
    try:
        trace_power_connectivity(detached)
    except ValueError as exc:
        if "OUT0" not in str(exc):
            raise ValueError(f"unexpected detached-OUT0 error: {exc}") from exc
    else:
        raise ValueError("self-test failed: detached OUT0 passed connectivity trace")

    # 4. Detached FS0 / R16 must fail connectivity trace
    r16_detached = text.replace('(property "Reference" "R16"', '(property "Reference" "R916"')
    try:
        trace_power_connectivity(r16_detached)
    except ValueError:
        pass
    else:
        raise ValueError("self-test failed: missing R16 passed connectivity trace")

    # 5. Missing sense hierarchy when --require-sense-trace is set must fail
    with tempfile.TemporaryDirectory() as tmp:
        lone = Path(tmp) / "power.kicad_sch"
        lone.write_bytes(raw)
        try:
            model(lone, tolerance_mv, require_sense_trace=True)
        except ValueError as exc:
            if "sense trace" not in str(exc):
                raise ValueError(f"unexpected sense-trace error: {exc}") from exc
        else:
            raise ValueError("self-test failed: lone power sheet passed --require-sense-trace")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sch", required=True, action="append", type=Path)
    parser.add_argument("--json", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=None)
    parser.add_argument(
        "--require-refdes",
        action="store_true",
        help="Placed refdes and connectivity are always required",
    )
    parser.add_argument(
        "--require-sense-trace",
        action="store_true",
        help="Require verified hierarchical VDD -> ESP32 GPIO2 (ADC1_CH1) continuity",
    )
    parser.add_argument("--tolerance-mv", type=int, default=20)
    parser.add_argument("--verify-vectors", type=Path, default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    try:
        if args.self_test:
            run_self_test(args.sch, args.tolerance_mv)
        results = [
            model(sch, args.tolerance_mv, require_sense_trace=args.require_sense_trace)
            for sch in args.sch
        ]
        by_key = {row["drawing_key"]: row for row in results}
        if args.verify_vectors is not None:
            verify_vectors_tsv(by_key, args.verify_vectors, args.tolerance_mv)
        if len(results) == 1:
            payload: Any = results[0]
        else:
            payload = {
                "evidence": "nominal schematic model",
                "evidence_class": "I",
                "measured": False,
                "source_root": str(args.source_root) if args.source_root else None,
                "tolerance_mv": args.tolerance_mv,
                "networks": results,
            }
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
