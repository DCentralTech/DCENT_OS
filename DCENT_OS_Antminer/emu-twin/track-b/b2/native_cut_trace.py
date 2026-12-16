"""Evaluate the ordering in an external crash-cut observation for one installed route.

The capture adapter supplies monotonic nanoseconds, raw GPIO level, PWM writes
and independent supervisor observations. Only an upstream verified image can
supply the expected OFF level and deadline. This parser grants no consent.
"""
import re


def verify_cut(events, *, cause, identity, off_level, death_bound_ns):
    if type(off_level) is not int or off_level not in (0, 1) or type(death_bound_ns) is not int or death_bound_ns <= 0:
        raise ValueError("missing route cutoff contract")
    if cause not in ("panic", "external-death", "unarmed"):
        raise ValueError("unknown cut cause")
    if (not isinstance(identity, (tuple, list)) or len(identity) != 4 or
            not all(isinstance(field, str) and field for field in identity) or
            not re.fullmatch(r"[a-f0-9]{64}", identity[2])):
        raise ValueError("missing selector/route/image/boot identity")
    if not events or any(event["identity"] != identity for event in events):
        raise ValueError("missing or crossed route/image/boot")
    times = [event["ns"] for event in events]
    if any(type(t) is not int or t < 0 for t in times) or times != sorted(times):
        raise ValueError("nonmonotonic external timestamps")
    stages = [event["kind"] for event in events]
    def once(stage):
        if stages.count(stage) != 1:
            raise ValueError("missing or repeated " + stage)
        return stages.index(stage)
    allowed = {"armed", "admission-refused", "panic", "external-signal", "observed-death", "work-fenced",
               "latch-retained", "diagnostics", "sigabrt", "gpio907-write", "gpio907-output", "fan"}
    if not set(stages) <= allowed:
        raise ValueError("unknown external observation")
    writes = [(i, e["raw"]) for i, e in enumerate(events) if e["kind"] == "gpio907-write"]
    gpio = [(i, e["raw"]) for i, e in enumerate(events) if e["kind"] == "gpio907-output"]
    if any(type(level) is not int or level not in (0, 1) for _, level in gpio + writes):
        raise ValueError("invalid raw readback")
    fan = [(i, e["pwm"]) for i, e in enumerate(events) if e["kind"] == "fan"]
    if any(type(value) is not int or not 0 <= value <= 30 for _, value in fan):
        raise ValueError("home PWM exceeded")
    if cause == "unarmed":
        once("admission-refused")
        if (not gpio or set(stages) - {"admission-refused", "gpio907-output"}
                or any(level != off_level for _, level in gpio)):
            raise ValueError("unarmed route mutated or lacked a passive OFF observation")
        return {"cause": cause, "evidence_class": "S"}
    armed = once("armed")
    trigger = once("panic" if cause == "panic" else "external-signal")
    levels = []
    for i, value in gpio:
        if i < trigger and (not levels or value != levels[-1]):
            levels.append(value)
    ons = [i for i, value in gpio if value != off_level]
    if levels != [off_level, 1-off_level] or not ons or min(ons) <= armed:
        raise ValueError("missing armed and checked OFF-to-ON transition")
    cuts = [i for i, value in gpio if i > trigger and value == off_level]
    if not cuts or any(i > cuts[0] for i in ons):
        raise ValueError("no sustained terminal OFF")
    cut = cuts[0]
    if any(i <= armed for i, _ in writes):
        raise ValueError("owner mutation preceded its armed cut")
    cut_writes = [i for i, level in writes if trigger < i < cut and level == off_level]
    if (not any(armed < i < min(ons) and level != off_level for i, level in writes)
            or not cut_writes):
        raise ValueError("enable or terminal cut write is missing its independent observation")
    if any(i > trigger and level != off_level for i, level in writes):
        raise ValueError("owner re-enabled after terminal trigger")
    fence = once("work-fenced")
    if not trigger < fence < cut_writes[0]:
        raise ValueError("terminal work fence missing before cut write")
    if any(trigger < i < cut and v < 30 for i, v in fan):
        raise ValueError("quiet fan command preceded cut")
    if cause == "panic":
        if any(stage in stages for stage in ("external-signal", "observed-death")):
            raise ValueError("mixed panic and supervisor witnesses")
        if not trigger < cut < once("diagnostics") < once("sigabrt"):
            raise ValueError("panic cut ordering")
    else:
        death = once("observed-death")
        if not trigger < death < cut or times[cut] - times[trigger] > death_bound_ns:
            raise ValueError("external death detection/cut bound")
        if not death <= fence or once("latch-retained") < cut or not any(i > cut for i, _ in fan):
            raise ValueError("external terminal custody")
        if any(stage in stages for stage in ("panic", "diagnostics", "sigabrt")):
            raise ValueError("mixed panic and supervisor witnesses")
    return {"cause": cause, "evidence_class": "S", "raw_off": off_level, "cut_ns": times[cut]}
