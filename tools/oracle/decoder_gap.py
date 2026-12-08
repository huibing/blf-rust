"""Reports which object types this crate cannot decode yet.

Two inputs, both authoritative:

  * `binlog_objects.h` — every `BL_OBJ_TYPE_*` constant, and the structure that
    describes its payload (size computed with the same 8-byte packing the header
    relies on);
  * `examples/decoded_types` — the list this crate decodes.

The gap is the difference. Structures are resolved by name with a small override
table, because the constant names and the structure names do not always match
(`BL_OBJ_TYPE_ENV_INTEGER` is `VBLEnvironmentVariable`). A trailing `~` marks a
fuzzy match that may be the wrong structure, and `?` an unresolved one; the size
column is `sizeof` of the in-memory structure, which for variable-length types is
larger than the on-disk record.

Usage:
    python tools/oracle/decoder_gap.py
    python tools/oracle/decoder_gap.py --header "C:\\path\\to\\binlog_objects.h"
    python tools/oracle/decoder_gap.py --all       # include decoded types too
"""

import argparse
import collections
import difflib
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_HEADER = (
    r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations"
    r"\Programming\BLF_Logging\Include\binlog_objects.h"
)

# sizeof / alignment for the scalar types the header uses.
SCALARS = {
    "BYTE": 1, "char": 1, "UCHAR": 1, "int8_t": 1, "uint8_t": 1, "BOOL": 4,
    "WORD": 2, "USHORT": 2, "SHORT": 2, "short": 2, "int16_t": 2, "uint16_t": 2,
    "DWORD": 4, "ULONG": 4, "LONG": 4, "UINT": 4, "int": 4, "INT": 4,
    "UINT32": 4, "int32_t": 4, "uint32_t": 4, "COLORREF": 4, "float": 4,
    "ULONGLONG": 8, "UINT64": 8, "LONGLONG": 8, "int64_t": 8, "uint64_t": 8,
    "double": 8, "DOUBLE": 8,
    "SYSTEMTIME": 16, "FILETIME": 8,
    # Pointers are all 8 bytes on x64.
    "BL_LPSTR": 8, "BL_LPBYTE": 8, "BL_LPWSTR": 8, "BL_PLONGLONG": 8,
}

# Constant name -> structure name, where the mechanical mapping fails.
STRUCT_OVERRIDES = {
    "CAN_MESSAGE": "VBLCANMessage",
    "CAN_MESSAGE2": "VBLCANMessage2",
    "CAN_ERROR": "VBLCANErrorFrame",
    "CAN_OVERLOAD": "VBLCANOverloadFrame",
    "CAN_STATISTIC": "VBLCANDriverStatistic",
    "CAN_DRIVER_ERROR": "VBLCANDriverError",
    "APP_TEXT": "VBLAppText",
    "APP_TRIGGER": "VBLAppTrigger",
    "ENV_INTEGER": "VBLEnvironmentVariable",
    "ENV_DOUBLE": "VBLEnvironmentVariable",
    "ENV_STRING": "VBLEnvironmentVariable",
    "ENV_DATA": "VBLEnvironmentVariable",
    "LOG_CONTAINER": "VBLLogContainer",
    "SYS_VARIABLE": "VBLSystemVariable",
    "EVENT_COMMENT": "VBLEventComment",
    "ETHERNET_FRAME": "VBLEthernetFrame",
    "ETHERNET_FRAME_EX": "VBLEthernetFrameEx",
    "ETHERNET_ERROR_EX": "VBLEthernetErrorEx",
    "ETHERNET_ERROR": "VBLEthernetError",
    "ETHERNET_RX_ERROR": "VBLEthernetRxError",
    "CAN_FD_MESSAGE": "VBLCANFDMessage",
    "CAN_FD_MESSAGE_64": "VBLCANFDMessage64",
    "CAN_FD_ERROR": "VBLCANFDErrorFrame",
    "LIN_MESSAGE": "VBLLINMessage",
    "LIN_CRC_ERROR": "VBLLINCRCError",
    "LIN_DLC_INFO": "VBLLINDLCInfo",
    "LIN_RCV_ERROR": "VBLLINReceiveError",
    "LIN_SND_ERROR": "VBLLINSendError",
    "LIN_SLV_TIMEOUT": "VBLLINSlaveTimeout",
    "LIN_SCHED_MODCH": "VBLLINSchedulerModeChange",
    "LIN_SYN_ERROR": "VBLLINSyncError",
    "LIN_BAUDRATE": "VBLLINBaudrate",
    "LIN_SLEEP": "VBLLINSleep",
    "LIN_WAKEUP": "VBLLINWakeup",
    "FLEXRAY_DATA": "VBLFLEXRAYData",
    "FLEXRAY_SYNC": "VBLFLEXRAYSync",
    "FLEXRAY_CYCLE": "VBLFLEXRAYVFrStartCycle",
    "FLEXRAY_MESSAGE": "VBLFLEXRAYV6Message",
    "FLEXRAY_STATUS": "VBLFLEXRAYVFrStatus",
    "FR_ERROR": "VBLFLEXRAYVFrError",
    "FR_STATUS": "VBLFLEXRAYStatusEvent",
    "FR_STARTCYCLE": "VBLFLEXRAYV6StartCycleEvent",
    "FR_RCVMESSAGE": "VBLFLEXRAYVFrReceiveMsg",
    "FR_RCVMESSAGE_EX": "VBLFLEXRAYVFrReceiveMsgEx",
    "A429_MESSAGE": "VBLA429Message",
    "A429_ERROR": "VBLA429Error",
    "A429_STATUS": "VBLA429Status",
    "A429_BUS_STATISTIC": "VBLA429BusStatistic",
    "J1708_MESSAGE": "VBLJ1708Message",
    "J1708_VIRTUAL_MSG": "VBLJ1708Message",
    "GPS_EVENT": "VBLGPSEvent",
    "REALTIMECLOCK": "VBLRealtimeClock",
    "KLINE_STATUSEVENT": "VBLKLineStatusEvent",
    "DATA_LOST_BEGIN": "VBLDataLostBegin",
    "DATA_LOST_END": "VBLDataLostEnd",
    "WATER_MARK_EVENT": "VBLWaterMarkEvent",
    "APP_TRIGGER": "VBLAppTrigger",
    "SERIAL_EVENT": "VBLSerialEvent",
    "GLOBAL_MARKER": "VBLGlobalMarker",
    "FUNCTION_BUS": "VBLFunctionBus",
    "TRIGGER_CONDITION": "VBLTriggerCondition",
    "CAN_ERROR_EXT": "VBLCANErrorFrameExt",
    "CAN_DRIVER_SYNC": "VBLCANDriverHwSync",
    "CAN_FD_ERROR_64": "VBLCANFDErrorFrame64",
    "CAN_FD_ERROR": "VBLCANFDErrorFrame",
    "LIN_BAUDRATE": "VBLLINBaudrateEvent",
    "LIN_SLEEP": "VBLLINSleepModeEvent",
    "LIN_WAKEUP": "VBLLINWakeupEvent",
    "LIN_WAKEUP2": "VBLLINWakeupEvent2",
    "LIN_CHECKSUM_INFO": "VBLLINChecksumInfo",
    "MOST_SPY": "VBLMOSTSpy",
    "MOST_CTRL": "VBLMOSTCtrl",
    "MOST_LIGHTLOCK": "VBLMOSTLightLock",
    "MOST_STATISTIC": "VBLMOSTStatistic",
    "MOST_PKT": "VBLMOSTPkt",
    "MOST_PKT2": "VBLMOSTPkt2",
    "MOST_HWMODE": "VBLMOSTHwMode",
    "MOST_REG": "VBLMOSTReg",
    "MOST_GENREG": "VBLMOSTGenReg",
    "MOST_NETSTATE": "VBLMOSTNetState",
    "MOST_DATALOST": "VBLMOSTDataLost",
    "MOST_TRIGGER": "VBLMOSTTrigger",
    "MOST_ALLOCTAB": "VBLMOSTAllocTab",
    "MOST150_MSG": "VBLMOST150Message",
    "MOST150_PKT": "VBLMOST150Pkt",
    "MOST150_ETH_PKT": "VBLMOST150EthernetPkt",
    "MOST150_MSG_FRAG": "VBLMOST150MessageFragment",
    "MOST150_PKT_FRAG": "VBLMOST150PktFragment",
    "MOST150_ETH_PKT_FRAG": "VBLMOST150EthernetPktFragment",
    "MOST50_MSG": "VBLMOST50Message",
    "MOST50_PKT": "VBLMOST50Pkt",
    "SERIAL": "VBLSerialEvent",
    "WLAN_FRAME": "VBLWlanFrame",
    "AFDX_FRAME": "VBLAfdxFrame",
    "GLOBAL_MARKER": "VBLGlobalMarker",
    "TEST_STRUCT": "VBLTestStructure",
    "DIAG_REQUEST_INTERPRETATION": "VBLDiagRequestInterpretation",
    "FUNCTION_BUS": "VBLFunctionBus",
    "TRIGGER_CONDITION": "VBLTriggerCondition",
}

# Types the reader consumes structurally rather than as object payloads: a
# LOG_CONTAINER is framing, so the reader never yields one as an object and no
# decoder is needed.
STRUCTURAL_TYPES = {10}

# Grouping for the report, by constant-name prefix.
FAMILIES = [
    ("CAN", ("CAN_",)),
    ("CAN FD", ("CAN_FD_",)),
    ("LIN", ("LIN_",)),
    ("FlexRay", ("FLEXRAY_",)),
    ("MOST", ("MOST",)),
    ("Ethernet", ("ETHERNET_", "AFDX_", "WLAN_")),
    ("Serial", ("SERIAL",)),
    ("General", ("ENV_", "APP_", "SYS_", "EVENT_", "GLOBAL_", "TRIGGER_", "FUNCTION_", "LOG_")),
]


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def parse_types(text):
    """`BL_OBJ_TYPE_X 86` -> {86: 'CAN_MESSAGE2'}."""
    out = {}
    for m in re.finditer(r"#define\s+BL_OBJ_TYPE_(\w+)\s+(\d+)", text):
        out[int(m.group(2))] = m.group(1)
    return out


def parse_structs(text):
    """Structure name -> [(type token, field name, array count)]."""
    structs = {}
    for m in re.finditer(
        r"typedef\s+struct\s+(\w+?)(?:_t)?\s*\{(.*?)\}\s*(\w+)\s*;", text, re.S
    ):
        body = m.group(2)
        fields = []
        for f in re.finditer(
            r"([A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*)\s*\*?\s+([A-Za-z_]\w*)\s*(?:\[\s*(\w+)\s*\])?\s*;",
            body,
        ):
            token = " ".join(f.group(1).split())
            count = f.group(3)
            fields.append((token, f.group(2), count))
        structs[m.group(3)] = fields
    return structs


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def sizeof(name, structs, cache, depth=0):
    """Structure size with 8-byte packing, or None when a field is unknown."""
    if name in cache:
        return cache[name]
    if name in SCALARS:
        return SCALARS[name]
    if depth > 8 or name not in structs:
        return None
    cache[name] = None  # cycle guard
    offset = 0
    max_align = 1
    for token, _field, count in structs[name]:
        size = sizeof(token, structs, cache, depth + 1)
        if size is None:
            return None
        if count is not None:
            if not count.isdigit():
                return None
            size *= int(count)
        alignment = min(8, size if size in (1, 2, 4, 8) else 8)
        max_align = max(max_align, alignment)
        offset = align_up(offset, alignment) + size
    offset = align_up(offset, max_align)
    cache[name] = offset
    return offset


def normalise(name):
    return name.replace("_", "").lower()


def guess_struct(constant, structs):
    """Best structure name for a constant: override, then name matching.

    Returns `(name, confidence)`, where confidence is 1.0 for an override or an
    exact name match and the similarity ratio otherwise.
    """
    if constant in STRUCT_OVERRIDES:
        return STRUCT_OVERRIDES[constant], 1.0
    target = normalise("vbl" + constant)
    exact = [n for n in structs if normalise(n) == target]
    if len(exact) == 1:
        return exact[0], 1.0
    # Otherwise take the closest name, but only when it wins clearly: the header
    # has near-duplicates such as `VBLLINWakeupEvent` and `VBLLINWakeupEvent2`.
    pool = {normalise(n): n for n in structs}
    scored = sorted(
        ((difflib.SequenceMatcher(None, target, key).ratio(), name)
         for key, name in pool.items()),
        reverse=True,
    )
    if not scored:
        return "?", 0.0
    best_score, best_name = scored[0]
    if best_score < 0.78:
        return "?", 0.0
    if len(scored) > 1 and best_score - scored[1][0] < 0.02:
        return "?", 0.0  # ambiguous
    return best_name, best_score


def family_of(constant):
    for family, prefixes in FAMILIES:
        if constant.startswith(prefixes):
            return family
    return "other"


def rust_types():
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "decoded_types"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    return {int(line) for line in out.split() if line.strip()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--header", default=os.environ.get("BLF_OBJECTS_H", DEFAULT_HEADER))
    ap.add_argument("--all", action="store_true", help="also list decoded types")
    args = ap.parse_args()

    if not os.path.exists(args.header):
        print("header not found: %s" % args.header, file=sys.stderr)
        return 2

    text = strip_comments(open(args.header, encoding="utf-8", errors="replace").read())
    types = parse_types(text)
    structs = parse_structs(text)
    cache = {}
    have = rust_types()

    missing = sorted(t for t in types if t not in have and t not in STRUCTURAL_TYPES)
    extra = sorted(t for t in have if t not in types)

    print("object types declared in the header : %d" % len(types))
    print("decoded by this crate               : %d" % len(have))
    print("not decoded                         : %d" % len(missing))
    print("structural, no decoder needed       : %d" % len(STRUCTURAL_TYPES & set(types)))
    if extra:
        print("decoded but not in the header       : %s" % extra)

    by_family = collections.defaultdict(list)
    for t in missing:
        by_family[family_of(types[t])].append(t)

    print("\nmissing decoders, grouped by bus family")
    for family, _ in FAMILIES + [("other", ())]:
        ids = by_family.get(family)
        if not ids:
            continue
        print("\n  %s (%d)" % (family, len(ids)))
        print("    %-4s %-34s %-34s %s" % ("id", "constant", "structure", "size"))
        for t in ids:
            constant = types[t]
            struct, confidence = guess_struct(constant, structs)
            size = sizeof(struct, structs, cache) if struct != "?" else None
            label = struct if struct in structs else struct + "?"
            if struct in structs and confidence < 0.9:
                label += "~"
            print("    %-4d %-34s %-34s %s"
                  % (t, constant, label, size if size is not None else "?"))

    if args.all:
        print("\ndecoded types")
        for t in sorted(have):
            constant = types.get(t, "?")
            struct, _confidence = guess_struct(constant, structs) if constant != "?" else ("?", 0.0)
            size = sizeof(struct, structs, cache) if struct != "?" else None
            print("    %-4d %-34s %-34s %s"
                  % (t, constant, struct, size if size is not None else "?"))

    return 0


if __name__ == "__main__":
    sys.exit(main())