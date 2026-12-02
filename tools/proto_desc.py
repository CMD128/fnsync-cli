#!/usr/bin/env python3
"""Extract protobuf FileDescriptorProto blobs embedded in Go binaries.

protobuf-go v2 generated code stores the raw serialized FileDescriptorProto in
`file_x_proto_rawDesc = []byte{...}`.  Those bytes live verbatim in .rodata, so
field names such as `CtlAddWatch` / `filter_rule` appear as plain strings.

Pipeline:
  1. locate a well-known message/enum name (`\x0a<len>Name`)
  2. walk backwards through the enclosing FileDescriptorProto frames
  3. decode generically (no .proto files needed) and print the schema
"""
import sys

# ---------------------------------------------------------------- wire decode

def rv(buf, i):
    """read varint -> (value, next_index)"""
    shift = 0
    val = 0
    while True:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7


def fields(buf):
    """yield (field_no, wire_type, value, start, end)"""
    i = 0
    n = len(buf)
    while i < n:
        start = i
        try:
            key, i = rv(buf, i)
        except IndexError:
            return
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, i = rv(buf, i)
        elif wt == 1:
            v = buf[i:i + 8]; i += 8
        elif wt == 2:
            ln, i = rv(buf, i)
            v = buf[i:i + ln]; i += ln
        elif wt == 5:
            v = buf[i:i + 4]; i += 4
        else:
            return
        if i > n:
            return
        yield fn, wt, v, start, i


# ------------------------------------------------------- FileDescriptorProto
# field numbers per descriptor.proto
FD_NAME, FD_PACKAGE, FD_DEP, FD_MSG, FD_ENUM, FD_SVC, FD_EXT = 1, 2, 3, 4, 5, 6, 7
M_NAME, M_FIELD, M_NESTED, M_ENUM, M_ONEOF, M_OPTIONS = 1, 2, 3, 4, 8, 7
F_NAME, F_NUM, F_LABEL, F_TYPE, F_TYPE_NAME, F_DEFAULT = 1, 3, 4, 5, 6, 7
E_NAME, E_VALUE = 1, 2
V_NAME, V_NUM = 1, 2
S_NAME, S_METHOD = 1, 2
MT_NAME, MT_IN, MT_OUT = 1, 2, 3

TYPE_NAMES = {
    1: "double", 2: "float", 3: "int64", 4: "uint64", 5: "int32", 6: "fixed64",
    7: "fixed32", 8: "bool", 9: "string", 10: "group", 11: "message", 12: "bytes",
    13: "uint32", 14: "enum", 15: "sfixed32", 16: "sfixed64", 17: "sint32", 18: "sint64",
}
LABELS = {1: "", 2: "optional ", 3: "repeated "}


def s(v):
    return v.decode("utf-8", "replace")


def oneof_names(msg):
    out = {}
    for fn, wt, v, _, _ in fields(msg):
        if fn == M_ONEOF and wt == 2:
            idx = None
            name = None
            for f2, w2, v2, _, _ in fields(v):
                if f2 == 1 and w2 == 2:
                    name = s(v2)
                elif f2 == 2 and w2 == 0:
                    idx = v2
            if idx is not None:
                out[idx] = name or f"oneof_{idx}"
    return out


def dump_message(buf, depth=0, prefix=""):
    pad = "  " * depth
    name = None
    flds = []
    nested = []
    enums = []
    for fn, wt, v, _, _ in fields(buf):
        if fn == M_NAME and wt == 2:
            name = s(v)
        elif fn == M_FIELD and wt == 2:
            flds.append(v)
        elif fn == M_NESTED and wt == 2:
            nested.append(v)
        elif fn == M_ENUM and wt == 2:
            enums.append(v)
    onames = oneof_names(buf)
    print(f"{pad}message {prefix}{name} {{")
    for f in flds:
        fname = fnum = flabel = ftype = ftypename = fdefault = oneof = None
        for fn, wt, v, _, _ in fields(f):
            if fn == F_NAME: fname = s(v)
            elif fn == F_NUM: fnum = v
            elif fn == F_LABEL: flabel = v
            elif fn == F_TYPE: ftype = v
            elif fn == F_TYPE_NAME: ftypename = s(v)
            elif fn == F_DEFAULT and wt == 2: fdefault = s(v)
            elif fn == 9 and wt == 0: oneof = v   # proto3_optional index
        t = ftypename or TYPE_NAMES.get(ftype, f"type{ftype}")
        extra = f" [oneof {onames[oneof]}]" if oneof is not None and oneof in onames else ""
        dflt = f" = {fdefault}" if fdefault not in (None, "") else ""
        print(f"{pad}  {LABELS.get(flabel,'')}{t} {fname} = {fnum}{dflt};{extra}")
    for e in enums:
        dump_enum(e, depth + 1)
    for m in nested:
        dump_message(m, depth + 1, prefix=f"{name}.")
    print(f"{pad}}}")


def dump_enum(buf, depth=0, prefix=""):
    pad = "  " * depth
    name = None
    for fn, wt, v, _, _ in fields(buf):
        if fn == E_NAME and wt == 2:
            name = s(v)
    print(f"{pad}enum {prefix}{name} {{")
    for fn, wt, v, _, _ in fields(buf):
        if fn == E_VALUE and wt == 2:
            vn = vv = None
            for f2, w2, v2, _, _ in fields(v):
                if f2 == V_NAME: vn = s(v2)
                elif f2 == V_NUM: vv = v2
            print(f"{pad}  {vn} = {vv};")
    print(f"{pad}}}")


def dump_file(buf, label=""):
    name = package = None
    msgs, enums, svcs = [], [], []
    for fn, wt, v, _, _ in fields(buf):
        if fn == FD_NAME and wt == 2: name = s(v)
        elif fn == FD_PACKAGE and wt == 2: package = s(v)
        elif fn == FD_MSG and wt == 2: msgs.append(v)
        elif fn == FD_ENUM and wt == 2: enums.append(v)
        elif fn == FD_SVC and wt == 2: svcs.append(v)
    print(f"\n===== {label} file={name} package={package} msgs={len(msgs)} "
          f"enums={len(enums)} svcs={len(svcs)} =====")
    for e in enums:
        dump_enum(e)
    for m in msgs:
        dump_message(m)
    for sv in svcs:
        sname = None
        methods = []
        for fn, wt, v, _, _ in fields(sv):
            if fn == S_NAME and wt == 2: sname = s(v)
            elif fn == S_METHOD and wt == 2: methods.append(v)
        print(f"service {sname} {{")
        for m in methods:
            mn = mi = mo = None
            for fn, wt, v, _, _ in fields(m):
                if fn == MT_NAME: mn = s(v)
                elif fn == MT_IN: mi = s(v)
                elif fn == MT_OUT: mo = s(v)
            print(f"  rpc {mn} ({mi}) returns ({mo});")
        print("}")


# ------------------------------------------------------------------ locating

def find_back_start(data, pos):
    """Walk backwards from a nested DescriptorProto start to the outer file."""
    start = pos
    guard = 0
    while guard < 64:
        guard += 1
        # try: two bytes before `start` are tag 0x12 + varint length that
        # exactly reaches `start + <len>`
        for back in range(1, 6):
            j = start - back
            if j < 0 or data[j] != 0x12:
                continue
            try:
                ln, after = rv(data, j + 1)
            except IndexError:
                continue
            if after == start:
                nxt = start + ln
                # candidate frame: does it end at a message boundary followed
                # by another known file-level tag?
                if nxt <= len(data) and (nxt == len(data) or data[nxt] in (0x0a, 0x12, 0x1a, 0x22, 0x2a, 0x32, 0x3a, 0x42, 0x52, 0x5a, 0x62)):
                    start = j
                    break
        else:
            return start
    return start


def try_parse(data, off, limit=64 * 1024):
    """Parse a FileDescriptorProto candidate; return (buf, score)."""
    buf = data[off:off + limit]
    name = package = None
    msgs = enums = 0
    for fn, wt, v, st, en in fields(buf):
        if fn == FD_NAME and wt == 2: name = s(v)
        elif fn == FD_PACKAGE and wt == 2: package = s(v)
        elif fn == FD_MSG and wt == 2: msgs += 1
        elif fn == FD_ENUM and wt == 2: enums += 1
        elif fn not in (1, 2, 3, 4, 5, 6, 7, 8, 12):
            return None, -1
    score = msgs * 10 + enums * 3 + (5 if name else 0) + (2 if package else 0)
    return (name, package, msgs, enums), score


def main(binary, needles):
    data = open(binary, "rb").read()
    print(f"# {binary}  size={len(data)}")
    seen = set()
    for needle in needles:
        nb = needle.encode()
        # name field inside DescriptorProto/EnumDescriptorProto: 0x0a <len> name
        pat = bytes([0x0a, len(nb)]) + nb
        idx = 0
        hits = 0
        while True:
            p = data.find(pat, idx)
            if p < 0:
                break
            idx = p + 1
            hits += 1
            start = find_back_start(data, p)
            if start in seen:
                continue
            info, score = try_parse(data, start)
            if info is None or score < 20:
                continue
            # extend window: parse until failure to grab full file
            best = None
            for ln in (score, 0):
                pass
            seen.add(start)
            print(f"\n## needle={needle} at 0x{p:x} file_start=0x{start:x} info={info}")
            # re-parse with a window that reaches the end of the descriptor:
            buf = data[start:]
            end = 0
            for fn, wt, v, st, en in fields(buf):
                if fn in (1, 2, 3, 4, 5, 6, 7, 8, 12):
                    end = en
                else:
                    break
            dump_file(data[start:end], label=f"{needle}@0x{start:x}")
        print(f"# needle {needle}: {hits} raw hits")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
