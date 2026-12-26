"""export.py <directory with dyld_shared_cache_arm64e*> <output directory> <image name>...
For each image: its symbols (.syms), its segments (.seg, listed in .json) and names for the outside addresses it uses (.ext)."""
import bisect, json, mmap, os, struct, sys

directory, output, wanted = sys.argv[1], sys.argv[2], sys.argv[3:]
base = os.path.join(directory, "dyld_shared_cache_arm64e")


def open_map(path):
    with open(path, "rb") as f:
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)


main, sub, local_file = open_map(base), open_map(base + ".1"), open_map(base + ".symbols")
u32 = lambda m, o: struct.unpack_from("<I", m, o)[0]
u64 = lambda m, o: struct.unpack_from("<Q", m, o)[0]
mappings = []
for m in (main, sub):
    for i in range(u32(m, 0x14)):
        addr, size, off = struct.unpack_from("<QQQ", m, u32(m, 0x10) + 32 * i)
        mappings.append((addr, size, off, m))
BASE = mappings[0][0]


def locate(addr):
    for start, size, off, m in mappings:
        if start <= addr < start + size:
            return m, off + addr - start
    raise KeyError(hex(addr))


def cstring(m, off):
    return m[off:m.find(b"\0", off)].decode("latin1")


images = []
for i in range(u32(main, 0x1C4)):
    addr, _, _, path_off, _ = struct.unpack_from("<QQQII", main, u32(main, 0x1C0) + 32 * i)
    m, o = locate(addr)
    p, segments, symtab = o + 32, {}, None
    for _ in range(u32(m, o + 16)):
        cmd, size = struct.unpack_from("<II", m, p)
        if cmd == 0x19:
            segments[m[p + 8:p + 24].rstrip(b"\0").decode()] = struct.unpack_from("<QQQQ", m, p + 24)
        elif cmd == 2:
            symtab = struct.unpack_from("<IIII", m, p + 8)
        p += size
    images.append((addr, cstring(main, path_off), segments, symtab, i))
images.sort()
starts = [i[0] for i in images]

local = u64(local_file, 0x48)
nlist_off, _, str_off, _, ent_off, _ = struct.unpack_from("<IIIIII", local_file, local)
cache = {}


def symbols_of(image):
    addr, path, segments, symtab, index = image
    if index in cache:
        return cache[index]
    result = []
    if symtab and symtab[1]:
        vmaddr, _, fileoff, _ = segments["__LINKEDIT"]
        m, o = locate(vmaddr + symtab[0] - fileoff)
        sm, so = locate(vmaddr + symtab[2] - fileoff)
        for x, kind, _, _, value in struct.iter_unpack("<IBBHQ", m[o:o + symtab[1] * 16]):
            if kind & 0x0E == 0x0E and not kind & 0xE0:
                name = cstring(sm, so + x)
                if name != "<redacted>":
                    result.append((value, name, "public"))
    offset, start, n = struct.unpack_from("<QII", local_file, local + ent_off + 16 * index)
    assert offset == addr - BASE, path
    o = local + nlist_off + start * 16
    for x, kind, _, _, value in struct.iter_unpack("<IBBHQ", local_file[o:o + n * 16]):
        if kind & 0x0E == 0x0E and not kind & 0xE0:
            result.append((value, cstring(local_file, local + str_off + x), "local"))
    result.sort()
    cache[index] = result
    return result


def describe(addr):
    k = bisect.bisect_right(starts, addr) - 1
    if k < 0 or addr >= starts[k] + images[k][2]["__TEXT"][1]:
        return None
    table = symbols_of(images[k])
    n = bisect.bisect_right(table, (addr, "\x7f")) - 1
    if n < 0:
        return None
    return "%s %s+0x%x" % (os.path.basename(images[k][1]), table[n][1], addr - table[n][0])


def pointer(addr):
    m, o = locate(addr)
    raw = u64(m, o)
    return BASE + (raw & 0xFFFFFFFF) if raw >> 63 else raw & 0x7FFFFFFFFFF


def page_of(word, pc):
    page = (word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3
    return (pc & ~0xFFF) + ((page - ((page & 0x100000) << 1)) << 12)


def follow(addr):
    """Name of a branch target, through a stub when it is one."""
    try:
        m, o = locate(addr)
        a, b, c = struct.unpack_from("<III", m, o)
        if a & 0x9F000000 == 0x90000000:
            at = page_of(a, addr)
            if b & 0xFFC00000 == 0x91000000:
                at += b >> 10 & 0xFFF
                if c & 0xFFC00000 == 0xF9400000:
                    return describe(pointer(at + (c >> 10 & 0xFFF) * 8))
                if c & 0xFFFFFC1F == 0xD61F0000:
                    return describe(at)
            if b & 0xFFC00000 == 0xF9400000:
                return describe(pointer(at + (b >> 10 & 0xFFF) * 8))
    except KeyError:
        pass
    return describe(addr)


for name in wanted:
    image = next(i for i in images if i[1].endswith("/" + name))
    addr, path, segments, _, _ = image
    table = symbols_of(image)
    name = name.replace("/", "_")
    with open(os.path.join(output, name + ".syms"), "w") as f:
        f.writelines("%x %s %s\n" % (v, k, n) for v, n, k in table)
    listed, position, outside = [], 0, {}
    with open(os.path.join(output, name + ".seg"), "wb") as f:
        for segment, (vmaddr, vmsize, _, filesize) in segments.items():
            if segment == "__LINKEDIT":
                continue
            m, o = locate(vmaddr)
            f.write(m[o:o + vmsize])
            listed.append([segment, vmaddr, vmsize, position])
            position += vmsize
    text, size = segments["__TEXT"][:2]
    m, o = locate(text)
    for i, w in enumerate(struct.unpack_from("<%dI" % (size // 4), m, o)):
        if w & 0x7C000000 == 0x14000000:
            delta = (w & 0x3FFFFFF) - ((w & 0x2000000) << 1)
            target = text + 4 * i + 4 * delta
            if target not in outside:
                label = follow(target)
                if label and not (text <= target < text + size and label.endswith("+0x0") and label.startswith(name + " ")):
                    outside[target] = label
    with open(os.path.join(output, name + ".ext"), "w") as f:
        f.writelines("%x %s\n" % x for x in sorted(outside.items()))
    with open(os.path.join(output, name + ".json"), "w") as f:
        json.dump({"path": path, "base": BASE, "segments": listed}, f)
    print(path, "symbols", len(table), "bytes", position, "outside", len(outside), flush=True)
