"""fetch.py <ipsw url> <output.dmg>: download only the largest .dmg of an IPSW, in parallel ranges, and check its CRC."""
import concurrent.futures, io, os, struct, sys, urllib.request, zipfile, zlib

url, output = sys.argv[1:]


def get(start, end):
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"Range": "bytes=%d-%d" % (start, end - 1)})
            with urllib.request.urlopen(request, timeout=60) as r:
                data = r.read()
                if r.status == 206 and len(data) == end - start:
                    return data
        except OSError as error:
            print("retry", start, error, flush=True)
    raise OSError("range request failed")


class Remote(io.RawIOBase):
    pos = 0
    with urllib.request.urlopen(urllib.request.Request(url, method="HEAD")) as r:
        size = int(r.headers["Content-Length"])
    def seekable(self): return True
    def readable(self): return True
    def tell(self): return self.pos
    def seek(self, offset, whence=0):
        self.pos = offset + (0, self.pos, self.size)[whence]
        return self.pos
    def readinto(self, buffer):
        data = get(self.pos, min(self.pos + len(buffer), self.size)) if self.pos < self.size else b""
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


with zipfile.ZipFile(io.BufferedReader(Remote(), 1 << 20)) as z:
    info = max((i for i in z.infolist() if i.filename.endswith(".dmg")), key=lambda i: i.file_size)
assert info.compress_type == 0, "compressed entry"
name, extra = struct.unpack_from("<HH", get(info.header_offset, info.header_offset + 30), 26)
begin, step = info.header_offset + 30 + name + extra, 32 << 20
print(info.filename, info.file_size, flush=True)
with open(output, "wb") as f:
    f.truncate(info.file_size)
    def part(offset):
        os.pwrite(f.fileno(), get(begin + offset, begin + min(offset + step, info.file_size)), offset)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(part, range(0, info.file_size, step)))
crc = 0
with open(output, "rb") as f:
    while chunk := f.read(16 << 20):
        crc = zlib.crc32(chunk, crc)
assert crc == info.CRC, "bad CRC"
print("crc ok", flush=True)
