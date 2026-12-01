import sys, struct, os, zlib
data = open(sys.argv[1],'rb').read()
out = sys.argv[2]
sig = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
i = data.find(sig)
hdr = struct.unpack_from('<q', data, i-8)[0]
p = hdr
major, minor, nfiles = struct.unpack_from('<IIi', data, p); p += 12
def rstr(p):
    n=0; shift=0
    while True:
        b=data[p]; p+=1; n|=(b&0x7f)<<shift; shift+=7
        if not b&0x80: break
    return data[p:p+n].decode(), p+n
bid, p = rstr(p)
print('ver', major, minor, nfiles, bid)
if major >= 2: p += 8+8+8+8+8  # deps/runtimeconfig offsets+sizes + flags
for _ in range(nfiles):
    off, size = struct.unpack_from('<qq', data, p); p += 16
    csize = 0
    if major >= 6: csize = struct.unpack_from('<q', data, p)[0]; p += 8
    typ = data[p]; p += 1
    name, p = rstr(p)
    blob = data[off:off+(csize or size)]
    if csize: blob = zlib.decompress(blob, -15)
    path = os.path.join(out, name); os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path,'wb').write(blob)
    print(typ, size, csize, name)
