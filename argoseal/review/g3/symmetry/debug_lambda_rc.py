import hashlib
rc = hashlib.shake_256(b"ARGSEAL3/tensor64-v2/perm-const/v1\x00").digest(128)
r0 = rc[:64]; r1 = rc[64:]
def lam(x):
    y = bytearray(64)
    for src in range(16):
        r, c = divmod(src, 4); dst = 4*r + (c+2) % 4
        for b in range(4):
            y[4*dst+b] = x[4*src+b]
    return bytes(y)
d = bytes(a ^ b for a, b in zip(lam(r0), r0))
e = bytes(a ^ b for a, b in zip(lam(r1), r1))
print(d.hex()); print(e.hex())
print('rc0', r0.hex()[:32], 'rc1', r1.hex()[:32])
