"""Pure Python stdlib ISO/IEC 18004 QR Code (Byte mode, ECC Level L) terminal renderer."""
from __future__ import annotations

# (version, size, total_codewords, ec_per_block, group1_blocks, group1_data, group2_blocks, group2_data, align_centers)
_VERSION_TABLE: tuple[tuple[int, int, int, int, int, int, int, int, tuple[int, ...]], ...] = (
    (1, 21, 26, 7, 1, 19, 0, 0, ()),
    (2, 25, 44, 10, 1, 34, 0, 0, (6, 18)),
    (3, 29, 70, 15, 1, 55, 0, 0, (6, 22)),
    (4, 33, 100, 20, 1, 80, 0, 0, (6, 26)),
    (5, 37, 134, 26, 1, 108, 0, 0, (6, 30)),
    (6, 41, 172, 18, 2, 68, 0, 0, (6, 34)),
    (7, 45, 196, 20, 2, 78, 0, 0, (6, 22, 38)),
    (8, 49, 242, 24, 2, 97, 0, 0, (6, 24, 42)),
    (9, 53, 292, 30, 2, 116, 0, 0, (6, 26, 46)),
    (10, 57, 346, 18, 2, 68, 2, 69, (6, 28, 50)),
    (11, 61, 404, 20, 4, 81, 0, 0, (6, 30, 54)),
    (12, 65, 466, 24, 2, 92, 2, 93, (6, 32, 58)),
)

# Precomputed GF(256) tables with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        factor = rem[i]
        if factor != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], factor)
    return rem[len(data) :]


def _select_version(byte_len: int) -> tuple[int, int, int, int, int, int, int, int, tuple[int, ...]]:
    for spec in _VERSION_TABLE:
        ver, _, _, _, g1b, g1d, g2b, g2d, _ = spec
        data_cap = g1b * g1d + g2b * g2d
        count_bits = 8 if ver <= 9 else 16
        overhead_bytes = (4 + count_bits + 7) // 8
        if byte_len + overhead_bytes <= data_cap:
            return spec
    raise ValueError(f"QR payload too large for supported versions ({byte_len} bytes)")


def _encode_data_codewords(payload: bytes, ver: int, total_data_bytes: int) -> list[int]:
    bits: list[int] = []

    def push_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)  # Byte mode indicator
    push_bits(len(payload), 8 if ver <= 9 else 16)
    for b in payload:
        push_bits(b, 8)
    cap_bits = total_data_bytes * 8
    term_len = min(4, cap_bits - len(bits))
    push_bits(0, term_len)
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = [
        sum(bits[i + k] << (7 - k) for k in range(8))
        for i in range(0, len(bits), 8)
    ]
    pad_cycle = (0xEC, 0x11)
    idx = 0
    while len(codewords) < total_data_bytes:
        codewords.append(pad_cycle[idx % 2])
        idx += 1
    return codewords


def _interleave_blocks(
    data_cw: list[int],
    ec_per_block: int,
    g1b: int,
    g1d: int,
    g2b: int,
    g2d: int,
) -> list[int]:
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for count, size in ((g1b, g1d), (g2b, g2d)):
        for _ in range(count):
            blk = data_cw[pos : pos + size]
            pos += size
            blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_per_block))
    out: list[int] = []
    max_data = max(len(b) for b in blocks)
    for i in range(max_data):
        for blk in blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_per_block):
        for ecb in ec_blocks:
            out.append(ecb[i])
    return out


def _place_finder(grid: list[list[int]], fixed: list[list[bool]], top: int, left: int, size: int) -> None:
    for r in range(-1, 8):
        for c in range(-1, 8):
            rr, cc = top + r, left + c
            if 0 <= rr < size and 0 <= cc < size:
                dark = (
                    (0 <= r <= 6 and c in (0, 6))
                    or (0 <= c <= 6 and r in (0, 6))
                    or (2 <= r <= 4 and 2 <= c <= 4)
                )
                grid[rr][cc] = 1 if dark else 0
                fixed[rr][cc] = True


def _place_alignment(grid: list[list[int]], fixed: list[list[bool]], center_r: int, center_c: int) -> None:
    for r in range(-2, 3):
        for c in range(-2, 3):
            rr, cc = center_r + r, center_c + c
            dark = max(abs(r), abs(c)) != 1
            grid[rr][cc] = 1 if dark else 0
            fixed[rr][cc] = True


def _format_bits_ecc_l(mask_id: int) -> int:
    # ECC L indicator = 01
    data = (0b01 << 3) | (mask_id & 0x07)
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ (0x537 if (rem >> 9) & 1 else 0)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(ver: int) -> int:
    rem = ver
    for _ in range(12):
        rem = (rem << 1) ^ (0x1F25 if (rem >> 11) & 1 else 0)
    return (ver << 12) | rem


def _apply_format_and_version(grid: list[list[int]], fixed: list[list[bool]], ver: int, mask_id: int) -> None:
    size = len(grid)
    fb = _format_bits_ecc_l(mask_id)
    coords_a = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    coords_b = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for i in range(15):
        bit = (fb >> i) & 1
        r1, c1 = coords_a[i]
        r2, c2 = coords_b[i]
        grid[r1][c1] = bit
        fixed[r1][c1] = True
        grid[r2][c2] = bit
        fixed[r2][c2] = True
    if ver >= 7:
        vb = _version_bits(ver)
        for i in range(18):
            bit = (vb >> i) & 1
            a, b = size - 11 + (i % 3), i // 3
            grid[a][b] = bit
            fixed[a][b] = True
            grid[b][a] = bit
            fixed[b][a] = True


def _mask_cond(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    for r in range(size):
        run = 1
        for c in range(1, size):
            if grid[r][c] == grid[r][c - 1]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    for c in range(size):
        run = 1
        for r in range(1, size):
            if grid[r][c] == grid[r - 1][c]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    return score


def build_qr_matrix(data: str) -> list[list[int]]:
    """Encode UTF-8 string into an ISO/IEC 18004 QR Code matrix (0=light, 1=dark)."""
    payload = data.encode("utf-8")
    ver, size, _, ec_per_block, g1b, g1d, g2b, g2d, align = _select_version(len(payload))
    total_data = g1b * g1d + g2b * g2d
    data_cw = _encode_data_codewords(payload, ver, total_data)
    codewords = _interleave_blocks(data_cw, ec_per_block, g1b, g1d, g2b, g2d)

    grid = [[0] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]
    _place_finder(grid, fixed, 0, 0, size)
    _place_finder(grid, fixed, 0, size - 7, size)
    _place_finder(grid, fixed, size - 7, 0, size)

    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        grid[6][i] = bit
        fixed[6][i] = True
        grid[i][6] = bit
        fixed[i][6] = True

    for r in align:
        for c in align:
            if not fixed[r][c]:
                _place_alignment(grid, fixed, r, c)

    # Dark module & reserve format/version areas
    grid[size - 8][8] = 1
    fixed[size - 8][8] = True
    _apply_format_and_version(grid, fixed, ver, 0)

    # Place data bits in upward/downward 2-column zig-zag
    bit_stream = [(cw >> s) & 1 for cw in codewords for s in range(7, -1, -1)]
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not fixed[r][c]:
                    grid[r][c] = bit_stream[bit_idx] if bit_idx < len(bit_stream) else 0
                    bit_idx += 1
        upward = not upward
        col -= 2

    best_grid: list[list[int]] | None = None
    best_score = 1 << 30
    for mask_id in range(8):
        cand = [row[:] for row in grid]
        for r in range(size):
            for c in range(size):
                if not fixed[r][c] and _mask_cond(mask_id, r, c):
                    cand[r][c] ^= 1
        _apply_format_and_version(cand, fixed, ver, mask_id)
        sc = _penalty(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand
    assert best_grid is not None
    return best_grid


def render_ascii_qr(data: str) -> str:
    """Render a compact, scannable QR code using Unicode half-blocks with uniform line width."""
    matrix = build_qr_matrix(data)
    quiet = 2
    size = len(matrix)
    padded_size = size + 2 * quiet
    padded = [[0] * padded_size for _ in range(padded_size)]
    for r in range(size):
        for c in range(size):
            padded[r + quiet][c + quiet] = matrix[r][c]

    lines: list[str] = []
    for r in range(0, padded_size, 2):
        top = padded[r]
        bot = padded[r + 1] if r + 1 < padded_size else [0] * padded_size
        chars: list[str] = []
        for t, b in zip(top, bot):
            if t and b:
                chars.append("█")
            elif t and not b:
                chars.append("▀")
            elif not t and b:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append("".join(chars))
    return "\n".join(lines)
