"""Bry layer — reference implementation.

Two representations:

  Bry-Core     : binary (y, m) token stream consumed by the NFET cipher
                  layer. Stateful, causal, reversible. Each input byte
                  produces one (y, m) token where y is a transformed
                  byte and m is a 4-bit variant nibble stored in a full
                  byte.

  Bry-Surface  : human-readable symbolic token language. Each input
                  character maps to a token from a fixed public alphabet;
                  bytes outside the alphabet fall back to ~HH escapes.
                  Parsed with longest-match lexical rules.

Both representations operate on UTF-8 byte streams. Bry-Core is the
layer the cipher actually consumes. Bry-Surface is optional human
notation and is NOT part of the cryptographic path.

Properties (enforced by tests in test_bry.py):

  - deterministic: same input always produces same output
  - public      : no secret key, no nonce, no hidden state
  - reversible  : decode(encode(x)) == x for every valid x
  - unkeyed     : no dependence on master key, nonce, counter, or time
  - causal      : state at position i depends only on positions < i

NO LOGGING. Bry is unkeyed so logging is not a secrecy risk, but
logging user data is still a bad habit.
"""

from __future__ import annotations


# ---------------------------------------------------------------------
# Class function
# ---------------------------------------------------------------------

_VOWELS = set(b"AEIOUaeiou")
_PUNCT = set(b".,!?;:'\"-_/\\()[]{}<>@#$%^&*+=|~`")
_WHITESPACE = {0x09, 0x0A, 0x0D, 0x20}


def klass(b: int) -> int:
    """Public class function c: {0..255} -> {0..5}.

    Class values per spec:
        0 = other / not in any of the listed categories
        1 = vowel letters (A E I O U a e i o u)
        2 = non-vowel alphabetic letters
        3 = digits
        4 = whitespace (space, tab, LF, CR)
        5 = punctuation (from the fixed public set)
    """
    if b in _VOWELS:
        return 1
    if (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A):
        return 2
    if 0x30 <= b <= 0x39:
        return 3
    if b in _WHITESPACE:
        return 4
    if b in _PUNCT:
        return 5
    return 0


# ---------------------------------------------------------------------
# Bry-Core encode / decode
# ---------------------------------------------------------------------


def bry_core_encode(msg_bytes: bytes) -> list[tuple[int, int]]:
    """Encode a UTF-8 byte stream into a list of (y, m) Bry-Core tokens.

    State (q, r, p) starts at (0, 0, 0) and evolves causally. Each byte
    produces exactly one token pair.
    """
    q = 0
    r = 0
    p = 0
    tokens: list[tuple[int, int]] = []
    for i, b in enumerate(msg_bytes):
        u = (3 * q + 5 * r + 11 * p + i) % 256
        y = (b + u) % 256
        c = klass(b)
        m = (c + q + 2 * r + i) % 16
        tokens.append((y, m))
        q_new = (q + b + 13 * c + 17 * m + i) % 256
        r_new = (5 * r + b + 3 * q_new + 9 * c + 1) % 256
        q = q_new
        r = r_new
        p = c
    return tokens


def bry_core_decode(tokens: list[tuple[int, int]]) -> bytes:
    """Decode a (y, m) Bry-Core token stream back to UTF-8 bytes.

    Verifies the variant nibble at every position. Any mismatch raises
    ValueError (fail-closed). State sync with the encoder is enforced
    by deriving q, r, p identically on both sides.
    """
    q = 0
    r = 0
    p = 0
    out = bytearray()
    for i, (y, m) in enumerate(tokens):
        if not (0 <= y <= 255):
            raise ValueError(f"Bry-Core token {i}: y out of range (0..255): {y}")
        if not (0 <= m <= 15):
            raise ValueError(f"Bry-Core token {i}: m out of range (0..15): {m}")
        u = (3 * q + 5 * r + 11 * p + i) % 256
        b = (y - u) % 256
        c = klass(b)
        m_expected = (c + q + 2 * r + i) % 16
        if m != m_expected:
            raise ValueError(
                f"Bry-Core nibble mismatch at position {i}: "
                f"got m={m}, expected {m_expected}"
            )
        out.append(b)
        q_new = (q + b + 13 * c + 17 * m + i) % 256
        r_new = (5 * r + b + 3 * q_new + 9 * c + 1) % 256
        q = q_new
        r = r_new
        p = c
    return bytes(out)


# ---------------------------------------------------------------------
# Bry-Core serialization
# ---------------------------------------------------------------------


def bry_core_serialize(tokens: list[tuple[int, int]]) -> bytes:
    """Serialize a (y, m) token list to a 2-byte-per-token stream.

    Each token emits exactly 2 bytes: y then m (big-endian order within
    the token is irrelevant because both bytes are already 0..255). The
    total length is 2 * len(tokens). The variant nibble occupies a full
    byte (per spec section 3.4) for simple serialization.
    """
    out = bytearray(2 * len(tokens))
    for i, (y, m) in enumerate(tokens):
        out[2 * i] = y
        out[2 * i + 1] = m
    return bytes(out)


def bry_core_deserialize(stream: bytes) -> list[tuple[int, int]]:
    """Parse a 2-byte-per-token stream back to a (y, m) token list.

    Raises ValueError if the stream length is odd.
    """
    if len(stream) % 2 != 0:
        raise ValueError(
            f"Bry-Core serialized stream must have even length, got {len(stream)}"
        )
    return [(stream[i], stream[i + 1]) for i in range(0, len(stream), 2)]


# ---------------------------------------------------------------------
# Bry-Core bucketed padding
# ---------------------------------------------------------------------

_BUCKET_SIZE = 64


def bry_core_pad(stream: bytes) -> bytes:
    """Apply 64-byte bucketed padding: append 0x80 then zeros.

    Total padded length P = 64 * ceil((L + 1) / 64). Always adds at
    least one byte (the 0x80 marker).
    """
    length = len(stream)
    # ceil((L + 1) / 64) * 64
    padded_len = _BUCKET_SIZE * ((length + 1 + _BUCKET_SIZE - 1) // _BUCKET_SIZE)
    pad_count = padded_len - length - 1
    return bytes(stream) + b"\x80" + b"\x00" * pad_count


def bry_core_unpad(padded: bytes) -> bytes:
    """Remove 0x80 + trailing zeros padding.

    Strip trailing 0x00 bytes until the last byte is non-zero. That
    byte must be 0x80; if not, the padding is malformed and we reject.
    """
    if len(padded) == 0:
        raise ValueError("Cannot unpad empty stream")
    end = len(padded)
    while end > 0 and padded[end - 1] == 0x00:
        end -= 1
    if end == 0:
        raise ValueError("Malformed padding: stream is all zeros")
    if padded[end - 1] != 0x80:
        raise ValueError(
            f"Malformed padding: last non-zero byte is 0x{padded[end-1]:02x}, expected 0x80"
        )
    return bytes(padded[: end - 1])


# ---------------------------------------------------------------------
# Bry-Surface alphabet tables
# ---------------------------------------------------------------------

UPPER_TOK = {
    "A": "1",   "B": "2",   "C": "3",   "D": "4",   "E": "5",
    "F": "6",   "G": "7",   "H": "8",   "I": "9",   "J": "+",
    "K": "+1",  "L": "+2",  "M": "+3",  "N": "+4",  "O": "+5",
    "P": "+6",  "Q": "+7",  "R": "+8",  "S": "+9",  "T": "++",
    "U": "++1", "V": "++2", "W": "++3", "X": "++4", "Y": "++5", "Z": "++6",
}

PUNCT_TOK = {
    ".":  "--p",  ",":  "--c",  "?":  "--q",  "!":  "--e",  "'":  "--a",
    '"':  "--dq", ";":  "--s",  ":":  "--d",  "-":  "--h",  "_":  "--u",
    "/":  "--f",  "\\": "--b",  "(":  "--lp", ")":  "--rp", "[":  "--lb",
    "]":  "--rb", "{":  "--lc", "}":  "--rc", "<":  "--la", ">":  "--ra",
    "@":  "--at", "#":  "--hs", "$":  "--dl", "%":  "--pc", "^":  "--cr",
    "&":  "--am", "*":  "--as", "+":  "--pl", "=":  "--eq", "|":  "--or",
    "~":  "--ti",
}

WS_TOK = {" ": "-", "\t": "--t", "\n": "--n", "\r": "--r"}

_TOK_UPPER = {v: k for k, v in UPPER_TOK.items()}
_TOK_PUNCT = {v: k for k, v in PUNCT_TOK.items()}
_TOK_WS = {v: k for k, v in WS_TOK.items()}


def _collect_surface_tokens() -> list[str]:
    toks: set[str] = set()
    toks.update(UPPER_TOK.values())
    toks.update("^" + v for v in UPPER_TOK.values())
    toks.update(WS_TOK.values())
    toks.update(PUNCT_TOK.values())
    toks.update("#" + d for d in "0123456789")
    return list(toks)


# Sort descending by length for longest-match parsing.
_SURFACE_TOKENS_DESC = sorted(_collect_surface_tokens(), key=len, reverse=True)


def bry_surface_encode(text: str) -> str:
    """Encode a Unicode string into Bry-Surface token notation.

    Bytes outside the directly-tokenized character set are encoded as
    ~HH raw-byte escapes (uppercase hex). Multi-byte UTF-8 characters
    produce one escape per byte of the UTF-8 encoding.
    """
    out: list[str] = []
    for ch in text:
        if ch in WS_TOK:
            out.append(WS_TOK[ch])
        elif "A" <= ch <= "Z":
            out.append(UPPER_TOK[ch])
        elif "a" <= ch <= "z":
            out.append("^" + UPPER_TOK[ch.upper()])
        elif "0" <= ch <= "9":
            out.append("#" + ch)
        elif ch in PUNCT_TOK:
            out.append(PUNCT_TOK[ch])
        else:
            # Fall back to one ~HH escape per UTF-8 byte
            for b in ch.encode("utf-8"):
                out.append(f"~{b:02X}")
    return "".join(out)


def bry_surface_decode(stream: str) -> str:
    """Decode Bry-Surface token notation back to the original Unicode text.

    Uses longest-match lexical parsing over the fixed token table. Raw
    byte escapes ~HH are recognized and produce one UTF-8 byte each.
    Raises ValueError on malformed input, unknown tokens, or invalid
    UTF-8 after reassembly.
    """
    out = bytearray()
    i = 0
    n = len(stream)
    while i < n:
        ch = stream[i]
        # Raw byte escape
        if ch == "~":
            if i + 3 > n:
                raise ValueError(
                    f"Bry-Surface escape at pos {i}: truncated ~HH"
                )
            hh = stream[i + 1 : i + 3]
            try:
                b = int(hh, 16)
            except ValueError:
                raise ValueError(
                    f"Bry-Surface escape at pos {i}: not hex: ~{hh!r}"
                )
            out.append(b)
            i += 3
            continue
        # Longest-match over the fixed token table
        matched: str | None = None
        for tok in _SURFACE_TOKENS_DESC:
            if stream.startswith(tok, i):
                matched = tok
                break
        if matched is None:
            raise ValueError(
                f"Bry-Surface: no token matches at pos {i}: {stream[i:i+8]!r}"
            )
        if matched in _TOK_UPPER:
            out.extend(_TOK_UPPER[matched].encode("utf-8"))
        elif matched in _TOK_PUNCT:
            out.extend(_TOK_PUNCT[matched].encode("utf-8"))
        elif matched in _TOK_WS:
            out.extend(_TOK_WS[matched].encode("utf-8"))
        elif matched.startswith("^") and matched[1:] in _TOK_UPPER:
            out.extend(_TOK_UPPER[matched[1:]].lower().encode("utf-8"))
        elif matched.startswith("#") and len(matched) == 2 and matched[1].isdigit():
            out.append(ord(matched[1]))
        else:
            raise ValueError(f"Bry-Surface: unknown matched token {matched!r}")
        i += len(matched)
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Bry-Surface: decoded bytes not valid UTF-8: {exc}")
