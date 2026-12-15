"""Verification-only FIPS 204 ML-DSA-44 primitive for public inputs."""

from hmac import compare_digest

try:
    from hashlib import shake_128, shake_256
except ImportError:
    raise ImportError("ML-DSA-44 requires Python 3.6 or newer with hashlib SHAKE support.") from None


PUBLIC_KEY_BYTES = 1312
_SIGNATURE_BYTES = 2420
_DEGREE = 256
_Q = 8380417
_ROWS = 4
_COLUMNS = 4
_D = 13
_TAU = 39
_BETA = 78
_GAMMA1 = 1 << 17
_GAMMA2 = (_Q - 1) // 88
_OMEGA = 80
_COMMITMENT_BYTES = 32
_T1_POLY_BYTES = 320
_Z_POLY_BYTES = 576
_W1_POLY_BYTES = 192

# FIPS 204 Section 7.5 uses powers of 1753 in eight-bit reversed order.
_ZETAS = tuple(pow(1753, int(format(i, "08b")[::-1], 2), _Q) for i in range(_DEGREE))
_INVERSE_DEGREE = pow(_DEGREE, _Q - 2, _Q)


def verify(public_key, message, signature, context=b""):
    """Verify a pure ML-DSA-44 signature using the raw public key."""
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != _SIGNATURE_BYTES or len(context) > 255:
        return False

    challenge_seed = signature[:_COMMITMENT_BYTES]
    z_end = _COMMITMENT_BYTES + _COLUMNS * _Z_POLY_BYTES
    hints = _decode_hints(signature[z_end:])
    if hints is None:
        return False

    z_ntt = []
    for offset in range(_COMMITMENT_BYTES, z_end, _Z_POLY_BYTES):
        z = [_GAMMA1 - value for value in _unpack(signature[offset:offset + _Z_POLY_BYTES], 18)]
        if any(abs(value) >= _GAMMA1 - _BETA for value in z):
            return False
        z_ntt.append(_ntt(z))

    rho = public_key[:32]
    challenge_ntt = _ntt(_sample_challenge(challenge_seed))
    encoded_w1 = bytearray()

    # Algorithm 8 reconstructs w' = A*z - c*t1*2**d, one row at a time.
    for row, hint_positions in enumerate(hints):
        offset = 32 + row * _T1_POLY_BYTES
        t1 = _unpack(public_key[offset:offset + _T1_POLY_BYTES], 10)
        t1_ntt = _ntt([value << _D for value in t1])
        w_ntt = [-c * t for c, t in zip(challenge_ntt, t1_ntt)]

        for column, z in enumerate(z_ntt):
            matrix_entry = _sample_matrix_entry(rho + bytes((column, row)))
            w_ntt = [w + a * coefficient for w, a, coefficient in zip(w_ntt, matrix_entry, z)]

        w = _inverse_ntt([value % _Q for value in w_ntt])
        packed = 0
        for position, value in enumerate(w):
            high = _use_hint(value, position in hint_positions)
            packed |= high << (6 * position)
        encoded_w1.extend(packed.to_bytes(_W1_POLY_BYTES, "little"))

    # Algorithm 3 prepends the pure-ML-DSA domain byte and the context length.
    message_hash = shake_256(shake_256(public_key).digest(64))
    message_hash.update(bytes((0, len(context))))
    message_hash.update(context)
    message_hash.update(message)
    commitment = shake_256(message_hash.digest(64))
    commitment.update(encoded_w1)
    return compare_digest(challenge_seed, commitment.digest(_COMMITMENT_BYTES))


def _unpack(encoded, width):
    """Unpack the fixed-width little-endian coefficients of one polynomial."""
    bits = int.from_bytes(encoded, "little")
    mask = (1 << width) - 1
    return [(bits >> offset) & mask for offset in range(0, _DEGREE * width, width)]


def _decode_hints(encoded):
    """Decode Algorithm 21's ordered hint positions and reject noncanonical forms."""
    positions = encoded[:_OMEGA]
    result = []
    start = 0
    for end in encoded[_OMEGA:]:
        if not start <= end <= _OMEGA:
            return None
        row = positions[start:end]
        if any(left >= right for left, right in zip(row, row[1:])):
            return None
        result.append(set(row))
        start = end

    if any(positions[start:]):
        return None
    return result


def _sample_matrix_entry(seed):
    """Sample an NTT-domain matrix entry using Algorithm 30."""
    stream = shake_128(seed).digest(894)  # Appendix C's output bound.
    coefficients = []
    for i in range(0, len(stream), 3):
        value = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 127) << 16)
        if value < _Q:
            coefficients.append(value)
            if len(coefficients) == _DEGREE:
                return coefficients
    raise ValueError("ML-DSA sampling limit exceeded.")


def _sample_challenge(seed):
    """Sample a polynomial of weight tau using Algorithm 29."""
    stream = shake_256(seed).digest(221)  # Appendix C's output bound.
    signs = int.from_bytes(stream[:8], "little")
    candidates = iter(stream[8:])
    coefficients = [0] * _DEGREE
    for position in range(_DEGREE - _TAU, _DEGREE):
        for selected in candidates:
            if selected <= position:
                break
        else:
            raise ValueError("ML-DSA sampling limit exceeded.")
        coefficients[position] = coefficients[selected]
        coefficients[selected] = 1 - 2 * (signs & 1)
        signs >>= 1
    return coefficients


def _ntt(coefficients):
    """Apply the in-place number-theoretic transform in Algorithm 41."""
    zeta_index = 0
    width = _DEGREE // 2
    while width:
        for start in range(0, _DEGREE, 2 * width):
            zeta_index += 1
            zeta = _ZETAS[zeta_index]
            for i in range(start, start + width):
                left = coefficients[i]
                right = zeta * coefficients[i + width]
                coefficients[i] = (left + right) % _Q
                coefficients[i + width] = (left - right) % _Q
        width //= 2
    return coefficients


def _inverse_ntt(coefficients):
    """Apply the inverse number-theoretic transform in Algorithm 42."""
    zeta_index = _DEGREE
    width = 1
    while width < _DEGREE:
        for start in range(0, _DEGREE, 2 * width):
            zeta_index -= 1
            zeta = -_ZETAS[zeta_index]
            for i in range(start, start + width):
                left = coefficients[i]
                right = coefficients[i + width]
                coefficients[i] = (left + right) % _Q
                coefficients[i + width] = (zeta * (left - right)) % _Q
        width *= 2
    return [value * _INVERSE_DEGREE % _Q for value in coefficients]


def _use_hint(value, hint):
    """Recover the high bits using Algorithms 36 and 40."""
    step = 2 * _GAMMA2
    low = (value + _GAMMA2 - 1) % step - _GAMMA2 + 1
    if value - low == _Q - 1:
        high = 0
        low -= 1
    else:
        high = (value - low) // step

    if hint:
        high = (high + (1 if low > 0 else -1)) % 44
    return high
