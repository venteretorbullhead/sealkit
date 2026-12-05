"""Verify a sealkit token from Python.

    python verify.py <token> <public_key_hex>

Uses ctypes against sealkit.dll, so nothing has to be installed.
"""

import ctypes
import sys
import time
from ctypes import c_char_p, c_int32, c_int64, c_uint32


def load(path: str = "sealkit.dll") -> ctypes.CDLL:
    lib = ctypes.CDLL(path)
    lib.sealkit_machine_id.argtypes = [ctypes.c_char_p, c_uint32]
    lib.sealkit_machine_id.restype = c_int32
    lib.sealkit_verify.argtypes = [
        c_char_p, c_char_p, c_char_p, c_int64, c_int64, ctypes.c_char_p, c_uint32
    ]
    lib.sealkit_verify.restype = c_int32
    lib.sealkit_strerror.argtypes = [c_int32]
    lib.sealkit_strerror.restype = c_char_p
    return lib


def machine_id(lib: ctypes.CDLL) -> str:
    buffer = ctypes.create_string_buffer(64)
    code = lib.sealkit_machine_id(buffer, len(buffer))
    if code != 0:
        raise SystemExit(f"machine id unavailable: {lib.sealkit_strerror(code).decode()}")
    return buffer.value.decode()


def verify(lib: ctypes.CDLL, token: str, public_hex: str, machine: str, skew: int = 3600):
    tier = ctypes.create_string_buffer(32)
    code = lib.sealkit_verify(
        token.encode(), public_hex.encode(), machine.encode(),
        int(time.time()), skew, tier, len(tier),
    )
    if code != 0:
        raise SystemExit(f"invalid: {lib.sealkit_strerror(code).decode()}")
    return tier.value.decode()


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)

    lib = load()
    machine = machine_id(lib)
    print(f"machine {machine}")
    print(f"licensed at tier {verify(lib, sys.argv[1], sys.argv[2], machine)}")


if __name__ == "__main__":
    main()
