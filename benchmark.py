"""Measure WOTS+ keygen / sign / verify times on this machine.

Run: python3 benchmark.py
Prints one line of JSON. Numbers are wall-clock averages.
"""

import hashlib
import json
import time

from shield import wots


def _time(fn, reps):
    start = time.perf_counter()
    for _ in range(reps):
        fn()
    return (time.perf_counter() - start) / reps


def main():
    sk = hashlib.sha256(b"benchmark sk seed").digest()
    ps = hashlib.sha256(b"benchmark pub seed").digest()
    kp = wots.keygen(sk, ps)
    msg = b"benchmark message"
    sig = wots.sign(msg, kp)
    results = {
        "keygen_s": _time(lambda: wots.keygen(sk, ps), 20),
        "sign_s": _time(lambda: wots.sign(msg, kp), 20),
        "verify_s": _time(
            lambda: wots.verify(msg, sig, kp.public_key, ps), 20),
        "reps": 20,
        "key_bytes": len(kp.public_key),
        "sig_bytes": len(sig),
    }
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
