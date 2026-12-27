# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Make the test vectors that come from Python: the Linux client's own code, or its standard library.

    PYTHONPATH=../../linux/src python3 tools/vectors.py            check the files
    PYTHONPATH=../../linux/src python3 tools/vectors.py --write    rewrite them

Needs the cryptography package, for example from `uv run --with cryptography`.
"""

from __future__ import annotations

import json
import pathlib
import random
import struct
import sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "gadget-core/src/test/resources/vectors"


def json_vectors() -> dict:
    rng = random.Random(1)
    values: list = [
        None, True, False, 0, -1, 2**63 - 1, -(2**63), 2**63, -(2**63) - 1, 10**40,
        0.0, -0.0, 1.0, 0.1, 1 / 3, 1e15, 1e16, 1e17, 123456789012345680.0, 0.0001, 0.00001, 1.5e-7,
        2e-3, 2e23, 1e22, 1e23, 5e-324, 2.2250738585072014e-308, 1.7976931348623157e308,
        9007199254740993.0, 100.0, 120.5,
        "", "plain", "\"\\/", "\b\f\n\r\t", "\x00\x1f\x7f\x80", "\u00e9\u2028\u20ac", "\U0001f600",
        [], {}, [[]], [{}], {"": ""}, {"b": 1, "a": [1, 2.5, "x", None]}, {"\u00e9\n": {"k": [True, False]}},
    ]
    while len(values) < 240:
        value = struct.unpack("<d", rng.randbytes(8))[0]
        if value == value and abs(value) != float("inf"):
            values.append(value)
    values += [2.0**power for power in range(-1074, 1024)]
    values += [round(rng.uniform(-1e6, 1e6), rng.randrange(6)) for _ in range(40)]
    return {"cases": [
        {
            "compact": json.dumps(value, separators=(",", ":")),
            "spaced": json.dumps(value, indent=1, ensure_ascii=False),
        }
        for value in values
    ]}


def framing_vectors() -> dict:
    from musegadget import ble_framing

    cases = []
    for mtu, sizes in {3: [20], 23: [0, 1, 17, 18, 300, 255 * 17], 185: [157, 158, 1000], 247: [8192]}.items():
        for size in sizes:
            data = random.Random(size).randbytes(size)
            packets = ble_framing.encode_chunks(data, mtu)
            cases.append({"mtu": mtu, "data": data.hex(), "packets": [p.hex() for p in packets]})
    return {"cases": cases}


def pairing_vectors() -> dict:
    """One confirmed session: the device's messages, and records of both directions with counters past one byte."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from musegadget import pairing

    published = pathlib.Path(__file__).resolve().parents[3] / "linux/tests/vectors/link_pairing_v5.json"
    app = next(v for v in json.loads(published.read_text())["vectors"] if v["name"] == "community_app_v5")

    def compact(value: dict) -> str:
        return json.dumps(value, separators=(",", ":"))

    session = pairing.PairingSession(
        node_id=app["node_id"], device_id=app["device_id"], mac=app["mac"],
        firmware_version=app["firmware_version"], sdk_token="tok", clock=lambda: 0.0,
        generate_key=lambda: ec.derive_private_key(int(app["device_private_scalar_hex"], 16), ec.SECP256R1()),
        random_bytes=lambda size: pairing.b64url_decode(app["device_nonce"]),
    )
    ready = session.handle_hello({
        "version": 5, "pairing_auth": "none", "pairing_policy": "confirm_app",
        "mobile_pub": app["mobile_pub"], "mobile_nonce": app["mobile_nonce"],
    })
    finished = session.decrypt({
        "session_id": app["session_id"], "counter": "0",
        "ciphertext": app["client_finished_ciphertext"], "tag": app["client_finished_tag"],
    })
    if not session.handle_client_finished(json.loads(finished)):
        raise RuntimeError("the reference did not confirm the session")

    from_device = [session.encrypt_status("pairing_confirmed")]
    from_device += [session.encrypt_json(compact({"n": n})) for n in range(1, 257)]
    to_device = []
    for n in range(1, 257):
        sealed = pairing.AESGCM(bytes.fromhex(app["mobile_tx_key_hex"])).encrypt(
            pairing.record_nonce(0, n), compact({"n": n}).encode(), pairing.record_aad(app["session_id"], 0, n),
        )
        record = {
            "action": "pairing_encrypted", "session_id": app["session_id"], "counter": str(n),
            "ciphertext": pairing.b64url_encode(sealed[:-16]), "tag": pairing.b64url_encode(sealed[-16:]),
        }
        session.decrypt(record)
        to_device.append(record)
    return {
        "device_info": compact(session.device_info()),
        "pairing_ready": compact(ready),
        "from_device": {str(n): compact(from_device[n]) for n in (0, 1, 255, 256)},
        "to_device": {str(n): compact(to_device[n - 1]) for n in (1, 255, 256)},
    }


def setup_vectors() -> dict:
    import setup_vectors

    return setup_vectors.conversations()


VECTORS = {
    "json.json": json_vectors,
    "framing.json": framing_vectors,
    "pairing.json": pairing_vectors,
    "setup.json": setup_vectors,
}


def main() -> int:
    if sys.argv[1:] not in ([], ["--write"]):
        sys.exit(__doc__)
    stale = []
    for name, make in VECTORS.items():
        text = json.dumps(make(), indent=1) + "\n"
        path = OUT / name
        if sys.argv[1:]:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            stale.append(name)
    if stale:
        print("differ from the reference: " + ", ".join(stale), file=sys.stderr)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
