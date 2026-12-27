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

"""The phone's side of setup, made from the Linux client's own pairing functions.

vectors.py uses it for the conversations it records. Run alone, it pairs with a gadget over a pipe:

    PYTHONPATH=../../linux/src python3 tools/phone.py MTU [CHANGED_FIELD]

It prints `write HEX` for each packet to the gadget, and reads `notify HEX` and `disconnect MS` from it. Its last line is
`result JSON`: the statuses it was sent, what it read, and whether the gadget disconnected. CHANGED_FIELD names a
transcript field to get wrong.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from musegadget import pairing
from musegadget.ble_framing import ChunkAssembler, encode_chunks
from musegadget.pairing import b64url_decode, b64url_encode

PROVISION = {
    "action": "provision_v2", "ssid": "HomeNet", "password": "wifi-secret",
    "access_token": "device-access", "refresh_token": "device-refresh", "token_type": "device",
    "username": "someone", "api_url": "https://hatch-api.meta.ai", "api_url_v2": "https://api.muse.ai",
    "noise_host": "hatch.metaaivm.com", "preferred_vm_id": "vm-1",
}


def compact(message: dict) -> str:
    return json.dumps(message, separators=(",", ":"))


class Phone:
    def __init__(self, key: ec.EllipticCurvePrivateKey, nonce: bytes) -> None:
        self._key = key
        self._nonce = nonce
        self._pub = b64url_encode(key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        self._sent = 0
        self._received = 0

    def hello(self, **changes: object) -> dict:
        return {
            "action": "pairing_client_hello", "version": pairing.PAIRING_VERSION,
            "pairing_auth": pairing.AUTH_COMMUNITY, "pairing_policy": pairing.POLICY_APP,
            "mobile_pub": self._pub, "mobile_nonce": b64url_encode(self._nonce), **changes,
        }

    def ready(self, info: dict, ready: dict, changed_field: str = "") -> None:
        """Derive the session's keys from the device_info and pairing_ready messages."""
        fields = {
            "device_id": info["device_id"], "node_id": info["node_id"], "mac": info["mac"],
            "firmware_version": info["version"], "mobile_pub": self._pub, "device_pub": ready["device_pub"],
            "mobile_nonce": b64url_encode(self._nonce), "device_nonce": ready["device_nonce"],
        }
        if changed_field:
            fields[changed_field] += "x"
        transcript = pairing.build_transcript(
            community=True, auth_epoch=0, policy=pairing.POLICY_APP, **fields)
        digest = hashlib.sha256(transcript.encode()).digest()
        if not changed_field and b64url_encode(digest) != ready["transcript_hash"]:
            raise ValueError("the gadget's transcript differs")
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64url_decode(ready["device_pub"]))
        tx, rx, _ = pairing.derive_session_keys(
            self._key.exchange(ec.ECDH(), peer), self._nonce, b64url_decode(ready["device_nonce"]), digest)
        self._tx, self._rx = AESGCM(tx), AESGCM(rx)
        self._session_id = ready["session_id"]
        self._sent = self._received = 0

    def seal(self, text: str) -> dict:
        counter = self._sent
        self._sent += 1
        sealed = self._tx.encrypt(
            pairing.record_nonce(0, counter), text.encode(), pairing.record_aad(self._session_id, 0, counter))
        return {
            "action": "pairing_encrypted", "session_id": self._session_id, "counter": str(counter),
            "ciphertext": b64url_encode(sealed[:-16]), "tag": b64url_encode(sealed[-16:]),
        }

    def open(self, envelope: dict) -> dict:
        counter = self._received
        self._received += 1
        if envelope["session_id"] != self._session_id or envelope["counter"] != str(counter):
            raise ValueError("a record out of order")
        return json.loads(self._rx.decrypt(
            pairing.record_nonce(1, counter),
            b64url_decode(envelope["ciphertext"], 16384) + b64url_decode(envelope["tag"]),
            pairing.record_aad(self._session_id, 1, counter)))


class Disconnected(Exception):
    pass


def main() -> None:
    mtu = int(sys.argv[1])
    changed_field = sys.argv[2] if len(sys.argv) > 2 else ""
    phone = Phone(ec.generate_private_key(ec.SECP256R1()), os.urandom(16))
    assembler = ChunkAssembler()
    result: dict = {"statuses": [], "disconnected": False}

    def send(message: dict) -> None:
        for packet in encode_chunks(compact(message).encode(), mtu):
            print("write", packet.hex(), flush=True)

    def receive() -> dict:
        for line in sys.stdin:
            verb, value = line.split()
            if verb == "disconnect":
                raise Disconnected
            message = assembler.feed(bytes.fromhex(value))
            if message is not None:
                return json.loads(message)
        raise EOFError("the gadget went away")

    def command(message: dict) -> dict:
        send(phone.seal(compact(message)))
        return phone.open(receive())

    try:
        send({"action": "get_device_info"})
        info = receive()
        send(phone.hello())
        phone.ready(info, receive(), changed_field)
        confirmed = command({"action": "pairing_client_finished"})
        result["sdk_token"] = confirmed.get("sdk_token")
        result["networks"] = command({"action": "wifi_scan"})["networks"]
        answer = command(PROVISION)
        result["statuses"] = [confirmed["status"], answer["status"]]
        while answer["status"] != "auth_ok":
            answer = phone.open(receive())
            result["statuses"].append(answer["status"])
    except Disconnected:
        result["disconnected"] = True
    print("result", compact(result), flush=True)


if __name__ == "__main__":
    main()
