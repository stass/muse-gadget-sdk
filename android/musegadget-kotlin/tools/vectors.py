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


def noise_vectors() -> dict:
    from unittest import mock

    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from musegadget.noise import noise_xx

    rng = random.Random(4)

    def key_pair(private: bytes):
        key = X25519PrivateKey.from_private_bytes(private)
        return noise_xx._X25519KeyPair(key, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    agreements = []
    for _ in range(16):
        private, public = rng.randbytes(32), rng.randbytes(32)
        shared = noise_xx._x25519_dh(X25519PrivateKey.from_private_bytes(private), public)
        agreements.append({"private": private.hex(), "public": public.hex(), "shared": shared.hex()})

    handshakes = []
    for size in (0, 1, 300):
        # In the order the two sides ask for them.
        names = ("initiator_ephemeral", "responder_ephemeral", "responder_static", "initiator_static")
        keys = {name: rng.randbytes(32) for name in names}
        payload = rng.randbytes(size)
        initiator, responder = noise_xx.NoiseXXInitiator(), noise_xx.NoiseXXResponder(payload)
        initiator.initialize()
        responder.initialize()
        with mock.patch.object(noise_xx, "_generate_x25519_key_pair", side_effect=map(key_pair, keys.values())):
            message1 = initiator.write_message1()
            message2 = responder.read_message1_and_write_message2(message1)
            assert initiator.read_message2(message2) == payload
            message3 = initiator.write_message3()
        responder.read_message3(message3)
        assert initiator.handshake_hash() == responder.handshake_hash()
        case = {name: key.hex() for name, key in keys.items()}
        case.update(
            payload=payload.hex(), message1=message1.hex(), message2=message2.hex(), message3=message3.hex(),
            hash=initiator.handshake_hash().hex(),
        )
        for name, cipher in zip(("sent", "received"), initiator.split()):
            texts = [rng.randbytes(n) for n in (0, 1, 16, 200)]
            case[name] = [{"text": t.hex(), "sealed": cipher.encrypt_with_ad(b"", t).hex()} for t in texts]
        handshakes.append(case)

    ciphers = []
    for nonce in (0, 255, 256, 2**32, noise_xx.MAX_SAFE_NONCE - 1):
        key, ad, text = rng.randbytes(32), rng.randbytes(32), rng.randbytes(20)
        cipher = noise_xx.CipherState()
        cipher.initialize_key(key)
        cipher._nonce = nonce
        ciphers.append({
            "key": key.hex(), "nonce": nonce, "ad": ad.hex(), "text": text.hex(),
            "sealed": cipher.encrypt_with_ad(ad, text).hex(),
        })
    return {"agreements": agreements, "handshakes": handshakes, "ciphers": ciphers}


def link_vectors() -> dict:
    import hashlib
    from unittest import mock

    from musegadget import link_client
    from musegadget.noise import envelope, framing, noise_xx, transport

    rng = random.Random(5)
    keys = {"gadget_key": rng.randbytes(32), "vm_key": rng.randbytes(32)}

    def cipher(key: bytes):
        state = noise_xx.CipherState()
        state.initialize_key(key)
        return state

    def pattern(size: int) -> bytes:
        return bytes((i * 7 + (i >> 8)) & 0xFF for i in range(size))

    def shown(data: bytes) -> dict:
        """Bytes in full, or for long ones their size and hash."""
        if len(data) <= 2048:
            return {"hex": data.hex()}
        return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    def header_list(headers) -> list:
        return [[h.key, h.value] for h in headers]

    register = link_client.DeviceDescription(
        node_id="gadget-abcdef", display_name="Caf\u00e9 lamp", version="1.2.3", model_id="lamp-1", model_name="Lamp",
        commands={"lamp.set": {"description": "Set the lamp", "params": {"level": {"type": "number", "required": True}}}},
        guide="Say how bright.",
    ).register_message("00000000-0000-4000-8000-000000000001")
    result = {"method": "link.result", "id": "inv-1", "ok": True, "payload": {"level": 0.5, "note": "\u2028\U0001f600"}}
    invoke = {"type": "req", "id": "inv-1", "method": "link.invoke", "command": "lamp.set",
              "params": {"level": 0.5}, "timeout_ms": 30000}
    reply = {"type": "res", "id": register["id"], "ok": True}

    gadget = transport.NoiseTransport(cipher(keys["gadget_key"]), cipher(keys["vm_key"]))
    chunk_ids = [1, -1, 0, 2**63 - 1, -(2**63), 300, 7, *range(8, 40)]
    sent = []

    def send(**step) -> None:
        chunk_id, body = chunk_ids[len(sent)], step.pop("body", b"")
        service, op = step["service"], step["op"]
        with mock.patch.object(framing, "_random_int64", return_value=chunk_id):
            if op == "body_chunk":
                frames = gadget.encrypt_body_chunk(step["stream"], body, service=service, end_body=step["end"])
            elif op == "reset":
                frames = gadget.encrypt_reset(
                    step["stream"], service=service, reason=step["reason"], code=envelope.ResetCode(step["code"]))
            else:
                headers = [envelope.Header(*h) for h in step["headers"]]
                if step["end"]:
                    made = gadget.encrypt_http_request(step["verb"], step["path"], body, service=service, headers=headers)
                else:
                    made = gadget.start_stream_request(step["verb"], step["path"], service=service, headers=headers)
                assert made.stream_id == step["stream"]
                frames = made.frames
        step["body"] = shown(body)
        if op == "reset":
            step["code_name"] = envelope.ResetCode(step["code"]).name.replace("CODE_", "")
        sent.append({**step, "chunk_id": chunk_id, "messages": [shown(f) for f in frames]})

    send(op="request", service="gadget", stream=1, verb="POST", path=link_client.CONTROL_PATH, headers=[], end=False)
    send(op="body_chunk", service="gadget", stream=1, body=link_client.encode_message(register), end=False)
    send(op="body_chunk", service="gadget", stream=1, body=link_client.encode_message(result), end=False)
    send(op="request", service="daemon", stream=2, verb="GET", path="/fs/raw/gadget-data/caf%C3%A9.bin",
         headers=[["Range", "bytes=524288-1048575"], ["X-Empty", ""]], end=True)
    send(op="request", service="daemon", stream=3, verb="POST", path="/chat/stream",
         headers=[["Content-Type", "application/json"]], body=pattern(2 * framing.MAX_CHUNK_PAYLOAD + 1), end=True)
    send(op="reset", service="daemon", stream=3, code=1, reason="consumer closed \u20ac")
    send(op="body_chunk", service="gadget", stream=1, end=True)
    for stream, service in enumerate(("daemon", "sentinel", "vault", "authd", "gadget"), start=4):
        send(op="request", service=service, stream=stream, verb="GET", path="/", headers=[], end=True)
    for code in envelope.ResetCode:
        send(op="reset", service="daemon", stream=4, code=int(code), reason="")

    Frame, Response = envelope.ServiceFrame, envelope.ApplicationResponse
    Chunk, Reset = envelope.BodyChunk, envelope.Reset
    range_headers = [envelope.Header("Content-Range", "bytes 524288-655266/655267"), envelope.Header("X-Empty", "")]
    answers = [
        Frame.response(1, Response(status=200)),
        Frame.body_chunk(1, Chunk(link_client.encode_message(reply) + link_client.encode_message(invoke))),
        Frame.response(2, Response(206, range_headers, pattern(2 * framing.MAX_CHUNK_PAYLOAD + 1), True)),
        Frame.reset(3, Reset(envelope.ResetCode.SERVICE_UNAVAILABLE, "asleep \u20ac")),
        Frame.response(-5, Response(status=-1)),
        Frame.reset(4, Reset()),
        Frame(stream_id=9),
        Frame.body_chunk(1, Chunk(end_body=True)),
    ]

    def described(frame):
        if frame is None or frame.kind is None:
            return None
        value, out = frame.value, {"kind": frame.kind, "stream": frame.stream_id}
        if frame.kind == "response":
            out.update(status=value.status, headers=header_list(value.headers), body=shown(value.body), end=value.end_body)
        elif frame.kind == "body_chunk":
            out.update(body=shown(value.data), end=value.end_body)
        else:
            out.update(code=int(value.code), code_name=value.code.name.replace("CODE_", ""), reason=value.reason)
        return out

    vm = cipher(keys["vm_key"])
    received = []
    for chunk_id, answer in enumerate(answers, start=-3):
        plain = transport.encode_response_envelope(answer)
        messages = [vm.encrypt_with_ad(b"", f) for f in framing.encode_noise_frames(plain, chunk_id)]
        for i, message in enumerate(messages):
            got = gadget.decrypt_frame(message)
            assert (got is None) == (i < len(messages) - 1 or answer.kind is None)
        received.append({"chunk_id": chunk_id, "frame": described(got), "messages": [shown(m) for m in messages]})

    # Small envelopes, most of them damaged, and what the reference makes of each.
    small = [
        Frame.response(1, Response(206, range_headers, b"body", True)), Frame.body_chunk(2**40, Chunk(b"data", True)),
        Frame.reset(3, Reset(envelope.ResetCode.TIMEOUT, "slow \u20ac")), Frame.response(-5, Response(status=-1)),
    ]
    wholes = [transport.encode_response_envelope(f) for f in small]
    inner = [envelope.encode_service_frame(f) for f in small]
    wholes += [envelope.encode_service_response(envelope.ServiceResponse(a + b)) for a in inner for b in inner]
    wholes += [b"", b"\x0a\x00", wholes[0] + wholes[1], wholes[0] + b"\x0a\x00", b"\x0a\x04\x12\x00\x08\x01"]
    for tail in ("8001", "08" + "80" * 9 + "01", "08" + "80" * 9 + "02", "08" + "ff" * 11, "0800", "00", "0b", "0f",
                 "09" + "00" * 8, "09" + "00" * 7, "0d" + "00" * 4, "0d" + "00" * 3, "c0a30901", "f8ffffff0f01",
                 "808080801001", "12" + "ff" * 9 + "01", "1a0408ffffffff0f", "1a0208ff", "2a020807", "2a03120180",
                 "2a0412" + "02c080", "2a051203eda080", "3a00", "3801",
                 "12f5" + "ff" * 8 + "01"):
        wholes.append(envelope.encode_service_response(envelope.ServiceResponse(inner[0] + bytes.fromhex(tail))))
        wholes.append(wholes[0] + bytes.fromhex(tail))
    while len(wholes) < 400:
        data = bytearray(rng.choice(wholes[:4]))
        for _ in range(rng.randrange(1, 3)):
            data[rng.randrange(len(data))] = rng.choice([rng.randrange(256), 0x00, 0x7F, 0x80, 0xFF])
        wholes.append(bytes(data[:rng.randrange(1, len(data))] if rng.randrange(4) == 0 else data))
    envelopes = []
    for data in wholes:
        reader = transport.NoiseTransport(mock.Mock(), mock.Mock(decrypt_with_ad=lambda ad, text: text))
        try:
            outcome = {"frame": described(reader.decrypt_frame(framing.encode_noise_frames(data, 1)[0]))}
        except (ValueError, noise_xx.NoiseProtocolError):
            outcome = {"refused": True}
        envelopes.append({"data": data.hex(), **outcome})

    return {
        **{name: key.hex() for name, key in keys.items()},
        "control": [
            {"json": json.dumps(m), "framed": link_client.encode_message(m).hex()} for m in (register, result, reply, invoke)
        ],
        "sent": sent, "received": received, "envelopes": envelopes,
    }


VECTORS = {
    "json.json": json_vectors,
    "framing.json": framing_vectors,
    "pairing.json": pairing_vectors,
    "setup.json": setup_vectors,
    "noise.json": noise_vectors,
    "link.json": link_vectors,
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
