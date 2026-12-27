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

"""Whole setup conversations, recorded from the Linux client's setup controller; vectors.py calls conversations()."""

from __future__ import annotations

import json
import logging
import os
import threading
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec
from musegadget import config, muse_api, network, pair, pairing
from musegadget.ble_framing import ChunkAssembler, encode_chunks
from musegadget.ble_setup import SetupController
from musegadget.identity import Identity

from phone import PROVISION, Phone, compact

IDENTITY = Identity("02:00:00:00:00:01")
VERSION = "1.2.3"
SDK_TOKEN = "sdk-token"
DEVICE_KEY, PHONE_KEY = 0x1111, 0x2222
DEVICE_NONCE, PHONE_NONCE = bytes(range(16)), bytes(range(16, 32))


def private_key(scalar: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(scalar, ec.SECP256R1())


class Conversation:
    """The setup controller with one phone. It is the gadget's transport and network as well."""

    def __init__(self, name: str, mtu: int, *, sdk_token: str = "", vm: bool = True, storage: bool = True) -> None:
        self.record: dict = {"name": name, "mtu": mtu, "sdk_token": sdk_token, "vm": vm, "storage": storage,
                             "steps": [], "saved": None}
        self._mtu = mtu
        self.now_ms = 1_000_000
        self.online = True
        self._phone = Phone(private_key(PHONE_KEY), PHONE_NONCE)
        self._info: dict = {}
        self._controller = SetupController(
            pairing=pairing.PairingSession(
                node_id=IDENTITY.setup_node_id, device_id=IDENTITY.device_id, mac=IDENTITY.mac,
                firmware_version=VERSION, sdk_token=sdk_token, clock=lambda: self.now_ms / 1000,
                generate_key=lambda: private_key(DEVICE_KEY), random_bytes=lambda size: DEVICE_NONCE[:size],
            ),
            identity=IDENTITY, version=VERSION, transport=self, network=self, provision=self._provision,
        )

    # The transport

    def mtu(self) -> int:
        return self._mtu

    def send_packets(self, packets: list) -> None:
        self._sent += packets

    def disconnect(self, delay: float) -> None:
        self._disconnects.append(round(delay * 1000))

    # The network: the entry for a client that cannot tell the network's name, as on Android

    def is_online(self) -> bool:
        return self.online

    cached_online = is_online

    def current_connection_entry(self) -> dict:
        with mock.patch.object(network, "active_wifi_ssid", lambda: None):
            return network.current_connection_entry()

    def _provision(self, credentials: object, commit: object) -> None:
        def save(record: dict, replacing: object) -> None:
            if not self.record["storage"]:
                raise OSError
            keys = ("access_token", "refresh_token", "username", "api_url", "api_url_v2", "noise_host",
                    "preferred_vm_id")
            self.record["saved"] = {key: record.get(key) for key in keys}

        vms = [{"vm_id": "vm-1"}] if self.record["vm"] else []
        with mock.patch.object(muse_api, "fetch_vms_with_status", lambda *args: (vms, 200)), \
                mock.patch.object(config, "save_pairing", save):
            pair._verify_and_save(credentials, commit, IDENTITY.setup_node_id)

    # The phone

    def say(self, message: object, *, sealed: bool = False) -> None:
        text = message if isinstance(message, str) else compact(message)
        outer = compact(self._phone.seal(text)) if sealed else text
        self._packets = encode_chunks(outer.encode(), self._mtu)
        self._step({"text": text, "sealed": sealed})

    def repeat(self) -> None:
        self._step({"repeat": True})

    def leave(self) -> None:
        self._controller.on_disconnect()
        self._packets = []
        self._step({"leave": True})

    def _step(self, step: dict) -> None:
        self._sent: list = []
        self._disconnects: list = []
        for packet in self._packets:
            self._controller.on_write(packet)
        self._controller.stop()
        self._controller._run()  # Handles what is queued, up to the stop.
        for thread in threading.enumerate():
            if thread.name == "provision":
                thread.join()
        assembler = ChunkAssembler()
        for message in filter(None, map(assembler.feed, self._sent)):
            if message.startswith(b"{"):
                self._read(json.loads(message))
        self.record["steps"].append({
            **step, "now_ms": self.now_ms, "online": self.online,
            "phone": " ".join(p.hex() for p in self._packets), "device": " ".join(p.hex() for p in self._sent),
            "disconnects": self._disconnects,
        })

    def _read(self, message: dict) -> None:
        if message["type"] == "device_info":
            self._info = message
        elif message["type"] == "pairing_ready":
            self._phone.ready(self._info, message)

    def pair(self) -> None:
        self.say({"action": "get_device_info"})
        self.say(self._phone.hello())
        self.say({"action": "pairing_client_finished"}, sealed=True)

    def hello(self, **changes: object) -> dict:
        return self._phone.hello(**changes)


def setup(mtu: int) -> list:
    scan = {"action": "wifi_scan"}

    whole = Conversation("a whole setup", mtu, sdk_token=SDK_TOKEN)
    whole.pair()
    whole.say(scan, sealed=True)
    whole.say(PROVISION, sealed=True)

    offline = Conversation("offline at first", mtu)
    offline.online = False
    offline.pair()
    offline.say(scan, sealed=True)
    offline.say(PROVISION, sealed=True)
    offline.now_ms += 100_000
    offline.online = True
    offline.say({**PROVISION, "preferred_vm_id": "not a VM id"}, sealed=True)

    no_vm = Conversation("a token without a VM", mtu, vm=False)
    no_vm.pair()
    no_vm.say(PROVISION, sealed=True)

    no_storage = Conversation("a save that fails", mtu, storage=False)
    no_storage.pair()
    no_storage.say(PROVISION, sealed=True)

    refused = Conversation("refusals", mtu)
    refused.say("not JSON")
    refused.say({"action": "nothing"})
    refused.say(PROVISION)
    refused.say(refused.hello(pairing_policy="confirm_press"))
    refused.say({"action": "pairing_encrypted"})
    refused.pair()
    refused.say("[]")
    refused.say(scan)
    refused.say({"action": "get_device_info"})
    refused.say("not JSON", sealed=True)
    refused.say({"action": "nothing \u00e9"}, sealed=True)
    refused.say({**PROVISION, "ssid": None}, sealed=True)
    refused.say({**PROVISION, "noise_host": "example.com"}, sealed=True)
    refused.say(scan, sealed=True)
    refused.repeat()

    unconfirmed = Conversation("a first record that does not confirm", mtu)
    unconfirmed.say({"action": "get_device_info"})
    unconfirmed.say(unconfirmed.hello())
    unconfirmed.say(scan, sealed=True)
    unconfirmed.say({"action": "pairing_client_finished"}, sealed=True)

    again = Conversation("the phone leaves, comes back, and is then too slow", mtu)
    again.pair()
    again.leave()
    again.say(scan)
    again.pair()
    again.now_ms += 120_001
    again.say(PROVISION, sealed=True)

    return [c.record for c in (whole, offline, no_vm, no_storage, refused, unconfirmed, again)]


def conversations() -> dict:
    logging.disable(logging.CRITICAL)
    os.environ.pop(config.CUSTOM_SERVER_HOSTS_ENV, None)

    def key(scalar: int, nonce: bytes) -> dict:
        return {"key": f"{scalar:064x}", "pub": Phone(private_key(scalar), nonce).hello()["mobile_pub"],
                "nonce": nonce.hex()}

    return {
        "mac": IDENTITY.mac, "node_id": IDENTITY.setup_node_id, "device_id": IDENTITY.device_id, "version": VERSION,
        "device": key(DEVICE_KEY, DEVICE_NONCE), "phone": key(PHONE_KEY, PHONE_NONCE),
        "conversations": setup(23) + setup(185),
    }
