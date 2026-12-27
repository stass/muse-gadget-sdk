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
"""What the Linux client does with the same input, for the tests of the state, the API client and the reconnect rules.

    PYTHONPATH=../../linux/src python3 tools/api.py < questions.json

Reads one JSON object, the name of a function below to its argument, and writes the answers under the same names.
Needs the packages cryptography and websockets.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
import sys
import types

os.environ["no_proxy"] = "*"

from musegadget import config, identity, muse_api, tls  # noqa: E402

# Only loopback servers without TLS are asked, and this machine's trust store may hold a root the client refuses.
tls.client_context = ssl.create_default_context


def calls(items: list) -> list:
    """The API client against the servers named in the items."""
    return [_call(**item) for item in items]


def _call(call: str, root: str, token: str, sdk_token: str | None = None) -> dict:
    if call == "fetch":
        vms, status = muse_api.fetch_vms_with_status(token, root)
        return {"status": status, "vms": [
            [vm["vm_url"], vm["vm_auth_token"], vm["vm_name"], vm["vm_id"], vm["is_default"],
             muse_api.vm_session_id(vm)] for vm in vms
        ]}
    if call == "wake":
        answer = muse_api.wake_vm(token, "vm-1", root)
        after = answer.retry_after
        return {"status": answer.status, "retry_after": None if after is None else int(after)}
    tokens, status = muse_api.refresh_device_token(token, "gadget-000001", root, sdk_token)
    return {
        "status": status,
        "tokens": [tokens["access_token"], tokens["refresh_token"]] if tokens else None,
        "may_have_rotated": tokens is None and muse_api.may_have_rotated(status),
    }


def retry_after(items: list) -> list:
    answers = [muse_api.retry_after_s(value, date, now) for value, date, now in items]
    return [None if answer is None else int(answer) for answer in answers]


def same_origin(pairs: list) -> list:
    return [muse_api.same_origin(url, target) for url, target in pairs]


def identities(items: list) -> list:
    made = [identity.Identity(identity.generate_mac(lambda n, r=r: bytes.fromhex(r))) for r in items]
    return [[one.mac, one.node_id, one.device_id, one.ble_name] for one in made]


def token_hashes(items: list) -> list:
    return [config.token_hash(item) for item in items]


def token_hints(items: list) -> list:
    return [config.sdk_token_hint(item) for item in items]


def compromised(certificates: list) -> list:
    names = {name for name, _, _ in tls.COMPROMISED_ROOTS}
    return [tls.distrusted_name(base64.b64decode(der)) in names for der in certificates]


def backoff(floors: list) -> list:
    """The delays of a run of failures, with the floor set to each item before its delay (null: a reset first)."""
    from musegadget.service import Backoff
    state, delays = Backoff(), []
    for floor in floors:
        if floor is None:
            state.reset()
        else:
            state.floor = floor
        delays.append(int(state.next_delay() * 1000))
    return delays


def wakes(events: list) -> list:
    """Whether each lost session has a wake sent. An event: seconds, pairing id, VM id, status, Retry-After, jitter."""
    from musegadget import service as module
    from musegadget.executor import Account, Executor
    now = [0.0]
    sent: list = []
    answer = [muse_api.WakeAnswer(None)]
    module.time = types.SimpleNamespace(monotonic=lambda: now[0])
    config.pairing_is = lambda owner: True

    def wake_vm(token, vm_id, root):
        sent[-1] = True
        return answer[0]

    muse_api.wake_vm = wake_vm

    async def run() -> None:
        service = module.Service(identity=identity.Identity("02:00:00:00:00:01"),
                                 executor=Executor(Account.current()))
        for at, owner, vm_id, status, after, jitter in events:
            now[0] = at
            module._wake_jitter = lambda value=jitter: value
            answer[0] = muse_api.WakeAnswer(status, after)
            sent.append(False)
            service._start_wake({"vm_id": vm_id}, {"pairing_id": owner, "access_token": "a"}, "https://api.example")
            if service._wake_task is not None:
                await service._wake_task

    asyncio.run(run())
    return sent


ANSWERS = (calls, retry_after, same_origin, identities, token_hashes, token_hints, compromised, backoff, wakes)

if __name__ == "__main__":
    by_name = {function.__name__: function for function in ANSWERS}
    json.dump({name: by_name[name](argument) for name, argument in json.load(sys.stdin).items()}, sys.stdout)
