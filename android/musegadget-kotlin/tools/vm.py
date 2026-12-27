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

"""A Muse VM for the tests of the link, made from the Linux client's own Noise responder, envelopes and control stream.

    PYTHONPATH=../../linux/src python3 tools/vm.py [OPTIONS]

It serves a WebSocket on a free port of 127.0.0.1, and takes connections one after another until its input ends. Each
line it prints is a JSON object with an "event"; the first is {"event": "listening", "port": N}. OPTIONS is a JSON object:

    status           answer every upgrade with this HTTP status, and a Location if it is a redirect
    extension        claim this WebSocket extension in the upgrade
    corrupt          flip one bit of handshake message 2
    control_status   answer the control stream with this status (200)
    register         "accept" (the default), "refuse", "error" (ok, but with an error), "twice" or "ignore"
    me_status        answer GET /api/gadget/me with this status (200)
    files            {PATH: LOCAL FILE, ...}, what GET /fs/raw/ serves, as linux/README.md describes it
    answers          for each request for a file in turn, null or an object that changes the right answer: "status",
                     "size" of the body, "headers" that replace or with null remove its own, "replace" with another LOCAL
                     FILE first, "whole" to ignore the range, "reset", or "hold" to give none
    raw              no Noise: only what "raw" and "header" below send

Each line of its input is a JSON list, for the connection there is now:

    ["send", MESSAGE, ...]   the messages on the control stream, in one piece of its body
    ["bytes", HEX]           these bytes on the control stream
    ["raw", SIZE, ...]       one WebSocket message of zeros, in a frame of each size
    ["header", SIZE]         only the header of a frame that says it has this size
    ["close"]                close the WebSocket
"""

from __future__ import annotations

import asyncio
import json
import re
import struct
import sys
from pathlib import Path
from urllib.parse import quote, unquote

from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from musegadget.commands import parse
from musegadget.link_client import DeviceDescription, LinkSession, MessageDecoder, encode_message
from musegadget.noise import (
    ApplicationRequest, ApplicationResponse, BodyChunk, Header, NoiseFrameDecoder, NoiseXXResponder, Reset, ServiceFrame,
    ServiceRequest, decode_service_frame, decode_service_request, encode_noise_frames, encode_service_frame,
    encode_service_request,
)
from musegadget.noise.transport import encode_response_envelope

# What the tests' gadget declares, as the Linux client would register it but for the platform.
LAMP = parse("lamp.set", {
    "description": "Switch the lamp.", "exec": ["/bin/true"], "timeout_ms": 5000,
    "required": {"on": {"type": "boolean", "description": "true for on."}},
    "optional": {"brightness": {"type": "integer", "description": "1 to 100."}},
})
DEVICE = DeviceDescription(
    node_id="gadget-000001", display_name="Desk lamp \N{ELECTRIC LIGHT BULB}", version="1.0.0",
    commands={LAMP.name: LAMP.spec}, model_id="acme-lamp", model_name="Acme Lamp", guide="# Acme Lamp\n\nA lamp.",
)
EXPECTED_REGISTER = {**DEVICE.register_params(), "platform": "android"}


def tell(event: str, **details: object) -> None:
    print(json.dumps({"event": event, **details}), flush=True)


def linux_file_request(stream_id: int, path: str, headers: dict) -> bytes:
    """What the Linux client's request() sends for the file that [path] names, with the range and the id in [headers]."""
    file = "/fs/raw/" + quote(unquote(path.removeprefix("/fs/raw/")))
    sent = [Header(h.key, headers.get(h.key, "") if h.key == "x-request-id" else h.value)
            for h in LinkSession._http_headers([Header("Range", headers.get("Range", ""))])]
    return encode_service_request(ServiceRequest(payload=encode_service_frame(ServiceFrame.request(
        stream_id, ApplicationRequest(verb="GET", path=file, headers=sent, end_body=True)))))


class Vm:
    def __init__(self, options: dict) -> None:
        self.options = options
        self.ws = None
        self.ready = asyncio.Event()
        self.files = {"/fs/raw/" + quote(path): Path(local) for path, local in options.get("files", {}).items()}
        self.answers = iter(options.get("answers", []))
        self.tasks = set()

    def upgrade(self, connection, request):
        tell("upgrade", path=request.path, authorization=request.headers.get("Authorization"),
             user_agent=request.headers.get("User-Agent"), extensions=request.headers.get("Sec-WebSocket-Extensions"))
        status = self.options.get("status")
        if status is None:
            return None
        response = connection.respond(status, "no\n")
        if 300 <= status < 400:
            response.headers["Location"] = request.path + "&redirected=1"
        return response

    def upgraded(self, connection, request, response):
        if "extension" in self.options:
            response.headers["Sec-WebSocket-Extensions"] = self.options["extension"]

    async def connection(self, ws) -> None:
        self.ws = ws
        self.stream_id = None
        self.received = b""  # on the control stream, up to link.register
        try:
            if self.options.get("raw"):
                self.ready.set()
                await ws.wait_closed()
            else:
                await self.handshake()
                await self.receive()
        except ConnectionClosed:
            pass
        finally:
            self.ready.clear()
            tell("closed", code=ws.close_code)

    async def handshake(self) -> None:
        responder = NoiseXXResponder()
        responder.initialize()
        answer = bytearray(responder.read_message1_and_write_message2(await self.ws.recv()))
        if self.options.get("corrupt"):
            answer[-1] ^= 1
        await self.ws.send(bytes(answer))
        responder.read_message3(await self.ws.recv())
        self.send_cipher, self.recv_cipher = responder.split()
        tell("handshake")

    async def receive(self) -> None:
        frames, messages = NoiseFrameDecoder(), MessageDecoder()
        while True:
            assembled = frames.decode(self.recv_cipher.decrypt_with_ad(b"", await self.ws.recv()))
            if assembled is None:
                continue
            envelope = decode_service_request(assembled)
            frame = decode_service_frame(envelope.payload)
            if frame.kind == "request" and frame.value.path.startswith("/fs/raw/"):
                headers = {header.key: header.value for header in frame.value.headers}
                tell("file", path=frame.value.path, range=headers.get("Range"),
                     as_expected=assembled == linux_file_request(frame.stream_id, frame.value.path, headers))
                # Apart, so that the answers to two requests mix.
                task = asyncio.create_task(self.send_file(frame, headers))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
            elif frame.kind == "request":
                tell("request", service=int(envelope.service), verb=frame.value.verb, path=frame.value.path,
                     headers=sorted(header.key for header in frame.value.headers))
                await self.answer(frame)
            elif frame.kind == "body_chunk" and frame.stream_id == self.stream_id:
                if not self.ready.is_set():
                    self.received += frame.value.data
                for message in messages.feed(frame.value.data):
                    await self.message(message)
            else:
                tell(frame.kind, stream_id=frame.stream_id)

    async def answer(self, request) -> None:
        if request.value.path == "/api/gadget/control":
            self.stream_id = request.stream_id
            status = self.options.get("control_status", 200)
            await self.send(ServiceFrame.response(
                request.stream_id, ApplicationResponse(status=status, end_body=status >= 400)))
        elif request.value.path == "/api/gadget/me":
            body = json.dumps({"ok": True, "result": {"api_version": 1, "muse_name": "Mia's Muse"}}).encode()
            await self.send(ServiceFrame.response(request.stream_id, ApplicationResponse(
                status=self.options.get("me_status", 200), body=body[:9])))
            await self.send(ServiceFrame.body_chunk(request.stream_id, BodyChunk(data=body[9:], end_body=True)))

    async def send_file(self, request, asked: dict) -> None:
        change = next(self.answers, None) or {}
        if change.get("hold"):
            return
        if change.get("reset"):
            return await self.send(ServiceFrame.reset(request.stream_id, Reset()))
        if "replace" in change:
            self.files[request.value.path] = Path(change["replace"])
        file = self.files.get(request.value.path)
        body = file.read_bytes() if file else b""
        first, last = map(int, re.fullmatch(r"bytes=([0-9]+)-([0-9]+)", asked["Range"]).groups())
        status, headers = 206, {}
        if file is None:
            status = 404
        elif change.get("whole"):
            status = 200
        elif first >= len(body):
            status, headers["Content-Range"], body = 416, f"bytes */{len(body)}", b""
        else:
            size, body = len(body), body[first:last + 1]
            headers["Content-Range"] = f"bytes {first}-{first + len(body) - 1}/{size}"
        size = change.get("size", len(body))
        body = body[:size].ljust(size, b"x")
        headers.update(change.get("headers", {}))
        await self.send(ServiceFrame.response(request.stream_id, ApplicationResponse(
            status=change.get("status", status), headers=[Header(k, v) for k, v in headers.items() if v is not None])))
        for offset in range(0, len(body), 60_000):
            await asyncio.sleep(0)
            await self.send(ServiceFrame.body_chunk(request.stream_id, BodyChunk(data=body[offset:offset + 60_000])))
        await self.send(ServiceFrame.body_chunk(request.stream_id, BodyChunk(end_body=True)))

    async def message(self, message: dict) -> None:
        if message.get("method") != "link.register":
            return tell("message", message=message)
        # As text, for a dict does not show the order, nor 1 from 1.0 and true.
        tell("register", as_expected=self.received == encode_message({
            "type": "req", "id": message["id"], "method": "link.register", "params": EXPECTED_REGISTER}))
        how = self.options.get("register", "accept")
        answer = {"type": "res", "id": message["id"], "ok": how != "refuse"}
        if how == "error":
            answer["error"] = "no"
        for _ in range({"ignore": 0, "twice": 2}.get(how, 1)):
            await self.send_control(encode_message(answer))
        self.ready.set()

    async def send(self, frame) -> None:
        for chunk in encode_noise_frames(encode_response_envelope(frame)):
            await self.ws.send(self.send_cipher.encrypt_with_ad(b"", chunk))

    async def send_control(self, data: bytes) -> None:
        await self.send(ServiceFrame.body_chunk(self.stream_id, BodyChunk(data=data)))

    async def command(self, verb: str, *args) -> None:
        await self.ready.wait()
        if verb == "send":
            await self.send_control(b"".join(map(encode_message, args)))
        elif verb == "bytes":
            await self.send_control(bytes.fromhex(args[0]))
        elif verb == "raw":
            await self.ws.send(bytes(args[0]) if len(args) == 1 else [bytes(size) for size in args])
        elif verb == "header":
            self.ws.transport.write(b"\x82\x7f" + struct.pack(">Q", args[0]))
        elif verb == "close":
            await self.ws.close()
        else:
            raise ValueError(f"no such command: {verb}")


async def main(options: dict) -> None:
    vm = Vm(options)
    loop = asyncio.get_running_loop()
    async with serve(vm.connection, "127.0.0.1", 0, process_request=vm.upgrade, process_response=vm.upgraded,
                     max_size=None, close_timeout=1) as server:
        tell("listening", port=server.sockets[0].getsockname()[1])
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                return
            try:
                await vm.command(*json.loads(line))
            except ConnectionClosed:
                pass


if __name__ == "__main__":
    asyncio.run(main(json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}))
