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


VECTORS = {
    "json.json": json_vectors,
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
