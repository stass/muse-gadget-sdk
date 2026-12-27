#!/usr/bin/env python3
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
"""What the device tests cannot do from inside: carry a sealed record to another device, fill the disk, stop the
Keystore service, and add a user's root certificate. Needs `adb`, `openssl`, and two emulators that allow root:

    ./gradlew :gadget-android:assembleDebugAndroidTest
    tools/device_test.py emulator-5554 emulator-5556
"""

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
APK = ROOT / "gadget-android/build/outputs/apk/androidTest/debug/gadget-android-debug-androidTest.apk"
PACKAGE = "com.musegadgets.gadget.test"
STATE = "no_backup/musegadget/state"
USER_ROOTS = "/data/misc/user/0/cacerts-added"


class Device:
    def __init__(self, serial):
        self.serial = serial
        self.api = int(self.shell("getprop ro.build.version.sdk"))

    def adb(self, *args, data=None):
        done = subprocess.run(["adb", "-s", self.serial, *args], input=data, stdout=subprocess.PIPE, check=True)
        return done.stdout

    def shell(self, command):
        return self.adb("shell", command).decode().strip()

    def root(self, command):
        return self.shell("su 0 " + command)

    def part(self, name):
        """One run of DeviceScriptTest, in a process of its own."""
        out = self.shell(
            f"am instrument -w -r -e part {name} -e class com.musegadgets.gadget.DeviceScriptTest#{name} "
            f"{PACKAGE}/androidx.test.runner.AndroidJUnitRunner"
        )
        # A test's codes are 1 as it starts, then 0 if it passed. A skipped one ends with -4.
        codes = [line.split()[-1] for line in out.splitlines() if line.startswith("INSTRUMENTATION_STATUS_CODE")]
        if codes != ["1", "0"]:
            sys.exit(f"FAILED: {name} on API {self.api}\n{out}")
        print(f"ok: {name} on API {self.api}")

    def clear(self):
        """As after a new install: no files and no keys."""
        self.shell(f"pm clear {PACKAGE}")

    def take_state(self):
        return self.adb("exec-out", f"run-as {PACKAGE} cat {STATE}")

    def put_state(self, sealed):
        self.shell(f"run-as {PACKAGE} mkdir -p no_backup/musegadget")
        self.adb("shell", f"run-as {PACKAGE} sh -c 'cat > {STATE}'", data=sealed)
        if self.take_state() != sealed:
            sys.exit(f"the file did not arrive on API {self.api}")


def carry_between(devices):
    for device in devices:
        device.clear()
        device.part("seal")
        device.part("opens")
    sealed = [device.take_state() for device in devices]
    for device, other in zip(devices, reversed(sealed)):
        device.clear()
        device.put_state(other)
        device.part("foreign")


def fill_disk(device):
    """The app's user and the label come from the directory that the small disk covers."""
    device.clear()
    device.part("seal")
    path = device.shell(f"run-as {PACKAGE} pwd") + "/no_backup/musegadget"
    _, _, user, group, label = device.root(f"ls -ldZ {path}").split()[:5]
    device.root(f"mount -t tmpfs -o size=64k,mode=700 tmpfs {path}")
    try:
        device.root(f"chown {user}:{group} {path}")
        device.root(f"chcon {label} {path}")
        device.part("fullDisk")
    finally:
        device.shell(f"am force-stop {PACKAGE}")
        device.root(f"umount {path}")
    device.part("opens")


def stop_keystore(device):
    service = "keystore2" if device.api >= 31 else "keystore"
    device.clear()
    device.part("seal")
    device.root(f"stop {service}")
    try:
        device.part("unavailable")
    finally:
        device.root(f"start {service}")
    device.shell(f"while [ $(getprop init.svc.{service}) != running ]; do sleep 1; done; sleep 2")
    device.part("opens")


def add_user_root(device):
    with tempfile.TemporaryDirectory() as folder:
        pem = pathlib.Path(folder, "root.pem")
        make = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Synthetic root", "-days", "2"]
        subprocess.run([*make, "-keyout", "/dev/null", "-out", pem], check=True, stderr=subprocess.DEVNULL)
        name = subprocess.run(
            ["openssl", "x509", "-subject_hash_old", "-noout", "-in", pem], check=True, stdout=subprocess.PIPE
        ).stdout.decode().strip() + ".0"
        device.adb("push", str(pem), f"/data/local/tmp/{name}")
    try:
        device.root(f"mkdir -p {USER_ROOTS}")
        device.root(f"cp /data/local/tmp/{name} {USER_ROOTS}/{name}")
        device.root(f"chown -R system:system {USER_ROOTS}")
        device.root(f"chmod 755 {USER_ROOTS}")
        device.root(f"chmod 644 {USER_ROOTS}/{name}")
        device.root(f"restorecon -R {USER_ROOTS}")
        device.part("userRoot")
    finally:
        device.root(f"rm -f {USER_ROOTS}/{name} /data/local/tmp/{name}")


def main():
    serials = sys.argv[1:]
    if len(serials) != 2 or not all(serial.startswith("emulator-") for serial in serials):
        sys.exit(__doc__)
    devices = [Device(serial) for serial in serials]
    for device in devices:
        device.adb("install", "-r", "-t", str(APK))
    try:
        carry_between(devices)
        for device in devices:
            add_user_root(device)
            fill_disk(device)
            stop_keystore(device)
    finally:
        for device in devices:
            device.adb("uninstall", PACKAGE)


if __name__ == "__main__":
    main()
