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
"""What Android allows MuseGadgetService, asked from outside: an app under instrumentation may do more than others. Starts,
kills, updates and reboots the test APK as an app of its own. Needs `adb` and emulators that allow root:

    ./gradlew :gadget-android:assembleDebugAndroidTest
    tools/service_test.py emulator-5554 [...]
"""

import re
import subprocess
import sys
import time

from device_test import APK, PACKAGE, Device

NAMES = "com.musegadgets.gadget"
GRACE = 20


class App(Device):
    def pid(self):
        return self.shell(f"pidof {PACKAGE} || true")

    def in_foreground(self):
        services = self.shell(f"dumpsys activity services {PACKAGE}")
        return bool(re.search(r"MuseGadgetService\b.*?isForeground=true", services, re.DOTALL))

    def log(self):
        return self.shell("logcat -d -s MuseGadget:V AndroidRuntime:E")

    def is_back(self, before):
        """In a new process, with the gadget that Application.onCreate made and what it had saved, and in the foreground."""
        pid = self.pid()
        if pid in ("", before) or not self.in_foreground():
            return False
        return "the app's gadget has its token: true" in self.shell(f"logcat -d --pid={pid} -s MuseGadget:V")

    def leave(self):
        """Until the app has lost what Android still allows it for some seconds after it was seen."""
        self.shell("input keyevent KEYCODE_HOME")
        time.sleep(GRACE)

    def expect(self, what, condition, seconds=60):
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > deadline:
                sys.exit(f"FAILED: {what} on API {self.api}\n{self.log()}")
            time.sleep(0.5)
        print(f"ok: {what} on API {self.api}", flush=True)

    def open_app(self, extra=""):
        self.shell(f"am start -W -n {PACKAGE}/{NAMES}.TestActivity {extra}")

    def ended(self):
        """The service was started without the app's asking, and is gone again, with its notification."""
        if "the service ends: the gadget has no owner" not in self.log() or self.in_foreground():
            return False
        return f"pkg={PACKAGE} " not in self.shell("dumpsys notification | grep NotificationRecord || true")

    def told_in_on_create(self):
        """The state right after the start in Application.onCreate of the process there is."""
        log = self.shell(f"logcat -d --pid={self.pid()} -s MuseGadget:V")
        return re.search(r"started in onCreate: (.*)", log).group(1).strip()

    def booted(self):
        try:
            return self.shell("getprop sys.boot_completed") == "1"
        except subprocess.CalledProcessError:  # Seen as the device goes down, after wait-for-device.
            return False

    def reboot(self):
        self.adb("reboot")
        self.adb("wait-for-device")
        self.expect("boots", self.booted, 300)

    def start_in_background(self):
        """What the app sees when a job of its own starts the service."""
        self.shell(f"cmd jobscheduler run -f {PACKAGE} 1")
        self.expect("the job runs", lambda: "started by a job: " in self.log())
        return re.search(r"started by a job: (.*)", self.log()).group(1).strip()


def check(app):
    app.adb("install", "-r", "-t", str(APK))
    app.clear()
    app.expect("the log is empty", lambda: app.shell("logcat -c 2>&1 || echo failed") == "")
    if app.api >= 33:
        app.shell(f"pm grant {PACKAGE} android.permission.POST_NOTIFICATIONS")

    app.open_app("--ez paired true")
    app.expect("starts from an activity", app.in_foreground)

    app.leave()
    before = app.pid()
    app.root(f"kill -9 {before}")
    app.expect("is started again after a kill", lambda: app.is_back(before))

    app.shell(f"am broadcast -n {PACKAGE}/{NAMES}.TestStopper")
    app.expect("stops", lambda: not app.in_foreground())
    time.sleep(GRACE)
    before = app.pid()
    told = app.start_in_background()
    if app.api >= 31:
        app.expect("a background start is refused", lambda: told == "Refused(reason=InBackground)", 1)
        time.sleep(12)  # Longer than Android waits for a service to get to the foreground.
        app.expect("the app lives on", lambda: before and app.pid() == before, 1)
    else:
        app.expect("a background start is allowed", app.in_foreground)
    app.open_app()
    app.expect("starts from an activity after that", app.in_foreground)

    app.leave()
    before = app.pid()
    app.adb("install", "-r", "-t", str(APK))
    app.expect("starts after an update", lambda: app.is_back(before))

    app.expect("without a crash", lambda: "FATAL" not in app.log(), 1)

    app.reboot()
    app.expect("starts at boot", lambda: app.is_back(""), 120)
    app.expect("without a crash", lambda: "FATAL" not in app.log(), 1)

    app.open_app("--ez unpair true")
    app.expect("is unpaired", lambda: "unpaired by the test: true" in app.log())
    app.expect("the service that the app asked for stays", app.in_foreground, 1)
    app.leave()
    app.expect("the log is empty again", lambda: app.shell("logcat -c 2>&1 || echo failed") == "")
    app.adb("install", "-r", "-t", str(APK))
    app.expect("ends after an update without an owner", app.ended)
    app.reboot()
    app.expect("ends after a boot without an owner", app.ended, 120)
    time.sleep(15)  # Longer than Android waits before it shows some notifications, or before it ends an app.
    app.expect("and stays so, without a crash", lambda: app.ended() and "FATAL" not in app.log(), 1)
    check_always(app)
    app.clear()


def check_always(app):
    """An app without an owner that calls MuseGadgetService.start in each Application.onCreate. On Android 16 that comes too
    early after an update and at boot, and is refused; then the boot receiver starts the service, which must stay."""
    app.open_app("--ez always true")
    app.leave()

    def stays(what, before, seconds=60):
        app.expect(f"asked for in onCreate, it starts {what}", lambda: app.is_back(before), seconds)
        time.sleep(15)
        app.expect("and stays without an owner", lambda: app.in_foreground() and app.pid() != before, 1)

    before = app.pid()
    app.root(f"kill -9 {before}")
    stays("after a kill", before)
    before = app.pid()
    app.adb("install", "-r", "-t", str(APK))
    stays("after an update", before)
    app.reboot()
    stays("at boot", "", 120)

    app.shell(f"am broadcast -n {PACKAGE}/{NAMES}.TestStopper")
    app.expect("stops", lambda: not app.in_foreground())
    app.leave()
    app.shell(f"am force-stop {PACKAGE}")
    app.open_app()
    app.expect("asked for in onCreate, it starts as the app is opened", lambda: app.told_in_on_create() == "Stopped")

    app.shell(f"am broadcast -n {PACKAGE}/{NAMES}.TestStopper")
    app.expect("stops", lambda: not app.in_foreground())
    app.leave()
    app.root(f"kill -9 {app.pid()}")
    app.expect("the process ends", lambda: app.pid() == "")
    app.shell(f"cmd jobscheduler run -f {PACKAGE} 1")
    app.expect("a job starts the process", lambda: app.pid() != "")
    time.sleep(12)  # Longer than Android waits for a service to get to the foreground.
    if app.api >= 31:
        refused = "Refused(reason=InBackground)"
        app.expect("then onCreate may not start it", lambda: app.told_in_on_create() == refused, 1)
    else:
        app.expect("then onCreate may start it", app.in_foreground, 1)
    app.expect("without a crash", lambda: "FATAL" not in app.log(), 1)


if __name__ == "__main__":
    if len(sys.argv) < 2 or not all(serial.startswith("emulator-") for serial in sys.argv[1:]):
        sys.exit(__doc__)
    for serial in sys.argv[1:]:
        check(App(serial))
