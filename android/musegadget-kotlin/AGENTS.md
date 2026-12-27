<!--
Copyright (c) Meta Platforms, Inc. and affiliates.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# AGENTS.md

How to change this library and test it, for people and their AI tools. `README.md`
is for those who build a gadget with it.

## Layout

| Folder | What it is |
|---|---|
| `gadget-core` | The protocol, in plain Kotlin without Android types: pairing, Noise, the link, commands, file fetch, token rotation, and the state's rules. Its tests run on a JVM. |
| `gadget-android` | What an app depends on: `MuseGadget`, the sealed store, Bluetooth, the network monitor, the service and the boot receiver. Its tests run on a device. |
| `sample` | The app from the README, with entry points for adb in its debug build. It uses only the public API. |
| `tools` | Python: test vectors, a phone, a Muse VM, and scripts for tests that a device cannot run by itself. |

`gadget-android` compiles the sources of `gadget-core` in; it does not depend on the
module. So there is one library to ship, and what is `internal` in the core stays
hidden from apps and can still be used by `gadget-android`. The consequences:

- A dependency of the core must be named in both `build.gradle.kts` files.
- The core must compile against Android 8.1 as well as a JVM.
- `gadget-android` has `explicitApi()`. A public name in the core is a public name
  of the library.

The reference is the Linux client in `../../linux`. Where the two differ, the
difference is on purpose and has a comment. Protocol questions are answered by
`../../protocols`.

## Rules the code keeps

- **One record, one writer.** Everything saved is one sealed record, replaced as a
  whole through `StateKeeper`. Do not add a second file or preference. A crash
  leaves the old record or the new one.
- **Every action carries its pairing's id.** Between its start and its end the owner
  may have changed. Work for an earlier pairing must not run, answer or be saved.
- **A fault that may pass is not an empty store.** If the record cannot be read, say
  so (`StorageUnavailable`). Treating it as a new install would erase a pairing.
- **No secrets in logs.** No token, value of a parameter, result, path, name of a person
  or a Muse, no URL's query, and no exception's message: only its class name.
- **Every queue and buffer has a limit,** and what comes from outside is checked
  before it is stored: from the phone, the server, and Muse.
- **No public function blocks its thread or needs the main one.** Calls to
  Bluetooth can take seconds, and run on a thread of their own with a deadline.
- **Count time with `elapsedRealtime`,** which goes on while the device sleeps.
- **Vectors come from the Python code.** Never edit one by hand, and never make one
  from the Kotlin output.
- Text that people read says Muse. See "Say Muse, never Hatch" in
  `../../linux/AGENTS.md`.
- No name starts with `mga_`, `mgr_` or `mgst_`: those are the prefixes of real
  tokens. `python3 tools/check_token_prefixes.py`, from the root of the repository,
  checks it. Tests make their tokens when they run.
- Warnings of the compiler and lint are errors. Suppress one only with a reason.

## Tests

Run what your change can affect while you work, and all of it once before you commit.

### On a computer

```sh
./gradlew :gadget-core:test
PYTHONPATH=../../linux/src python3 tools/vectors.py     # the vectors are what Python gives
```

It needs a JDK 17 to 23 and no Android SDK. The tests against the Python code run
`tools/phone.py`, `tools/vm.py` and `tools/api.py`. They use `python3`, or the Python
that `MUSEGADGET_PYTHON` names, with the packages `cryptography` and `websockets`.
Without them those tests are skipped; in CI they fail. `tools/vectors.py --write`
writes the vectors again.

### Build and lint

They need the Android SDK, with platform 36, at `ANDROID_HOME`:

```sh
./gradlew :gadget-android:assembleRelease :gadget-android:lint \
    :sample:assembleDebug :sample:assembleRelease :sample:lint :sample:checkEntryPoints
```

`checkEntryPoints` looks into the sample's APKs. The entry points for adb must be in
the debug one, and not in the release one.

### On devices

**Always name the devices.** Without `ANDROID_SERIAL`, Gradle uses every device that
`adb` sees, and that can be someone's phone or gadget. The tests open real pairing
windows, and the scripts reboot.

```sh
export ANDROID_SERIAL=emulator-5554,emulator-5556       # Android 8.1 and 16
./gradlew :gadget-android:connectedDebugAndroidTest :sample:connectedDebugAndroidTest
```

- Android 8.1 and the newest are the two that differ most. Test on both.
- The tests also run the core's tests of pairing, Noise and framing on the device's
  own cryptography.
- Emulators with Android 8.1 have no Bluetooth, so `PairingWindowOnDeviceTest` is
  skipped on them. Only a newer emulator or a real device runs it.
- Three tests of `MuseGadgetServiceTest` are about rules of Android 9, 10 and 12, and are
  skipped on what is older.
- `DeviceScriptTest` is skipped everywhere. It is a part of the first script below.
- **Look at which tests were skipped.** Gradle counts a skipped test as no failure, so a
  run can be green and have tested nothing of its subject. The names are in
  the module's `build/outputs/androidTest-results/connected/`. Any other than these needs a
  reason.
- The sample's `ScreensTest` shows every state and looks for text that is cut off, at
  the size and text scale the device is set to. Run it with several
  (`adb shell wm size`, `adb shell settings put system font_scale`).

The scripts need emulators whose image allows root, which those with Google Play do
not:

```sh
./gradlew :gadget-android:assembleDebugAndroidTest
tools/device_test.py emulator-5554 emulator-5556
tools/service_test.py emulator-5554 emulator-5556
```

The first carries a sealed record from one device to another, fills the disk, stops
the Keystore service, and adds a user's root certificate. The second checks what
Android allows the service: a start from an activity and from the background, after a
kill, an update and a boot. After the last two it must end again if the gadget has no
owner, unless the app asks for the service in `Application.onCreate`.

CI does not run the device tests. Run them by hand before a change of
`gadget-android` or of the core's cryptography lands.

## Traps found on real Android

- **Keystore on Android 8.1 loses data.** Its cipher, given 128 KiB at once, drops a
  part without an error. Give it small pieces.
- **Keystore says "no such key" when it only fails to answer,** up to Android 11.
  `SealedStore` believes it only while it can find a second key.
- **`cancelConnection` alone does not end a connection that the phone made.** Call
  `connect(device, false)` first. Seen on Android 16.
- **Renaming the Bluetooth adapter is asynchronous.** The old name can be read for some
  time after `setName`. Only a name that is neither the old nor the new one was set by a
  person.
- **A Bluetooth callback may never come.** Each wait has a deadline.
- **Tests that target an old API level hide the rules of newer ones.** The device tests
  target 36 for that reason.
- **A method's name cannot have spaces before Android 11.** `coreTestsForDevice` renames
  the core's tests for the device.
- **A warm Gradle cache hides missing checksums.** See below.
- **A `ScrollView` makes itself focusable, whatever its layout says.** With a remote the
  focus then starts where nobody sees it. The sample turns that off in code.

## Dependency checksums

Gradle refuses a download that `gradle/verification-metadata.xml` does not list
with its SHA-256. After a change of a version, write the list again, always with
an empty Gradle home: with a warm cache Gradle leaves out files that it does not
download again, and then only a clean machine, such as CI, fails. The device
tests are in the command because they download tools of their own.

```sh
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --no-daemon --rerun-tasks \
    --write-verification-metadata sha256 :gadget-core:test \
    :gadget-android:assembleRelease :gadget-android:lint \
    :gadget-android:connectedDebugAndroidTest \
    :sample:assembleDebug :sample:assembleRelease :sample:lint \
    :sample:assembleDebugAndroidTest
```

This adds to the list. To drop what is no longer used, first empty its
`<components>`, but keep the entries of other systems: `aapt2` is one jar for
each, and Gradle downloads only its own system's. After an update of the Android
Gradle plugin, add the other one by hand (`-linux.jar` is the one CI needs), from
`https://dl.google.com/android/maven2/com/android/tools/build/aapt2/`.

Then read the diff, and check it as CI does, each job's command from the workflow
with another empty `GRADLE_USER_HOME`.
