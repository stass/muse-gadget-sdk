# Muse gadget SDK for Android (Kotlin)

Work in progress: a port of the [Linux client](../../linux) that lets an Android
device be a Muse gadget. It has been used on one real device so far, with Android
8.1, an iPhone and the real Muse.

`gadget-core` holds the protocol and has no Android types, so its tests run on
a plain JVM (JDK 17 to 23):

```
./gradlew :gadget-core:test
```

Where the Linux client's own vectors do not reach, `tools/vectors.py` makes
them from its Python code. It checks the files; `--write` rewrites them:

```
PYTHONPATH=../../linux/src python3 tools/vectors.py
```

It needs the Python package `cryptography`. So do the tests that run the
Kotlin against the Linux client's code: as a phone (`tools/phone.py`), as a Muse
VM (`tools/vm.py`), or asked what it would do itself (`tools/api.py`); the last
two also need `websockets`. They use `python3`, or the Python that
`MUSEGADGET_PYTHON` names, and are skipped without the packages (in CI they fail).

`gadget-android` is the library an app will depend on. It compiles the core in and
adds what needs Android: the sealed store of the gadget's state, the calls to its
Bluetooth, the watch on its network, and a foreground service that keeps the
process alive. `MuseGadget` is where to start; `Example.kt` in the device tests
shows an app that uses it.

It needs the Android SDK, with platform 36, at `ANDROID_HOME`:

```
./gradlew :gadget-android:assembleRelease :gadget-android:lint
```

Its tests run on a device or an emulator with Android 8.1 (API 27) or later. They
also run the core's tests of pairing, Noise and framing on the device's own
cryptography. They open a real pairing window too, without a phone. CI only
builds them, so run them by hand before a change of `gadget-android` or of the
core's cryptography. `ANDROID_SERIAL` names the devices, separated by commas;
without it, every device that `adb` sees is used.

```
ANDROID_SERIAL=emulator-5554,emulator-5556 ./gradlew :gadget-android:connectedDebugAndroidTest
```

Six of them (`DeviceScriptTest`) are skipped there: they are parts of a script
that carries a sealed record from one device to another, fills the disk, stops
the Keystore service, and adds a user's root certificate. It takes two emulators
whose image allows root, which those with Google Play do not:

```
./gradlew :gadget-android:assembleDebugAndroidTest
tools/device_test.py emulator-5554 emulator-5556
```

`tools/service_test.py` checks what Android allows the foreground service: a
start from an activity and from the background, after a kill, an update and a
boot, and that the gadget is back each time with what it had saved. It reboots
the emulators, whose images must allow root too:

```
tools/service_test.py emulator-5554 emulator-5556
```

## Dependency checksums

Gradle refuses a download that `gradle/verification-metadata.xml` does not list
with its SHA-256. After a change of a version, write the list again, always with an
empty Gradle home: with a warm cache Gradle leaves out files that it does not
download again, and then only a clean machine, such as CI, fails. The device tests
are in the command because they download tools of their own.

```
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --no-daemon --rerun-tasks \
    --write-verification-metadata sha256 :gadget-core:test \
    :gadget-android:assembleRelease :gadget-android:lint \
    :gadget-android:connectedDebugAndroidTest
```

This adds to the list, which already has what the sample will need. `aapt2` is one
jar for each system, and Gradle downloads only its own system's: after an update of
the Android Gradle plugin, add the other one by hand (`-linux.jar` is the one CI
needs), from
`https://dl.google.com/android/maven2/com/android/tools/build/aapt2/`.
