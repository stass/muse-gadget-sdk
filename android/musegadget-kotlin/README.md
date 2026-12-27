# Muse gadget SDK for Android (Kotlin)

Work in progress: a port of the [Linux client](../../linux) that will let an
Android device be a Muse gadget. It cannot pair or connect yet.
So far it has the framing of Bluetooth packets and the encrypted pairing
session.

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

It needs the Python package `cryptography`.

## Dependency checksums

Gradle refuses a download that `gradle/verification-metadata.xml` does not list
with its SHA-256. The list already has what the Android library and its sample will
need.
