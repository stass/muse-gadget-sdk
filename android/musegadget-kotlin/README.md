# Muse gadget SDK for Android (Kotlin)

Work in progress: a port of the [Linux client](../../linux) that will let an
Android device be a Muse gadget. It cannot pair or connect yet.
So far it has the whole conversation in which a phone sets up the gadget,
without the Bluetooth under it, the bytes of the link to Muse, and the commands a
gadget declares.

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

It needs the Python package `cryptography`. So does the test that pairs the Kotlin
with a phone made from the Linux client's code (`tools/phone.py`). It uses
`python3`, or the Python that `MUSEGADGET_PYTHON` names, and is skipped without
the package (in CI it fails).

## Dependency checksums

Gradle refuses a download that `gradle/verification-metadata.xml` does not list
with its SHA-256. The list already has what the Android library and its sample will
need.
