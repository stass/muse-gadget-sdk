# Muse gadget SDK for Android (Kotlin)

Work in progress: a port of the [Linux client](../../linux) that will let an
Android device be a Muse gadget. It cannot pair or connect yet.
So far it has the whole conversation in which a phone sets up the gadget,
without the Bluetooth under it, one session of the link to Muse, in which the
commands of the gadget run, the client of Muse's API, and the rules for what the
gadget saves.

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

## Dependency checksums

Gradle refuses a download that `gradle/verification-metadata.xml` does not list
with its SHA-256. The list already has what the Android library and its sample will
need.
