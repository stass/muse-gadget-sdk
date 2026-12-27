# Muse gadget SDK for Android (Kotlin)

A library that makes an Android app a Muse gadget. The device pairs with the
Muse app over Bluetooth, then keeps a connection to its owner's Muse over the
internet. Muse can run the commands that your app declares, and nothing else.

It is for Kotlin apps on Android 8.1 (API 27) and later. It is a port of the
[Linux client](../../linux).

> **Tested on one real device so far**, with Android 8.1, an iPhone and the real Muse.
> See [what is tested](#what-is-tested-and-what-is-not).

## What you need

- A device with Android 8.1 or later. For pairing it needs Bluetooth Low Energy
  that can advertise. Not every device has that; `gadget.pairing.check()` tells.
  Most emulators cannot pair with a phone.
- The Android SDK with platform 36, and a JDK from 17 to 23.
- The Muse app on a phone.
- **Your own SDK token** from
  [gadgets.muse.ai](https://gadgets.muse.ai/settings/sdk-tokens). Read the
  [Gadget SDK Terms](https://gadgets.muse.ai/sdk-terms) before you use it.

## Try the sample

`sample/` is a lamp that is drawn on the screen. It has everything a gadget needs
and is a good start for your own. It works with a touch screen and with a remote.

```sh
git clone https://github.com/meta/muse-gadget-sdk.git
cd muse-gadget-sdk/android/musegadget-kotlin
export ANDROID_HOME=$HOME/Library/Android/sdk     # where yours is
./gradlew :sample:assembleDebug
adb devices                                       # find your device's serial number
adb -s SERIAL install -r sample/build/outputs/apk/debug/sample-debug.apk
```

1. Open **Acme Lamp**, choose **SDK token**, and enter your token.
2. Go back, choose **Pair with Muse**, read the notice and go on. From Android 12
   on, allow the permission for nearby devices.
3. In the Muse app, open Settings, then Devices, and choose the name that the lamp
   shows. If the app asks for a Wi-Fi network, choose "Use current connection":
   the lamp uses the network that the device already has.
4. When the lamp says **Connected**, ask your Muse to make it blue.

**What happened** lists each change of state with its time. The same list is in
`adb logcat -s AcmeLamp`; the SDK's own lines have the tag `MuseGadget`.

### Drive the sample over adb

The debug build has entry points for a device that is hard to type on. Release
builds do not have them.

```sh
APP=com.example.acmelamp
adb -s SERIAL shell am start -n $APP/.MainActivity      # once after the installation

# The token, from a file on your computer. The app deletes its copy. The umask keeps
# the file and its folder private: run-as gives everyone every right.
adb -s SERIAL shell "run-as $APP sh -c 'umask 077; mkdir -p files; cat > files/sdk-token'" < token.txt
adb -s SERIAL shell am broadcast -n $APP/.DebugReceiver -a set-token

adb -s SERIAL shell am broadcast -n $APP/.DebugReceiver -a open-pairing
adb -s SERIAL shell am broadcast -n $APP/.DebugReceiver -a status
adb -s SERIAL shell am broadcast -n $APP/.DebugReceiver -a close-pairing
adb -s SERIAL shell am broadcast -n $APP/.DebugReceiver -a unpair
```

`open-pairing` does not show the data notice. From Android 12 on, allow the
permission for nearby devices first, on the screen or with `adb shell pm grant`
(`android.permission.BLUETOOTH_ADVERTISE` and `android.permission.BLUETOOTH_CONNECT`).

## Add the library to your app

The library is not published in any Maven repository. Build it from source, as a
part of your own build. In your `settings.gradle.kts`:

```kotlin
includeBuild("../muse-gadget-sdk/android/musegadget-kotlin")
```

In your app's `build.gradle.kts`:

```kotlin
android {
    compileSdk = 36
    defaultConfig { minSdk = 27 }
}
dependencies {
    implementation("musegadget-kotlin:gadget-android")
}
```

And `android.useAndroidX=true` in your `gradle.properties`. This was tried with
Gradle 8.13, the Android Gradle plugin 8.13.2 and Kotlin 2.1.21, which are the
library's own.

If your build uses other versions, build the library by itself and copy the AAR.
A copied AAR does not bring its dependencies, so you name them:

```sh
./gradlew :gadget-android:assembleRelease
cp gadget-android/build/outputs/aar/gadget-android-release.aar YOUR_APP/libs/
```

```kotlin
dependencies {
    implementation(files("libs/gadget-android-release.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.squareup.okhttp3:okhttp:5.3.2")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}
```

An app that is shrunk with R8 builds, but was not run.

### Make the gadget

Make it in `Application.onCreate`, not in an activity, because Android also
starts your process without a screen. Name the class in your manifest
(`<application android:name=".LampApp">`).

```kotlin
class LampApp : Application() {
    lateinit var gadget: MuseGadget
        private set

    override fun onCreate() {
        super.onCreate()
        gadget = MuseGadget.create(
            this,
            GadgetConfig(
                modelId = "acme-lamp",
                modelName = "Acme Lamp",
                displayName = "Desk lamp",
                version = "1.0.0",
                dataNotice = "This lamp takes on and off commands from your Muse. It sends back only their results.",
                guide = "# Acme Lamp\n\nA desk lamp with one white light. It has no sensors.",
            ),
        )
        gadget.command(
            name = "lamp.set",
            description = "Switches the lamp on or off. Returns the state it is in afterwards.",
            required = mapOf("on" to Param.boolean("true for on, false for off.")),
        ) { call ->
            val on = call.boolean("on")
            // Switch your lamp here.
            CommandResult.ok(mapOf("on" to on))
        }
        gadget.start()
    }
}
```

- Declare every command before `start()`.
- `modelId` names your hardware, with a prefix of your own. Ids that start with
  `muse-` or `esp-link` are reserved.
- A process has one gadget. If your app has several processes, make it in one.

### Pair it

`PairActivity.kt` in the sample has all of this. In short:

1. Show `gadget.config.dataNotice`, and go on only when the person agrees.
2. Call `gadget.pairing.check()`. It lists what is in the way. For
   `MissingPermissions`, ask Android for exactly the permissions it names. The list is of
   that moment, and nothing tells you when it changes. Call it again when the person comes
   back to your screen, and when Android broadcasts `BluetoothAdapter.ACTION_STATE_CHANGED`:
   just after a boot, Bluetooth may still be starting.
3. Call `gadget.pairing.open()`.
4. Show the state of `gadget.pairing.window`. That is the last window that was
   opened, also after it has ended, so an activity that Android makes again finds it.
   A window that ended with `Paired` stays so when the gadget is unpaired later: only
   `gadget.state` tells whether the gadget is paired.
5. Show `bleName` from `Advertising`. It is the name to choose in the Muse app.

Open the window only when a person at the device asks for it. While it is open,
anyone in Bluetooth range can try to pair, and **the pairing does not prove whose
phone it is**. After pairing, show the name in `GadgetState.Connected`, so that
the person sees whose Muse has the gadget, and offer to unpair.

While the window is open, the device's Bluetooth name is the gadget's. The SDK
puts the old name back afterwards. If the process was killed meanwhile, it does
that when the app next starts.

If a phone does not get through, the window goes back to `Advertising`, and the
phone can try again. The window's `lastFailure` has the reason:

| `PairingFailure` | What happened |
|---|---|
| `NotConfirmed` | The phone left, or waited too long, before the person confirmed in the Muse app. |
| `PhoneLeft`, `TimedOut` | It went no further after that. |
| `NotUnderstood` | It sent something damaged or unexpected. The app may be of another version. |
| `NoNetwork` | Your device was not online. The phone may still be there and try again. |
| `MuseUnreachable` | Muse's servers gave no usable answer. Check the network and the device's clock. |
| `AccessRefused` | Muse's servers refused the access that the phone gave. |
| `NoMuse` | Muse's servers know no Muse to connect to. |
| `NotSaved` | The pairing could not be saved. The storage may be full. |

## The SDK token, and what you owe people

Pass the token to `gadget.sdkToken.set(text)` once. It is kept on the device,
sealed with a key in Android's Keystore. It goes to the phone at pairing and to
Muse. A new token counts only after the gadget is paired again.

Read the [terms](https://gadgets.muse.ai/sdk-terms) yourself; they decide, not
this summary, which was written on 2026-12-25:

- The token is personal to you and for non-commercial use.
- It may be in at most 50 devices that you make available to others.
- It must never be in a device that is sold, or offered publicly or through an
  app store.
- If Meta revokes it, you must remove it from the devices you gave to others.
- **You must tell people, before they pair, what the gadget does with their
  information.** That is what `dataNotice` is for. The SDK requires the text but
  cannot check that you show it, or that it is true.

Never put a token in a repository, in an APK that others can download, or in a
log. Anyone can read a token out of an APK. For a gadget that you build only for
yourself, `GadgetConfig.embeddedSdkToken` can take it from a build property that is
outside your repository.

`sdkToken.state` is a `StateFlow` that tells whether there is a token. It is `Unknown`
until the saved state is read, and then `Missing` or `Present`, with a `fingerprint` that
you can show. It stays `Unknown` as long as that cannot be read, so do not wait for it
alone: `gadget.state` is then `StorageUnavailable`, or `Unreadable` until a `reset()`.

```kotlin
scope.launch {
    gadget.sdkToken.state.collect { if (it == SdkTokenState.Missing) askForTheToken() }
}
```

Whoever holds a paired device can use its pairing until the owner removes the
device in the Muse app.

### Enter the token without a keyboard

A clock or a lamp may have no way to type 48 characters, and the sample's entry points are
in its debug build only. This receiver can be in a release build. Only `adb`, root and
apps of the device's own system have the permission `DUMP`; another app gets it only from
somebody with `adb`. **Do not leave it out: without it any app could send to the
receiver.**

```xml
<receiver android:name=".SetupReceiver" android:exported="true"
    android:permission="android.permission.DUMP" />
```

```kotlin
/** Takes the SDK token from a file that adb puts into the app's folder, and deletes the file. */
class SetupReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val gadget = (context.applicationContext as LampApp).gadget
        val answer = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            answer.resultData = try {
                take(File(context.getExternalFilesDir(null), "sdk-token"), gadget)
            } catch (error: Exception) {
                "failed: ${error.javaClass.simpleName}"         // a message may quote what it failed on
            }
            answer.finish()
        }
    }

    private suspend fun take(file: File, gadget: MuseGadget): String {
        if (!file.exists()) return "put the token into $file"
        val token = file.readText()
        if (!file.delete()) return "failed: delete $file, it still has the token"
        return if (gadget.sdkToken.set(token).await()) "saved: ${gadget.sdkToken.fingerprint}" else "failed: not saved"
    }
}
```

**The token must never be on a command line**, nor in an intent's extras: other programs
can read command lines, shells keep them, and Android may log an intent. So it goes in
through a file. Open the app once after the installation, and then:

```sh
APP=com.example.acmelamp
adb -s SERIAL shell am broadcast -n $APP/.SetupReceiver       # makes the folder, and names the file
adb -s SERIAL shell "umask 077; cat > /sdcard/Android/data/$APP/files/sdk-token" < token.txt
adb -s SERIAL shell am broadcast -n $APP/.SetupReceiver       # data="saved: 48 chars, sha256 1a2b3c4d"
```

Up to Android 10, an app that may read the device's storage can read the file in the
seconds that it is there. The same receiver can open the pairing window on a device
without buttons. Only a person at the device who has read the data notice should send
that.

## Write commands that are safe to run

**The parameters of a command are written by a model. Text that the model has
read, such as a web page or an email, can steer it. Treat every parameter as input
from a stranger.**

- Declare only what may happen at any time, without a person agreeing. Do not
  declare a command that opens a door, spends money, or runs a program or a query
  that it is given.
- Prefer a short list of allowed values to free text. The sample's `lamp.set` takes
  one of seven colour names.
- Check ranges and lengths. The SDK checks only that a parameter is there and has
  its type. An optional one that is `null` counts as absent. `call.int` and
  `call.intOrNull` tell Muse so if a whole number is too large for an `Int`.
- A parameter that you did not declare, such as a misspelt `colour`, does not stop the
  command. Its name, without its value, is in the log and in `call.unknown`. Name it in
  the result, as the sample's `lamp.set` does, or Muse takes it for done. Do not refuse
  the command for it: a later version of Muse may send more than today's.
- Do not build paths, URLs, SQL or shell commands from a parameter.
- Say in the result what happened. Do not put in it what Muse need not know.
- For an error that Muse can correct, throw
  `CommandException("brightness must be from 1 to 100")`, from however deep in your code, or
  return `CommandResult.error` with the text. Both go to Muse as they are.
- Any other exception tells Muse only `command failed`, so that nothing of your app's
  inside gets out. Only one from a getter of `call`, such as `call.int`, tells it more:
  which parameter it was, and why.

Handlers run on a background thread, up to 4 at once, so guard what they share.
After the timeout (30 seconds, unless you set it) the handler's coroutine is
cancelled and Muse is told `timeout`. A blocking call does not notice that.

A result does not survive a lost connection: the command may have run, and Muse
not know it. Prefer commands that can run twice, such as "set to on", to ones that
cannot, such as "toggle".

### Test them

`CommandCall.forTest` makes a call as Muse would, with files as if in Muse's storage. It
needs no gadget and no device, so it works in a plain unit test too. Give your handler a
name of its own instead of writing it into `gadget.command`, and call it:

```kotlin
val call = CommandCall.forTest(
    mapOf("path" to "large.png"),
    files = mapOf("large.png" to ByteArray(9_000_000)),
)
val told = assertThrows(CommandException::class.java) { runBlocking { showPicture(call) } }
assertEquals("the file did not come: the file is over 8 MB", told.message)
```

A handler's `CommandResult` shows its `payload` or its `error`. The call has what the test
gives it: that the parameters are declared, there and of their types is for the SDK to
check, before your handler runs. The sample's `CommandsTest.kt` is an example.

### The guide

`guide` is a text for Muse, in Markdown, of at most 4096 bytes. The SDK answers the
command `device.guide` with it. Say what the device is, what it shows, how its
controls work, and its limits. Leave out what a command's description already says,
how to pair, and everything about a person or a home. `Guide.kt` in the sample is
an example. A guide that goes into this repository has
[stricter rules](../../protocols/DEVICE.md#guides-in-this-repository).

### Files

A handler can read a file from Muse's storage with
`call.files.fetch(path, into, maxBytes)`, into memory or a file. It gives `Ok`,
`Refused` (Muse does not let the gadget read it) or `Failed`. Set `maxBytes` to what
your device can hold, and treat the file as a stranger's too. The sample's
`lamp.show_picture` reads a picture's size before it decodes the picture.

`Failed` has a `reason` in words that you can pass on to Muse, such as "the file is over
8 MB", and a `kind` for your code:

| `FetchFailure` | What to tell Muse, or to do |
|---|---|
| `NotFound`, `BadPath` | The path is wrong. |
| `TooLarge` | It is over your `maxBytes`. A smaller file may do. |
| `Changed`, `NoAnswer` | Trying again may help. |
| `BadAnswer` | Muse's storage had an error, or the SDK did not understand it. |
| `NotSaved` | Your device could not write the file. Its storage may be full. Only for a fetch into a `File`: a stream's own exceptions reach your handler. |
| `CommandOver` | The handler has returned, or its time is over. |

Whether Muse allows this, and for which paths, is up to the server.

## Keep it running

The gadget is connected while your app's process is alive and online. An app that
is always on the screen needs nothing more. For any other, call
`MuseGadgetService.start(context)` while the app is on the screen. This foreground
service keeps the process alive and shows a notification.

`MuseGadgetService.state` tells whether Android refused it. The sample starts the
service only when the gadget is paired, and stops it when it is not.

| Android | What to know |
|---|---|
| 8.1 to 11 | No permission has to be asked for. |
| 12 and later | The service cannot be started from the background, except after a boot or an update of the app. Pairing needs the permission for nearby devices. |
| 13 and later | The notification is shown only if your app declares `POST_NOTIFICATIONS` and the person allows it. The service runs without it. But Lint reports the error `NotificationPermission` until the app declares it, or has `lint { disable += "NotificationPermission" }` in `android`. |
| 14 and later | The service's type needs a permission of its own. The library declares it, with the type `connectedDevice`. `shortService`, `dataSync` and `mediaProcessing` cannot be used: Android ends them after minutes or hours. |

**After a boot or an update**, the service starts if you turn the receiver on:

```xml
<uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
<application>
    <receiver android:name="com.musegadgets.gadget.MuseGadgetBootReceiver"
        android:enabled="true" tools:replace="android:enabled" />
```

If the gadget has no owner, the service ends again as soon as the saved state is
read. Its notification can be seen for a moment, because Android demands one at
once. The same holds when Android starts the service again after it ended your
process. A service that your app started itself runs until you call `stop()`, or until
the process ends.

**If your app has other work for the service,** so that it must run without an owner
too, turn the receiver on and also start the service each time the process starts:

```kotlin
override fun onCreate() {       // of your Application
    super.onCreate()
    // ... make the gadget and start it, as above. Then:
    MuseGadgetService.start(this)
}
```

- **You need both.** After a boot or an update it is the receiver that has Android start
  your process. `start()` tells the SDK that the app wants the service, so that it does
  not end without an owner. That counts even if Android refuses this one start.
- From Android 12 on it may refuse. On Android 16 it does after a boot and an update,
  because `onCreate` runs before the broadcast that allows the start is delivered.
  `MuseGadgetService.state` is then `Refused(InBackground)` for a moment, until the
  receiver has started the service.
  If something else has started your process in the background, such as a job, nothing
  makes up for the refused start. So call `start()` in your activity's `onStart` too. It
  does nothing if the service runs.
- Up to Android 11 the start in `onCreate` is allowed, unless a person or the device's
  maker restricts the app in the background.
- Keep the rest of `onCreate` short. The service must be in the foreground within about 5
  seconds of the call, or Android ends the app.

The receiver does not work before the app was opened once, nor after a person stopped the
app in the settings. After a boot it waits until the device is unlocked.

**Battery:** Android may still end the process, and some makers of devices end apps
more often. If the gadget goes offline when nobody uses the device, exempt the app
from battery optimization in the settings, and look for a setting of the device's
maker. On battery, answers can be late. A gadget that must always answer belongs on
a charger.

### What your app's manifest takes over

| From the library | For | To be rid of it |
|---|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | the link to Muse | needed |
| `BLUETOOTH`, `BLUETOOTH_ADMIN` (to Android 11), `BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT` | pairing | needed; the app asks for the last two before it opens the pairing window |
| `MuseGadgetService`, of the type `connectedDevice`; `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`, `CHANGE_NETWORK_STATE` | life without a screen | remove all four with `tools:node="remove"`, if the app never starts the service |
| `MuseGadgetBootReceiver`, disabled | a start at boot and after an update | does nothing until it is enabled |

App stores ask what a foreground service is for. For another type, give the
service that type with `tools:replace="android:foregroundServiceType"`, and
declare the type's permission.

## States, and what to do

`gadget.state` is a `StateFlow`. `Words.kt` in the sample has a sentence for each.

| `GadgetState` | Meaning | What to do |
|---|---|---|
| `Loading` | The saved state is not read yet. It is the first state. | Wait a moment. |
| `Stopped` | Paired, but not started. | Call `start()` when it should connect. |
| `NotPaired(reason)` | No Muse owns the gadget. The reason tells whether it never had an owner, was unpaired here, was removed in the Muse app, or is no longer accepted. | Offer to pair. |
| `Offline(Network)` | The device is not online. | Nothing; it connects by itself. |
| `Offline(Connection)` | It connects, or will try again shortly. | Nothing. |
| `Offline(Muse)` | The owner's Muse does not answer. It may be asleep, and is asked to wake up. | Nothing. |
| `Offline(Token)` | It waits for a new access token. | Nothing. It can take minutes. |
| `Connected(museName)` | Muse can run commands. | Show the name, but do not log it. |
| `StorageUnavailable` | The saved state cannot be read just now, for example before the first unlock after a boot. | Wait. Do not offer a reset at once: it erases a good pairing. |
| `Unreadable` | The saved state is damaged. | Offer `reset()`, and ask before you call it. |

- `unpair()` forgets the owner and keeps the SDK token. Muse is not told: the owner
  removes the device in the Muse app too. If it returns false, call it again.
- `reset()` erases everything, also the token and the gadget's Bluetooth name.

### When the owner changes

**What your app keeps of an owner's must go when the owner changes.** `NotPaired`
does not tell that: with `open(replace = true)` one owner takes the place of another
without it, and your process may end before it has seen it. Use `gadget.pairingId`. It
is a random id of the pairing, and null when there is none. Store it beside what you
keep, and compare:

```kotlin
scope.launch {
    gadget.pairingId.collect { id ->
        if (id != prefs.getString("pairing_id", null)) {
            eraseWhatTheOwnerLeft()
            prefs.edit().putString("pairing_id", id).commit()    // after the erasing, not before
        }
    }
}
```

- While the gadget cannot tell whether it is paired (`Loading`, `StorageUnavailable`,
  `Unreadable`), the flow gives nothing. So null always means that there is no owner.
- A command that gives out what you keep compares first too: right after a change the
  erasing may still be under way.
- A command that began for the last owner may end after the change. If it stores
  something, read `gadget.pairingId.first()` when it begins and again after it has
  stored. If the two differ, erase what it stored. The sample's `lamp.show_picture`
  does that.

## Troubleshooting

`adb -s SERIAL logcat -s MuseGadget` shows what the SDK does. It contains no tokens,
values of parameters, results or names of people.

| What you see | What to try |
|---|---|
| The phone does not find the gadget | Is the window open, and in the state `Advertising`? Is the phone close, with its Bluetooth on? |
| `BluetoothBusy` does not end | Another app may be advertising. Turn Bluetooth off and on. |
| `CannotAdvertise` or `BluetoothUnsupported` | This device cannot be paired. Use another one. |
| The Muse app says that the SDK token is missing or refuses the gadget | Set your token, then open a new window: a window that is open keeps the token it began with. |
| The window goes back to `Advertising` | `lastFailure` says why. See [Pair it](#pair-it). |
| `Closed(AlreadyPaired)` | Unpair first, or call `open(replace = true)`. Then [the owner changes without `NotPaired`](#when-the-owner-changes). |
| `Refused(InBackground)` from the service | Start it while the app is on the screen. |
| `Refused(Restricted)` from the service | Android runs it without its protection. Look at the app's battery setting. Android 8 and 9 do not tell. |
| It works until the screen is off | Is the service running? Then see the battery settings above. |
| `this process has a gadget already` | Call `MuseGadget.create` once, in `Application.onCreate`. |

## What is tested, and what is not

Tested:

- The protocol, against the Linux client's Python code and its test vectors.
- The library on emulators with Android 8.1 and 16: storage, cryptography, the
  service after a kill, an update and a boot, with an owner and without, and also when
  the app starts it in every `Application.onCreate`.
- Pairing on an emulator with Android 16, with a simulated phone over simulated
  Bluetooth.
- The sample's screens on both emulators, by touch and with a D-pad, upright and
  sideways, at 480x480 and on a tablet's size, with text at up to twice its size.
- The sample on one real device with Android 8.1, with the Muse app on an iPhone and
  the real Muse: pairing, commands, fetching a picture, the return after a lost
  connection, and one rotation of the tokens.
- An app of its own on the same device, for some hours: pairing, commands that fetch
  videos, and updates of the app that keep the pairing.

Not tested:

- The Muse app on an Android phone.
- Any other real Android device, its Bluetooth and its battery management.
- Android 9 to 15. The table above follows Android's documentation there.
- A round screen. The sample has wider margins for one, and nobody has seen them.
- An app that was shrunk with R8, when it runs.

The library does commands, the guide and reading files. It has no chat, voice,
video, camera or firmware updates.

## Change the library

[AGENTS.md](AGENTS.md) has the layout, the rules of the code, the tests and the
dependency checksums.
