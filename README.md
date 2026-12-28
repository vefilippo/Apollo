# Apollo for opossum.play

This is a Windows game-streaming host that **receives your microphone from the client**. You can play on the streaming PC from another room or another device, and use voice chat in games or talk on calls there. Your voice arrives on the host as a normal Windows microphone.

It is a fork of **[Apollo](https://github.com/ClassicOldSong/Apollo)** by ClassicOldSong, itself built on Sunshine. Everything Apollo does, this build does too. It adds microphone passthrough, file transfer, a speed test, and fixes for Windows, AMD GPUs and the installer. It works with [opossum.play](https://github.com/vefilippo/opossum-play) in the browser and with the Pheme apps. See [Where this build comes from](#where-this-build-comes-from).

## What this build adds

- **Microphone passthrough.** It accepts the client's Opus microphone stream, decodes it, and plays it into the Steam Streaming Microphone driver. Host apps then select *Microphone (Steam Streaming Microphone)*. The stream survives reconnects and audio-device changes, and is on by default (`stream_mic`). It also unmutes the Steam playback endpoint if Windows left it muted, and uses a 16-bit format.
- **Encrypted microphone (AES-GCM).** Microphone packets must be authenticated and encrypted, with a counter nonce and a replay window. Plaintext and older CBC microphone packets are refused.
- **Fast start on virtual displays.** If Windows desktop capture loses access while the display itself is unchanged, only the capture is re-created, not the whole capture and encoder pipeline. The first frame of a new capture is always used. This fixes 10–60 s of black screen (cursor only) at stream start, seen with the virtual display in a GPU-partitioned Hyper-V VM.
- **AMD RDNA4 fix.** It is built against FFmpeg 8.0, which fixes the AMF encoder probe hang on RX 9000-series GPUs ([ClassicOldSong/Apollo#1588](https://github.com/ClassicOldSong/Apollo/issues/1588)).
- **Speed test for Pheme.** Paired clients with the *View* permission can measure the connection from the host: Pheme's *Speed Test* gets a one-time ticket over the HTTPS port, then Apollo sends UDP test traffic (iperf3 protocol, at most 100 Mbit/s for 10 s, one test at a time) on base port + 22 and Pheme reports loss, jitter, round trip and a recommended bitrate. On by default (`speed_test`); with UPnP on, the port is opened on the router too.
- **File transfer.** Clients that support it can browse this PC and copy files to and from it while they are streaming, with the rights of the logged-in Windows user and never as administrator. Existing files are never replaced or deleted. **Off by default** (`file_transfer`, on the *Network* tab), and each client also needs the *File Upload* or *File Download* permission.
- **Global commands for built-in apps.** The global prep and pause/resume commands (`global_prep_cmd`, `global_state_cmd`) also run for the built-in *Virtual Display* app, as they do for apps in `apps.json`.
- **Installer fixes.**
  - ViGEmBus (controllers) installs silently, with no extra window or reboot prompt.
  - The SudoVDA virtual display driver installs from a local build.
  - Upgrading no longer loses `ApolloService`.

Pair it with a **Pheme** client to send your microphone:

- [Pheme](https://github.com/vefilippo/pheme) for Windows and macOS.
- [Pheme for Android](https://github.com/vefilippo/pheme-android).

Upstream Artemis, Moonlight and other clients still work for video, audio and input. They just don't send a microphone.

## Download

| Platform | File | Notes |
|---|---|---|
| Windows 10/11 x64 | `Apollo-for-opossum.play-X.Y-setup.exe` from [Releases](https://github.com/vefilippo/Apollo/releases) | Needs Steam installed, which provides the Steam Streaming Microphone driver. |

**Coming from Apollo?** Install over it. Your configuration, apps and paired clients are kept. Apollo itself shows the version as `0.4.6.<commit>`, where 0.4.6 is the Apollo version this build is based on; each release's notes name its commit. Releases up to `v0.4.6-mic.7` had the name "Apollo 0.4.6 + mic passthrough".

## Microphone setup

1. Install Steam on the host, if it isn't there already.
2. On the client, turn on microphone streaming. In Pheme, choose the input device under *Settings → Audio*.
3. On the host, pick *Microphone (Steam Streaming Microphone)* as the microphone in your game or voice app.

If the voice sounds loud and distorted, lower the level of *Microphone (Steam Streaming Microphone)* in Windows Sound settings: 100% on that slider is +30 dB of gain, and about 53% is 0 dB. For details and debugging, see [docs/remote_microphone.md](docs/remote_microphone.md).

## Network

With the default base port 47989:

- TCP 47984, 47989, 48010, 48011
- UDP 47998–48001 (48001 is the microphone), 48011
- 48011 (TCP and UDP) is the speed test; turn it off with `speed_test = disabled`.

Never expose 47990 (the web UI) to the internet.

## Using Apollo

The rest works as in upstream Apollo:

- **Virtual display.** Each client gets its own SudoVDA virtual display, matched to its resolution and frame rate, with a fixed identity so Windows remembers its settings. Remove other virtual display tools to avoid conflicts.
- **Permissions.** The first client you pair gets full permissions. Later clients can only view streams and list apps until you grant them more, for example *Launch Apps*, *Mouse Input* or *Keyboard Input*. *File Upload* and *File Download* only work with `file_transfer` on; before you turn it on, check on the *PIN* page which clients have them, because the first client already does. A client that may upload can also place programs that start with Windows, so allow *File Upload* only for devices you trust. See the [permission system wiki page](https://github.com/ClassicOldSong/Apollo/wiki/Permission-System).
- **Dual GPU laptops.** Set *Adapter Name* to the dGPU and enable *Headless mode* in the *Audio/Video* tab, then restart.
- **HDR.** Needs Windows 11 23H2 or later (24H2 recommended). How good it looks depends mostly on the client. See the [notes on HDR](https://github.com/ClassicOldSong/Apollo/issues/164).
- **More help.** The upstream wiki covers [multiple instances](https://github.com/ClassicOldSong/Apollo/wiki/How-to-start-multiple-instances-of-Apollo), the [FAQ](https://github.com/ClassicOldSong/Apollo/wiki/FAQ) and the [Stuttering Clinic](https://github.com/ClassicOldSong/Apollo/wiki/Stuttering-Clinic). General configuration follows [Sunshine's documentation](https://docs.lizardbyte.dev/projects/sunshine).

## Building

This build is made on Windows with MSYS2 (UCRT64). See [docs/building.md](docs/building.md) for the packages to install. Then:

```sh
git submodule update --init --recursive
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
ninja -C build
cd build && cpack -G NSIS   # installer in build/cpack_artifacts
```

Two setup details:

- Run the build with `MSYS2_PATH_TYPE=inherit`, so the web UI build can find Node.js.
- Use Git for Windows as `GIT_EXECUTABLE`.

## Where this build comes from

This build is the latest step in a chain of open-source projects:

1. **[Sunshine](https://github.com/LizardByte/Sunshine)** by [LizardByte](https://github.com/LizardByte) is the base: capture, encoding, the GameStream-compatible protocol, input and the web UI.
2. **[Apollo](https://github.com/ClassicOldSong/Apollo)** by [ClassicOldSong](https://github.com/ClassicOldSong) added the SudoVDA virtual display, per-client permissions, clipboard sync, server commands and more. **This build was forked from Apollo's `master` branch at commit `adc5c5a0` (21 May 2026).** That is after tag v0.4.8, but the project version there is still 0.4.6, which is why this build reports 0.4.6.
3. **Microphone passthrough** comes from [logabell](https://github.com/logabell)'s Apollo pull request [#1428](https://github.com/ClassicOldSong/Apollo/pull/1428). That pull request was merged here and then hardened. logabell also wrote [moonlight-qt-mic](https://github.com/logabell/moonlight-qt-mic), the client side that Pheme's microphone capture started from.
4. **This build** adds AES-GCM microphone encryption, the reconnect and device-recovery work, the capture fix for virtual displays, the AMD RDNA4 fix, the installer fixes and a stricter check of the client's certificate when pairing.

Thanks also to the [Moonlight Team](https://github.com/moonlight-stream) for the streaming protocol and clients, and to [Nefarius](https://github.com/nefarius) for ViGEmBus.

This is an independent fork. It isn't affiliated with or supported by the projects above. Please report problems with this build [here](https://github.com/vefilippo/Apollo/issues), not to them.

## License

GPL v3. See [LICENSE](LICENSE).
