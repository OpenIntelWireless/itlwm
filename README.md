# itlwm

**Patches to the original itlwm Kernel Extension to allow it loading in macOS 26 with AppleVTD enabled and supporting Airdrop when loading AirportItlwm kext in Sequoia and Tahoe**

This fork enables itlwm loading with AppleVTD enabled in macOS Tahoe and Airportitlwm kexts loading in Tahoe and Sequoia without root patches and with AppleVTD enabled. The fork kext binaries also allow bi-directional Airdrop support in Tahoe and Sequoia. Patching is based on and testing being done using a AX201 wifi chip and the AX210 wifi chip below, but other Intel WiFi card families should work with the fork kexts, except for BE200.

https://a.co/d/0hY4N3fQ EDUP PCIE WiFi 6E Card AX210 Bluetooth 5.2 AX5400M 802.11ax Tri-Band 6G/5.8G/2.4GHz Heat Sink 6dBi Antenna PCI-E Wireless Network Cards for Desktop PC Support Windows 11/10 64-bit. Since the WiFi card I have is not currently for sale, you can try another Intel WiFi from the same seller that appears to be very similar:
https://a.co/d/0eSV7HVj

**Kexts you can find in this fork:**

1. itlwm with AppleVTD support in macOS Tahoe
2. AirportItlwm with AppleVTD and Airdrop support in macOS Tahoe and Sequoia without root patching
3. IntelBTPatcher with Airdrop support in macOS Tahoe and Sequoia
   
A lot of credits to [laobamac](https://github.com/laobamac) who enhanced Aiportitlwm to support loading in macOS Tahoe and Sequoia with AppleVTD enabled. I leveraged his implementation of IOMMU / DMA enabling AppleVTD in Airportitlwm to enhance my initial implementation of itlwm with AppleVTD enabled, and to YBronst for creating the first iteration of this downstream repository, generating the initial patches and builds attempting to allow AppleVTD enabling with this kext and sharing it with me to continue the development. 

Kudos to [retropineaple](https://github.com/retropineaple) for enabling Airdrop in Intel wifi+bluetooth cards. I integrated the code from [ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm) into this fork to build and release from this fork the necessary `AirportItlwm.kext` and `IntelBTPatcher.kext` builds for Sequoia and Tahoe with Airdrop support for the benefit of all community users. I tested Airdrop in my AX210 transferring files from my iPhone to my hackintosh and viceversa, and it works and gets better and faster with every new release. The current integration is maintained in the `airdrop-master-integration` branch.

**This fork builds the Bluetooth advertising kext as `IntelBTPatcher.kext` from the `IntelBTPatcher/` source folder.**

**What you need to enable Airdrop under latest release**

| Kext | Where from | Notes |
| --- | --- | --- |
| `AirportItlwm.kext` | This repository, Tahoe, Sequoia or Sonoma build | 
| `IntelBTPatcher.kext` | This repository, Tahoe, Sequoia or Sonoma build | Lets macOS start Bluetooth LE advertising on an Intel controller |
| `Lilu.kext` | [acidanthera/Lilu](https://github.com/acidanthera/Lilu) | Tested with 1.7.2 |
| `IntelBluetoothFirmware.kext` | [OpenIntelWireless/IntelBluetoothFirmware](https://github.com/OpenIntelWireless/IntelBluetoothFirmware) | Tested with 2.5.1 |
| `BlueToolFixup.kext` | [acidanthera/BrcmPatchRAM](https://github.com/acidanthera/BrcmPatchRAM) | Tested with 2.7.3 |

For more details about AirDrop support you can refer to the original fork, [ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm) 

## OpenCore setup

All of this goes on the EFI.

1. **Kexts:** in `EFI/OC/Kexts`, add `AirportItlwm.kext` and `IntelBTPatcher.kext` from latest release.

2. **`Kernel` → `Add`:** keep this order, so each kext comes after what it depends on.

   | Order | BundlePath | ExecutablePath | Notes |
   | --- | --- | --- | --- |
   | 1 | `Lilu.kext` | `Contents/MacOS/Lilu` | |
   | 2 | `IntelBluetoothFirmware.kext` | `Contents/MacOS/IntelBluetoothFirmware` | |
   | 3 | `BlueToolFixup.kext` | `Contents/MacOS/BlueToolFixup` | `MinKernel` 21.0.0 |
   | 4 | `IntelBTPatcher.kext` | `Contents/MacOS/IntelBTPatcher` | `MinKernel` 21.0.0. After BlueToolFixup, so it can undo BlueToolFixup's patches for APFS's check too (#62) |
   | 5 | `AirportItlwm.kext` | `Contents/MacOS/AirportItlwm` |

   **Recommended:** limit `AirportItlwm.kext` and `IntelBTPatcher.kext` to their macOS version with `MinKernel` and `MaxKernel`, so a stick moved to another macOS doesn't load the wrong build:

   | Build | `MinKernel` | `MaxKernel` |
   | --- | --- | --- |
   | Tahoe | 25.0.0 | 25.99.99 |
   | Sequoia | 24.0.0 | 24.99.99 |
   | Sonoma | 23.4.0 | 23.99.99 |

As a reminder, when you use BluetoolFixup or IntelBTUnified kexts, you will need to set the following NVRAM variables through your bootloader for at least Intel Bluetooth to work:

7C436110-AB2A-4BBB-A880-FE41995C9F82:
bluetoothExternalDongleFailed — 00

7C436110-AB2A-4BBB-A880-FE41995C9F82:
bluetoothInternalControllerInfo — 0000000000000000000000000000

It is recommended to do it through OpenCore NVRAM section.

You can look at my sample config file to see how the above entries are set up
 
https://github.com/jzrodriguez98/MSI-Z590-A-Pro-macOS-26/blob/main/OC/config.plist

3. **Boot arguments:** add the flags listed below to `boot-args` under `NVRAM` → `Add` → `7C436110-AB2A-4BBB-A880-FE41995C9F82`. Keep your existing arguments. Because OpenCore only writes NVRAM keys listed under `Delete`, check that `boot-args` is listed there for the same GUID.

4. **Validate:** `plutil -lint config.plist`, and `ocvalidate` if you have it.

**Airdrop Support Boot flags**

This integration follows ForbiddenItlwm 0.7.0-beta.4 (upstream commit `d11dfc9`), retaining the beta.1–beta.3 AirDrop, Instant Hotspot, lid-wake and standard Intel LAR changes. Beta.4 adds optional `-itlwmrfkillpower` reporting for hardware airplane/RF-kill switches, improves `-btleadvirklist` so BLE mice and keyboards using their public address can reconnect, and adds Tahoe 26.7.4 build 25G424 to the verified-build list. Its AirDrop changes also add short guard interval support on 80 MHz and clean up failed AWDL queue setup. `-btleadv` remains the only required boot argument for AirDrop and enables this fork’s `IntelBTPatcher.kext`. `-btleadvirklist`, `-btleadvlocalkeys`, `-itlwmrfkillpower`, and the other listed flags are optional. The upstream beta.4 was tested on Tahoe 26.7.1 with AX211; Sequoia binaries and relevant Bluetooth patterns were checked offline, so treat Sequoia hardware results as unverified. See the [beta.4 release notes](https://github.com/retropineaple/ForbiddenItlwm/releases/tag/v0.7.0-beta.4).

**Selected ForbiddenItlwm 0.8.0-alpha.2 fixes (hand-ported subset).** On top of beta.4 this fork carries the alpha.2 core fixes that apply to AX200-and-older-family cards and to the AirDrop path. It is a subset, not full alpha.2 parity: the Continuity Camera chain, Meteor Lake support, the opt-in BSS A-MSDU TX path and the iwm (AC 9461/9560/8260) AWDL backend are not included. Ported changes:

- **Firmware start:** the firmware "alive" wait is 3 seconds and a failed start is retried up to 2 more times. If it still fails, the PCI device gets the I/O Registry properties `ItlwmFirmwareStartFailures` and `ItlwmFirmwareStartError`.
- **Block Ack:** Block Ack errors are isolated per session (iwx and iwm), and duplicate-frame tracking is reset on every join.
- **Scan watchdog (iwm):** a stuck scan is detected and reported in the `ItlwmScanStuck` property.
- **AirDrop:** DELBA is sent for dropped AWDL sessions, channel sequences are tracked per device, the peer schedule is trusted only when valid, and short AirDrop packets can use Block Ack.
- **Verified-build list:** adds 23J643 (14.8.10) and 24H350 (15.8.5) for Sonoma/Sequoia and 25G5511b (26.7.5 beta) for Tahoe, next to 25G429 and 25G450.
- **Default changes:** WPA3 is now on by default in `AirportItlwm` (see below), and the driver's debug logging is off by default (see "Debug and logging flags").

**Upstream tested boot-args set for ForbiddenItlwm 0.7.0-beta.4 (Tahoe test system; see the release notes above for Sequoia status)**

Add all of these to `boot-args`, on one line, separated by spaces:

```
-btleadv -btleadvnodupfilter -itlawdlamsdurx -itlawdlamsdutx -btleadvlocalkeys -btleadvirklist
```
`-itlwmwpa3` is no longer part of this line: in the `AirportItlwm` builds (Tahoe, Sequoia) WPA3 is on by default. Add `-itlwmnowpa3` only if you want WPA3 turned off. The `itlwm` (HeliPort) build still needs `-itlwmwpa3` to enable WPA3.
**Important:** -btleadv boot arg is mandatory; if not added the IntelBTPatcher kext will not work.

Optional behaviors: use `-btleadvlocalkeys -btleadvirklist` together for the Instant Hotspot Bluetooth path (requires `-btleadv`; upstream tested on Tahoe; Sequoia/Sonoma hardware results are unverified). `-btleadvirklist` also enables the beta.4 IRK handling used by some BLE mice/keyboards that reconnect with a public address. `-itlwmrfkillpower` makes macOS report Wi-Fi as off while a hardware airplane/RF-kill switch is on (Tahoe and Sequoia builds; off by default). `itlwm_cc=<CC>` sets only the country macOS uses and must name the country where you are physically located. `-itlwmlidwake` opts into earlier Wi-Fi recovery after opening the lid. `-itlwmnowpa3` disables the default-on WPA3 in `AirportItlwm`. These flags are not required for ordinary AirDrop. For beta.4 bug reports, add `itlawdlsched=3 -itllog` (diagnostics only).

What each boot flag does:

**Experimental flags introduced since ForbiddenItlwm 0.7.0-beta.1 and until 0.7.0-beta.4 related merged commits**

| Flag | Effect | Try it if |
| --- | --- | --- |
| `-btleadvnodupfilter` | The Mac notices the iPhone's Bluetooth changes at once | Everyone. Remove it before a macOS update, like -btleadv |
| `-itlwmrfkillpower` | Reports Wi-Fi as off in macOS while the hardware airplane/RF-kill switch is on (Tahoe and Sequoia); off by default | Your laptop has such a switch |
| `-itlawdlamsdurx` | Accepts packed frames (A-MSDU) from Apple devices sending to the Mac | You'd like to compare iPhone → Mac speed with and without it |
| `-itlawdlamsdutx` | **New**: the Mac packs two packets into one frame when it sends to a device that agreed to it | You'd like to compare Mac → iPhone speed with and without it |
| `-itlwmwpa3` | Joins WPA3 networks (SAE with H2E) in the `itlwm` (HeliPort) build, where it is opt-in. **Not needed in `AirportItlwm`**, where WPA3 is on by default | You use the `itlwm` build and your network uses WPA3 |
| `-itlwmnowpa3` | **New**: turns WPA3 off in `AirportItlwm` (on by default there). WPA2 joins then behave as before | Your router has trouble with WPA3 or WPA2/WPA3 transition mode, or you want to compare |
| `-btleadvlocalkeys -btleadvirklist` |	 Instant Hotspot: join the iPhone's hotspot from the Wi-Fi menu. Use both together. From this beta, -btleadvirklist also lets Bluetooth mice and keyboards that reconnect with their public address back in | You use Instant Hotspot. Tested on Tahoe; on Sequoia and Sonoma, please report

**Note**
If you are using IntelBTUnified.kext from  [laguillo](https://github.com/laguillo/IntelBTUnified) to replace IntelBluetoothFirmware.kext and BlueToolFixup.kext and will be loading the IntelBTPatcher.kext that you obtain from this fork, you need to add -ibtupatchoff to your boot args. This boot flag	disables only the IntelBTPatcher part (the HCI hook that sends the random BLE address) of IntelBTUnified. 

**Debug and logging flags (off by default)**

Driver debug output used to be on by default, which logged a line for every firmware command and every transmitted frame and could slow Wi-Fi down. It is now off unless you ask for it. Leave these flags off in normal use.

| Flag | Effect |
| --- | --- |
| `-itlwmdebug` | Turns on the driver's debug (DPRINTF) output at level 1, for both the AX (iwx) and the older (iwm) families |
| `itlwm_debug=<n>` | Same, with an explicit debug level `<n>` (takes precedence over `-itlwmdebug`) |
| `-itlwmtxlog` | Logs one line per transmitted frame (the rate chosen) and per rate update (AX cards). Very chatty; only for TX rate investigations |

Error-path messages and the existing `-itllog` and `-itlawdl*` diagnostics are unchanged. For bug reports, use `-itlwmdebug` together with `-itllog`.

**Existing AirDrop flags retained in the ForbiddenItlwm 0.7.0-beta.4 integration**

| Flag | Effect |
| --- | --- |
| `-btleadv` | **Mandatory:** Turns IntelBTPatcher on, so `bluetoothd` can start Bluetooth LE advertising on the Intel controller. `-btleadvoff` turns it off again |
| `-itlawdlcoexprobe` | Adds a second firmware context, the AWDL listener, beside the normal Wi-Fi station |
| `-itlawdliface` | Tells macOS the card can do AWDL and creates the `awdl0` interface |
| `-itlawdlnativeup` | Accepts the requests that let macOS's AWDL peer manager start |
| `-itlawdlcoexrx` | Hands the AWDL frames the listener hears to macOS |
| `-itlawdlcoextx` | Gives the listener its own firmware station and queue, and sends macOS's AWDL sync frames from it |
| `-itlawdlcoexmulti` | Puts the listener on its own channel (149 at 80 MHz when allowed, else 6). The firmware time-shares the radio between it and the station |
| `-itlawdlcoexdata` | Carries AirDrop's data through the listener, both ways |
| `-itlawdlmitx` | Sends macOS's own AWDL announcement (its name and services) in the sync frames. Only on verified macOS builds: `ItlwmAWDLMiState` says `on`, `off` or `blocked: build not verified` |
| `-itlawdlelicit` | Adds the extra AWDL fields Apple devices expect: election parameters, channel sequence and HT capabilities |
| `-itlawdlcaps` | Reports two spatial streams and VHT to macOS and to peers, so the iPhone uses 80 MHz two-stream rates |
| `-itlawdlsvcmerge` | Merges macOS's service records into the announcement frames, which helps discovery |
| `-itlawdlawsync` | Times idle sync frames to the iPhone's availability windows |
| `itlawdlintcoal=4` | Shorter interrupt coalescing for the listener, for lower latency |
| `-itlawdlcoexbatx` | Outbound Block Ack and firmware aggregation. This is what makes Mac → iPhone fast |
| `-itlawdlcoexpeerpause` | Pauses the iPhone's firmware queue while its schedule has it away, so frames aren't wasted |
| `-itlawdlcoexbatrace` | Records Block Ack events in the I/O Registry for bug reports. Diagnostic only, cheap |
| `itlawdltxqueue=4096` | Size of the driver's own transmit queue for `awdl0` |

**Optional flags**

| Flag | Effect |
| --- | --- |
| `itlawdltxpool=N` | Size of the `awdl0` transmit packet pool, 896 to 8192. Default 2048. Below that, long Mac → iPhone transfers can stall |
| `-itlawdlanybuild` | Starts AirDrop on a macOS build the driver hasn't verified. **Risk of a kernel panic.** Only for testing a new build, from a USB stick. It doesn't override the check of Apple's AWDL function table |
| `itlawdlbtcoex=1` | Firmware Bluetooth coexistence mode 1. Fixed choppy Bluetooth audio during AirDrop on an older test build. Before 0.5.1 it only took effect in the monitor test mode |
| `-itlawdlsamples` | Publishes raw frame samples in the I/O Registry for debugging. **They can hold device names and addresses.** Never share them publicly, and don't leave the flag on |
| `-itlawdlpeerhandoff` | When all peer stations are occupied, lets the least-recently-active peer yield a slot to a new device | You regularly use AirDrop with many nearby Apple devices |
| `-itlawdlnocachestations` | Turns off station lifecycle tracking based on macOS's AWDL peer cache; diagnostic/comparison use | Troubleshooting a peer-cache issue |

**Comparison flags**

These restore earlier behaviour, for A/B testing only. Leave them off.

| Flag | Effect |
| --- | --- |
| `-itlawdlcoexnogate` | Turns off the send gate, which holds frames for the iPhone while its schedule has it away |
| `-itlawdlcoexcalwait` | Waits for a 300-frame calibration of the iPhone's schedule instead of assuming it straight away |
| `-itlawdlsameband` | Test (0.5.2): while the Mac's Wi-Fi is on 2.4 GHz, keep the listener on channel 6 instead of 149, so the radio doesn't time-share across bands. For setups where Wi-Fi keeps dropping with `-itlawdlcoexmulti` (#16) |
| `-itlawdlbaaskshared` | Test (0.5.3, #24): when the Mac's Wi-Fi is on the listener's own channel, send Block Ack requests without waiting for the iPhone's window. `ITLAWDLCoexBaAsksShared` counts them. From 0.5.4 it also works without `-itlawdlcoexmulti` |
| `-itlawdlhideinfra` | Test (0.5.3, #24): leave the Mac's Wi-Fi network and channel out of AirDrop's sync frames. `ItlwmAWDLSyncInfraStripped` counts the frames changed |
| `-itlawdlnosharedba` | Turns off block ack when the listener shares your Wi-Fi's channel (without `-itlawdlcoexmulti`), as before 0.5.4 |
| `itlawdlpooltype=N` | AirDrop packet pool type: 0 (quantum, Tahoe's default) or 1 (packet, the default on Sequoia and Sonoma from 0.5.1). Sequoia doesn't create `awdl0` with 0 |
| `-itlawdlcoexnoorder` | Lets short frames overtake a paused aggregate queue, as older builds did |
| `-itlawdlcoexbarefill`, `-itlawdlcoexawhold`, `-itlawdlcoexbafilterhyst`, `-itlawdlcoexawsync0` | Older experiments. No gain was measured |

**Don't use**

- **`-itlawdlcoexlowlat`** is disabled in this build and ignored. On the AX211 the firmware rejected the low-latency command, and normal Wi-Fi went down with it.
- **The dedicated-mode test flags:** `-itlawdlrx` and the flags that build on it (`-itlawdlqueue`, `-itlawdl6`, `-itlawdloneshot`, `-itlawdlsyncprobe` and the other train and probe flags, `-itlawdlch149`, `itlawdlcc=`). They put the card in monitor mode, so normal Wi-Fi is down. They are kept for development.
- **Country overrides.** `itlwm_cc=<CC>` sets the stated country macOS uses; the card continues to learn and enforce its regulatory country through standard Intel LAR. Use only the country where you are physically located. This is not a channel-unlock flag.

For more details about boot-args enabling AirDrop support you can refer to the original fork, [ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm)


# An Intel Wi-Fi Adapter Kernel Extension for macOS, based on the OpenBSD Project

## Upstream itlwm Repository Documentation

We highly recommend exploring our documentation before using this Kernel Extension:

- [Intro](https://OpenIntelWireless.github.io/itlwm)
- [Compatibility](https://openintelwireless.github.io/itlwm/Compat)
- [FAQ](https://openintelwireless.github.io/itlwm/FAQ)

## Download

[![Download from https://github.com/OpenIntelWireless/itlwm/releases](https://img.shields.io/github/v/release/OpenIntelWireless/itlwm?label=Download)](https://github.com/OpenIntelWireless/itlwm/releases)

## Questions and Issues

Check out our [FAQ Page](https://openintelwireless.github.io/itlwm/FAQ) for more info.

If you have other questions or feedback, feel free to [![Join the chat at https://gitter.im/OpenIntelWireless/itlwm](https://badges.gitter.im/OpenIntelWireless/itlwm.svg)](https://gitter.im/OpenIntelWireless/itlwm?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge).

We only accept bug reports in GitHub Issues, before opening an issue, you're recommended to reconfirm it with us on [Gitter](https://gitter.im/OpenIntelWireless/itlwm); once it's confirmed, please use the provided issue template.

## Credits

- [Acidanthera](https://github.com/acidanthera) for [MacKernelSDK](https://github.com/acidanthera/MacKernelSDK)
- [Apple](https://www.apple.com) for [macOS](https://www.apple.com/macos)
- [AppleIntelWiFi](https://github.com/AppleIntelWiFi) for [Black80211-Catalina](https://github.com/AppleIntelWiFi/Black80211-Catalina)
- [ErrorErrorError](https://github.com/ErrorErrorError) for UserClient bug fixes
- [Intel](https://www.intel.com) for [Wireless Adapter Firmwares](https://www.intel.com/content/www/us/en/support/articles/000005511/network-and-io/wireless.html) and [iwlwifi](https://wireless.wiki.kernel.org/en/users/drivers/iwlwifi)
- [Linux](https://www.kernel.org) for [iwlwifi](https://wireless.wiki.kernel.org/en/users/drivers/iwlwifi)
- [mercurysquad](https://github.com/mercurysquad) for [Voodoo80211](https://github.com/mercurysquad/Voodoo80211)
- [OpenBSD](https://openbsd.org) for [net80211, iwn, iwm, and iwx](https://github.com/openbsd/src)
- [pigworlds](https://github.com/OpenIntelWireless/itlwm/commits?author=pigworlds) for DVM devices support, MIRA bug fixes, and Tx aggregation for MVM Gen 1 devices
- [rpeshkov](https://github.com/rpeshkov) for [black80211](https://github.com/rpeshkov/black80211)
- [usr-sse2](https://github.com/usr-sse2) for implementing the usage of Apple RSN Supplicant and bug fixes
- [zxystd](https://github.com/zxystd) for developing [itlwm](https://github.com/OpenIntelWireless/itlwm)
- [laobamac](https://github.com/laobamac) for improving Aiportitlwm to support loading in macOS Tahoe and Sequoia with AppleVTD enabled [itlwm](https://github.com/laobamac/itlwm)
- [YBronst](https://github.com/YBronst) for creating the first iteration of this downstream repository, generating the initial patches and builds attempting to allow AppleVTD enabling with this kext and sharing it with me to continue the development.
- [kgp](https://github.com/kgp-macPro) for developing a solution to use Airportitlwm kext with AppleVTD enabled supported by YBronst which was studied and leveraged to kickstart this repository
- [deeveedee](https://github.com/deeveedee-git) for contributing to the first release by updating the code to fix a race condition and enabling AX201 kext support.
- [retropineaple](https://github.com/retropineaple) for enabling Airdrop in Intel wifi+bluetooth cards in [ForbiddenItlwm](https://github.com/retropineaple/ForbiddenItlwm)
- OpenAI ChatGPT: research and architecture collaboration, evidence analysis, test strategy, draft patches, independent source review and technical documentation.
- Anthropic Claude: research and architecture collaboration, evidence analysis, test strategy, draft patches, and independent source review.

## Acknowledgements

- [@penghubingzhou](https://github.com/startpenghubingzhou)
- [@Bat.bat](https://github.com/williambj1)
- [@iStarForever](https://github.com/XStar-Dev)
- [@stevezhengshiqi](https://github.com/stevezhengshiqi)
- [@DogAndPot](https://github.com/DogAndPot) for providing resources and help for system configuration
- [@Daliansky](https://github.com/Daliansky) for providing Wi-Fi cards
