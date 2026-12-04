# Changelog

## 2026-12-03 — Intel Bluetooth kexts: cleaned + hardened Release

This release ships exactly two kexts, built as **Release** from the cleaned and
hardened source:

- `IntelBTPatcher.kext` — UUID `50962F3A-B8FF-3BE7-A0D0-A8B40B7AACF5`,
  SHA-256 `98990445dac56a7052614d73cf4387c03d3400cf4033286acd480dece70d1b9b`
- `IntelBluetoothFirmware.kext` — UUID `FB9846D7-9785-3F36-AF53-F0D08734278F`,
  SHA-256 `b6522fe18eaa74524064df4d2e34595cafaf5253d84ba29ae141fc8f592abd94`

Third-party dependencies (Lilu, BlueToolFixup) are referenced, not bundled.

### Security fixes included for the first time (absent from the previous release)

These defects were found in source review and were never part of a shipped
binary; this is the first release that contains the fixes:

- **DDC config load (firmware file parsing):** a malformed length byte (>= 254)
  could cause a stack buffer overflow / unbounded loop. The parser now rejects
  any command length that exceeds the 256-byte command buffer or the remaining
  firmware data.
- **Gen1 command patching:** commands with length 254–255 could write 2 bytes past
  a stack buffer. Remaining-length and buffer-capacity checks added.
- **Async USB completion handler:** short completions could cause a heap
  over-read. The handler now requires a minimum event-header-plus-payload length
  and the descriptor's allocated capacity, and checks the actual read/write
  results before accepting a completion.
- **Gen2 firmware download:** truncated headers, fragments, or boot parameters
  could over-read firmware data. All reads are now bounded by remaining length.
- **Gen3 version TLV parsing:** truncated TLV headers/payloads and per-field
  length mismatches are rejected; the OTP Bluetooth address copy is capped at the
  field size.

### Hardening and guardrails

- **Memory safety:** every firmware/DDC/TLV parse path validates lengths against
  remaining data and destination capacity before reading or copying.
- **USB lifecycle:** an async-completion fence (completion retirement) and
  retire-after-final-wakeup ordering in the interrupt handler prevent
  use-after-free when a device disappears mid-callback. Transport state is
  generation-scoped: a new USB attachment starts a fresh generation, and stale
  pipes/flags/completions from a previous attachment cannot mutate new state.
- **HCI:** event headers are length-checked before indexing; controller readiness
  is only ever reported from successful operations, never fabricated.
- **Bluetooth:** Apple's native USB reacquisition is preserved — the kexts
  facilitate the native path and never build a parallel recovery. No bluetoothd
  patches, no watchdogs/polling, no artificial delays. Full SIP required.

### Known issue — stale Bluetooth after natural (software) sleep

On a wake from *natural/software sleep* where the system Bluetooth daemon
survives, the USB controller re-enumerates and firmware reloads correctly, but
the daemon may not re-initialize its transport, leaving Bluetooth (especially
A2DP audio) stale. Clamshell-lid wakes self-heal automatically in ~17 s.
**Workaround:** toggle Bluetooth off then on in System Settings, or run
`killall bluetoothd` in Terminal for a faster reset. Wi-Fi is unaffected.

### Credits

- Based on [OpenIntelWireless/IntelBluetoothFirmware](https://github.com/OpenIntelWireless/IntelBluetoothFirmware) (zxystd).
- Requires [Lilu](https://github.com/acidanthera/Lilu) and [BlueToolFixup](https://github.com/acidanthera/BlueToolFixup) (acidanthera).
- Wi-Fi side: [OpenIntelWireless/itlwm](https://github.com/OpenIntelWireless/itlwm) and [laobamac's itlwm / AirportItlwm](https://github.com/laobamac/itlwm).
- The transport generation-validity principle (retire per-attachment state on USB
  re-enumeration) follows the "laobamac method" — credited to
  [laobamac](https://github.com/laobamac), see
  [this itlwm PR diff](https://github.com/laobamac/itlwm/pull/11/changes/234093f2bb5e501612980e67d98d4ed51f9adb86..0038fe7237faa863258df292f04be2bb2b42c5ee).
  Inspiration only — no code borrowed.
