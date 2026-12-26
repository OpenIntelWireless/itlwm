#pragma once
// How long the card's firmware gets to report that it is running, and how often its first start is tried.
// iwlwifi waits 2 seconds (MVM_UCODE_ALIVE_TIMEOUT) and tries a failed start twice more (IWL_MAX_INIT_RETRY). The
// first start happens once, while the driver attaches: a card that missed it had no Wi-Fi until the next boot. Seen
// on an AX200 in 2 of 7 boots, with a limit of 1 second and no second try (PR #194).

namespace FirmwareStart {

constexpr unsigned kAliveTimeoutMs = 3000;
constexpr unsigned kExtraTries = 2;

// `tries` counts the starts made so far, the failed one included. `gone` is true when the device was detached or
// reset meanwhile: then whoever did that owns the card, and starting it again would race with them.
constexpr bool tryAgain(int error, unsigned tries, bool gone) {
    return error != 0 && !gone && tries <= kExtraTries;
}

}  // namespace FirmwareStart
