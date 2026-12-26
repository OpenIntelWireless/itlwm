// SPDX-License-Identifier: GPL-2.0-or-later
// A firmware scan that never reports its end (#170, AC 9560). The driver took every later scan for the one still
// running, so the network list stayed empty. The driver's watchdog counts the seconds here, stops such a scan and
// starts the next one.
#pragma once
#include <stdint.h>

namespace ItlScanWatch {

constexpr int kForegroundSeconds = 20;   // macOS gives up on a scan after the same time
constexpr int kBackgroundSeconds = 30;   // split into short visits, a full background scan can take about 20 s
constexpr int kSettleSeconds = 2;        // lets the firmware report the stopped scan before the next one starts

struct Watch {
    int left = 0;            // seconds until the running scan counts as stuck, 0 without one
    int settle = 0;          // seconds until the next scan after a stop, 0 otherwise
    bool startDue = false;
    bool replacement = false;   // the running scan replaces a stopped one
    uint32_t stopped = 0, background = 0, errors = 0, restarted = 0, finished = 0;

    void begin(bool bg) {
        left = bg ? kBackgroundSeconds : kForegroundSeconds;
        replacement = !bg && (settle || startDue);
        settle = 0;
        startDue = false;
        restarted += replacement;
    }
    // True when a replacement scan ended normally, so the counts changed.
    bool end() {
        const bool news = replacement;
        finished += news;
        left = 0;
        replacement = false;
        return news;
    }
    // Once a second. True when the driver has something to do: stop the scan, or start the next one (startDue).
    bool second(bool scanning) {
        if (!scanning) {
            left = 0;
            if (settle && --settle == 0)
                return startDue = true;
            return false;
        }
        settle = 0;
        return left && --left == 0;
    }
    bool stuck() const { return !left; }
    void stop(bool bg, bool failed) {
        ++stopped;
        background += bg;
        errors += failed;
        replacement = startDue = false;
        settle = bg || failed ? 0 : kSettleSeconds;
    }
    void reset() {
        left = settle = 0;
        startDue = replacement = false;
    }
};

}
