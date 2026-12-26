// -itlscandiag (on with itlawdlsched=3): what each of macOS's scans asked for and what came of it, to find where a
// network the broadcast scans list goes missing from the scan by name that a join starts (an iPhone hotspot that
// shows under Instant Hotspot but "couldn't be found", 2026-11-28). Per scan: the request (type, the length of the
// name asked for, the channels), then per channel the beacons and probe responses the driver heard while the scan
// ran, the ones passed to macOS as results, and how many of each carried the name asked for. A broadcast scan is
// matched against the name of the last scan by name, so the same network can be followed across both kinds.
// Only lengths and counts are kept, never a name. Measurement only; nothing here changes a scan or a frame.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifdef KERNEL
#include <libkern/libkern.h>   // snprintf
#else
#include <stdio.h>
#endif

namespace ItlAWDL {

struct ScanDiag {
    static constexpr unsigned kChannels = 197;   // channel numbers 0-196
    static constexpr unsigned kRing = 8;          // finished scans kept as text
    static constexpr unsigned kLine = 384;

    // The scan in progress.
    bool active;
    uint32_t id;               // driver's count of scan requests
    uint32_t type, startMs;
    uint8_t ssidLength;        // of this request (0 = broadcast)
    uint8_t requestedChannels; // 0 = all
    uint8_t channels[32];      // bitmap, as the request carries it
    uint8_t name[32];          // what results are matched against (this request's name, else the last one asked for)
    uint8_t nameLength;
    uint16_t heard[kChannels], heardMatch[kChannels], passed[kChannels], passedMatch[kChannels];
    uint32_t heardOther, passedOther;   // channel numbers out of range

    // The last asked-for name, kept across scans.
    uint8_t lastName[32];
    uint8_t lastNameLength;

    char ring[kRing][kLine];
    uint32_t ringNext;

    void begin(uint32_t requestId, uint32_t requestType, const uint8_t *ssid, size_t ssidLen,
               const uint8_t *channelBitmap, bool restricted, uint32_t nowMs) {
        active = true;
        id = requestId;
        type = requestType;
        startMs = nowMs;
        ssidLength = uint8_t(ssidLen > 32 ? 32 : ssidLen);
        if (ssidLength && ssid) {
            memcpy(lastName, ssid, ssidLength);
            lastNameLength = ssidLength;
        }
        memcpy(name, lastName, sizeof(name));
        nameLength = lastNameLength;
        requestedChannels = 0;
        memset(channels, 0, sizeof(channels));
        if (restricted && channelBitmap) {
            memcpy(channels, channelBitmap, sizeof(channels));
            for (unsigned c = 1; c < kChannels; ++c)
                if (channels[c / 8] & (1U << (c % 8)))
                    ++requestedChannels;
        }
        memset(heard, 0, sizeof(heard));
        memset(heardMatch, 0, sizeof(heardMatch));
        memset(passed, 0, sizeof(passed));
        memset(passedMatch, 0, sizeof(passedMatch));
        heardOther = passedOther = 0;
    }

    bool matches(const uint8_t *ssid, size_t length) const {
        return nameLength && ssid && length == nameLength && !memcmp(ssid, name, nameLength);
    }

    // The SSID element of a beacon or probe response (802.11 header, then 12 fixed bytes, then elements).
    static bool frameSsid(const uint8_t *frame, size_t length, const uint8_t **ssid, size_t *ssidLen) {
        if (!frame || length < 24 + 12 + 2)
            return false;
        size_t at = 24 + 12;
        while (at + 2 <= length) {
            const uint8_t id = frame[at], len = frame[at + 1];
            if (at + 2 + len > length)
                return false;
            if (id == 0) {
                if (len > 32)
                    return false;
                *ssid = frame + at + 2;
                *ssidLen = len;
                return true;
            }
            at += 2 + size_t(len);
        }
        return false;
    }

    // A beacon or probe response the driver received while the scan ran (before any rule drops it).
    void noteHeard(unsigned channel, const uint8_t *frame, size_t length) {
        if (!active)
            return;
        if (channel >= kChannels) {
            ++heardOther;
            return;
        }
        if (heard[channel] != 0xffff)
            ++heard[channel];
        const uint8_t *ssid = nullptr;
        size_t ssidLen = 0;
        if (frameSsid(frame, length, &ssid, &ssidLen) && matches(ssid, ssidLen) && heardMatch[channel] != 0xffff)
            ++heardMatch[channel];
    }

    // A result passed to macOS while the scan ran.
    void notePassed(unsigned channel, const uint8_t *ssid, size_t ssidLen) {
        if (!active)
            return;
        if (channel >= kChannels) {
            ++passedOther;
            return;
        }
        if (passed[channel] != 0xffff)
            ++passed[channel];
        if (matches(ssid, ssidLen) && passedMatch[channel] != 0xffff)
            ++passedMatch[channel];
    }

    // Ends the scan and keeps one line: "#id t<type> n<name length> ch<count or all> <ms>ms st<status>:
    // c<channel> h<heard>/<matching> p<passed>/<matching> ...", channels with nothing heard or passed left out,
    // channels that carried the name first.
    void finish(int32_t status, uint32_t nowMs) {
        if (!active)
            return;
        active = false;
        char *line = ring[ringNext % kRing];
        ++ringNext;
        size_t used = size_t(snprintf(line, kLine, "#%u t%u n%u%s ch%s%u %ums st%d:", id, type, ssidLength,
                                      ssidLength ? "" : (nameLength ? " (last name)" : ""),
                                      requestedChannels ? "" : "all", requestedChannels,
                                      nowMs >= startMs ? nowMs - startMs : 0, status));
        if (requestedChannels && requestedChannels <= 6)   // the asked-for channels, when few
            for (unsigned c = 1; c < kChannels && used < kLine; ++c)
                if (channels[c / 8] & (1U << (c % 8)))
                    used += size_t(snprintf(line + used, kLine - used, " [%u]", c));
        for (unsigned pass = 0; pass < 2; ++pass)
            for (unsigned c = 1; c < kChannels && used < kLine; ++c) {
                const bool named = heardMatch[c] || passedMatch[c];
                if ((pass == 0) != named || (!heard[c] && !passed[c]))
                    continue;
                used += size_t(snprintf(line + used, kLine - used, " c%u h%u/%u p%u/%u", c, heard[c], heardMatch[c],
                                        passed[c], passedMatch[c]));
            }
        if ((heardOther || passedOther) && used < kLine)
            snprintf(line + used, kLine - used, " other h%u p%u", heardOther, passedOther);
    }

    // The last kRing scans, oldest first, separated by "; ".
    size_t text(char *out, size_t size) const {
        if (!out || !size)
            return 0;
        out[0] = 0;
        size_t used = 0;
        const uint32_t count = ringNext < kRing ? ringNext : kRing;
        for (uint32_t i = 0; i < count && used + 1 < size; ++i) {
            const char *line = ring[(ringNext - count + i) % kRing];
            used += size_t(snprintf(out + used, size - used, "%s%s", i ? "; " : "", line));
            if (used >= size) {
                used = size - 1;
                break;
            }
        }
        return used;
    }
};

}   // namespace ItlAWDL
