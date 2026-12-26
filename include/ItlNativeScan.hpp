// Native Sonoma scan requests. No join credentials or kernel pointers are retained.
#ifndef ITL_NATIVE_SCAN_HPP
#define ITL_NATIVE_SCAN_HPP
#include <stdint.h>
#include <stddef.h>
#include <string.h>
namespace ItlNativeScan {
constexpr size_t ListCountOffset = 0x1314;
constexpr size_t ListOffset = 0x1318;
constexpr size_t ListStride = 0x38;
constexpr size_t NativeSize = 0x1590;
struct Ssid { uint8_t length; uint8_t bytes[32]; };
struct Request {
    Ssid ssids[10];
    uint8_t count;
    uint8_t channels[32];
    bool restricted;
    bool active;
};
inline uint32_t read32(const uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
// IO80211ScanManager::startScan (23J631, 0x1595a7) forwards the original
// apple80211_scan_data. Its validator reads count at +0x1314 (0x158f25).
// These are NOT the WCL request offsets. A list entry is 0x38 bytes.
inline bool decode(const void *buffer, size_t length, Request &out) {
    if (!buffer || length < 0x48) return false;
    const auto *p = static_cast<const uint8_t *>(buffer);
    const uint32_t type = read32(p + 0x34), count = read32(p + 0x44);
    const uint32_t singleLength = read32(p + 0x10);
    if (read32(p) != 1 || (type != 1 && type != 2 && type != 3 && type != 4 && type != 9) ||
        singleLength > 32 || count > 400 || length < 0x48 + size_t(count) * 12)
        return false;
    Request candidate = {};
    candidate.active = type != 2 && type != 3;
    candidate.restricted = count != 0;
    if (type == 9) {
        if (length < NativeSize) return false;
        const uint32_t names = read32(p + ListCountOffset);
        if (!names || names > 10) return false;
        for (uint32_t i = 0; i < names; ++i) {
            const uint8_t *entry = p + ListOffset + size_t(i) * ListStride;
            const uint32_t size = read32(entry + 4);
            if (read32(entry) != 1 || !size || size > 32) return false;
            candidate.ssids[i].length = uint8_t(size);
            memcpy(candidate.ssids[i].bytes, entry + 8, size);
        }
        candidate.count = uint8_t(names);
    } else if (singleLength) {
        candidate.count = 1;
        candidate.ssids[0].length = uint8_t(singleLength);
        memcpy(candidate.ssids[0].bytes, p + 0x14, singleLength);
    }
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *entry = p + 0x48 + size_t(i) * 12;
        const uint32_t channel = read32(entry + 4), flags = read32(entry + 8);
        if (!channel || channel > 196 || (flags & 0x2000) ||
            ((flags & 8) && channel > 14) || ((flags & 16) && channel <= 14)) continue;
        candidate.channels[channel / 8] |= uint8_t(1U << (channel % 8));
    }
    out = candidate;
    return true;
}
inline bool selected(const Request &request, unsigned channel) {
    return !request.restricted || (channel < 256 &&
        (request.channels[channel / 8] & (1U << (channel % 8))));
}
inline uint32_t ssidMask(const Request &request) {
    if (!request.active) return 0;
    return (1U << (request.count ? request.count : 1)) - 1;
}
// All accesses belong to the HAL command gate. A timed-out scan retains its
// firmware UID until terminal completion, so a late event cannot finish a new one.
struct State {
    Request request;
    uint32_t sequence;
    uint32_t uid;
    int result;
    bool pending;
    bool submitted;
    bool completed;
    bool draining;
    uint32_t begin(const Request &value) {
        request = value;
        sequence = (sequence % 0xffffffU) + 1;
        uid = sequence << 8; // scan type 0, unique sequence in the firmware UID
        result = 0; pending = true; submitted = completed = draining = false;
        return uid;
    }
    bool busy() const { return pending || draining; }
    bool owns(uint32_t value) const { return value && value == uid && (pending || draining); }
    void finish(int error) { result = error; completed = true; pending = false; }
    void cancel(int error) {
        draining = submitted;
        finish(error);
    }
    void reset(int error) { draining = submitted = false; if (pending) finish(error); uid = 0; }
};
}
#endif
