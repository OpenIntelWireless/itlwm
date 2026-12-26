// -itlawdlframedump (diagnostic, off by default; on with itlres bit 0x2): the last few AWDL action frames we built
// (MI/PSF, from macOS's template plus our sync parameters) and the last few we heard, as raw bytes in the registry
// (ITLAWDLFrameDumpTx, ITLAWDLFrameDumpRx), for tools/compat/awdl_frame_dump.py. For the 2026-11-27 stalls: after
// the iPhone woke, it logged our frames as "SyncErrors(8), SameTree=No" and didn't adopt us as master although our
// metric was higher; IO80211's checks read fields of the sync parameters and election TLVs, so the two sides' frames
// are compared byte by byte. Measurement only: nothing here changes a frame.
// The frames hold MAC addresses and the device names in service TLVs: local diagnosis only (the decoder prints
// addresses shortened and skips service contents).
// All callers run in the driver's workloop gate (the frame builder checks inGate, the receive path and the publish
// timer run there), so no lock.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace ItlAWDL {

constexpr size_t kFrameDumpBytes = 640;     // an MI with services is ~300-600 bytes; longer frames are cut
constexpr unsigned kFrameDumpEntries = 8;
constexpr uint64_t kFrameDumpGapUS = 100000;  // at most ten a second per direction
constexpr size_t kFrameDumpHeader = 8;      // per entry: u32 uptime ms, u16 stored length, u8 channel, u8 cut

// Our own frames (-itlawdlframedump, 2026-11-29): every one we build, whole, so a poller reading the registry
// every couple of seconds (tools/compat/awdl_frame_capture.py) has all of them. The iPhone logged "AWDL AF parse
// error for peer <Mac> reason=1" on 3 of several hundred of our frames and then didn't post us as a peer for
// minutes; the bad frame has to be found among the rest.
constexpr unsigned kFrameDumpTxEntries = 64;
constexpr size_t kFrameDumpTxBytes = 1600;   // longer than any AWDL action frame we build
constexpr unsigned kFrameDumpBadEntries = 4;  // the last frames that failed frameTlvProblem, kept apart

template <size_t Bytes> struct BasicFrameDumpEntry {
    uint32_t ms;
    uint16_t length;
    uint8_t channel;
    uint8_t cut;
    uint8_t bytes[Bytes];
};

template <unsigned Entries, size_t Bytes> struct BasicFrameDump {
    static constexpr unsigned kEntries = Entries;
    static constexpr size_t kBytes = Bytes;
    BasicFrameDumpEntry<Bytes> entry[Entries];
    uint32_t next;       // entries written so far (the ring index is next % Entries)
    uint64_t lastUS;     // when the last one was kept (0 = none)
    uint32_t skipped;    // frames not kept because of the gap
};
using FrameDumpEntry = BasicFrameDumpEntry<kFrameDumpBytes>;
using FrameDump = BasicFrameDump<kFrameDumpEntries, kFrameDumpBytes>;
using FrameDumpTx = BasicFrameDump<kFrameDumpTxEntries, kFrameDumpTxBytes>;
using FrameDumpBad = BasicFrameDump<kFrameDumpBadEntries, kFrameDumpTxBytes>;

// Keeps a copy of one frame if `gapUS` has passed since the last kept one (0 = keep every frame). Returns whether
// it was kept.
template <unsigned Entries, size_t Bytes>
inline bool frameDumpNote(BasicFrameDump<Entries, Bytes> &d, uint64_t nowUS, const uint8_t *data, size_t length,
                          uint8_t channel, uint64_t gapUS = kFrameDumpGapUS)
{
    if (!data || !length)
        return false;
    if (gapUS && d.lastUS && nowUS >= d.lastUS && nowUS - d.lastUS < gapUS) {
        ++d.skipped;
        return false;
    }
    BasicFrameDumpEntry<Bytes> &e = d.entry[d.next % Entries];
    const size_t keep = length < Bytes ? length : Bytes;
    memcpy(e.bytes, data, keep);
    e.ms = uint32_t(nowUS / 1000);
    e.length = uint16_t(keep);
    e.channel = channel;
    e.cut = keep < length ? 1 : 0;
    ++d.next;
    d.lastUS = nowUS ? nowUS : 1;
    return true;
}

// After a kept frame's header bytes were changed just before sending (phy TX time, sync TLV channel): the newest
// entry gets the same first `prefix` bytes, when it holds that frame (same source and sequence number).
template <unsigned Entries, size_t Bytes>
inline bool frameDumpRestampLast(BasicFrameDump<Entries, Bytes> &d, const uint8_t *data, size_t length,
                                 size_t prefix = 47)
{
    if (!data || !d.next || length < 24 || prefix > Bytes)
        return false;
    BasicFrameDumpEntry<Bytes> &e = d.entry[(d.next - 1) % Entries];
    if (e.length < 24 || memcmp(e.bytes + 10, data + 10, 6) || memcmp(e.bytes + 22, data + 22, 2))
        return false;
    size_t n = prefix < length ? prefix : length;
    if (n > e.length)
        n = e.length;
    memcpy(e.bytes, data, n);
    return true;
}

// Oldest first: per entry the 8-byte header (little endian) then the stored bytes. Returns the bytes written;
// entries that don't fit whole are left out.
template <unsigned Entries, size_t Bytes>
inline size_t frameDumpSerialize(const BasicFrameDump<Entries, Bytes> &d, uint8_t *out, size_t capacity)
{
    const uint32_t count = d.next < Entries ? d.next : Entries;
    size_t used = 0;
    for (uint32_t i = d.next - count; i != d.next; ++i) {
        const BasicFrameDumpEntry<Bytes> &e = d.entry[i % Entries];
        if (used + kFrameDumpHeader + e.length > capacity)
            break;
        out[used + 0] = uint8_t(e.ms);
        out[used + 1] = uint8_t(e.ms >> 8);
        out[used + 2] = uint8_t(e.ms >> 16);
        out[used + 3] = uint8_t(e.ms >> 24);
        out[used + 4] = uint8_t(e.length);
        out[used + 5] = uint8_t(e.length >> 8);
        out[used + 6] = e.channel;
        out[used + 7] = e.cut;
        memcpy(out + used + kFrameDumpHeader, e.bytes, e.length);
        used += kFrameDumpHeader + e.length;
    }
    return used;
}

// An AWDL action frame (802.11 action to AWDL's BSSID, Apple's vendor category): PSF (subtype 0) or MI (3).
inline bool frameDumpIsSync(const uint8_t *f, size_t length)
{
    return length >= 32 && f[0] == 0xd0 && f[24] == 0x7f && f[25] == 0x00 && f[26] == 0x17 && f[27] == 0xf2 &&
        f[28] == 0x08 && (f[30] == 0 || f[30] == 3);
}

// The TLV structure an AWDL receiver walks in one of our sync frames: TLVs from byte 40, each a type, a little-endian
// 16-bit length and that many bytes. 0 when it is sound; else why not: 1 a TLV runs past the frame's end, 2 bytes left
// over after the last TLV (fewer than a TLV header), 3 a second sync parameters (4), election (5), channel sequence
// (18) or election v2 (24) TLV, 4 a channel sequence that isn't the 41 bytes every peer sends. *offset (optional) is
// where the problem starts. Only structure: a frame passing this can still hold a value a peer rejects.
inline unsigned frameTlvProblem(const uint8_t *f, size_t length, size_t *offset = nullptr)
{
    if (offset)
        *offset = 0;
    if (!f || length < 40)
        return 1;
    bool seen4 = false, seen5 = false, seen18 = false, seen24 = false;
    size_t at = 40;
    while (at < length) {
        if (offset)
            *offset = at;
        if (length - at < 3)
            return 2;
        const uint8_t type = f[at];
        const size_t count = size_t(f[at + 1]) | size_t(f[at + 2]) << 8;
        if (count > length - at - 3)
            return 1;
        bool *seen = type == 4 ? &seen4 : type == 5 ? &seen5 : type == 18 ? &seen18 : type == 24 ? &seen24 : nullptr;
        if (seen) {
            if (*seen)
                return 3;
            *seen = true;
        }
        if (type == 18 && count != 41)
            return 4;
        at += 3 + count;
    }
    if (offset)
        *offset = 0;
    return 0;
}

}  // namespace ItlAWDL
