// -btleadvirklist (experimental; Tahoe, Sequoia and Sonoma): the paired devices' identity keys (IRKs) reach the controller.
//
// On a real Mac, bluetoothd gives each paired LE device's IRK to its Broadcom controller with the vendor command
// 0xFCE9 ("LE meta", sub-op 0x02 add, 0x03 remove, 0x04 clear), and the controller then recognises an iPhone
// behind its private address, so a connect to the iPhone's identity address (Instant Hotspot's BLE link) works.
// bluetoothd treats an Intel controller as THIRD_PARTY_DONGLE: its vendor table stays empty and the add, remove
// and clear wrappers return 0xE11 without sending anything. With this flag, IntelBTPatcherPatches.hpp's irkList patches
// point those three wrappers at the Broadcom functions, and IntelBTPatcher translates the 0xFCE9 commands into the
// standard ones the Intel controller knows: LE Add/Remove/Clear Resolving List (0x2027/0x2028/0x2029), LE Set
// Privacy Mode (0x204e, Device Privacy Mode so peers advertising with their identity address are not dropped) and,
// once the first device is in the list, LE Set Address Resolution Enable (0x202d). The vendor command itself never
// reaches the controller: bluetoothd's request carries the final standard command (or HCI_Read_Local_Version_Information
// 0x1001 when no real command goes out), whose Command Complete is rewritten into the 0xFCE9 one bluetoothd waits for.
// Payloads (bluetoothd 25G241 _BCM_LEMetaAddIrk
// 0x1001a835a, _BCM_LEMetaRemoveIrk 0x1001a85b3, _BCM_LEMetaClearIrk 0x1001a876a; addresses already reversed into
// HCI byte order by bluetoothd):
//   add    FCE9 len=24: 02 | IRK[16] | type | addr[6]
//   remove FCE9 len=8:  03 | type | addr[6]
//   clear  FCE9 len=1:  04
// Kernel-free: tests/btleadv_irk.cpp includes this header on the host.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace BTLEAdv {

enum : uint16_t { kOpVendorLeMeta = 0xfce9, kOpReadLocalVersion = 0x1001, kOpResolvingAdd = 0x2027,
                  kOpResolvingRemove = 0x2028, kOpResolvingClear = 0x2029, kOpResolutionEnable = 0x202d,
                  kOpPrivacyMode = 0x204e, kOpHciReset = 0x0c03 };
enum : uint8_t { kIrkSubAdd = 0x02, kIrkSubRemove = 0x03, kIrkSubClear = 0x04 };
enum : uint8_t { kPrivacyModeNetwork = 0x00, kPrivacyModeDevice = 0x01 };
enum : uint8_t { kEvtCommandComplete = 0x0e };
// What a vendor command became. kind 0: not one of ours (forward unchanged).
// kIrkSkip: valid add with an all-zero peer IRK (nothing to resolve; answered with success without sending).
enum : uint8_t { kIrkNone = 0, kIrkAdd = 1, kIrkRemove = 2, kIrkClear = 3, kIrkUnknown = 4, kIrkSkip = 5 };

struct IrkTranslation {
    uint8_t kind;
    uint8_t command[3 + 39];        // the standard command, HCI layout: opcode (LE), length, parameters
    size_t length;                  // 0 for kIrkUnknown / kIrkSkip (nothing to send)
    uint8_t privacyCommand[3 + 8];  // LE Set Privacy Mode (0x204e, Device Privacy Mode) paired with kIrkAdd
    size_t privacyLength;           // 11 for kIrkAdd, 0 otherwise
};

inline uint16_t hciOpcode(const uint8_t *cmd, size_t len) { return len >= 2 ? uint16_t(cmd[0] | cmd[1] << 8) : 0; }
inline bool isZeroIrk(const uint8_t *irk) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 16; ++i)
        acc |= irk[i];
    return acc == 0;
}

// Translates one HCI command from bluetoothd. Anything that isn't a complete 0xFCE9 IRK sub-op is kIrkNone, except
// a 0xFCE9 with another sub-op or a short payload, which is kIrkUnknown: it must not reach the Intel controller
// either (0xFCxx is Intel's own vendor range), and bluetoothd gets an "unsupported" completion for it.
inline IrkTranslation translateIrkCommand(const uint8_t *cmd, size_t len) {
    IrkTranslation t {};
    if (!cmd || len < 3 || hciOpcode(cmd, len) != kOpVendorLeMeta)
        return t;
    const size_t plen = cmd[2];
    t.kind = kIrkUnknown;
    if (plen < 1 || len < 3 + plen)
        return t;
    const uint8_t *p = cmd + 3;
    switch (p[0]) {
    case kIrkSubAdd:
        if (plen != 24)
            return t;
        // Local IRK is always zero: an all-zero peer IRK cannot resolve any RPA and wastes a resolving-list slot.
        if (isZeroIrk(p + 1)) {
            t.kind = kIrkSkip;
            return t;
        }
        // LE Add Device To Resolving List: peer identity type, peer identity address, peer IRK, local IRK.
        // The local IRK stays zero: the Mac's own address handling is bluetoothd's, unchanged.
        t.command[0] = uint8_t(kOpResolvingAdd & 0xff);
        t.command[1] = uint8_t(kOpResolvingAdd >> 8);
        t.command[2] = 39;
        t.command[3] = p[17] ? 1 : 0;
        memcpy(t.command + 4, p + 18, 6);
        memcpy(t.command + 10, p + 1, 16);
        memset(t.command + 26, 0, 16);
        t.length = 3 + 39;
        // Bluetooth 5.x controllers default new resolving-list entries to Network Privacy Mode (0x00), which
        // silently drops advertisements using the peer's Identity Address (e.g. BLE mice with a Public address).
        // Device Privacy Mode (0x01) accepts both RPAs and the peer's Identity Address (Core Spec Vol 6 Part B 4.7).
        t.privacyCommand[0] = uint8_t(kOpPrivacyMode & 0xff);
        t.privacyCommand[1] = uint8_t(kOpPrivacyMode >> 8);
        t.privacyCommand[2] = 8;
        t.privacyCommand[3] = t.command[3];
        memcpy(t.privacyCommand + 4, t.command + 4, 6);
        t.privacyCommand[10] = kPrivacyModeDevice;
        t.privacyLength = 3 + 8;
        t.kind = kIrkAdd;
        return t;
    case kIrkSubRemove:
        if (plen != 8)
            return t;
        t.command[0] = uint8_t(kOpResolvingRemove & 0xff);
        t.command[1] = uint8_t(kOpResolvingRemove >> 8);
        t.command[2] = 7;
        t.command[3] = p[1] ? 1 : 0;
        memcpy(t.command + 4, p + 2, 6);
        t.length = 3 + 7;
        t.kind = kIrkRemove;
        return t;
    case kIrkSubClear:
        if (plen != 1)
            return t;
        t.command[0] = uint8_t(kOpResolvingClear & 0xff);
        t.command[1] = uint8_t(kOpResolvingClear >> 8);
        t.command[2] = 0;
        t.length = 3;
        t.kind = kIrkClear;
        return t;
    default:
        return t;
    }
}

// The command sent in the vendor command's place when nothing real goes out (kIrkSkip, kIrkUnknown, or failed send),
// and LE Set Address Resolution Enable(1) sent on the first add.
static const uint8_t kIrkMarker[3] = {uint8_t(kOpReadLocalVersion & 0xff), uint8_t(kOpReadLocalVersion >> 8), 0};
static const uint8_t kIrkEnable[4] = {uint8_t(kOpResolutionEnable & 0xff), uint8_t(kOpResolutionEnable >> 8), 1, 1};

// If event is the Command Complete of expectedOpcode, rewrites it in place into 0xFCE9's with the given status,
// sets *matched (if non-null) to true, and returns the new length (6); otherwise returns length unchanged.
// num_hci_command_packets is kept.
inline size_t rewriteIrkMarker(uint8_t *event, size_t length, uint8_t status, bool *matched = nullptr,
                               uint16_t expectedOpcode = kOpReadLocalVersion) {
    if (matched)
        *matched = false;
    if (!event || length < 6 || event[0] != kEvtCommandComplete || event[1] < 4)
        return length;
    if (uint16_t(event[3] | event[4] << 8) != expectedOpcode)
        return length;
    event[1] = 4;
    event[3] = uint8_t(kOpVendorLeMeta & 0xff);
    event[4] = uint8_t(kOpVendorLeMeta >> 8);
    event[5] = status;
    if (matched)
        *matched = true;
    return 6;
}

// The status of a Command Complete for one of the standard commands this sends, or -1.
inline int irkCompletionStatus(const uint8_t *event, size_t length, uint16_t opcode) {
    if (!event || length < 6 || event[0] != kEvtCommandComplete || event[1] < 4)
        return -1;
    return uint16_t(event[3] | event[4] << 8) == opcode ? event[5] : -1;
}

// The answers bluetoothd is owed, oldest first: one per 0xFCE9 request, each given back by its marker's Command
// Complete. A slot is reserved before the standard command goes out, because the controller can answer that
// command before the sending thread gets back. Its own Command Complete then sets the slot's status, so bluetoothd
// hears the controller's answer (0x0c Command Disallowed, say), not just that the USB transfer went through.
// The controller answers in order, so the oldest slot still waiting is the one a resolving-list completion belongs
// to. A slot with no command to wait for (unknown sub-op, failed send) is settled by the sender. Each clear starts
// a new generation, so a sender holding a slot from before it can't touch the new ones.
struct IrkMarkerQueue {
    static constexpr uint8_t kCap = 16;
    uint8_t status[kCap];
    uint16_t expectedOp[kCap];  // completion opcode rewritten into 0xFCE9 (0x202d, 0x204e, 0x2028, 0x2029, or 0x1001)
    bool waiting[kCap];         // its standard command's own Command Complete hasn't arrived
    bool useOwnStatus[kCap];    // true when the rewritten completion itself carries bluetoothd's status (0x2028/0x2029)
    uint8_t head, count;
    uint32_t generation;
    uint32_t refused, missed;   // non-zero answers passed on; markers answered before their command's completion
};
struct IrkMarkerSlot {
    int index;                  // -1: queue full
    uint32_t generation;
};

inline IrkMarkerSlot reserveIrkMarker(IrkMarkerQueue &q, bool waitForCommand,
                                      uint16_t expectedOp = kOpReadLocalVersion, bool useOwnStatus = false) {
    if (q.count >= IrkMarkerQueue::kCap)
        return {-1, q.generation};
    const int index = (q.head + q.count) % IrkMarkerQueue::kCap;
    q.status[index] = 0x00;
    q.expectedOp[index] = expectedOp;
    q.waiting[index] = waitForCommand;
    q.useOwnStatus[index] = useOwnStatus;
    ++q.count;
    return {index, q.generation};
}

// The sender's own answer for its slot (0x1f when the command couldn't be sent, 0x11 for an unknown sub-op).
inline void settleIrkMarker(IrkMarkerQueue &q, IrkMarkerSlot slot, uint8_t status, uint16_t expectedOp = 0) {
    if (slot.index < 0 || slot.generation != q.generation)
        return;
    q.status[slot.index] = status;
    q.waiting[slot.index] = false;
    q.useOwnStatus[slot.index] = false;
    if (expectedOp)
        q.expectedOp[slot.index] = expectedOp;
}

// If event is the Command Complete of the oldest queued request's final command, rewrites it in place into
// 0xFCE9's (carrying either the stored status or, when useOwnStatus is set, event[5] itself), pops the slot,
// updates refused/missed, sets *matched = true, and returns 6; otherwise returns length unchanged.
inline size_t rewriteIrkQueueHead(IrkMarkerQueue &q, uint8_t *event, size_t length, bool *matched = nullptr) {
    if (matched)
        *matched = false;
    if (!q.count || !event || length < 6 || event[0] != kEvtCommandComplete || event[1] < 4)
        return length;
    const uint8_t idx = q.head;
    if (uint16_t(event[3] | event[4] << 8) != q.expectedOp[idx])
        return length;
    const uint8_t answer = q.useOwnStatus[idx] ? event[5] : q.status[idx];
    if (!q.useOwnStatus[idx] && q.waiting[idx])
        ++q.missed;
    else if (answer)
        ++q.refused;
    q.head = uint8_t((q.head + 1) % IrkMarkerQueue::kCap);
    --q.count;
    event[1] = 4;
    event[3] = uint8_t(kOpVendorLeMeta & 0xff);
    event[4] = uint8_t(kOpVendorLeMeta >> 8);
    event[5] = answer;
    if (matched)
        *matched = true;
    return 6;
}

// A Command Complete of LE Add/Remove/Clear Resolving List: its status goes to the oldest waiting slot. Returns the
// status, or -1 if the event isn't one of those or no slot waits (a completion this didn't ask for).
inline int noteIrkCommandCompletion(IrkMarkerQueue &q, const uint8_t *event, size_t length) {
    int status = irkCompletionStatus(event, length, kOpResolvingAdd);
    if (status < 0)
        status = irkCompletionStatus(event, length, kOpResolvingRemove);
    if (status < 0)
        status = irkCompletionStatus(event, length, kOpResolvingClear);
    if (status < 0)
        return -1;
    for (uint8_t i = 0; i < q.count; ++i) {
        const int index = (q.head + i) % IrkMarkerQueue::kCap;
        if (q.waiting[index]) {
            q.status[index] = uint8_t(status);
            q.waiting[index] = false;
            return status;
        }
    }
    return -1;
}

// Whether an event read needs looking at for -btleadvirklist. Every slot is reserved before its command goes out and
// leaves the queue only when its marker's completion arrives, so with the queue empty no event can be an answer this
// waits for, and the read passes through without its buffer being touched (#62: with the flag on, every Bluetooth
// event used to be wired, copied and checked, also with no IRK command anywhere near).
inline bool irkWantsEvents(const IrkMarkerQueue &q) { return q.count != 0; }

// The marker's completion arrived: the oldest slot's answer, removed from the queue. False if none is pending.
inline bool takeIrkMarker(IrkMarkerQueue &q, uint8_t &status) {
    if (!q.count)
        return false;
    status = q.status[q.head];
    if (q.waiting[q.head])
        ++q.missed;
    else if (status)
        ++q.refused;
    q.head = uint8_t((q.head + 1) % IrkMarkerQueue::kCap);
    --q.count;
    return true;
}

// The marker for the newest slot couldn't be sent: no completion will come for it.
inline void dropIrkMarker(IrkMarkerQueue &q, IrkMarkerSlot slot) {
    if (slot.index < 0 || slot.generation != q.generation || !q.count)
        return;
    if ((q.head + q.count - 1) % IrkMarkerQueue::kCap == slot.index)
        --q.count;
}

inline void clearIrkMarkers(IrkMarkerQueue &q) {
    q.head = 0;
    q.count = 0;
    ++q.generation;
}

}  // namespace BTLEAdv
