#pragma once
#include "AWDLBlockAck.hpp"
namespace ItlAWDL {
// One bounded challenger; no firmware operations or allocation in receive context.
struct PeerHandoff {
    static constexpr uint64_t requestLifetimeUS = 2000000;
    static constexpr uint64_t minimumIdleUS = 3000000;
    AddbaRequest request{};
    bool valid = false;
    uint64_t seenUS = 0;
    int generation = -1;
    uint32_t listener = 0, epoch = 0;
    void clear() { valid = false; }
    bool current(uint64_t now, int gen, uint32_t token, uint32_t owner) const {
        return valid && now >= seenUS && now - seenUS <= requestLifetimeUS &&
            generation == gen && listener == token && epoch == owner;
    }
    bool note(const AddbaRequest &incoming, uint64_t now, int gen, uint32_t token, uint32_t owner) {
        if (!incoming.immediate || incoming.tid >= 8) return false;
        if (current(now, gen, token, owner) && memcmp(request.peer, incoming.peer, 6)) return false;
        request = incoming; seenUS = now; generation = gen; listener = token; epoch = owner; valid = true;
        return true;
    }
    bool canRetire(uint64_t now, uint64_t lastData, bool queued, bool controlBusy) const {
        return lastData && now >= lastData && now - lastData >= minimumIdleUS && !queued && !controlBusy;
    }
};

// One slot as the handoff sees it: its station, whether frames wait for it or control work is in flight, and when
// it last heard from or sent to its peer.
struct HandoffSlotView {
    bool added = false, queued = false, busy = false;
    uint64_t lastUS = 0;
};

// With every usable slot taken, the slot that gives way to a newcomer: of the slots that may retire (canRetire), the
// one whose peer has been quiet the longest; the lower slot on a tie, so with one slot it is slot 0 as before.
// -1 when no slot may retire. Before beta.2 only slot 0 was ever looked at, so with several slots an idle device in
// a later slot kept its station while a newcomer was turned away.
inline int idlestHandoffSlot(const PeerHandoff &handoff, const HandoffSlotView *slots, unsigned count, uint64_t now) {
    int chosen = -1;
    for (unsigned i = 0; slots && i < count; ++i) {
        const HandoffSlotView &s = slots[i];
        if (!s.added || !handoff.canRetire(now, s.lastUS, s.queued, s.busy))
            continue;
        if (chosen < 0 || s.lastUS < slots[chosen].lastUS)
            chosen = int(i);
    }
    return chosen;
}
}
