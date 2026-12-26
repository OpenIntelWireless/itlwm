// What the listener keeps for one AWDL peer it exchanges data with: its firmware station, receive Block Ack
// sessions, send agreement and aggregate queue, the station pause and the bulk detectors. These used to be
// separate globals for the one peer station (3). Holding them per peer is the first step towards a
// station for every peer with traffic, as Apple's firmware keeps per-peer state for each such peer, up to its
// own limit. Slot 0 is the peer we may also send aggregated to; with -itlawdlmultipeer the others give further
// peers their own station and receive sessions.
#pragma once
#include "AWDLBlockAck.hpp"
#include "AWDLAmsdu.hpp"
#include "AWDLPeerSchedule.hpp"
namespace ItlAWDL {
// Firmware stations for AWDL peers: 3, then 5 and up. 0 is the Wi-Fi network's, 1 the aux station, 2 the
// listener's and 4 the scheduler's channel-6 station (kAwdlCh6TxStaId).
constexpr uint8_t kFirstPeerStation = 3;
constexpr uint8_t kChannel6Station = 4;
constexpr unsigned kMaxPeerSlots = 12;
inline uint8_t stationForSlot(unsigned slot) { return uint8_t(slot ? kChannel6Station + 1 + (slot - 1) : kFirstPeerStation); }
struct PeerSlot {
    // The peer and its firmware station.
    uint8_t station = kFirstPeerStation;
    int failedGen = -1;          // a firmware command failed for this slot's station in this generation
    uint8_t addr[6] = {};
    bool added = false;          // the station exists in the firmware
    bool adding = false;         // its ADD_STA is in flight: addr already names the owner, so the slot isn't free
    bool accepted = false;       // the peer accepted our send agreement
    uint32_t epoch = 0;          // bumped on every add, so work for an older station is recognised
    uint32_t width = 0;          // 80 or 20, the width the station was added with (0 before the first)
    uint64_t lastUS = 0;         // last heard from or sent to
    // macOS's peer cache (AWDLCacheStations.hpp): it holds this peer, and when it last deleted it (0 = not pending).
    bool macCached = false;
    uint64_t uncachedUS = 0;
    // Receive Block Ack: requests waiting, sessions by TID, and our answer.
    PendingAddbaRequests requests;
    uint8_t rxTids = 0, rxTidTeardown = 0, rxIdleTids = 0;
    uint8_t rxTidToken[8] = {};
    uint64_t rxTidLastUS[8] = {};
    uint8_t answer[kAddbaResponseLength] = {};
    size_t answerLength = 0;
    uint8_t answerTid = 0;
    uint64_t answerRetryUS = 0;
    // Our DELBA for an idle receive session, keyed by firmware generation, peer epoch and TID.
    int delbaWaitTid = -1, delbaWaitGen = -1;
    uint32_t delbaWaitEpoch = 0, delbaTries = 0;
    uint16_t delbaAttemptId = 0;
    uint8_t delbaResult = 0;     // 0 none or pending, 1 acknowledged, 2 failed
    uint64_t delbaDeadlineUS = 0, delbaNextTryUS = 0;
    // Send Block Ack: agreement state, aggregate queue and its sequence.
    int txState = 0;             // kCoexBaTxOff
    int txQueue = -1;
    uint16_t txSeq = 0, txWindow = 0;
    // -itlawdlamsdutx: the peer accepted A-MSDUs in our send agreement (its ADDBA answer's bit 0), and the firmware
    // rate control's A-MSDU limits for this station (TLC updates, AMSDU bit). Both reset with the station.
    bool txAmsduAgreed = false;
    AmsduTlcState amsduTlc{};
    uint8_t txToken = 0x5a;
    BaTxBulkState txBulk{};
    uint64_t txLastAskUS = 0, txRestUntilUS = 0, txLastAggUS = 0, txLastNotifUS = 0;
    bool queueAllocPending = false;
    uint64_t txFailedUS = 0;     // when the send agreement failed before the firmware held a queue (retried later)
    uint32_t aggFailStreak = 0;  // aggregate copies that failed in a row (a held frame waits for the next try)
    // Reply-delivery probes opened in this dialog (0 = none; old code's true/false still reads as 1/0), and the
    // request count and time of the last one (AWDLBaTxRules.hpp).
    uint8_t probeTried = 0;
    uint32_t probeAsks = 0;
    uint64_t probeLastUS = 0;
    uint64_t probeUntilUS = 0, lastRxPayloadUS = 0;
    // The last unicast data frame received from the peer and sent to it (driver uptime, us), for IO80211's own
    // per-peer activity times (-itlpeercache, AWDLPeerCache.hpp). lastUS mixes both and other frames.
    uint64_t dataRxUS = 0, dataTxUS = 0;
    // A further slot's own count of payload-sized frames to the peer (the bulk detector's input) and of our
    // ADDBA requests in the current round. Slot 0 uses the listener-wide awdlCoexTxDestFrames and BaTxAsks.
    uint32_t txFrames = 0, txAsks = 0;
    // Diagnostic only (ITLAWDLPeerTraffic, read by airdrop_measure.sh): bulk frames (1200 bytes or more) sent to
    // and received from the peer since its station was added, and the channel and width (MHz) its last bulk
    // frame came in on. Nothing in the driver reads them.
    uint32_t diagTxBulk = 0, diagRxBulk = 0;
    uint16_t diagRxWidth = 0;
    uint8_t diagRxChannel = 0;
    // A further slot's own view of its peer's schedule, from the peer's sync frames and data (slot 0 uses the
    // listener-wide awdlCoexPeerSchedule): its aggregate queue pauses while the peer is away, and frames sent singly
    // wait for the peer's availability window, as for slot 0.
    PeerSchedule schedule{};
    uint32_t scheduleToken = 0;      // the listener the schedule was taken under
    uint64_t scheduleRxUS = 0;       // last data from the peer: awake if recent
    uint32_t txAggFrames = 0;        // aggregated frames sent, the pause's bulk input
    uint64_t gateSinceUS = 0, gateLimitUS = 0;
    uint8_t gateKind = 0;
    // Pausing the aggregate queue while the peer is away, and its confirmed resume.
    PeerPauseState pause{};
    PeerBulkState bulk{};
    bool resumePending = false;
    uint64_t resumeRetryUS = 0;
    uint32_t resumeFailStreak = 0;
};

inline bool samePeer(const uint8_t *a, const uint8_t *b) { return a && b && !memcmp(a, b, 6); }

// Whether a firmware station number is one stationForSlot hands out.
inline bool isPeerStation(unsigned station) {
    return station == kFirstPeerStation ||
        (station > kChannel6Station && station <= stationForSlot(kMaxPeerSlots - 1));
}

// A first-in, first-out list of at most N items, for a further slot's frames held while its aggregation queue is
// full, so none overtakes an earlier one. No allocation.
template <typename T, unsigned N> struct BoundedFifo {
    bool empty() const { return !count; }
    bool full() const { return count == N; }
    unsigned size() const { return count; }
    bool push(const T &item) {
        if (count == N)
            return false;
        items[(head + count++) % N] = item;
        return true;
    }
    bool pop(T &item) {
        if (!count)
            return false;
        item = items[head];
        head = (head + 1) % N;
        --count;
        return true;
    }
    const T &front() const { return items[head]; }

private:
    T items[N]{};
    unsigned head = 0, count = 0;
};

// The slot whose station exists for `peer`, among the first `usable`.
inline PeerSlot *addedSlotFor(PeerSlot *slots, unsigned usable, const uint8_t *peer) {
    for (unsigned i = 0; i < usable; ++i)
        if (slots[i].added && samePeer(slots[i].addr, peer))
            return &slots[i];
    return nullptr;
}

// The slot whose station exists for `peer` or is being added for it (a DELBA during the ADD_STA wait is kept).
inline PeerSlot *ownedSlotFor(PeerSlot *slots, unsigned usable, const uint8_t *peer) {
    for (unsigned i = 0; i < usable; ++i)
        if ((slots[i].added || slots[i].adding) && samePeer(slots[i].addr, peer))
            return &slots[i];
    return nullptr;
}

// Where an ADDBA request from `peer` waits. With one slot, the rule from before several slots: the slot, unless
// its station is another peer's (the slot's own queue then refuses a request while it holds another peer's).
// With more: the peer's own slot (station added or being added, or requests waiting), else the first free slot that
// hasn't failed in this generation. A slot whose station is being added belongs to that peer. Null when there is none.
// firstFree (test only, itlsimslotskip=N): free slots below it are never handed out (firstSkippedSlots).
inline PeerSlot *slotForRequest(PeerSlot *slots, unsigned usable, const uint8_t *peer, int generation,
                                unsigned firstFree = 0) {
    if (!usable)
        return nullptr;
    if (usable == 1)
        return (slots[0].added || slots[0].adding) && !samePeer(slots[0].addr, peer) ? nullptr : &slots[0];
    for (unsigned i = 0; i < usable; ++i) {
        const PeerSlot &s = slots[i];
        if (((s.added || s.adding) && samePeer(s.addr, peer)) ||
            (!s.added && !s.adding && samePeer(s.requests.peer(), peer)))
            return &slots[i];
    }
    for (unsigned i = firstFree < usable ? firstFree : 0; i < usable; ++i) {
        PeerSlot &s = slots[i];
        if (!s.added && !s.adding && s.requests.empty() && (i == 0 || s.failedGen != generation))
            return &s;
    }
    return nullptr;
}

// Test only (itlsimslotskip=N, with several slots): the first slot a peer may be given, so a single phone can be
// tested in a later slot as if other devices held the ones before it. Always leaves one slot; 0 without the flag.
inline unsigned firstSkippedSlots(unsigned skip, unsigned usable) {
    return usable > 1 && skip ? (skip < usable ? skip : usable - 1) : 0;
}

// How many slots a listener can use: one for each firmware station stationForSlot gives below the firmware's
// count, at most kMaxPeerSlots, and always slot 0. `firmwareStations` is 0 when the firmware doesn't say (16).
inline unsigned usablePeerSlots(bool several, unsigned firmwareStations) {
    if (!several)
        return 1;
    const unsigned stations = firmwareStations ? firmwareStations : 16;
    unsigned n = 1;
    while (n < kMaxPeerSlots && stationForSlot(n) < stations)
        ++n;
    return n;
}
}
