// Stations that follow macOS's AWDL peer cache, as a Broadcom Mac's per-peer state does (on by default from
// 0.7.0-beta.2; -itlawdlnocachestations turns it off).
//
// On a real Mac, AppleBCMWLANProximityInterface::setPEER_CACHE_CONTROL is the only place the host driver creates or
// removes a peer's firmware state: IO80211's add (opcode 0) and update (6) become "awdl_peer_op" add, its delete (2)
// "awdl_peer_op" delete (25G241 decode, station-policy report). IO80211 caches a peer on its first unicast packet and
// uncaches it about 3 s after its data stops (monitorCachedPeerActivity, "Due to Inactivity"; with the D1 activity
// times this driver now sees the same, 2026-12-01).
//
// So here:
// - macOS caches a peer: its slot (if it has one) is marked cached, and the driver's own idle timers stop applying to
//   it. A cached peer without a station is remembered ("wanted") and the Block Ack task gives it one in a free slot.
// - macOS uncaches a peer: its slot is marked with the time. After kGraceUS with no unicast data to or from the peer
//   since then, the task tears down its receive Block Ack sessions (DELBA, as for an idle session) and then removes
//   its station. Data again, or macOS caching it again, cancels that.
// - Peers macOS never cached (an ADDBA before the cache add, no peer cache, older macOS) keep the driver's old rules.
// Everything here is bookkeeping without firmware work, so it can run from IO80211's ioctl on the driver's work loop.
#pragma once
#include "AWDLPeerSlot.hpp"

namespace ItlAWDL {

struct CacheStations {
    static constexpr unsigned kWants = 8;
    static constexpr uint64_t kGraceUS = 5000000;          // after macOS's delete, before the station goes
    static constexpr uint64_t kWantLifetimeUS = 10000000;  // a cached peer not given a station by then is dropped

    struct Want {
        uint8_t addr[6];
        uint64_t sinceUS;
        bool used;
    };
    Want wants[kWants] = {};
    uint32_t adds = 0, deletes = 0, stationAdds = 0, stationRemoves = 0, cancels = 0, wantsExpired = 0;

    static bool usable(const uint8_t *mac) {
        return mac && !(mac[0] & 1) && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]);
    }
    // The slot whose station belongs to `mac` (added, or being added), else null.
    static PeerSlot *ownedSlot(PeerSlot *slots, unsigned count, const uint8_t *mac) {
        for (unsigned i = 0; slots && i < count; ++i)
            if ((slots[i].added || slots[i].adding) && samePeer(slots[i].addr, mac))
                return &slots[i];
        return nullptr;
    }
    Want *findWant(const uint8_t *mac) {
        for (auto &w : wants)
            if (w.used && samePeer(w.addr, mac))
                return &w;
        return nullptr;
    }
    void dropWant(const uint8_t *mac) {
        if (Want *w = findWant(mac))
            w->used = false;
    }
    void clearWants() {
        for (auto &w : wants)
            w.used = false;
    }
    unsigned wanting() const {
        unsigned n = 0;
        for (const auto &w : wants)
            n += w.used;
        return n;
    }

    // macOS added or updated `mac` in its cache.
    void cached(PeerSlot *slots, unsigned count, const uint8_t *mac, uint64_t now) {
        if (!usable(mac))
            return;
        ++adds;
        if (PeerSlot *s = ownedSlot(slots, count, mac)) {
            if (s->uncachedUS)
                ++cancels;
            s->macCached = true;
            s->uncachedUS = 0;
            dropWant(mac);
            return;
        }
        want(mac, now);
    }

    // The driver took the station of a peer macOS still holds in its cache (a move of the listener): the peer is wanted
    // again, so it gets a new station without waiting for macOS, which doesn't know.
    void lost(const PeerSlot &slot, uint64_t now) {
        if (slot.added && slot.macCached && usable(slot.addr))
            want(slot.addr, now);
    }

    void want(const uint8_t *mac, uint64_t now) {
        Want *w = findWant(mac);
        for (unsigned i = 0; !w && i < kWants; ++i)
            if (!wants[i].used)
                w = &wants[i];
        if (!w) {   // full: the oldest gives way
            w = &wants[0];
            for (auto &c : wants)
                if (c.sinceUS < w->sinceUS)
                    w = &c;
        }
        memcpy(w->addr, mac, 6);
        w->sinceUS = now ? now : 1;
        w->used = true;
    }

    // macOS deleted `mac` from its cache.
    void uncached(PeerSlot *slots, unsigned count, const uint8_t *mac, uint64_t now) {
        if (!usable(mac))
            return;
        ++deletes;
        dropWant(mac);
        if (PeerSlot *s = ownedSlot(slots, count, mac)) {
            s->macCached = false;
            if (!s->uncachedUS)
                s->uncachedUS = now ? now : 1;
        }
    }

    // A station is about to be added for `slot` (its address is set and `adding` is on): it starts with no cache state
    // of its own. The add command sleeps with the work loop released, and macOS's adds and deletes for the peer that
    // land meanwhile find the slot (ownedSlot) and are kept.
    static void begin(PeerSlot &slot) {
        slot.uncachedUS = 0;
        slot.macCached = false;
    }

    // The station was added: it counts as cached if macOS asked for it before the add began. What cached() and
    // uncached() recorded while the add was in flight stays.
    void claim(PeerSlot &slot) {
        if (Want *w = findWant(slot.addr)) {
            slot.macCached = true;
            slot.uncachedUS = 0;
            w->used = false;
        }
    }

    // Whether macOS's delete has come due for this slot: kGraceUS after it, with no unicast data since. Data after the
    // delete cancels it (the peer is in use again and macOS will cache it again).
    bool removalDue(PeerSlot &s, uint64_t now) {
        if (!s.added || !s.uncachedUS)
            return false;
        const uint64_t last = s.dataRxUS > s.dataTxUS ? s.dataRxUS : s.dataTxUS;
        if (last > s.uncachedUS) {
            s.uncachedUS = 0;
            ++cancels;
            return false;
        }
        return now >= s.uncachedUS && now - s.uncachedUS >= kGraceUS;
    }

    // The oldest wanted peer still without a station that `ready` accepts (the driver: heard recently), after dropping
    // expired wants and those that got a station meanwhile. A peer `ready` refuses is skipped, not dropped, so it
    // doesn't hold back newer ones until it expires. Null when none.
    template <typename Ready>
    Want *next(PeerSlot *slots, unsigned count, uint64_t now, Ready ready) {
        if (!now)
            now = 1;   // wants are stamped with at least 1
        Want *best = nullptr;
        for (auto &w : wants) {
            if (!w.used)
                continue;
            if (now < w.sinceUS || now - w.sinceUS > kWantLifetimeUS) {
                w.used = false;
                ++wantsExpired;
                continue;
            }
            if (PeerSlot *s = ownedSlot(slots, count, w.addr)) {
                s->macCached = true;
                s->uncachedUS = 0;
                w.used = false;
                continue;
            }
            if (!ready(w.addr))
                continue;
            if (!best || w.sinceUS < best->sinceUS)
                best = &w;
        }
        return best;
    }
    Want *next(PeerSlot *slots, unsigned count, uint64_t now) {
        return next(slots, count, now, [](const uint8_t *) { return true; });
    }
};

}
