// Receive Block Ack sessions the driver had to drop while the peer still uses them.
//
// Moving the listener to another channel, width or PHY context, and a firmware restart, take every peer's station and
// its sessions away. The peer can't see that: it goes on sending aggregates nobody acknowledges, and an AirDrop to
// this Mac stops (2026-12-22, Galaxy S25 Ultra: 0 bytes, 172 of 185 frames in a second were retries). So each such
// session is remembered here and, once the listener can send again, ended with a DELBA. The peer then opens a new one.
// Nothing here depends on the channel, the width or the reason for the change. Bookkeeping only, in the driver's gate.
#pragma once
#include <stdint.h>
#include <string.h>

namespace ItlAWDL {

struct DroppedSessions {
    static constexpr unsigned capacity = 8, kTries = 8;
    static constexpr uint64_t kLifetimeUS = 10000000;   // a peer that heard nothing for this long has given up
    static constexpr uint64_t kRetryUS = 100000;        // after a failed or unanswered DELBA

    struct Entry {
        uint8_t addr[6];
        uint8_t tids;        // sessions the peer hasn't been told about; 0 = free
        uint8_t tries;       // for the lowest one
        uint8_t sentTid;
        uint16_t attempt;    // the frame in flight (0 = none)
        uint64_t sinceUS, nextUS;
    };
    Entry entry[capacity] = {};
    uint32_t noted = 0, told = 0, renewed = 0, gaveUp = 0;

    static unsigned bits(uint8_t v)
    {
        unsigned n = 0;
        for (; v; v &= uint8_t(v - 1))
            ++n;
        return n;
    }
    void note(const uint8_t *addr, uint8_t tids, uint64_t now)
    {
        if (!addr || !tids || (addr[0] & 1))
            return;
        Entry *e = nullptr;
        for (auto &c : entry)
            if (c.tids && !memcmp(c.addr, addr, 6))
                e = &c;
        for (unsigned i = 0; !e && i < capacity; ++i)
            if (!entry[i].tids)
                e = &entry[i];
        if (!e) {   // full: the oldest gives way
            e = &entry[0];
            for (auto &c : entry)
                if (c.sinceUS < e->sinceUS)
                    e = &c;
            gaveUp += bits(e->tids);
            e->tids = 0;
        }
        noted += bits(uint8_t(tids & ~e->tids));
        const uint8_t all = uint8_t(e->tids | tids);
        *e = Entry{};
        memcpy(e->addr, addr, 6);
        e->tids = all;
        e->sinceUS = now;
        e->nextUS = now;
    }
    // The next DELBA to send, false when there is none now. `open(addr, tid)`: the peer has a new session (or a request
    // or answer for one) on that TID already, so a DELBA would end that one instead. `ready(addr)`: heard recently.
    template <typename Open, typename Ready>
    bool next(uint64_t now, Open open, Ready ready, Entry **out, uint8_t *tid)
    {
        for (auto &e : entry) {
            for (uint8_t t = 0; t < 8 && e.tids; ++t) {
                if ((e.tids & (1U << t)) && open(static_cast<const uint8_t *>(e.addr), t)) {
                    ++renewed;
                    done(e, t);
                }
            }
            if (!e.tids)
                continue;
            if (now < e.sinceUS || now - e.sinceUS > kLifetimeUS) {
                gaveUp += bits(e.tids);
                e.tids = 0;
                continue;
            }
            if (now < e.nextUS || !ready(static_cast<const uint8_t *>(e.addr)))
                continue;
            const uint8_t t = uint8_t(__builtin_ctz(e.tids));
            if (e.tries >= kTries) {
                ++gaveUp;
                done(e, t);
                continue;
            }
            *out = &e;
            *tid = t;
            return true;
        }
        return false;
    }
    void sent(Entry &e, uint8_t tid, uint16_t attempt, uint64_t now)
    {
        ++e.tries;
        e.sentTid = tid;
        e.attempt = attempt;
        e.nextUS = now + kRetryUS;
    }
    void result(uint16_t attempt, bool ok)
    {
        for (auto &e : entry) {
            if (!e.tids || !attempt || e.attempt != attempt)
                continue;
            e.attempt = 0;
            if (ok && (e.tids & (1U << e.sentTid))) {
                ++told;
                done(e, e.sentTid);
                e.nextUS = 0;
            }
            return;
        }
    }
    void clear()
    {
        for (auto &e : entry)
            e = Entry{};
    }

private:
    static void done(Entry &e, uint8_t tid)
    {
        e.tids &= uint8_t(~(1U << tid));
        e.tries = 0;
        e.attempt = 0;
    }
};

}
