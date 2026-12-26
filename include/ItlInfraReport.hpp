// What the driver tells IO80211 about the Wi-Fi link and AWDL that a Broadcom Mac's driver or chip tells it (mode
// audit D2, D3, D5, 2026-11-29; 25G241 decodes 2026-12-02). Bookkeeping only, so it can be tested on the host.
//
// D2, TX per access category. IO80211's AWDL scheduler reads the interface monitor's TX counts per category
// (IO80211AWDLPeerManager::currentInfraTrafficType: VI >= 6 is the Stream class, VO - CT >= 6 is voice Real Time).
// IO80211 counts its own transmits by the packet's traffic class (InterfaceMonitor::recordOutputPacket(mbuf):
// mbuf_get_traffic_class 0..3 picks IfTxPkBe, Bk, Vi, Vo; the network control service class also counts as CT).
// The driver reported everything as BE, so Stream and voice Real Time could never happen. Now each unicast packet
// counts under its own traffic class, which is also recordOutputPacket(ac, ...)'s numbering. The control service
// class is only exported to Apple's private KPI, so CT stays 0 and those packets count under their class (VO).
//
// D5, event 46 (sync role). Broadcom's ProximityInterface posts it with a 16-byte payload, first u32 the role:
// 1 master (handleMasterEvent), 2 slave (handleSlaveEvent), 3 non-election master, 0 link down (bringdownLink).
// IO80211 (reportDataPathEvents) posts sync state changed for a role and, for 0, turns the peer manager off
// (setEnableState(false)). The driver posts 1 or 2 when its role changes and never 0: macOS itself takes AWDL down.
//
// D5, event 80 (roam complete). Broadcom's postRoamCompletionStatus posts a u32 status on the AWDL interface: 0 for
// success, 0xe0820400 | the firmware's status otherwise. IO80211 then re-plans AWDL (setScheduleState reason 47,
// RoamComplete) and tells its P2P steering (setSteerComplete). net80211 roams on its own (background scan,
// ieee80211_node_switch_bss); the driver reports how that ended.
#pragma once
#include <stdint.h>
#include <string.h>

namespace ItlInfra {

// IO80211's access category for a packet's traffic class (mbuf_traffic_class_t: BE 0, BK 1, VI 2, VO 3).
inline unsigned acForTrafficClass(unsigned trafficClass)
{
    return trafficClass <= 3 ? trafficClass : 0;
}

struct SyncRole {
    static constexpr uint32_t kMaster = 1, kSlave = 2;
    uint32_t posted = 0, posts = 0;
    // `active`: AWDL is on and the driver keeps its clock. Returns the role to post now, or 0 for none.
    uint32_t update(bool active, bool following)
    {
        if (!active) {
            posted = 0;   // the next activation reports its role again, as the chip does at link up
            return 0;
        }
        const uint32_t role = following ? kSlave : kMaster;
        if (role == posted)
            return 0;
        posted = role;
        ++posts;
        return role;
    }
};

struct Roam {
    static constexpr uint32_t kFailed = 0xe0820401;    // WLC_E_STATUS_FAIL in Broadcom's encoding
    static constexpr uint32_t kTimedOut = 0xe0820402;  // WLC_E_STATUS_TIMEOUT
    static constexpr uint64_t kTimeoutUS = 10000000;
    uint32_t seen = 0, ok = 0, failed = 0, timedOut = 0;
    bool pending = false, left = false;   // left: the old association was seen gone since the roam began
    uint64_t sinceUS = 0;
    uint8_t target[6] = {};

    // `starts` and `to`: net80211's roam count and the access point of the last roam. `running`: associated with
    // keys in place, on `bss`. `searching`: scanning or down. Returns true with the status to post.
    bool update(uint32_t starts, const uint8_t *to, bool running, const uint8_t *bss, bool searching, uint64_t now,
                uint32_t *status)
    {
        if (!status)
            return false;
        if (starts != seen) {
            seen = starts;
            pending = true;
            left = false;
            sinceUS = now;
            // No target known: an all-zero one never matches, so the roam ends as failed or timed out, not as a
            // success against the previous roam's access point.
            if (to)
                memcpy(target, to, 6);
            else
                memset(target, 0, 6);
        }
        if (!pending)
            return false;
        if (running && bss && !memcmp(bss, target, 6)) {
            pending = false;
            ++ok;
            *status = 0;
            return true;
        }
        if (!running)
            left = true;
        // Still on the old access point right after the roam began is the switch not having happened yet; on
        // another one after leaving, the roam went elsewhere.
        if (searching || (left && running && bss && memcmp(bss, target, 6))) {
            pending = false;
            ++failed;
            *status = kFailed;
            return true;
        }
        if (now >= sinceUS && now - sinceUS >= kTimeoutUS) {
            pending = false;
            ++timedOut;
            *status = kTimedOut;
            return true;
        }
        return false;
    }
};

}
