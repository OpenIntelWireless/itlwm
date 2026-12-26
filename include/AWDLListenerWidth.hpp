// The listener's channel moves wait for a stable choice and a quiet link (#68): a choice that held for 60 s and no
// AWDL data for 30 s, since a move drops every peer's Block Ack. Widening on the same channel (20 -> 80 MHz, for
// example 44/20 once the scheduler runs beside a router on 36/80) isn't a roam between channels: nearby devices'
// changing channel sequences don't flip it, so it needs only a short settle and a short gap in the data. With the
// long waits, steady AirDrop traffic kept a listener at 20 MHz for good (PR #88: 44/20 on alpha.4, 44/80 on the
// fork). The drain, peer removal and command checks after the wait are the same for both.
#pragma once
#include <stdint.h>

namespace ItlAWDL {

constexpr uint64_t kWidenSettleUS = 3000000;   // the 80 MHz choice held this long (overlap readiness can flicker)
constexpr uint64_t kWidenQuietUS = 2000000;    // no AWDL data for this long: between sends, not during one

enum class MoveWait : uint8_t { None, Settle, DataQuiet, WidenSettle, WidenQuiet };

inline const char *moveWaitName(MoveWait w)
{
    switch (w) {
    case MoveWait::Settle: return "choice settling";
    case MoveWait::DataQuiet: return "waiting for 30 s without data";
    case MoveWait::WidenSettle: return "widening: choice settling";
    case MoveWait::WidenQuiet: return "widening: waiting for a gap in the data";
    default: return "none";
    }
}

// Whether a move to a new choice waits now. widen: same channel, from 20 to 80 MHz. sinceUS: when this choice
// was first made; lastDataUS: the last AWDL data sent (0 = none).
inline MoveWait moveWait(bool widen, uint64_t now, uint64_t sinceUS, uint64_t lastDataUS, uint64_t settleUS,
                         uint64_t quietUS)
{
    const uint64_t needQuiet = widen ? kWidenQuietUS : quietUS;
    const uint64_t needStable = widen ? kWidenSettleUS : settleUS;
    if (lastDataUS && now - lastDataUS < needQuiet)
        return widen ? MoveWait::WidenQuiet : MoveWait::DataQuiet;
    if (now - sinceUS < needStable)
        return widen ? MoveWait::WidenSettle : MoveWait::Settle;
    return MoveWait::None;
}

// A move whose drain timed out flushed and removed the listener's station and queue first. Once that teardown
// succeeded the firmware holds none of the listener's frames, so a fresh station and queue can be set up again:
// after the PHY and MAC moved (Moved), or when the move was called off before the PHY was touched (Untouched).
// Not when the PHY or MAC state is unknown, a peer station couldn't be removed, or the listener itself changed
// (its re-add sets up TX on its own). At most kDrainRebuildsPerGeneration times per firmware generation, so a
// queue that wedges every time ends as before: TX off until the firmware restarts.
enum class MoveEnd : uint8_t { Moved, Untouched, PhyUncertain, MacFailed, PeerRemoveFailed, ListenerChanged };
constexpr uint32_t kDrainRebuildsPerGeneration = 4;

inline bool rebuildAfterDrain(bool drainTornDown, MoveEnd end, uint32_t rebuildsThisGeneration)
{
    if (!drainTornDown || rebuildsThisGeneration >= kDrainRebuildsPerGeneration)
        return false;
    return end == MoveEnd::Moved || end == MoveEnd::Untouched;
}

inline unsigned block80First(unsigned ch)
{
    if (ch >= 149 && ch <= 161 && (ch - 149) % 4 == 0)
        return 149;
    if (ch >= 36 && ch <= 48 && ch % 4 == 0)
        return 36;
    return 0;
}

inline unsigned group160(unsigned ch)
{
    return ch >= 36 && ch <= 64 ? 1U : ch >= 100 && ch <= 128 ? 2U : ch >= 149 && ch <= 177 ? 3U : 0U;
}

// How the station's channel overlaps an 80 MHz 5 GHz listener candidate (149 or 44):
// 0 = none (or same primary at 80 MHz or less, which shares the channel);
// 1 = station is at 20, 40 or 80 MHz inside the candidate's 80 MHz block with another primary (#26, #113);
// 2 = station is at 160 MHz (or 80+80) covering the candidate's 160 MHz group (PR #21).
inline uint8_t stationChannelOverlap(bool stationKnown, unsigned stationPrimary, bool stationIs160, unsigned candidate)
{
    if (!stationKnown)
        return 0;
    const unsigned cand160 = group160(candidate);
    if (stationIs160 && cand160 && group160(stationPrimary) == cand160)
        return 2;
    const unsigned cand80 = block80First(candidate);
    if (cand80 && stationPrimary != candidate && block80First(stationPrimary) == cand80)
        return 1;
    return 0;
}

}  // namespace ItlAWDL
