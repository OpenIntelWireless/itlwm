/*
* Copyright (C) 2020  钟先耀
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*/
/*    $OpenBSD: ieee80211_output.c,v 1.132 2020/12/08 15:52:04 stsp Exp $    */
/*    $NetBSD: ieee80211_output.c,v 1.13 2004/05/31 11:02:55 dyoung Exp $    */

/*-
 * Copyright (c) 2001 Atsushi Onoe
 * Copyright (c) 2002, 2003 Sam Leffler, Errno Consulting
 * Copyright (c) 2007-2009 Damien Bergamini
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/kernel.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#include <sys/kpi_mbuf.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_llc.h>
#include <net/bpf.h>

#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#ifdef INET6
#include <netinet/ip6.h>
#endif

#if NVLAN > 0
#include <net/if_vlan_var.h>
#endif

#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_priv.h>
#include <crypto/sha1.h>
#include <crypto/hmac.h>
#include <crypto/sha2.h>

int	ieee80211_mgmt_output(struct _ifnet *, struct ieee80211_node *,
	    mbuf_t, int);
int	ieee80211_can_use_ampdu(struct ieee80211com *,
	    struct ieee80211_node *);
u_int8_t *ieee80211_add_rsn_body(u_int8_t *, struct ieee80211com *,
	    const struct ieee80211_node *, int);
u_int8_t *ieee80211_add_sae_commit(u_int8_t *, const struct ieee80211_node *);
u_int8_t *ieee80211_add_sae_confirm(u_int8_t *, struct ieee80211_node *);
mbuf_t ieee80211_getmgmt(int, int, u_int);
mbuf_t ieee80211_get_probe_req(struct ieee80211com *,
	    struct ieee80211_node *);
#ifndef IEEE80211_STA_ONLY
mbuf_t ieee80211_get_probe_resp(struct ieee80211com *,
	    struct ieee80211_node *);
#endif
mbuf_t ieee80211_get_auth(struct ieee80211com *,
	    struct ieee80211_node *, u_int16_t, u_int16_t);
mbuf_t ieee80211_get_deauth(struct ieee80211com *,
	    struct ieee80211_node *, u_int16_t);
mbuf_t ieee80211_get_assoc_req(struct ieee80211com *,
	    struct ieee80211_node *, int);
#ifndef IEEE80211_STA_ONLY
mbuf_t ieee80211_get_assoc_resp(struct ieee80211com *,
	    struct ieee80211_node *, u_int16_t);
#endif
mbuf_t ieee80211_get_disassoc(struct ieee80211com *,
	    struct ieee80211_node *, u_int16_t);
mbuf_t ieee80211_get_addba_req(struct ieee80211com *,
	    struct ieee80211_node *, u_int8_t);
mbuf_t ieee80211_get_addba_resp(struct ieee80211com *,
	    struct ieee80211_node *, u_int8_t, u_int8_t, u_int16_t);
mbuf_t ieee80211_get_delba(struct ieee80211com *,
	    struct ieee80211_node *, u_int8_t, u_int8_t, u_int16_t);
uint8_t *ieee80211_add_wme_info(uint8_t *, struct ieee80211com *);
#ifndef IEEE80211_STA_ONLY
uint8_t *ieee80211_add_wme_param(uint8_t *, struct ieee80211com *);
#endif
mbuf_t ieee80211_get_sa_query(struct ieee80211com *,
	    struct ieee80211_node *, u_int8_t);
mbuf_t ieee80211_get_action(struct ieee80211com *,
	    struct ieee80211_node *, u_int8_t, u_int8_t, int);

/*
 * IEEE 802.11 output routine. Normally this will directly call the
 * Ethernet output routine because 802.11 encapsulation is called
 * later by the driver. This function can be used to send raw frames
 * if the mbuf has been tagged with a 802.11 data link type.
 */
int
ieee80211_output(struct _ifnet *ifp, mbuf_t m, struct sockaddr *dst,
    struct rtentry *rt)
{
    XYLog("%s 啊啊啊啊\n", __FUNCTION__);
	struct ieee80211_frame *wh;
	struct m_tag *mtag;
	int error = 0;

    //TODO
//
//	/* Interface has to be up and running */
//	if ((ifp->if_flags & (IFF_UP | IFF_RUNNING)) !=
//	    (IFF_UP | IFF_RUNNING)) {
//		error = ENETDOWN;
//		goto bad;
//	}
//
//	/* Try to get the DLT from a mbuf tag */
//	if ((mtag = m_tag_find(m, PACKET_TAG_DLT, NULL)) != NULL) {
//		struct ieee80211com *ic = (struct ieee80211com *)ifp;
//		u_int dlt = *(u_int *)(mtag + 1);
//
//		/* Fallback to ethernet for non-802.11 linktypes */
//		if (!(dlt == DLT_IEEE802_11 || dlt == DLT_IEEE802_11_RADIO))
//			goto fallback;
//
//		if (mbuf_pkthdr_len(m) < sizeof(struct ieee80211_frame_min))
//			return (EINVAL);
//		wh = mtod(m, struct ieee80211_frame *);
//		if ((wh->i_fc[0] & IEEE80211_FC0_VERSION_MASK) !=
//		    IEEE80211_FC0_VERSION_0)
//			return (EINVAL);
//		if (!(ic->ic_caps & IEEE80211_C_RAWCTL) &&
//		    (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) ==
//		    IEEE80211_FC0_TYPE_CTL)
//			return (EINVAL);
//
//		return (if_enqueue(ifp, m));
//	}

 fallback:
	return (if_enqueue(ifp, m));

 bad:
	mbuf_freem(m);
	return (error);
}

const char *
ieee80211_action_name(struct ieee80211_frame *wh)
{
    const u_int8_t *frm = (const uint8_t *)&wh[1];
    const char *categ_ba_name[3] = { "addba_req", "addba_resp", "delba" };

    if (frm[0] == IEEE80211_CATEG_BA && frm[1] < nitems(categ_ba_name))
        return categ_ba_name[frm[1]];

    return "action";
}

/*
 * Send a management frame to the specified node.  The node pointer
 * must have a reference as the pointer will be passed to the driver
 * and potentially held for a long time.  If the frame is successfully
 * dispatched to the driver, then it is responsible for freeing the
 * reference (and potentially free'ing up any associated storage).
 */
int
ieee80211_mgmt_output(struct _ifnet *ifp, struct ieee80211_node *ni,
    mbuf_t m, int type)
{
	struct ieee80211com *ic = (struct ieee80211com *)ifp;
	struct ieee80211_frame *wh;

	if (ni == NULL)
            panic("null node");
        ni->ni_inact = 0;

        /*
         * We want to pass the node down to the driver's start
         * routine.  We could stick this in an m_tag and tack that
         * on to the mbuf.  However that's rather expensive to do
         * for every frame so instead we stuff it in a special pkthdr
         * field.
         */
    mbuf_prepend(&m, sizeof(struct ieee80211_frame), MBUF_DONTWAIT);
        if (m == NULL)
            return ENOMEM;
    mbuf_pkthdr_setrcvif(m, (ifnet_t)ni);

        wh = mtod(m, struct ieee80211_frame *);
        wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_MGT | type;
        wh->i_fc[1] = IEEE80211_FC1_DIR_NODS;
        *(u_int16_t *)&wh->i_dur[0] = 0;
        *(u_int16_t *)&wh->i_seq[0] =
            htole16(ni->ni_txseq << IEEE80211_SEQ_SEQ_SHIFT);
        ni->ni_txseq = (ni->ni_txseq + 1) & 0xfff;
        IEEE80211_ADDR_COPY(wh->i_addr1, ni->ni_macaddr);
        IEEE80211_ADDR_COPY(wh->i_addr2, ic->ic_myaddr);
        IEEE80211_ADDR_COPY(wh->i_addr3, ni->ni_bssid);

        /* check if protection is required for this mgmt frame */
        u_int8_t category = 0;
        if ((ic->ic_caps & IEEE80211_C_MFP) &&
            (type == IEEE80211_FC0_SUBTYPE_DISASSOC ||
             type == IEEE80211_FC0_SUBTYPE_DEAUTH ||
             /* only robust action categories are protected */
             (type == IEEE80211_FC0_SUBTYPE_ACTION &&
              (mbuf_copydata(m, sizeof(*wh), 1, &category) != 0 ||
               ieee80211_action_is_robust(category))))) {
            /*
             * Hack: we should not set the Protected bit in outgoing
             * group management frames, however it is used as an
             * indication to the drivers that they must encrypt the
             * frame.  Drivers should clear this bit from group
             * management frames (software crypto code will do it).
             * XXX could use an mbuf flag..
             */
            if (IEEE80211_IS_MULTICAST(wh->i_addr1) ||
                (ni->ni_flags & IEEE80211_NODE_TXMGMTPROT))
                wh->i_fc[1] |= IEEE80211_FC1_PROTECTED;
        }

        if (ifp->if_flags & IFF_DEBUG) {
            /* avoid to print too many frames */
            if (
    #ifndef IEEE80211_STA_ONLY
                ic->ic_opmode == IEEE80211_M_IBSS ||
    #endif
    #ifdef IEEE80211_DEBUG
                ieee80211_debug > 1 ||
    #endif
                (type & IEEE80211_FC0_SUBTYPE_MASK) !=
                IEEE80211_FC0_SUBTYPE_PROBE_RESP) {
                const char *subtype_name;
                if ((type & IEEE80211_FC0_SUBTYPE_MASK) ==
                    IEEE80211_FC0_SUBTYPE_ACTION)
                    subtype_name = ieee80211_action_name(wh);
                else
                    subtype_name = ieee80211_mgt_subtype_name[
                        (type & IEEE80211_FC0_SUBTYPE_MASK) >>
                        IEEE80211_FC0_SUBTYPE_SHIFT];
                XYLog("%s: sending %s to %s on channel %u mode %s\n",
                    ifp->if_xname, subtype_name,
                    ether_sprintf(ni->ni_macaddr),
                    ieee80211_chan2ieee(ic, ni->ni_chan),
                    ieee80211_phymode_name[ic->ic_curmode]);
            }
        }

    #ifndef IEEE80211_STA_ONLY
        if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
            ieee80211_pwrsave(ic, m, ni) != 0)
            return 0;
    #endif
        mq_enqueue(&ic->ic_mgtq, m);
        ifp->if_timer = 1;
        ifp->if_start(ifp);
        return 0;
}

/*-
 * EDCA tables are computed using the following formulas:
 *
 * 1) EDCATable (non-AP QSTA)
 *
 * AC     CWmin 	   CWmax	   AIFSN  TXOP limit(ms)
 * -------------------------------------------------------------
 * AC_BK  aCWmin	   aCWmax	   7	  0
 * AC_BE  aCWmin	   aCWmax	   3	  0
 * AC_VI  (aCWmin+1)/2-1   aCWmin	   2	  agn=3.008 b=6.016 others=0
 * AC_VO  (aCWmin+1)/4-1   (aCWmin+1)/2-1  2	  agn=1.504 b=3.264 others=0
 *
 * 2) QAPEDCATable (QAP)
 *
 * AC     CWmin 	   CWmax	   AIFSN  TXOP limit(ms)
 * -------------------------------------------------------------
 * AC_BK  aCWmin	   aCWmax	   7	  0
 * AC_BE  aCWmin	   4*(aCWmin+1)-1  3	  0
 * AC_VI  (aCWmin+1)/2-1   aCWmin	   1	  agn=3.008 b=6.016 others=0
 * AC_VO  (aCWmin+1)/4-1   (aCWmin+1)/2-1  1	  agn=1.504 b=3.264 others=0
 *
 * and the following aCWmin/aCWmax values:
 *
 * PHY		aCWmin	aCWmax
 * ---------------------------
 * 11A		15	1023
 * 11B  	31	1023
 * 11G		15*	1023	(*) aCWmin(1)
 * 11N		15	1023
 */
const struct ieee80211_edca_ac_params
    ieee80211_edca_table[IEEE80211_MODE_MAX][EDCA_NUM_AC] = {
	[IEEE80211_MODE_11B] = {
		[EDCA_AC_BK] = { 5, 10, 7,   0 },
		[EDCA_AC_BE] = { 5, 10, 3,   0 },
		[EDCA_AC_VI] = { 4,  5, 2, 188 },
		[EDCA_AC_VO] = { 3,  4, 2, 102 }
	},
	[IEEE80211_MODE_11A] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4, 10, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 2,  94 },
		[EDCA_AC_VO] = { 2,  3, 2,  47 }
	},
	[IEEE80211_MODE_11G] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4, 10, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 2,  94 },
		[EDCA_AC_VO] = { 2,  3, 2,  47 }
	},
	[IEEE80211_MODE_11N] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4, 10, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 2,  94 },
		[EDCA_AC_VO] = { 2,  3, 2,  47 }
	},
    [IEEE80211_MODE_11AC] = {
        [EDCA_AC_BK] = { 4, 10, 7,   0 },
        [EDCA_AC_BE] = { 4, 10, 3,   0 },
        [EDCA_AC_VI] = { 3,  4, 2,  94 },
        [EDCA_AC_VO] = { 2,  3, 2,  47 }
    },
};

#ifndef IEEE80211_STA_ONLY
const struct ieee80211_edca_ac_params
    ieee80211_qap_edca_table[IEEE80211_MODE_MAX][EDCA_NUM_AC] = {
	[IEEE80211_MODE_11B] = {
		[EDCA_AC_BK] = { 5, 10, 7,   0 },
		[EDCA_AC_BE] = { 5,  7, 3,   0 },
		[EDCA_AC_VI] = { 4,  5, 1, 188 },
		[EDCA_AC_VO] = { 3,  4, 1, 102 }
	},
	[IEEE80211_MODE_11A] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4,  6, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 1,  94 },
		[EDCA_AC_VO] = { 2,  3, 1,  47 }
	},
	[IEEE80211_MODE_11G] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4,  6, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 1,  94 },
		[EDCA_AC_VO] = { 2,  3, 1,  47 }
	},
	[IEEE80211_MODE_11N] = {
		[EDCA_AC_BK] = { 4, 10, 7,   0 },
		[EDCA_AC_BE] = { 4,  6, 3,   0 },
		[EDCA_AC_VI] = { 3,  4, 1,  94 },
		[EDCA_AC_VO] = { 2,  3, 1,  47 }
	},
    [IEEE80211_MODE_11AC] = {
        [EDCA_AC_BK] = { 4, 10, 7,   0 },
        [EDCA_AC_BE] = { 4,  6, 3,   0 },
        [EDCA_AC_VI] = { 3,  4, 1,  94 },
        [EDCA_AC_VO] = { 2,  3, 1,  47 }
    },
};
#endif	/* IEEE80211_STA_ONLY */

/*
 * Return the EDCA Access Category to be used for transmitting a frame with
 * user-priority `up'.
 */
enum ieee80211_edca_ac
ieee80211_up_to_ac(struct ieee80211com *ic, int up)
{
	/* see Table 9-1 */
	static const enum ieee80211_edca_ac up_to_ac[] = {
		EDCA_AC_BE,	/* BE */
		EDCA_AC_BK,	/* BK */
		EDCA_AC_BK,	/* -- */
		EDCA_AC_BE,	/* EE */
		EDCA_AC_VI,	/* CL */
		EDCA_AC_VI,	/* VI */
		EDCA_AC_VO,	/* VO */
		EDCA_AC_VO	/* NC */
	};
	enum ieee80211_edca_ac ac;

	ac = (up <= 7) ? up_to_ac[up] : EDCA_AC_BE;

#ifndef IEEE80211_STA_ONLY
	if (ic->ic_opmode == IEEE80211_M_HOSTAP)
		return ac;
#endif
	/*
	 * We do not support the admission control procedure defined in
	 * IEEE Std 802.11-2012 section 9.19.4.2.3. The spec says that
	 * non-AP QSTAs that don't support this procedure shall use EDCA
	 * parameters of a lower priority AC that does not require
	 * admission control.
	 */
	while (ac != EDCA_AC_BK && ic->ic_edca_ac[ac].ac_acm) {
		switch (ac) {
		case EDCA_AC_BK:
			/* can't get there */
			break;
		case EDCA_AC_BE:
			/* BE shouldn't require admission control */
			ac = EDCA_AC_BK;
			break;
		case EDCA_AC_VI:
			ac = EDCA_AC_BE;
			break;
		case EDCA_AC_VO:
			ac = EDCA_AC_VI;
			break;
		}
	}
	return ac;
}

/*
 * Get mbuf's user-priority: if mbuf is not VLAN tagged, select user-priority
 * based on the DSCP (Differentiated Services Codepoint) field.
 */
int
ieee80211_classify(struct ieee80211com *ic, mbuf_t m)
{
	struct ether_header eh;
	u_int8_t ds_field;
#if NVLAN > 0
	if (m->m_flags & M_VLANTAG)	/* use VLAN 802.1D user-priority */
		return EVL_PRIOFTAG(m->m_pkthdr.ether_vtag);
#endif
    mbuf_copydata(m, 0, sizeof(eh), (caddr_t)&eh);
    if (eh.ether_type == htons(ETHERTYPE_IP)) {
        struct ip ip;
        mbuf_copydata(m, sizeof(eh), sizeof(ip), (caddr_t)&ip);
        if (ip.ip_v != 4)
            return 0;
        ds_field = ip.ip_tos;
    }
#ifdef INET6
    else if (eh.ether_type == htons(ETHERTYPE_IPV6)) {
        struct ip6_hdr ip6;
        u_int32_t flowlabel;
        mbuf_copydata(m, sizeof(eh), sizeof(ip6), (caddr_t)&ip6);
        flowlabel = ntohl(ip6.ip6_flow);
        if ((flowlabel >> 28) != 6)
            return 0;
        ds_field = (flowlabel >> 20) & 0xff;
    }
#endif    /* INET6 */
    else    /* neither IPv4 nor IPv6 */
        return 0;

    /*
     * Map Differentiated Services Codepoint field (see RFC2474).
     * Preserves backward compatibility with IP Precedence field.
     */
    switch (ds_field & 0xfc) {
        case IPTOS_PREC_PRIORITY:
            return EDCA_AC_VI;
        case IPTOS_PREC_IMMEDIATE:
            return EDCA_AC_BK;
        case IPTOS_PREC_FLASH:
        case IPTOS_PREC_FLASHOVERRIDE:
        case IPTOS_PREC_CRITIC_ECP:
        case IPTOS_PREC_INTERNETCONTROL:
        case IPTOS_PREC_NETCONTROL:
            return EDCA_AC_VO;
        default:
            return EDCA_AC_BE;
    }
}

int
ieee80211_can_use_ampdu(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	return (ni->ni_flags & IEEE80211_NODE_HT) &&
    (ic->ic_caps & IEEE80211_C_TX_AMPDU) &&
    !(ic->ic_opmode == IEEE80211_M_STA && ni != ic->ic_bss) &&
    /*
     * Don't use A-MPDU on non-encrypted networks. There are devices
     * with buggy firmware which allow an attacker to inject 802.11
     * frames into a wifi network by embedding rouge A-MPDU subframes
     * in an arbitrary data payload (e.g. PNG images) which may end
     * up appearing as actual frames after de-aggregation by a buggy
     * device; see https://github.com/rpp0/aggr-inject for details.
     * WPA2 prevents this injection attack since the attacker would
     * need to inject frames which get decrypted correctly.
     */
    ((ic->ic_flags & IEEE80211_F_RSNON) &&
      (ni->ni_rsnprotos & IEEE80211_PROTO_RSN));
}

void
ieee80211_tx_compressed_bar(struct ieee80211com *ic, struct ieee80211_node *ni,
    int tid, uint16_t ssn)
{
	struct _ifnet *ifp = &ic->ic_if;
	mbuf_t m;

	m = ieee80211_get_compressed_bar(ic, ni, tid, ssn);
    if (m == NULL)
        return;

    ieee80211_ref_node(ni);
    if (mq_enqueue(&ic->ic_mgtq, m) == 0)
        ifp->if_start(ifp);
    else
        ieee80211_release_node(ic, ni);
}

/*
 * Encapsulate an outbound data frame.  The mbuf chain is updated and
 * a reference to the destination node is returned.  If an error is
 * encountered NULL is returned and the node reference will also be NULL.
 *
 * NB: The caller is responsible for free'ing a returned node reference.
 *     The convention is ic_bss is not reference counted; the caller must
 *     maintain that.
 */
mbuf_t
ieee80211_encap(struct _ifnet *ifp, mbuf_t m, struct ieee80211_node **pni)
{
	struct ieee80211com *ic = (struct ieee80211com *)ifp;
	struct ether_header eh;
	struct ieee80211_frame *wh;
	struct ieee80211_node *ni = NULL;
	struct llc *llc;
	mbuf_tag_id_t mtag;
	u_int8_t *addr;
	u_int dlt, hdrlen;
	int addqos, tid = 0;

	/* Handle raw frames if mbuf is tagged as 802.11 */
    if (0) {
//    if (mbuf_tag_find(m, mtag, (mbuf_tag_type_t)PACKET_TAG_DLT, &tag_len, (void**)&tag_data) == 0) {
//	if ((mtag = m_tag_find(m, PACKET_TAG_DLT, NULL)) != NULL) {
		dlt = *(u_int *)(mtag + 1);

		if (!(dlt == DLT_IEEE802_11 || dlt == DLT_IEEE802_11_RADIO))
			goto fallback;

		wh = mtod(m, struct ieee80211_frame *);
		switch (wh->i_fc[1] & IEEE80211_FC1_DIR_MASK) {
		case IEEE80211_FC1_DIR_NODS:
		case IEEE80211_FC1_DIR_FROMDS:
			addr = wh->i_addr1;
			break;
		case IEEE80211_FC1_DIR_DSTODS:
		case IEEE80211_FC1_DIR_TODS:
			addr = wh->i_addr3;
			break;
		default:
			goto bad;
		}

		ni = ieee80211_find_txnode(ic, addr);
		if (ni == NULL)
			ni = ieee80211_ref_node(ic->ic_bss);
		if (ni == NULL) {
			XYLog("%s: no node for dst %s, "
			    "discard raw tx frame\n", ifp->if_xname,
			    ether_sprintf(addr));
			ic->ic_stats.is_tx_nonode++;
			goto bad;
		}
		ni->ni_inact = 0;

		*pni = ni;
		return (m);
	}

fallback:
    if (mbuf_len(m) < sizeof(struct ether_header)) {
        mbuf_pullup(&m, sizeof(struct ether_header));
        if (m == NULL) {
            ic->ic_stats.is_tx_nombuf++;
            goto bad;
        }
    }
    memcpy(&eh, mtod(m, caddr_t), sizeof(struct ether_header));

    ni = ieee80211_find_txnode(ic, eh.ether_dhost);
    if (ni == NULL) {
        DPRINTF(("no node for dst %s, discard frame\n",
                 ether_sprintf(eh.ether_dhost)));
        ic->ic_stats.is_tx_nonode++;
        goto bad;
    }

#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_HOSTAP && ni != ic->ic_bss &&
        ni->ni_state != IEEE80211_STA_ASSOC) {
        ic->ic_stats.is_tx_nonode++;
        goto bad;
    }
#endif

    if ((ic->ic_flags & IEEE80211_F_RSNON) &&
        !ni->ni_port_valid &&
        eh.ether_type != htons(ETHERTYPE_PAE)) {
        DPRINTF(("port not valid: %s\n",
                 ether_sprintf(eh.ether_dhost)));
        ic->ic_stats.is_tx_noauth++;
        goto bad;
    }

    if ((ic->ic_flags & IEEE80211_F_COUNTERM) &&
        ni->ni_rsncipher == IEEE80211_CIPHER_TKIP)
    /* XXX TKIP countermeasures! */;

    ni->ni_inact = 0;

    if ((ic->ic_flags & IEEE80211_F_QOS) &&
        (ni->ni_flags & IEEE80211_NODE_QOS) &&
        /* do not QoS-encapsulate EAPOL frames */
        eh.ether_type != htons(ETHERTYPE_PAE)) {
        struct ieee80211_tx_ba *ba;
        tid = ieee80211_classify(ic, m);
        ba = &ni->ni_tx_ba[tid];
        /* We use QoS data frames for aggregation only. */
        if (ba->ba_state != IEEE80211_BA_AGREED) {
            hdrlen = sizeof(struct ieee80211_frame);
            addqos = 0;
            if ((ic->ic_caps & IEEE80211_C_TX_AMPDU_SETUP_IN_RS) == 0 &&
                ieee80211_can_use_ampdu(ic, ni))
                ieee80211_node_trigger_addba_req(ni, tid);
        } else {
            hdrlen = sizeof(struct ieee80211_qosframe);
            addqos = 1;
        }
    } else {
        hdrlen = sizeof(struct ieee80211_frame);
        addqos = 0;
    }
    mbuf_adj(m, sizeof(struct ether_header) - LLC_SNAPFRAMELEN);
    llc = mtod(m, struct llc *);
    llc->llc_dsap = llc->llc_ssap = LLC_SNAP_LSAP;
    llc->llc_control = LLC_UI;
    llc->llc_snap.org_code[0] = 0;
    llc->llc_snap.org_code[1] = 0;
    llc->llc_snap.org_code[2] = 0;
    llc->llc_snap.ether_type = eh.ether_type;
    mbuf_prepend(&m, hdrlen, MBUF_DONTWAIT);
    if (m == NULL) {
        ic->ic_stats.is_tx_nombuf++;
        goto bad;
    }
    wh = mtod(m, struct ieee80211_frame *);
    wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_DATA;
    *(u_int16_t *)&wh->i_dur[0] = 0;
    if (addqos) {
        struct ieee80211_qosframe *qwh =
        (struct ieee80211_qosframe *)wh;
        u_int16_t qos = tid;

        if (ic->ic_tid_noack & (1 << tid))
            qos |= IEEE80211_QOS_ACK_POLICY_NOACK;
        else {
            /* Use HT immediate block-ack. */
            qos |= IEEE80211_QOS_ACK_POLICY_NORMAL;
        }
        qwh->i_fc[0] |= IEEE80211_FC0_SUBTYPE_QOS;
        *(u_int16_t *)qwh->i_qos = htole16(qos);
        *(u_int16_t *)qwh->i_seq =
        htole16(ni->ni_qos_txseqs[tid] << IEEE80211_SEQ_SEQ_SHIFT);
        ni->ni_qos_txseqs[tid] = (ni->ni_qos_txseqs[tid] + 1) & 0xfff;
    } else {
        *(u_int16_t *)&wh->i_seq[0] =
        htole16(ni->ni_txseq << IEEE80211_SEQ_SEQ_SHIFT);
        ni->ni_txseq = (ni->ni_txseq + 1) & 0xfff;
    }
    switch (ic->ic_opmode) {
        case IEEE80211_M_STA:
            wh->i_fc[1] = IEEE80211_FC1_DIR_TODS;
            IEEE80211_ADDR_COPY(wh->i_addr1, ni->ni_bssid);
            IEEE80211_ADDR_COPY(wh->i_addr2, eh.ether_shost);
            IEEE80211_ADDR_COPY(wh->i_addr3, eh.ether_dhost);
            break;
#ifndef IEEE80211_STA_ONLY
        case IEEE80211_M_IBSS:
        case IEEE80211_M_AHDEMO:
            wh->i_fc[1] = IEEE80211_FC1_DIR_NODS;
            IEEE80211_ADDR_COPY(wh->i_addr1, eh.ether_dhost);
            IEEE80211_ADDR_COPY(wh->i_addr2, eh.ether_shost);
            IEEE80211_ADDR_COPY(wh->i_addr3, ic->ic_bss->ni_bssid);
            break;
        case IEEE80211_M_HOSTAP:
            wh->i_fc[1] = IEEE80211_FC1_DIR_FROMDS;
            IEEE80211_ADDR_COPY(wh->i_addr1, eh.ether_dhost);
            IEEE80211_ADDR_COPY(wh->i_addr2, ni->ni_bssid);
            IEEE80211_ADDR_COPY(wh->i_addr3, eh.ether_shost);
            break;
#endif
        default:
            /* should not get there */
            goto bad;
    }

    if ((ic->ic_flags & IEEE80211_F_WEPON) ||
        ((ic->ic_flags & IEEE80211_F_RSNON) &&
         (ni->ni_flags & IEEE80211_NODE_TXPROT)))
        wh->i_fc[1] |= IEEE80211_FC1_PROTECTED;

#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
        ieee80211_pwrsave(ic, m, ni) != 0) {
        *pni = NULL;
        return NULL;
    }
#endif
    *pni = ni;
    return m;
bad:
    mbuf_freem(m);
    if (ni != NULL)
        ieee80211_release_node(ic, ni);
    *pni = NULL;
    return NULL;
}

/*
 * Add a Capability Information field to a frame (see 7.3.1.4).
 */
u_int8_t *
ieee80211_add_capinfo(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
	u_int16_t capinfo;

#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_IBSS)
        capinfo = IEEE80211_CAPINFO_IBSS;
    else if (ic->ic_opmode == IEEE80211_M_HOSTAP)
        capinfo = IEEE80211_CAPINFO_ESS;
    else
#endif
        capinfo = 0;
#ifndef IEEE80211_STA_ONLY
    if (ic->ic_opmode == IEEE80211_M_HOSTAP &&
        (ic->ic_flags & (IEEE80211_F_WEPON | IEEE80211_F_RSNON)))
        capinfo |= IEEE80211_CAPINFO_PRIVACY;
#endif
    /* NB: some 11a AP's reject the request when short preamble is set */
    if ((ic->ic_flags & IEEE80211_F_SHPREAMBLE) &&
        IEEE80211_IS_CHAN_2GHZ(ni->ni_chan))
        capinfo |= IEEE80211_CAPINFO_SHORT_PREAMBLE;
    if (ic->ic_flags & IEEE80211_F_SHSLOT)
        capinfo |= IEEE80211_CAPINFO_SHORT_SLOTTIME;
    LE_WRITE_2(frm, capinfo);
    return frm + 2;
}

/*
 * Add an SSID element to a frame (see 7.3.2.1).
 */
u_int8_t *
ieee80211_add_ssid(u_int8_t *frm, const u_int8_t *ssid, u_int len)
{
	*frm++ = IEEE80211_ELEMID_SSID;
    *frm++ = len;
    memcpy(frm, ssid, len);
    return frm + len;
}

/*
 * Add a supported rates element to a frame (see 7.3.2.2).
 */
u_int8_t *
ieee80211_add_rates(u_int8_t *frm, const struct ieee80211_rateset *rs)
{
	int nrates;

	*frm++ = IEEE80211_ELEMID_RATES;
    nrates = min(rs->rs_nrates, IEEE80211_RATE_SIZE);
    *frm++ = nrates;
    memcpy(frm, rs->rs_rates, nrates);
    return frm + nrates;
}

#ifndef IEEE80211_STA_ONLY
/*
 * Add a DS Parameter Set element to a frame (see 7.3.2.4).
 */
u_int8_t *
ieee80211_add_ds_params(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
	*frm++ = IEEE80211_ELEMID_DSPARMS;
    *frm++ = 1;
    *frm++ = ieee80211_chan2ieee(ic, ni->ni_chan);
    return frm;
}

/*
 * Add a TIM element to a frame (see 7.3.2.6 and Annex L).
 */
u_int8_t *
ieee80211_add_tim(u_int8_t *frm, struct ieee80211com *ic)
{
	u_int i, offset = 0, len;

	/* find first non-zero octet in the virtual bit map */
    for (i = 0; i < ic->ic_tim_len && ic->ic_tim_bitmap[i] == 0; i++);

    /* clear the lsb as it is reserved for the broadcast indication bit */
    if (i < ic->ic_tim_len)
        offset = i & ~1;

    /* find last non-zero octet in the virtual bit map */
    for (i = ic->ic_tim_len - 1; i > 0 && ic->ic_tim_bitmap[i] == 0; i--);

    len = i - offset + 1;

    *frm++ = IEEE80211_ELEMID_TIM;
    *frm++ = len + 3;        /* length */
    *frm++ = ic->ic_dtim_count;    /* DTIM count */
    *frm++ = ic->ic_dtim_period;    /* DTIM period */

    /* Bitmap Control */
    *frm = offset;
    /* set broadcast/multicast indication bit if necessary */
    if (ic->ic_dtim_count == 0 && ic->ic_tim_mcast_pending)
        *frm |= 0x01;
    frm++;

    /* Partial Virtual Bitmap */
    memcpy(frm, &ic->ic_tim_bitmap[offset], len);
    return frm + len;
}

/*
 * Add an IBSS Parameter Set element to a frame (see 7.3.2.7).
 */
u_int8_t *
ieee80211_add_ibss_params(u_int8_t *frm, const struct ieee80211_node *ni)
{
	*frm++ = IEEE80211_ELEMID_IBSSPARMS;
    *frm++ = 2;
    LE_WRITE_2(frm, 0);    /* TODO: ATIM window */
    return frm + 2;
}

/*
 * Add an EDCA Parameter Set element to a frame (see 7.3.2.29).
 */
u_int8_t *
ieee80211_add_edca_params(u_int8_t *frm, struct ieee80211com *ic)
{
	const struct ieee80211_edca_ac_params *edca;
	int aci;

	*frm++ = IEEE80211_ELEMID_EDCAPARMS;
    *frm++ = 18;    /* length */
    *frm++ = 0;    /* QoS Info */
    *frm++ = 0;    /* reserved */

    /* setup AC Parameter Records */
    edca = ieee80211_edca_table[ic->ic_curmode];
    for (aci = 0; aci < EDCA_NUM_AC; aci++) {
        const struct ieee80211_edca_ac_params *ac = &edca[aci];

        *frm++ = (aci << 5) | ((ac->ac_acm & 0x1) << 4) |
             (ac->ac_aifsn & 0xf);
        *frm++ = (ac->ac_ecwmax << 4) |
             (ac->ac_ecwmin & 0xf);
        LE_WRITE_2(frm, ac->ac_txoplimit); frm += 2;
    }
    return frm;
}

/*
 * Add an ERP element to a frame (see 7.3.2.13).
 */
u_int8_t *
ieee80211_add_erp(u_int8_t *frm, struct ieee80211com *ic)
{
	u_int8_t erp;
	int nonerpsta = 0;

	*frm++ = IEEE80211_ELEMID_ERP;
    *frm++ = 1;
    erp = 0;
    /*
     * The NonERP_Present bit shall be set to 1 when a NonERP STA
     * is associated with the BSS.
     */
    ieee80211_iterate_nodes(ic, ieee80211_count_nonerpsta, &nonerpsta);
    if (nonerpsta != 0)
        erp |= IEEE80211_ERP_NON_ERP_PRESENT;
    /*
     * If one or more NonERP STAs are associated in the BSS, the
     * Use_Protection bit shall be set to 1 in transmitted ERP
     * Information Elements.
     */
    if (ic->ic_flags & IEEE80211_F_USEPROT)
        erp |= IEEE80211_ERP_USE_PROTECTION;
    /*
     * The Barker_Preamble_Mode bit shall be set to 1 by the ERP
     * Information Element sender if one or more associated NonERP
     * STAs are not short preamble capable.
     */
    if (!(ic->ic_flags & IEEE80211_F_SHPREAMBLE))
        erp |= IEEE80211_ERP_BARKER_MODE;
    *frm++ = erp;
    return frm;
}
#endif	/* IEEE80211_STA_ONLY */

/*
 * Add a QoS Capability element to a frame (see 7.3.2.35).
 */
u_int8_t *
ieee80211_add_qos_capability(u_int8_t *frm, struct ieee80211com *ic)
{
	*frm++ = IEEE80211_ELEMID_QOS_CAP;
    *frm++ = 1;
    *frm++ = 0;    /* QoS Info */
    return frm;
}

#define    WME_OUI_BYTES        0x00, 0x50, 0xf2

/*
 * Add a Wifi-Alliance WME (aka WMM) info element to a frame.
 * WME is a requirement for Wifi-Alliance compliance and some
 * 11n APs will not negotiate HT if this element is missing.
 */
uint8_t *
ieee80211_add_wme_info(uint8_t *frm, struct ieee80211com *ic)
{
	static const struct ieee80211_wme_info info = {
        .wme_id        = IEEE80211_ELEMID_VENDOR,
        .wme_len    = sizeof(struct ieee80211_wme_info) - 2,
        .wme_oui    = { WME_OUI_BYTES },
        .wme_type    = WME_OUI_TYPE,
        .wme_subtype    = WME_INFO_OUI_SUBTYPE,
        .wme_version    = WME_VERSION,
        .wme_info    = 0,
    };
    memcpy(frm, &info, sizeof(info));
    return frm + sizeof(info);
}

#ifndef IEEE80211_STA_ONLY
/*
 * Add a Wifi-Alliance WMM (aka WME) parameter element to a frame.
 */
uint8_t *
ieee80211_add_wme_param(uint8_t *frm, struct ieee80211com *ic)
{
	const struct ieee80211_edca_ac_params *edca;
	int aci;

	*frm++ = IEEE80211_ELEMID_VENDOR;
    *frm++ = 24;
    memcpy(frm, MICROSOFT_OUI, 3); frm += 3;
    *frm++ = 2; /* OUI type */
    *frm++ = 1; /* OUI subtype */
    *frm++ = 1; /* version */
    *frm++ = 0; /* info */
    *frm++ = 0; /* reserved */

    /* setup AC Parameter Records */
    edca = ieee80211_edca_table[ic->ic_curmode];
    for (aci = 0; aci < EDCA_NUM_AC; aci++) {
        const struct ieee80211_edca_ac_params *ac = &edca[aci];

        *frm++ = (aci << 5) | ((ac->ac_acm & 0x1) << 4) |
             (ac->ac_aifsn & 0xf);
        *frm++ = (ac->ac_ecwmax << 4) |
             (ac->ac_ecwmin & 0xf);
        LE_WRITE_2(frm, ac->ac_txoplimit); frm += 2;
    }

    return frm;
}
#endif

/*
 * Add an RSN element to a frame (see 802.11-2012 8.4.2.27)
 */
u_int8_t *
ieee80211_add_rsn_body(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni, int wpa)
{
	const u_int8_t *oui = wpa ? MICROSOFT_OUI : IEEE80211_OUI;
	u_int8_t *pcount;
    u_int16_t count, rsncaps;

	/* write Version field */
    LE_WRITE_2(frm, 1); frm += 2;

    /* write Group Data Cipher Suite field (see 802.11-2012 Table 8-99) */
    memcpy(frm, oui, 3); frm += 3;
    switch (ni->ni_rsngroupcipher) {
    case IEEE80211_CIPHER_WEP40:
        *frm++ = 1;
        break;
    case IEEE80211_CIPHER_TKIP:
        *frm++ = 2;
        break;
    case IEEE80211_CIPHER_CCMP:
        *frm++ = 4;
        break;
    case IEEE80211_CIPHER_WEP104:
        *frm++ = 5;
        break;
    default:
        /* can't get there */
        panic("invalid group data cipher!");
    }

    pcount = frm; frm += 2;
    count = 0;
    /* write Pairwise Cipher Suite List */
    if (ni->ni_rsnciphers & IEEE80211_CIPHER_USEGROUP) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 0;
        count++;
    }
    if (ni->ni_rsnciphers & IEEE80211_CIPHER_TKIP) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 2;
        count++;
    }
    if (ni->ni_rsnciphers & IEEE80211_CIPHER_CCMP) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 4;
        count++;
    }
    /* write Pairwise Cipher Suite Count field */
    LE_WRITE_2(pcount, count);

    pcount = frm; frm += 2;
    count = 0;
    /* write AKM Suite List (see Table 20dc) */
    if (ni->ni_rsnakms & IEEE80211_AKM_8021X) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 1;
        count++;
    }
    if (ni->ni_rsnakms & IEEE80211_AKM_PSK) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 2;
        count++;
    }
    if (!wpa && (ni->ni_rsnakms & IEEE80211_AKM_SHA256_8021X)) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 5;
        count++;
    }
    if (!wpa && (ni->ni_rsnakms & IEEE80211_AKM_SHA256_PSK)) {
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 6;
        count++;
    }
    if (!wpa && (ni->ni_rsnakms & IEEE80211_AKM_SAE)) {
        /* WPA3-Personal uses the SAE AKM suite (8). */
        memcpy(frm, oui, 3); frm += 3;
        *frm++ = 8;
        count++;
    }
    /* write AKM Suite List Count field */
    LE_WRITE_2(pcount, count);

    if (wpa)
        return frm;

    /* write RSN Capabilities field */
    rsncaps = (ni->ni_rsncaps & (IEEE80211_RSNCAP_PTKSA_RCNT_MASK |
        IEEE80211_RSNCAP_GTKSA_RCNT_MASK));
    if (ic->ic_caps & IEEE80211_C_MFP) {
        rsncaps |= IEEE80211_RSNCAP_MFPC;
        /*
         * SAE requires PMF, so mark it as required for an SAE join even
         * though F_MFPR is not set globally (that would also force PMF on
         * plain WPA2 networks).
         */
        if ((ic->ic_flags & IEEE80211_F_MFPR) ||
            (ni->ni_rsnakms & IEEE80211_AKM_SAE))
            rsncaps |= IEEE80211_RSNCAP_MFPR;
    }
    if (ic->ic_flags & IEEE80211_F_PBAR)
        rsncaps |= IEEE80211_RSNCAP_PBAC;
    LE_WRITE_2(frm, rsncaps); frm += 2;

    if (ni->ni_flags & IEEE80211_NODE_PMKID) {
        /* write PMKID Count field */
        LE_WRITE_2(frm, 1); frm += 2;
        /* write PMKID List (only 1) */
        memcpy(frm, ni->ni_pmkid, IEEE80211_PMKID_LEN);
        frm += IEEE80211_PMKID_LEN;
    }

    if (!(ic->ic_caps & IEEE80211_C_MFP))
        return frm;

    if ((ni->ni_flags & IEEE80211_NODE_PMKID) == 0) {
        /* no PMKID (PMKID Count=0) */
        LE_WRITE_2(frm, 0); frm += 2;
    }

    /* write Group Integrity Cipher Suite field */
    memcpy(frm, oui, 3); frm += 3;
    switch (ic->ic_rsngroupmgmtcipher) {
    case IEEE80211_CIPHER_BIP:
        *frm++ = 6;
        break;
    default:
        /* can't get there */
        panic("invalid integrity group cipher!");
    }
    return frm;
}

u_int8_t *
ieee80211_add_rsn(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
	u_int8_t *plen;

	*frm++ = IEEE80211_ELEMID_RSN;
    plen = frm++;    /* length filled in later */
    frm = ieee80211_add_rsn_body(frm, ic, ni, 0);

    /* write length field */
    *plen = frm - plen - 1;
    return frm;
}

/*
 * Add a vendor-specific WPA element to a frame.
 * This is required for compatibility with Wi-Fi Alliance WPA.
 */
u_int8_t *
ieee80211_add_wpa(u_int8_t *frm, struct ieee80211com *ic,
    const struct ieee80211_node *ni)
{
	u_int8_t *plen;

	*frm++ = IEEE80211_ELEMID_VENDOR;
    plen = frm++;    /* length filled in later */
    memcpy(frm, MICROSOFT_OUI, 3); frm += 3;
    *frm++ = 1;    /* WPA */
    frm = ieee80211_add_rsn_body(frm, ic, ni, 1);

    /* write length field */
    *plen = frm - plen - 1;
    return frm;
}

/*
 * Add the variable part of an SAE commit frame (802.11-2020 9.6.4.2):
 * the group id, then the scalar and the point.  H2E peers append the
 * anti-clogging token as an element extension; H&P peers embed it after
 * the group id instead.  We only generate H2E commits ourselves but must
 * reproduce a received token verbatim when retrying.
 */
u_int8_t *
ieee80211_add_sae_commit(u_int8_t *frm, const struct ieee80211_node *ni)
{
	LE_WRITE_2(frm, IEEE80211_SAE_CURVE_ID_P256);
	frm += 2;
	if (ni->ni_sae.sae_token_len != 0 && ni->ni_sae.sae_h2e == 0) {
		memcpy(frm, ni->ni_sae.sae_token, ni->ni_sae.sae_token_len);
		frm += ni->ni_sae.sae_token_len;
	}
	memcpy(frm, ni->ni_sae.sae_scalar, sizeof(ni->ni_sae.sae_scalar));
	frm += sizeof(ni->ni_sae.sae_scalar);
	memcpy(frm, ni->ni_sae.sae_element_x, sizeof(ni->ni_sae.sae_element_x));
	frm += sizeof(ni->ni_sae.sae_element_x);
	memcpy(frm, ni->ni_sae.sae_element_y, sizeof(ni->ni_sae.sae_element_y));
	frm += sizeof(ni->ni_sae.sae_element_y);
	if (ni->ni_sae.sae_token_len != 0 && ni->ni_sae.sae_h2e) {
		*frm++ = IEEE80211_ELEMID_EXTENSION;
		*frm++ = ni->ni_sae.sae_token_len + 1;
		*frm++ = IEEE80211_EID_EXT_ANTI_CLOGGING_TOKEN;
		memcpy(frm, ni->ni_sae.sae_token, ni->ni_sae.sae_token_len);
		frm += ni->ni_sae.sae_token_len;
	}
	return frm;
}

/*
 * Add the variable part of an SAE confirm frame: send-confirm followed by
 * the confirm hash over both commit elements.
 */
u_int8_t *
ieee80211_add_sae_confirm(u_int8_t *frm, struct ieee80211_node *ni)
{
	HMAC_SHA256_CTX ctx;

	if (ni->ni_sae.sae_send_confirm < 0xffff)
		ni->ni_sae.sae_send_confirm++;
	HMAC_SHA256_Init(&ctx, ni->ni_sae.sae_kck, sizeof(ni->ni_sae.sae_kck));
	LE_WRITE_2(frm, ni->ni_sae.sae_send_confirm);
	HMAC_SHA256_Update(&ctx, frm, 2);
	frm += 2;
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_scalar,
	    sizeof(ni->ni_sae.sae_scalar));
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_element_x,
	    sizeof(ni->ni_sae.sae_element_x));
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_element_y,
	    sizeof(ni->ni_sae.sae_element_y));
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_peer_scalar,
	    sizeof(ni->ni_sae.sae_peer_scalar));
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_peer_element_x,
	    sizeof(ni->ni_sae.sae_peer_element_x));
	HMAC_SHA256_Update(&ctx, ni->ni_sae.sae_peer_element_y,
	    sizeof(ni->ni_sae.sae_peer_element_y));
	HMAC_SHA256_Final(frm, &ctx);
	return frm + SHA256_DIGEST_LENGTH;
}

/*
 * Add an extended supported rates element to a frame (see 7.3.2.14).
 */
u_int8_t *
ieee80211_add_xrates(u_int8_t *frm, const struct ieee80211_rateset *rs)
{
	int nrates;

    _KASSERT(rs->rs_nrates > IEEE80211_RATE_SIZE);

    *frm++ = IEEE80211_ELEMID_XRATES;
    nrates = rs->rs_nrates - IEEE80211_RATE_SIZE;
    *frm++ = nrates;
    memcpy(frm, rs->rs_rates + IEEE80211_RATE_SIZE, nrates);
    return frm + nrates;
}

uint8_t *
ieee80211_add_ht_ie(uint8_t *frm, struct ieee80211com *ic, struct ieee80211_node *ni)
{
    *frm++ = IEEE80211_ELEMID_HTCAPS;
    *frm++ = 26;
    uint16_t cap = ni->ni_htcaps;;
    cap |= ic->ic_htcaps;
    switch (ni->ni_htop0 & IEEE80211_HTOP0_SCO_MASK) {
            XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
        case IEEE80211_HTOP0_SCO_SCA:
            XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
            if (ni->ni_chan != NULL) {
                XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
                if ((ni->ni_chan->ic_flags & IEEE80211_CHAN_HT40U) == 0) {
                    XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
                    cap &= ~IEEE80211_HTCAP_CBW20_40;
                    cap &= ~IEEE80211_HTCAP_SGI40;
                }
            }
            break;
        case IEEE80211_HTOP0_SCO_SCB:
            XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
            if (ni->ni_chan != NULL) {
                XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
                if ((ni->ni_chan->ic_flags & IEEE80211_CHAN_HT40D) == 0) {
                    XYLog("%s line=%d\n", __FUNCTION__, __LINE__);
                    cap &= ~IEEE80211_HTCAP_CBW20_40;
                    cap &= ~IEEE80211_HTCAP_SGI40;
                }
            }
            break;

        default:
            break;
    }
    LE_WRITE_2(frm, cap); frm += 2;
    *frm++ = ic->ic_ampdu_params;
    memcpy(frm, ic->ic_sup_mcs, 10); frm += 10;// rx_mask
    LE_WRITE_2(frm, (ic->ic_max_rxrate & IEEE80211_MCS_RX_RATE_HIGH)); frm += 2;// rx_highest
    *frm++ = ic->ic_tx_mcs_set;// tx_params
    *frm++ = 0; /* reserved */
    *frm++ = 0; /* reserved */
    *frm++ = 0; /* reserved */
    LE_WRITE_2(frm, ic->ic_htxcaps); frm += 2;
    LE_WRITE_4(frm, ic->ic_txbfcaps); frm += 4;
    *frm++ = ic->ic_aselcaps;
    return frm;
}

/*
 * Add an HT Capabilities element to a frame (see 7.3.2.57).
 */
uint8_t *
ieee80211_add_htcaps(uint8_t *frm, struct ieee80211com *ic)
{
	*frm++ = IEEE80211_ELEMID_HTCAPS;
    *frm++ = sizeof(struct ieee80211_ie_htcap) - 2;
    LE_WRITE_2(frm, ic->ic_htcaps); frm += 2;
    *frm++ = ic->ic_ampdu_params;
    memcpy(frm, ic->ic_sup_mcs, 10); frm += 10;
    LE_WRITE_2(frm, (ic->ic_max_rxrate & IEEE80211_MCS_RX_RATE_HIGH));
    frm += 2;
    *frm++ = ic->ic_tx_mcs_set;
    *frm++ = 0; /* reserved */
    *frm++ = 0; /* reserved */
    *frm++ = 0; /* reserved */
    LE_WRITE_2(frm, ic->ic_htxcaps); frm += 2;
    LE_WRITE_4(frm, ic->ic_txbfcaps); frm += 4;
    *frm++ = ic->ic_aselcaps;
    return frm;
}

uint8_t *
ieee80211_add_vhtcaps(uint8_t *frm, struct ieee80211com *ic)
{
    *frm++ = IEEE80211_ELEMID_VHT_CAP;
    *frm++ = sizeof(struct ieee80211_ie_vhtcap) - 2;
    /* 32-bit VHT capability */
    LE_WRITE_4(frm, ic->ic_vhtcaps); frm += 4;
    /* suppmcs */
    LE_WRITE_2(frm, ic->ic_vht_rx_mcs_map); frm += 2;
    LE_WRITE_2(frm, ic->ic_vht_rx_highest); frm += 2;
    LE_WRITE_2(frm, ic->ic_vht_tx_mcs_map); frm += 2;
    LE_WRITE_2(frm, ic->ic_vht_tx_highest); frm += 2;
    return frm;
}

uint8_t *
ieee80211_add_hecaps(uint8_t *frm, struct ieee80211com *ic)
{
    uint8_t *start = frm;
    *frm++ = IEEE80211_ELEMID_EXTENSION;
    frm++;
    *frm++ = IEEE80211_ELEMID_EXT_HE_CAPABILITY;
    memcpy(frm, &ic->ic_he_cap_elem, sizeof(ic->ic_he_cap_elem));
    frm += sizeof(ic->ic_he_cap_elem);
    memcpy(frm, &ic->ic_he_mcs_nss_supp.rx_mcs_80, 4);
    frm += 4;
    if (ic->ic_he_cap_elem.phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) {
        memcpy(frm, &ic->ic_he_mcs_nss_supp.rx_mcs_160, 4);
        frm += 4;
    }
    if (ic->ic_he_cap_elem.phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G) {
        memcpy(frm, &ic->ic_he_mcs_nss_supp.rx_mcs_80p80, 4);
        frm += 4;
    }
    unsigned ppe = ieee80211_he_ppe_size(ic->ic_ppe_thres[0],
        ic->ic_he_cap_elem.phy_cap_info);
    memcpy(frm, ic->ic_ppe_thres, ppe);
    frm += ppe;
    start[1] = frm - start - 2;
    return frm;
}

#ifndef IEEE80211_STA_ONLY
/*
 * Add an HT Operation element to a frame (see 7.3.2.58).
 */
u_int8_t *
ieee80211_add_htop(u_int8_t *frm, struct ieee80211com *ic)
{
	*frm++ = IEEE80211_ELEMID_HTOP;
    *frm++ = 22;
    *frm++ = ieee80211_chan2ieee(ic, ic->ic_bss->ni_chan);
    *frm++ = ic->ic_bss->ni_htop0;
    LE_WRITE_2(frm, ic->ic_bss->ni_htop1); frm += 2;
    LE_WRITE_2(frm, ic->ic_bss->ni_htop2); frm += 2;
    memset(frm, 0, 16); frm += 16;
    return frm;
}
#endif	/* !IEEE80211_STA_ONLY */

#ifndef IEEE80211_STA_ONLY
/*
 * Add a Timeout Interval element to a frame (see 7.3.2.49).
 */
u_int8_t *
ieee80211_add_tie(u_int8_t *frm, u_int8_t type, u_int32_t value)
{
	*frm++ = IEEE80211_ELEMID_TIE;
    *frm++ = 5;    /* length */
    *frm++ = type;    /* Timeout Interval type */
    LE_WRITE_4(frm, value);
    return frm + 4;
}
#endif

mbuf_t
ieee80211_getmgmt(int flags, int type, u_int pktlen)
{
	mbuf_t m;

	/* reserve space for 802.11 header */
	pktlen += sizeof(struct ieee80211_frame);

	if (pktlen > MCLBYTES)
		panic("management frame too large: %u", pktlen);
    mbuf_gethdr(flags, type, &m);
	if (m == NULL)
		return NULL;
	if (pktlen > mbuf_get_mhlen()) {
        mbuf_mclget(flags, type, &m);
		if (!(mbuf_flags(m) & MBUF_EXT))
			return mbuf_free(m);
	}
	mbuf_setdata(m, (u_int8_t*) mbuf_data(m) + sizeof(struct ieee80211_frame), mbuf_len(m) - sizeof(struct ieee80211_frame));
	return m;
}

/*-
 * Probe request frame format:
 * [tlv] SSID
 * [tlv] Supported rates
 * [tlv] Extended Supported Rates (802.11g)
 * [tlv] HT Capabilities (802.11n)
 */
mbuf_t
ieee80211_get_probe_req(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	const struct ieee80211_rateset *rs =
	    &ic->ic_sup_rates[ieee80211_chan2mode(ic, ni->ni_chan)];
	// A directed scan looks for one specific network, so the probe request
	// has to carry its name: a hidden network only answers a probe that
	// contains the name it is hiding. ic_des_essid holds the name of a join
	// in progress, the directed scan carries its own.
	const uint8_t *essid = ic->ic_des_essid;
	uint8_t esslen = ic->ic_des_esslen;
#ifdef AIRPORT_WCL
	if (ic->ic_wcl_scan_active && ic->ic_wcl_scan_ssid_length) {
		essid = ic->ic_wcl_scan_ssid;
		esslen = ic->ic_wcl_scan_ssid_length;
	}
#endif
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA,
	    2 + esslen +
	    2 + min(rs->rs_nrates, IEEE80211_RATE_SIZE) +
	    ((rs->rs_nrates > IEEE80211_RATE_SIZE) ?
		2 + rs->rs_nrates - IEEE80211_RATE_SIZE : 0) +
	    ((ic->ic_flags & IEEE80211_F_HTON) ? sizeof(struct ieee80211_ie_htcap) + sizeof(struct ieee80211_wme_info) : 0) +
        ((ic->ic_flags & IEEE80211_F_VHTON) ? sizeof(struct ieee80211_ie_vhtcap) : 0));
	if (m == NULL)
		return NULL;

	frm = mtod(m, u_int8_t *);
	frm = ieee80211_add_ssid(frm, essid, esslen);
	frm = ieee80211_add_rates(frm, rs);
	if (rs->rs_nrates > IEEE80211_RATE_SIZE)
		frm = ieee80211_add_xrates(frm, rs);
	if (ic->ic_flags & IEEE80211_F_HTON) {
		frm = ieee80211_add_htcaps(frm, ic);
		frm = ieee80211_add_wme_info(frm, ic);
	}
    if (ic->ic_flags & IEEE80211_F_VHTON)
        frm = ieee80211_add_vhtcaps(frm, ic);
    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}

#ifndef IEEE80211_STA_ONLY
/*-
 * Probe response frame format:
 * [8]   Timestamp
 * [2]   Beacon interval
 * [2]   Capability
 * [tlv] Service Set Identifier (SSID)
 * [tlv] Supported rates
 * [tlv] DS Parameter Set (802.11g)
 * [tlv] ERP Information (802.11g)
 * [tlv] Extended Supported Rates (802.11g)
 * [tlv] RSN (802.11i)
 * [tlv] EDCA Parameter Set (802.11e)
 * [tlv] HT Capabilities (802.11n)
 * [tlv] HT Operation (802.11n)
 */
mbuf_t
ieee80211_get_probe_resp(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	const struct ieee80211_rateset *rs = &ic->ic_bss->ni_rates;
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA,
	    8 + 2 + 2 +
	    2 + ni->ni_esslen +
	    2 + min(rs->rs_nrates, IEEE80211_RATE_SIZE) +
	    2 + 1 +
	    ((ic->ic_opmode == IEEE80211_M_IBSS) ? 2 + 2 : 0) +
	    ((ic->ic_curmode == IEEE80211_MODE_11G) ? 2 + 1 : 0) +
	    ((rs->rs_nrates > IEEE80211_RATE_SIZE) ?
		2 + rs->rs_nrates - IEEE80211_RATE_SIZE : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ic->ic_bss->ni_rsnprotos & IEEE80211_PROTO_RSN)) ?
		2 + IEEE80211_RSNIE_MAXLEN : 0) +
	    ((ic->ic_flags & IEEE80211_F_QOS) ? 2 + 18 : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ic->ic_bss->ni_rsnprotos & IEEE80211_PROTO_WPA)) ?
		2 + IEEE80211_WPAIE_MAXLEN : 0) +
	    ((ic->ic_flags & IEEE80211_F_HTON) ? 28 + 24 + 26 : 0));
	if (m == NULL)
		return NULL;

	frm = mtod(m, u_int8_t *);
	memset(frm, 0, 8); frm += 8;	/* timestamp is set by hardware */
	LE_WRITE_2(frm, ic->ic_bss->ni_intval); frm += 2;
	frm = ieee80211_add_capinfo(frm, ic, ni);
	frm = ieee80211_add_ssid(frm, ic->ic_bss->ni_essid,
	    ic->ic_bss->ni_esslen);
	frm = ieee80211_add_rates(frm, rs);
	frm = ieee80211_add_ds_params(frm, ic, ni);
	if (ic->ic_opmode == IEEE80211_M_IBSS)
		frm = ieee80211_add_ibss_params(frm, ni);
	if (ic->ic_curmode == IEEE80211_MODE_11G)
		frm = ieee80211_add_erp(frm, ic);
	if (rs->rs_nrates > IEEE80211_RATE_SIZE)
		frm = ieee80211_add_xrates(frm, rs);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ic->ic_bss->ni_rsnprotos & IEEE80211_PROTO_RSN))
		frm = ieee80211_add_rsn(frm, ic, ic->ic_bss);
	if (ic->ic_flags & IEEE80211_F_QOS)
		frm = ieee80211_add_edca_params(frm, ic);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ic->ic_bss->ni_rsnprotos & IEEE80211_PROTO_WPA))
		frm = ieee80211_add_wpa(frm, ic, ic->ic_bss);
	if (ic->ic_flags & IEEE80211_F_HTON) {
		frm = ieee80211_add_htcaps(frm, ic);
		frm = ieee80211_add_htop(frm, ic);
		frm = ieee80211_add_wme_param(frm, ic);
	}

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}
#endif	/* IEEE80211_STA_ONLY */

/*-
 * Authentication frame format:
 * [2] Authentication algorithm number
 * [2] Authentication transaction sequence number
 * [2] Status code
 */
mbuf_t
ieee80211_get_auth(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t status, u_int16_t seq)
{
	mbuf_t m;
    u_int8_t *frm;
	u_int16_t alg = IEEE80211_AUTH_ALG_OPEN;
	int sae_commit = 0, sae_confirm = 0;
	size_t sae_len = 0;
	u_int8_t scalar[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t element_x[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t element_y[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t rand[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t k[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t kck[IEEE80211_SAE_MAX_ECC_PRIME_LEN] = {0};
	u_int8_t pmk[IEEE80211_PMK_LEN] = {0};
	u_int8_t pmkid[IEEE80211_PMKID_LEN] = {0};

	/*
	 * SAE auth frames replace the open/shared sequence with a commit
	 * then a confirm.  Nothing here runs unless the -itlwmwpa3 boot
	 * argument turned WPA3 on for this interface.
	 */
	if (ieee80211_node_allow_wpa3(ic, ni) && status == IEEE80211_STATUS_SUCCESS) {
		if (!ic->ic_sae_pwe_valid ||
		    (ic->ic_xflags & IEEE80211_F_SAE_PWE) == 0 ||
		    !ieee80211_sae_auth_current(ic, ni))
			return NULL;
		if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
		    ni->ni_sae.sae_state == SAE_STATE_NOTHING) {
			if (ieee80211_sae_derive_commit_elem(scalar, element_x,
			    element_y, rand, ic->ic_sae_pwe) != 0)
				goto sae_error;
			sae_commit = 1;
		} else if (seq == IEEE80211_AUTH_OPEN_REQUEST &&
		    ni->ni_sae.sae_state == SAE_STATE_COMMITTED) {
			/* Retransmit the commit without re-deriving it. */
			sae_commit = 2;
		} else if (seq == IEEE80211_AUTH_OPEN_RESPONSE &&
		    ni->ni_sae.sae_state ==
		    (SAE_EVENT_COMMIT_SENT | SAE_EVENT_PEER_COMMIT_RECEIVED)) {
			if (ieee80211_sae_derive_shared_secret(k,
			    ni->ni_sae.sae_peer_scalar,
			    ni->ni_sae.sae_peer_element_x,
			    ni->ni_sae.sae_peer_element_y, ic->ic_sae_pwe,
			    ni->ni_sae.sae_rand) != IEEE80211_STATUS_SUCCESS ||
			    ieee80211_sae_derive_secret_keys(kck, pmk, pmkid, k,
			    ni->ni_sae.sae_scalar,
			    ni->ni_sae.sae_peer_scalar) != 0)
				goto sae_error;
			sae_confirm = 1;
		} else if (seq == IEEE80211_AUTH_OPEN_RESPONSE &&
		    ni->ni_sae.sae_state == SAE_STATE_CONFIRMED) {
			sae_confirm = 2;
		} else {
			goto sae_error;
		}
		alg = IEEE80211_AUTH_ALG_SAE;
	}

	if (sae_commit) {
		status = ni->ni_sae.sae_h2e ?
		    IEEE80211_STATUS_H2E : IEEE80211_STATUS_SUCCESS;
		sae_len = 2 + sizeof(scalar) + sizeof(element_x) + sizeof(element_y);
		if (ni->ni_sae.sae_token_len != 0)
			sae_len += ni->ni_sae.sae_token_len +
			    (ni->ni_sae.sae_h2e ? 3 : 0);
	} else if (sae_confirm) {
		sae_len = 2 + SHA256_DIGEST_LENGTH;
	}

	if (sae_len != 0) {
		m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, 2 * 3 + sae_len);
		if (m == NULL)
			goto sae_error;
		mbuf_pkthdr_setlen(m, 2 * 3 + sae_len);
		mbuf_setlen(m, 2 * 3 + sae_len);
	} else {
		mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
		if (m == NULL)
			return NULL;
		mbuf_align_32(m, 2 * 3);
		mbuf_pkthdr_setlen(m, 2 * 3);
		mbuf_setlen(m, 2 * 3);
	}

    frm = mtod(m, u_int8_t *);
    LE_WRITE_2(frm, alg); frm += 2;
    LE_WRITE_2(frm, seq); frm += 2;
    LE_WRITE_2(frm, status);

	if (sae_commit) {
		frm += 2;
		if (sae_commit == 1) {
			memcpy(ni->ni_sae.sae_scalar, scalar, sizeof(scalar));
			memcpy(ni->ni_sae.sae_element_x, element_x, sizeof(element_x));
			memcpy(ni->ni_sae.sae_element_y, element_y, sizeof(element_y));
			memcpy(ni->ni_sae.sae_rand, rand, sizeof(rand));
			/* These elements belong to this transmitter address only. */
			IEEE80211_ADDR_COPY(ni->ni_sae.sae_ownaddr, ic->ic_myaddr);
			ni->ni_sae.sae_state |= SAE_EVENT_COMMIT_SENT;
		}
		frm = ieee80211_add_sae_commit(frm, ni);
	} else if (sae_confirm) {
		frm += 2;
		if (sae_confirm == 1) {
			memcpy(ni->ni_sae.sae_kck, kck, sizeof(kck));
			memcpy(ni->ni_sae.sae_pmk, pmk, sizeof(pmk));
			memcpy(ni->ni_sae.sae_pmkid, pmkid, sizeof(pmkid));
			ni->ni_sae.sae_state |= SAE_EVENT_CONFIRM_SENT;
		}
		frm = ieee80211_add_sae_confirm(frm, ni);
	}

	explicit_bzero(scalar, sizeof(scalar));
	explicit_bzero(element_x, sizeof(element_x));
	explicit_bzero(element_y, sizeof(element_y));
	explicit_bzero(rand, sizeof(rand));
	explicit_bzero(k, sizeof(k));
	explicit_bzero(kck, sizeof(kck));
	explicit_bzero(pmk, sizeof(pmk));
	explicit_bzero(pmkid, sizeof(pmkid));
	return m;

sae_error:
	explicit_bzero(scalar, sizeof(scalar));
	explicit_bzero(element_x, sizeof(element_x));
	explicit_bzero(element_y, sizeof(element_y));
	explicit_bzero(rand, sizeof(rand));
	explicit_bzero(k, sizeof(k));
	explicit_bzero(kck, sizeof(kck));
	explicit_bzero(pmk, sizeof(pmk));
	explicit_bzero(pmkid, sizeof(pmkid));
	return NULL;
}

/*-
 * Deauthentication frame format:
 * [2] Reason code
 */
mbuf_t
ieee80211_get_deauth(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t reason)
{
	mbuf_t m;

    mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
    if (m == NULL)
        return NULL;
    mbuf_align_32(m, 2);

    mbuf_pkthdr_setlen(m, 2);
    mbuf_setlen(m, 2);
    *mtod(m, u_int16_t *) = htole16(reason);

	return m;
}

/*-
 * (Re)Association request frame format:
 * [2]   Capability information
 * [2]   Listen interval
 * [6*]  Current AP address (Reassociation only)
 * [tlv] SSID
 * [tlv] Supported rates
 * [tlv] Extended Supported Rates (802.11g)
 * [tlv] RSN (802.11i)
 * [tlv] QoS Capability (802.11e)
 * [tlv] HT Capabilities (802.11n)
 */
mbuf_t
ieee80211_get_assoc_req(struct ieee80211com *ic, struct ieee80211_node *ni,
    int type)
{
	const struct ieee80211_rateset *rs = &ni->ni_rates;
	mbuf_t m;
	u_int8_t *frm;
	u_int16_t capinfo;
	/* VHT is only defined for 5 GHz; do not advertise it on 2.4 GHz. */
	int vht_on = (ic->ic_flags & IEEE80211_F_VHTON) &&
	    !IEEE80211_IS_CHAN_2GHZ(ni->ni_chan);

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA,
	    2 + 2 +
	    ((type == IEEE80211_FC0_SUBTYPE_REASSOC_REQ) ?
		IEEE80211_ADDR_LEN : 0) +
	    2 + ni->ni_esslen +
	    2 + min(rs->rs_nrates, IEEE80211_RATE_SIZE) +
	    ((rs->rs_nrates > IEEE80211_RATE_SIZE) ?
		2 + rs->rs_nrates - IEEE80211_RATE_SIZE : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ni->ni_rsnprotos & IEEE80211_PROTO_RSN)) ?
		2 + IEEE80211_RSNIE_MAXLEN : 0) +
	    /* RSNXE is mandatory alongside the RSN IE when SAE is offered. */
	    ((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ni->ni_rsnakms & IEEE80211_AKM_SAE) ?
		2 + IEEE80211_RSNXEIE_MAXLEN : 0) +
	    ((ni->ni_flags & IEEE80211_NODE_QOS) ? 2 + 1 : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ni->ni_rsnprotos & IEEE80211_PROTO_WPA)) ?
		2 + IEEE80211_WPAIE_MAXLEN : 0) +
	    ((ic->ic_flags & IEEE80211_F_HTON) ? sizeof(struct ieee80211_ie_htcap) + sizeof(struct ieee80211_wme_info) : 0) +
        (vht_on ? sizeof(struct ieee80211_ie_vhtcap) + 2 : 0) +
        ((ic->ic_flags & IEEE80211_F_HEON) ? (sizeof(struct ieee80211_he_cap_elem) + 2 + 1 + sizeof(struct ieee80211_he_mcs_nss_supp) + IEEE80211_HE_PPE_THRES_MAX_LEN) : 0)
        + 9
	);
	if (m == NULL)
		return NULL;

	frm = mtod(m, u_int8_t *);
	capinfo = IEEE80211_CAPINFO_ESS;
	if (ic->ic_flags & IEEE80211_F_WEPON)
		capinfo |= IEEE80211_CAPINFO_PRIVACY;
	if ((ic->ic_flags & IEEE80211_F_SHPREAMBLE) &&
	    IEEE80211_IS_CHAN_2GHZ(ni->ni_chan))
		capinfo |= IEEE80211_CAPINFO_SHORT_PREAMBLE;
	if (ic->ic_caps & IEEE80211_C_SHSLOT)
		capinfo |= IEEE80211_CAPINFO_SHORT_SLOTTIME;
	LE_WRITE_2(frm, capinfo); frm += 2;
	LE_WRITE_2(frm, ic->ic_lintval); frm += 2;
	if (type == IEEE80211_FC0_SUBTYPE_REASSOC_REQ) {
		IEEE80211_ADDR_COPY(frm, ic->ic_bss->ni_bssid);
		frm += IEEE80211_ADDR_LEN;
	}
	frm = ieee80211_add_ssid(frm, ni->ni_essid, ni->ni_esslen);
	frm = ieee80211_add_rates(frm, rs);
	if (rs->rs_nrates > IEEE80211_RATE_SIZE)
		frm = ieee80211_add_xrates(frm, rs);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
		(ni->ni_rsnprotos & IEEE80211_PROTO_RSN)) {
#ifdef USE_APPLE_SUPPLICANT
		if (ic->ic_rsn_ie_override[1] > 0) {
			memcpy(frm, ic->ic_rsn_ie_override, 2 + ic->ic_rsn_ie_override[1]);
			frm += 2 + ic->ic_rsn_ie_override[1];
		}
		else
#endif
		frm = ieee80211_add_rsn(frm, ic, ni);
	}
	/*
	 * SAE-capable APs expect the RSNXE right after the RSN IE.  We only
	 * ever advertise H2E, so there is a single possible element.
	 */
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ni->ni_rsnakms & IEEE80211_AKM_SAE))
		frm = ieee80211_add_rsnxe_h2e(frm);
	if (ni->ni_flags & IEEE80211_NODE_QOS)
		frm = ieee80211_add_qos_capability(frm, ic);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
		(ni->ni_rsnprotos & IEEE80211_PROTO_WPA)) {
#ifdef USE_APPLE_SUPPLICANT
		if (ic->ic_rsn_ie_override[1] > 0) {
			memcpy(frm, ic->ic_rsn_ie_override, 2 + ic->ic_rsn_ie_override[1]);
			frm += 2 + ic->ic_rsn_ie_override[1];
		}
		else
#endif
		frm = ieee80211_add_wpa(frm, ic, ni);
	}
	if (ic->ic_flags & IEEE80211_F_HTON) {
		frm = ieee80211_add_htcaps(frm, ic);
		frm = ieee80211_add_wme_info(frm, ic);
	}

    if (vht_on)
        frm = ieee80211_add_vhtcaps(frm, ic);

    ni->ni_he_requested = ieee80211_he_supported(ic, ni);
    if (ni->ni_he_requested)
        frm = ieee80211_add_hecaps(frm, ic);
    /*
     * Append the Apple Device IE (OUI 00:17:f2, type 0x0a, TLV 0x00 len 1 val 0x04),
     * matching WCLWnmAgent::addAppleDeviceIE. iOS Personal Hotspot in hidden Instant
     * Hotspot mode rejects association requests that omit this IE ("Non-Apple device
     * joining when in hidden mode, rejecting association").
     */
    {
        static const u_int8_t apple_device_ie[9] = {
            IEEE80211_ELEMID_VENDOR, 7, 0x00, 0x17, 0xf2, 0x0a, 0x00, 0x01, 0x04
        };
        memcpy(frm, apple_device_ie, sizeof(apple_device_ie));
        frm += sizeof(apple_device_ie);
    }

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

#if defined(AIRPORT_WCL) && defined(DEBUG)
    XYLog("%s capinfo=0x%04x listen=%d rates=%d ht=%d wmm=%d vht=%d he=%d len=%zu\n",
        __FUNCTION__, (unsigned int)capinfo, ic->ic_lintval, rs->rs_nrates,
        !!(ic->ic_flags & IEEE80211_F_HTON),
        !!(ic->ic_flags & IEEE80211_F_HTON),
        !!vht_on, ni->ni_he_requested, l);
#endif

	return m;
}

#ifndef IEEE80211_STA_ONLY
/*-
 * (Re)Association response frame format:
 * [2]   Capability information
 * [2]   Status code
 * [2]   Association ID (AID)
 * [tlv] Supported rates
 * [tlv] Extended Supported Rates (802.11g)
 * [tlv] EDCA Parameter Set (802.11e)
 * [tlv] Timeout Interval (802.11w)
 * [tlv] HT Capabilities (802.11n)
 * [tlv] HT Operation (802.11n)
 */
mbuf_t
ieee80211_get_assoc_resp(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t status)
{
	const struct ieee80211_rateset *rs = &ni->ni_rates;
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA,
	    2 + 2 + 2 +
	    2 + min(rs->rs_nrates, IEEE80211_RATE_SIZE) +
	    ((rs->rs_nrates > IEEE80211_RATE_SIZE) ?
		2 + rs->rs_nrates - IEEE80211_RATE_SIZE : 0) +
	    ((ni->ni_flags & IEEE80211_NODE_QOS) ? 2 + 18 : 0) +
	    ((status == IEEE80211_STATUS_TRY_AGAIN_LATER) ? 2 + 7 : 0) +
	    ((ic->ic_flags & IEEE80211_F_HTON) ? 28 + 24 + 26 : 0));
	if (m == NULL)
		return NULL;

	frm = mtod(m, u_int8_t *);
	frm = ieee80211_add_capinfo(frm, ic, ni);
	LE_WRITE_2(frm, status); frm += 2;
	if (status == IEEE80211_STATUS_SUCCESS)
		LE_WRITE_2(frm, ni->ni_associd);
	else
		LE_WRITE_2(frm, 0);
	frm += 2;
	frm = ieee80211_add_rates(frm, rs);
	if (rs->rs_nrates > IEEE80211_RATE_SIZE)
		frm = ieee80211_add_xrates(frm, rs);
	if (ni->ni_flags & IEEE80211_NODE_QOS)
		frm = ieee80211_add_edca_params(frm, ic);
	if ((ni->ni_flags & IEEE80211_NODE_MFP) &&
	    status == IEEE80211_STATUS_TRY_AGAIN_LATER) {
		/* Association Comeback Time */
		frm = ieee80211_add_tie(frm, 3, 1000 /* XXX */);
	}
	if (ic->ic_flags & IEEE80211_F_HTON) {
		frm = ieee80211_add_htcaps(frm, ic);
		frm = ieee80211_add_htop(frm, ic);
		frm = ieee80211_add_wme_param(frm, ic);
	}

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}
#endif	/* IEEE80211_STA_ONLY */

/*-
 * Disassociation frame format:
 * [2] Reason code
 */
mbuf_t
ieee80211_get_disassoc(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int16_t reason)
{
	mbuf_t m;

	mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
	if (m == NULL)
		return NULL;
	mbuf_align_32(m, 2);
    mbuf_pkthdr_setlen(m, 2);
    mbuf_setlen(m, 2);

	*mtod(m, u_int16_t *) = htole16(reason);

	return m;
}

/*-
 * ADDBA Request frame format:
 * [1] Category
 * [1] Action
 * [1] Dialog Token
 * [2] Block Ack Parameter Set
 * [2] Block Ack Timeout Value
 * [2] Block Ack Starting Sequence Control
 */
mbuf_t
ieee80211_get_addba_req(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int8_t tid)
{
	struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, 9);
	if (m == NULL)
		return m;

	frm = mtod(m, u_int8_t *);
	*frm++ = IEEE80211_CATEG_BA;
	*frm++ = IEEE80211_ACTION_ADDBA_REQ;
	*frm++ = ba->ba_token;
	LE_WRITE_2(frm, ba->ba_params); frm += 2;
	LE_WRITE_2(frm, ba->ba_timeout_val / IEEE80211_DUR_TU); frm += 2;
	LE_WRITE_2(frm, ba->ba_winstart << IEEE80211_SEQ_SEQ_SHIFT); frm += 2;

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}

/* Move Tx BA window forward to the specified SSN. */
void
ieee80211_output_ba_move_window(struct ieee80211com *ic,
    struct ieee80211_node *ni, uint8_t tid, uint16_t ssn)
{
	struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
	uint16_t s = ba->ba_winstart;

	while (SEQ_LT(s, ssn) && ba->ba_bitmap) {
		s = (s + 1) % 0xfff;
		ba->ba_bitmap >>= 1;
	}

	ba->ba_winstart = (ssn & 0xfff);
	ba->ba_winend = (ba->ba_winstart + ba->ba_winsize - 1) & 0xfff;
}

/*
 * Move Tx BA window forward up to the first hole in the bitmap
 * or up to the specified SSN, whichever comes first.
 * After calling this function, frames before the start of the
 * potentially changed BA window should be discarded.
 */
void
ieee80211_output_ba_move_window_to_first_unacked(struct ieee80211com *ic,
    struct ieee80211_node *ni, uint8_t tid, uint16_t ssn)
{
	struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
	uint16_t s = ba->ba_winstart;
	uint64_t bitmap = ba->ba_bitmap;
	int can_move_window = 0;

	while (bitmap && SEQ_LT(s, ssn)) {
		if ((bitmap & 1) == 0)
			break;
		s = (s + 1) % 0xfff;
		bitmap >>= 1;
		can_move_window = 1;
	}

	if (can_move_window)
		ieee80211_output_ba_move_window(ic, ni, tid, s);
}

/* Record an ACK for a frame with a given SSN within the Tx BA window. */
void
ieee80211_output_ba_record_ack(struct ieee80211com *ic,
    struct ieee80211_node *ni, uint8_t tid, uint16_t ssn)
{
	struct ieee80211_tx_ba *ba = &ni->ni_tx_ba[tid];
	int i = 0;
	uint16_t s = ba->ba_winstart;

	_KASSERT(!SEQ_LT(ssn, ba->ba_winstart));
	_KASSERT(!SEQ_LT(ba->ba_winend, ssn));

	while (SEQ_LT(s, ssn)) {
		s = (s + 1) % 0xfff;
		i++;
	}
	if (i < ba->ba_winsize)
		ba->ba_bitmap |= (1 << i);
}

/*-
 * ADDBA Response frame format:
 * [1] Category
 * [1] Action
 * [1] Dialog Token
 * [2] Status Code
 * [2] Block Ack Parameter Set
 * [2] Block Ack Timeout Value
 */
mbuf_t
ieee80211_get_addba_resp(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int8_t tid, u_int8_t token, u_int16_t status)
{
	struct ieee80211_rx_ba *ba = &ni->ni_rx_ba[tid];
	mbuf_t m;
	u_int8_t *frm;
	u_int16_t params;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, 9);
	if (m == NULL)
		return m;

	frm = mtod(m, u_int8_t *);
	*frm++ = IEEE80211_CATEG_BA;
	*frm++ = IEEE80211_ACTION_ADDBA_RESP;
	*frm++ = token;
	LE_WRITE_2(frm, status); frm += 2;
	if (status == 0)
		params = ba->ba_params;
	else
		params = tid << IEEE80211_ADDBA_TID_SHIFT;
	LE_WRITE_2(frm, params); frm += 2;
	if (status == 0)
		LE_WRITE_2(frm, ba->ba_timeout_val / IEEE80211_DUR_TU);
	else
		LE_WRITE_2(frm, 0);
	frm += 2;

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}

/*-
 * DELBA frame format:
 * [1] Category
 * [1] Action
 * [2] DELBA Parameter Set
 * [2] Reason Code
 */
mbuf_t
ieee80211_get_delba(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int8_t tid, u_int8_t dir, u_int16_t reason)
{
	mbuf_t m;
	u_int8_t *frm;
	u_int16_t params;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, 6);
	if (m == NULL)
		return m;

	frm = mtod(m, u_int8_t *);
	*frm++ = IEEE80211_CATEG_BA;
	*frm++ = IEEE80211_ACTION_DELBA;
	params = tid << 12;
	if (dir)
		params |= IEEE80211_DELBA_INITIATOR;
	LE_WRITE_2(frm, params); frm += 2;
	LE_WRITE_2(frm, reason); frm += 2;

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}

/*-
 * SA Query Request/Reponse frame format:
 * [1]  Category
 * [1]  Action
 * [16] Transaction Identifier
 */
mbuf_t
ieee80211_get_sa_query(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int8_t action)
{
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA, 4);
	if (m == NULL)
		return NULL;

	frm = mtod(m, u_int8_t *);
	*frm++ = IEEE80211_CATEG_SA_QUERY;
	*frm++ = action;	/* ACTION_SA_QUERY_REQ/RESP */
	LE_WRITE_2(frm, ni->ni_sa_query_trid); frm += 2;

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	return m;
}

mbuf_t
ieee80211_get_action(struct ieee80211com *ic, struct ieee80211_node *ni,
    u_int8_t categ, u_int8_t action, int arg)
{
	mbuf_t m = NULL;

	switch (categ) {
	case IEEE80211_CATEG_BA:
		switch (action) {
		case IEEE80211_ACTION_ADDBA_REQ:
			m = ieee80211_get_addba_req(ic, ni, arg & 0xffff);
			break;
		case IEEE80211_ACTION_ADDBA_RESP:
			m = ieee80211_get_addba_resp(ic, ni, arg & 0xff,
			    arg >> 8, arg >> 16);
			break;
		case IEEE80211_ACTION_DELBA:
			m = ieee80211_get_delba(ic, ni, arg & 0xff, arg >> 8,
			    arg >> 16);
			break;
		}
		break;
	case IEEE80211_CATEG_SA_QUERY:
		switch (action) {
#ifndef IEEE80211_STA_ONLY
		case IEEE80211_ACTION_SA_QUERY_REQ:
#endif
		case IEEE80211_ACTION_SA_QUERY_RESP:
			m = ieee80211_get_sa_query(ic, ni, action);
			break;
		}
		break;
	}
	return m;
}

/*
 * Send a management frame.  The node is for the destination (or ic_bss
 * when in station mode).  Nodes other than ic_bss have their reference
 * count bumped to reflect our use for an indeterminant time.
 */
int
ieee80211_send_mgmt(struct ieee80211com *ic, struct ieee80211_node *ni,
    int type, int arg1, int arg2)
{
#define	senderr(_x, _v)	do { ic->ic_stats._v++; ret = _x; goto bad; } while (0)
	struct _ifnet *ifp = &ic->ic_if;
	mbuf_t m;
	int ret, timer;

	if (ni == NULL)
		panic("null node");

	/*
	 * Hold a reference on the node so it doesn't go away until after
	 * the xmit is complete all the way in the driver.  On error we
	 * will remove our reference.
	 */
	ieee80211_ref_node(ni);
	timer = 0;
	switch (type) {
	case IEEE80211_FC0_SUBTYPE_PROBE_REQ:
		if ((m = ieee80211_get_probe_req(ic, ni)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);

		timer = IEEE80211_TRANS_WAIT;
		break;
#ifndef IEEE80211_STA_ONLY
	case IEEE80211_FC0_SUBTYPE_PROBE_RESP:
		if ((m = ieee80211_get_probe_resp(ic, ni)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);
		break;
#endif
	case IEEE80211_FC0_SUBTYPE_AUTH:
		m = ieee80211_get_auth(ic, ni, arg1 >> 16, arg1 & 0xffff);
		if (m == NULL)
			senderr(ENOMEM, is_tx_nombuf);

		if (ic->ic_opmode == IEEE80211_M_STA)
			timer = IEEE80211_TRANS_WAIT;
		break;

	case IEEE80211_FC0_SUBTYPE_DEAUTH:
		if ((m = ieee80211_get_deauth(ic, ni, arg1)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);
#ifndef IEEE80211_STA_ONLY
		if ((ifp->if_flags & IFF_DEBUG) &&
		    (ic->ic_opmode == IEEE80211_M_HOSTAP ||
		    ic->ic_opmode == IEEE80211_M_IBSS))
			XYLog("%s: station %s deauthenticate (reason %d)\n",
			    ifp->if_xname, ether_sprintf(ni->ni_macaddr),
			    arg1);
#endif
		break;

	case IEEE80211_FC0_SUBTYPE_ASSOC_REQ:
	case IEEE80211_FC0_SUBTYPE_REASSOC_REQ:
		if ((m = ieee80211_get_assoc_req(ic, ni, type)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);

		timer = IEEE80211_TRANS_WAIT;
		break;
#ifndef IEEE80211_STA_ONLY
	case IEEE80211_FC0_SUBTYPE_ASSOC_RESP:
	case IEEE80211_FC0_SUBTYPE_REASSOC_RESP:
		if ((m = ieee80211_get_assoc_resp(ic, ni, arg1)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);
		break;
#endif
	case IEEE80211_FC0_SUBTYPE_DISASSOC:
		if ((m = ieee80211_get_disassoc(ic, ni, arg1)) == NULL)
			senderr(ENOMEM, is_tx_nombuf);
#ifndef IEEE80211_STA_ONLY
		if ((ifp->if_flags & IFF_DEBUG) &&
		    (ic->ic_opmode == IEEE80211_M_HOSTAP ||
		    ic->ic_opmode == IEEE80211_M_IBSS))
			XYLog("%s: station %s disassociate (reason %d)\n",
			    ifp->if_xname, ether_sprintf(ni->ni_macaddr),
			    arg1);
#endif
		break;

	case IEEE80211_FC0_SUBTYPE_ACTION:
		m = ieee80211_get_action(ic, ni, arg1 >> 16, arg1 & 0xffff,
		    arg2);
		if (m == NULL)
			senderr(ENOMEM, is_tx_nombuf);
		break;

	default:
		DPRINTF(("invalid mgmt frame type %u\n", type));
		senderr(EINVAL, is_tx_unknownmgt);
		/* NOTREACHED */
	}

	ret = ieee80211_mgmt_output(ifp, ni, m, type);
	if (ret == 0) {
		if (timer)
			ic->ic_mgt_timer = timer;
	} else {
bad:
		ieee80211_release_node(ic, ni);
	}
	return ret;
#undef senderr
}

/*
 * Build a RTS (Request To Send) control frame (see 7.2.1.1).
 */
mbuf_t
ieee80211_get_rts(struct ieee80211com *ic, const struct ieee80211_frame *wh,
    u_int16_t dur)
{
	struct ieee80211_frame_rts *rts;
	mbuf_t m;

	mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
	if (m == NULL)
		return NULL;

    size_t l = sizeof(struct ieee80211_frame_rts);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	rts = mtod(m, struct ieee80211_frame_rts *);
	rts->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_CTL |
	    IEEE80211_FC0_SUBTYPE_RTS;
	rts->i_fc[1] = IEEE80211_FC1_DIR_NODS;
	*(u_int16_t *)rts->i_dur = htole16(dur);
	IEEE80211_ADDR_COPY(rts->i_ra, wh->i_addr1);
	IEEE80211_ADDR_COPY(rts->i_ta, wh->i_addr2);

	return m;
}

/*
 * Build a CTS-to-self (Clear To Send) control frame (see 7.2.1.2).
 */
mbuf_t
ieee80211_get_cts_to_self(struct ieee80211com *ic, u_int16_t dur)
{
	struct ieee80211_frame_cts *cts;
	mbuf_t m;

    mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
	if (m == NULL)
		return NULL;

    size_t l = sizeof(struct ieee80211_frame_cts);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	cts = mtod(m, struct ieee80211_frame_cts *);
	cts->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_CTL |
	    IEEE80211_FC0_SUBTYPE_CTS;
	cts->i_fc[1] = IEEE80211_FC1_DIR_NODS;
	*(u_int16_t *)cts->i_dur = htole16(dur);
	IEEE80211_ADDR_COPY(cts->i_ra, ic->ic_myaddr);

	return m;
}

/*
 * Build a compressed Block Ack Request control frame.
 */
mbuf_t
ieee80211_get_compressed_bar(struct ieee80211com *ic,
    struct ieee80211_node *ni, int tid, uint16_t ssn)
{
	struct ieee80211_frame_min *wh;
	uint8_t *frm;
	uint16_t ctl;
	mbuf_t m;

    mbuf_gethdr(MBUF_DONTWAIT, MT_DATA, &m);
	if (m == NULL)
		return NULL;

    size_t l = sizeof(struct ieee80211_frame_min) +
    sizeof(ctl) + sizeof(ssn);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

	wh = mtod(m, struct ieee80211_frame_min *);
	wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_CTL |
	    IEEE80211_FC0_SUBTYPE_BAR;
	wh->i_fc[1] = IEEE80211_FC1_DIR_NODS;
	*(u_int16_t *)wh->i_dur = 0;
	IEEE80211_ADDR_COPY(wh->i_addr1, ni->ni_macaddr);
	IEEE80211_ADDR_COPY(wh->i_addr2, ic->ic_myaddr);
	frm = (uint8_t *)&wh[1];

	ctl = IEEE80211_BA_COMPRESSED | (tid << IEEE80211_BA_TID_INFO_SHIFT);
	LE_WRITE_2(frm, ctl);
	frm += 2;

	LE_WRITE_2(frm, ssn << IEEE80211_SEQ_SEQ_SHIFT);
	frm += 2;

    l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);

    mbuf_pkthdr_setrcvif(m, (ifnet_t)ni);
//	m->m_pkthdr.ph_cookie = ni;

	return m;
}

#ifndef IEEE80211_STA_ONLY
/*-
 * Beacon frame format:
 * [8]   Timestamp
 * [2]   Beacon interval
 * [2]   Capability
 * [tlv] Service Set Identifier (SSID)
 * [tlv] Supported rates
 * [tlv] DS Parameter Set (802.11g)
 * [tlv] IBSS Parameter Set
 * [tlv] Traffic Indication Map (TIM)
 * [tlv] ERP Information (802.11g)
 * [tlv] Extended Supported Rates (802.11g)
 * [tlv] RSN (802.11i)
 * [tlv] EDCA Parameter Set (802.11e)
 * [tlv] HT Capabilities (802.11n)
 * [tlv] HT Operation (802.11n)
 */
mbuf_t
ieee80211_beacon_alloc(struct ieee80211com *ic, struct ieee80211_node *ni)
{
	const struct ieee80211_rateset *rs = &ni->ni_rates;
	struct ieee80211_frame *wh;
	mbuf_t m;
	u_int8_t *frm;

	m = ieee80211_getmgmt(MBUF_DONTWAIT, MT_DATA,
	    8 + 2 + 2 +
	    2 + ((ic->ic_userflags & IEEE80211_F_HIDENWID) ?
	    0 : ni->ni_esslen) +
	    2 + min(rs->rs_nrates, IEEE80211_RATE_SIZE) +
	    2 + 1 +
	    2 + ((ic->ic_opmode == IEEE80211_M_IBSS) ? 2 : 254) +
	    ((ic->ic_curmode == IEEE80211_MODE_11G) ? 2 + 1 : 0) +
	    ((rs->rs_nrates > IEEE80211_RATE_SIZE) ?
		2 + rs->rs_nrates - IEEE80211_RATE_SIZE : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ni->ni_rsnprotos & IEEE80211_PROTO_RSN)) ?
		2 + IEEE80211_RSNIE_MAXLEN : 0) +
	    ((ic->ic_flags & IEEE80211_F_QOS) ? 2 + 18 : 0) +
	    (((ic->ic_flags & IEEE80211_F_RSNON) &&
	      (ni->ni_rsnprotos & IEEE80211_PROTO_WPA)) ?
		2 + IEEE80211_WPAIE_MAXLEN : 0) +
	    ((ic->ic_flags & IEEE80211_F_HTON) ? 28 + 24 + 26 : 0));
	if (m == NULL)
		return NULL;

    mbuf_prepend(&m, sizeof(struct ieee80211_frame), MBUF_DONTWAIT);
	if (m == NULL)
		return NULL;
	wh = mtod(m, struct ieee80211_frame *);
	wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_MGT |
	    IEEE80211_FC0_SUBTYPE_BEACON;
	wh->i_fc[1] = IEEE80211_FC1_DIR_NODS;
	*(u_int16_t *)wh->i_dur = 0;
	IEEE80211_ADDR_COPY(wh->i_addr1, etherbroadcastaddr);
	IEEE80211_ADDR_COPY(wh->i_addr2, ic->ic_myaddr);
	IEEE80211_ADDR_COPY(wh->i_addr3, ni->ni_bssid);
	*(u_int16_t *)wh->i_seq = 0;

	frm = (u_int8_t *)&wh[1];
	memset(frm, 0, 8); frm += 8;	/* timestamp is set by hardware */
	LE_WRITE_2(frm, ni->ni_intval); frm += 2;
	frm = ieee80211_add_capinfo(frm, ic, ni);
	if (ic->ic_userflags & IEEE80211_F_HIDENWID)
		frm = ieee80211_add_ssid(frm, NULL, 0);
	else
		frm = ieee80211_add_ssid(frm, ni->ni_essid, ni->ni_esslen);
	frm = ieee80211_add_rates(frm, rs);
	frm = ieee80211_add_ds_params(frm, ic, ni);
	if (ic->ic_opmode == IEEE80211_M_IBSS)
		frm = ieee80211_add_ibss_params(frm, ni);
	else
		frm = ieee80211_add_tim(frm, ic);
	if (ic->ic_curmode == IEEE80211_MODE_11G)
		frm = ieee80211_add_erp(frm, ic);
	if (rs->rs_nrates > IEEE80211_RATE_SIZE)
		frm = ieee80211_add_xrates(frm, rs);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ni->ni_rsnprotos & IEEE80211_PROTO_RSN))
		frm = ieee80211_add_rsn(frm, ic, ni);
	if (ic->ic_flags & IEEE80211_F_QOS)
		frm = ieee80211_add_edca_params(frm, ic);
	if ((ic->ic_flags & IEEE80211_F_RSNON) &&
	    (ni->ni_rsnprotos & IEEE80211_PROTO_WPA))
		frm = ieee80211_add_wpa(frm, ic, ni);
	if (ic->ic_flags & IEEE80211_F_HTON) {
		frm = ieee80211_add_htcaps(frm, ic);
		frm = ieee80211_add_htop(frm, ic);
		frm = ieee80211_add_wme_param(frm, ic);
	}

    size_t l = frm - mtod(m, u_int8_t *);
    mbuf_pkthdr_setlen(m, l);
    mbuf_setlen(m, l);
    mbuf_pkthdr_setrcvif(m, (ifnet_t)ni);
//	m->m_pkthdr.ph_cookie = ni;

	return m;
}

/*
 * Check if an outgoing MSDU or management frame should be buffered into
 * the AP for power management.  Return 1 if the frame was buffered into
 * the AP, or 0 if the frame shall be transmitted immediately.
 */
int
ieee80211_pwrsave(struct ieee80211com *ic, mbuf_t m,
    struct ieee80211_node *ni)
{
	const struct ieee80211_frame *wh;
	int pssta = 0;

	_KASSERT(ic->ic_opmode == IEEE80211_M_HOSTAP);
	if (!(ic->ic_caps & IEEE80211_C_APPMGT))
		return 0;

	wh = mtod(m, struct ieee80211_frame *);
	if (IEEE80211_IS_MULTICAST(wh->i_addr1)) {
		/*
		 * Buffer group addressed MSDUs with the Order bit clear
		 * if any associated STAs are in PS mode.
		 */
		ieee80211_iterate_nodes(ic, ieee80211_count_pssta, &pssta);
		if ((wh->i_fc[1] & IEEE80211_FC1_ORDER) || pssta == 0)
			return 0;
		ic->ic_tim_mcast_pending = 1;
	} else {
		/*
		 * Buffer MSDUs, A-MSDUs or management frames destined for
		 * PS STAs.
		 */
		if (ni->ni_pwrsave == IEEE80211_PS_AWAKE ||
		    (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) ==
		    IEEE80211_FC0_TYPE_CTL)
			return 0;
		if (mq_empty(&ni->ni_savedq))
			(*ic->ic_set_tim)(ic, ni->ni_associd, 1);
	}
	/* NB: ni == ic->ic_bss for broadcast/multicast */
	/*
	 * Similar to ieee80211_mgmt_output, store the node in a
	 * special pkthdr field.
	 */
    mbuf_pkthdr_setrcvif(m, (ifnet_t)ni);
//	m->m_pkthdr.ph_cookie = ni;
	mq_enqueue(&ni->ni_savedq, m);
	return 1;
}
#endif	/* IEEE80211_STA_ONLY */
