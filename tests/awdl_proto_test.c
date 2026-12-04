/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host ASan/UBSan test suite for clean-room software AWDL protocol engine (M-C2). */
#include "nw_awdl_proto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                               \
  do {                                                                            \
    g_checks++;                                                                   \
    if (!(cond)) {                                                                \
      fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);             \
      exit(1);                                                                    \
    }                                                                             \
  } while (0)

static void test_channel_and_eui64_helpers(void) {
  CHECK(nw_awdl_freq_to_chan(2437u) == 6u);
  CHECK(nw_awdl_freq_to_chan(5220u) == 44u);
  CHECK(nw_awdl_freq_to_chan(5745u) == 149u);
  CHECK(nw_awdl_chan_to_freq(6u) == 2437u);
  CHECK(nw_awdl_chan_to_freq(44u) == 5220u);
  CHECK(nw_awdl_chan_to_freq(149u) == 5745u);
  CHECK(nw_awdl_freq_to_opclass(2437u) == 81u);
  CHECK(nw_awdl_freq_to_opclass(5220u) == 115u);
  CHECK(nw_awdl_freq_to_opclass(5745u) == 125u);

  const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
  uint8_t ip6[16];
  nw_awdl_mac_to_ipv6_ll(mac, ip6);
  CHECK(ip6[0] == 0xfe && ip6[1] == 0x80);
  for (int i = 2; i < 8; i++) CHECK(ip6[i] == 0x00);
  CHECK(ip6[8] == (0x02 ^ 0x02));
  CHECK(ip6[9] == 0x11 && ip6[10] == 0x22);
  CHECK(ip6[11] == 0xff && ip6[12] == 0xfe);
  CHECK(ip6[13] == 0x33 && ip6[14] == 0x44 && ip6[15] == 0x55);
}

static void test_election_tie_breakers_and_rssi_gate(void) {
  const uint8_t self_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10};
  const uint8_t peer_mac[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x20};
  const uint8_t weak_mac[6] = {0x02, 0xff, 0xff, 0xff, 0xff, 0xff};

  struct nw_awdl_proto self_p, peer_p, weak_p;
  CHECK(nw_awdl_proto_init(&self_p, self_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&peer_p, peer_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&weak_p, weak_mac, 1000u) == 0);

  nw_awdl_proto_set_enabled(&self_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&peer_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&weak_p, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  CHECK(nw_awdl_proto_is_master(&self_p));

  /* Weak peer has higher metric (200) and higher MAC, but RSSI -72 dBm < -65 dBm floor. */
  weak_p.election.self_metric = 200u;
  weak_p.election.master_metric = 200u;
  uint8_t frame[NW_AWDL_MAX_FRAME_LEN];
  size_t flen = 0;
  CHECK(nw_awdl_proto_build_psf(&weak_p, 1000000ULL, frame, sizeof(frame), &flen) == 0);

  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -72, 1000000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1010u) == 0);
  /* Peer is tracked in neighbor table, but NOT elected sync parent due to RSSI < -65 dBm. */
  CHECK(self_p.peer_count == 1u);
  CHECK(nw_awdl_proto_is_master(&self_p));

  /* Strong peer has equal metric (60) and higher MAC -> beats self_p via MAC tie-breaker. */
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1020000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -52, 1020000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1020u) == 0);
  CHECK(self_p.peer_count == 2u);
  CHECK(!nw_awdl_proto_is_master(&self_p));
  CHECK(memcmp(self_p.election.master_addr, peer_mac, 6) == 0);
  CHECK(self_p.election.dist_to_master == 1u);
  CHECK(self_p.stats.elections_changed >= 1u);

  /* Phase resync hysteresis: small drift (< 1536 us) must be suppressed. */
  uint32_t resync_before = self_p.stats.resync_count;
  uint32_t supp_before = self_p.stats.resync_suppressed;
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1020000ULL + 500ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -50,
                                  1020000ULL + 900ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1050u) == 0);
  CHECK(self_p.stats.resync_count == resync_before);
  CHECK(self_p.stats.resync_suppressed == supp_before + 1u);

  /* Large drift (> 1536 us) must trigger resync. */
  CHECK(nw_awdl_proto_build_psf(&peer_p, 1100000ULL, frame, sizeof(frame), &flen) == 0);
  CHECK(nw_awdl_classify_rx_frame(frame, flen, NW_AWDL_SOCIAL_CH_6_MHZ, -50,
                                  1105000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&self_p, &meta, frame, flen, 1105u) == 0);
  CHECK(self_p.stats.resync_count == resync_before + 1u);

  /* Expire both peers after > 3000 ms -> self reverts cleanly to master. */
  uint32_t expired = nw_awdl_proto_expire_peers(&self_p, 5000u);
  CHECK(expired == 2u);
  CHECK(self_p.peer_count == 0u);
  CHECK(nw_awdl_proto_is_master(&self_p));
  CHECK(memcmp(self_p.election.master_addr, self_mac, 6) == 0);
  CHECK(self_p.election.dist_to_master == 0u);
}

static void test_schedule_escalation_and_ch6_coex(void) {
  const uint8_t self_mac[6] = {0x02, 0x01, 0x02, 0x03, 0x04, 0x05};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, self_mac, 0u) == 0);
  nw_awdl_proto_set_enabled(&p, true, NW_AWDL_OPER_MODE_AUTO, 0u);

  /* World / unset ("XX") default schedule discovers Apple peers across ch 6,
   * ch 149, and ch 44 even before router association. */
  CHECK(p.country_code[0] == 'X' && p.country_code[1] == 'X');
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 100u) == 0u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 4u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 15u, 100u) == 0u);
  CHECK(nw_awdl_proto_ch6_active(&p, 0u));
  CHECK(nw_awdl_proto_master_channel(&p) == 149u);

  /* Country CN switches to Apple CN primary social channels: ch 6 + ch 149 (master 149). */
  nw_awdl_proto_set_country(&p, "CN");
  CHECK(p.country_code[0] == 'C' && p.country_code[1] == 'N');
  CHECK(nw_awdl_proto_master_channel(&p) == 149u);
  CHECK(nw_awdl_proto_secondary_channel(&p) == 6u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 4u, 100u) == 0u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_ch6_active(&p, 100u));

  /* Country DE switches to ch 6 + ch 44 (master 44, no ch 149). */
  nw_awdl_proto_set_country(&p, "DE");
  CHECK(p.country_code[0] == 'D' && p.country_code[1] == 'E');
  CHECK(nw_awdl_proto_master_channel(&p) == 44u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);

  /* Country US switches to ch 6 + ch 44 (master) + ch 149. */
  nw_awdl_proto_set_country(&p, "US");
  CHECK(p.country_code[0] == 'U' && p.country_code[1] == 'S');
  CHECK(nw_awdl_proto_master_channel(&p) == 44u);
  CHECK(nw_awdl_proto_secondary_channel(&p) == 149u);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 4u, 100u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 8u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);

  /* Switch back to CN and verify TCP SYN escalation + consecutive slot dwell. */
  nw_awdl_proto_set_country(&p, "CN");
  uint8_t syn_pkt[14 + 40 + 20];
  memset(syn_pkt, 0, sizeof(syn_pkt));
  syn_pkt[12] = 0x86; syn_pkt[13] = 0xdd; /* IPv6 */
  syn_pkt[14] = 0x60;                     /* IPv6 version 6 */
  syn_pkt[14 + 6] = 6u;                   /* next header = TCP */
  syn_pkt[14 + 40 + 13] = 0x02u;          /* TCP SYN */
  CHECK(!nw_awdl_proto_is_escalated(&p, 100u));
  CHECK(nw_awdl_proto_note_tx_eth(&p, syn_pkt, sizeof(syn_pkt), 100u));
  CHECK(nw_awdl_proto_is_escalated(&p, 100u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 3u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 9u, 100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  /* Slot 1..3 are 3 consecutive ch 149 slots -> 48 ms dwell (bounded in [20, 64] ms). */
  CHECK(nw_awdl_proto_consecutive_slot_dwell_ms(&p, 17u) == 48u);

  /* After 2000 ms hold expires, reverts cleanly to CN idle schedule. */
  CHECK(!nw_awdl_proto_is_escalated(&p, 2101u));
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 1u, 2101u) == 0u);

  /* IPv6 mDNS UDP 5353 (ff02::fb _airdrop._tcp) triggers escalation. */
  uint8_t mdns_pkt[14 + 40 + 8 + 12];
  memset(mdns_pkt, 0, sizeof(mdns_pkt));
  mdns_pkt[12] = 0x86; mdns_pkt[13] = 0xdd;
  mdns_pkt[14] = 0x60;
  mdns_pkt[14 + 6] = 17u;                 /* UDP */
  mdns_pkt[14 + 40 + 2] = 0x14u; mdns_pkt[14 + 40 + 3] = 0xe9u; /* dst port 5353 */
  CHECK(nw_awdl_proto_note_tx_eth(&p, mdns_pkt, sizeof(mdns_pkt), 2500u));
  CHECK(nw_awdl_proto_is_escalated(&p, 2600u));

  /* IPv6 ICMPv6 Neighbor Solicitation (type 135) triggers escalation. */
  uint8_t ns_pkt[14 + 40 + 24];
  memset(ns_pkt, 0, sizeof(ns_pkt));
  ns_pkt[12] = 0x86; ns_pkt[13] = 0xdd;
  ns_pkt[14] = 0x60;
  ns_pkt[14 + 6] = 58u;                   /* ICMPv6 */
  ns_pkt[14 + 40] = 135u;                 /* Neighbor Solicitation */
  CHECK(nw_awdl_proto_note_tx_eth(&p, ns_pkt, sizeof(ns_pkt), 5000u));
  CHECK(nw_awdl_proto_is_escalated(&p, 5200u));

  /* Craft Ethernet + IPv6 + UDP + QUIC Initial (0xC0 long header) -> also escalates. */
  uint8_t quic_pkt[14 + 40 + 8 + 16];
  memset(quic_pkt, 0, sizeof(quic_pkt));
  quic_pkt[12] = 0x86; quic_pkt[13] = 0xdd;
  quic_pkt[14] = 0x60;
  quic_pkt[14 + 6] = 17u;                 /* UDP */
  quic_pkt[14 + 40 + 8] = 0xc3u;          /* QUIC Long Header Initial */
  CHECK(nw_awdl_proto_note_tx_eth(&p, quic_pkt, sizeof(quic_pkt), 8000u));
  CHECK(nw_awdl_proto_is_escalated(&p, 8500u));

  /* Custom chanseq validation rejects unsupported frequencies and overrides schedule. */
  uint16_t bad_seq[2] = {2437u, 9999u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, bad_seq, 2u) < 0);
  uint16_t ch44_only[4] = {5220u, 0u, 5220u, 0u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, ch44_only, 4u) == 0);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 12000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(!nw_awdl_proto_ch6_active(&p, 12000u));
  uint16_t ch6_seq[4] = {2437u, 0u, 5220u, 0u};
  CHECK(nw_awdl_proto_set_chanseq_mhz(&p, ch6_seq, 4u) == 0);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 0u, 12000u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&p, 2u, 12000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
  CHECK(nw_awdl_proto_ch6_active(&p, 12000u));
}

static void test_data_encap_and_rfc1042_decap(void) {
  const uint8_t self_mac[6] = {0x02, 0xde, 0xad, 0xbe, 0xef, 0x01};
  const uint8_t dst_mac[6] = {0x02, 0xca, 0xfe, 0xba, 0xbe, 0x02};
  struct nw_awdl_proto p;
  CHECK(nw_awdl_proto_init(&p, self_mac, 100u) == 0);

  /* Test full 1500-byte MTU Ethernet IPv6 payload round-trip. */
  uint8_t eth_in[NW_AWDL_MAX_ETH_FRAME];
  memcpy(eth_in + 0, dst_mac, 6);
  memcpy(eth_in + 6, self_mac, 6);
  eth_in[12] = 0x86;
  eth_in[13] = 0xdd;
  for (size_t i = 14; i < sizeof(eth_in); i++) eth_in[i] = (uint8_t)(i * 37u + 11u);

  uint8_t dot11[NW_AWDL_MAX_DOT11_DATA_FRAME];
  size_t dlen = 0;
  CHECK(nw_awdl_data_encap(&p, eth_in, sizeof(eth_in), dot11, sizeof(dot11), &dlen) == 0);
  CHECK(dlen == NW_IEEE80211_HDR_LEN + NW_AWDL_LLC_LEN + NW_AWDL_DATA_SUBHDR_LEN + NW_AWDL_MAX_MTU);
  CHECK(p.stats.tx_data == 1u);

  uint8_t eth_out[NW_AWDL_MAX_ETH_FRAME];
  size_t elen = 0;
  CHECK(nw_awdl_data_decap(dot11, dlen, eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == sizeof(eth_in));
  CHECK(memcmp(eth_out, eth_in, sizeof(eth_in)) == 0);

  /* Also verify RFC 1042 LLC/SNAP (OUI 00:00:00 + EtherType 0x86DD) unwrap with QoS Data FC. */
  uint8_t rfc1042[24 + 2 + 8 + 40];
  memset(rfc1042, 0, sizeof(rfc1042));
  rfc1042[0] = (uint8_t)((NW_IEEE80211_FC_DATA | NW_IEEE80211_STYPE_QOS_DATA) & 0xffu);
  rfc1042[1] = 0x00u;
  memcpy(rfc1042 + 4, dst_mac, 6);
  memcpy(rfc1042 + 10, self_mac, 6);
  memcpy(rfc1042 + 16, nw_awdl_default_bssid, 6);
  uint8_t *llc = rfc1042 + 26;
  llc[0] = 0xaa; llc[1] = 0xaa; llc[2] = 0x03;
  llc[3] = 0x00; llc[4] = 0x00; llc[5] = 0x00;
  llc[6] = 0x86; llc[7] = 0xdd;
  for (int i = 0; i < 40; i++) rfc1042[34 + i] = (uint8_t)(0xa0 + i);
  CHECK(nw_awdl_data_decap(rfc1042, sizeof(rfc1042), eth_out, sizeof(eth_out), &elen) == 0);
  CHECK(elen == 14u + 40u);
  CHECK(memcmp(eth_out, dst_mac, 6) == 0);
  CHECK(memcmp(eth_out + 6, self_mac, 6) == 0);
  CHECK(eth_out[12] == 0x86 && eth_out[13] == 0xdd);
  CHECK(memcmp(eth_out + 14, rfc1042 + 34, 40) == 0);

  /* Oversized payload (> 1500 B MTU) and truncated frames must be cleanly rejected. */
  uint8_t too_big[NW_AWDL_MAX_ETH_FRAME + 2];
  memset(too_big, 0, sizeof(too_big));
  CHECK(nw_awdl_data_encap(&p, too_big, sizeof(too_big), dot11, sizeof(dot11), &dlen) < 0);
  CHECK(nw_awdl_data_decap(dot11, 20u, eth_out, sizeof(eth_out), &elen) < 0);
}

static void test_mif_and_peer_table_cap(void) {
  const uint8_t self_mac[6] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x01};
  struct nw_awdl_proto host;
  CHECK(nw_awdl_proto_init(&host, self_mac, 100u) == 0);
  nw_awdl_proto_set_enabled(&host, true, NW_AWDL_OPER_MODE_AUTO, 100u);

  uint8_t mif[NW_AWDL_MAX_FRAME_LEN];
  size_t mlen = 0;
  CHECK(nw_awdl_proto_build_mif(&host, 500000ULL, mif, sizeof(mif), &mlen) == 0);
  struct nw_awdl_rx_meta meta;
  CHECK(nw_awdl_classify_rx_frame(mif, mlen, NW_AWDL_SOCIAL_CH_149_MHZ, -45, 500000ULL, &meta) ==
        NW_MGMT_RX_AWDL_MIF);

  /* Fill 20 distinct peers; table must stay bounded at NW_AWDL_MAX_PEERS (16) and evict oldest. */
  for (uint32_t i = 0; i < 20u; i++) {
    uint8_t pmac[6] = {0x02, 0x20, 0x00, 0x00, 0x00, (uint8_t)(i + 1u)};
    struct nw_awdl_proto peer;
    CHECK(nw_awdl_proto_init(&peer, pmac, 200u + i * 10u) == 0);
    peer.election.self_metric = 10u; /* lower metric so host stays master */
    peer.election.master_metric = 10u;
    uint8_t psf[NW_AWDL_MAX_FRAME_LEN];
    size_t plen = 0;
    CHECK(nw_awdl_proto_build_psf(&peer, (200ULL + i * 10ULL) * 1000ULL, psf, sizeof(psf), &plen) == 0);
    CHECK(nw_awdl_classify_rx_frame(psf, plen, NW_AWDL_SOCIAL_CH_6_MHZ, -55,
                                    (200ULL + i * 10ULL) * 1000ULL, &meta) == NW_MGMT_RX_AWDL_PSF);
    CHECK(nw_awdl_proto_ingest_rx(&host, &meta, psf, plen, 200u + i * 10u) == 0);
  }
  CHECK(host.peer_count == NW_AWDL_MAX_PEERS);
  CHECK(nw_awdl_proto_is_master(&host));

  /* Peer master schedule adoption: when synced to a higher-metric CN Apple peer,
   * adopt its supported social channel sequence while capping active duty <= 12/16 slots,
   * and restore default country schedule after the peer ages out. */
  struct nw_awdl_proto slave, apple_cn;
  const uint8_t slave_mac[6] = {0x02, 0x30, 0x00, 0x00, 0x00, 0x01};
  const uint8_t apple_mac[6] = {0x02, 0x30, 0x00, 0x00, 0x00, 0x99};
  CHECK(nw_awdl_proto_init(&slave, slave_mac, 1000u) == 0);
  CHECK(nw_awdl_proto_init(&apple_cn, apple_mac, 1000u) == 0);
  nw_awdl_proto_set_country(&slave, "US");
  nw_awdl_proto_set_country(&apple_cn, "CN");
  nw_awdl_proto_set_enabled(&slave, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  nw_awdl_proto_set_enabled(&apple_cn, true, NW_AWDL_OPER_MODE_AUTO, 1000u);
  apple_cn.election.self_metric = 500u;
  apple_cn.election.master_metric = 500u;
  uint8_t cn_psf[NW_AWDL_MAX_FRAME_LEN];
  size_t cn_len = 0;
  CHECK(nw_awdl_proto_build_psf(&apple_cn, 1000000ULL, cn_psf, sizeof(cn_psf), &cn_len) == 0);
  CHECK(nw_awdl_classify_rx_frame(cn_psf, cn_len, NW_AWDL_SOCIAL_CH_149_MHZ, -42, 1000000ULL, &meta) ==
        NW_MGMT_RX_AWDL_PSF);
  CHECK(nw_awdl_proto_ingest_rx(&slave, &meta, cn_psf, cn_len, 1000u) == 0);
  CHECK(!nw_awdl_proto_is_master(&slave));
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 0u, 1100u) == NW_AWDL_SOCIAL_CH_6_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 8u, 1100u) == NW_AWDL_SOCIAL_CH_149_MHZ);
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 4u, 1100u) == 0u);
  /* Peer ages out (> 5000 ms) -> reverts to self-master and US default schedule. */
  nw_awdl_proto_expire_peers(&slave, 7000u);
  CHECK(nw_awdl_proto_is_master(&slave));
  CHECK(nw_awdl_proto_slot_freq_mhz(&slave, 4u, 7000u) == NW_AWDL_SOCIAL_CH_44_MHZ);
}

int main(void) {
  test_channel_and_eui64_helpers();
  test_election_tie_breakers_and_rssi_gate();
  test_schedule_escalation_and_ch6_coex();
  test_data_encap_and_rfc1042_decap();
  test_mif_and_peer_table_cap();
  printf("PASS: awdl_proto_test (%d checks)\n", g_checks);
  return 0;
}
