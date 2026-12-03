/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Internal bridge between Ath12kWifi mainline worker, cfg80211/mac80211 P2P_DEVICE
 * Remain-On-Channel (ROC), WMI/DP hooks, and the software AWDL protocol engine. */
#ifndef NW_AWDL_BRIDGE_H
#define NW_AWDL_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void nw_awdl_bridge_init(void);
void nw_awdl_bridge_step(void);
unsigned nw_awdl_bridge_next_wait_ms(unsigned maximum);
int nw_awdl_bridge_pending(void);
void nw_awdl_bridge_shutdown(void);

/* Default-off hooks called from patched ath12k WMI scan events and DP native-wifi RX.
 * Both return immediately with zero locking when AWDL is disabled. */
void nw_awdl_scan_event_hook(uint32_t freq_mhz, int is_foreign_chan,
                             int is_completed, int is_error);
int nw_awdl_data_rx_hook(const uint8_t *frame, size_t len,
                         uint32_t freq_mhz, int8_t rssi_dbm);

#ifdef __cplusplus
}
#endif

#endif /* NW_AWDL_BRIDGE_H */
