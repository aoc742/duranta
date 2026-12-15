/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#ifndef NR_BAP_PDU_H_
#define NR_BAP_PDU_H_

#include "nr_bap_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Inspect octet 0 D/C bit (TS 38.340 §6.2.1).
 * @return 1 if Data PDU (D/C=1), 0 if Control PDU (D/C=0), -1 if empty/NULL.
 */
int nr_bap_is_data_pdu(const uint8_t *buf, size_t len);

/**
 * Encode 3-byte TS 38.340 §6.2.2 BAP Data PDU header into out_3b.
 * @return 0 on success, <0 on invalid input/field range.
 */
int nr_bap_encode_data_hdr(uint8_t out_3b[NR_BAP_DATA_HDR_LEN], const nr_bap_data_hdr_t *hdr);

/**
 * Decode 3-byte TS 38.340 §6.2.2 BAP Data PDU header (ignores R bits).
 * @return 0 on success, <0 on truncated or non-Data PDU.
 */
int nr_bap_decode_data_hdr(const uint8_t *buf, size_t len, nr_bap_data_hdr_t *out_hdr);

/**
 * Rewrite 3-byte BAP Data PDU header in-place (TS 38.340 §5.2.1.2a / §5.2.1.2).
 * @return 0 on success, <0 on invalid input/non-Data PDU.
 */
int nr_bap_rewrite_data_hdr(uint8_t *buf, size_t len, const nr_bap_routing_id_t *new_id);

/**
 * Encode TS 38.340 §6.2.3-6.2.7 BAP Control PDU into caller-provided buffer.
 * @return 0 on success, <0 on invalid/buffer too small.
 */
int nr_bap_encode_ctrl_pdu(uint8_t *out_buf, size_t out_cap, const nr_bap_ctrl_pdu_t *pdu, size_t *out_len);

/**
 * Decode TS 38.340 §6.2.3-6.2.7 BAP Control PDU.
 * @return 0 on success, 1 if reserved PDU type (ignored per TS 38.340 §6.2.1), <0 if malformed.
 */
int nr_bap_decode_ctrl_pdu(const uint8_t *buf, size_t len, nr_bap_ctrl_pdu_t *out_pdu);

#ifdef __cplusplus
}
#endif

#endif /* NR_BAP_PDU_H_ */
