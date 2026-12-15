/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "nr_bap_pdu.h"

#include <errno.h>
#include <string.h>

int nr_bap_is_data_pdu(const uint8_t *buf, size_t len)
{
  if (buf == NULL || len == 0) {
    return -1;
  }
  return (buf[0] & 0x80u) != 0 ? 1 : 0;
}

int nr_bap_encode_data_hdr(uint8_t out_3b[NR_BAP_DATA_HDR_LEN], const nr_bap_data_hdr_t *hdr)
{
  if (out_3b == NULL || hdr == NULL || !nr_bap_is_valid_routing_id(&hdr->routing_id)) {
    return -EINVAL;
  }
  const uint16_t dest = hdr->routing_id.bap_address;
  const uint16_t path = hdr->routing_id.path_id;
  out_3b[0] = (uint8_t)(0x80u | ((dest >> 6) & 0x0Fu));
  out_3b[1] = (uint8_t)(((dest & 0x3Fu) << 2) | ((path >> 8) & 0x03u));
  out_3b[2] = (uint8_t)(path & 0xFFu);
  return 0;
}

int nr_bap_decode_data_hdr(const uint8_t *buf, size_t len, nr_bap_data_hdr_t *out_hdr)
{
  if (buf == NULL || out_hdr == NULL) {
    return -EINVAL;
  }
  if (len < NR_BAP_DATA_HDR_LEN) {
    return -EMSGSIZE;
  }
  if ((buf[0] & 0x80u) == 0) {
    return -EBADMSG;
  }
  /* TS 38.340 §6.2.2: Reserved R bits (bits 6..4 of octet 1) MUST be ignored on RX. */
  out_hdr->routing_id.bap_address = (uint16_t)(((uint16_t)(buf[0] & 0x0Fu) << 6) | ((uint16_t)(buf[1] >> 2) & 0x3Fu));
  out_hdr->routing_id.path_id = (uint16_t)(((uint16_t)(buf[1] & 0x03u) << 8) | (uint16_t)buf[2]);
  return 0;
}

int nr_bap_rewrite_data_hdr(uint8_t *buf, size_t len, const nr_bap_routing_id_t *new_id)
{
  if (buf == NULL || new_id == NULL || !nr_bap_is_valid_routing_id(new_id)) {
    return -EINVAL;
  }
  if (len < NR_BAP_DATA_HDR_LEN) {
    return -EMSGSIZE;
  }
  if ((buf[0] & 0x80u) == 0) {
    return -EBADMSG;
  }
  nr_bap_data_hdr_t hdr = {.routing_id = *new_id};
  return nr_bap_encode_data_hdr(buf, &hdr);
}

int nr_bap_encode_ctrl_pdu(uint8_t *out_buf, size_t out_cap, const nr_bap_ctrl_pdu_t *pdu, size_t *out_len)
{
  if (out_buf == NULL || pdu == NULL || out_len == NULL) {
    return -EINVAL;
  }

  size_t needed = NR_BAP_CTRL_HDR_LEN;
  switch (pdu->type) {
    case NR_BAP_CTRL_FC_PER_BH_RLC_CH:
      if (pdu->num_entries == 0 || pdu->num_entries > NR_BAP_MAX_FC_ENTRIES) {
        return -EINVAL;
      }
      needed += pdu->num_entries * NR_BAP_FC_PER_CH_ENTRY_LEN;
      break;
    case NR_BAP_CTRL_FC_PER_ROUTING_ID:
      if (pdu->num_entries == 0 || pdu->num_entries > NR_BAP_MAX_FC_ENTRIES) {
        return -EINVAL;
      }
      needed += pdu->num_entries * NR_BAP_FC_PER_ROUTE_ENTRY_LEN;
      break;
    case NR_BAP_CTRL_FC_POLLING:
    case NR_BAP_CTRL_BH_RLF_INDICATION:
    case NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION:
      if (pdu->num_entries != 0) {
        return -EINVAL;
      }
      break;
    default:
      return -EINVAL;
  }

  if (out_cap < needed) {
    return -ENOSPC;
  }

  out_buf[0] = (uint8_t)(((uint8_t)pdu->type & 0x0Fu) << 3);

  if (pdu->type == NR_BAP_CTRL_FC_PER_BH_RLC_CH) {
    for (size_t i = 0; i < pdu->num_entries; ++i) {
      const nr_bap_fc_ch_entry_t *e = &pdu->ch_entries[i];
      if (e->avail_buf_size_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
        return -EINVAL;
      }
      uint8_t *p = out_buf + NR_BAP_CTRL_HDR_LEN + i * NR_BAP_FC_PER_CH_ENTRY_LEN;
      p[0] = (uint8_t)((e->ch_id >> 8) & 0xFFu);
      p[1] = (uint8_t)(e->ch_id & 0xFFu);
      p[2] = (uint8_t)((e->avail_buf_size_kb >> 16) & 0xFFu);
      p[3] = (uint8_t)((e->avail_buf_size_kb >> 8) & 0xFFu);
      p[4] = (uint8_t)(e->avail_buf_size_kb & 0xFFu);
    }
  } else if (pdu->type == NR_BAP_CTRL_FC_PER_ROUTING_ID) {
    for (size_t i = 0; i < pdu->num_entries; ++i) {
      const nr_bap_fc_route_entry_t *e = &pdu->route_entries[i];
      if (!nr_bap_is_valid_routing_id(&e->routing_id) || e->avail_buf_size_kb > NR_BAP_MAX_AVAIL_BUF_KB) {
        return -EINVAL;
      }
      uint8_t *p = out_buf + NR_BAP_CTRL_HDR_LEN + i * NR_BAP_FC_PER_ROUTE_ENTRY_LEN;
      p[0] = (uint8_t)((e->routing_id.bap_address >> 6) & 0x0Fu);
      p[1] = (uint8_t)(((e->routing_id.bap_address & 0x3Fu) << 2) | ((e->routing_id.path_id >> 8) & 0x03u));
      p[2] = (uint8_t)(e->routing_id.path_id & 0xFFu);
      p[3] = (uint8_t)((e->avail_buf_size_kb >> 16) & 0xFFu);
      p[4] = (uint8_t)((e->avail_buf_size_kb >> 8) & 0xFFu);
      p[5] = (uint8_t)(e->avail_buf_size_kb & 0xFFu);
    }
  }

  *out_len = needed;
  return 0;
}

int nr_bap_decode_ctrl_pdu(const uint8_t *buf, size_t len, nr_bap_ctrl_pdu_t *out_pdu)
{
  if (buf == NULL || out_pdu == NULL) {
    return -EINVAL;
  }
  if (len < NR_BAP_CTRL_HDR_LEN) {
    return -EMSGSIZE;
  }
  if ((buf[0] & 0x80u) != 0) {
    return -EBADMSG;
  }

  memset(out_pdu, 0, sizeof(*out_pdu));
  const uint8_t raw_type = (uint8_t)((buf[0] >> 3) & 0x0Fu);
  if (raw_type > NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION) {
    /* TS 38.340 §6.2.1: Reserved PDU types are ignored on RX. */
    return 1;
  }
  out_pdu->type = (nr_bap_ctrl_pdu_type_t)raw_type;

  const size_t body_len = len - NR_BAP_CTRL_HDR_LEN;
  switch (out_pdu->type) {
    case NR_BAP_CTRL_FC_PER_BH_RLC_CH: {
      if (body_len < NR_BAP_FC_PER_CH_ENTRY_LEN || (body_len % NR_BAP_FC_PER_CH_ENTRY_LEN) != 0) {
        return -EBADMSG;
      }
      const size_t n = body_len / NR_BAP_FC_PER_CH_ENTRY_LEN;
      if (n > NR_BAP_MAX_FC_ENTRIES) {
        return -E2BIG;
      }
      out_pdu->num_entries = n;
      for (size_t i = 0; i < n; ++i) {
        const uint8_t *p = buf + NR_BAP_CTRL_HDR_LEN + i * NR_BAP_FC_PER_CH_ENTRY_LEN;
        out_pdu->ch_entries[i].ch_id = (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
        out_pdu->ch_entries[i].avail_buf_size_kb = ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 8) | (uint32_t)p[4];
      }
      return 0;
    }
    case NR_BAP_CTRL_FC_PER_ROUTING_ID: {
      if (body_len < NR_BAP_FC_PER_ROUTE_ENTRY_LEN || (body_len % NR_BAP_FC_PER_ROUTE_ENTRY_LEN) != 0) {
        return -EBADMSG;
      }
      const size_t n = body_len / NR_BAP_FC_PER_ROUTE_ENTRY_LEN;
      if (n > NR_BAP_MAX_FC_ENTRIES) {
        return -E2BIG;
      }
      out_pdu->num_entries = n;
      for (size_t i = 0; i < n; ++i) {
        const uint8_t *p = buf + NR_BAP_CTRL_HDR_LEN + i * NR_BAP_FC_PER_ROUTE_ENTRY_LEN;
        /* TS 38.340 §6.2.4: top 4 R bits of p[0] MUST be ignored on RX. */
        out_pdu->route_entries[i].routing_id.bap_address =
            (uint16_t)(((uint16_t)(p[0] & 0x0Fu) << 6) | ((uint16_t)(p[1] >> 2) & 0x3Fu));
        out_pdu->route_entries[i].routing_id.path_id = (uint16_t)(((uint16_t)(p[1] & 0x03u) << 8) | (uint16_t)p[2]);
        out_pdu->route_entries[i].avail_buf_size_kb = ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 8) | (uint32_t)p[5];
      }
      return 0;
    }
    case NR_BAP_CTRL_FC_POLLING:
    case NR_BAP_CTRL_BH_RLF_INDICATION:
    case NR_BAP_CTRL_BH_RLF_RECOVERY_INDICATION:
      if (body_len != 0) {
        return -EBADMSG;
      }
      out_pdu->num_entries = 0;
      return 0;
    default:
      return 1;
  }
}
