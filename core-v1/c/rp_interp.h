/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RP_INTERP_H
#define RP_INTERP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t tier_a_min_margin_q8;
    uint8_t tier_b_min_margin_q8;
    uint8_t min_confidence_q8;
} rp_gate_thresholds_t;

typedef enum {
    RP_INTERP_OK = 0,
    RP_INTERP_ERR_INVALID_THRESHOLDS = 1,
    RP_INTERP_ERR_LAYER_MISMATCH = 2,
    RP_INTERP_ERR_SEQ_MISMATCH = 3,
    RP_INTERP_ERR_BROKEN_CHAIN = 4,
    RP_INTERP_ERR_WEAKENS_FLOOR = 5,
    RP_INTERP_ERR_NETWORK_MISMATCH = 6
} rp_interp_status_t;

typedef struct {
    char                 network[64];
    char                 layer_id[65];
    rp_gate_thresholds_t base_floor;
    uint64_t             seq;
    char                 head_diff_id[128];
    rp_gate_thresholds_t active_thresholds;
    int                  has_expiry;
    uint64_t             expires_at;
} rp_interp_state_t;

static inline int rp_is_digit(char c) {
    return c >= '0' && c <= '9';
}

static inline int rp_valid_id(const char *s, size_t len) {
    if (!s || len == 0u || len > 64u) return 0;
    char c0 = s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9'))) return 0;
    for (size_t i = 1u; i < len; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static inline uint32_t rp_parse_dec(const char *s, size_t n) {
    uint32_t v = 0u;
    for (size_t i = 0u; i < n; i++) {
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    return v;
}

/* Parse RFC 3339 UTC timestamp ("YYYY-MM-DDTHH:MM:SSZ", year >= 1970)
 * into Unix epoch seconds. Return 1 on success, 0 on failure. */
static inline int rp_parse_rfc3339_utc(const char *s, uint64_t *out_epoch) {
    if (!s || !out_epoch) return 0;
    for (size_t i = 0u; i < 20u; i++) {
        if (s[i] == '\0') return 0;
    }
    if (s[20] != '\0') return 0;
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' ||
        s[13] != ':' || s[16] != ':' || s[19] != 'Z') {
        return 0;
    }
    static const size_t digit_idx[14] = {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18};
    for (size_t i = 0u; i < 14u; i++) {
        if (!rp_is_digit(s[digit_idx[i]])) return 0;
    }
    uint32_t year = rp_parse_dec(s, 4u);
    uint32_t month = rp_parse_dec(s + 5u, 2u);
    uint32_t day = rp_parse_dec(s + 8u, 2u);
    uint32_t hour = rp_parse_dec(s + 11u, 2u);
    uint32_t minute = rp_parse_dec(s + 14u, 2u);
    uint32_t second = rp_parse_dec(s + 17u, 2u);

    if (year < 1970u || month < 1u || month > 12u || hour > 23u || minute > 59u || second > 59u) {
        return 0;
    }
    static const uint32_t mdays[12] = {31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u};
    uint32_t max_day = mdays[month - 1u];
    if (month == 2u && ((year % 4u == 0u && year % 100u != 0u) || (year % 400u == 0u))) {
        max_day = 29u;
    }
    if (day < 1u || day > max_day) return 0;

    int64_t y = (int64_t)year - (month <= 2u ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t m_adj = (month > 2u) ? (uint64_t)(month - 3u) : (uint64_t)(month + 9u);
    uint64_t doy = (153u * m_adj + 2u) / 5u + (uint64_t)day - 1u;
    uint64_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    if (days < 0) return 0;

    *out_epoch = (uint64_t)days * 86400u + (uint64_t)hour * 3600u + (uint64_t)minute * 60u + (uint64_t)second;
    return 1;
}

static inline int rp_thresholds_valid(rp_gate_thresholds_t t) {
    return t.tier_a_min_margin_q8 >= t.tier_b_min_margin_q8;
}

static inline int rp_thresholds_respect_floor(
    rp_gate_thresholds_t proposed,
    rp_gate_thresholds_t floor
) {
    return proposed.tier_a_min_margin_q8 >= floor.tier_a_min_margin_q8 &&
           proposed.tier_b_min_margin_q8 >= floor.tier_b_min_margin_q8 &&
           proposed.min_confidence_q8 >= floor.min_confidence_q8 &&
           proposed.tier_a_min_margin_q8 >= proposed.tier_b_min_margin_q8;
}

static inline rp_interp_status_t rp_interp_init(
    rp_interp_state_t *st,
    const char *network,
    const char *layer_id,
    const char *layer_digest,
    rp_gate_thresholds_t base_floor
) {
    if (!st || !network || !layer_id || !layer_digest) return RP_INTERP_ERR_INVALID_THRESHOLDS;
    size_t net_len = strlen(network);
    size_t lid_len = strlen(layer_id);
    size_t dig_len = strlen(layer_digest);
    if (net_len == 0u || net_len >= sizeof(st->network) ||
        !rp_valid_id(layer_id, lid_len) ||
        dig_len == 0u || dig_len >= sizeof(st->head_diff_id)) {
        return RP_INTERP_ERR_INVALID_THRESHOLDS;
    }
    if (!rp_thresholds_valid(base_floor)) return RP_INTERP_ERR_INVALID_THRESHOLDS;
    rp_interp_state_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.network, network, net_len);
    memcpy(tmp.layer_id, layer_id, lid_len);
    memcpy(tmp.head_diff_id, layer_digest, dig_len);
    tmp.base_floor = base_floor;
    tmp.active_thresholds = base_floor;
    *st = tmp;
    return RP_INTERP_OK;
}

static inline rp_interp_status_t rp_interp_apply_diff(
    rp_interp_state_t *st,
    const char *network,
    const char *layer_id,
    uint64_t seq,
    const char *prev_diff_id,
    const char *new_diff_id,
    rp_gate_thresholds_t proposed,
    uint64_t expires_at
) {
    if (!st || !network || !layer_id || !prev_diff_id || !new_diff_id) {
        return RP_INTERP_ERR_INVALID_THRESHOLDS;
    }
    if (!rp_thresholds_valid(st->base_floor)) return RP_INTERP_ERR_INVALID_THRESHOLDS;
    if (st->network[sizeof(st->network) - 1u] != '\0' ||
        st->layer_id[sizeof(st->layer_id) - 1u] != '\0' ||
        st->head_diff_id[sizeof(st->head_diff_id) - 1u] != '\0') {
        return RP_INTERP_ERR_INVALID_THRESHOLDS;
    }
    if (strcmp(network, st->network) != 0) return RP_INTERP_ERR_NETWORK_MISMATCH;
    if (strcmp(layer_id, st->layer_id) != 0) return RP_INTERP_ERR_LAYER_MISMATCH;
    if (st->seq == UINT64_MAX || seq != st->seq + 1u) return RP_INTERP_ERR_SEQ_MISMATCH;
    if (strcmp(prev_diff_id, st->head_diff_id) != 0) return RP_INTERP_ERR_BROKEN_CHAIN;
    size_t new_len = strlen(new_diff_id);
    if (new_len == 0u || new_len >= sizeof(st->head_diff_id)) return RP_INTERP_ERR_BROKEN_CHAIN;
    if (!rp_thresholds_valid(proposed)) return RP_INTERP_ERR_INVALID_THRESHOLDS;
    if (!rp_thresholds_respect_floor(proposed, st->base_floor)) return RP_INTERP_ERR_WEAKENS_FLOOR;

    st->seq = seq;
    memmove(st->head_diff_id, new_diff_id, new_len);
    memset(st->head_diff_id + new_len, 0, sizeof(st->head_diff_id) - new_len);
    st->active_thresholds = proposed;
    st->has_expiry = 1;
    st->expires_at = expires_at;
    return RP_INTERP_OK;
}

static inline rp_gate_thresholds_t rp_interp_effective_thresholds(
    const rp_interp_state_t *st,
    uint64_t now_epoch
) {
    if (st && st->has_expiry && now_epoch <= st->expires_at) {
        return st->active_thresholds;
    }
    if (st) return st->base_floor;
    rp_gate_thresholds_t z = {0, 0, 0};
    return z;
}

#endif
