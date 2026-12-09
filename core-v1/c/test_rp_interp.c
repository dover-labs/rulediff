/* SPDX-License-Identifier: Apache-2.0 */
#include "rp_interp.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (!(cond)) {                                                   \
            fprintf(stderr, "FAIL (%s:%d): %s\n", __FILE__, __LINE__, msg); \
            return 1;                                                    \
        }                                                                \
    } while (0)

static int parse_u8(const char *s, uint8_t *out) {
    if (!s || !out || s[0] == '\0' || s[0] == '-') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > 255ul) return 0;
    *out = (uint8_t)v;
    return 1;
}

static int parse_u64(const char *s, uint64_t *out) {
    if (!s || !out || s[0] == '\0' || s[0] == '-') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return 0;
    *out = (uint64_t)v;
    return 1;
}

static int check_unit_invariants(void) {
    uint64_t ep = 0u;
    CHECK(rp_parse_rfc3339_utc("2027-02-01T12:00:00Z", &ep) == 1, "parse valid RFC 3339");
    CHECK(ep == 1801483200u, "2027-02-01T12:00:00Z epoch matches");
    CHECK(rp_parse_rfc3339_utc("2028-02-29T00:00:00Z", &ep) == 1, "parse leap day");
    CHECK(rp_parse_rfc3339_utc("2027-02-29T00:00:00Z", &ep) == 0, "reject non-leap Feb 29");
    CHECK(rp_parse_rfc3339_utc("5000", &ep) == 0, "reject raw epoch integer");
    CHECK(rp_parse_rfc3339_utc("2027-02-01T12:00:00+00:00", &ep) == 0, "reject non-Z offset");
    CHECK(rp_parse_rfc3339_utc(NULL, &ep) == 0, "reject null timestamp");

    const rp_gate_thresholds_t base = { 160u, 96u, 180u };
    const rp_gate_thresholds_t tight = { 192u, 120u, 200u };
    rp_interp_state_t st;
    rp_interp_status_t init_st = rp_interp_init(
        &st, "rp:interp-fixture", "fixture-gate-v1", "sha256:base-layer-digest", base
    );
    CHECK(init_st == RP_INTERP_OK, "init succeeds");
    rp_gate_thresholds_t init_eff = rp_interp_effective_thresholds(&st, 1801483200u);
    CHECK(init_eff.tier_a_min_margin_q8 == base.tier_a_min_margin_q8, "initial effective equals base");
    rp_gate_thresholds_t null_eff = rp_interp_effective_thresholds(NULL, 1801483200u);
    CHECK(null_eff.tier_a_min_margin_q8 == 0u, "null effective fails closed to zero");

    rp_interp_status_t net_st = rp_interp_apply_diff(
        &st, "rp:other-network", "fixture-gate-v1", 1u,
        "sha256:base-layer-digest", "sha256:diff-1", tight, 1801486800u
    );
    CHECK(net_st == RP_INTERP_ERR_NETWORK_MISMATCH, "network mismatch fails closed");
    CHECK(st.seq == 0u, "network mismatch does not mutate seq");

    /* 64-byte layer_id is valid; 65-byte and uppercase layer_id fail closed. */
    const char *id64 = "a234567890123456789012345678901234567890123456789012345678901234";
    const char *id65 = "a2345678901234567890123456789012345678901234567890123456789012345";
    rp_interp_state_t st64;
    CHECK(rp_interp_init(&st64, "rp:net", id64, "sha256:base", base) == RP_INTERP_OK, "accept 64-char layer_id");
    CHECK(rp_interp_init(&st64, "rp:net", id65, "sha256:base", base) == RP_INTERP_ERR_INVALID_THRESHOLDS, "reject 65-char layer_id");
    CHECK(rp_interp_init(&st64, "rp:net", "Bad-Id", "sha256:base", base) == RP_INTERP_ERR_INVALID_THRESHOLDS, "reject invalid layer_id chars");

    /* Aliasing head_diff_id as new_diff_id does not corrupt state. */
    CHECK(rp_interp_apply_diff(&st, "rp:interp-fixture", "fixture-gate-v1", 1u,
        st.head_diff_id, st.head_diff_id, tight, 1801486800u) == RP_INTERP_OK, "aliased new_diff_id succeeds");
    CHECK(strcmp(st.head_diff_id, "sha256:base-layer-digest") == 0, "aliased new_diff_id preserved");

    /* Sequence overflow fails closed. */
    st.seq = UINT64_MAX;
    CHECK(rp_interp_apply_diff(&st, "rp:interp-fixture", "fixture-gate-v1", 0u,
        st.head_diff_id, "sha256:wrap", tight, 1801486800u) == RP_INTERP_ERR_SEQ_MISMATCH, "seq overflow fails closed");
    return 0;
}

int main(int argc, char **argv) {
    if (check_unit_invariants() != 0) {
        return 1;
    }

    const char *tsv_path = (argc > 1 && argv[1][0] != '\0')
        ? argv[1]
        : "../testvectors/v1/interp_golden_v1.tsv";

    FILE *fp = fopen(tsv_path, "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open %s\n", tsv_path);
        return 1;
    }

    const char *fixture_net = "rp:interp-fixture";
    const char *fixture_layer = "fixture-gate-v1";
    const rp_gate_thresholds_t base = { 160u, 96u, 180u };
    const rp_gate_thresholds_t diff1 = { 192u, 120u, 200u };
    uint64_t diff1_exp = 0u;
    CHECK(rp_parse_rfc3339_utc("2027-02-01T13:00:00Z", &diff1_exp) == 1, "parse diff1 expiry");

    char line[1024];
    size_t count = 0u;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';

        char *f[14] = {0};
        size_t nf = 0u;
        char *tok = line;
        while (nf < 14u) {
            f[nf++] = tok;
            char *tab = strchr(tok, '\t');
            if (!tab) break;
            *tab = '\0';
            tok = tab + 1;
        }
        CHECK(nf == 14u, "expected 14 TSV columns");

        rp_interp_state_t st;
        rp_interp_status_t init_res = rp_interp_init(
            &st, fixture_net, fixture_layer, "sha256:base-layer-digest", base
        );
        CHECK(init_res == RP_INTERP_OK, "rp_interp_init failed");

        int after_1 = (strstr(f[9], "_AFTER_1") != NULL);
        if (after_1) {
            rp_interp_status_t d1_res = rp_interp_apply_diff(
                &st, fixture_net, fixture_layer, 1u,
                "sha256:base-layer-digest", "sha256:diff-1-digest",
                diff1, diff1_exp
            );
            CHECK(d1_res == RP_INTERP_OK, "setup diff1 failed");
        }

        const char *prev_id = (strcmp(f[3], "HEAD") == 0) ? st.head_diff_id : "sha256:base-layer-digest";
        rp_gate_thresholds_t prop = {0u, 0u, 0u};
        CHECK(parse_u8(f[4], &prop.tier_a_min_margin_q8), "parse tier_a");
        CHECK(parse_u8(f[5], &prop.tier_b_min_margin_q8), "parse tier_b");
        CHECK(parse_u8(f[6], &prop.min_confidence_q8), "parse min_conf");
        uint64_t seq = 0u;
        CHECK(parse_u64(f[2], &seq), "parse seq");
        uint64_t exp_at = 0u;
        uint64_t now_ep = 0u;
        CHECK(rp_parse_rfc3339_utc(f[7], &exp_at) == 1, "parse expires_at RFC 3339");
        CHECK(rp_parse_rfc3339_utc(f[8], &now_ep) == 1, "parse query_now RFC 3339");

        rp_interp_status_t got = rp_interp_apply_diff(
            &st, fixture_net, f[1], seq, prev_id, "sha256:diff-next-digest", prop, exp_at
        );

        rp_interp_status_t exp_st = RP_INTERP_OK;
        if (strcmp(f[9], "OK") == 0 || strcmp(f[9], "OK_AFTER_1") == 0) exp_st = RP_INTERP_OK;
        else if (strcmp(f[9], "ERR_WEAKENS_FLOOR") == 0) exp_st = RP_INTERP_ERR_WEAKENS_FLOOR;
        else if (strcmp(f[9], "ERR_INVALID_THRESHOLDS") == 0) exp_st = RP_INTERP_ERR_INVALID_THRESHOLDS;
        else if (strcmp(f[9], "ERR_LAYER_MISMATCH") == 0) exp_st = RP_INTERP_ERR_LAYER_MISMATCH;
        else if (strcmp(f[9], "ERR_SEQ_MISMATCH") == 0 || strcmp(f[9], "ERR_SEQ_AFTER_1") == 0) exp_st = RP_INTERP_ERR_SEQ_MISMATCH;
        else if (strcmp(f[9], "ERR_CHAIN_AFTER_1") == 0) exp_st = RP_INTERP_ERR_BROKEN_CHAIN;
        else {
            fprintf(stderr, "FAIL: unknown expected status %s\n", f[9]);
            fclose(fp);
            return 1;
        }

        uint64_t exp_seq = 0u;
        uint8_t exp_a = 0u;
        uint8_t exp_b = 0u;
        uint8_t exp_c = 0u;
        CHECK(parse_u64(f[10], &exp_seq), "parse exp_seq");
        CHECK(parse_u8(f[11], &exp_a), "parse exp_a");
        CHECK(parse_u8(f[12], &exp_b), "parse exp_b");
        CHECK(parse_u8(f[13], &exp_c), "parse exp_c");

        CHECK(got == exp_st, "apply status mismatch");
        CHECK(st.seq == exp_seq, "seq mismatch");
        rp_gate_thresholds_t eff = rp_interp_effective_thresholds(&st, now_ep);
        CHECK(eff.tier_a_min_margin_q8 == exp_a, "tier_a mismatch");
        CHECK(eff.tier_b_min_margin_q8 == exp_b, "tier_b mismatch");
        CHECK(eff.min_confidence_q8 == exp_c, "min_conf mismatch");
        count++;
    }
    fclose(fp);
    CHECK(count == 12u, "expected exactly 12 golden vectors");
    printf("rp_interp C99: PASS (%zu/%zu cross-language golden vectors verified)\n", count, count);
    return 0;
}
