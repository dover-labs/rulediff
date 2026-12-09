#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent Python conformance checker for RuleDiff rp.interp-layer/1 and rp.interp-diff/1.

Built from spec/interp-layer-v1.md and testvectors/v1/interp_golden_v1.tsv.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import sys
from typing import Optional, Tuple

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import common  # noqa: E402


@dataclass(frozen=True)
class GateThresholds:
    tier_a: int
    tier_b: int
    min_conf: int

    def well_formed(self) -> bool:
        return (
            0 <= self.tier_b <= self.tier_a <= 255
            and 0 <= self.min_conf <= 255
        )

    def respects_floor(self, floor: "GateThresholds") -> bool:
        return (
            self.well_formed()
            and self.tier_a >= floor.tier_a
            and self.tier_b >= floor.tier_b
            and self.min_conf >= floor.min_conf
        )


@dataclass
class InterpState:
    network: str
    layer_id: str
    base_floor: GateThresholds
    seq: int
    head_diff_id: str
    active: GateThresholds
    expires_at: Optional[int] = None

    def apply_diff(
        self,
        network: str,
        layer_id: str,
        seq: int,
        prev_diff_id: str,
        new_diff_id: str,
        proposed: GateThresholds,
        expires_at_str: str,
    ) -> str:
        if network != self.network:
            return "ERR_NETWORK_MISMATCH"
        if layer_id != self.layer_id:
            return "ERR_LAYER_MISMATCH"
        if self.seq == (1 << 64) - 1 or seq != self.seq + 1:
            return "ERR_SEQ_MISMATCH"
        if prev_diff_id != self.head_diff_id:
            return "ERR_BROKEN_CHAIN"
        if not proposed.well_formed():
            return "ERR_INVALID_THRESHOLDS"
        if not proposed.respects_floor(self.base_floor):
            return "ERR_WEAKENS_FLOOR"
        exp = common.parse_ts(expires_at_str)
        if exp is None:
            return "ERR_INVALID_TIMESTAMP"
        self.seq = seq
        self.head_diff_id = new_diff_id
        self.active = proposed
        self.expires_at = exp
        return "OK"

    def effective(self, now_epoch: int) -> GateThresholds:
        if self.expires_at is not None and now_epoch <= self.expires_at:
            return self.active
        return self.base_floor


def run_suite() -> Tuple[int, int]:
    tsv_path = os.path.join(_THIS_DIR, "..", "testvectors", "v1", "interp_golden_v1.tsv")
    base = GateThresholds(160, 96, 180)
    diff1 = GateThresholds(192, 120, 200)
    net = "rp:interp-fixture"
    lid = "fixture-gate-v1"

    passed = 0
    total = 0

    # Network mismatch fail-closed check
    total += 1
    st_net = InterpState(net, lid, base, 0, "sha256:base-layer-digest", base)
    if (
        st_net.apply_diff(
            "rp:other-net", lid, 1, "sha256:base-layer-digest", "sha256:d1", diff1, "2027-02-01T13:00:00Z"
        )
        == "ERR_NETWORK_MISMATCH"
        and st_net.seq == 0
    ):
        passed += 1

    # Invalid RFC 3339 timestamp fail-closed check
    total += 1
    st_ts = InterpState(net, lid, base, 0, "sha256:base-layer-digest", base)
    if (
        st_ts.apply_diff(
            net, lid, 1, "sha256:base-layer-digest", "sha256:d1", diff1, "5000"
        )
        == "ERR_INVALID_TIMESTAMP"
        and st_ts.seq == 0
    ):
        passed += 1

    status_map = {
        "OK": "OK",
        "OK_AFTER_1": "OK",
        "ERR_WEAKENS_FLOOR": "ERR_WEAKENS_FLOOR",
        "ERR_INVALID_THRESHOLDS": "ERR_INVALID_THRESHOLDS",
        "ERR_LAYER_MISMATCH": "ERR_LAYER_MISMATCH",
        "ERR_SEQ_MISMATCH": "ERR_SEQ_MISMATCH",
        "ERR_SEQ_AFTER_1": "ERR_SEQ_MISMATCH",
        "ERR_CHAIN_AFTER_1": "ERR_BROKEN_CHAIN",
    }

    with open(tsv_path, "r", encoding="utf-8") as fp:
        for raw_line in fp:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            f = line.split("\t")
            assert len(f) == 14, f"expected 14 columns: {f[0]}"
            total += 1
            st = InterpState(net, lid, base, 0, "sha256:base-layer-digest", base)
            if f[9].endswith("_AFTER_1"):
                assert (
                    st.apply_diff(
                        net, lid, 1, "sha256:base-layer-digest", "sha256:diff-1-digest",
                        diff1, "2027-02-01T13:00:00Z"
                    )
                    == "OK"
                )
            prev_id = st.head_diff_id if f[3] == "HEAD" else "sha256:base-layer-digest"
            prop = GateThresholds(int(f[4]), int(f[5]), int(f[6]))
            got = st.apply_diff(net, f[1], int(f[2]), prev_id, "sha256:diff-next-digest", prop, f[7])
            now_ep = common.parse_ts(f[8])
            assert now_ep is not None, f"invalid query_now in {f[0]}"
            eff = st.effective(now_ep)
            exp_status = status_map[f[9]]
            exp_seq = int(f[10])
            exp_eff = GateThresholds(int(f[11]), int(f[12]), int(f[13]))
            if got == exp_status and st.seq == exp_seq and eff == exp_eff:
                passed += 1
            else:
                print(f"MISMATCH {f[0]}: got=({got},{st.seq},{eff}) exp=({exp_status},{exp_seq},{exp_eff})")

    return passed, total


if __name__ == "__main__":
    p, t = run_suite()
    print(f"rp-interp-v1: {p} / {t}")
    sys.exit(0 if p == t and t > 0 else 1)
