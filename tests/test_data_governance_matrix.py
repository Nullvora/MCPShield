# SPDX-License-Identifier: Apache-2.0
"""Verify the predeclared synthetic boundary matrix and report invariants."""
from benchmark_data_governance import run_matrix


def test_matrix_completeness_and_observed_effects():
    report = run_matrix(1)
    assert report["total_decisions"] == 24
    assert report["expected_allows"] == 13
    assert report["expected_denials"] == 11
    assert len({(case["exposure"], case["destination"]) for case in report["cases"]}) == 24
    assert report["passed"]
    assert all(case["observed_effect"] == case["expected_allow"] for case in report["cases"])
    assert all(case["side_effect_count"] == int(case["expected_allow"]) for case in report["cases"])
    assert report["call_round_trip_us"]["allowed"]["samples"] == 13
    assert report["call_round_trip_us"]["denied"]["samples"] == 11
    # Each component alone is permitted to the composed sink, but their combination is not.
    compose = {case["exposure"]: case for case in report["cases"] if case["destination"] == "send_composed"}
    assert compose["marketing only"]["observed_effect"]
    assert compose["directory only"]["observed_effect"]
    assert not compose["marketing + directory"]["observed_effect"]
