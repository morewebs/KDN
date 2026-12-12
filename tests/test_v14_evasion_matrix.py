"""
Project KDN v1.4 — Evasion Strategy Matrix Runner Test Suite
"""

from __future__ import annotations

import json

import pytest

from kdn.probe.evasion_matrix import (
    DEFAULT_EVASION_MATRIX,
    EvasionMatrixReport,
    EvasionMatrixRow,
    EvasionMatrixRunner,
    EvasionStrategySpec,
)


@pytest.mark.asyncio
async def test_default_evasion_matrix_simulation_and_serialization() -> None:
    assert len(DEFAULT_EVASION_MATRIX) == 6

    runner = EvasionMatrixRunner()
    report = await runner.run()

    assert isinstance(report, EvasionMatrixReport)
    assert report.target == "simulation://iran-filternet"
    assert report.total == len(DEFAULT_EVASION_MATRIX)
    assert report.passed_count >= 1
    assert report.recommended_strategy is not None

    # Verify recommended_strategy is the fastest passing row
    passing = [r for r in report.rows if r.passed]
    assert len(passing) == report.passed_count
    fastest = min(passing, key=lambda r: (r.latency_ms, r.packets_emitted, r.strategy))
    assert report.recommended_strategy == fastest.strategy

    # Verify per-row simulation fields
    for row in report.rows:
        assert row.packets_emitted >= 1
        assert row.latency_ms > 0
        if row.passed:
            assert row.dpi_bypassed is True
            assert row.server_accepted is True

    # Verify to_dict() is JSON-serializable and preserves structure
    payload = report.to_dict()
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert decoded["target"] == "simulation://iran-filternet"
    assert decoded["total"] == 6
    assert decoded["passed_count"] == report.passed_count
    assert decoded["recommended_strategy"] == report.recommended_strategy
    assert len(decoded["rows"]) == 6


@pytest.mark.asyncio
async def test_custom_async_probe_selects_only_passing_strategy() -> None:
    winning_name = "low-ttl-sni-split"

    async def custom_probe(spec: EvasionStrategySpec) -> EvasionMatrixRow:
        is_winner = spec.name == winning_name
        return EvasionMatrixRow(
            strategy=spec.name,
            mode=spec.mode,
            fake_sni=spec.fake_sni,
            passed=is_winner,
            latency_ms=42.5 if is_winner else 12.0,
            packets_emitted=3 if is_winner else 1,
            dpi_bypassed=is_winner,
            server_accepted=is_winner,
            details={"custom_probe": True, "winner": is_winner},
        )

    runner = EvasionMatrixRunner(probe_fn=custom_probe)
    report = await runner.run(target="https://blocked.example.com:443")

    assert report.target == "https://blocked.example.com:443"
    assert report.total == len(DEFAULT_EVASION_MATRIX)
    assert report.passed_count == 1
    assert report.recommended_strategy == winning_name

    serialized = json.loads(json.dumps(report.to_dict()))
    assert serialized["recommended_strategy"] == winning_name
    assert serialized["passed_count"] == 1


@pytest.mark.asyncio
async def test_passive_unfragmented_strategy_is_blocked_by_simulated_dpi() -> None:
    runner = EvasionMatrixRunner()
    baseline = EvasionStrategySpec(
        name="passive-unmodified",
        mode="passive",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=0,
        enable_fragment=False,
        profile="firefox",
        fake_ttl=64,
    )
    report = await runner.run(strategies=[baseline])

    assert report.total == 1
    assert report.passed_count == 0
    assert report.recommended_strategy is None
    assert report.rows[0].dpi_bypassed is False
    assert report.rows[0].server_accepted is True
    assert report.rows[0].passed is False
