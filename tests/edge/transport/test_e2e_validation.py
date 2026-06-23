from __future__ import annotations

from edge.transport.e2e_validation import compare_buffer_trend, validate_transport_status


def _good_status(buffered: int = 0) -> dict[str, object]:
    return {
        "enabled": True,
        "hmac_signing_enabled": True,
        "tls_pinning_enabled": True,
        "tls_pinned_fingerprints_count": 2,
        "offline_buffer": {
            "buffered_event_count": buffered,
            "max_events": 5000,
        },
    }


def test_validate_transport_status_passes_on_complete_status() -> None:
    issues = validate_transport_status(_good_status(), require_hmac=True, require_tls_pinning=True)
    assert issues == []


def test_validate_transport_status_detects_missing_controls() -> None:
    bad = {
        "enabled": False,
        "hmac_signing_enabled": False,
        "tls_pinning_enabled": False,
        "tls_pinned_fingerprints_count": 0,
        "offline_buffer": None,
    }
    issues = validate_transport_status(bad, require_hmac=True, require_tls_pinning=True)
    codes = {i.code for i in issues}
    assert "transport_disabled" in codes
    assert "hmac_disabled" in codes
    assert "tls_pinning_disabled" in codes
    assert "missing_pins" in codes
    assert "offline_buffer_missing" in codes


def test_compare_buffer_trend_increase_decrease() -> None:
    inc = compare_buffer_trend(_good_status(buffered=1), _good_status(buffered=3), "increase")
    assert inc == []
    dec = compare_buffer_trend(_good_status(buffered=3), _good_status(buffered=1), "decrease")
    assert dec == []
    fail = compare_buffer_trend(_good_status(buffered=2), _good_status(buffered=2), "increase")
    assert any(i.code == "buffer_not_increased" for i in fail)
