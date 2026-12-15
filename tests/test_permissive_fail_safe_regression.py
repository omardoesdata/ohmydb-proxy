from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, evaluate_protocol_gap


def test_permissive_protocol_gap_allows_forwarding():
    result = evaluate_protocol_gap(FailSafeMode.PERMISSIVE, "unsupported protocol message")

    assert result.action == ProtocolGapAction.ALLOW


def test_permissive_protocol_gap_preserves_reason():
    result = evaluate_protocol_gap(FailSafeMode.PERMISSIVE, "unsupported protocol message")

    assert "unsupported protocol message" in result.reason
    assert "permissive fail-safe mode allows forwarding" in result.reason
