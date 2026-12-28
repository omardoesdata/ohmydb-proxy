from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, evaluate_protocol_gap

def test_empty_reason_still_returns_block_decision():
    result = evaluate_protocol_gap(FailSafeMode.BALANCED, '')

    assert result.action == ProtocolGapAction.BLOCK
    assert result.reason.startswith('; balanced fail-safe mode blocks')


def test_long_protocol_gap_reason_is_preserved():
    reason = 'frontend message could not be safely inspected after protocol synchronization failure at message boundary'
    result = evaluate_protocol_gap(FailSafeMode.STRICT, reason)

    assert result.action == ProtocolGapAction.BLOCK
    assert reason in result.reason


def test_fail_safe_decision_contains_action_and_reason():
    result = evaluate_protocol_gap(FailSafeMode.PERMISSIVE, 'unknown operation')

    assert result.action == ProtocolGapAction.ALLOW
    assert isinstance(result.reason, str)
    assert 'unknown operation' in result.reason
