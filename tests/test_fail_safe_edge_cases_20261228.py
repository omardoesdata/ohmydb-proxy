from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, evaluate_protocol_gap

def test_empty_reason_still_returns_block_decision():
    result = evaluate_protocol_gap(FailSafeMode.BALANCED, '')

    assert result.action == ProtocolGapAction.BLOCK
    assert result.reason.startswith('; balanced fail-safe mode blocks')
