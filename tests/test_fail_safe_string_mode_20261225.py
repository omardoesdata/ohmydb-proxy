from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, evaluate_protocol_gap

def test_string_mode_is_accepted_for_balanced_policy():
    result = evaluate_protocol_gap('balanced', 'unknown operation')
    assert result.action == ProtocolGapAction.BLOCK
    assert 'balanced fail-safe mode blocks' in result.reason


def test_string_mode_is_accepted_for_permissive_policy():
    result = evaluate_protocol_gap('permissive', 'unknown operation')
    assert result.action == ProtocolGapAction.ALLOW
    assert 'permissive fail-safe mode allows forwarding' in result.reason
