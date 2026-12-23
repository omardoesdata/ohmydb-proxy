from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, ProtocolGapDecision, evaluate_protocol_gap

def test_fail_safe_mode_values_are_stable():
    assert [mode.value for mode in FailSafeMode] == ['strict', 'balanced', 'permissive']


def test_protocol_gap_action_values_are_stable():
    assert [action.value for action in ProtocolGapAction] == ['ALLOW', 'BLOCK']


def test_protocol_gap_returns_decision_object():
    result = evaluate_protocol_gap(FailSafeMode.BALANCED, 'unknown operation')
    assert isinstance(result, ProtocolGapDecision)
    assert result.action == ProtocolGapAction.BLOCK
