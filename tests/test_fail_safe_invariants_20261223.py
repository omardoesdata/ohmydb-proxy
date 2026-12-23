from sql_safety_proxy.fail_safe import FailSafeMode, ProtocolGapAction, ProtocolGapDecision, evaluate_protocol_gap

def test_fail_safe_mode_values_are_stable():
    assert [mode.value for mode in FailSafeMode] == ['strict', 'balanced', 'permissive']
