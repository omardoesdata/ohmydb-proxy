from sql_safety_proxy.fail_safe import FailSafeMode, evaluate_protocol_gap

def test_same_protocol_gap_produces_same_decision():
    first = evaluate_protocol_gap(FailSafeMode.BALANCED, 'prepared message could not be inspected')
    second = evaluate_protocol_gap(FailSafeMode.BALANCED, 'prepared message could not be inspected')

    assert first == second
