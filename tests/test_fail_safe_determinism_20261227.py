from sql_safety_proxy.fail_safe import FailSafeMode, evaluate_protocol_gap

def test_same_protocol_gap_produces_same_decision():
    first = evaluate_protocol_gap(FailSafeMode.BALANCED, 'prepared message could not be inspected')
    second = evaluate_protocol_gap(FailSafeMode.BALANCED, 'prepared message could not be inspected')

    assert first == second


def test_strict_and_balanced_block_the_same_protocol_gap():
    reason = 'unsupported frontend message'
    strict = evaluate_protocol_gap(FailSafeMode.STRICT, reason)
    balanced = evaluate_protocol_gap(FailSafeMode.BALANCED, reason)

    assert strict.action == balanced.action


def test_permissive_mode_changes_only_the_fail_safe_outcome():
    reason = 'unsupported frontend message'
    balanced = evaluate_protocol_gap(FailSafeMode.BALANCED, reason)
    permissive = evaluate_protocol_gap(FailSafeMode.PERMISSIVE, reason)

    assert balanced.action.value == 'BLOCK'
    assert permissive.action.value == 'ALLOW'
    assert reason in balanced.reason
    assert reason in permissive.reason
