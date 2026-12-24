import pytest
from dataclasses import FrozenInstanceError
from sql_safety_proxy.fail_safe import FailSafeMode, evaluate_protocol_gap

def test_protocol_gap_decision_is_immutable():
    result = evaluate_protocol_gap(FailSafeMode.BALANCED, 'unknown operation')
    with pytest.raises(FrozenInstanceError):
        result.action = result.action


def test_protocol_gap_decision_contains_reason():
    result = evaluate_protocol_gap(FailSafeMode.STRICT, 'malformed frontend message')
    assert isinstance(result.reason, str)
    assert result.reason


def test_protocol_gap_decision_preserves_original_reason():
    cause = 'unsupported frontend message'
    result = evaluate_protocol_gap(FailSafeMode.PERMISSIVE, cause)
    assert cause in result.reason
