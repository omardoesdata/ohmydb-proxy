import pytest
from dataclasses import FrozenInstanceError
from sql_safety_proxy.fail_safe import FailSafeMode, evaluate_protocol_gap

def test_protocol_gap_decision_is_immutable():
    result = evaluate_protocol_gap(FailSafeMode.BALANCED, 'unknown operation')
    with pytest.raises(FrozenInstanceError):
        result.action = result.action
