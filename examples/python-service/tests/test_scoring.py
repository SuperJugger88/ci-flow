import pytest

from app import weighted_average


def test_weighted_average_computes_expected_score() -> None:
    assert weighted_average([10.0, 20.0], [1.0, 3.0]) == 17.5
    assert weighted_average([], []) == 0.0


def test_weighted_average_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="identical length"):
        weighted_average([1.0], [1.0, 2.0])
