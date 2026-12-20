from app import mean_score


def test_mean_score() -> None:
    assert mean_score([2.0, 4.0]) == 3.0
    assert mean_score([]) == 0.0
