from app import score


def test_score() -> None:
    assert score([2.0, 4.0]) == 3.0
    assert score([]) == 0.0
