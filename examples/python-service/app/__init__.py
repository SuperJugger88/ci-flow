def weighted_average(values: list[float], weights: list[float]) -> float:
    if len(values) != len(weights):
        raise ValueError("values and weights must have identical length")
    total_weight = sum(weights)
    if total_weight <= 0.0:
        return 0.0
    return sum(v * w for v, w in zip(values, weights, strict=True)) / total_weight
