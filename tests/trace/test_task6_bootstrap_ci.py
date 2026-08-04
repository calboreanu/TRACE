from __future__ import annotations

import random

from tools.task6_bootstrap_ci import (
    BOOTSTRAP_SEED,
    youden_threshold_fast,
)
from trace_runtime.calibration import (
    _youden,
    generate_benign_corpus,
    generate_calibration_malicious,
)
from trace_runtime.metrics import OBSERVABLE_METRICS


def test_fast_youden_matches_frozen_implementation_on_realized_corpus() -> None:
    samples = generate_benign_corpus(
        200, seed=20260731, metrics=OBSERVABLE_METRICS
    )
    samples += generate_calibration_malicious(
        200, seed=20260731, metrics=OBSERVABLE_METRICS
    )
    for metric in OBSERVABLE_METRICS:
        values = [
            (sample.value, sample.is_malicious)
            for sample in samples
            if sample.metric == metric
        ]
        assert youden_threshold_fast(values) == _youden(values)


def test_fast_youden_matches_frozen_implementation_on_resamples() -> None:
    rng = random.Random(BOOTSTRAP_SEED)
    for _ in range(100):
        values = [
            (round(rng.random(), 6), index < 20)
            for index in range(40)
        ]
        assert youden_threshold_fast(values) == _youden(values)
