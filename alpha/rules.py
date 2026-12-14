"""Publicly inspectable parameters for the synthetic RC2 experiment."""

EPISODE_MIN_CONSECUTIVE = 2

ABLATION = {
    "practical_margin_us": 35,
    "mad_multiplier": 6,
    "cusum_allowance_us": 24,
    "cusum_threshold_us": 280,
    "ewma_weight": 0.24,
    "ewma_consecutive": 3,
    "confirm_sustained_pairs": 16,
}
