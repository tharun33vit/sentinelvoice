"""Module 3: Event Normalization — canonicalization and encoding attack mitigation."""

from sentinelvoice.normalization.interfaces import EventNormalizerProtocol
from sentinelvoice.normalization.normalizer import DeterministicEventNormalizer

__all__ = ["DeterministicEventNormalizer", "EventNormalizerProtocol"]
