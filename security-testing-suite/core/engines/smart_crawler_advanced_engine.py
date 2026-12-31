#!/usr/bin/env python3
"""
SmartCrawler Advanced Intelligence Engine

Bayesian inference for dynamic vulnerability-confidence scoring, consumed
via CausalVulnerabilityAnalyzer.analyze() in extensions/vulnerability/.

Earlier revisions also contained AttackGraphEngine, EvolutionaryPayloadGenerator,
RLExploitPlanner and a SmartCrawlerAdvancedEngine orchestrator. None of them
had any external importer, so they were removed; only BayesianVulnerabilityScorer
remains.
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from collections import defaultdict
import math
from enum import Enum
import logging

logger = logging.getLogger(__name__)


# ============================================================================
# BAYESIAN CONFIDENCE SCORING ENGINE
# ============================================================================

class EvidenceType(Enum):
    """Types of vulnerability evidence"""
    BEHAVIORAL_CONFIRMED = "behavioral_confirmed"
    BEHAVIORAL_LIKELY = "behavioral_likely"
    TRADITIONAL_HEURISTIC = "traditional_heuristic"
    REFLECTION_DETECTED = "reflection_detected"
    TIMING_ANOMALY = "timing_anomaly"
    ERROR_SIGNATURE = "error_signature"
    STATUS_DIFFERENTIAL = "status_differential"
    SIZE_DIFFERENTIAL = "size_differential"
    TECHNOLOGY_MATCH = "technology_match"
    SUCCESSFUL_EXPLOIT = "successful_exploit"


@dataclass
class VulnerabilityEvidence:
    """Evidence for vulnerability existence"""
    evidence_type: EvidenceType
    strength: float  # 0.0 - 1.0
    description: str
    likelihood_ratio: float  # P(E|V) / P(E|¬V)
    source: str  # behavioral, traditional, exploit


class BayesianVulnerabilityScorer:
    """
    Bayesian inference engine for dynamic vulnerability confidence scoring

    Uses Bayes' Theorem: P(V|E) ∝ P(E|V) × P(V)

    Where:
    - V = Vulnerability exists
    - E = Evidence observed
    - P(V|E) = Posterior probability (what we want)
    - P(E|V) = Likelihood (probability of evidence given vulnerability)
    - P(V) = Prior probability (base rate)
    """

    def __init__(self, prior_probability: float = 0.05):
        """
        Initialize Bayesian scorer

        Args:
            prior_probability: Base rate for vulnerabilities (default 5%)
        """
        self.prior_probability = prior_probability
        self.evidence_collected: List[VulnerabilityEvidence] = []

        # Likelihood ratios for different evidence types
        # LR = P(E|Vuln) / P(E|No Vuln)
        self.likelihood_ratios = {
            EvidenceType.BEHAVIORAL_CONFIRMED: 100.0,      # Very strong
            EvidenceType.BEHAVIORAL_LIKELY: 50.0,          # Strong
            EvidenceType.SUCCESSFUL_EXPLOIT: 200.0,        # Absolute
            EvidenceType.TIMING_ANOMALY: 75.0,             # Very strong
            EvidenceType.ERROR_SIGNATURE: 60.0,            # Strong
            EvidenceType.REFLECTION_DETECTED: 40.0,        # Moderate-strong
            EvidenceType.STATUS_DIFFERENTIAL: 30.0,        # Moderate
            EvidenceType.SIZE_DIFFERENTIAL: 25.0,          # Moderate
            EvidenceType.TECHNOLOGY_MATCH: 15.0,           # Weak
            EvidenceType.TRADITIONAL_HEURISTIC: 10.0       # Weak
        }

    def add_evidence(self, evidence: VulnerabilityEvidence):
        """Add evidence and update posterior probability"""
        self.evidence_collected.append(evidence)

    def calculate_posterior(self) -> float:
        """
        Calculate posterior probability using log-odds for numerical stability

        log(odds_posterior) = log(odds_prior) + Σ log(LR_i)

        Then convert back: P = odds / (1 + odds)
        """
        if not self.evidence_collected:
            return self.prior_probability

        # Convert prior probability to log-odds
        prior_odds = self.prior_probability / (1 - self.prior_probability)
        log_odds = math.log(prior_odds)

        # Add log likelihood ratios
        for evidence in self.evidence_collected:
            # Use custom LR if provided, otherwise use default
            lr = evidence.likelihood_ratio if evidence.likelihood_ratio > 0 else \
                 self.likelihood_ratios.get(evidence.evidence_type, 10.0)

            # Weight by evidence strength
            weighted_lr = 1 + (lr - 1) * evidence.strength
            log_odds += math.log(weighted_lr)

        # Convert back to probability
        odds = math.exp(log_odds)
        posterior = odds / (1 + odds)

        # Clamp to [0.01, 0.99]
        return max(0.01, min(0.99, posterior))

    def get_confidence_level(self) -> str:
        """Map probability to confidence level"""
        prob = self.calculate_posterior()

        if prob >= 0.95:
            return "CRITICAL"
        elif prob >= 0.85:
            return "HIGH"
        elif prob >= 0.70:
            return "MEDIUM"
        elif prob >= 0.50:
            return "LOW"
        else:
            return "MINIMAL"

    def get_explanation(self) -> str:
        """Generate human-readable explanation of confidence"""
        prob = self.calculate_posterior()
        evidence_summary = defaultdict(int)

        for ev in self.evidence_collected:
            evidence_summary[ev.evidence_type.value] += 1

        explanation = f"Confidence: {prob:.1%} ({self.get_confidence_level()})\n"
        explanation += f"Prior probability: {self.prior_probability:.1%}\n"
        explanation += f"Evidence collected: {len(self.evidence_collected)} pieces\n"
        explanation += "Evidence breakdown:\n"

        for ev_type, count in evidence_summary.items():
            explanation += f"  - {ev_type}: {count}\n"

        return explanation

