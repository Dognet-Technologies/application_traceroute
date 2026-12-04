"""Tests for technique-aware LFI detection (core.detection.lfi_context).

Confirmation requires real file content / decoded PHP source, reflection-
stripped and baseline-gated — same discipline as test_sqli_context. The "not
confirmed" cases are the false-positive guard (reflected path, loose tokens
like "Warning...include", static page).

Plain-assert; runs under pytest and standalone.
"""

import base64

from core.detection.lfi_context import (
    LFITechnique,
    confirm_file_read,
    confirm_php_filter,
    php_filter_payloads,
    probe_and_confirm_lfi,
)

_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
_BASE = "<html>" + "content " * 30 + "</html>"


# ---- file-read confirmation -------------------------------------------------

def test_file_read_confirmed_on_passwd():
    f, ev = confirm_file_read("../../../etc/passwd", f"<pre>{_PASSWD}</pre>", baseline_text=_BASE)
    assert f == "/etc/passwd" and ev


def test_file_read_not_confirmed_reflected_path_only():
    payload = "../../../etc/passwd"
    page = f"<p>File not found: {payload}</p>"
    assert confirm_file_read(payload, page, baseline_text=_BASE)[0] is None


def test_file_read_not_confirmed_signature_in_baseline():
    page = f"<pre>{_PASSWD}</pre>"
    assert confirm_file_read("/etc/passwd", page, baseline_text=page)[0] is None


def test_file_read_ignores_loose_tokens():
    # The ikea FP class: "Warning ... include", "<?php", DocumentRoot are NOT
    # file-content signatures here, so they never confirm LFI.
    page = "<html>Warning: this may include third-party content. DocumentRoot</html>"
    assert confirm_file_read("../../../etc/passwd", page, baseline_text=_BASE)[0] is None


# ---- php://filter source disclosure ----------------------------------------

def _b64(s):
    return base64.b64encode(s.encode()).decode()


def test_php_filter_confirmed_on_decoded_source():
    payload = "php://filter/convert.base64-encode/resource=index.php"
    blob = _b64("<?php $db='secret'; echo 1; ?>")
    page = f"<pre>{blob}</pre>"
    ok, ev = confirm_php_filter(payload, page, baseline_text=_BASE)
    assert ok and ev


def test_php_filter_not_confirmed_on_binary_base64():
    payload = "php://filter/convert.base64-encode/resource=index.php"
    blob = _b64("\x00\x01\x02 just some binary not php " * 3)
    page = f"<img src='data:{blob}'>"
    assert confirm_php_filter(payload, page, baseline_text=_BASE)[0] is False


def test_php_filter_not_confirmed_when_blob_in_baseline():
    payload = "php://filter/convert.base64-encode/resource=index.php"
    blob = _b64("<?php echo 1; ?>")
    page = f"<pre>{blob}</pre>"
    assert confirm_php_filter(payload, page, baseline_text=page)[0] is False


def test_php_filter_payloads_shape():
    pls = php_filter_payloads()
    assert all(p.startswith("php://filter/convert.base64-encode/resource=") for p in pls)


# ---- driver: simulated vulnerable apps -------------------------------------

def test_driver_unix_file_read_app():
    def app(v):
        return f"<pre>{_PASSWD}</pre>" if "etc/passwd" in v or "etc%2fpasswd" in v else _BASE
    f = probe_and_confirm_lfi(app, original_value="index", baseline_text=_BASE)
    assert f is not None and f.technique == LFITechnique.FILE_READ
    assert f.target_file == "/etc/passwd"


def test_driver_php_filter_app():
    # A realistic (not tiny) source file; the 40-char base64 floor guards
    # against random short tokens, so a believable file is >30 bytes.
    blob = _b64("<?php include('db.php'); $conn = mysqli_connect($h,$u,$p); ?>")
    def app(v):
        return f"<pre>{blob}</pre>" if v.startswith("php://filter") else _BASE
    f = probe_and_confirm_lfi(app, original_value="index", baseline_text=_BASE)
    assert f is not None and f.technique == LFITechnique.PHP_FILTER


def test_driver_windows_file_read_app():
    def app(v):
        return "[fonts]\n[extensions]\nMAPI=1" if "win.ini" in v else _BASE
    f = probe_and_confirm_lfi(app, original_value="index", baseline_text=_BASE)
    assert f is not None and f.target_file == "win.ini"


def test_driver_no_fp_reflecting_app():
    f = probe_and_confirm_lfi(lambda v: f"<p>you requested: {v}</p>",
                              original_value="index", baseline_text=_BASE)
    assert f is None


def test_driver_no_fp_warning_include_page():
    # The ikea homepage FP: "Warning ... include" is present but it is not file
    # content -> NOT LFI.
    page = "<html>Warning: page may include content; see DocumentRoot</html>"
    f = probe_and_confirm_lfi(lambda v: page, original_value="index", baseline_text=page)
    assert f is None


def test_driver_no_fp_clean_app():
    assert probe_and_confirm_lfi(lambda v: _BASE, original_value="index", baseline_text=_BASE) is None


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
