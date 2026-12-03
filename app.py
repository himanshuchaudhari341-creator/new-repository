"""
ShealdX — Professional Hybrid Phishing Analyzer
"""
import json
import logging
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import streamlit as st
from bs4 import BeautifulSoup

try:
    from dotenv import load_dotenv
    _ENV_PATH = Path(__file__).resolve().parent / ".env"
    load_dotenv(dotenv_path=_ENV_PATH, override=True)
except ImportError:
    pass

try:
    from google import genai
    from google.genai import types as genai_types
    GENAI_SDK_AVAILABLE = True
except ImportError:
    GENAI_SDK_AVAILABLE = False

# The google-genai SDK logs an informational (harmless) message recommending
# the Chat API over direct generate_content() calls — not an error, just
# noisy in the terminal. Silencing it here so it doesn't look alarming.
logging.getLogger("google_genai").setLevel(logging.ERROR)
logging.getLogger("google_genai.models").setLevel(logging.ERROR)


# ============================================================================
# CONSTANTS
# ============================================================================

APP_TITLE = "🛡️ ShealdX Professional"
AI_MODEL = "gemini-3.6-flash"
# If the primary model is overloaded (503/429) we automatically try the next
# one. Unknown/retired model names are simply skipped (404), so this list is
# safe to edit. Override the primary with env var SHEALDX_MODEL if needed.
AI_MODEL_FALLBACKS = ["gemini-3.7-flash", "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"]
REQUEST_TIMEOUT = 12
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "banking", "password", "wallet", "suspend", "unlock", "recover",
    "billing", "invoice", "urgent", "authenticate", "webscr", "support",
]

IP_REGEX = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

FREE_HOSTING_SUFFIXES = [
    "vercel.app", "netlify.app", "github.io", "herokuapp.com", "weebly.com",
    "wixsite.com", "firebaseapp.com", "web.app", "repl.co", "replit.app",
    "glitch.me", "pages.dev", "workers.dev", "appspot.com", "azurewebsites.net",
    "surge.sh", "000webhostapp.com", "blogspot.com", "wordpress.com",
    "sites.google.com", "ngrok.io", "ngrok-free.app", "onrender.com",
    "codesandbox.io", "s3.amazonaws.com", "myshopify.com",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    from math import log2
    probs = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * log2(p) for p in probs)


# ============================================================================
# HELPER: LOAD STATIC HTML (header banner)
# ============================================================================

def load_html(filename: str) -> str:
    """Load a static HTML/CSS snippet (the header banner) from the project folder."""
    path = Path(__file__).parent / filename
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


# ============================================================================
# HELPER: GET GEO LOCATION & IP DATA
# ============================================================================

def get_ip_and_location(domain):
    """Resolves IP + geo/hosting info with a fallback chain across three free
    providers — since any single free IP-geolocation API can rate-limit or
    go down temporarily, relying on just one made results inconsistent."""
    try:
        ip = socket.gethostbyname(domain)
    except Exception:
        return {"ip": "N/A", "location": "N/A", "org": "N/A"}

    try:
        r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=5).json()
        if not r.get("error"):
            city = r.get("city") or "Unknown"
            country = r.get("country_name") or "Unknown"
            org = r.get("org") or "Unknown"
            if city != "Unknown" or country != "Unknown":
                return {"ip": ip, "location": f"{city}, {country}", "org": org}
    except Exception:
        pass

    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5).json()
        if r.get("status") == "success":
            city = r.get("city") or "Unknown"
            country = r.get("country") or "Unknown"
            org = r.get("isp") or r.get("org") or "Unknown"
            return {"ip": ip, "location": f"{city}, {country}", "org": org}
    except Exception:
        pass

    try:
        r = requests.get(f"https://ipwho.is/{ip}", timeout=5).json()
        if r.get("success", True):
            city = r.get("city") or "Unknown"
            country = r.get("country") or "Unknown"
            org = (r.get("connection") or {}).get("isp") or "Unknown"
            return {"ip": ip, "location": f"{city}, {country}", "org": org}
    except Exception:
        pass

    return {"ip": ip, "location": "Unknown", "org": "Unknown"}


# ============================================================================
# LAYER 1 — URL / DOMAIN HEURISTIC FEATURE EXTRACTION
# ============================================================================

def normalize_url(raw_url: str) -> str:
    raw_url = raw_url.strip()
    if not raw_url:
        return raw_url
    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        raw_url = "http://" + raw_url
    return raw_url


def extract_url_features(url: str) -> dict:
    parsed = urlparse(url)
    netloc = parsed.netloc
    domain = netloc.split(":")[0] if ":" in netloc else netloc

    is_free_hosting = any(
        domain.lower() == suf or domain.lower().endswith("." + suf)
        for suf in FREE_HOSTING_SUFFIXES
    )
    first_label = domain.split(".")[0] if domain else ""
    subdomain_entropy = shannon_entropy(first_label)

    return {
        "full_url": url,
        "domain": domain,
        "scheme": parsed.scheme,
        "is_https": parsed.scheme == "https",
        "url_length": len(url),
        "has_at_symbol": "@" in url,
        "has_ip_address": bool(IP_REGEX.match(domain)),
        "dot_count": domain.count("."),
        "hyphen_count": domain.count("-"),
        "subdomain_count": max(domain.count(".") - 1, 0),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "has_port": parsed.port is not None,
        "suspicious_keyword_hit": [
            kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()
        ],
        "is_free_hosting_platform": is_free_hosting,
        "subdomain_entropy": round(subdomain_entropy, 2),
        "subdomain_looks_random": subdomain_entropy > 2.8 and len(first_label) >= 8,
    }


# ============================================================================
# LAYER 2 — SSL / TLS CERTIFICATE VERIFICATION
# ============================================================================

def check_ssl_certificate(domain: str) -> dict:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        not_after = cert.get("notAfter")

        expired = False
        if not_after:
            try:
                expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)  # cert dates are always GMT
                expired = expiry_dt < datetime.now(timezone.utc)
            except ValueError:
                expired = False

        return {
            "valid": True,
            "expired": expired,
            "issuer": issuer.get("organizationName", "Unknown"),
            "subject": subject.get("commonName", domain),
            "not_after": not_after,
        }
    except Exception as e:
        return {"valid": False, "error": f"SSL error: {e}"}


# ============================================================================
# DOMAIN AGE (RDAP first, WHOIS fallback)
# ============================================================================

RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


def get_registrable_domain(domain: str) -> str:
    """'login.secure.example.co.uk' -> 'example.co.uk' (WHOIS/RDAP only
    know the registrable domain, not subdomains)."""
    domain = domain.lower().strip(".")
    try:
        import tldextract
        ext = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)(domain)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    except Exception:  # noqa: BLE001
        pass
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


@st.cache_data(ttl=86400, show_spinner=False)
def _rdap_bootstrap_services() -> list:
    # Raises on failure on purpose, so a failed download is never cached.
    r = requests.get(RDAP_BOOTSTRAP_URL, timeout=8)
    r.raise_for_status()
    return r.json().get("services", [])


def _to_utc(dt):
    if dt is None:
        return None
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _rdap_lookup(reg_domain: str):
    tld = reg_domain.rsplit(".", 1)[-1].lower()
    bases = []
    try:
        for tlds, urls in _rdap_bootstrap_services():
            if tld in [t.lower() for t in tlds]:
                bases = list(urls)
                break
    except Exception:  # noqa: BLE001
        pass
    bases.append("https://rdap.org/")  # generic redirector as last resort

    last_err = "RDAP lookup failed"
    for base in bases:
        try:
            r = requests.get(
                base.rstrip("/") + "/domain/" + reg_domain,
                timeout=8,
                headers={"Accept": "application/rdap+json"},
            )
            if r.status_code != 200:
                last_err = f"RDAP HTTP {r.status_code}"
                continue
            data = r.json()
            created = expires = None
            for ev in data.get("events", []):
                action = (ev.get("eventAction") or "").lower()
                if action == "registration":
                    created = _to_utc(ev.get("eventDate"))
                elif action == "expiration":
                    expires = _to_utc(ev.get("eventDate"))
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in (ent.get("roles") or []):
                    vcard = (ent.get("vcardArray") or [None, []])[1]
                    for item in vcard:
                        if item and item[0] == "fn":
                            registrar = item[3]
            if created:
                return {"created": created, "expires": expires,
                        "registrar": registrar, "source": "RDAP"}, None
            last_err = "RDAP response had no registration date"
        except Exception as e:  # noqa: BLE001
            last_err = f"RDAP error: {e}"
    return None, last_err


def _whois_lookup(reg_domain: str):
    try:
        import whois  # python-whois
    except ImportError:
        return None, "python-whois not installed"
    try:
        w = whois.whois(reg_domain)
        created = w.creation_date
        if isinstance(created, (list, tuple)):
            vals = [_to_utc(c) for c in created if c]
            created = min(vals) if vals else None
        else:
            created = _to_utc(created)
        expires = w.expiration_date
        if isinstance(expires, (list, tuple)):
            expires = expires[0] if expires else None
        if not created:
            return None, "WHOIS record had no creation date"
        return {"created": created, "expires": _to_utc(expires),
                "registrar": getattr(w, "registrar", None), "source": "WHOIS"}, None
    except Exception as e:  # noqa: BLE001
        return None, f"WHOIS error: {e}"


def _human_age(days: int) -> str:
    years, rem = divmod(days, 365)
    months, d = divmod(rem, 30)
    parts = []
    if years:
        parts.append(f"{years} year{'s' if years != 1 else ''}")
    if months:
        parts.append(f"{months} month{'s' if months != 1 else ''}")
    if not parts:
        parts.append(f"{d} day{'s' if d != 1 else ''}")
    return ", ".join(parts)


def _short_age(days: int) -> str:
    years, rem = divmod(days, 365)
    if years:
        return f"{years}y {rem // 30}m"
    if rem >= 30:
        return f"{rem // 30}m {rem % 30}d"
    return f"{days}d"


def get_domain_age(domain: str, is_shared_platform: bool = False) -> dict:
    if IP_REGEX.match(domain):
        return {"available": False, "error": "Domain age is not applicable to raw IP addresses."}

    reg = get_registrable_domain(domain)
    result = {"available": False, "registrable_domain": reg,
              "shared_platform": is_shared_platform}

    info, err = _rdap_lookup(reg)
    if not info:
        info2, err2 = _whois_lookup(reg)
        if info2:
            info, err = info2, None
        else:
            err = f"{err} | {err2}"
    if not info:
        result["error"] = err
        return result

    age_days = max((datetime.now(timezone.utc) - info["created"]).days, 0)
    result.update({
        "available": True,
        "created": info["created"].strftime("%Y-%m-%d"),
        "expires": info["expires"].strftime("%Y-%m-%d") if info.get("expires") else None,
        "registrar": info.get("registrar"),
        "source": info["source"],
        "age_days": age_days,
        "age_human": _human_age(age_days),
        "age_short": _short_age(age_days),
    })
    return result


# ============================================================================
# LAYER 3 — LIVE CONTENT SCRAPING (static + headless-browser fallback)
# ============================================================================

def _extract_from_html(html: str, base_url: str) -> dict:
    """Shared parsing logic used by BOTH the static scraper and the headless
    browser scraper — takes raw HTML and returns the same structured fields
    either way, so the rest of the app doesn't need to know which method
    produced the content."""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""

    for tag in soup(["script", "style", "noscript", "svg", "head"]):
        tag.decompose()

    raw_strings = [s.strip() for s in soup.stripped_strings if s.strip()]

    seen = set()
    content_points = []
    nav_labels = []
    for s in raw_strings:
        key = s.lower()
        if len(s) < 3 or key in seen:
            continue
        seen.add(key)
        if len(s) >= 18 and len(s.split()) >= 4:
            if len(content_points) < 25:
                content_points.append(s)
        else:
            if len(nav_labels) < 25:
                nav_labels.append(s)

    visible_text = " ".join(raw_strings)
    text_sample = visible_text[:3000]

    low_text_signal = visible_text.lower()
    block_markers = [
        "captcha", "checking your browser", "enable javascript",
        "access denied", "are you a human", "cloudflare", "just a moment",
        "unusual traffic", "please verify you are a human",
    ]
    looks_blocked = any(marker in low_text_signal for marker in block_markers)
    looks_js_shell = len(raw_strings) <= 3 and len(visible_text) < 80

    if content_points:
        clean_preview = " • ".join(content_points)
    elif nav_labels:
        clean_preview = " • ".join(nav_labels[:15])
    elif looks_blocked:
        clean_preview = "⚠️ This page appears to show a bot-verification / CAPTCHA challenge instead of real content — the site is blocking automated access."
    elif looks_js_shell:
        clean_preview = "⚠️ This page's static HTML is nearly empty — it likely renders its real content via JavaScript (a Single Page App)."
    else:
        clean_preview = "No readable text content was found on this page."

    forms = soup.find_all("form")
    password_inputs = soup.find_all("input", attrs={"type": "password"})
    all_inputs = soup.find_all("input")
    iframes = soup.find_all("iframe")

    return {
        "title": title,
        "text_sample": text_sample,
        "content_points": content_points,
        "nav_labels": nav_labels,
        "clean_preview": clean_preview,
        "form_count": len(forms),
        "password_field_count": len(password_inputs),
        "total_input_count": len(all_inputs),
        "iframe_count": len(iframes),
        "looks_blocked": looks_blocked,
        "looks_js_shell": looks_js_shell,
    }


def _scrape_static(url: str) -> dict:
    """Fast scrape using requests + BeautifulSoup. Does NOT execute
    JavaScript, so modern Single Page Apps (React/Vue — e.g. Instagram)
    return a near-empty static HTML shell here even though the real page
    has plenty of content once JS runs."""
    headers = {"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9"}
    try:
        response = requests.get(
            url, headers=headers, timeout=REQUEST_TIMEOUT, allow_redirects=True
        )
        response.encoding = response.apparent_encoding
        extracted = _extract_from_html(response.text, url)

        return {
            "success": True,
            "status_code": response.status_code,
            "final_url": response.url,
            "redirected": response.url != url,
            "rendered_with_js": False,
            **extracted,
        }
    except requests.exceptions.SSLError as e:
        return {"success": False, "error": f"SSL error during scrape: {e}"}
    except requests.exceptions.Timeout:
        return {"success": False, "error": "Request timed out — site may be blocking bots or is unreachable."}
    except requests.exceptions.ConnectionError as e:
        return {"success": False, "error": f"Connection error: {e}"}
    except requests.exceptions.RequestException as e:
        return {"success": False, "error": f"Request failed: {e}"}
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": str(e)}


HEADLESS_TIMEOUT_MS = 15000
HEADLESS_HARD_TIMEOUT_S = 110
HEADLESS_NAV_TIMEOUT_MS = 35000
THIN_CONTENT_CHAR_THRESHOLD = 250


def _is_thin_content(static_result: dict) -> bool:
    """Heuristic: did the static scraper likely miss JS-rendered content?"""
    if not static_result.get("success"):
        return False
    no_real_content = len(static_result.get("content_points") or []) == 0
    short_text = len(static_result.get("text_sample") or "") < THIN_CONTENT_CHAR_THRESHOLD
    return no_real_content and short_text


@st.cache_resource(show_spinner=False)
def _ensure_chromium_installed():
    """Streamlit Cloud never runs `playwright install chromium`, so we
    trigger it once at runtime (idempotent / fast when already installed)."""
    import subprocess
    import sys
    try:
        result = subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium"],
            check=True, capture_output=True, text=True, timeout=300,
        )
        return {"ok": True, "log": result.stdout[-500:] if result.stdout else ""}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def _headless_worker(url: str, color_scheme: str = "dark") -> dict:
    """Runs in its own thread (see _scrape_headless). One browser session
    gives us BOTH the rendered HTML and the screenshot."""
    import asyncio
    import sys
    from playwright.sync_api import sync_playwright
    from playwright.sync_api import TimeoutError as PWTimeout

    if sys.platform == "win32":
        # Streamlit/Tornado switches Windows to the Selector event loop,
        # which cannot spawn subprocesses -> Playwright dies with
        # NotImplementedError. Proactor is required.
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        )
        try:
            context = browser.new_context(
                user_agent=USER_AGENT,
                viewport={"width": 1920, "height": 1080},
                device_scale_factor=1,
                color_scheme=color_scheme,  # "dark" / "light" — match the viewer's real browser
                locale="en-US",
                # Phishing sites very often have broken/self-signed certs.
                # The SSL layer reports that separately; here we still
                # want to SEE the page.
                ignore_https_errors=True,
                accept_downloads=False,
            )
            # Reduce trivial headless detection so sites render like a real browser.
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
            )
            page = context.new_page()
            page.set_default_timeout(HEADLESS_TIMEOUT_MS)

            response = None
            try:
                # "commit" = server answered and navigation started. Much more
                # forgiving than waiting for DOMContentLoaded on slow /
                # far-away sites; we then wait for the later states ourselves.
                response = page.goto(url, wait_until="commit", timeout=HEADLESS_NAV_TIMEOUT_MS)
            except PWTimeout:
                raise RuntimeError(
                    f"The site did not respond within {HEADLESS_NAV_TIMEOUT_MS // 1000}s from the scanner's server. "
                    "It may be slow from this region, geo-restricted, or blocking datacenter/bot traffic."
                )

            for state, ms in (("domcontentloaded", 15000), ("load", 8000), ("networkidle", 3000)):
                try:
                    page.wait_for_load_state(state, timeout=ms)
                except PWTimeout:
                    pass

            # --- make sure the page is REALLY painted before the screenshot ---
            # (text was missing because web fonts / JS content weren't ready)
            try:
                page.wait_for_function(
                    "() => document.body && document.body.innerText.trim().length > 40",
                    timeout=6000,
                )
            except PWTimeout:
                pass
            try:  # web fonts
                page.evaluate(
                    "() => Promise.race([document.fonts ? document.fonts.ready : true,"
                    " new Promise(r => setTimeout(r, 4000))]).then(() => true)"
                )
            except Exception:  # noqa: BLE001
                pass
            try:  # images still loading
                page.evaluate(
                    "() => Promise.all(Array.from(document.images).filter(i => !i.complete)"
                    ".map(i => new Promise(r => { i.onload = i.onerror = r; setTimeout(r, 3000); })))"
                )
            except Exception:  # noqa: BLE001
                pass
            page.wait_for_timeout(1500)  # final settle for animations / hydration

            final_url = page.url
            html = page.content()
            try:
                screenshot = page.screenshot(type="png", full_page=False)
            except Exception:  # noqa: BLE001
                screenshot = None
            status_code = response.status if response else None
        finally:
            browser.close()

    return {"html": html, "final_url": final_url,
            "status_code": status_code, "screenshot": screenshot}


def _scrape_headless(url: str, color_scheme: str = "dark") -> dict:
    """Renders the page in real headless Chromium: executes JavaScript and
    captures a screenshot of the front page."""
    try:
        import playwright  # noqa: F401
    except ImportError:
        return {"success": False,
                "error": "Headless browser engine not installed. Run: pip install playwright && playwright install chromium"}

    install_result = _ensure_chromium_installed()
    if not install_result.get("ok"):
        return {"success": False,
                "error": f"Could not auto-install headless browser: {install_result.get('error')}"}

    from concurrent.futures import ThreadPoolExecutor
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            raw = ex.submit(_headless_worker, url, color_scheme).result(timeout=HEADLESS_HARD_TIMEOUT_S)
    except Exception as e:  # noqa: BLE001
        return {"success": False,
                "error": f"Headless browser scrape failed: {type(e).__name__}: {e}"}

    extracted = _extract_from_html(raw["html"], url)
    return {
        "success": True,
        "status_code": raw["status_code"],
        "final_url": raw["final_url"],
        "redirected": raw["final_url"] != url,
        "rendered_with_js": True,
        "screenshot": raw["screenshot"],
        **extracted,
    }


def scrape_site_content(url: str, capture_screenshot: bool = True, color_scheme: str = "dark") -> dict:
    """Pipeline:
      1. Fast static scrape (requests + BeautifulSoup).
      2. Headless Chromium whenever we need a screenshot, the static scrape
         was thin (JS-rendered page), or the static scrape failed outright
         (e.g. broken SSL cert -> `requests` refuses, browser does not).
    The rendered (post-JavaScript) DOM is preferred for analysis because
    phishing kits often inject login forms with JS."""
    static_result = _scrape_static(url)
    static_ok = static_result.get("success")
    static_thin = _is_thin_content(static_result)

    if static_ok and not static_thin and not capture_screenshot:
        return static_result

    headless = _scrape_headless(url, color_scheme)

    if not headless.get("success"):
        static_result["headless_fallback_error"] = headless.get("error")
        static_result["screenshot_error"] = headless.get("error")
        return static_result

    # Headless worked. Use its content unless it is clearly poorer than a
    # healthy static scrape (then keep static content + attach screenshot).
    if static_ok and not static_thin and len(headless.get("text_sample", "")) < len(static_result.get("text_sample", "")):
        static_result["screenshot"] = headless.get("screenshot")
        return static_result

    headless["static_was_thin"] = bool(static_ok and static_thin)
    headless["static_failed"] = not static_ok
    headless["static_error"] = static_result.get("error")
    return headless


# ============================================================================
# HEURISTIC SCORING ENGINE
# ============================================================================

def compute_heuristic_score(features: dict, ssl_info: dict, content: dict, domain_age: dict | None = None) -> dict:
    score = 0
    broken_rules = []

    if not features["is_https"]:
        score += 10
        broken_rules.append("Missing HTTPS (Insecure HTTP protocol used)")
    if features["has_at_symbol"]:
        score += 15
        broken_rules.append("URL contains suspicious '@' symbol")
    if features["has_ip_address"]:
        score += 20
        broken_rules.append("Domain uses raw IP address instead of domain name")
    if features["dot_count"] > 3:
        score += 10
        broken_rules.append(f"Excessive dots in domain ({features['dot_count']} dots)")
    if features["hyphen_count"] > 2:
        score += 10
        broken_rules.append(f"Excessive hyphens in domain ({features['hyphen_count']} hyphens)")
    if features["url_length"] > 75:
        score += 10
        broken_rules.append(f"Abnormally long URL length ({features['url_length']} characters)")
    if features["subdomain_count"] > 3:
        score += 10
        broken_rules.append("Too many subdomains detected")
    if features["suspicious_keyword_hit"]:
        score += 10
        broken_rules.append(f"Contains suspicious keywords: {', '.join(features['suspicious_keyword_hit'])}")
    if features["has_port"]:
        score += 5
        broken_rules.append("URL contains a non-standard network port")
    if features.get("is_free_hosting_platform"):
        score += 10
        broken_rules.append("Hosted on a free/shared hosting platform")
    if features.get("subdomain_looks_random"):
        score += 15
        broken_rules.append("High entropy/random-looking characters in subdomain")
    if not ssl_info.get("valid"):
        score += 15
        broken_rules.append("Invalid or unverified SSL certificate")
    elif ssl_info.get("expired"):
        score += 10
        broken_rules.append("SSL certificate has expired")

    if domain_age and domain_age.get("available") and not domain_age.get("shared_platform"):
        days = domain_age["age_days"]
        if days < 30:
            score += 25
            broken_rules.append(f"Domain registered very recently ({days} days old)")
        elif days < 90:
            score += 15
            broken_rules.append(f"Domain is less than 3 months old ({days} days)")
        elif days < 365:
            score += 5
            broken_rules.append(f"Domain is less than 1 year old ({domain_age['age_human']})")

    if content.get("success"):
        if content["password_field_count"] > 0 and not features["is_https"]:
            score += 20
            broken_rules.append("Password input field found on an unencrypted HTTP connection")
        if content["form_count"] > 0 and content["password_field_count"] > 0:
            score += 25
            broken_rules.append("Contains sensitive login/credential collection forms")
    else:
        score += 5
        broken_rules.append("Could not fully scan live web page content")

    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {"score": score, "risk_level": risk_level, "broken_rules": broken_rules}


# ============================================================================
# LAYER 4 — AI CONTEXTUAL ANALYSIS ENGINE
# ============================================================================

SYSTEM_INSTRUCTION = """You are a senior cybersecurity threat analyst in the year 2026, \
specializing in phishing detection, brand impersonation, and social engineering analysis. \
IMPORTANT: Regardless of the source website language or foreign text, you MUST analyze the content \
and provide your summary, red flags, and recommendations IN ENGLISH ONLY. \
Respond with STRICT JSON ONLY, no markdown fences, matching exactly this schema:
{
  "risk_level": "High" | "Medium" | "Low",
  "confidence": <integer 0-100>,
  "summary": "<2-3 sentence plain-English verdict>",
  "red_flags": ["<short flag>", "..."],
  "impersonated_brand": "<brand name if suspected, else 'None detected'>",
  "recommendation": "<one actionable sentence for the end user>"
}"""


def build_ai_prompt(features: dict, ssl_info: dict, content: dict, heuristic: dict, domain_age: dict | None = None) -> str:
    text_sample = content.get("text_sample", "")[:2000] if content.get("success") else "N/A"
    payload = {
        "url": features["full_url"],
        "domain": features["domain"],
        "heuristic_features": features,
        "ssl_certificate": ssl_info,
        "domain_age": domain_age or {"available": False},
        "scraped_page": {
            "success": content.get("success"),
            "title": content.get("title"),
            "text_sample": text_sample,
            "rendered_with_js": content.get("rendered_with_js", False),
        },
        "preliminary_heuristic_score": heuristic["score"],
    }
    return "Analyze the following target for phishing risk. Data:\n\n" + json.dumps(payload, indent=2, default=str)


def _is_overloaded_error(msg: str) -> bool:
    m = msg.lower()
    return any(k in m for k in ("503", "unavailable", "overloaded", "high demand",
                                "429", "resource_exhausted", "500", "504",
                                "deadline", "timed out", "timeout"))


def _is_model_missing_error(msg: str) -> bool:
    m = msg.lower()
    return "404" in m or "not found" in m or "is not supported" in m


def analyze_with_ai(api_key: str, prompt: str, max_retries: int = 4):
    """Calls Gemini with exponential backoff on overload (503/429) and an
    automatic fallback to other models if the primary stays busy."""
    import random

    if not GENAI_SDK_AVAILABLE or not api_key:
        return None, "AI engine dependency or API key not available."

    client = genai.Client(api_key=api_key)
    config = genai_types.GenerateContentConfig(
        system_instruction=SYSTEM_INSTRUCTION,
        response_mime_type="application/json",
        max_output_tokens=4096,
    )

    primary = os.environ.get("SHEALDX_MODEL", "").strip() or AI_MODEL
    models = [primary] + [m for m in AI_MODEL_FALLBACKS if m != primary]

    last_error = "AI analysis failed."
    for model in models:
        for attempt in range(max_retries):
            try:
                response = client.models.generate_content(
                    model=model, contents=prompt, config=config
                )
                raw_text = (getattr(response, "text", None) or "").strip()
                cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_text, flags=re.MULTILINE).strip()
                data = json.loads(cleaned)
                data["model_used"] = model
                return data, None
            except Exception as e:  # noqa: BLE001
                last_error = f"{model}: {e}"
                msg = str(e)
                if _is_model_missing_error(msg):
                    break  # this model name isn't available -> next model
                if attempt == max_retries - 1:
                    break  # give up on this model -> next model
                if _is_overloaded_error(msg):
                    # 2s, 4s, 8s ... + jitter
                    time.sleep(2 ** (attempt + 1) + random.uniform(0, 1))
                else:
                    time.sleep(1.5)  # e.g. malformed JSON -> quick retry
    return None, last_error


def combine_verdict(heuristic: dict, ai_result: dict | None) -> dict:
    if ai_result is None:
        return {
            "final_risk_level": heuristic["risk_level"],
            "final_confidence": heuristic["score"],
            "basis": "Deterministic Security Audit — URL structure, SSL/TLS validation, and live content inspection.",
        }

    ai_confidence = ai_result.get("confidence", 95)
    return {
        "final_risk_level": ai_result.get("risk_level", heuristic["risk_level"]),
        "final_confidence": ai_confidence,
        "basis": "Multi-Layered Threat Assessment — powered by contextual AI intelligence and security heuristics.",
    }


# ============================================================================
# STREAMLIT UI
# ============================================================================

def risk_badge(risk_level: str):
    if risk_level == "High":
        st.error("🔴 **HIGH RISK** — This site shows strong indicators of phishing.")
    elif risk_level == "Medium":
        st.warning("🟠 **MEDIUM RISK** — Proceed with caution; some suspicious indicators found.")
    else:
        st.success("🟢 **LOW RISK** — No strong phishing indicators detected.")


def get_api_key() -> str:
    api_key = os.environ.get("SHEALDX_API_KEY", "").strip()
    if api_key:
        return api_key
    try:
        return str(st.secrets.get("SHEALDX_API_KEY", "")).strip()
    except Exception:
        return ""


def main():
    st.set_page_config(page_title="ShealdX", page_icon="🛡️", layout="wide")

    api_key = get_api_key()

    header_html = load_html("header.html")
    if header_html:
        st.markdown(header_html, unsafe_allow_html=True)
    else:
        st.title(APP_TITLE)
        st.caption("Welcome to ShealdX — your trusted shield against phishing threats.")

    url_input = st.text_input("🔗 Enter a target URL to analyze", placeholder="e.g. https://example.com/login")

    opt1, opt2, opt3 = st.columns([2, 1, 1])
    capture_shot = opt1.checkbox("📸 Capture website screenshot (uses headless browser)", value=True)
    theme_choice = opt2.selectbox("🎨 Screenshot theme", ["Dark", "Light"], index=0,
                                  help="Many sites render differently in dark/light mode. Pick the one that matches your own browser.")
    opt3.markdown("<div style='height:1.9rem'></div>", unsafe_allow_html=True)
    analyze_clicked = opt3.button("🔍 Analyze URL", type="primary", width="stretch")

    if not analyze_clicked:
        saved = st.session_state.get("scan")
        if saved:
            render_results(**saved)  # keeps results visible after any widget click
        else:
            st.info("Paste a URL above and click **Analyze URL** to begin.")
        return

    if not url_input.strip():
        st.error("Please enter a URL before analyzing.")
        return

    url = normalize_url(url_input)
    parsed_check = urlparse(url)
    if not parsed_check.netloc:
        st.error("The URL entered is not valid.")
        return

    with st.spinner("Extracting URL & domain features..."):
        features = extract_url_features(url)

    with st.spinner("Verifying SSL/TLS certificate..."):
        ssl_info = check_ssl_certificate(features["domain"])

    with st.spinner("Looking up domain registration age (RDAP/WHOIS)..."):
        domain_age = get_domain_age(features["domain"], features["is_free_hosting_platform"])

    with st.spinner("Scraping live page content & capturing screenshot..."):
        content = scrape_site_content(url, capture_screenshot=capture_shot,
                                      color_scheme=theme_choice.lower())

    with st.spinner("Running heuristic risk scoring..."):
        heuristic = compute_heuristic_score(features, ssl_info, content, domain_age)

    with st.spinner("Consulting ShealdX AI engine for contextual analysis..."):
        prompt = build_ai_prompt(features, ssl_info, content, heuristic, domain_age)
        ai_result, ai_error = analyze_with_ai(api_key, prompt)

    verdict = combine_verdict(heuristic, ai_result)
    geo = get_ip_and_location(features["domain"])

    scan = dict(
        url=url, features=features, ssl_info=ssl_info, domain_age=domain_age,
        content=content, heuristic=heuristic, ai_result=ai_result, ai_error=ai_error,
        verdict=verdict, geo=geo, capture_shot=capture_shot, theme_used=theme_choice,
    )
    st.session_state["scan"] = scan
    render_results(**scan)


@st.dialog("📸 Website Screenshot", width="large")
def show_screenshot_dialog(img_bytes: bytes, caption: str):
    st.image(img_bytes, width="stretch")
    st.caption(caption)


def render_results(url, features, ssl_info, domain_age, content, heuristic,
                   ai_result, ai_error, verdict, geo, capture_shot, theme_used):
    # ------------------------------------------------------------------ verdict
    st.divider()
    st.subheader("📊 Final Verdict")
    risk_badge(verdict["final_risk_level"])

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Final Risk Level", verdict["final_risk_level"])
    m2.metric("Confidence Score", f"{verdict['final_confidence']}%")
    m3.metric("Heuristic Score", f"{heuristic['score']}%")
    m4.metric("SSL Valid", "Yes" if ssl_info.get("valid") else "No")
    m5.metric("Domain Age", domain_age["age_short"] if domain_age.get("available") else "Unknown")
    st.caption(f"🧾 **Assessment Basis:** {verdict['basis']}")

    tab_over, tab_shot, tab_tech, tab_ai = st.tabs(
        ["📋 Overview", "📸 Website Preview", "🔬 Technical Details", "🤖 AI Threat Intelligence"]
    )

    # ----------------------------------------------------------------- overview
    with tab_over:
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(f"**Source URL:** `{url}`")
            st.markdown(f"**Brand:** {ai_result.get('impersonated_brand', 'None detected') if ai_result else 'N/A'}")
            st.markdown(f"**IP Address:** `{geo['ip']}`")
            st.markdown(f"**Detection Date:** {datetime.now().strftime('%B %d %Y, %H:%M:%S')}")
        with c2:
            st.markdown(f"**TLD:** {features['domain'].split('.')[-1] if '.' in features['domain'] else features['domain']}")
            st.markdown(f"**Location:** {geo['location']}")
            st.markdown(f"**Hosting Provider:** {geo['org']}")
            st.markdown(f"**Certificate:** {ssl_info.get('issuer', 'N/A')}: {ssl_info.get('subject', features['domain'])}")

        st.markdown("---")
        st.markdown("##### 📅 Domain Registration")
        if domain_age.get("available"):
            d1, d2 = st.columns(2)
            with d1:
                st.markdown(f"**Registered On:** {domain_age['created']}")
                st.markdown(f"**Domain Age:** {domain_age['age_human']} ({domain_age['age_days']} days)")
                st.markdown(f"**Checked Domain:** `{domain_age['registrable_domain']}`")
            with d2:
                st.markdown(f"**Expires On:** {domain_age.get('expires') or 'N/A'}")
                st.markdown(f"**Registrar:** {domain_age.get('registrar') or 'N/A'}")
                st.markdown(f"**Data Source:** {domain_age['source']}")
            if domain_age.get("shared_platform"):
                st.info("ℹ️ This site is hosted on a shared platform, so this age belongs to the **hosting platform**, not this specific site.")
            elif domain_age["age_days"] < 30:
                st.error("🚨 This domain was registered less than 30 days ago — a very common phishing pattern.")
            elif domain_age["age_days"] < 90:
                st.warning("⚠️ This domain is less than 3 months old.")
        else:
            st.warning(f"Domain age unavailable: {domain_age.get('error', 'unknown reason')}")

    # --------------------------------------------------------------- screenshot
    with tab_shot:
        if content.get("screenshot"):
            shot_caption = f"Rendered front page of `{content.get('final_url', url)}` — {theme_used} theme, 1920×1080 viewport."
            st.image(content["screenshot"], width="stretch")
            if st.button("🔎 Click to enlarge screenshot", key="enlarge_shot"):
                show_screenshot_dialog(content["screenshot"], shot_caption)
            st.caption(shot_caption)
        elif not capture_shot:
            st.info("Screenshot capture was turned off.")
        else:
            st.warning(f"Screenshot could not be captured: {content.get('screenshot_error') or content.get('headless_fallback_error') or 'page did not render'}")

    # ---------------------------------------------------------------- technical
    with tab_tech:
        left, right = st.columns(2)

        with left:
            st.markdown("##### 🧬 URL & Domain Heuristics")
            st.write(f"**Domain:** `{features['domain']}`")
            st.write(f"**HTTPS:** {'✅ Yes' if features['is_https'] else '❌ No'}")
            st.write(f"**URL Length:** {features['url_length']} characters")

            if heuristic["score"] > 0 and heuristic["broken_rules"]:
                st.markdown("**⚠️ Broken heuristic rules:**")
                for rule in heuristic["broken_rules"]:
                    st.markdown(f"- ❌ {rule}")

            st.markdown("---")
            st.markdown("##### 🔒 SSL Certificate")
            if ssl_info.get("valid"):
                st.success("Valid SSL handshake established.")
                st.write(f"**Issued to:** {ssl_info.get('subject')}")
                st.write(f"**Issuer:** {ssl_info.get('issuer')}")
            else:
                st.error(f"SSL verification failed: {ssl_info.get('error')}")

        with right:
            st.markdown("##### 🌐 Live Content Scan")
            if content.get("success"):
                st.success("Page fetched successfully.")
                if content.get("rendered_with_js") and content.get("static_was_thin"):
                    st.caption("🧭 Page builds its content with JavaScript — read via headless browser.")
                elif content.get("rendered_with_js") and content.get("static_failed"):
                    st.caption(f"🧭 Direct request failed ({content.get('static_error')}), so the page was opened in a headless browser instead.")
                if content.get("looks_blocked"):
                    st.warning("🛑 The site is showing a CAPTCHA / bot-check, so real page content may be hidden from the scanner.")
                if content.get("headless_fallback_error") and not content.get("rendered_with_js"):
                    st.warning(f"🧭 Headless browser fallback was attempted but failed: `{content.get('headless_fallback_error')}`")

                st.markdown(f"**Final Destination:** `{content.get('final_url', features['full_url'])}`")
                st.markdown(f"**Page Title:** {content.get('title') or 'N/A'}")
                st.markdown(f"**Forms Detected:** {content['form_count']} &nbsp;|&nbsp; **Password Fields:** {content['password_field_count']}")
                st.markdown("**Page Content / Purpose Preview:**")
                preview = content.get("clean_preview") or "No readable text content was found on this page."
                st.info(preview[:600] + ("..." if len(preview) > 600 else ""))
            else:
                st.warning(f"Could not scrape live content: {content.get('error')}")

    # ----------------------------------------------------------------------- AI
    with tab_ai:
        if ai_result:
            risk_badge(ai_result["risk_level"])
            st.write(f"**Summary:** {ai_result.get('summary', 'N/A')}")
            st.write(f"**Suspected impersonated brand:** {ai_result.get('impersonated_brand', 'None detected')}")
            if ai_result.get("red_flags"):
                st.markdown("**🚩 Red flags:**")
                for flag in ai_result["red_flags"]:
                    st.markdown(f"- {flag}")
            st.info(f"💡 **Recommendation:** {ai_result.get('recommendation', 'N/A')}")
            with st.expander("📋 View Structured Response Data (JSON)"):
                st.code(json.dumps(ai_result, indent=4), language="json")
        else:
            st.warning(
                "🤖 The AI engine is temporarily busy (Google's servers are under high demand), "
                "so this verdict is based on the **deterministic security audit** only "
                "(URL heuristics, SSL, domain age and live content). Click **Analyze URL** again in a minute "
                "to get the full AI analysis."
            )
            with st.expander("Technical error details"):
                st.code(str(ai_error))

    st.divider()
    st.caption("Analysis completed successfully.")


if __name__ == "__main__":
    main()
