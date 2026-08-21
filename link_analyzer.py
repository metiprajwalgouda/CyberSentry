"""Live, defensive URL analysis: redirects, page links, and nested hops.

This module fetches pages only to inspect headers and HTML structure.
It does not execute JavaScript, submit forms, or open the URL in a browser.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from html import unescape
from urllib.parse import urljoin, urlparse, unquote

import requests
import tldextract
from bs4 import BeautifulSoup

from feature_extraction import FeatureExtractor

MAX_REDIRECTS = 8
REQUEST_TIMEOUT = 10
MAX_BODY_BYTES = 800_000
MAX_PAGE_LINKS = 40
MAX_NESTED_REDIRECT_CHECKS = 12

BROWSER_LIKE_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; CyberSentry/2.0; "
        "+https://localhost defensive-url-analyzer)"
    ),
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

REDIRECT_HINT_PARAMS = {
    "redirect", "redir", "url", "next", "dest", "destination",
    "return", "returnurl", "return_url", "goto", "continue",
    "target", "link", "out", "r", "u", "forward",
}

JS_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
META_REFRESH_RE = re.compile(r"url\s*=\s*['\"]?([^'\";\s]+)", re.IGNORECASE)


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return url
    if url.startswith(("javascript:", "data:", "file:", "vbscript:")):
        raise ValueError("Unsupported URL scheme")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def registrable_domain(url: str) -> str:
    extracted = tldextract.extract(url)
    if not extracted.suffix:
        return (extracted.domain or "").lower()
    return f"{extracted.domain}.{extracted.suffix}".lower()


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def _session() -> requests.Session:
    session = requests.Session()
    session.headers.update(BROWSER_LIKE_HEADERS)
    session.max_redirects = 0
    return session


def trace_redirects(url: str, session: requests.Session | None = None) -> dict:
    """Follow Location / refresh hops without executing page scripts."""
    session = session or _session()
    chain = []
    current = url
    seen = set()
    error = None
    final_url = url
    final_status = None
    content_type = ""
    body = b""
    fetched_html = False

    for hop in range(MAX_REDIRECTS + 1):
        if current in seen:
            error = "Redirect loop detected"
            chain.append({
                "hop": hop,
                "url": current,
                "status": None,
                "type": "loop",
                "location": None,
            })
            break
        seen.add(current)

        hostname = host_of(current)
        if hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(".local"):
            error = "Blocked local/internal host"
            break

        try:
            response = session.get(
                current,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException as exc:
            error = str(exc)
            chain.append({
                "hop": hop,
                "url": current,
                "status": None,
                "type": "error",
                "location": None,
            })
            break

        location = response.headers.get("Location") or response.headers.get("location")
        refresh = response.headers.get("Refresh") or response.headers.get("refresh")
        hop_type = "final"
        next_url = None

        if location:
            hop_type = "http_redirect"
            next_url = urljoin(current, location)
        elif refresh and "url=" in refresh.lower():
            match = META_REFRESH_RE.search(refresh)
            if match:
                hop_type = "header_refresh"
                next_url = urljoin(current, match.group(1))

        chain.append({
            "hop": hop,
            "url": current,
            "status": response.status_code,
            "type": hop_type if next_url else "response",
            "location": next_url,
        })

        final_url = current
        final_status = response.status_code
        content_type = (response.headers.get("Content-Type") or "").lower()

        if next_url:
            current = next_url
            response.close()
            continue

        if "html" in content_type or not content_type:
            chunks = []
            size = 0
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                chunks.append(chunk)
                size += len(chunk)
                if size >= MAX_BODY_BYTES:
                    break
            body = b"".join(chunks)
            fetched_html = True
        response.close()
        break
    else:
        error = error or "Too many redirects"

    start_domain = registrable_domain(url)
    final_domain = registrable_domain(final_url)
    unique_domains = list(OrderedDict.fromkeys(
        registrable_domain(step["url"]) for step in chain if step.get("url")
    ))

    return {
        "start_url": url,
        "final_url": final_url,
        "final_status": final_status,
        "hops": len(chain),
        "chain": chain,
        "domain_changed": bool(start_domain and final_domain and start_domain != final_domain),
        "start_domain": start_domain,
        "final_domain": final_domain,
        "domains_in_chain": unique_domains,
        "error": error,
        "content_type": content_type,
        "html": body.decode("utf-8", errors="replace") if fetched_html else "",
        "fetched_html": fetched_html,
    }


def _extract_meta_refresh(soup: BeautifulSoup, base_url: str) -> list[str]:
    urls = []
    for tag in soup.find_all("meta", attrs={"http-equiv": True}):
        if str(tag.get("http-equiv", "")).lower() != "refresh":
            continue
        content = tag.get("content") or ""
        match = META_REFRESH_RE.search(content)
        if match:
            urls.append(urljoin(base_url, unescape(match.group(1))))
    return urls


def extract_page_links(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html or "", "html.parser")
    page_host = host_of(base_url)
    page_domain = registrable_domain(base_url)

    found: OrderedDict[str, dict] = OrderedDict()

    def add(raw: str, source: str, text: str = "") -> None:
        if not raw:
            return
        raw = unescape(raw.strip())
        if raw.startswith("#") or raw.lower().startswith(("mailto:", "tel:", "javascript:", "data:")):
            return
        absolute = urljoin(base_url, raw)
        parsed = urlparse(absolute)
        if parsed.scheme not in {"http", "https"}:
            return
        if absolute in found:
            if source not in found[absolute]["sources"]:
                found[absolute]["sources"].append(source)
            if text and not found[absolute]["text"]:
                found[absolute]["text"] = text
            return
        link_domain = registrable_domain(absolute)
        found[absolute] = {
            "url": absolute,
            "text": text,
            "sources": [source],
            "same_host": host_of(absolute) == page_host,
            "same_site": link_domain == page_domain,
            "is_external": link_domain != page_domain,
        }

    for a in soup.find_all("a", href=True):
        label = " ".join(a.get_text(" ", strip=True).split())[:120]
        add(a.get("href"), "anchor", label)

    for iframe in soup.find_all("iframe", src=True):
        add(iframe.get("src"), "iframe")

    for form in soup.find_all("form", action=True):
        add(form.get("action"), "form")

    for script in soup.find_all("script", src=True):
        add(script.get("src"), "script_src")

    for meta_url in _extract_meta_refresh(soup, base_url):
        add(meta_url, "meta_refresh")

    for match in JS_REDIRECT_RE.finditer(html or ""):
        add(match.group(1), "javascript_location")

    # Query-string open-redirect style destinations encoded in this page's own URL
    parsed_base = urlparse(base_url)
    for key, values in _query_pairs(parsed_base.query):
        if key.lower() in REDIRECT_HINT_PARAMS:
            candidate = unquote(values)
            if candidate.startswith(("http://", "https://", "//")):
                add(candidate if not candidate.startswith("//") else "https:" + candidate, "query_redirect")

    links = list(found.values())[:MAX_PAGE_LINKS]
    external = [item for item in links if item["is_external"]]
    redirect_sources = [
        item for item in links
        if any(src in {"meta_refresh", "javascript_location", "query_redirect"} for src in item["sources"])
    ]

    return {
        "title": (soup.title.string.strip() if soup.title and soup.title.string else ""),
        "links": links,
        "link_count": len(links),
        "external_count": len(external),
        "redirect_like_count": len(redirect_sources),
        "has_login_form": any(
            str(tag.get("type", "")).lower() == "password" for tag in soup.find_all("input")
        ),
    }


def _query_pairs(query: str):
    from urllib.parse import parse_qsl
    return parse_qsl(query, keep_blank_values=True)


def _heuristic_flags(url: str, features: dict) -> list[str]:
    flags = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    extracted = tldextract.extract(url)
    full_domain = f"{extracted.domain}.{extracted.suffix}".lower() if extracted.suffix else (extracted.domain or "").lower()

    if features.get("has_https", 1) == 0:
        flags.append("Uses HTTP instead of HTTPS")
    if features.get("has_ip", 0) == 1:
        flags.append("Host is a raw IP address")
    if features.get("is_shortened", 0) == 1:
        flags.append("URL shortener — destination is hidden until followed")
    if features.get("at_count", 0) > 0:
        flags.append("Contains @ (classic credential / redirect trick)")
    if features.get("suspicious_tld", 0) == 1:
        flags.append("Uncommon or abuse-prone domain extension")
    if features.get("brand_misspelling", 0) == 1:
        flags.append("Possible brand lookalike / misspelling")
    if features.get("phishing_keyword_count", 0) >= 2:
        flags.append("Phishing-style words in the URL (login, verify, account)")
    if "xn--" in host:
        flags.append("Internationalized (punycode) host — possible lookalike domain")
    if parsed.username:
        flags.append("Embedded user info in the URL")
    if extracted.subdomain and any(
        brand in extracted.subdomain.lower()
        for brand in FeatureExtractor.BRAND_NAMES
    ) and full_domain not in FeatureExtractor.LEGITIMATE_DOMAINS:
        flags.append("Brand name appears in a subdomain of a different site")
    return flags


def score_url(url: str, ml_phishing_pct: float | None, extra: dict) -> dict:
    extractor = FeatureExtractor()
    features = extractor.extract_features(url)
    flags = _heuristic_flags(url, features)

    score = 0.0
    if ml_phishing_pct is not None:
        score += ml_phishing_pct * 0.35

    if features.get("has_ip"):
        score += 28
    if features.get("is_shortened"):
        score += 22
    if features.get("at_count", 0) > 0:
        score += 30
    if features.get("brand_misspelling"):
        score += 26
    if features.get("suspicious_tld"):
        score += 16
    if features.get("has_https") == 0:
        score += 8
    if features.get("phishing_keyword_count", 0) > 0:
        score += min(18, features["phishing_keyword_count"] * 6)
    if extra.get("domain_changed"):
        score += 24
        flags.append("Redirect changes the website domain")
    if extra.get("hops", 1) > 3:
        score += 10
        flags.append("Long redirect chain")
    if extra.get("nested_suspicious", 0):
        score += min(25, extra["nested_suspicious"] * 8)
        flags.append("Page contains outbound or redirecting links")
    if extra.get("has_login_form") and extra.get("domain_changed"):
        score += 15
        flags.append("Login form after a domain-changing redirect")
    if extra.get("redirect_like_count", 0) > 0:
        score += 12

    score = max(0, min(100, round(score, 1)))

    if score >= 55:
        verdict = "do_not_open"
        action = "DO NOT OPEN this link. Do not enter passwords, OTPs, or card details."
        risk_level = "High"
        risk_color = "red"
        is_safe = False
        label = "Phishing / unsafe"
    elif score >= 32:
        verdict = "caution"
        action = "Do not open unless you fully trust the sender. Do not enter personal information."
        risk_level = "Medium"
        risk_color = "orange"
        is_safe = False
        label = "Suspicious"
    else:
        verdict = "no_strong_signals"
        action = "No strong phishing signals found, but only open if you expected this site. This tool never opens the page for you."
        risk_level = "Low"
        risk_color = "green"
        is_safe = True
        label = "No strong phishing signals"

    return {
        "features": features,
        "flags": flags,
        "risk_score": score,
        "verdict": verdict,
        "action": action,
        "risk_level": risk_level,
        "risk_color": risk_color,
        "is_safe": is_safe,
        "prediction": label,
    }


class LinkAnalyzer:
    def __init__(self, predict_fn=None):
        """predict_fn(url) -> (phishing_probability_0_100 or None)."""
        self.predict_fn = predict_fn

    def _ml_pct(self, url: str) -> float | None:
        if not self.predict_fn:
            return None
        try:
            return float(self.predict_fn(url))
        except Exception:
            return None

    def analyze_nested(self, links: list[dict], session: requests.Session) -> list[dict]:
        results = []
        checked = 0
        for item in links:
            entry = dict(item)
            entry["redirects"] = []
            entry["final_url"] = item["url"]
            entry["domain_changed"] = False
            entry["ml_phishing_pct"] = None
            entry["risk"] = "unknown"

            should_trace = (
                item["is_external"]
                or any(src in {"meta_refresh", "javascript_location", "query_redirect", "iframe"} for src in item["sources"])
            )
            if should_trace and checked < MAX_NESTED_REDIRECT_CHECKS:
                trace = trace_redirects(item["url"], session)
                checked += 1
                entry["redirects"] = [
                    {
                        "hop": step["hop"],
                        "url": step["url"],
                        "status": step["status"],
                        "type": step["type"],
                    }
                    for step in trace["chain"]
                ]
                entry["final_url"] = trace["final_url"]
                entry["domain_changed"] = trace["domain_changed"]
                if trace["error"]:
                    entry["fetch_error"] = trace["error"]

            ml = self._ml_pct(entry["final_url"])
            extra = {
                "domain_changed": entry["domain_changed"],
                "hops": len(entry["redirects"]) or 1,
                "nested_suspicious": 0,
                "has_login_form": False,
                "redirect_like_count": 1 if any(
                    src in {"meta_refresh", "javascript_location", "query_redirect"}
                    for src in item["sources"]
                ) else 0,
            }
            scored = score_url(entry["final_url"], ml, extra)
            entry["ml_phishing_pct"] = ml
            entry["risk_score"] = scored["risk_score"]
            entry["prediction"] = scored["prediction"]
            entry["verdict"] = scored["verdict"]
            entry["flags"] = scored["flags"][:4]
            entry["do_not_open"] = scored["verdict"] in {"do_not_open", "caution"} or entry["domain_changed"]
            results.append(entry)
        return results

    def analyze(self, raw_url: str) -> dict:
        url = normalize_url(raw_url)
        session = _session()
        trace = trace_redirects(url, session)
        page = {
            "title": "",
            "links": [],
            "link_count": 0,
            "external_count": 0,
            "redirect_like_count": 0,
            "has_login_form": False,
        }
        if trace.get("html"):
            page = extract_page_links(trace["html"], trace["final_url"] or url)

        nested = self.analyze_nested(page["links"], session)
        nested_suspicious = sum(1 for item in nested if item.get("do_not_open"))

        ml_start = self._ml_pct(url)
        ml_final = self._ml_pct(trace["final_url"]) if trace.get("final_url") else ml_start
        extra = {
            "domain_changed": trace["domain_changed"],
            "hops": trace["hops"],
            "nested_suspicious": nested_suspicious,
            "has_login_form": page["has_login_form"],
            "redirect_like_count": page["redirect_like_count"],
        }
        scored = score_url(trace["final_url"] or url, ml_final if ml_final is not None else ml_start, extra)

        do_not_open = scored["verdict"] != "no_strong_signals" or trace["domain_changed"] or nested_suspicious >= 3
        if do_not_open and scored["verdict"] == "no_strong_signals":
            scored["verdict"] = "caution"
            scored["is_safe"] = False
            scored["risk_level"] = "Medium"
            scored["risk_color"] = "orange"
            scored["prediction"] = "Suspicious"
            scored["action"] = (
                "Do not open this link. Redirects or embedded links look unsafe. "
                "Do not enter personal information."
            )

        return {
            "version": "2.0",
            "url": url,
            "final_url": trace["final_url"],
            "page_title": page["title"],
            "prediction": scored["prediction"],
            "verdict": scored["verdict"],
            "action": scored["action"],
            "do_not_open": scored["verdict"] in {"do_not_open", "caution"},
            "is_safe": scored["is_safe"] and not do_not_open,
            "confidence": scored["risk_score"],
            "risk_score": scored["risk_score"],
            "risk_level": scored["risk_level"],
            "risk_color": scored["risk_color"],
            "ml_phishing_pct": ml_final,
            "probability": {
                "legitimate": round(100 - (ml_final or (100 - scored["risk_score"])), 2),
                "phishing": round(ml_final if ml_final is not None else scored["risk_score"], 2),
            },
            "features": scored["features"],
            "warning_signs": scored["flags"],
            "redirects": {
                "hops": trace["hops"],
                "domain_changed": trace["domain_changed"],
                "start_domain": trace["start_domain"],
                "final_domain": trace["final_domain"],
                "domains_in_chain": trace["domains_in_chain"],
                "error": trace["error"],
                "chain": trace["chain"],
            },
            "page_links": {
                "count": page["link_count"],
                "external_count": page["external_count"],
                "redirect_like_count": page["redirect_like_count"],
                "has_login_form": page["has_login_form"],
                "items": nested,
            },
        }
