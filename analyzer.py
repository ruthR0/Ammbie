"""Deterministic phishing heuristic engine for AEGIS // Sentinel.

Ported from the browser frontend so the API returns the same 4-pillar,
8-point result that the UI computes locally.
"""
from __future__ import annotations

import math
import re
from urllib.parse import parse_qs, urlsplit

TARGETED_BRANDS = [
    {"name": "PayPal", "domain": "paypal.com", "tokens": ["paypal"]},
    {"name": "Google", "domain": "google.com", "tokens": ["google", "gmail", "youtube"]},
    {"name": "Microsoft", "domain": "microsoft.com", "tokens": ["microsoft", "office365", "outlook", "onedrive"]},
    {"name": "Apple", "domain": "apple.com", "tokens": ["apple", "icloud"]},
    {"name": "Amazon", "domain": "amazon.com", "tokens": ["amazon", "aws"]},
    {"name": "Netflix", "domain": "netflix.com", "tokens": ["netflix"]},
    {"name": "GitHub", "domain": "github.com", "tokens": ["github"]},
    {"name": "Instagram", "domain": "instagram.com", "tokens": ["instagram"]},
    {"name": "Facebook", "domain": "facebook.com", "tokens": ["facebook", "meta"]},
    {"name": "Chase", "domain": "chase.com", "tokens": ["chase"]},
    {"name": "Binance", "domain": "binance.com", "tokens": ["binance", "coinbase", "metamask"]},
    {"name": "SBI", "domain": "onlinesbi.sbi", "tokens": ["onlinesbi", "sbionline", "sbi"]},
    {"name": "HDFC", "domain": "hdfcbank.com", "tokens": ["hdfcbank", "hdfc"]},
    {"name": "IndiaPost", "domain": "indiapost.gov.in", "tokens": ["indiapost"]},
    {"name": "Paytm", "domain": "paytm.com", "tokens": ["paytm"]},
    {"name": "DHL", "domain": "dhl.com", "tokens": ["dhl"]},
]

TRUSTED_EXACT_DOMAINS = {
    "paypal.com", "google.com", "gmail.com", "youtube.com",
    "microsoft.com", "live.com", "outlook.com", "apple.com",
    "icloud.com", "amazon.com", "amazon.in", "netflix.com",
    "github.com", "instagram.com", "facebook.com", "chase.com",
    "binance.com", "coinbase.com", "onlinesbi.sbi", "hdfcbank.com",
    "indiapost.gov.in", "paytm.com", "dhl.com", "wikipedia.org",
    "mozilla.org", "cloudflare.com",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
    "click", "work", "loan", "win", "bid", "buzz", "rest", "cam",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy",
}

PHISHING_KEYWORDS = [
    "verify", "verification", "urgent", "suspend", "suspended", "locked",
    "unlock", "security-alert", "signin", "login", "auth", "oauth",
    "kyc", "wallet", "claim", "prize", "bonus", "giveaway", "refund",
    "confirm", "update-billing", "redelivery", "recover", "reset", "netbanking",
]

MESSAGE_PANIC_PHRASES = [
    "disconnected tonight", "will be cut", "temporarily blocked", "permanent freeze",
    "within 2 hours", "immediately", "urgent", "last warning", "legal action",
    "pending pan kyc", "update kyc", "incomplete address", "redelivery fee",
    "account suspended", "unusual activity", "claim your prize", "expire today",
    "penalty", "power cut", "electricity power",
]

REDIRECT_PARAM_KEYS = ["redirect", "next", "url", "target", "dest", "goto", "continue", "return_to"]

MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "co.in", "org.in", "net.in",
    "gov.in", "com.au", "co.jp", "com.br", "co.za",
}

EXPLICIT_URL_RE = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)
BARE_URL_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|in|xyz|top|tk|ml|ga|cf|gq|ly|co|io|info|biz|ru|gov|edu|sbi|zip|mov)"
    r"(?:/[^\s\"'<>()]*)?",
    re.IGNORECASE,
)
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
TRAILING_PUNCT_RE = re.compile(r"[.,;!?)]+$")


# =========================================================
# UTILITIES
# =========================================================
def levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[m][n]


def normalize_leet(value: str) -> str:
    return (
        value.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    ent = 0.0
    for count in counts.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent


def is_ip_address(host: str) -> bool:
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host):
        return True
    if re.match(r"^\[?[0-9a-fA-F:]+\]?$", host) and ":" in host:
        return True
    if re.match(r"^0x[0-9a-fA-F]+$", host, re.IGNORECASE) or re.match(r"^\d{8,12}$", host):
        return True
    return False


def split_domain_parts(hostname: str) -> dict:
    if is_ip_address(hostname):
        return {"subdomain": "", "registrableDomain": hostname, "sld": hostname, "tld": ""}
    clean = re.sub(r"\.+$", "", hostname).lower()
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 1:
        return {"subdomain": "", "registrableDomain": clean, "sld": clean, "tld": ""}
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in MULTI_PART_SUFFIXES:
        return {
            "subdomain": ".".join(parts[:-3]),
            "registrableDomain": ".".join(parts[-3:]),
            "sld": parts[-3],
            "tld": last_two,
        }
    return {
        "subdomain": ".".join(parts[:-2]),
        "registrableDomain": ".".join(parts[-2:]),
        "sld": parts[-2],
        "tld": parts[-1],
    }


def parse_target_url(raw_input: str):
    trimmed = (raw_input or "").strip()
    if not trimmed:
        return None

    had_explicit_scheme = bool(SCHEME_RE.match(trimmed))
    candidate = trimmed if had_explicit_scheme else f"https://{trimmed}"

    try:
        parts = urlsplit(candidate)
        scheme = parts.scheme.lower()
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return None

    if not hostname:
        return None

    hostname = hostname.lower()
    if any(ord(c) > 127 for c in hostname):
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError):
            pass

    if "." not in hostname and not is_ip_address(hostname):
        return None

    port_str = "" if port is None else str(port)
    if (scheme == "http" and port_str == "80") or (scheme == "https" and port_str == "443"):
        port_str = ""

    query = parts.query or ""
    try:
        query_keys = set(parse_qs(query, keep_blank_values=True).keys())
    except ValueError:
        query_keys = set()

    pathname = parts.path or "/"

    return {
        "raw": trimmed,
        "hadExplicitScheme": had_explicit_scheme,
        "protocol": scheme,
        "username": parts.username or "",
        "password": parts.password or "",
        "hostname": hostname,
        "port": port_str,
        "pathname": pathname,
        "search": f"?{query}" if query else "",
        "queryKeys": query_keys,
    }


def extract_urls_from_text(text: str) -> list[str]:
    matches: list[str] = []
    seen_lower: set[str] = set()

    def add(url: str) -> None:
        low = url.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            matches.append(url)

    for m in EXPLICIT_URL_RE.findall(text or ""):
        add(TRAILING_PUNCT_RE.sub("", m))

    for m in BARE_URL_RE.findall(text or ""):
        clean = TRAILING_PUNCT_RE.sub("", m)
        low = clean.lower()
        if not any(low in existing for existing in seen_lower):
            add(clean)

    return matches


def detect_panic_phrases(text: str) -> list[str]:
    lower = (text or "").lower()
    return [phrase for phrase in MESSAGE_PANIC_PHRASES if phrase in lower]


# =========================================================
# CORE 4-PILLAR & 8-POINT HEURISTIC ENGINE
# =========================================================
def evaluate_url(info: dict, panic_phrases=None, source_label: str = "Direct URL") -> dict:
    raw = info["raw"]
    had_explicit_scheme = info["hadExplicitScheme"]
    protocol = info["protocol"]
    username = info["username"]
    password = info["password"]
    hostname = info["hostname"]
    port = info["port"]
    pathname = info["pathname"]
    search = info["search"]
    query_keys = info["queryKeys"]

    domain_parts = split_domain_parts(hostname)
    subdomain = domain_parts["subdomain"]
    registrable_domain = domain_parts["registrableDomain"]
    sld = domain_parts["sld"]
    tld = domain_parts["tld"]

    is_exact_trusted = registrable_domain in TRUSTED_EXACT_DOMAINS
    is_ip = is_ip_address(hostname)
    external_panic = list(panic_phrases) if isinstance(panic_phrases, (list, tuple)) else []

    risk = 0
    checks: list[dict] = []
    advice: list[str] = []

    p1 = {"state": "pass", "badge": "CLEAR", "text": "No lookalike domain or homograph spoofing detected."}
    p2 = {"state": "pass", "badge": "VERIFIED", "text": "Encrypted HTTPS over a standard domain extension."}
    p3 = {"state": "pass", "badge": "CLEAN", "text": "No '@', raw IP, shortener, or open-redirect traps found."}
    p4 = {"state": "pass", "badge": "CALM", "text": "No high-pressure urgency or panic lure detected."}

    def add_check(name: str, status: str, label: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "label": label, "detail": detail})

    # 1. Transport Protocol, SSL & Port (Pillar 2 + Pillar 3)
    if protocol != "https":
        risk += 18
        p2.update(
            state="fail",
            badge="NO SSL",
            text=f"Plain {protocol.upper()} lacks SSL encryption. Verify WHOIS age before trusting.",
        )
        add_check(
            "HTTPS & SSL Integrity",
            "fail",
            "UNENCRYPTED",
            f"Uses {protocol.upper()} without SSL/TLS encryption. Never enter passwords or card details.",
        )
        advice.append("Do not submit credentials on plain HTTP sites; traffic can be intercepted or altered.")
    elif not had_explicit_scheme:
        risk += 4
        p2.update(
            state="warn",
            badge="CHECK SSL",
            text="Protocol omitted; verify valid HTTPS & check domain registration age.",
        )
        add_check(
            "HTTPS & SSL Integrity",
            "warn",
            "SCHEME OMITTED",
            "Input omitted http:// or https://. Always confirm the browser loads HTTPS with a trusted domain.",
        )
    elif port and port != "443" and port != "80":
        risk += 14
        p3.update(
            state="warn",
            badge=f"PORT :{port}",
            text=f"Non-standard port :{port} detected—common in rogue login servers.",
        )
        add_check(
            "HTTPS & SSL Integrity",
            "warn",
            f"PORT :{port}",
            f"Uses non-standard port :{port}, often seen on ad-hoc phishing servers.",
        )
    else:
        add_check(
            "HTTPS & SSL Integrity",
            "pass",
            "ENCRYPTED",
            "HTTPS scheme detected. Remember: SSL encrypts transit, not domain authenticity—check WHOIS age.",
        )

    # 2. Host Masking (@), Raw IP & Open Redirect Params (Pillar 3)
    redirect_keys_found = [key for key in REDIRECT_PARAM_KEYS if key in query_keys]
    slash_pos = raw.find("/", 8)
    at_pos = raw.find("@")
    has_at_mask = bool(
        username
        or password
        or (at_pos != -1 and at_pos < (slash_pos if slash_pos != -1 else len(raw)))
    )

    if has_at_mask:
        risk += 34
        p3.update(
            state="fail",
            badge="@ TRAP",
            text=f"Deceptive '@' credential mask hides true host ({hostname}).",
        )
        add_check(
            "Host Masking & Redirect Traps",
            "fail",
            "@ USERINFO TRAP",
            f"Contains '@' before the real host ({hostname}). Browsers ignore text before '@'.",
        )
        advice.append("Treat any URL with '@' in the domain section as deceptive—everything before '@' is ignored.")
    elif is_ip:
        risk += 32
        p3.update(
            state="fail",
            badge="RAW IP",
            text=f"Connects to raw IP ({hostname}) instead of a registered domain.",
        )
        add_check(
            "Host Masking & Redirect Traps",
            "fail",
            "RAW IP HOST",
            f"Connects directly to IP ({hostname}) instead of a verifiable domain name.",
        )
        advice.append("Legitimate consumer banks and services never ask you to log in on a bare IP address.")
    elif not is_exact_trusted and redirect_keys_found:
        risk += 14
        p3.update(
            state="warn",
            badge="REDIRECT PARAM",
            text=f"Query parameter (?{redirect_keys_found[0]}=) may bounce users to another site.",
        )
        add_check(
            "Host Masking & Redirect Traps",
            "warn",
            "REDIRECT TRAP",
            f"Uses redirect parameter ({', '.join(redirect_keys_found)}) on an unverified domain.",
        )
    else:
        add_check(
            "Host Masking & Redirect Traps",
            "pass",
            "CLEAN HOST",
            "No '@' credential masking, raw IP literals, or suspicious open-redirect parameters.",
        )

    # 3. Brand Typosquatting & Lookalike Impersonation (Pillar 1)
    spoof_match = None
    if not is_ip and not is_exact_trusted:
        normalized_sld = normalize_leet(sld)
        compact_host = normalize_leet(hostname.replace(".", ""))
        for brand in TARGETED_BRANDS:
            for token in brand["tokens"]:
                if registrable_domain != brand["domain"] and (token in sld or token in normalized_sld):
                    spoof_match = {
                        "brand": brand["name"],
                        "official": brand["domain"],
                        "reason": f'Domain embeds "{token}" (or leet-speak variant) while owned by {registrable_domain} instead of {brand["domain"]}.',
                    }
                    break
                dist = levenshtein(normalized_sld, token)
                if len(token) >= 5 and 0 < dist <= 2:
                    spoof_match = {
                        "brand": brand["name"],
                        "official": brand["domain"],
                        "reason": f'Domain "{sld}" closely mimics "{token}" (edit distance {dist}) — classic typosquatting.',
                    }
                    break
                if subdomain and (token in subdomain or token in compact_host):
                    spoof_match = {
                        "brand": brand["name"],
                        "official": brand["domain"],
                        "reason": f'Subdomain references "{brand["name"]}" while true registered domain is {registrable_domain}.',
                    }
                    break
            if spoof_match:
                break

    if spoof_match:
        risk += 36
        p1.update(
            state="fail",
            badge=f"SPOOF: {spoof_match['brand'].upper()}",
            text=f"Impersonates {spoof_match['brand']} ({spoof_match['official']}) via {registrable_domain}.",
        )
        add_check(
            "Brand Spoof & Typosquat",
            "fail",
            f"MIMICS {spoof_match['brand'].upper()}",
            spoof_match["reason"],
        )
        advice.append(
            f"If you intended to visit {spoof_match['brand']}, navigate directly to {spoof_match['official']} via bookmark."
        )
    else:
        if is_exact_trusted:
            p1["badge"] = "OFFICIAL"
            p1["text"] = f"Exact match for known official domain {registrable_domain}."
        add_check(
            "Brand Spoof & Typosquat",
            "pass",
            "VERIFIED BRAND" if is_exact_trusted else "NO SPOOF MATCH",
            f"Matches known official domain ({registrable_domain})."
            if is_exact_trusted
            else "No obvious similarity or leet-speak impersonation of major targeted brands.",
        )

    # 4. IDN Homograph / Punycode / Non-ASCII Check (Pillar 1)
    has_punycode = any(label.startswith("xn--") for label in hostname.split("."))
    has_non_ascii = bool(re.search(r"[^\x00-\x7F]", raw))
    if has_punycode or has_non_ascii:
        risk += 48 if has_punycode else 38
        p1.update(
            state="fail",
            badge="HOMOGRAPH",
            text="Punycode ('xn--') or non-ASCII lookalike glyphs detected in domain.",
        )
        add_check(
            "IDN / Homograph Defense",
            "fail",
            "PUNYCODE (xn--)" if has_punycode else "NON-ASCII CHARS",
            "Contains internationalized Punycode or non-ASCII glyphs used to visually imitate Latin letters.",
        )
        advice.append("Inspect Punycode ('xn--') domains carefully—lookalike Unicode glyphs can disguise fake brand names.")
    else:
        add_check(
            "IDN / Homograph Defense",
            "pass",
            "PURE ASCII",
            "Hostname uses standard ASCII characters with no Punycode ('xn--') encoding.",
        )

    # 5. Subdomain Depth & Deceptive Nesting (Pillar 1 / 3)
    sub_labels = [label for label in subdomain.split(".") if label] if subdomain else []
    domain_looks_like_url = any(part in subdomain for part in (".com", ".org", ".net"))
    if domain_looks_like_url or len(sub_labels) >= 3:
        risk += 26 if domain_looks_like_url else 14
        if p1["state"] == "pass":
            p1["state"] = "fail" if domain_looks_like_url else "warn"
            p1["badge"] = "SUBDOMAIN TRICK"
            p1["text"] = f'Subdomain "{subdomain}" obscures real owner {registrable_domain}.'
        add_check(
            "Subdomain Architecture",
            "fail" if domain_looks_like_url else "warn",
            "DECEPTIVE SUBDOMAIN" if domain_looks_like_url else f"{len(sub_labels)} SUBDOMAINS",
            f'Subdomain "{subdomain}" impersonates a full domain name before the real owner ({registrable_domain}).'
            if domain_looks_like_url
            else f"Deeply nested subdomain chain ({len(sub_labels)} levels) can push the real domain out of view.",
        )
    else:
        add_check(
            "Subdomain Architecture",
            "pass",
            "STANDARD DEPTH",
            f"Clean subdomain ({subdomain}) attached to {registrable_domain}."
            if sub_labels
            else f"Direct root domain ({registrable_domain}).",
        )

    # 6. TLD Age/Abuse Risk & URL Shorteners (Pillar 2 + Pillar 3)
    if registrable_domain in URL_SHORTENERS:
        risk += 26
        if p3["state"] != "fail":
            p3["state"] = "warn"
        p3["badge"] = "SHORTENER MASK"
        p3["text"] = f"Shortener ({registrable_domain}) hides final redirect target."
        add_check(
            "TLD Age & Link Transparency",
            "warn",
            "SHORTENED LINK",
            f"{registrable_domain} hides the real destination via server redirect. Expand before opening.",
        )
        advice.append(
            "Never trust shortened links in unsolicited SMS/WhatsApp alerts without expanding the final destination first."
        )
    elif tld in HIGH_RISK_TLDS:
        risk += 18
        if p2["state"] == "pass":
            p2["state"] = "warn"
            p2["badge"] = f"RISKY .{tld.upper()}"
            p2["text"] = f"Disposable .{tld} TLD—frequently newly registered for short-lived scams."
        add_check(
            "TLD Age & Link Transparency",
            "warn",
            f"HIGH-ABUSE .{tld.upper()}",
            f"The .{tld} extension is low-cost and heavily abused in newly registered phishing campaigns. Check WHOIS age.",
        )
        advice.append(f"Check the WHOIS registration age of {registrable_domain}—scam domains are often under 30 days old.")
    else:
        add_check(
            "TLD Age & Link Transparency",
            "pass",
            f".{tld.upper()} STANDARD" if tld else "N/A",
            f"Uses standard .{tld} extension without URL-shortener masking." if tld else "No TLD present.",
        )

    # 7. Urgency & Panic Signals (URL + SMS/OCR Text Context -> Pillar 4)
    lower_full = f"{hostname}{pathname}{search}".lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in lower_full]
    total_urgency = (0 if is_exact_trusted else len(matched_keywords)) + len(external_panic)

    if total_urgency >= 2:
        risk += 24 if external_panic else 18
        p4.update(
            state="fail",
            badge=f"{total_urgency} PANIC CUES",
            text=(
                f"Message & link use panic triggers ({', '.join(external_panic[:2])})."
                if external_panic
                else f"Multiple lure terms ({', '.join(matched_keywords[:3])}) on unverified domain."
            ),
        )
        add_check(
            "Text & Page Urgency Signals",
            "fail",
            f"{total_urgency} TRIGGER TERMS",
            f"High-pressure lure terms detected across {source_label} "
            f"({', '.join((external_panic + matched_keywords)[:4])}).",
        )
    elif total_urgency == 1:
        risk += 10
        single = external_panic[0] if external_panic else matched_keywords[0]
        p4.update(state="warn", badge="1 LURE TERM", text=f'Detected urgency/auth cue ("{single}").')
        add_check(
            "Text & Page Urgency Signals",
            "warn",
            "1 LURE TERM",
            f'Contains sensitive trigger "{single}". Verify ownership independently.',
        )
    else:
        add_check(
            "Text & Page Urgency Signals",
            "pass",
            "LOW LURE SIGNAL",
            "Auth keywords appear on an officially recognized domain."
            if is_exact_trusted
            else "No suspicious urgency, cutoff threat, or KYC lure keywords detected.",
        )

    # 8. Length, Hyphens & Domain Entropy (Structural Complexity)
    hyphen_count = registrable_domain.count("-")
    entropy = shannon_entropy(sld)
    if len(raw) > 110 or hyphen_count >= 3 or (entropy > 4.0 and len(sld) > 14):
        risk += 12
        add_check(
            "Structural Complexity",
            "warn",
            f"{hyphen_count} HYPHENS" if hyphen_count >= 3 else "HIGH COMPLEXITY",
            f"Unusual domain hyphenation ({hyphen_count}) or length ({len(raw)} chars) often indicates generated phishing links.",
        )
    else:
        add_check(
            "Structural Complexity",
            "pass",
            "NORMAL PROFILE",
            f"Clean structural length ({len(raw)} chars) and normal character entropy ({entropy:.2f}).",
        )

    clamped_risk = min(100, max(2, round(risk)))

    level = "safe"
    pill = "LOW RISK"
    title = "No Major Spoofing Signals Found"
    desc = (
        "Structure appears normal. Still confirm the domain matches the brand you expect before entering sensitive data."
    )

    if clamped_risk >= 55:
        level = "danger"
        pill = "HIGH RISK • LIKELY FAKE"
        title = "Multiple Phishing & Spoofing Indicators"
        desc = (
            f"Detected via {source_label}: strong signs of deception. "
            "Do not enter passwords, OTPs, PINs, or payment details."
        )
    elif clamped_risk >= 24:
        level = "warn"
        pill = "SUSPICIOUS • CAUTION"
        title = "Unusual Signals Require Verification"
        desc = (
            f"Detected via {source_label}: one or more red flags were found. "
            "Independently verify this site before trusting it."
        )

    if not advice:
        advice.append("Verify the true destination host box above matches the exact organization you expect.")
        advice.append("Enable multi-factor authentication (MFA) so a leaked password alone cannot compromise your account.")

    result = {
        "url": raw,
        "risk": clamped_risk,
        "level": level,
        "pill": pill,
        "title": title,
        "desc": desc,
        "domainParts": domain_parts,
        "checks": checks,
        "advice": advice,
        "isIp": is_ip,
        "pillars": {"p1": p1, "p2": p2, "p3": p3, "p4": p4},
    }
    result["xray"] = build_xray(info, result)
    result["lookups"] = {
        "whois": f"https://who.is/whois/{registrable_domain}",
        "crt": f"https://crt.sh/?q={registrable_domain}",
    }
    return result


def build_xray(info: dict, result: dict) -> list[dict]:
    protocol = info["protocol"]
    username = info["username"]
    port = info["port"]
    pathname = info["pathname"]
    search = info["search"]
    subdomain = result["domainParts"]["subdomain"]
    registrable_domain = result["domainParts"]["registrableDomain"]

    segments: list[dict] = [
        {
            "key": "Protocol",
            "val": f"{protocol}://",
            "cls": "" if protocol == "https" else "is-suspect",
            "title": "Encrypted Transport (HTTPS)" if protocol == "https" else "Unencrypted Protocol (HTTP)",
            "body": (
                "Traffic is encrypted in transit, but scammers also obtain free HTTPS certificates. "
                "Always inspect the True Owner segment."
                if protocol == "https"
                else "Plain HTTP sends data without encryption. Never enter credentials or payment info here."
            ),
        }
    ]

    if username:
        segments.append(
            {
                "key": "Userinfo Trap (@)",
                "val": f"{username}@",
                "cls": "is-suspect",
                "title": "Deceptive '@' Userinfo Prefix",
                "body": f"Attackers put a trusted brand name before '@' to fool your eyes. Your browser ignores \"{username}\" and connects to \"{registrable_domain}\".",
            }
        )

    if subdomain:
        segments.append(
            {
                "key": "Subdomain",
                "val": f"{subdomain}.",
                "cls": "is-suspect" if ("." in subdomain or result["risk"] >= 50) else "",
                "title": "Subdomain (Controlled by True Owner)",
                "body": "Attackers often write trusted names here (like \"login.paypal.com\") to trick users. Only the True Owner segment determines who operates this server.",
            }
        )

    segments.append(
        {
            "key": "Raw IP Host" if result["isIp"] else "True Owner",
            "val": registrable_domain,
            "cls": "is-suspect" if result["isIp"] else "is-owner",
            "title": "Unverified IP Address Host" if result["isIp"] else "True Registrable Domain (The Anchor)",
            "body": (
                "This link points directly to a numeric server address rather than a registered organization domain."
                if result["isIp"]
                else f"This is the single most important part of any URL: \"{registrable_domain}\" is the legal entity that owns the server receiving your data."
            ),
        }
    )

    if port:
        segments.append(
            {
                "key": "Port",
                "val": f":{port}",
                "cls": "" if port in ("443", "80") else "is-suspect",
                "title": f"Network Port :{port}",
                "body": "Standard websites omit the port (443 for HTTPS). Unusual ports like :8443 on public links often indicate rogue servers.",
            }
        )

    if pathname and pathname != "/":
        segments.append(
            {
                "key": "Path",
                "val": pathname,
                "cls": "",
                "title": "Resource Path",
                "body": "Folders and page names after the first '/'. Attackers can name paths '/netbanking/login' on any fake domain they own.",
            }
        )

    if search:
        segments.append(
            {
                "key": "Query",
                "val": search,
                "cls": "",
                "title": "Query Parameters",
                "body": "Key-value parameters passed to the page (sometimes hiding '?redirect=' bounces or victim tracking IDs).",
            }
        )

    return segments


# =========================================================
# HIGH-LEVEL OPERATIONS
# =========================================================
def scan_url(raw_url: str, panic_phrases=None, source_label: str = "Direct URL"):
    """Return (info, result) or (None, None) when the URL cannot be parsed."""
    info = parse_target_url(raw_url)
    if info is None:
        return None, None
    result = evaluate_url(info, panic_phrases=panic_phrases or [], source_label=source_label)
    result["sourceLabel"] = source_label
    return info, result


def analyze_text(text: str) -> dict:
    """Extract URLs and panic cues from a message, then scan each URL."""
    urls = extract_urls_from_text(text)
    panic = detect_panic_phrases(text)
    links = []
    for url in urls:
        info, result = scan_url(url, panic_phrases=panic, source_label="WhatsApp/SMS Message")
        if info is None:
            # Bare-domain match without a valid TLD (e.g. "e.g") cannot be parsed; skip it.
            continue
        links.append({"url": url, "result": result})
    return {
        "text": text,
        "urls": urls,
        "panicPhrases": panic,
        "panicCount": len(panic),
        "links": links,
    }
