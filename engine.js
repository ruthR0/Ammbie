/* AMBIE scoring engine.
 * 6 weighted pillars: P1 30, P2 22, P3 14, P4 15, P5 9, P6 10.
 * Risk = sum(pillar raw score / 100 * weight), clamped to 0..100.
 */
(function (root) {
  "use strict";

  const WEIGHTS = { p1: 30, p2: 22, p3: 14, p4: 15, p5: 9, p6: 10 };
  const LABELS = {
    p1: "Does your name look like someone famous?",
    p2: "Show me your ID card.",
    p3: "What are you asking me to fill in?",
    p4: "Why are you rushing me?",
    p5: "Are you stuffing search words?",
    p6: "Are you showing two faces?"
  };

  const RISKY_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "loan",
    "win", "bid", "buzz", "rest", "cam", "zip", "mov", "icu"
  ]);
  const MID_TLDS = new Set(["online", "site", "website", "live", "store", "shop", "club", "info", "pro"]);
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy"]);
  const MULTI_SUFFIXES = new Set([
    "gov.in", "nic.in", "ac.in", "co.in", "org.in", "net.in", "edu.in", "res.in",
    "com.au", "co.uk", "org.uk", "ac.uk", "co.jp", "com.br", "co.za"
  ]);

  const OFFICIAL_DOMAINS = {
    "scholarships.gov.in": "National Scholarship Portal",
    "fastag.ihmcl.com": "NHAI FASTag (IHMCL)",
    "vtu.ac.in": "Visvesvaraya Technological University",
    "bbmp.gov.in": "Bruhat Bengaluru Mahanagara Palike",
    "onlinesbi.sbi": "State Bank of India",
    "hdfcbank.com": "HDFC Bank",
    "paytm.com": "Paytm",
    "indiapost.gov.in": "India Post",
    "incometax.gov.in": "Income Tax e-Filing",
    "uidai.gov.in": "UIDAI Aadhaar",
    "github.com": "GitHub",
    "google.com": "Google",
    "paypal.com": "PayPal",
    "microsoft.com": "Microsoft",
    "apple.com": "Apple",
    "amazon.in": "Amazon India"
  };

  const P1_WORDS = [
    "fastag", "ihmcl", "vtu", "nsp", "scholarship", "bbmp", "tender", "sbi", "hdfc",
    "paytm", "paypal", "google", "microsoft", "apple", "amazon", "netflix", "github",
    "kyc", "verify", "update", "login", "secure", "account", "wallet", "otp", "upi",
    "nic", "gov", "bank", "refund", "prize", "bonus", "claim", "offer", "alert"
  ];
  const P3_WORDS = [
    "kyc", "verify", "update", "apply", "login", "signin", "secure", "otp", "upi", "pin",
    "payment", "fee", "submit", "confirm", "claim", "wallet", "netbanking", "auth", "form"
  ];
  const P4_WORDS = [
    "urgent", "verify", "kyc", "update", "blocked", "suspend", "immediately", "warning",
    "alert", "apply", "now", "fee", "otp", "upi", "confirm", "claim", "prize", "bonus",
    "free", "scholarship", "last", "tender"
  ];
  const REDIRECT_KEYS = ["redirect", "next", "url", "target", "dest", "goto", "return_to", "continue", "forward", "to", "link"];
  // Words scammers repeat to push a fake page up in Google results.
  const SEO_WORDS = [
    "apply", "online", "2026", "2025", "scholarship", "result", "admit", "card",
    "download", "pdf", "registration", "form", "official", "latest", "news", "exam",
    "job", "recruitment", "scheme", "yojana", "portal", "free", "check", "status",
    "answer", "key", "counselling", "seat", "allotment", "merit", "list", "admission"
  ];
  const SEO_PARAM_KEYS = ["utm_term", "keyword", "keywords", "q", "search", "query", "seo", "tags", "tag"];
  const SOURCE_KEYS = ["utm_source", "source", "ref", "referrer", "from", "fbclid", "gclid", "utm_medium"];
  const CLOAK_PATH_WORDS = ["redirect", "go", "out", "click", "track", "cloak", "gate", "away", "jump", "visit", "link", "r"];

  const OFFICIAL_HINTS = [
    { words: ["fastag", "ihmcl"], name: "NHAI FASTag", url: "fastag.ihmcl.com" },
    { words: ["scholarship", "nsp", "vtu"], name: "National Scholarship Portal", url: "scholarships.gov.in" },
    { words: ["bbmp"], name: "BBMP", url: "bbmp.gov.in" },
    { words: ["sbi"], name: "State Bank of India", url: "onlinesbi.sbi" },
    { words: ["hdfc"], name: "HDFC Bank", url: "hdfcbank.com" },
    { words: ["paytm"], name: "Paytm", url: "paytm.com" },
    { words: ["indiapost"], name: "India Post", url: "indiapost.gov.in" },
    { words: ["uidai", "aadhaar"], name: "UIDAI", url: "uidai.gov.in" },
    { words: ["incometax"], name: "Income Tax e-Filing", url: "incometax.gov.in" }
  ];

  function isIpAddress(host) {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
    if (/^\[?[0-9a-fA-F:]+\]?$/.test(host) && host.includes(":")) return true;
    return false;
  }

  function splitDomainParts(hostname) {
    if (isIpAddress(hostname)) {
      return { subdomain: "", registrableDomain: hostname, sld: hostname, tld: "" };
    }
    const clean = hostname.replace(/\.+$/, "").toLowerCase();
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 1) {
      return { subdomain: "", registrableDomain: clean, sld: clean, tld: "" };
    }
    const lastTwo = parts.slice(-2).join(".");
    if (parts.length >= 3 && MULTI_SUFFIXES.has(lastTwo)) {
      return {
        subdomain: parts.slice(0, -3).join("."),
        registrableDomain: parts.slice(-3).join("."),
        sld: parts[parts.length - 3],
        tld: lastTwo
      };
    }
    return {
      subdomain: parts.slice(0, -2).join("."),
      registrableDomain: parts.slice(-2).join("."),
      sld: parts[parts.length - 2],
      tld: parts[parts.length - 1]
    };
  }

  function parseUrl(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) return null;
    const hadScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const candidate = hadScheme ? trimmed : `https://${trimmed}`;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (e) {
      return null;
    }
    if (!parsed.hostname) return null;
    const hostname = parsed.hostname.toLowerCase();
    if (!hostname.includes(".") && !isIpAddress(hostname)) return null;

    return {
      raw: trimmed,
      hadScheme,
      protocol: parsed.protocol.replace(":", ""),
      hostname,
      port: parsed.port,
      pathname: parsed.pathname || "/",
      search: parsed.search || "",
      hash: parsed.hash || "",
      username: parsed.username || "",
      hasAtMask: trimmed.includes("@") && trimmed.indexOf("@") < (trimmed.indexOf("/", 8) === -1 ? trimmed.length : trimmed.indexOf("/", 8)),
      isIp: isIpAddress(hostname)
    };
  }

  function tokensOf(str) {
    return String(str || "")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 2);
  }

  function matchWords(tokens, wordList) {
    const hits = [];
    for (const word of wordList) {
      const found = tokens.some((t) => t === word || (t.length >= 5 && t.includes(word)) || (word.length >= 5 && word.includes(t)));
      if (found) hits.push(word);
    }
    return hits;
  }

  function isOfficialDomain(domain) {
    if (OFFICIAL_DOMAINS[domain]) return OFFICIAL_DOMAINS[domain];
    if (/\.(gov\.in|nic\.in|ac\.in|res\.in)$/.test(domain)) return "Government / education domain";
    return null;
  }

  function clamp(v) {
    return Math.max(0, Math.min(100, Math.round(v)));
  }

  function pillarState(points, max) {
    const r = max ? points / max : 0;
    if (r >= 0.55) return "danger";
    if (r >= 0.25) return "warn";
    return "ok";
  }

  function scoreUrl(rawInput) {
    const info = parseUrl(rawInput);
    if (!info) return null;

    const parts = splitDomainParts(info.hostname);
    const { subdomain, registrableDomain, sld, tld } = parts;
    const officialName = info.isIp ? null : isOfficialDomain(registrableDomain);
    const isOfficial = Boolean(officialName);
    const hasPuny = info.hostname.split(".").some((l) => l.startsWith("xn--"));
    const hasNonAscii = /[^\x00-\x7F]/.test(info.raw);

    const hostTokens = tokensOf(`${subdomain} ${sld}`);
    const pathTokens = tokensOf(`${info.pathname} ${info.search}`);
    const allTokens = hostTokens.concat(pathTokens);
    const hyphens = (sld.match(/-/g) || []).length;

    // ---------- Pillar 1: Domain & lookalike (35) ----------
    let p1 = 0;
    const p1Reasons = [];
    if (!isOfficial) {
      if (info.isIp) { p1 += 80; p1Reasons.push("raw IP address"); }
      if (hasPuny || hasNonAscii) { p1 += 75; p1Reasons.push("look-alike letters"); }
      if (RISKY_TLDS.has(tld)) { p1 += 45; p1Reasons.push(`risky .${tld} ending`); }
      else if (MID_TLDS.has(tld)) { p1 += 30; p1Reasons.push(`uncommon .${tld} ending`); }
      if (SHORTENERS.has(registrableDomain)) { p1 += 20; p1Reasons.push("shortened link"); }
      const brandHits = matchWords(hostTokens, P1_WORDS);
      if (brandHits.length) {
        p1 += Math.min(50, brandHits.length * 18);
        p1Reasons.push(`brand words: ${brandHits.slice(0, 4).join(", ")}`);
      }
      if (hyphens >= 2) p1 += 14;
      else if (hyphens === 1) p1 += 6;
      if (subdomain && /\.(com|org|net|in)\b/.test(subdomain)) p1 += 30;
    }
    p1 = clamp(p1);

    // ---------- Pillar 2: SSL & domain age (25) ----------
    let p2 = 0;
    const p2Reasons = [];
    if (isOfficial) {
      p2 = 5;
    } else {
      p2 = 50; // HTTPS is free and domain age is not verified offline
      if (info.protocol !== "https") { p2 += 45; p2Reasons.push("no HTTPS"); }
      if (RISKY_TLDS.has(tld)) { p2 += 45; p2Reasons.push(`cheap .${tld} domain, age not verified`); }
      else if (MID_TLDS.has(tld)) { p2 += 12; p2Reasons.push(`.${tld} domain, age not verified`); }
      if (SHORTENERS.has(registrableDomain)) { p2 = Math.max(p2, 85); p2Reasons.push("link shortener hides the real site"); }
      if (info.port && info.port !== "443" && info.port !== "80") { p2 += 20; p2Reasons.push(`odd port :${info.port}`); }
      if (hasPuny || hasNonAscii) { p2 += 40; p2Reasons.push("look-alike letters need a special certificate"); }
    }
    p2 = clamp(p2);

    // ---------- Pillar 3: Page structure & form traps (20) ----------
    let p3 = 0;
    const p3Reasons = [];
    if (!isOfficial) {
      const trapHits = matchWords(allTokens, P3_WORDS);
      if (trapHits.length) {
        p3 += Math.min(70, trapHits.length * 22);
        p3Reasons.push(`asks for: ${trapHits.slice(0, 4).join(", ")}`);
      }
      if (info.hasAtMask || info.isIp) { p3 = Math.max(p3, 85); p3Reasons.push("hidden real server"); }
      if (info.port && info.port !== "443" && info.port !== "80") p3 += 25;
    }
    p3 = clamp(p3);

    // ---------- Pillar 4: Panic & fee tricks (20) ----------
    let p4 = 0;
    const p4Reasons = [];
    const lureHits = matchWords(allTokens, P4_WORDS);
    if (isOfficial) {
      p4 = lureHits.length ? 25 : 0; // words like "scholarship" are fine on the official site
    } else {
      if (lureHits.length) {
        p4 += Math.min(88, lureHits.length * 22);
        p4Reasons.push(`pressure words: ${lureHits.slice(0, 4).join(", ")}`);
      }
    }
    p4 = clamp(p4);

    // ---------- Pillar 5: SEO poisoning / keyword stuffing (10) ----------
    // Offline check: looks at the link only (path, query, subdomain words).
    let p5 = 0;
    const p5Reasons = [];
    let queryParams = null;
    try {
      queryParams = new URLSearchParams(info.search);
    } catch (e) {
      queryParams = null;
    }
    if (!isOfficial) {
      const seoHits = [...new Set(SEO_WORDS.filter((w) => allTokens.includes(w) || allTokens.some((t) => t.length >= 5 && t.includes(w))))];
      if (seoHits.length >= 3) {
        p5 += Math.min(60, seoHits.length * 12);
        p5Reasons.push(`stuffed search words: ${seoHits.slice(0, 5).join(", ")}`);
      } else if (seoHits.length === 2) {
        p5 += 18;
        p5Reasons.push(`search words in link: ${seoHits.join(", ")}`);
      }
      if (queryParams) {
        let keywordParam = false;
        queryParams.forEach((value, key) => {
          const k = key.toLowerCase();
          if (SEO_PARAM_KEYS.includes(k) && tokensOf(value).length >= 2) keywordParam = true;
        });
        if (keywordParam) { p5 += 30; p5Reasons.push("keyword list in the query"); }
      }
      const freq = {};
      allTokens.forEach((t) => { if (t.length >= 4) freq[t] = (freq[t] || 0) + 1; });
      const repeated = Object.keys(freq).filter((t) => freq[t] >= 3);
      if (repeated.length) { p5 += 25; p5Reasons.push(`repeats "${repeated[0]}" ${freq[repeated[0]]} times`); }
      if (allTokens.length >= 9 || info.pathname.split("/").filter(Boolean).length >= 5) {
        p5 += 20;
        p5Reasons.push("long keyword-filled link");
      }
      if (info.search.length > 80) { p5 += 15; p5Reasons.push("very long query string"); }
    }
    p5 = clamp(p5);

    // ---------- Pillar 6: Search engine hijacking / cloaking (10) ----------
    // Offline check: looks for hidden redirects and search-source tricks in the link.
    let p6 = 0;
    const p6Reasons = [];
    if (!isOfficial) {
      if (queryParams) {
        let redirectHit = null;
        let searchSourceHit = null;
        queryParams.forEach((value, key) => {
          const k = key.toLowerCase();
          if (REDIRECT_KEYS.includes(k) && /^(https?:)?\/\/|^\/|^www\./i.test(value.trim())) redirectHit = key;
          if (SOURCE_KEYS.includes(k)) {
            const v = value.toLowerCase();
            if (k === "gclid" || k === "fbclid" || /google|bing|search|yahoo|ads|duckduckgo/.test(v)) searchSourceHit = `${key}=${value.slice(0, 20)}`;
          }
        });
        if (redirectHit) { p6 += 60; p6Reasons.push(`hidden redirect in "${redirectHit}"`); }
        if (searchSourceHit) { p6 += 35; p6Reasons.push(`different page for search visitors (${searchSourceHit})`); }
      }
      const pathSegs = tokensOf(info.pathname);
      const cloakSeg = CLOAK_PATH_WORDS.find((w) => pathSegs.includes(w));
      if (cloakSeg && (info.search || pathSegs.length >= 2)) { p6 += 25; p6Reasons.push(`cloak-like path step "${cloakSeg}"`); }
      const hash = (info.hash || "");
      if (/https?:\/\//i.test(info.search) || /https?:\/\//i.test(hash)) { p6 += 30; p6Reasons.push("second link hidden inside the link"); }
      if (info.hasAtMask) { p6 += 45; p6Reasons.push("address hides the real site with @"); }
      if (SHORTENERS.has(registrableDomain)) { p6 += 25; p6Reasons.push("short link hides the final page"); }
      if (info.hostname.split(".").some((l) => l === "blogspot" || l === "wordpress" || l === "weebly" || l === "wixsite")) {
        p6 += 25;
        p6Reasons.push("free blog host used for a payment page");
      }
    }
    p6 = clamp(p6);

    const raws = { p1, p2, p3, p4, p5, p6 };
    const keys = ["p1", "p2", "p3", "p4", "p5", "p6"];
    let risk = 0;
    const pillars = keys.map((key, i) => {
      const weight = WEIGHTS[key];
      const raw = raws[key];
      const points = Math.round((raw / 100) * weight * 10) / 10;
      risk += (raw / 100) * weight;
      return {
        key,
        num: i + 1,
        label: LABELS[key],
        weight,
        raw,
        points,
        max: weight,
        state: pillarState(points, weight)
      };
    });
    // A link that hides a redirect (P6) or stuffs many search words (P5)
    // is a strong signal on its own, so it sets a minimum risk score.
    let riskFloor = 0;
    if (p6 >= 70) riskFloor = Math.max(riskFloor, 60);
    if (p5 >= 85) riskFloor = Math.max(riskFloor, 50);
    risk = clamp(Math.max(risk, riskFloor));

    // Pillar plain-language texts
    const p1Text = isOfficial
      ? `Matches the official domain ${registrableDomain} (${officialName}).`
      : p1Reasons.length
        ? `This domain shows: ${p1Reasons.join("; ")}.`
        : "No look-alike domain or risky ending found.";
    const p2Text = isOfficial
      ? "Official domain with a trusted ending."
      : p2Reasons.length
        ? `HTTPS alone is not proof. Issues: ${p2Reasons.join("; ")}.`
        : "Uses standard HTTPS and a normal domain ending.";
    const p3Text = isOfficial
      ? "No hidden server, redirect, or form trap in the link."
      : p3Reasons.length
        ? `Form and link traps: ${p3Reasons.join("; ")}.`
        : "No hidden server, redirect, or form trap in the link.";
    const p4Text = isOfficial
      ? "Official site. Still check the address bar before you pay."
      : p4Reasons.length
        ? `Scam pressure signals: ${p4Reasons.join("; ")}.`
        : "No panic or fee words in the link.";

    const p5Text = isOfficial
      ? "Official site. No keyword stuffing in the link."
      : p5Reasons.length
        ? `Search-word tricks: ${p5Reasons.join("; ")}.`
        : "No keyword stuffing found in the link.";
    const p6Text = isOfficial
      ? "Official site. No hidden redirect or cloaking in the link."
      : p6Reasons.length
        ? `Two-faced link signals: ${p6Reasons.join("; ")}.`
        : "No hidden redirect or cloaking trick in the link.";

    pillars[0].text = p1Text;
    pillars[1].text = p2Text;
    pillars[2].text = p3Text;
    pillars[3].text = p4Text;
    pillars[4].text = p5Text;
    pillars[5].text = p6Text;

    // Verdict + plain action steps
    const hostLabel = info.isIp ? "Raw IP address" : registrableDomain;
    let level, label, title, desc;
    if (risk >= 55) {
      level = "danger";
      label = "DANGEROUS";
      title = "Likely fake website. Do not pay or login.";
      desc = `This link scored ${risk}/100. It looks like a copy that targets your money or details.`;
    } else if (risk >= 24) {
      level = "warn";
      label = "SUSPICIOUS";
      title = "Check this website before you trust it.";
      desc = `This link scored ${risk}/100. Some parts look risky. Confirm the real owner first.`;
    } else {
      level = "safe";
      label = "SAFE";
      title = "No strong fake signals found.";
      desc = `This link scored ${risk}/100. It matches official signals, but always check the address bar.`;
    }

    const advice = [];
    if (level === "danger") {
      advice.push("Close this page now. Do not pay any fee.");
      advice.push("Never type your OTP, UPI PIN, CVV, or Aadhaar number on this site.");
      advice.push("If you already paid or shared details, call 1930 at once.");
    } else if (level === "warn") {
      advice.push("Do not enter personal details until you confirm the domain.");
      advice.push("Open the official website from your bookmark or app, not from this link.");
      advice.push("Ask a family member or call 1930 if someone pushed you to pay fast.");
    } else {
      advice.push("The domain matches the official list.");
      advice.push("Still check the address bar and the amount before you pay.");
      advice.push("Save the official website as a bookmark for next time.");
    }

    // Official site suggestion for fake look-alikes
    let official = null;
    if (isOfficial) {
      official = { name: officialName, url: registrableDomain };
    } else {
      const hit = OFFICIAL_HINTS.find((h) => h.words.some((w) => allTokens.some((t) => t === w || t.includes(w))));
      if (hit) official = { name: hit.name, url: hit.url };
    }

    return {
      raw: info.raw,
      protocol: info.protocol,
      risk,
      level,
      label,
      title,
      desc,
      host: hostLabel,
      registrableDomain,
      official,
      advice,
      pillars,
      tokens: { host: hostTokens, path: pathTokens }
    };
  }

  const api = { scoreUrl, parseUrl, WEIGHTS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.AmbieEngine = api;
})(typeof window !== "undefined" ? window : globalThis);
