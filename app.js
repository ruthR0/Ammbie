/* AMBIE UI logic: scanner, simple telemetry, history, and Spot-the-Fake trainer. */
(function () {
  "use strict";

  const Engine = window.AmbieEngine;
  const HISTORY_KEY = "ambie_scan_history_v1";

  // =========================================================
  // TRAINER DATA
  // =========================================================
  const TRAINER = {
    fastag: {
      urlHtml: 'https://<mark>fastag-ihmcl-kyc-update.xyz</mark>/verify',
      pageHtml: `
        <div class="mock-brandrow">
          <div class="mock-logo">IHMCL <span>FASTag</span></div>
          <span class="mock-seal">✔ IHMCL Verified <button type="button" class="pin" data-flag="3" aria-label="Red flag 3">3</button></span>
        </div>
        <div class="mock-banner">⚠ Your FASTag will be blocked in <b>23:58:41</b>! Update KYC now.
          <button type="button" class="pin floating" data-flag="2" aria-label="Red flag 2">2</button>
        </div>
        <div class="mock-formbox">
          <h3>Update FASTag KYC</h3>
          <p class="mock-sub">Enter your details to keep your FASTag active.</p>
          <div class="mock-field"><label>Vehicle number</label><input type="text" value="KA 01 AB 1234" readonly /></div>
          <div class="mock-field"><label>UPI PIN / OTP</label><input type="password" value="••••••" readonly /></div>
          <div class="mock-fee-row">Pay <b>₹10 KYC fee</b> to continue
            <button type="button" class="pin" data-flag="4" aria-label="Red flag 4">4</button>
          </div>
          <button type="button" class="mock-submit">Pay ₹10 &amp; Update KYC</button>
          <div class="mock-footer-link"><span>Help</span><span>Privacy</span><span>Terms</span></div>
        </div>`,
      waHtml: `Dear Customer, your FASTag KYC is pending. Your FASTag will be blocked in 24 hours. Update now: fastag-ihmcl-kyc-update.xyz/verify`,
      flags: [
        {
          badge: "RED FLAG #1",
          title: { en: "Look-alike web address", hi: "नकली वेबसाइट का पता" },
          desc: {
            en: "The real site is fastag.ihmcl.com. This page is fastag-ihmcl-kyc-update.xyz. The ending is .xyz, not .com, and the name adds words to look official.",
            hi: "असली साइट fastag.ihmcl.com है। यह पेज fastag-ihmcl-kyc-update.xyz है। इसका अंत .xyz है, .com नहीं। नाम में अतिरिक्त शब्द जोड़े गए हैं ताकि यह सरकारी लगे।"
          },
          tip: {
            en: "Read the domain from the last dot to the left. The ending and the main name decide the owner.",
            hi: "पते को आखिरी डॉट से बाएँ पढ़ें। अंत और मुख्य नाम से पता चलता है कि साइट किसकी है।"
          }
        },
        {
          badge: "RED FLAG #2",
          title: { en: "Fear timer: “blocked in 24 hours”", hi: "डर का टाइमर: “24 घंटे में बंद”" },
          desc: {
            en: "A ticking clock and a threat of blocking push you to act fast without checking.",
            hi: "घड़ी और खाते बंद होने का डर आपको जल्दी काम करने पर मजबूर करता है, ताकि आप जाँच न कर सकें।"
          },
          tip: {
            en: "When a page says “act now”, stop and open the official app or website yourself.",
            hi: "अगर पेज कहे “अभी करें”, तो रुकें और असली ऐप या वेबसाइट खुद खोलें।"
          }
        },
        {
          badge: "RED FLAG #3",
          title: { en: "Fake “Verified” seal", hi: "नकली “वेरिफाइड” मुहर" },
          desc: {
            en: "Anyone can draw a green tick or copy a logo inside a web page. A seal on the page proves nothing.",
            hi: "कोई भी वेब पेज पर हरा टिक या लोगो लगा सकता है। पेज पर लगी मुहर कुछ साबित नहीं करती।"
          },
          tip: {
            en: "Trust the domain in the address bar, not the logos on the page.",
            hi: "पेज के लोगो पर नहीं, पते के डोमेन पर भरोसा करें।"
          }
        },
        {
          badge: "RED FLAG #4",
          title: { en: "Fee trap: asks for ₹10 and UPI PIN / OTP", hi: "पैसे का जाल: ₹10 और UPI PIN / OTP" },
          desc: {
            en: "Real FASTag KYC never asks for a UPI PIN or OTP. A small “₹10 fee” is bait to get your payment details.",
            hi: "असली FASTag KYC कभी UPI PIN या OTP नहीं माँगता। छोटा “₹10 शुल्क” आपकी पेमेंट जानकारी लेने का जाल है।"
          },
          tip: {
            en: "Never enter your UPI PIN or OTP to “receive” money or to pay a fee on a link.",
            hi: "पैसे लेने या लिंक पर शुल्क देने के लिए अपना UPI PIN या OTP कभी दर्ज न करें।"
          }
        },
        {
          badge: "RED FLAG #5",
          title: { en: "Forwarded WhatsApp message", hi: "फॉरवर्ड किया WhatsApp संदेश" },
          desc: {
            en: "The message says “pending KYC” and “blocked in 24 hours” to add panic. It hides the risky .xyz link inside a forward.",
            hi: "संदेश में “KYC बाकी है” और “24 घंटे में बंद” लिखकर डर बढ़ाया गया है। खतरनाक .xyz लिंक फॉरवर्ड में छिपा है।"
          },
          tip: {
            en: "Never tap links in forwarded messages. Open the official app instead.",
            hi: "फॉरवर्ड संदेश के लिंक पर टैप न करें। असली ऐप खोलें।"
          }
        }
      ]
    },

    vtu: {
      urlHtml: 'https://<mark>scholarships-vtu-nic.top</mark>/apply-now',
      pageHtml: `
        <div class="mock-brandrow">
          <div class="mock-logo">🇮🇳 VTU / NSP <span>Scholarship 2026</span></div>
          <span class="mock-seal">✦ Govt of India Approved <button type="button" class="pin" data-flag="2" aria-label="Red flag 2">2</button></span>
        </div>
        <div class="mock-banner">⏰ Last date today! Apply before <b>11:59 PM</b> or lose your scholarship.
          <button type="button" class="pin floating" data-flag="3" aria-label="Red flag 3">3</button>
        </div>
        <div class="mock-formbox">
          <h3>Scholarship Application</h3>
          <p class="mock-sub">Fill your details to receive ₹25,000.</p>
          <div class="mock-field"><label>Aadhaar number</label><input type="text" value="XXXX XXXX 4821" readonly /></div>
          <div class="mock-field"><label>Bank account + OTP</label><input type="password" value="••••••" readonly /></div>
          <div class="mock-fee-row">Pay <b>₹250 processing fee</b> to submit
            <button type="button" class="pin" data-flag="4" aria-label="Red flag 4">4</button>
          </div>
          <button type="button" class="mock-submit">Pay ₹250 &amp; Submit</button>
          <div class="mock-footer-link"><span>Help</span><span>Privacy</span><span>Terms</span></div>
        </div>`,
      waHtml: `Congrats! Your scholarship of ₹25,000 is approved. Pay ₹250 fee today: scholarships-vtu-nic.top/apply-now`,
      flags: [
        {
          badge: "RED FLAG #1",
          title: { en: "The “-nic” trick in the domain", hi: "डोमेन में “-nic” का जाल" },
          desc: {
            en: "The name has “nic” to look like nic.in, but the real ending is .top. The official site is scholarships.gov.in.",
            hi: "नाम में “nic” है ताकि यह nic.in जैसा लगे, लेकिन असली अंत .top है। असली साइट scholarships.gov.in है।"
          },
          tip: {
            en: "Only .gov.in belongs to the government. A name with “nic” is not a gov site.",
            hi: "सिर्फ .gov.in सरकार का होता है। नाम में “nic” होने से साइट सरकारी नहीं बनती।"
          }
        },
        {
          badge: "RED FLAG #2",
          title: { en: "Copied government emblem", hi: "नकल किया गया सरकारी निशान" },
          desc: {
            en: "A copied emblem and “Govt of India Approved” badge create false trust. Scammers paste these on any page.",
            hi: "नकल किया निशान और “Govt of India Approved” लिखा बैज झूठा भरोसा देते हैं। ठग इन्हें किसी भी पेज पर लगा सकते हैं।"
          },
          tip: {
            en: "A logo is not proof. Check the domain first.",
            hi: "लोगो सबूत नहीं है। पहले डोमेन जाँचें।"
          }
        },
        {
          badge: "RED FLAG #3",
          title: { en: "Deadline pressure: “last date today”", hi: "समय का दबाव: “आज आखिरी दिन”" },
          desc: {
            en: "The page says you will lose the scholarship today. This panic makes you skip checks.",
            hi: "पेज कहता है आज स्कॉलरशिप छूट जाएगी। इस डर से आप जाँच करना भूल जाते हैं।"
          },
          tip: {
            en: "Real portals give clear dates on official sites. Check there, not on a link.",
            hi: "असली सरकारी साइट पर तारीख साफ लिखी होती है। वहाँ जाँचें, लिंक पर नहीं।"
          }
        },
        {
          badge: "RED FLAG #4",
          title: { en: "Fee trap: ₹250 + Aadhaar + OTP", hi: "पैसे का जाल: ₹250 + आधार + OTP" },
          desc: {
            en: "Government scholarships never ask for a processing fee. The form also wants Aadhaar and OTP, which can empty your bank account.",
            hi: "सरकारी स्कॉलरशिप कभी प्रोसेसिंग शुल्क नहीं माँगती। फॉर्म आधार और OTP भी माँगता है, जिससे बैंक खाता खाली हो सकता है।"
          },
          tip: {
            en: "Never share OTP. No real scholarship asks you to pay to receive money.",
            hi: "OTP कभी साझा न करें। पैसे पाने के लिए असली स्कॉलरशिप शुल्क नहीं मांगती।"
          }
        },
        {
          badge: "RED FLAG #5",
          title: { en: "“Scholarship approved” WhatsApp bait", hi: "“स्कॉलरशिप मंजूर” वाला WhatsApp जाल" },
          desc: {
            en: "The forward promises ₹25,000 already approved. This joy makes you pay the ₹250 fee without thinking.",
            hi: "फॉरवर्ड में ₹25,000 मंजूर होने की बात कही गई है। इस खुशी में आप बिना सोचे ₹250 दे देते हैं।"
          },
          tip: {
            en: "Check scholarship status only on scholarships.gov.in or your college office.",
            hi: "स्कॉलरशिप की स्थिति सिर्फ scholarships.gov.in या कॉलेज ऑफिस से जाँचें।"
          }
        }
      ]
    }
  };

  // =========================================================
  // DOM
  // =========================================================
  const $ = (id) => document.getElementById(id);
  const els = {
    modeBtns: document.querySelectorAll(".mode-btn"),
    modePanels: document.querySelectorAll(".mode-panel"),
    scanForm: $("scanForm"),
    urlInput: $("urlInput"),
    urlPrefix: $("urlPrefix"),
    clearUrlBtn: $("clearUrlBtn"),
    demoBtns: document.querySelectorAll(".demo-btn"),
    scanProgress: $("scanProgress"),
    scanProgressFill: $("scanProgressFill"),
    scanStepLabel: $("scanStepLabel"),

    tTotal: $("tTotal"),
    tDanger: $("tDanger"),
    tWarn: $("tWarn"),
    tSafe: $("tSafe"),
    tLast: $("tLast"),

    verdictCard: $("verdictCard"),
    verdictPill: $("verdictPill"),
    gaugeArc: $("gaugeArc"),
    riskScore: $("riskScore"),
    verdictTitle: $("verdictTitle"),
    verdictDesc: $("verdictDesc"),
    trueHost: $("trueHost"),
    actionCard: $("actionCard"),
    officialTag: $("officialTag"),
    adviceList: $("adviceList"),
    weightsSummary: $("weightsSummary"),
    weightSegs: document.querySelectorAll(".weight-seg"),
    pillarList: $("pillarList"),
    historyList: $("historyList"),
    clearHistoryBtn: $("clearHistoryBtn"),

    scenarioBtns: document.querySelectorAll(".scenario-btn"),
    mockStage: $("mockStage"),
    langSelect: $("langSelect"),
    cluesLabel: $("cluesLabel"),
    cluesCount: $("cluesCount"),
    cluesFill: $("cluesFill"),
    flagBox: $("flagBox"),
    flagBadge: $("flagBadge"),
    flagTitle: $("flagTitle"),
    flagDesc: $("flagDesc"),
    flagTip: $("flagTip"),
    revealAllBtn: $("revealAllBtn"),
    resetTrainerBtn: $("resetTrainerBtn")
  };

  // =========================================================
  // MODE SWITCH
  // =========================================================
  els.modeBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.dataset.mode;
      els.modeBtns.forEach((b) => b.classList.toggle("active", b === btn));
      els.modePanels.forEach((p) => p.classList.toggle("active", p.id === `mode-${mode}`));
    });
  });

  // =========================================================
  // HISTORY + TELEMETRY
  // =========================================================
  let history = [];
  try {
    history = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    if (!Array.isArray(history)) history = [];
  } catch (e) {
    history = [];
  }

  function saveHistory(entry) {
    history = [entry, ...history.filter((h) => h.url !== entry.url)].slice(0, 8);
    try {
      localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
    } catch (e) {
      // storage full or blocked: keep in memory only
    }
  }

  function renderHistory() {
    if (!history.length) {
      els.historyList.innerHTML = `<div class="empty-note">No scans yet.</div>`;
      return;
    }
    els.historyList.innerHTML = history
      .map(
        (h, i) => `
        <button type="button" class="history-item" data-idx="${i}" title="${escapeHtml(h.url)}">
          <span class="history-url">${escapeHtml(h.url)}</span>
          <span class="history-score ${h.level}">${h.risk}/100 · ${h.level.toUpperCase()}</span>
        </button>`
      )
      .join("");
    els.historyList.querySelectorAll(".history-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = history[Number(btn.dataset.idx)];
        if (item) {
          els.urlInput.value = item.url;
          updatePrefix();
          runScan(item.url, false);
        }
      });
    });
  }

  function renderTelemetry() {
    const total = history.length;
    const danger = history.filter((h) => h.level === "danger").length;
    const warn = history.filter((h) => h.level === "warn").length;
    const safe = history.filter((h) => h.level === "safe").length;
    els.tTotal.textContent = String(total);
    els.tDanger.textContent = String(danger);
    els.tWarn.textContent = String(warn);
    els.tSafe.textContent = String(safe);
    els.tLast.textContent = total ? `${history[0].risk}/100` : "—";
  }

  els.clearHistoryBtn.addEventListener("click", () => {
    history = [];
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch (e) {
      // ignore
    }
    renderHistory();
    renderTelemetry();
  });

  // =========================================================
  // SCANNER
  // =========================================================
  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function updatePrefix() {
    const v = els.urlInput.value.trim().toLowerCase();
    if (v.startsWith("http://")) {
      els.urlPrefix.textContent = "HTTP://";
      els.urlPrefix.style.color = "var(--red)";
    } else if (v.startsWith("https://")) {
      els.urlPrefix.textContent = "HTTPS://";
      els.urlPrefix.style.color = "var(--teal)";
    } else {
      els.urlPrefix.textContent = "URL://";
      els.urlPrefix.style.color = "var(--brand-dark)";
    }
  }

  els.urlInput.addEventListener("input", updatePrefix);
  els.clearUrlBtn.addEventListener("click", () => {
    els.urlInput.value = "";
    updatePrefix();
    els.urlInput.focus();
  });
  els.scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(els.urlInput.value, true);
  });
  els.demoBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      els.urlInput.value = btn.dataset.url;
      updatePrefix();
      runScan(btn.dataset.url, true);
    });
  });

  const ARC_LEN = 282.74;
  let scanTimer = null;

  function renderResult(result) {
    // Verdict
    els.verdictCard.classList.remove("status-safe", "status-warn", "status-danger");
    els.verdictCard.classList.add(`status-${result.level}`);
    els.verdictPill.className = `pill ${result.level}`;
    els.verdictPill.textContent = result.label;
    els.riskScore.textContent = String(result.risk);
    els.verdictTitle.textContent = result.title;
    els.verdictDesc.textContent = result.desc;
    els.trueHost.textContent = result.host;
    els.gaugeArc.style.strokeDashoffset = (ARC_LEN * (1 - result.risk / 100)).toFixed(2);

    // Action card
    els.adviceList.innerHTML = result.advice.map((a) => `<li>${escapeHtml(a)}</li>`).join("");
    if (result.official) {
      els.officialTag.hidden = false;
      els.officialTag.textContent = `Official site: ${result.official.url}`;
    } else {
      els.officialTag.hidden = true;
    }

    // Weightage summary + segments
    els.weightsSummary.textContent = `Total ${result.risk} / 100`;
    els.weightSegs.forEach((seg) => {
      const p = result.pillars.find((x) => x.key === seg.dataset.p);
      seg.classList.remove("ok", "warn", "danger");
      seg.classList.add(p.state);
      seg.querySelector("i").style.width = `${p.raw}%`;
      seg.title = `${p.label}: ${p.points} of ${p.max} points`;
    });

    // Pillars
    els.pillarList.innerHTML = result.pillars
      .map(
        (p) => `
      <div class="pillar-row ${p.state}">
        <div class="pillar-head">
          <div class="pillar-name">
            <span class="pillar-id">P${p.num}</span>
            <div><strong>${escapeHtml(p.label)}</strong><small>${p.weight}% of score</small></div>
          </div>
          <div class="pillar-pts"><strong>${p.points}</strong><span>/ ${p.max} pts</span></div>
        </div>
        <div class="pillar-bar"><span style="width: ${p.raw}%"></span></div>
        <p class="pillar-text">${escapeHtml(p.text)}</p>
      </div>`
      )
      .join("");
  }

  function renderInvalid() {
    els.verdictCard.classList.remove("status-safe", "status-danger");
    els.verdictCard.classList.add("status-warn");
    els.verdictPill.className = "pill warn";
    els.verdictPill.textContent = "INVALID LINK";
    els.verdictTitle.textContent = "Could not read this link";
    els.verdictDesc.textContent = "Enter a full website address, for example https://example.com or sbi-kyc.xyz.";
    els.trueHost.textContent = "—";
    els.riskScore.textContent = "--";
    els.gaugeArc.style.strokeDashoffset = ARC_LEN.toFixed(2);
  }

  function runScan(raw, animate) {
    if (scanTimer) clearTimeout(scanTimer);
    const result = Engine.scoreUrl(raw);
    if (!result) {
      els.scanProgress.hidden = true;
      renderInvalid();
      return;
    }

    const finish = () => {
      els.scanProgress.hidden = true;
      renderResult(result);
      saveHistory({
        url: result.raw,
        host: result.registrableDomain,
        risk: result.risk,
        level: result.level
      });
      renderHistory();
      renderTelemetry();
    };

    if (!animate) {
      finish();
      return;
    }

    const steps = [
      "Pillar 1 · checking domain and look-alike words...",
      "Pillar 2 · checking HTTPS and domain ending...",
      "Pillar 3 · checking form traps in the link...",
      "Pillar 4 · checking panic and fee words...",
      "Pillar 5 · checking for stuffed search words...",
      "Pillar 6 · checking for hidden redirects and cloaking..."
    ];
    let i = 0;
    els.scanProgress.hidden = false;
    els.scanStepLabel.textContent = steps[0];
    els.scanProgressFill.style.width = `${100 / steps.length}%`;
    scanTimer = setTimeout(function tick() {
      i += 1;
      if (i < steps.length) {
        els.scanStepLabel.textContent = steps[i];
        els.scanProgressFill.style.width = `${((i + 1) / steps.length) * 100}%`;
        scanTimer = setTimeout(tick, 150);
      } else {
        finish();
      }
    }, 150);
  }

  // =========================================================
  // TRAINER
  // =========================================================
  const trainerState = {
    scenario: "fastag",
    found: { fastag: new Set(), vtu: new Set() },
    activeFlag: null,
    lang: "en"
  };

  function currentScenario() {
    return TRAINER[trainerState.scenario];
  }

  function renderScenario() {
    const sc = currentScenario();
    els.mockStage.innerHTML = `
      <div class="mock-browser">
        <div class="mock-chrome">
          <span class="mock-dot r"></span><span class="mock-dot y"></span><span class="mock-dot g"></span>
          <div class="mock-urlbar">
            <span class="mock-lock">🔒</span>
            <span class="url-text">${sc.urlHtml}</span>
            <button type="button" class="pin" data-flag="1" aria-label="Red flag 1">1</button>
          </div>
        </div>
        <div class="mock-page">${sc.pageHtml}</div>
      </div>
      <div class="mock-wa">
        <div class="mock-wa-head">WhatsApp · Forwarded message</div>
        <p>${escapeHtml(sc.waHtml)}</p>
        <button type="button" class="pin" data-flag="5" aria-label="Red flag 5">5</button>
      </div>`;

    els.mockStage.querySelectorAll(".pin").forEach((pin) => {
      pin.addEventListener("click", () => spotFlag(Number(pin.dataset.flag)));
    });

    const found = trainerState.found[trainerState.scenario];
    syncTrainerUI();
    if (trainerState.activeFlag) {
      showFlag(trainerState.activeFlag);
    } else if (found.size === 5) {
      showAllDone();
    } else {
      showIdle();
    }
  }

  function syncTrainerUI() {
    const found = trainerState.found[trainerState.scenario];
    const lang = trainerState.lang;
    els.mockStage.querySelectorAll(".pin[data-flag]").forEach((pin) => {
      pin.classList.toggle("found", found.has(Number(pin.dataset.flag)));
    });
    els.cluesCount.textContent = `${found.size} / 5`;
    els.cluesFill.style.width = `${(found.size / 5) * 100}%`;
    els.cluesLabel.textContent = lang === "hi" ? "मिले संकेत" : "Clues spotted";
    els.revealAllBtn.textContent = lang === "hi" ? "सभी दिखाएँ" : "Reveal all";
    els.resetTrainerBtn.textContent = lang === "hi" ? "फिर से शुरू" : "Reset";
    els.flagBox.classList.toggle("all-done", found.size === 5);
  }

  function showIdle() {
    const hi = trainerState.lang === "hi";
    els.flagBadge.className = "flag-badge";
    els.flagBadge.textContent = hi ? "तैयार" : "READY";
    els.flagTitle.textContent = hi ? "किसी भी नंबर वाले पिन पर क्लिक करें" : "Click any numbered pin";
    els.flagDesc.textContent = hi
      ? "हर पिन नकली पेज का एक जाल दिखाता है।"
      : "Each pin shows one trick that scammers use on fake pages.";
    els.flagTip.textContent = "";
  }

  function showAllDone() {
    const hi = trainerState.lang === "hi";
    els.flagBadge.className = "flag-badge found";
    els.flagBadge.textContent = hi ? "पूरा हुआ" : "ALL DONE";
    els.flagTitle.textContent = hi ? "शाबाश! आपने सभी 5 संकेत पकड़े" : "Well done! You spotted all 5 red flags";
    els.flagDesc.textContent = hi
      ? "याद रखें: भुगतान से पहले डोमेन जाँचें और OTP या UPI PIN कभी साझा न करें।"
      : "Remember: check the domain before you pay, and never share your OTP or UPI PIN.";
    els.flagTip.textContent = hi ? "संदेह हो तो 1930 पर कॉल करें।" : "When in doubt, call 1930.";
  }

  function showFlag(num) {
    const sc = currentScenario();
    const flag = sc.flags[num - 1];
    if (!flag) return;
    const lang = trainerState.lang;
    const found = trainerState.found[trainerState.scenario];
    els.flagBox.classList.toggle("all-done", found.size === 5);
    els.flagBadge.className = "flag-badge found";
    els.flagBadge.textContent = flag.badge;
    els.flagTitle.textContent = flag.title[lang];
    els.flagDesc.textContent = flag.desc[lang];
    els.flagTip.textContent = flag.tip[lang];
  }

  function spotFlag(num) {
    const found = trainerState.found[trainerState.scenario];
    found.add(num);
    trainerState.activeFlag = num;
    syncTrainerUI();
    showFlag(num);
  }

  els.scenarioBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      trainerState.scenario = btn.dataset.scenario;
      trainerState.activeFlag = null;
      els.scenarioBtns.forEach((b) => b.classList.toggle("active", b === btn));
      renderScenario();
    });
  });

  els.revealAllBtn.addEventListener("click", () => {
    const found = trainerState.found[trainerState.scenario];
    for (let n = 1; n <= 5; n++) found.add(n);
    trainerState.activeFlag = null;
    syncTrainerUI();
    showAllDone();
  });

  els.resetTrainerBtn.addEventListener("click", () => {
    trainerState.found[trainerState.scenario] = new Set();
    trainerState.activeFlag = null;
    syncTrainerUI();
    showIdle();
  });

  els.langSelect.addEventListener("change", () => {
    trainerState.lang = els.langSelect.value;
    syncTrainerUI();
    if (trainerState.activeFlag) {
      showFlag(trainerState.activeFlag);
    } else if (trainerState.found[trainerState.scenario].size === 5) {
      showAllDone();
    } else {
      showIdle();
    }
  });

  // =========================================================
  // INIT
  // =========================================================
  renderHistory();
  renderTelemetry();
  renderScenario();
})();
