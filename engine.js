/* ScamShield AI - transparent rule-based analysis engine.
   Pure functions, no network access, no DOM. Nothing is ever fetched or opened. */
(function (root) {
  'use strict';
  const SHORT = ['bit.ly','tinyurl.com','t.co','goo.gl','is.gd','cutt.ly','rb.gy','ow.ly','shorturl.at','tiny.cc','rebrand.ly'];
  const TLDS = ['xyz','top','click','tk','ml','gq','cf','work','zip','link','icu','monster','buzz'];
  const BRANDS = { paytm:'paytm.com', phonepe:'phonepe.com', gpay:'pay.google.com', sbi:'sbi.co.in', hdfc:'hdfcbank.com',
    icici:'icicibank.com', amazon:'amazon.in', paypal:'paypal.com', netflix:'netflix.com', irctc:'irctc.co.in', google:'google.com', microsoft:'microsoft.com' };
  const KW = ['login','verify','kyc','secure','update','account','bank','wallet','reward','claim','refund','suspend','confirm','otp','free','gift','prize','password'];
  const classify = s => (s >= 55 ? 'HIGH RISK' : s >= 25 ? 'SUSPICIOUS' : 'SAFE');
  const DISCLAIMER = 'This is a preliminary indicator from simple rules, not a verified AI prediction or proof of fraud. A low score is never a guarantee of safety.';

  function recs(cls, tips) {
    const base = cls === 'HIGH RISK'
      ? ['Do not click links, call numbers or reply to this content.', 'Contact the company only through its official app or the number printed on your card.']
      : cls === 'SUSPICIOUS'
      ? ['Pause and verify before acting. Do not click links yet.', 'Check the sender through an official channel you already trust.']
      : ['No known warning signs were found, but stay careful.', 'If anything still feels odd, verify through an official channel.'];
    return base.concat([...new Set(tips)], ['Never share OTPs, UPI PINs, passwords or card details with anyone.']);
  }

  function analyzeURL(raw) {
    raw = (raw || '').trim();
    if (!raw) return { error: 'Please enter a URL to analyze.' };
    if (raw.length > 2000) return { error: 'That URL is too long (maximum 2000 characters).' };
    if (/\s/.test(raw)) return { error: 'A URL cannot contain spaces. Paste one link at a time.' };
    if (/^(javascript|data|file|ftp|vbscript):/i.test(raw)) return { error: 'Only http:// and https:// links can be analyzed.' };
    const hasScheme = /^https?:\/\//i.test(raw);
    let u;
    try { u = new URL(hasScheme ? raw : 'http://' + raw); } catch (e) { return { error: 'This does not look like a valid URL. Example: https://example.com/page' }; }
    const host = u.hostname.toLowerCase();
    if (!host.includes('.') && !host.startsWith('[')) return { error: 'This does not look like a valid web address (no domain found).' };
    const ind = [];
    const add = (id, label, weight, detail, tip) => ind.push({ id, label, weight, detail, tip });
    const tokens = host.split(/[.-]/);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) add('ip', 'IP address instead of a domain name', 30, 'Genuine services almost always use a domain name, not a raw IP address.', 'Never enter details on a site that uses a raw IP address.');
    if (SHORT.includes(host)) add('short', 'URL shortener', 20, 'Shortened links hide the real destination.', 'Ask the sender for the full link before trusting a shortened one.');
    if (hasScheme && u.protocol === 'http:') add('http', 'Not using HTTPS', 10, 'The connection is not encrypted. Note that HTTPS alone does not make a site safe.', 'Avoid entering any personal data on non-HTTPS pages.');
    if (/@/.test(u.href.replace(/^https?:\/\//i, '').split('/')[0]) || /@/.test(raw.replace(/^https?:\/\//i, '').split('/')[0])) add('at', 'Contains an @ symbol before the domain', 20, 'Text before @ can disguise the real destination.', '');
    if (host.includes('xn--') || /[^\x00-\x7F]/.test(raw)) add('uni', 'Unusual or look-alike characters', 25, 'Non-standard characters can imitate well-known domains.', 'Type the official website address yourself instead.');
    const subs = host.split('.').length - 2;
    if (subs >= 3) add('sub', 'Many subdomains (' + subs + ')', 10, 'Long subdomain chains are used to make fake pages look official.', '');
    if ((host.match(/-/g) || []).length >= 2) add('hyph', 'Several hyphens in the domain', 10, 'Domains like "bank-kyc-update" are common in scam sites.', '');
    const tld = host.split('.').pop();
    if (TLDS.includes(tld)) add('tld', 'Domain ending ".' + tld + '" is often abused', 15, 'Some cheap domain endings are frequently used in scam campaigns.', '');
    const hit = KW.filter(k => (host + u.pathname).toLowerCase().includes(k));
    if (hit.length) add('kw', 'Suspicious keywords: ' + hit.slice(0, 5).join(', '), Math.min(32, hit.length * 8), 'Words that pressure you to log in, verify or claim something.', 'Be careful with links that ask you to verify, update or claim.');
    for (const b in BRANDS) {
      const d = BRANDS[b];
      if (tokens.some(t => t === b || (b.length > 4 && t.includes(b))) && !(host === d || host.endsWith('.' + d) || (b === 'amazon' && /(^|\.)amazon\.(com|in)$/.test(host)))) {
        add('brand', 'Possible impersonation of "' + b + '"', 30, 'The name appears in the domain, but the domain is not the official ' + d + '.', 'Open the official app or type the official address yourself.'); break;
      }
    }
    if (raw.length > 75) add('len', 'Very long URL', 5, 'Long links can bury the real destination.', '');
    const score = Math.min(100, ind.reduce((a, i) => a + i.weight, 0));
    const cls = classify(score);
    return { type: 'url', score, cls, host, indicators: ind, recs: recs(cls, ind.map(i => i.tip).filter(Boolean)), disclaimer: DISCLAIMER };
  }

  const RULES = [
    { id:'urgency', cat:'Urgency', w:18, re:/\b(urgent(ly)?|immediately|right away|act now|asap|last chance|final notice|expires? (today|soon|in)|within \d+\s*(hours?|hrs?|minutes?|mins?)|today only)\b/gi, detail:'Scammers rush you so you act before thinking.', tip:'Real organisations rarely demand action within minutes.' },
    { id:'threat', cat:'Threat', w:15, re:/\b(account|card|sim|number|service)\b.{0,25}\b(blocked|suspended|closed|deactivated|terminated|locked)\b|legal action|arrest|penalty/gi, detail:'Threats of blocking or punishment create fear.', tip:'Call the official helpline yourself to check any account threat.' },
    { id:'reward', cat:'Fake reward', w:25, re:/\b(congratulations|you('ve| have)? (won|been selected)|winner|lottery|prize|cashback|reward points?|free gift|claim (now|your|reward)|lucky draw)\b/gi, detail:'Unexpected prizes are a classic bait.', tip:'You cannot win a contest you never entered.' },
    { id:'otp', cat:'OTP / PIN request', w:30, re:/\b(share|send|tell|give|enter|provide|forward|read out)\b.{0,30}\b(otp|pin|cvv|password|passcode)\b|\b(otp|pin|cvv|passcode)\b.{0,15}\b(share|send|tell|provide)\b/gi, detail:'Asking for an OTP, PIN or password is a major red flag.', tip:'No bank or UPI app will ever ask for your OTP or PIN.' },
    { id:'pay', cat:'Payment demand', w:22, re:/\b(pay|send|transfer|deposit|remit)\b.{0,30}(₹|rs\.?\s?\d|inr|\$|fee|upi|amount|charges)|processing fee|registration fee|upi (id|pin)|collect request|scan (the )?qr|refund/gi, detail:'Requests to pay a fee, send money or approve a UPI collect request.', tip:'You never need to enter a UPI PIN to receive money.' },
    { id:'imp', cat:'Impersonation', w:15, re:/\b(sbi|hdfc|icici|axis bank|paytm|phonepe|gpay|google pay|amazon|flipkart|income tax|rbi|irctc|customer care|support team|helpdesk|kyc|police|cbi|courier|fedex|dhl|microsoft|bank)\b/gi, detail:'Mentions a trusted brand or authority. Scammers pretend to be them.', tip:'Check the sender through the official app or website.' },
    { id:'sens', cat:'Sensitive info request', w:25, re:/\b(password|card number|cvv|aadhaar|pan (card|number)|account number|bank details|login (details|credentials)|verify your (identity|account|details)|confirm your (identity|account|details)|security question)\b/gi, detail:'Asks for private or account information.', tip:'Legitimate companies do not ask for passwords or card details by message.' },
    { id:'greet', cat:'Generic greeting', w:10, only:'email', re:/\bdear (customer|user|member|account holder|sir|madam|valued)\b/gi, detail:'Impersonal greetings are common in mass phishing.', tip:'' },
    { id:'attach', cat:'Risky attachment', w:8, only:'email', re:/\b(see|open|download|view)\b.{0,15}\b(attached|attachment|invoice|document)\b|\.(exe|zip|scr|apk)\b/gi, detail:'Unexpected attachments can carry malware.', tip:'Do not open unexpected attachments.' },
    { id:'click', cat:'Click prompt', w:8, re:/\b(click|tap|open) (here|the link|below)\b|\bclick (on )?the link\b/gi, detail:'Pushes you to click straight away.', tip:'' }
  ];
  const URLRE = /(https?:\/\/[^\s<>"')]+|www\.[^\s<>"')]+|\b(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd)\/\S+)/gi;

  function analyzeText(text, type) {
    text = (text || '').trim();
    if (!text) return { error: 'Please paste the ' + (type === 'email' ? 'email' : 'SMS') + ' text to analyze.' };
    if (text.length < 10) return { error: 'The text is too short to analyze. Paste the full message.' };
    if (text.length > 5000) return { error: 'The text is too long (maximum 5000 characters).' };
    const neutral = text.replace(/\b(do not|don't|never|not)\s+(share|disclose|give|tell)[^.\n]*/gi, m => ' '.repeat(m.length));
    const ind = [], ranges = [], tips = [];
    for (const r of RULES) {
      if (r.only && r.only !== type) continue;
      const re = new RegExp(r.re.source, 'gi'); let m, found = [];
      while ((m = re.exec(neutral))) { found.push(m[0]); ranges.push([m.index, m.index + m[0].length, r.cat]); if (m[0].length === 0) re.lastIndex++; }
      if (found.length) { ind.push({ id: r.id, label: r.cat, weight: r.w, detail: r.detail, matches: [...new Set(found.map(s => s.trim()))].slice(0, 4) }); if (r.tip) tips.push(r.tip); }
    }
    let m; const links = [];
    const lre = new RegExp(URLRE.source, 'gi');
    while ((m = lre.exec(text))) { const l = m[0].replace(/[.,;!?]+$/, ''); links.push(l); ranges.push([m.index, m.index + l.length, 'Link']); }
    let worst = null;
    for (const l of links) { const r = analyzeURL(l); if (!r.error && (!worst || r.score > worst.score)) worst = r; }
    if (worst) {
      ind.push({ id: 'link', label: 'Contains a link' + (worst.score >= 25 ? ' that looks suspicious' : ''), weight: 5 + Math.min(25, Math.round(worst.score * 0.5)),
        detail: worst.indicators.length ? 'Link checks: ' + worst.indicators.map(i => i.label).join('; ') + '.' : 'No known warning signs in the link itself.', matches: links.slice(0, 3) });
      tips.push('Do not tap links in unexpected messages. Type the official address yourself.');
    }
    let score = ind.reduce((a, i) => a + i.weight, 0);
    if (ind.length >= 4) { score += 10; ind.push({ id: 'combo', label: 'Several warning signs together', weight: 10, detail: 'Multiple red flags in one message are a stronger signal.', matches: [] }); }
    score = Math.min(100, score);
    const cls = classify(score);
    return { type, score, cls, indicators: ind, recs: recs(cls, tips), highlighted: highlight(text, ranges), disclaimer: DISCLAIMER };
  }

  function esc(s) { return s.replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c])); }
  function highlight(text, ranges) {
    const rs = ranges.slice().sort((a, b) => a[0] - b[0]), out = []; let pos = 0;
    for (const [s, e, label] of rs) {
      if (s < pos) continue;
      out.push(esc(text.slice(pos, s)), '<mark title="' + esc(label) + '">' + esc(text.slice(s, e)) + '</mark>'); pos = e;
    }
    out.push(esc(text.slice(pos))); return out.join('');
  }

  const SAMPLES = {
    url: [
      { name: 'Safe', text: 'https://www.wikipedia.org' },
      { name: 'Suspicious', text: 'http://secure-bankverify.example/login' },
      { name: 'High risk', text: 'http://paytm-kyc-update.top/login' }
    ],
    sms: [
      { name: 'Safe', text: 'Hi, your order #1234 will be delivered tomorrow between 2 and 5 PM. Thanks for shopping with us.' },
      { name: 'Suspicious', text: 'Congratulations! You have won a cashback reward. Claim now.' },
      { name: 'High risk', text: 'URGENT: Your account will be blocked today. Update KYC at http://bank-kyc.example' }
    ],
    email: [
      { name: 'Safe', text: 'Hi team, the project meeting is moved to 3 PM tomorrow. The agenda is in the calendar invite. Thanks, Priya' },
      { name: 'Suspicious', text: 'Dear customer, your Amazon order needs attention. Please confirm your details to avoid delay.' },
      { name: 'High risk', text: 'Dear user, URGENT: your bank account will be suspended within 24 hours. Verify your identity and share your password and card number at http://sbi-secure-login.top/verify' }
    ]
  };
  root.Engine = { analyzeURL, analyzeText, classify, SAMPLES, esc };
  if (typeof module !== 'undefined') module.exports = root.Engine;
})(typeof window !== 'undefined' ? window : globalThis);
