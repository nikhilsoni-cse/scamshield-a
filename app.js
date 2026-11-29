(function () {
  'use strict';
  const E = window.Engine, $ = (s, r = document) => r.querySelector(s), esc = E.esc;
  const KEY = 'scamshield_history_v1';
  const P = { dash:'<path d="M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z"/>', url:'<path d="M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/>', sms:'<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>', email:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>', history:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', tips:'<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10c1 1 1 2 1 3h6c0-1 0-2 1-3a6 6 0 0 0-4-10z"/>', shield:'<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>', alert:'<path d="M12 3 2 20h20zM12 10v4M12 17v.5"/>', stop:'<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>', scan:'<path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16"/>' };
  const ic = n => '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + P[n] + '</svg>';
  const NAV = [['dashboard','Dashboard','dash'],['url','URL Scanner','url'],['sms','SMS Scanner','sms'],['email','Email Scanner','email'],['history','Scan History','history'],['tips','Security Tips','tips']];
  const CFG = {
    url: { title:'URL Scanner', sub:'Paste a link you are unsure about. The link is only read as text. It is never opened or contacted.', ph:'https://example.com/login' },
    sms: { title:'SMS Scanner', sub:'Paste a suspicious text message to check for urgency, fake rewards, OTP requests and risky links.', ph:'Paste the SMS here...' },
    email:{ title:'Email Scanner', sub:'Paste the email body to check for phishing language, impersonation and requests for sensitive data.', ph:'Paste the email text here...' }
  };
  const color = c => c === 'SAFE' ? '#22c55e' : c === 'SUSPICIOUS' ? '#f59e0b' : '#ef4444';
  const bcls = c => c === 'HIGH RISK' ? 'HIGH' : c;
  const store = {
    get() { try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch (e) { return []; } },
    set(a) { try { localStorage.setItem(KEY, JSON.stringify(a.slice(0, 50))); return true; } catch (e) { toast('Could not save history in this browser.'); return false; } }
  };
  let tt; function toast(m) { const t = $('#toast'); t.textContent = m; t.classList.add('on'); clearTimeout(tt); tt = setTimeout(() => t.classList.remove('on'), 2600); }
  const fmt = ts => new Date(ts).toLocaleString([], { day:'2-digit', month:'short', hour:'2-digit', minute:'2-digit' });
  const TYPE = { url:'URL', sms:'SMS', email:'Email' };

  function save(type, r, preview) {
    const h = store.get(); h.unshift({ id: Date.now() + Math.random(), ts: Date.now(), type, score: r.score, cls: r.cls, preview: preview.slice(0, 70) }); store.set(h);
  }

  /* ---------- views ---------- */
  function buildScanners() {
    for (const t of ['url', 'sms', 'email']) {
      const c = CFG[t];
      $('#view-' + t).innerHTML = '<h1>' + c.title + '</h1><p class="sub">' + c.sub + '</p><div class="glass">' +
        (t === 'url' ? '<input type="text" id="in-url" placeholder="' + c.ph + '" maxlength="2000" autocomplete="off" spellcheck="false" aria-label="URL to analyze">'
          : '<textarea id="in-' + t + '" placeholder="' + c.ph + '" maxlength="5000" aria-label="' + c.title + ' input"></textarea>') +
        '<div class="row"><button class="btn pri" data-scan="' + t + '">Analyze</button><button class="btn" data-clear="' + t + '">Clear</button>' +
        '<span class="label">Try a sample:</span>' + E.SAMPLES[t].map((s, i) => '<button class="chip ' + s.name.split(' ')[0] + '" data-sample="' + t + ':' + i + '">' + s.name + '</button>').join('') +
        '</div></div><div class="result" id="out-' + t + '" aria-live="polite"></div>';
    }
  }

  function renderResult(r, t, input) {
    const col = color(r.cls), C = 2 * Math.PI * 54;
    const ind = r.indicators.length ? '<ul class="ind">' + r.indicators.map(i =>
      '<li><div class="h"><span>' + esc(i.label) + '</span><span class="w">+' + i.weight + '</span></div><p>' + esc(i.detail) + '</p>' +
      (i.matches && i.matches.length ? '<p>Found: ' + i.matches.map(m => '<mark>' + esc(m) + '</mark>').join(' ') + '</p>' : '') +
      '<div class="bar"><i style="width:' + Math.min(100, i.weight * 3) + '%"></i></div></li>').join('') + '</ul>'
      : '<p class="sub" style="margin-top:8px">No known warning signs were found by these rules. That does not prove it is safe.</p>';
    const head = r.cls === 'SAFE' ? 'No known warning signs found' : r.cls === 'SUSPICIOUS' ? 'Some warning signs found' : 'Many strong warning signs found';
    return '<div class="glass"><div class="verdict"><div class="gauge"><svg viewBox="0 0 120 120"><circle class="bg" cx="60" cy="60" r="54"/><circle class="fg" cx="60" cy="60" r="54" stroke="' + col + '" stroke-dasharray="' + C + '" stroke-dashoffset="' + C + '" data-off="' + C * (1 - r.score / 100) + '"/></svg><div><b>' + r.score + '</b><span>out of 100</span></div></div>' +
      '<div><span class="badge ' + bcls(r.cls) + '">' + r.cls + '</span><h2 style="margin-top:10px">' + head + '</h2><p class="sub" style="margin:0">' + (t === 'url' ? 'Checked: ' + esc(r.host) : 'Checked ' + input.length + ' characters.') + ' Preliminary indicator only.</p></div></div></div>' +
      '<div class="res-grid"><div class="glass"><h2>Why this result? (AI-style explanation from rules)</h2>' + ind +
      (r.highlighted ? '<h2 style="margin-top:18px">Highlighted warning signs</h2><div class="quote">' + r.highlighted + '</div>' : '') + '</div>' +
      '<div class="glass"><h2>What you should do</h2><ul class="recs">' + r.recs.map(x => '<li>' + esc(x) + '</li>').join('') + '</ul><p class="disc">' + esc(r.disclaimer) + '</p></div></div>';
  }

  function scan(t) {
    const el = $('#in-' + t), out = $('#out-' + t), btn = $('[data-scan="' + t + '"]');
    const val = el.value;
    const r = t === 'url' ? E.analyzeURL(val) : E.analyzeText(val, t);
    if (r.error) { out.innerHTML = '<div class="err" role="alert">' + esc(r.error) + '</div>'; el.focus(); return; }
    btn.disabled = true; btn.textContent = 'Analyzing...';
    const steps = ['Reading the content...', 'Checking warning signs...', 'Calculating risk score...']; let i = 0;
    out.innerHTML = '<div class="glass load"><div class="spin"></div><b id="ls">' + steps[0] + '</b></div>';
    const iv = setInterval(() => { const l = $('#ls'); if (l && ++i < steps.length) l.textContent = steps[i]; }, 380);
    setTimeout(() => {
      clearInterval(iv); out.innerHTML = renderResult(r, t, val.trim());
      requestAnimationFrame(() => requestAnimationFrame(() => { const f = $('.fg', out); if (f) f.style.strokeDashoffset = f.dataset.off; }));
      save(t, r, val.trim().replace(/\s+/g, ' ')); btn.disabled = false; btn.textContent = 'Analyze';
      out.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 1150);
  }

  function dashboard() {
    const h = store.get(), n = c => h.filter(x => x.cls === c).length, tot = h.length;
    const S = n('SAFE'), U = n('SUSPICIOUS'), H = n('HIGH RISK');
    const card = (cl, ico, v, l) => '<div class="glass stat"><span class="ic-wrap">' + ic(ico).replace('class="ic"', 'class="ic ' + cl + '"') + '</span><div><b>' + v + '</b><span>' + l + '</span></div></div>';
    const C = 2 * Math.PI * 54; let off = 0;
    const seg = [[S, '#22c55e'], [U, '#f59e0b'], [H, '#ef4444']].map(([v, c]) => { const len = tot ? C * v / tot : 0, s = '<circle cx="75" cy="75" r="54" stroke="' + c + '" stroke-dasharray="' + len + ' ' + (C - len) + '" stroke-dashoffset="' + -off + '"/>'; off += len; return s; }).join('');
    const bars = ['url', 'sms', 'email'].map(t => { const v = h.filter(x => x.type === t).length; return '<div class="hbar"><span>' + TYPE[t] + '</span><div><i style="width:' + (tot ? v / tot * 100 : 0) + '%"></i></div><b>' + v + '</b></div>'; }).join('');
    const rec = h.slice(0, 5).map(x => '<div class="act"><span class="badge ' + bcls(x.cls) + '">' + x.score + '</span><div class="t"><div>' + esc(x.preview) + '</div><small>' + TYPE[x.type] + ' · ' + fmt(x.ts) + ' · ' + x.cls + '</small></div></div>').join('');
    $('#view-dashboard').innerHTML = '<h1>Welcome to ScamShield AI</h1><p class="sub">Check suspicious links, SMS and emails before you act. Your scan history stays in this browser only.</p>' +
      '<div class="grid stats">' + card('c-all', 'scan', tot, 'Total scans') + card('c-safe', 'shield', S, 'Safe scans') + card('c-sus', 'alert', U, 'Suspicious scans') + card('c-bad', 'stop', H, 'High-risk scans') + '</div>' +
      '<div class="grid two"><div class="glass"><h2>Risk breakdown</h2>' + (tot ? '<div class="donut"><svg viewBox="0 0 150 150"><circle cx="75" cy="75" r="54" stroke="rgba(255,255,255,.08)"/>' + seg + '</svg><div class="leg"><div><i style="background:#22c55e"></i>Safe: ' + S + '</div><div><i style="background:#f59e0b"></i>Suspicious: ' + U + '</div><div><i style="background:#ef4444"></i>High risk: ' + H + '</div></div></div>' : '<p class="empty">No scans yet.</p>') + '</div>' +
      '<div class="glass"><h2>Scans by type</h2>' + bars + '</div></div>' +
      '<div class="glass"><h2>Recent scan activity</h2>' + (rec || '<p class="empty">Nothing scanned yet. Try a scanner, or run the built-in sample scans.</p>') +
      '<div class="row"><button class="btn pri" data-go="url">Scan a URL</button><button class="btn" data-go="sms">Scan an SMS</button><button class="btn" data-go="email">Scan an email</button><button class="btn" data-demo>Run sample scans</button></div></div>';
    document.querySelectorAll('.stat .ic').forEach(e => e.classList.add('x'));
  }

  function history() {
    const h = store.get();
    $('#view-history').innerHTML = '<h1>Scan History</h1><p class="sub">Saved only in this browser (LocalStorage). Only a short preview of each scan is kept.</p><div class="glass">' +
      (h.length ? '<table><thead><tr><th>Date</th><th>Type</th><th>Risk score</th><th>Result</th><th>Preview</th></tr></thead><tbody>' + h.map(x => '<tr><td>' + fmt(x.ts) + '</td><td>' + TYPE[x.type] + '</td><td>' + x.score + '/100</td><td><span class="badge ' + bcls(x.cls) + '">' + x.cls + '</span></td><td class="p">' + esc(x.preview) + '</td></tr>').join('') + '</tbody></table>' : '<p class="empty">No scans saved yet.</p>') +
      '<div class="row"><button class="btn" data-clearhist ' + (h.length ? '' : 'disabled') + '>Clear history</button></div></div>';
  }

  const TIPS = [['shield', 'OTP safety', ['Never share an OTP with anyone, even someone claiming to be from your bank.', 'An OTP is only for you to type into a page you opened yourself.', 'If someone asks for an OTP on a call, hang up.']],
    ['scan', 'UPI fraud prevention', ['You never enter a UPI PIN to receive money.', 'Decline collect requests you did not expect.', 'Be wary of QR codes sent by buyers or strangers.']],
    ['email', 'Phishing awareness', ['Check the sender address, not just the display name.', 'Hover over links to see the real address before tapping.', 'Be suspicious of urgency, threats and prizes.']],
    ['tips', 'Password protection', ['Use a long, unique password for each important account.', 'Turn on two-step verification where available.', 'Use a password manager and never reuse your email password.']],
    ['alert', 'If you were scammed', ['Call your bank right away and ask them to block the card or account.', 'Report on cybercrime.gov.in or call 1930 (India).', 'Change passwords and keep screenshots as evidence.']],
    ['url', 'Safe link habits', ['Type official addresses yourself or use the official app.', 'Be careful with shortened links.', 'HTTPS alone does not mean a site is genuine.']]];
  function tips() {
    $('#view-tips').innerHTML = '<h1>Security Tips</h1><p class="sub">Simple habits that stop most scams.</p><div class="grid tips">' + TIPS.map(t => '<div class="glass">' + ic(t[0]) + '<h2>' + t[1] + '</h2><ul>' + t[2].map(x => '<li>' + x + '</li>').join('') + '</ul></div>').join('') + '</div>';
  }

  function go(v) {
    document.querySelectorAll('.view').forEach(s => s.classList.toggle('on', s.id === 'view-' + v));
    document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('on', b.dataset.go === v));
    if (v === 'dashboard') dashboard(); if (v === 'history') history();
    window.scrollTo({ top: 0 }); try { history_.replaceState(null, '', '#' + v); } catch (e) {}
  }
  const history_ = window.history;

  document.addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    if (b.dataset.go) go(b.dataset.go);
    else if (b.dataset.scan) scan(b.dataset.scan);
    else if (b.dataset.clear) { $('#in-' + b.dataset.clear).value = ''; $('#out-' + b.dataset.clear).innerHTML = ''; $('#in-' + b.dataset.clear).focus(); }
    else if (b.dataset.sample) { const [t, i] = b.dataset.sample.split(':'); $('#in-' + t).value = E.SAMPLES[t][i].text; $('#out-' + t).innerHTML = ''; $('#in-' + t).focus(); }
    else if (b.hasAttribute('data-clearhist')) { if (confirm('Delete all saved scan history from this browser?')) { try { localStorage.removeItem(KEY); } catch (x) {} history(); toast('History cleared.'); } }
    else if (b.hasAttribute('data-demo')) {
      for (const t of ['url', 'sms', 'email']) for (const s of E.SAMPLES[t]) { const r = t === 'url' ? E.analyzeURL(s.text) : E.analyzeText(s.text, t); save(t, r, 'Sample: ' + s.text); }
      dashboard(); toast('Added 9 sample scans.');
    }
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || e.target.id === 'in-url')) { const m = /^in-(url|sms|email)$/.exec(e.target.id || ''); if (m) { e.preventDefault(); scan(m[1]); } }
  });

  $('#logo').innerHTML = ic('shield').replace('class="ic"', 'class="ic" style="color:#fff"');
  $('#nav').innerHTML = NAV.map(n => '<button data-go="' + n[0] + '">' + ic(n[2]) + n[1] + '</button>').join('');
  buildScanners(); tips();
  const start = location.hash.slice(1); go(NAV.some(n => n[0] === start) ? start : 'dashboard');
})();
