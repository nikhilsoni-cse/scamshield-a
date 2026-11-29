const E = require('../js/engine.js'); let fail = 0;
const want = { Safe: 'SAFE', Suspicious: 'SUSPICIOUS', 'High risk': 'HIGH RISK' };
for (const t of ['url', 'sms', 'email']) for (const s of E.SAMPLES[t]) {
  const r = t === 'url' ? E.analyzeURL(s.text) : E.analyzeText(s.text, t);
  const ok = r.cls === want[s.name]; if (!ok) fail++;
  console.log(ok ? 'PASS' : 'FAIL', t.padEnd(5), s.name.padEnd(10), String(r.score).padStart(3), r.cls);
}
[E.analyzeURL(''), E.analyzeURL('javascript:alert(1)'), E.analyzeURL('a b'), E.analyzeURL('notaurl'), E.analyzeText('', 'sms'), E.analyzeText('hi', 'sms'), E.analyzeText('x'.repeat(6000), 'email')]
  .forEach((e, i) => { if (!e.error) { fail++; console.log('FAIL error case', i); } else console.log('PASS error case', i); });
const x = E.analyzeText('<script>alert(1)</script> URGENT click here http://bit.ly/x', 'sms');
if (/<script>/.test(x.highlighted)) { fail++; console.log('FAIL XSS escape'); } else console.log('PASS html escaped');
const o = E.analyzeText('Your OTP is 123456. Do not share it with anyone.', 'sms');
if (o.indicators.some(i => i.id === 'otp')) { fail++; console.log('FAIL negation'); } else console.log('PASS negation handled, score', o.score);
console.log(fail ? fail + ' FAILED' : 'ALL PASSED'); process.exit(fail ? 1 : 0);
