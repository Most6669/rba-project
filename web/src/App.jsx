import { useEffect, useState } from 'react';

const PRESETS = {
  none: {},
  normal: { country: 'NO', asn: '29695', device: 'desktop' },
  newCountry: { country: 'US', device: 'desktop' },
  takeover: { country: 'RU', asn: '12389', device: 'mobile', browser: 'Chrome Mobile 81.0.4044', os: 'Android 9' },
};

async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  let data = {};
  try { data = await r.json(); } catch { /* empty body, e.g. 429 */ }
  return { status: r.status, data };
}

export default function App() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [panel, setPanel] = useState(false);
  const [test, setTest] = useState({ country: '', asn: '', browser: '', os: '', device: '', rtt: '', ip: '' });
  const [result, setResult] = useState(null);
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);

  // Demo list (test panel only): which demo users still give their listed outcome, from the server.
  const [demo, setDemo] = useState(null);
  const loadDemo = () => fetch('/api/demo-users').then((r) => (r.ok ? r.json() : null)).then((d) => setDemo(d?.groups || null)).catch(() => {});
  useEffect(() => { loadDemo(); }, []);
  const pick = (g, u) => {
    setEmail(`${u}@example.com`); setResult(null); setChallenge(null); setCode('');
    setPanel(!!g.panel);
    setTest({ country: '', asn: '', browser: '', os: '', device: '', rtt: '', ip: '', ...(g.panel || {}) });
  };

  const setField = (k) => (e) => setTest({ ...test, [k]: e.target.value });
  const applyPreset = (p) => setTest({ ...test, country: '', asn: '', browser: '', os: '', device: '', ...PRESETS[p] });

  async function login(e) {
    e.preventDefault(); setBusy(true); setChallenge(null); setResult(null);
    const t = Object.fromEntries(Object.entries(test).filter(([, v]) => v !== ''));
    const { status, data } = await post('/api/login', { email, password, ...(panel ? { test: t } : {}) });
    setBusy(false); setResult({ status, ...data });
    if (data.outcome === 'challenge') setChallenge(data.challengeId);
    loadDemo();
  }
  async function verify(e) {
    e.preventDefault();
    const { status, data } = await post('/api/otp', { challengeId: challenge, code });
    setResult({ status, ...data, otp: true });
    if (data.outcome === 'allow') setChallenge(null);
  }

  const outcome = result?.outcome || (result?.error ? 'error' : null);
  const label = { allow: 'Signed in', challenge: 'Extra check needed', block: 'Sign-in blocked', error: 'Not signed in' }[outcome];

  return (
    <main>
      <h1>Sign in</h1>
      <p className="sub">Risk-adaptive authentication prototype (CS489)</p>
      {demo && (
        <section className="demo">
          <h2>Demo accounts <span>(testing only)</span></h2>
          <p>Pick a user to fill in the email and the test panel, then type the demo password and press Sign in. The model makes the decision.
            Greyed-out users would no longer get that outcome, because their login history has learned the demo context.</p>
          {demo.map((g) => (
            <div key={g.kind} className={`group ${g.kind}`}>
              <b>{g.title}</b> <small>{g.note}</small>
              <div className="users">
                {g.users.map((u) => (
                  <button type="button" key={u.name} disabled={!u.ready} title={u.ready ? '' : `now: ${u.outcome}`}
                    className={email === u.email ? 'on' : ''} onClick={() => pick(g, u.name)}>{u.name}{u.ready ? '' : ' (used)'}</button>
                ))}
                {g.users.every((u) => !u.ready) && <small>all used: ask for a reset</small>}
              </div>
            </div>
          ))}
        </section>
      )}
      <form onSubmit={login}>
        <label>Email<input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username" /></label>
        <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete="current-password" /></label>
        <label className="check"><input type="checkbox" checked={panel} onChange={(e) => setPanel(e.target.checked)} /> Test panel: override login context</label>
        {panel && (
          <fieldset>
            <legend>Simulated login context (testing only)</legend>
            <div className="presets">
              {Object.keys(PRESETS).map((p) => <button type="button" key={p} onClick={() => applyPreset(p)}>{p}</button>)}
            </div>
            {['country', 'asn', 'browser', 'os', 'device', 'rtt', 'ip'].map((k) => (
              <label key={k}>{k}<input value={test[k]} onChange={setField(k)} placeholder="from request" /></label>
            ))}
          </fieldset>
        )}
        <button disabled={busy}>{busy ? 'Checking…' : 'Sign in'}</button>
      </form>

      {challenge && (
        <form onSubmit={verify} className="otp">
          <label>One-time code (6 digits, valid 5 minutes)
            <input inputMode="numeric" pattern="[0-9]{6}" value={code} onChange={(e) => setCode(e.target.value)} required />
          </label>
          <button>Verify</button>
        </form>
      )}

      {result && (
        <section className={`result ${outcome}`}>
          <h2>{label}</h2>
          {result.error && <p>{result.error}</p>}
          {typeof result.risk === 'number' && <p>Risk score: <b>{result.risk.toFixed(4)}</b> (model {result.modelMs} ms)</p>}
          {result.features && (
            <details><summary>Behaviour features sent to the model</summary>
              <table><tbody>{Object.entries(result.features).map(([k, v]) => <tr key={k}><td>{k}</td><td>{String(v)}</td></tr>)}</tbody></table>
            </details>
          )}
        </section>
      )}
    </main>
  );
}
