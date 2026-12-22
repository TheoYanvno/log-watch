import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

const when = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—');
const get = (u) => fetch(u).then((r) => { if (!r.ok) throw new Error(); return r.json(); });
const post = (u, body) => fetch(u, { method: 'POST', headers: { 'X-LogWatch': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });

function Chart({ hours }) {
  if (!hours.length) return <p className="muted">No events yet.</p>;
  const max = Math.max(...hours.map((h) => h.n)) || 1;
  const w = 100 / hours.length;
  return (
    <>
      <svg className="chart" viewBox="0 0 100 40" preserveAspectRatio="none" role="img" aria-label="Events per hour">
        {hours.map((h, i) => <g key={h.hour}><rect className="all" x={i * w + w * 0.1} width={w * 0.8} y={40 - (h.n / max) * 38} height={(h.n / max) * 38}><title>{`${h.hour}:00 — ${h.n} events, ${h.fails} failed sign-ins`}</title></rect>
          <rect className="fail" x={i * w + w * 0.1} width={w * 0.8} y={40 - (h.fails / max) * 38} height={(h.fails / max) * 38} /></g>)}
      </svg>
      <p className="legend muted"><i style={{ background: 'var(--accent)' }} />events<i style={{ background: 'var(--crit)' }} />failed sign-ins</p>
    </>
  );
}

function Incident({ id, reload }) {
  const [d, setD] = useState(null);
  const [note, setNote] = useState('');
  const load = () => get(`/api/incidents/${id}`).then(setD);
  useEffect(() => { setD(null); load(); }, [id]);
  if (!d) return <section className="card"><p className="muted">Loading…</p></section>;
  const act = (what) => post(`/api/incidents/${id}/${what}`, { note }).then(() => { load(); reload(); });
  return (
    <section className="card">
      <h2><span className={`sev ${d.severity}`}>{d.severity}</span> {d.title}</h2>
      <p className="muted">{when(d.first)} → {when(d.last)} · {d.entities.join(', ')} · {d.status}{d.note ? ` · ${d.note}` : ''}</p>
      {d.chain === 1 && <div className="banner bad"><b>Attack chain:</b> a way in (a guessed password or spraying) and a foothold (a new admin, service, cleared log or suspicious command) on the same systems. Treat it as a break-in: keep the evidence, isolate the machine, reset the accounts involved.</div>}
      <h2 style={{ marginTop: 10 }}>Alerts</h2>
      <ul className="alerts">{d.alerts.map((a) => <li key={a.id}><div className="detail" style={{ paddingTop: 10 }}><span className={`sev ${a.severity}`}>{a.severity}</span> <strong>{a.title}</strong> <span className="muted">{a.rule} · {when(a.at)}</span><p>{a.detail}</p></div></li>)}</ul>
      <h2 style={{ marginTop: 10 }}>Timeline</h2>
      <div className="scroll"><table><tbody>{d.timeline.map((e) => <tr key={e.id}><td>{when(e.at)}</td><td>{e.host}</td><td>{e.kind}</td><td>{e.message}</td></tr>)}</tbody></table></div>
      {d.status === 'open' ? <><input className="note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="What was done (kept with the incident)" aria-label="Note" />
        <button onClick={() => act('close')}>Close incident</button></> : <button onClick={() => act('reopen')}>Reopen</button>}
    </section>
  );
}

function App() {
  const [s, setS] = useState(null);
  const [error, setError] = useState('');
  const [pick, setPick] = useState(null);
  const [q, setQ] = useState('');
  const [results, setResults] = useState(null);
  const load = () => get('/api/status').then((d) => { setS(d); setError(''); }).catch(() => setError('The dashboard needs the local server: python -m logwatch serve'));
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, []);
  const search = (e) => { e.preventDefault(); get(`/api/search?q=${encodeURIComponent(q)}`).then(setResults).catch(() => setResults([])); };
  if (error) return <main className="wrap"><h1>📜 LogWatch</h1><p className="err">{error}</p></main>;
  if (!s) return <main className="wrap"><p>Loading…</p></main>;
  const fails = s.kinds.find((k) => k.kind === 'auth_failure')?.n || 0;
  return (
    <main className="wrap">
      <header><h1>📜 LogWatch</h1><p className="muted">{s.events} events from {s.hosts.length} hosts</p></header>
      <div className={`banner ${s.open ? 'bad' : 'good'}`}>{s.open ? <b>{s.open} open incident{s.open > 1 ? 's' : ''}.</b> : <b>No open incidents.</b>}</div>
      <div className="tiles">
        <div><b>{s.events}</b><span>events</span></div><div><b>{s.open}</b><span>open incidents</span></div>
        <div><b>{s.alerts.length}</b><span>alerts</span></div><div><b>{fails}</b><span>failed sign-ins</span></div>
      </div>
      <div className="cols">
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          <section className="card"><h2>Incidents</h2>
            {s.incidents.length === 0 && <p className="muted">None yet.</p>}
            <table><tbody>{s.incidents.map((i) => <tr key={i.id} className={`inc ${pick === i.id ? 'on' : ''}`} onClick={() => setPick(i.id)}>
              <td><span className={`sev ${i.severity}`}>{i.severity}</span></td><td>{i.title}<div className="muted">{when(i.last)} · {i.rules.join(' ')}</div></td><td>{i.status}</td></tr>)}</tbody></table>
          </section>
          <section className="card"><h2>Events per hour</h2><Chart hours={s.hours} /></section>
          <section className="card"><h2>Hosts</h2><table><thead><tr><th>Host</th><th>Events</th><th>Notable</th></tr></thead>
            <tbody>{s.hosts.map((h) => <tr key={h.host}><td>{h.host}</td><td>{h.n}</td><td>{h.notable}</td></tr>)}</tbody></table></section>
          <section className="card"><h2>Accounts</h2><table><thead><tr><th>User</th><th>Events</th><th>Failed sign-ins</th></tr></thead>
            <tbody>{s.users.map((u) => <tr key={u.user}><td>{u.user}</td><td>{u.n}</td><td>{u.fails}</td></tr>)}</tbody></table></section>
        </div>
        <div style={{ display: 'grid', gap: 16, alignContent: 'start' }}>
          {pick ? <Incident id={pick} reload={load} /> : <section className="card"><p className="muted">Pick an incident to see its alerts and timeline.</p></section>}
          <section className="card"><h2>Search</h2>
            <form className="search" onSubmit={search}><input value={q} onChange={(e) => setQ(e.target.value)} placeholder='user:alice kind:auth_failure since:2h "invalid user"' aria-label="Search" /><button>Search</button></form>
            <p className="muted" style={{ fontSize: '.8rem' }}>Fields: user, ip, host, kind, source, severity (high+), since, until. Anything else searches the message.</p>
            {results && <div className="scroll"><table><tbody>{results.map((e) => <tr key={e.id}><td>{when(e.at)}</td><td>{e.host}</td><td><span className={`sev ${e.severity}`}>{e.kind}</span></td><td>{e.message}</td></tr>)}</tbody></table>
              {results.length === 0 && <p className="muted">No events match.</p>}</div>}
          </section>
        </div>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
