import EmailAlertDialog from '../components/EmailAlertDialog';
import { useAuth } from '../AuthContext';
import RefreshStatus from '../components/RefreshStatus';
import { useState, useEffect, useRef, useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';
import Layout from '../components/Layout';
import { apiFetch } from '../lib/apiFetch';
import { EVENT_KIND_GROUPS, isSupportedEventKind } from '../lib/eventKinds';
import { formatTimestamp, formatTimestampFull } from '../lib/time';
import type { EventJson, EventsPage, Severity } from '../types';

const SEVERITY_COLOR: Record<Severity, string> = {
  info: 'var(--green)',
  warning: 'var(--amber)',
  error: 'var(--red, #f87171)',
};

const MAX_EVENTS = 500;
const PAGE_SIZE = 100;
const SEVERITIES: Severity[] = ['info', 'warning', 'error'];

/// Fetch one most-recent-first page of persisted events matching the given filters.
async function fetchEventsPage(
  kind: string,
  severity: Severity | '',
  beforeId: number | null,
): Promise<EventsPage> {
  const params = new URLSearchParams();
  if (kind) params.set('kind', kind);
  if (severity) params.set('severity', severity);
  if (beforeId != null) params.set('before_id', String(beforeId));
  params.set('limit', String(PAGE_SIZE));
  const res = await apiFetch(`/api/events?${params.toString()}`);
  if (!res.ok) throw new Error(`GET /api/events failed: ${res.status}`);
  const page = await res.json() as EventsPage;
  return { ...page, events: page.events.filter(event => isSupportedEventKind(event.type)) };
}

export default function Events() {
  const { user } = useAuth();
  const [emailOpen, setEmailOpen] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedKind = searchParams.get('kind') ?? '';
  const kindFilter = isSupportedEventKind(requestedKind) ? requestedKind : '';
  const severityFilter = (searchParams.get('severity') ?? '') as Severity | '';

  function setKindFilter(kind: string) {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev);
      if (kind) next.set('kind', kind); else next.delete('kind');
      return next;
    }, { replace: true });
  }

  function setSeverityFilter(s: Severity | '') {
    setSearchParams(prev => {
      const next = new URLSearchParams(prev);
      if (s) next.set('severity', s); else next.delete('severity');
      return next;
    }, { replace: true });
  }

  // Oldest-first, matching the order live events arrive in. History (server-
  // paginated, filtered by kind/severity) is prepended to the front; live SSE
  // events are appended to the back.
  const [events, setEvents] = useState<EventJson[]>([]);
  const [nextBeforeId, setNextBeforeId] = useState<number | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [initialLoading, setInitialLoading] = useState(true);
  const [paused, setPaused] = useState(false);
  const [streamState, setStreamState] = useState<'connecting' | 'connected' | 'failed'>('connecting');
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [historyFailed, setHistoryFailed] = useState(false);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  // Reload the first page whenever the kind/severity filter changes (and on mount).
  useEffect(() => {
    let cancelled = false;
    setInitialLoading(true);
    setUpdatedAt(null);
    setHistoryFailed(false);
    fetchEventsPage(kindFilter, severityFilter, null)
      .then(page => {
        if (cancelled) return;
        setUpdatedAt(Date.now());
        setHistoryFailed(false);
        setEvents(page.events.slice().reverse());
        setNextBeforeId(page.next_before_id);
      })
      .catch(() => {
        if (!cancelled) {
          setHistoryFailed(true);
          setEvents([]);
          setNextBeforeId(null);
        }
      })
      .finally(() => {
        if (!cancelled) setInitialLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [kindFilter, severityFilter]);

  const loadOlder = useCallback(async () => {
    if (nextBeforeId == null || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const page = await fetchEventsPage(kindFilter, severityFilter, nextBeforeId);
      setEvents(prev => [...page.events.slice().reverse(), ...prev]);
      setNextBeforeId(page.next_before_id);
    } catch {
      // leave the cursor as-is; the button just stays clickable to retry
    } finally {
      setLoadingOlder(false);
    }
  }, [kindFilter, severityFilter, nextBeforeId, loadingOlder]);

  // Live tail: the stream carries no backfill (history comes from the
  // paginated fetch above), so every message here is genuinely new.
  useEffect(() => {
    const es = new EventSource('/api/events/stream');
    es.onopen = () => setStreamState('connected');
    es.onerror = () => setStreamState('failed');

    es.onmessage = (ev) => {
      try {
        const event = JSON.parse(ev.data) as EventJson;
        if (isSupportedEventKind(event.type) && !pausedRef.current) {
          setEvents(prev => {
            const next = [...prev, event];
            return next.length > MAX_EVENTS ? next.slice(next.length - MAX_EVENTS) : next;
          });
          setUpdatedAt(Date.now());
        }
      } catch {
        // ignore malformed
      }
    };

    return () => es.close();
  }, []);

  const filtered = events
    .filter(e => !kindFilter || e.type === kindFilter)
    .filter(e => !severityFilter || e.severity === severityFilter)
    .slice()
    .reverse();

  const chipStyle = (active: boolean, color: string) => ({
    background: active ? color : 'var(--g1)',
    border: `1px solid ${active ? color : 'var(--gb)'}`,
    color: active ? 'var(--bg, #0a0a0a)' : 'var(--t2)',
    borderRadius: 4,
    padding: '2px 10px',
    fontSize: 11,
    cursor: 'pointer',
    fontWeight: active ? 600 : 400,
  });

  return (
    <Layout
      page="events"
      topbarRight={
        <RefreshStatus updatedAt={updatedAt} failed={historyFailed || streamState === 'failed'} refreshMs={null}
          paused={paused} live={!initialLoading && streamState === 'connected'} />
      }
    >
      <div className="content">
        <div className="hero-row">
          <span className="hero-num">{filtered.length}</span>
          <span className="hero-label">
            {kindFilter ? `${kindFilter} events` : severityFilter ? `${severityFilter} events` : 'events loaded'}
          </span>
          {user?.role === 'admin' && <button className="card-action" style={{ marginLeft: 'auto', background: 'none', border: 0, cursor: 'pointer' }} onClick={() => setEmailOpen(true)}>Email alerts</button>}
        </div>
        {emailOpen && <EmailAlertDialog onClose={() => setEmailOpen(false)} />}

        <div className="card">
          <div className="card-head" style={{ gap: 8, flexWrap: 'wrap' }}>
            <span className="card-label">Event Stream</span>
            <div style={{ display: 'flex', gap: 6, flex: 1, flexWrap: 'wrap', alignItems: 'center' }}>
              {/* Severity chips */}
              <button style={chipStyle(severityFilter === '', 'var(--t2)')} onClick={() => setSeverityFilter('')}>
                All
              </button>
              {SEVERITIES.map(s => (
                <button
                  key={s}
                  style={chipStyle(severityFilter === s, SEVERITY_COLOR[s])}
                  onClick={() => setSeverityFilter(severityFilter === s ? '' : s)}
                >
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </button>
              ))}

              {/* Divider */}
              <span style={{ width: 1, height: 16, background: 'var(--gb)', margin: '0 2px' }} />

              {/* Kind dropdown. The popup list is a native surface, not composited
                  over the page — it needs an explicit opaque background (the
                  translucent --g1 wash the closed box uses would render as the
                  browser's own default, i.e. white). */}
              <select
                value={kindFilter}
                onChange={e => setKindFilter(e.target.value)}
                style={{
                  background: 'var(--g1)',
                  border: '1px solid var(--gb)',
                  color: 'var(--t1)',
                  borderRadius: 4,
                  padding: '2px 6px',
                  fontSize: 11,
                  cursor: 'pointer',
                }}
              >
                <option value="" style={{ background: 'var(--bg)', color: 'var(--t0)' }}>All types</option>
                {EVENT_KIND_GROUPS.map(group => (
                  <optgroup key={group.label} label={group.label}>
                    {group.kinds.map(kind => (
                      <option key={kind} value={kind} style={{ background: 'var(--bg)', color: 'var(--t0)' }}>{kind}</option>
                    ))}
                  </optgroup>
                ))}
              </select>

              <button
                onClick={() => setPaused(p => !p)}
                style={{
                  background: paused ? 'var(--blue)' : 'var(--g1)',
                  border: '1px solid var(--gb)',
                  color: 'var(--t1)',
                  borderRadius: 4,
                  padding: '2px 10px',
                  fontSize: 11,
                  cursor: 'pointer',
                }}
              >
                {paused ? 'Resume' : 'Pause'}
              </button>
            </div>
          </div>

          <div style={{ overflowY: 'auto', maxHeight: 520 }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width: 130 }}>Time</th>
                  <th style={{ width: 200 }}>Type</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 && !initialLoading && (
                  <tr>
                    <td colSpan={3} style={{ color: 'var(--t2)', padding: '20px 16px' }}>
                      {kindFilter || severityFilter
                        ? 'No matching events'
                        : 'No events yet — waiting for activity…'}
                    </td>
                  </tr>
                )}
                {filtered.map((e, i) => (
                  <tr key={i}>
                    <td
                      style={{ fontFamily: "'JetBrains Mono',monospace", fontSize: 10, color: 'var(--t2)', whiteSpace: 'nowrap' }}
                      title={formatTimestampFull(e.timestamp)}
                    >
                      {formatTimestamp(e.timestamp)}
                    </td>
                    <td>
                      <span
                        style={{
                          fontFamily: "'JetBrains Mono',monospace",
                          fontSize: 11,
                          color: SEVERITY_COLOR[e.severity],
                          fontWeight: 500,
                        }}
                      >
                        {e.type}
                      </span>
                    </td>
                    <td style={{ fontFamily: "'JetBrains Mono',monospace", fontSize: 11, color: 'var(--t1)' }}>
                      {e.summary}
                    </td>
                  </tr>
                ))}
                {nextBeforeId != null && (
                  <tr>
                    <td colSpan={3} style={{ padding: '10px 16px', textAlign: 'center' }}>
                      <button
                        onClick={loadOlder}
                        disabled={loadingOlder}
                        style={{
                          background: 'var(--g1)',
                          border: '1px solid var(--gb)',
                          color: 'var(--t2)',
                          borderRadius: 4,
                          padding: '4px 14px',
                          fontSize: 11,
                          cursor: loadingOlder ? 'default' : 'pointer',
                        }}
                      >
                        {loadingOlder ? 'Loading…' : 'Load older'}
                      </button>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </Layout>
  );
}
