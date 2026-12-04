import { useState } from 'react';
import { useApi } from '../hooks/useApi';
import { apiFetch } from '../lib/apiFetch';
import Modal from './Modal';

const endpoint = '/api/events/email-alerts';

interface Settings {
  sender: string;
  recipient: string;
  key_configured: boolean;
  encryption_ready: boolean;
  stopped_reason: string | null;
}

export default function EmailAlertDialog({ onClose }: { onClose: () => void }) {
  const { data, error: loadError } = useApi<Settings>(endpoint, 5000);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(method: 'PUT' | 'DELETE', body?: FormData) {
    setBusy(true);
    setError('');
    try {
      const response = await apiFetch(endpoint, {
        method,
        headers: body && { 'Content-Type': 'application/json' },
        body: body && JSON.stringify(Object.fromEntries(body)),
      });
      if (!response.ok) throw new Error(await response.text() || 'Could not update email alerts.');
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not update email alerts.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal open onClose={() => { if (!busy) onClose(); }} title="Email alerts">
      {loadError && !data ? <div className="modal-err" role="alert">Could not load email alert settings.</div>
        : !data ? <span>Loading settings…</span> : (
          <form style={{ display: 'grid', gap: 12 }} onSubmit={event => {
            event.preventDefault();
            void submit('PUT', new FormData(event.currentTarget));
          }}>
            {data.stopped_reason && <p className="modal-err" role="alert">Email delivery stopped. {data.stopped_reason}</p>}
            {!data.encryption_ready && <p role="status" style={{ fontSize: 13, lineHeight: 1.5, color: 'var(--amber)' }}>Set <code>EMAIL_ALERT_ENCRYPTION_KEY</code> on the server and restart Nullnet to edit email alerts.</p>}
            <fieldset disabled={busy || !data.encryption_ready} style={{ display: 'grid', gap: 12, margin: 0, border: 0, padding: 0 }}>
              <label className="modal-field"><span>Sender</span>
                <input name="sender" type="email" placeholder="alerts@example.com" defaultValue={data.sender} required />
              </label>
              <label className="modal-field"><span>Recipient</span>
                <input name="recipient" type="email" placeholder="ops@example.com" defaultValue={data.recipient} required />
              </label>
              <label className="modal-field"><span>SendGrid API key</span>
                <input name="api_key" type="password" autoComplete="new-password" required={!data.key_configured}
                  placeholder={data.key_configured ? 'Configured · leave blank to keep' : 'Enter a Mail Send API key'} />
              </label>
            </fieldset>
            {error && <div className="modal-err" role="alert">{error}</div>}
            <div className="modal-actions">
              {data.key_configured && <button className="scope-check" style={{ background: 'none', color: 'var(--t2)', border: 0, cursor: 'pointer' }} type="button" disabled={busy} onClick={() => void submit('DELETE')}>Disable alerts</button>}
              <button className="save-btn" disabled={busy || !data.encryption_ready}>Save</button>
            </div>
          </form>
        )}
    </Modal>
  );
}
