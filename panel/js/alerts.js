// panel/js/alerts.js - Keyword alert rules + bell notifications
//
// Two surfaces:
// 1. The bell icon (sidebar + mobile topbar) polls /api/alerts/active
// and shows the unread count. New unread events raise a toast.
// 2. The Alerts page manages rules (CRUD) and shows the event feed.
//
// All agent-derived strings (snippets, rule names) go through esc() or
// textContent - never into innerHTML raw.

window.AlertManager = {
    _rules: [],
    _events: [],
    _bellTimer: null,
    _seenUnread: -1,     // unread count at last poll (-1 = first poll, no toast)
    _saving: false,      // double-submit guard for the rule form
    _editingId: null,

    // ── helpers ─────────────────────────────────────────────────────────────

    _esc(s) {
        return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;')
            .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    },

    async _get(path) {
        const r = await window.API.apiFetch(path);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
    },

    async _send(path, method, body) {
        const r = await window.API.apiFetch(path, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        return r;
    },

    // ── Bell ────────────────────────────────────────────────────────────────

    // Start the unread-count poll. Safe before login: polls skip when no
    // API key is set, exactly like API.refreshHosts.
    startBell() {
        if (this._bellTimer) return;
        this.pollBell();
        this._bellTimer = setInterval(() => this.pollBell(), 15000);
    },

    async pollBell() {
        if (!window.Auth || !window.Auth.key) return;
        let data;
        try {
            data = await this._get('/api/alerts/active');
        } catch (e) {
            if (e.message !== 'unauthorized') console.error('alert bell poll:', e);
            return;
        }
        const unread = data.unread || 0;

        // Toast only on NEW unread events (first poll establishes the baseline).
        if (this._seenUnread >= 0 && unread > this._seenUnread && data.events?.length) {
            const latest = data.events[0];
            window.Notify?.toast(
                `Alert [${latest.severity}] ${latest.rule_name} on session #${latest.session_id}`,
                'warning', 8000
            );
        }
        this._seenUnread = unread;
        this._renderBell(unread);
    },

    _renderBell(unread) {
        [['alert-bell-badge', 'alert-bell'],
         ['alert-bell-badge-mobile', 'alert-bell-mobile']].forEach(([badgeId, btnId]) => {
            const badge = document.getElementById(badgeId);
            const btn = document.getElementById(btnId);
            if (!badge) return;
            badge.textContent = unread > 99 ? '99+' : String(unread);
            badge.classList.toggle('hidden', unread === 0);
            if (btn) btn.setAttribute('aria-label',
                unread ? `Alerts: ${unread} unread` : 'Alerts: no unread');
        });
    },

    // ── Page lifecycle ──────────────────────────────────────────────────────

    async init() {
        await Promise.all([this.loadRules(), this.loadEvents()]);
        this._renderFormVisibility(false);
    },

    async loadRules() {
        try {
            this._rules = await this._get('/api/alerts');
        } catch (e) {
            if (e.message !== 'unauthorized') {
                window.Notify?.toast(`Rules load failed: ${e.message}`, 'error');
            }
            this._rules = [];
        }
        this._renderRules();
    },

    async loadEvents() {
        try {
            this._events = await this._get('/api/alerts/events?limit=100');
        } catch (e) {
            if (e.message !== 'unauthorized') console.error('alert events:', e);
            this._events = [];
        }
        this._renderEvents();
    },

    // ── Rule table ──────────────────────────────────────────────────────────

    _renderRules() {
        const tbody = document.getElementById('alert-rules-tbody');
        if (!tbody) return;
        if (!this._rules.length) {
            tbody.innerHTML = '<tr><td colspan="7" class="p-6 text-center text-gray-500 italic">' +
                'No rules yet. Create one to start matching.</td></tr>';
            return;
        }
        const sevClr = {
            info: 'text-gray-300', low: 'text-blue-300', medium: 'text-yellow-300',
            high: 'text-orange-300', critical: 'text-red-400',
        };
        tbody.innerHTML = this._rules.map(r => {
            const scope = r.scope === 'session' ? `#${r.session_id}` : 'global';
            const pattern = r.is_regex ? `/${r.pattern}/` : r.pattern;
            return `<tr class="${r.enabled ? '' : 'opacity-50'}">
              <td class="font-semibold">${this._esc(r.name)}</td>
              <td class="text-gray-400">${this._esc(scope)}</td>
              <td><span class="text-xs px-1.5 py-0.5 rounded bg-gray-700 text-gray-200">${this._esc(r.source)}</span></td>
              <td class="font-mono text-xs text-gray-300" title="${this._esc(pattern)}">${this._esc(this._truncate(pattern, 40))}</td>
              <td class="${sevClr[r.severity] || 'text-gray-300'}">${this._esc(r.severity)}</td>
              <td class="text-center" title="${r.webhook_url ? 'Webhook: ' + this._esc(r.webhook_url) : 'No webhook'}">${r.webhook_url ? '<i class="fas fa-link text-blue-400"></i>' : ''}</td>
              <td class="text-right" style="white-space:nowrap;">
                <button class="btn btn-ghost btn-sm" title="${r.enabled ? 'Disable rule' : 'Enable rule'}"
                        aria-label="${r.enabled ? 'Disable' : 'Enable'} rule ${this._esc(r.name)}"
                        onclick="window.AlertManager.toggleRule(${r.id})">
                  <i class="fas fa-${r.enabled ? 'toggle-on text-green-400' : 'toggle-off'}"></i>
                </button>
                <button class="btn btn-ghost btn-sm" title="Edit rule" aria-label="Edit rule ${this._esc(r.name)}"
                        onclick="window.AlertManager.showForm(${r.id})">
                  <i class="fas fa-pen"></i>
                </button>
                <button class="btn btn-ghost btn-sm text-red-400" title="Delete rule" aria-label="Delete rule ${this._esc(r.name)}"
                        onclick="window.AlertManager.deleteRule(${r.id})">
                  <i class="fas fa-trash"></i>
                </button>
              </td>
            </tr>`;
        }).join('');
    },

    _truncate(s, n) {
        s = String(s ?? '');
        return s.length > n ? s.slice(0, n - 1) + '…' : s;
    },

    async toggleRule(id) {
        const rule = this._rules.find(r => r.id === id);
        if (!rule) return;
        const body = { ...rule, enabled: !rule.enabled };
        try {
            const r = await this._send(`/api/alerts/${id}`, 'PUT', body);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            await this.loadRules();
        } catch (e) {
            window.Notify?.toast(`Toggle failed: ${e.message}`, 'error');
        }
    },

    async deleteRule(id) {
        const rule = this._rules.find(r => r.id === id);
        const name = rule ? rule.name : `#${id}`;
        // Destructive action: in-page confirm, never a bare click-through.
        if (!await window.Modal.confirm(
            `Delete alert rule "${name}"?\nFired events are kept.`, 'error')) return;
        try {
            const r = await this._send(`/api/alerts/${id}`, 'DELETE');
            if (r.status === 404) { window.Notify?.toast('Already deleted.', 'warning'); }
            else if (!r.ok) throw new Error(`HTTP ${r.status}`);
            else window.Notify?.toast(`Deleted rule "${name}"`, 'success');
            if (this._editingId === id) this._renderFormVisibility(false);
            await this.loadRules();
        } catch (e) {
            window.Notify?.toast(`Delete failed: ${e.message}`, 'error');
        }
    },

    // ── Rule form ───────────────────────────────────────────────────────────

    showForm(id) {
        this._editingId = id || null;
        const rule = id ? this._rules.find(r => r.id === id) : null;
        const val = (elId, v) => { const el = document.getElementById(elId); if (el) el.value = v; };
        val('alert-form-name',     rule?.name ?? '');
        val('alert-form-scope',    rule?.scope ?? 'global');
        val('alert-form-session',  rule?.session_id ?? '');
        val('alert-form-source',   rule?.source ?? 'result');
        val('alert-form-pattern',  rule?.pattern ?? '');
        val('alert-form-regex',    rule?.is_regex ? '1' : '0');
        val('alert-form-severity', rule?.severity ?? 'medium');
        val('alert-form-webhook',  rule?.webhook_url ?? '');
        const en = document.getElementById('alert-form-enabled');
        if (en) en.checked = rule ? !!rule.enabled : true;
        const title = document.getElementById('alert-form-title');
        if (title) title.textContent = rule ? `Edit rule "${rule.name}"` : 'New alert rule';
        this._renderFormVisibility(true);
        document.getElementById('alert-form-name')?.focus();
    },

    _renderFormVisibility(show) {
        const card = document.getElementById('alert-form-card');
        if (card) card.style.display = show ? '' : 'none';
        if (!show) this._editingId = null;
    },

    cancelForm() { this._renderFormVisibility(false); },

    async saveRule() {
        if (this._saving) return;  // double-submit guard
        const val = elId => document.getElementById(elId)?.value ?? '';
        const body = {
            name:        val('alert-form-name').trim(),
            scope:       val('alert-form-scope'),
            session_id:  val('alert-form-scope') === 'session'
                ? (parseInt(val('alert-form-session'), 10) || null) : null,
            source:      val('alert-form-source'),
            pattern:     val('alert-form-pattern'),
            is_regex:    val('alert-form-regex') === '1',
            severity:    val('alert-form-severity'),
            webhook_url: val('alert-form-webhook').trim() || null,
            enabled:     !!document.getElementById('alert-form-enabled')?.checked,
        };
        if (!body.name)    { window.Notify?.toast('Name required.', 'warning'); return; }
        if (!body.pattern) { window.Notify?.toast('Pattern required.', 'warning'); return; }
        if (body.scope === 'session' && !body.session_id) {
            window.Notify?.toast('Session id required for session scope.', 'warning'); return;
        }

        const btn = document.getElementById('alert-form-save');
        this._saving = true;
        if (btn) {
            btn.disabled = true;
            btn.dataset.orig = btn.innerHTML;
            btn.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i> Saving…';
        }
        try {
            const editing = this._editingId;
            const r = editing
                ? await this._send(`/api/alerts/${editing}`, 'PUT', body)
                : await this._send('/api/alerts', 'POST', body);
            if (!r.ok) {
                let msg = `HTTP ${r.status}`;
                try { msg = (await r.json()).error || msg; } catch (_) {}
                throw new Error(msg);
            }
            window.Notify?.toast(editing ? 'Rule updated.' : 'Rule created.', 'success');
            this._renderFormVisibility(false);
            await this.loadRules();
        } catch (e) {
            if (e.message !== 'unauthorized') window.Notify?.toast(`Save failed: ${e.message}`, 'error');
        } finally {
            this._saving = false;
            if (btn) { btn.disabled = false; btn.innerHTML = btn.dataset.orig; }
        }
    },

    // ── Event feed ──────────────────────────────────────────────────────────

    _renderEvents() {
        const ctr = document.getElementById('alert-events-body');
        if (!ctr) return;
        if (!this._events.length) {
            ctr.innerHTML = '<p class="text-gray-500 p-6 text-center italic">No alerts fired yet.</p>';
            return;
        }
        const sevClr = {
            info: 'text-gray-300', low: 'text-blue-300', medium: 'text-yellow-300',
            high: 'text-orange-300', critical: 'text-red-400',
        };
        const hookIcon = {
            none: '', pending: '<i class="fas fa-clock text-yellow-400" title="Webhook pending"></i>',
            sent: '<i class="fas fa-check text-green-400" title="Webhook delivered"></i>',
            failed: '<i class="fas fa-times text-red-400" title="Webhook failed after retries"></i>',
        };
        ctr.innerHTML = this._events.map(e => {
            const when = e.created_at ? new Date(e.created_at * 1000).toLocaleString() : '';
            return `<div class="flex items-start gap-3 px-4 py-2.5 border-b border-gray-700/40 ${e.read ? 'opacity-60' : ''}">
              <div class="w-20 flex-shrink-0 text-xs font-bold ${sevClr[e.severity] || 'text-gray-300'}"
                   title="Severity">${this._esc(e.severity.toUpperCase())}</div>
              <div class="flex-1 min-w-0">
                <div class="text-sm text-gray-200">
                  <span class="font-semibold">${this._esc(e.rule_name)}</span>
                  <span class="text-gray-500 text-xs"> on session #${e.session_id} · ${this._esc(e.source)}</span>
                  ${hookIcon[e.webhook_status] || ''}
                </div>
                <div class="text-xs text-gray-400 font-mono truncate" title="${this._esc(e.snippet)}">${this._esc(e.snippet)}</div>
                <div class="text-xs text-gray-600">${this._esc(when)}</div>
              </div>
              ${e.read ? '' : `<button class="btn btn-ghost btn-sm flex-shrink-0" title="Mark read"
                    aria-label="Mark alert read"
                    onclick="window.AlertManager.markRead(${e.id})">
                <i class="fas fa-check"></i></button>`}
            </div>`;
        }).join('');
    },

    async markRead(id) {
        try {
            const r = await this._send(`/api/alerts/events/${id}/read`, 'POST');
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            await this.loadEvents();
            this.pollBell();
        } catch (e) {
            if (e.message !== 'unauthorized') window.Notify?.toast(`Mark read failed: ${e.message}`, 'error');
        }
    },

    async markAllRead(btn) {
        if (btn) { btn.disabled = true; }
        try {
            const r = await this._send('/api/alerts/events/read_all', 'POST');
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            await this.loadEvents();
            this._seenUnread = 0;
            this._renderBell(0);
        } catch (e) {
            if (e.message !== 'unauthorized') window.Notify?.toast(`Mark all failed: ${e.message}`, 'error');
        } finally {
            if (btn) { btn.disabled = false; }
        }
    },
};
