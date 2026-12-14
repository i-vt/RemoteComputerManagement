// panel/js/session_modules.js - Per-session Modules tab
//
// Adds a "Modules" tab to the terminal modal. It shows the dependency /
// capability inventory the agent reports:
//
// GET /api/sessions/:id/modules
// -> { session_id, live: { capabilities: [string],
// cached_deps: [{id,version,sha256}], ... } | null,
// ledger: [{dep_id, version, sha256, event, ts_utc}, ...] }
// (src/api/routes/deps.rs::session_modules)
// POST /api/sessions/:id/deps/preload body { ids: ["<id>"] } (foundation F2)
// POST /api/sessions/:id/deps/purge body { ids: ["<id>"] } (foundation F2)
//
// A 404 means the endpoint is not deployed yet - the tab says so instead
// of erroring. _normalize() also tolerates the older flat foundation
// shape ({capabilities, cached_deps, events}) so the tab keeps working
// against both contracts.

window.SessionModules = {
    _sessionId: null,
    _data: null,
    _busy: {},          // per-dep double-submit guard: depId -> true

    _esc(s) {
        return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;')
            .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    },

    // Normalize the server payload; tolerate missing/extra keys and the
    // older flat shape. Live state sits under raw.live (null when the
    // session is offline); history sits under raw.ledger with one row per
    // dep event ({dep_id, version, sha256, event, ts_utc}).
    _normalize(raw) {
        const live = (raw && typeof raw.live === 'object' && raw.live) ? raw.live : (raw || {});
        const caps = Array.isArray(live.capabilities) ? live.capabilities : [];
        const deps = Array.isArray(live.cached_deps) ? live.cached_deps : [];
        const ledger = Array.isArray(raw?.ledger) ? raw.ledger
            : (Array.isArray(raw?.events) ? raw.events : []);
        // Flatten ledger rows into the {ts, message} shape the renderer
        // already handles; strings pass through untouched.
        const events = ledger.map(ev => {
            if (typeof ev === 'string') return ev;
            if (!ev || typeof ev !== 'object') return { ts: '', message: String(ev) };
            if (ev.message) return ev;
            const dep = ev.dep_id ? ev.dep_id + (ev.version ? '@' + ev.version : '') : '';
            const what = [ev.event, dep].filter(Boolean).join(' ');
            return { ts: ev.ts_utc || ev.ts || '', message: what || JSON.stringify(ev) };
        });
        return { capabilities: caps, cached_deps: deps, events };
    },

    async load(sessionId) {
        this._sessionId = sessionId;
        const body = document.getElementById('sess-modules-body');
        if (!body) return;
        body.innerHTML = '<div class="p-8 text-center text-gray-500">' +
            '<i class="fas fa-circle-notch fa-spin text-xl"></i></div>';
        try {
            const r = await window.API.apiFetch(`/api/sessions/${sessionId}/modules`);
            if (r.status === 404) {
                this._data = null;
                body.innerHTML = '<p class="text-gray-500 p-8 text-center italic">' +
                    'Module inventory is not available for this session yet.</p>';
                return;
            }
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            this._data = this._normalize(await r.json());
            this._render();
        } catch (e) {
            if (e.message === 'unauthorized') return;
            body.innerHTML = `<p class="text-red-400 p-6">Error: ${this._esc(e.message)}</p>`;
        }
    },

    _render() {
        const body = document.getElementById('sess-modules-body');
        if (!body || !this._data) return;
        const d = this._data;

        const caps = d.capabilities.length
            ? d.capabilities.map(c =>
                `<span class="text-xs px-2 py-1 rounded bg-gray-700 text-gray-200 font-mono"
                      title="Agent-reported capability">${this._esc(c)}</span>`).join(' ')
            : '<span class="text-gray-500 italic text-xs">None reported</span>';

        // Dep ids are agent-controlled: they travel in data-* attributes
        // (never inline handler strings) and the click is delegated below.
        const depRows = d.cached_deps.length
            ? d.cached_deps.map(dep => {
                const busy = this._busy[dep.id];
                const sha = dep.sha256 ? `${dep.sha256.slice(0, 12)}…` : '';
                return `<tr>
                  <td class="font-mono text-xs">${this._esc(dep.id)}</td>
                  <td class="text-xs text-gray-400">${this._esc(dep.version ?? '')}</td>
                  <td class="font-mono text-xs text-gray-500" title="${this._esc(dep.sha256 ?? '')}">${this._esc(sha)}</td>
                  <td class="text-right" style="white-space:nowrap;">
                    <button class="btn btn-ghost btn-sm" ${busy ? 'disabled' : ''}
                            data-dep-action="preload" data-dep-id="${this._esc(dep.id)}"
                            title="Preload this dependency on the agent"
                            aria-label="Preload dependency">
                      ${busy === 'preload'
                        ? '<i class="fas fa-circle-notch fa-spin"></i>'
                        : '<i class="fas fa-download"></i>'}
                    </button>
                    <button class="btn btn-ghost btn-sm text-red-400" ${busy ? 'disabled' : ''}
                            data-dep-action="purge" data-dep-id="${this._esc(dep.id)}"
                            title="Purge this dependency from the agent cache"
                            aria-label="Purge dependency">
                      ${busy === 'purge'
                        ? '<i class="fas fa-circle-notch fa-spin"></i>'
                        : '<i class="fas fa-trash"></i>'}
                    </button>
                  </td>
                </tr>`;
            }).join('')
            : '<tr><td colspan="4" class="p-4 text-center text-gray-500 italic">Cache is empty</td></tr>';

        const events = d.events.length
            ? d.events.slice(-10).reverse().map(ev => {
                const text = typeof ev === 'string' ? ev : (ev.message || JSON.stringify(ev));
                const when = typeof ev === 'object' && ev?.ts ? this._esc(ev.ts) : '';
                return `<div class="text-xs text-gray-400 font-mono py-0.5 border-b border-gray-800">` +
                       `${when ? `<span class="text-gray-600">${when}</span> ` : ''}${this._esc(text)}</div>`;
            }).join('')
            : '<p class="text-gray-600 italic text-xs">No events</p>';

        body.innerHTML = `
          <div style="padding:12px 16px;display:flex;flex-direction:column;gap:14px;overflow-y:auto;">
            <div>
              <div class="form-label" style="margin-bottom:6px;">Capabilities</div>
              <div style="display:flex;flex-wrap:wrap;gap:6px;">${caps}</div>
            </div>
            <div>
              <div class="form-label" style="margin-bottom:6px;">Cached dependencies</div>
              <table class="data-table">
                <thead><tr><th>Dependency</th><th>Version</th><th>SHA-256</th><th class="text-right">Actions</th></tr></thead>
                <tbody>${depRows}</tbody>
              </table>
            </div>
            <div>
              <div class="form-label" style="margin-bottom:6px;">Recent events</div>
              <div style="max-height:120px;overflow-y:auto;">${events}</div>
            </div>
          </div>`;

        // Delegated dep actions (bound once per container).
        if (!body._depDelegationBound) {
            body._depDelegationBound = true;
            body.addEventListener('click', (ev) => {
                const btn = ev.target.closest('button[data-dep-action]');
                if (!btn || btn.disabled) return;
                const depId = btn.getAttribute('data-dep-id');
                if (!depId) return;
                if (btn.getAttribute('data-dep-action') === 'preload') this.preload(depId);
                else this.purge(depId);
            });
        }
    },

    async _depAction(depId, action) {
        // Double-submit guard: one in-flight action per dep.
        if (this._busy[depId]) return;
        if (action === 'purge') {
            // Destructive: confirm in-page before touching the agent cache.
            if (!await window.Modal.confirm(
                `Purge "${depId}" from the agent dependency cache?\n` +
                `Modules that need it must preload it again.`, 'error')) return;
        }
        this._busy[depId] = action;
        this._render();
        try {
            const r = await window.API.apiFetch(
                `/api/sessions/${this._sessionId}/deps/${action}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ids: [depId] }),
            });
            if (!r.ok) {
                let msg = `HTTP ${r.status}`;
                try { msg = (await r.json()).error || msg; } catch (_) {}
                throw new Error(msg);
            }
            window.Notify?.toast(`${action === 'preload' ? 'Preloaded' : 'Purged'} ${depId}`, 'success');
        } catch (e) {
            if (e.message !== 'unauthorized') {
                window.Notify?.toast(`${action} failed: ${e.message}`, 'error');
            }
        } finally {
            delete this._busy[depId];
            // Refresh the inventory after a cache-changing action.
            if (this._sessionId != null) this.load(this._sessionId);
        }
    },

    preload(depId) { this._depAction(depId, 'preload'); },
    purge(depId)   { this._depAction(depId, 'purge'); },
};

// ── Terminal modal tab wiring ─────────────────────────────────────────────
// Wrap Terminal.open so the modal always resets to the shell tab; the
// Modules tab loads lazily on first activation per session.
(function patchTerminalTabs() {
    if (!window.Terminal) return;

    window.Terminal.showTab = function(tab) {
        const shellBtn = document.getElementById('term-tab-shell');
        const modsBtn  = document.getElementById('term-tab-modules');
        const shellBody = document.getElementById('term-tab-shell-body');
        const modsBody  = document.getElementById('term-tab-modules-body');
        if (!shellBtn || !modsBtn || !shellBody || !modsBody) return;
        const showMods = tab === 'modules';
        shellBtn.classList.toggle('active', !showMods);
        modsBtn.classList.toggle('active', showMods);
        shellBtn.setAttribute('aria-selected', String(!showMods));
        modsBtn.setAttribute('aria-selected', String(showMods));
        // Both bodies carry inline display:flex; toggle via style so the
        // inline default cannot fight a .hidden class.
        shellBody.style.display = showMods ? 'none' : 'flex';
        modsBody.style.display  = showMods ? 'flex' : 'none';
        modsBody.classList.toggle('hidden', !showMods);
        if (showMods && window.Terminal.activeSessionId != null) {
            window.SessionModules.load(window.Terminal.activeSessionId);
        }
        // Keyboard focus follows the visible tab.
        (showMods ? modsBtn : shellBtn).focus();
    };

    const origOpen = window.Terminal.open.bind(window.Terminal);
    window.Terminal.open = function(id, hostname) {
        origOpen(id, hostname);
        // Reset to the shell tab without triggering a modules fetch.
        const shellBtn = document.getElementById('term-tab-shell');
        const modsBtn  = document.getElementById('term-tab-modules');
        const shellBody = document.getElementById('term-tab-shell-body');
        const modsBody  = document.getElementById('term-tab-modules-body');
        if (shellBtn && modsBtn && shellBody && modsBody) {
            shellBtn.classList.add('active');
            modsBtn.classList.remove('active');
            shellBody.style.display = 'flex';
            modsBody.style.display = 'none';
            modsBody.classList.add('hidden');
        }
    };
})();
