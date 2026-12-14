// panel/js/extensions.js - Scripts & Extensions Manager
//
// Manages two kinds of .rhai files:
//
// extensions (./extensions/)
// Agent-side: pushed to the agent via ext:load.
// API: GET/PUT/DELETE /api/extensions/:name
//
// modules (./modules/)
// Server-side: executed by the server's Rhai engine on session events.
// Run with access to send_c2_command() / send_c2_extension().
// API: GET /api/modules (list), GET/PUT/DELETE /api/modules/:name
//
// Exposes window.ExtManager.listNames(kind) so ReconConfig can read
// available extensions without an extra fetch.

window.ExtManager = {
    _kind:    'extensions',  // 'extensions' | 'modules'
    _lists:   { extensions: [], modules: [] },
    _current: null,

    // Auto-save: off by default; when on, unsaved changes are PUT on a timer.
    // Settings persist in localStorage (rcm-ext-autosave).
    _autosave: { on: false, sec: 10, _timer: null, _dirty: false, _saving: false,
                 _last: '', _lastName: '', _failNotified: false, _menuBound: false },

    // ── Init ──────────────────────────────────────────────────────────────────

    async init() {
        await this.loadList();
        this._renderEditor(null, '');
        this._syncDeployUI();
        this._loadAutosaveSettings();
        this._bindAutosaveMenu();
        this._bindDropzone();  // A8
    },

    // ── A8: drag-and-drop script upload ─────────────────────────────────────
    // Dropping a .rhai/.txt file on the editor pane fills the name input and
    // the code editor (client-side only - nothing is saved until Save).
    _bindDropzone() {
        const pane = document.getElementById('ext-editor-pane');
        if (!pane || pane._dropBound) return;
        pane._dropBound = true;

        pane.addEventListener('dragover', (ev) => {
            ev.preventDefault();
            pane.classList.add('ext-drop-hover');
        });
        pane.addEventListener('dragleave', (ev) => {
            if (ev.target === pane) pane.classList.remove('ext-drop-hover');
        });
        pane.addEventListener('drop', (ev) => {
            ev.preventDefault();
            pane.classList.remove('ext-drop-hover');
            const file = ev.dataTransfer?.files?.[0];
            if (!file) return;
            if (!/\.(rhai|txt)$/i.test(file.name)) {
                window.Notify?.toast('Drop a .rhai script file.', 'warning');
                return;
            }
            if (file.size > 1024 * 1024) {
                window.Notify?.toast('Script too large (max 1 MB).', 'error');
                return;
            }
            const reader = new FileReader();
            reader.onload = () => {
                const nameInput = document.getElementById('ext-name-input');
                const editor = document.getElementById('ext-code-editor');
                if (nameInput) nameInput.value = file.name.replace(/\.(rhai|txt)$/i, '');
                if (editor) {
                    editor.value = String(reader.result ?? '');
                    this._autosave._dirty = true;
                }
                this._current = null;
                const title = document.getElementById('ext-editor-title');
                if (title) title.textContent = `Dropped ${file.name} - click Save to upload`;
                window.Notify?.toast(`Loaded "${file.name}" - review and Save to upload.`, 'info');
                nameInput?.focus();
            };
            reader.onerror = () => window.Notify?.toast('Could not read dropped file.', 'error');
            reader.readAsText(file);
        });
    },

    // ── Kind switching ────────────────────────────────────────────────────────

    setKind(kind) {
        this._kind    = kind;
        this._current = null;
        ['extensions','modules'].forEach(k => {
            const btn = document.getElementById(`scripts-tab-${k}`);
            if (!btn) return;
            btn.classList.toggle('active',   k === kind);
            btn.style.opacity = k === kind ? '1' : '0.5';
        });
        const badge = document.getElementById('scripts-kind-badge');
        if (badge) {
            if (kind === 'extensions') {
                badge.textContent = 'Agent-side · pushed via ext:load';
                badge.className   = 'text-xs text-green-400 italic';
            } else {
                badge.textContent = 'Server-side · run by Rhai engine on session events';
                badge.className   = 'text-xs text-yellow-400 italic';
            }
        }
        const dirLabel = document.getElementById('ext-dir-label');
        if (dirLabel) dirLabel.textContent = kind === 'modules' ? 'modules/' : 'extensions/';
        this.loadList();
        this._renderEditor(null, '');
        this._syncDeployUI();
    },

    // ── API helpers ───────────────────────────────────────────────────────────

    _base() { return window.Auth.url.replace(/\/+$/, ''); },
    _hdr()  { return { 'X-API-KEY': window.Auth.key, 'Content-Type': 'application/json' }; },

    _listEndpoint(kind) {
        return kind === 'modules'
            ? `${this._base()}/api/modules`
            : `${this._base()}/api/extensions`;
    },
    _fileEndpoint(kind, name) {
        const seg = kind === 'modules' ? 'modules' : 'extensions';
        return `${this._base()}/api/${seg}/${encodeURIComponent(name)}`;
    },
    _listKey(kind) { return kind === 'modules' ? 'modules' : 'extensions'; },

    // ── Load ──────────────────────────────────────────────────────────────────

    async loadList() {
        try {
            const r = await fetch(this._listEndpoint(this._kind),
                { headers: { 'X-API-KEY': window.Auth.key } });
            const data = await r.json();
            // /api/modules returns a plain array; /api/extensions returns {extensions:[]}
            this._lists[this._kind] = Array.isArray(data)
                ? data
                : (data[this._listKey(this._kind)] || []);
        } catch (_) {
            this._lists[this._kind] = [];
        }
        this._renderList();
        if (this._kind === 'extensions' && window.ReconConfig?._onExtensionsLoaded) {
            window.ReconConfig._onExtensionsLoaded(this._lists.extensions);
        }
    },

    async loadFile(name) {
        try {
            const r = await fetch(this._fileEndpoint(this._kind, name),
                { headers: { 'X-API-KEY': window.Auth.key } });
            if (!r.ok) { window.Notify?.toast(`Not found: ${name}`, 'error'); return; }
            const { content } = await r.json();
            this._renderEditor(name, content);
            this._current = name;
            this._highlightList(name);
        } catch (e) {
            window.Notify?.toast(`Load error: ${e.message}`, 'error');
        }
    },

    // ── Save ──────────────────────────────────────────────────────────────────

    async save() {
        const name    = document.getElementById('ext-name-input')?.value.trim();
        const content = document.getElementById('ext-code-editor')?.value ?? '';
        if (!name) { window.Notify?.toast('Enter a script name.', 'warning'); return; }
        if (!/^[a-zA-Z0-9_\-]+$/.test(name)) {
            window.Notify?.toast('Name: letters, numbers, _ and - only.', 'warning'); return;
        }
        try {
            const r = await fetch(this._fileEndpoint(this._kind, name), {
                method: 'PUT', headers: this._hdr(),
                body: JSON.stringify({ content }),
            });
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            this._current = name;
            this._autosave._dirty    = false;
            this._autosave._last     = content;
            this._autosave._lastName = name;
            this._autosave._failNotified = false;
            await this.loadList();
            this._highlightList(name);
            const dir = this._kind === 'modules' ? 'modules' : 'extensions';
            window.Notify?.toast(`Saved ./${dir}/${name}.rhai`, 'success');
        } catch (e) {
            window.Notify?.toast(`Save failed: ${e.message}`, 'error');
        }
    },

    // ── Delete ────────────────────────────────────────────────────────────────

    async deleteScript(name) {
        const label = `${name}.rhai  (${this._kind})`;
        if (!await window.Modal.confirm(`Delete "${label}"? This cannot be undone.`, 'error')) return;
        try {
            const r = await fetch(this._fileEndpoint(this._kind, name), {
                method: 'DELETE', headers: { 'X-API-KEY': window.Auth.key },
            });
            if (r.status === 404) { window.Notify?.toast('Already deleted.', 'warning'); }
            else if (!r.ok) throw new Error(`HTTP ${r.status}`);
            if (this._current === name) { this._renderEditor(null, ''); this._current = null; }
            await this.loadList();
            window.Notify?.toast(`Deleted "${name}.rhai"`, 'success');
        } catch (e) {
            window.Notify?.toast(`Delete failed: ${e.message}`, 'error');
        }
    },

    // ── Deploy (extensions only) ──────────────────────────────────────────────

    // POST /api/hosts/:id/extensions/:name - the server reads the script
    // from ./extensions/, wraps it as ext:load and queues it to the agent.
    async deploy(sessionId) {
        if (this._kind !== 'extensions') {
            window.Notify?.toast('Deploy is only available for extensions.', 'warning'); return;
        }
        const name = document.getElementById('ext-name-input')?.value.trim();
        if (!name) { window.Notify?.toast('Save the script first.', 'warning'); return; }
        sessionId = sessionId || document.getElementById('ext-deploy-session')?.value;
        if (!sessionId) { window.Notify?.toast('No session selected.', 'warning'); return; }
        try {
            const r = await fetch(
                `${this._base()}/api/hosts/${sessionId}/extensions/${encodeURIComponent(name)}`,
                { method: 'POST', headers: { 'X-API-KEY': window.Auth.key } });
            if (r.status === 401) return window.Auth.logout();
            const data = await r.json().catch(() => null);
            if (!r.ok) {
                window.Notify?.toast(`Deploy failed: ${data?.error || `HTTP ${r.status}`}`, 'error');
                return;
            }
            window.Notify?.toast(data?.message || `Deployed "${name}" to session #${sessionId}`, 'success');
        } catch (e) {
            window.Notify?.toast(`Deploy failed: ${e.message}`, 'error');
        }
    },

    // Fill the deploy target dropdown from the live host list; hide the
    // deploy controls when editing server-side modules.
    _syncDeployUI() {
        const sel = document.getElementById('ext-deploy-session');
        const btn = document.getElementById('ext-deploy-btn');
        const show = this._kind === 'extensions';
        if (sel) sel.style.display = show ? '' : 'none';
        if (btn) btn.style.display = show ? '' : 'none';
        if (!show || !sel) return;
        const prev = sel.value;
        const hosts = window.API?.hosts || [];
        sel.innerHTML = hosts.length
            ? hosts.map(h => `<option value="${h.id}">#${h.id} ${h.hostname || ''}</option>`).join('')
            : '<option value="">No active sessions</option>';
        if (prev) sel.value = prev;
    },

    // ── Auto-save ─────────────────────────────────────────────────────────────
    //
    // Off by default. When enabled, a timer fires every `_autosave.sec`
    // seconds and PUTs the current buffer - but only if something actually
    // changed since the last save/load. Settings (on/off + interval) persist
    // in localStorage; the controls live in the 3-dots menu in the editor
    // toolbar, which opens on hover and on click.

    _loadAutosaveSettings() {
        try {
            const s = JSON.parse(localStorage.getItem('rcm-ext-autosave') || 'null');
            if (s && typeof s === 'object') {
                if (typeof s.on === 'boolean') this._autosave.on = s.on;
                if (Number.isFinite(s.sec)) {
                    this._autosave.sec = Math.min(300, Math.max(2, Math.round(s.sec)));
                }
            }
        } catch (_) { /* corrupt entry - keep defaults */ }
    },

    _saveAutosaveSettings() {
        try {
            localStorage.setItem('rcm-ext-autosave',
                JSON.stringify({ on: this._autosave.on, sec: this._autosave.sec }));
        } catch (_) { /* private mode - session-only settings */ }
    },

    // Hover opens the menu, hover-off closes it; clicking the 3 dots toggles
    // it; a click anywhere outside also closes it (touch / keyboard paths).
    _bindAutosaveMenu() {
        if (this._autosave._menuBound) return;
        const wrap = document.getElementById('ext-autosave-menu-wrap');
        const btn  = document.getElementById('ext-autosave-menu-btn');
        const menu = document.getElementById('ext-autosave-menu');
        if (!wrap || !btn || !menu) return;
        this._autosave._menuBound = true;

        const show = () => menu.classList.remove('hidden');
        const hide = () => menu.classList.add('hidden');

        // Click "pins" the menu open (survives hover-off); clicking the dots
        // again unpins and closes it. Without a pin, hover shows it and
        // hover-off hides it - the hide is deferred briefly (hover intent)
        // and cancelled the moment the pointer reaches the dropdown, so
        // fast diagonal mouse paths can't snap it shut.
        let pinned = false;
        let hideTimer = null;
        const cancelHide = () => { if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; } };
        const scheduleHide = () => {
            cancelHide();
            hideTimer = setTimeout(() => { if (!pinned) hide(); }, 280);
        };
        wrap.addEventListener('mouseenter', () => { cancelHide(); show(); });
        wrap.addEventListener('mouseleave', scheduleHide);
        menu.addEventListener('mouseenter', cancelHide);
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            cancelHide();
            if (pinned) { pinned = false; hide(); }
            else        { pinned = true;  show(); }
        });
        document.addEventListener('click', (e) => {
            if (!wrap.contains(e.target)) { pinned = false; cancelHide(); hide(); }
        });

        // Dirty tracking: any edit marks the buffer unsaved.
        const markDirty = () => { this._autosave._dirty = true; };
        document.getElementById('ext-code-editor')?.addEventListener('input', markDirty);
        document.getElementById('ext-name-input')?.addEventListener('input', markDirty);

        const tgl = document.getElementById('ext-autosave-toggle');
        if (tgl) {
            tgl.checked = this._autosave.on;
            tgl.addEventListener('change', () => this._onAutosaveToggle(tgl));
        }
        const ivl = document.getElementById('ext-autosave-interval');
        if (ivl) {
            ivl.value = this._autosave.sec;
            ivl.addEventListener('change', () => this._onAutosaveInterval(ivl));
        }

        // Restore an enabled session (e.g. page reload with autosave on).
        if (this._autosave.on) this._autosaveStart();
    },

    _onAutosaveToggle(cb) {
        this._autosave.on = !!cb.checked;
        this._saveAutosaveSettings();
        if (this._autosave.on) {
            this._autosave._dirty = true;   // first tick syncs the current buffer
            this._autosaveStart();
            window.Notify?.toast(`Auto-save on - every ${this._autosave.sec}s`, 'info');
        } else {
            this._autosaveStop();
            window.Notify?.toast('Auto-save off.', 'info');
        }
    },

    _onAutosaveInterval(inp) {
        let v = parseInt(inp.value, 10);
        if (!Number.isFinite(v)) v = 10;
        v = Math.min(300, Math.max(2, v));
        inp.value = v;
        this._autosave.sec = v;
        this._saveAutosaveSettings();
        if (this._autosave.on) this._autosaveStart();   // restart at new cadence
    },

    _autosaveStart() {
        this._autosaveStop();
        this._autosave._timer =
            setInterval(() => this._autosaveTick(), this._autosave.sec * 1000);
    },

    _autosaveStop() {
        if (this._autosave._timer) {
            clearInterval(this._autosave._timer);
            this._autosave._timer = null;
        }
    },

    _autosaveTick() {
        const a = this._autosave;
        if (!a.on || a._saving || !a._dirty) return;
        const name    = document.getElementById('ext-name-input')?.value.trim() || '';
        const content = document.getElementById('ext-code-editor')?.value ?? '';
        if (name === a._lastName && content === a._last) { a._dirty = false; return; }
        // Invalid/empty name: stay quiet and retry on the next tick once fixed.
        if (!/^[a-zA-Z0-9_\-]+$/.test(name)) return;
        this._autosaveSave(name, content);
    },

    async _autosaveSave(name, content) {
        const a = this._autosave;
        a._saving = true;
        try {
            const r = await fetch(this._fileEndpoint(this._kind, name), {
                method: 'PUT', headers: this._hdr(),
                body: JSON.stringify({ content }),
            });
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            this._current = name;
            a._dirty = false;
            a._last = content;
            a._lastName = name;
            a._failNotified = false;
            await this.loadList();
            this._highlightList(name);
            const dir = this._kind === 'modules' ? 'modules' : 'extensions';
            window.Notify?.toast(`Auto-saved ./${dir}/${name}.rhai`, 'success');
        } catch (e) {
            // One failure toast per outage, reset on the next successful save.
            if (!a._failNotified) {
                a._failNotified = true;
                window.Notify?.toast(`Auto-save failed: ${e.message}`, 'error');
            }
        } finally {
            a._saving = false;
        }
    },

    // ── Exposed to other modules ──────────────────────────────────────────────

    listNames(kind) { return [...(this._lists[kind || this._kind] || [])]; },

    // ── New script ────────────────────────────────────────────────────────────

    newScript() {
        this._current = null;
        this._highlightList('');
        this._renderEditor(null, '');
        document.getElementById('ext-name-input')?.focus();
    },

    filterList() { this._renderList(); },

    // ── Rendering ─────────────────────────────────────────────────────────────

    _renderList() {
        const ctr    = document.getElementById('ext-list');
        const filter = (document.getElementById('ext-search')?.value ?? '').toLowerCase();
        if (!ctr) return;

        const all     = this._lists[this._kind] || [];
        const visible = filter ? all.filter(n => n.toLowerCase().includes(filter)) : all;

        if (!visible.length) {
            ctr.innerHTML =
                `<p class="text-gray-500 text-xs italic p-3 text-center">` +
                (filter ? 'No matches.' : `No ${this._kind} yet.`) + `</p>`;
            return;
        }

        ctr.innerHTML = visible.map(name => `
            <div id="ext-item-${this._esc(name)}"
                 class="ext-list-item flex items-center gap-2 px-3 py-2
                        hover:bg-gray-700/60 cursor-pointer group
                        border-b border-gray-700/30 last:border-0
                        ${name === this._current ? 'bg-gray-700/80 text-white' : 'text-gray-300'}"
                 onclick="window.ExtManager.loadFile('${this._esc(name)}')">
              <i class="fas fa-file-code ${this._kind === 'modules' ? 'text-yellow-400' : 'text-green-400'} text-xs w-4 flex-shrink-0"></i>
              <span class="text-xs font-mono flex-1 truncate">${this._esc(name)}.rhai</span>
              <button onclick="event.stopPropagation();window.ExtManager.deleteScript('${this._esc(name)}')"
                      class="opacity-0 group-hover:opacity-100 text-red-400 hover:text-red-300 text-xs"
                      title="Delete">
                <i class="fas fa-trash"></i>
              </button>
            </div>`).join('');
    },

    _highlightList(name) {
        document.querySelectorAll('.ext-list-item').forEach(el => {
            const active = el.id === `ext-item-${this._esc(name)}`;
            el.classList.toggle('bg-gray-700/80', active);
            el.classList.toggle('text-white', active);
            el.classList.toggle('text-gray-300', !active);
        });
    },

    _renderEditor(name, content) {
        const nameEl  = document.getElementById('ext-name-input');
        const codeEl  = document.getElementById('ext-code-editor');
        const titleEl = document.getElementById('ext-editor-title');

        const extStub = [
            '// Agent-side extension script',
            '// Runs on the agent via ext:load',
            '//',
            '// Built-ins: exec_os(cmd), exec_os_timeout(cmd, secs),',
            '//            internal_self_path(), internal_env(var), print_log(msg)',
            '',
            'let out = exec_os("whoami");',
            'print_log("[ext] " + out);',
            'out',
        ].join('\n');

        const modStub = [
            '// Server-side module script',
            '// Runs on the server Rhai engine when triggered',
            '//',
            '// Built-ins: send_c2_command(session_id, cmd),',
            '//            send_c2_extension(session_id, ext_name, args)',
            '',
            'fn run(session_id) {',
            '    send_c2_command(session_id, "shell whoami");',
            '    "done"',
            '}',
        ].join('\n');

        if (nameEl)  nameEl.value = name ?? '';
        if (codeEl)  codeEl.value = content || (name ? '' : (this._kind === 'modules' ? modStub : extStub));
        if (titleEl) titleEl.textContent = name ? `${name}.rhai` : `New ${this._kind.slice(0, -1)}`;

        // Fresh buffer: nothing unsaved, snapshot as the new baseline.
        this._autosave._dirty    = false;
        this._autosave._last     = codeEl ? codeEl.value : '';
        this._autosave._lastName = name || '';
    },

    _esc(s) {
        return String(s)
            .replace(/&/g,'&amp;').replace(/</g,'&lt;')
            .replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
    },
};