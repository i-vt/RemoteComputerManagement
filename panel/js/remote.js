// panel/js/remote.js - Interactive access: PTY shell terminals and live
// screen streaming with input forwarding.
//
// Live data arrives as chunked NDJSON over fetch ReadableStream (keeps
// the X-API-KEY header, unlike WebSocket/EventSource). The terminal is a
// minimal VT renderer (no external dependency is vendored for this); the
// screen viewer is a canvas that composites full JPEG frames plus
// dirty-tile deltas and forwards mouse/keyboard events back.

(function () {
    'use strict';

    // ── Small utilities ────────────────────────────────────────────────

    function b64FromBytes(bytes) {
        let bin = '';
        const CHUNK = 0x8000;
        for (let i = 0; i < bytes.length; i += CHUNK) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
        }
        return btoa(bin);
    }

    function bytesFromB64(b64) {
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    // Read one chunked NDJSON response, calling onEvent per parsed line.
    async function readNdjson(res, onEvent) {
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf('\n')) >= 0) {
                const line = buf.slice(0, idx);
                buf = buf.slice(idx + 1);
                if (!line.trim()) continue;
                try { onEvent(JSON.parse(line)); } catch (_) { /* partial frame: skip */ }
            }
        }
    }

    // ── Minimal VT renderer ────────────────────────────────────────────
    // Supports: printable text, CR/LF/BS/TAB, SGR (16/256/24-bit color,
    // bold, inverse), cursor moves (A/B/C/D/E/F/G/H/f/d), ED/EL, IL/DL,
    // ICH/DCH/ECH, SU/SD, DECSTBM scroll region, save/restore cursor,
    // alt screen (1049 treated as clear), OSC ignore.

    const FG_BASE = ['#c9d1d9'];
    const PALETTE16 = [
        '#484f58', '#ff7b72', '#3fb950', '#d29922',
        '#58a6ff', '#bc8cff', '#39c5cf', '#b1bac4',
        '#6e7681', '#ffa198', '#56d364', '#e3b341',
        '#79c0ff', '#d2a8ff', '#56d4dd', '#f0f6fc',
    ];

    function palette256(n) {
        if (n < 16) return PALETTE16[n];
        if (n < 232) {
            const i = n - 16;
            const r = Math.floor(i / 36), g = Math.floor((i % 36) / 6), b = i % 6;
            const c = v => (v === 0 ? 0 : 55 + v * 40);
            return `rgb(${c(r)},${c(g)},${c(b)})`;
        }
        const g = 8 + (n - 232) * 10;
        return `rgb(${g},${g},${g})`;
    }

    class VTerm {
        constructor(cols, rows) {
            this.defaultFg = FG_BASE[0];
            this.defaultBg = '#0d1117';
            this.reset(cols, rows);
        }

        reset(cols, rows) {
            this.cols = cols; this.rows = rows;
            this.cx = 0; this.cy = 0;
            this.fg = null; this.bg = null; this.bold = false; this.inverse = false;
            this.scrollTop = 0; this.scrollBottom = rows - 1;
            this.saved = { x: 0, y: 0 };
            this.grid = [];
            for (let y = 0; y < rows; y++) this.grid.push(this.blankRow());
        }

        blankCell() { return { c: ' ', fg: null, bg: null, bold: false, inverse: false }; }
        blankRow() {
            const row = [];
            for (let x = 0; x < this.cols; x++) row.push(this.blankCell());
            return row;
        }

        resize(cols, rows) {
            if (cols === this.cols && rows === this.rows) return;
            const ng = [];
            for (let y = 0; y < rows; y++) {
                const row = this.blankRow();
                if (y < this.rows) {
                    for (let x = 0; x < Math.min(cols, this.cols); x++) row[x] = this.grid[y][x];
                }
                ng.push(row);
            }
            this.grid = ng;
            this.cols = cols; this.rows = rows;
            this.scrollTop = 0; this.scrollBottom = rows - 1;
            this.cx = Math.min(this.cx, cols - 1);
            this.cy = Math.min(this.cy, rows - 1);
        }

        scrollUp(n) {
            for (let i = 0; i < n; i++) {
                this.grid.splice(this.scrollTop, 1);
                this.grid.splice(this.scrollBottom, 0, this.blankRow());
            }
        }

        scrollDown(n) {
            for (let i = 0; i < n; i++) {
                this.grid.splice(this.scrollBottom, 1);
                this.grid.splice(this.scrollTop, 0, this.blankRow());
            }
        }

        newline() {
            if (this.cy === this.scrollBottom) this.scrollUp(1);
            else this.cy = Math.min(this.cy + 1, this.rows - 1);
        }

        put(ch) {
            if (this.cx >= this.cols) { this.cx = 0; this.newline(); }
            const cell = this.grid[this.cy][this.cx];
            cell.c = ch;
            cell.fg = this.fg; cell.bg = this.bg;
            cell.bold = this.bold; cell.inverse = this.inverse;
            this.cx++;
        }

        csi(params, final, priv) {
            const p = params.length ? params : [0];
            const n = i => (p[i] === 0 || p[i] === undefined ? 1 : p[i]);
            switch (final) {
                case 'A': this.cy = Math.max(this.scrollTop, this.cy - n(0)); break;
                case 'B': this.cy = Math.min(this.scrollBottom, this.cy + n(0)); break;
                case 'C': this.cx = Math.min(this.cols - 1, this.cx + n(0)); break;
                case 'D': this.cx = Math.max(0, this.cx - n(0)); break;
                case 'E': this.cy = Math.min(this.scrollBottom, this.cy + n(0)); this.cx = 0; break;
                case 'F': this.cy = Math.max(this.scrollTop, this.cy - n(0)); this.cx = 0; break;
                case 'G': this.cx = Math.min(this.cols - 1, n(0) - 1); break;
                case 'd': this.cy = Math.min(this.rows - 1, n(0) - 1); break;
                case 'H': case 'f':
                    this.cy = Math.min(this.rows - 1, (p[0] || 1) - 1);
                    this.cx = Math.min(this.cols - 1, (p[1] || 1) - 1);
                    break;
                case 'J': {
                    const mode = p[0] || 0;
                    if (mode === 2 || mode === 3) {
                        for (let y = 0; y < this.rows; y++) this.grid[y] = this.blankRow();
                    } else if (mode === 1) {
                        for (let y = 0; y < this.cy; y++) this.grid[y] = this.blankRow();
                        for (let x = 0; x <= this.cx; x++) this.grid[this.cy][x] = this.blankCell();
                    } else {
                        for (let x = this.cx; x < this.cols; x++) this.grid[this.cy][x] = this.blankCell();
                        for (let y = this.cy + 1; y < this.rows; y++) this.grid[y] = this.blankRow();
                    }
                    break;
                }
                case 'K': {
                    const mode = p[0] || 0;
                    if (mode === 2) this.grid[this.cy] = this.blankRow();
                    else if (mode === 1) {
                        for (let x = 0; x <= this.cx; x++) this.grid[this.cy][x] = this.blankCell();
                    } else {
                        for (let x = this.cx; x < this.cols; x++) this.grid[this.cy][x] = this.blankCell();
                    }
                    break;
                }
                case 'L': {
                    const count = Math.min(n(0), this.scrollBottom - this.cy + 1);
                    for (let i = 0; i < count; i++) {
                        this.grid.splice(this.scrollBottom, 1);
                        this.grid.splice(this.cy, 0, this.blankRow());
                    }
                    break;
                }
                case 'M': {
                    const count = Math.min(n(0), this.scrollBottom - this.cy + 1);
                    for (let i = 0; i < count; i++) {
                        this.grid.splice(this.cy, 1);
                        this.grid.splice(this.scrollBottom, 0, this.blankRow());
                    }
                    break;
                }
                case 'P': {
                    const row = this.grid[this.cy];
                    const count = Math.min(n(0), this.cols - this.cx);
                    row.splice(this.cx, count);
                    for (let i = 0; i < count; i++) row.push(this.blankCell());
                    break;
                }
                case 'X': {
                    const count = Math.min(n(0), this.cols - this.cx);
                    for (let x = this.cx; x < this.cx + count; x++) this.grid[this.cy][x] = this.blankCell();
                    break;
                }
                case '@': {
                    const row = this.grid[this.cy];
                    const count = Math.min(n(0), this.cols - this.cx);
                    const blanks = [];
                    for (let i = 0; i < count; i++) blanks.push(this.blankCell());
                    row.splice(this.cx, 0, ...blanks);
                    row.length = this.cols;
                    break;
                }
                case 'S': this.scrollUp(n(0)); break;
                case 'T': this.scrollDown(n(0)); break;
                case 'r':
                    this.scrollTop = Math.max(0, (p[0] || 1) - 1);
                    this.scrollBottom = Math.min(this.rows - 1, (p[1] || this.rows) - 1);
                    if (this.scrollBottom < this.scrollTop) {
                        this.scrollTop = 0; this.scrollBottom = this.rows - 1;
                    }
                    this.cx = 0; this.cy = 0;
                    break;
                case 's': this.saved = { x: this.cx, y: this.cy }; break;
                case 'u': this.cx = this.saved.x; this.cy = this.saved.y; break;
                case 'h': case 'l':
                    if (priv && (p[0] === 1049 || p[0] === 1047)) {
                        // Alt screen: approximated as clear + home.
                        for (let y = 0; y < this.rows; y++) this.grid[y] = this.blankRow();
                        this.cx = 0; this.cy = 0;
                    }
                    break;
                case 'm': this.sgr(p); break;
            }
        }

        sgr(p) {
            if (!p.length) p = [0];
            for (let i = 0; i < p.length; i++) {
                const v = p[i];
                if (v === 0) { this.fg = null; this.bg = null; this.bold = false; this.inverse = false; }
                else if (v === 1) this.bold = true;
                else if (v === 22) this.bold = false;
                else if (v === 7) this.inverse = true;
                else if (v === 27) this.inverse = false;
                else if (v === 39) this.fg = null;
                else if (v === 49) this.bg = null;
                else if (v >= 30 && v <= 37) this.fg = PALETTE16[v - 30];
                else if (v >= 90 && v <= 97) this.fg = PALETTE16[v - 90 + 8];
                else if (v >= 40 && v <= 47) this.bg = PALETTE16[v - 40];
                else if (v >= 100 && v <= 107) this.bg = PALETTE16[v - 100 + 8];
                else if (v === 38 || v === 48) {
                    const isFg = v === 38;
                    if (p[i + 1] === 5 && p[i + 2] !== undefined) {
                        const color = palette256(p[i + 2]);
                        if (isFg) this.fg = color; else this.bg = color;
                        i += 2;
                    } else if (p[i + 1] === 2 && p[i + 4] !== undefined) {
                        const color = `rgb(${p[i + 2]},${p[i + 3]},${p[i + 4]})`;
                        if (isFg) this.fg = color; else this.bg = color;
                        i += 4;
                    }
                }
            }
        }

        // Feed a decoded string. Returns nothing; call render() after.
        write(text) {
            let state = 'ground';
            let params = '';
            let osc = '';
            let priv = false;
            for (const ch of text) {
                if (state === 'osc') {
                    if (ch === '\x07') { state = 'ground'; osc = ''; }
                    else if (ch === '\x1b') { state = 'osc-esc'; }
                    else osc += ch;
                    continue;
                }
                if (state === 'osc-esc') {
                    state = ch === '\\' ? 'ground' : 'osc';
                    if (state === 'ground') osc = '';
                    continue;
                }
                if (state === 'esc') {
                    if (ch === '[') { state = 'csi'; params = ''; priv = false; }
                    else if (ch === ']') { state = 'osc'; osc = ''; }
                    else if (ch === 'M') { if (this.cy === this.scrollTop) this.scrollDown(1); else this.cy = Math.max(0, this.cy - 1); state = 'ground'; }
                    else if (ch === 'D') { this.newline(); state = 'ground'; }
                    else if (ch === 'E') { this.newline(); this.cx = 0; state = 'ground'; }
                    else if (ch === 'c') { this.reset(this.cols, this.rows); state = 'ground'; }
                    else if (ch === '7') { this.saved = { x: this.cx, y: this.cy }; state = 'ground'; }
                    else if (ch === '8') { this.cx = this.saved.x; this.cy = this.saved.y; state = 'ground'; }
                    else if (ch === '(' || ch === ')' || ch === '#' || ch === '%') { state = 'esc-skip1'; }
                    else state = 'ground';
                    continue;
                }
                if (state === 'esc-skip1') { state = 'ground'; continue; }
                if (state === 'csi') {
                    if (ch >= '0' && ch <= '9' || ch === ';') { params += ch; continue; }
                    if (ch === '?') { priv = true; continue; }
                    if (ch >= '@' && ch <= '~') {
                        const p = params === '' ? [] : params.split(';').map(s => (s === '' ? 0 : parseInt(s, 10)));
                        this.csi(p, ch, priv);
                        state = 'ground';
                        continue;
                    }
                    state = 'ground';
                    continue;
                }
                // ground state
                if (ch === '\x1b') { state = 'esc'; continue; }
                if (ch === '\r') { this.cx = 0; continue; }
                if (ch === '\n' || ch === '\x0b' || ch === '\x0c') { this.newline(); continue; }
                if (ch === '\b') { this.cx = Math.max(0, this.cx - 1); continue; }
                if (ch === '\t') { this.cx = Math.min(this.cols - 1, (this.cx & ~7) + 8); continue; }
                if (ch < ' ' || ch === '\x7f') continue;
                this.put(ch);
            }
        }

        // Render into a container element as styled spans, one div per row.
        render(container) {
            const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
            const html = this.grid.map(row => {
                let out = '', run = '', curKey = null, curStyle = null;
                const flush = () => {
                    if (!run) return;
                    out += curStyle ? `<span style="${curStyle}">${esc(run)}</span>` : esc(run);
                    run = '';
                };
                for (const cell of row) {
                    let fg = cell.fg, bg = cell.bg;
                    if (cell.inverse) { const t = fg; fg = bg || this.defaultBg; bg = t || this.defaultFg; }
                    const key = (fg || '') + '|' + (bg || '') + '|' + (cell.bold ? 'b' : '');
                    if (key !== curKey) {
                        flush();
                        curKey = key;
                        curStyle = '';
                        if (fg) curStyle += `color:${fg};`;
                        if (bg) curStyle += `background:${bg};`;
                        if (cell.bold) curStyle += 'font-weight:700;';
                        if (!curStyle) curStyle = null;
                    }
                    run += cell.c;
                }
                flush();
                return `<div class="vterm-row">${out || '&nbsp;'}</div>`;
            }).join('');
            container.innerHTML = html;
        }
    }

    // ── Remote manager ─────────────────────────────────────────────────

    window.Remote = {
        sessionId: null,
        ptys: {},          // ptyId -> { term, reader controller, decoder }
        activePty: null,
        screen: { streamId: null, abort: null, width: 0, height: 0 },
        _renderPending: {},

        async init() {
            const sel = document.getElementById('remote-session-select');
            if (!sel) return;
            await window.API?.refreshHosts();
            this._populateSessionSelect();
            // Auto-refresh: the dropdown must track reconnects (new session
            // ids) and drop dead sessions without a page reload.
            if (this._sessTimer) clearInterval(this._sessTimer);
            this._sessTimer = setInterval(() => this._populateSessionSelect(), 5000);
            this.refreshPtyList();
            this.refreshStreamList();
            // Multi-operator: pty/stream lists must track what other users
            // open on the same session without a page refresh.
            if (this._listTimer) clearInterval(this._listTimer);
            this._listTimer = setInterval(() => {
                this.refreshPtyList();
                this.refreshStreamList();
            }, 5000);
        },

        _populateSessionSelect() {
            const sel = document.getElementById('remote-session-select');
            if (!sel) return;
            const hosts = window.API.freshHosts ? window.API.freshHosts() : (window.API.hosts || []);
            const prev = this.sessionId;
            sel.innerHTML = '<option value="">Select session…</option>' + hosts.map(h => {
                const label = `${h.hostname || 'unknown'} (${h.ip || ''}) #${h.id} - ${h.os || ''}`;
                return `<option value="${h.id}">${escHtml(label)}</option>`;
            }).join('');
            if (prev && hosts.some(h => String(h.id) === String(prev))) {
                sel.value = prev;
            } else if (hosts.length) {
                this.sessionId = String(hosts[0].id);
                sel.value = this.sessionId;
            } else {
                this.sessionId = null;
            }
        },

        onSessionChange() {
            const sel = document.getElementById('remote-session-select');
            this.closeAllPtys();
            this.stopScreenLocal();
            this.sessionId = sel.value || null;
            this.refreshPtyList();
            this.refreshStreamList();
        },

        // ── PTY tabs ───────────────────────────────────────────────────

        openPty: async function () {
            if (!this.sessionId) return window.Modal.alert('Select a session first', 'warning');
            const shell = document.getElementById('remote-shell-select').value;
            const { cols, rows } = this.termSize();
            const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/pty`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ shell, cols, rows }),
            });
            const data = await res.json();
            if (!res.ok) return window.Modal.alert(data.error || 'PTY open failed', 'error');
            this.attachPty(data.pty_id, shell);
        },

        attachPty(ptyId, shell) {
            if (this.ptys[ptyId]) { this.selectPty(ptyId); return; }
            const { cols, rows } = this.termSize();
            const abort = new AbortController();
            const entry = {
                term: new VTerm(cols, rows),
                abort,
                decoder: new TextDecoder('utf-8'),
                shell: shell || 'shell',
                alive: true,
            };
            this.ptys[ptyId] = entry;
            this.renderTabs();
            this.selectPty(ptyId);

            // Stream live output (chunked NDJSON).
            (async () => {
                try {
                    const res = await window.API.apiFetch(
                        `/api/sessions/${this.sessionId}/pty?stream=1&id=${ptyId}`,
                        { signal: abort.signal });
                    if (!res.ok) { entry.alive = false; this.renderTabs(); return; }
                    await readNdjson(res, ev => {
                        if (ev.type === 'out') {
                            const text = entry.decoder.decode(bytesFromB64(ev.data), { stream: true });
                            entry.term.write(text);
                            this.scheduleRender(ptyId);
                        } else if (ev.type === 'exit') {
                            entry.alive = false;
                            entry.term.write(`\r\n[process exited: ${ev.code}]\r\n`);
                            this.scheduleRender(ptyId);
                            this.renderTabs();
                        }
                    });
                } catch (e) {
                    if (e && e.message === 'unauthorized') return;
                }
                entry.alive = false;
                this.renderTabs();
            })();
        },

        scheduleRender(ptyId) {
            if (ptyId !== this.activePty) return;
            if (this._renderPending[ptyId]) return;
            this._renderPending[ptyId] = true;
            requestAnimationFrame(() => {
                delete this._renderPending[ptyId];
                const container = document.getElementById('remote-term-screen');
                const entry = this.ptys[ptyId];
                if (container && entry && ptyId === this.activePty) entry.term.render(container);
            });
        },

        selectPty(ptyId) {
            this.activePty = ptyId;
            this.renderTabs();
            const container = document.getElementById('remote-term-screen');
            const entry = this.ptys[ptyId];
            if (container && entry) {
                entry.term.render(container);
                container.parentElement.focus();
            }
        },

        closePty(ptyId) {
            const entry = this.ptys[ptyId];
            if (!entry) return;
            if (entry.alive && this.sessionId) {
                window.API.apiFetch(`/api/sessions/${this.sessionId}/pty/${ptyId}/close`,
                    { method: 'POST' }).catch(() => {});
            }
            entry.abort.abort();
            delete this.ptys[ptyId];
            if (this.activePty === ptyId) {
                this.activePty = Object.keys(this.ptys)[0] || null;
                const container = document.getElementById('remote-term-screen');
                if (container) {
                    container.innerHTML = '<div style="color:#6e7681;padding:8px;">No terminal selected</div>';
                }
                if (this.activePty) this.selectPty(this.activePty);
            }
            this.renderTabs();
            this.refreshPtyList();
        },

        closeAllPtys() {
            Object.keys(this.ptys).forEach(id => this.closePty(id));
        },

        renderTabs() {
            const bar = document.getElementById('remote-term-tabs');
            if (!bar) return;
            bar.innerHTML = Object.keys(this.ptys).map(id => {
                const e = this.ptys[id];
                const active = id === this.activePty ? 'background:#21262d;color:#f0f6fc;' : 'color:#8b949e;';
                const dead = e.alive ? '' : ' (exited)';
                return `<span style="cursor:pointer;padding:2px 10px;border-radius:6px;font-size:12px;${active}"
                    onclick="window.Remote.selectPty('${id}')">${escHtml(e.shell)}${dead}
                    <b style="margin-left:6px;cursor:pointer;" onclick="event.stopPropagation();window.Remote.closePty('${id}')">&times;</b></span>`;
            }).join('');
        },

        async refreshPtyList() {
            const box = document.getElementById('remote-pty-list');
            if (!box || !this.sessionId) { if (box) box.innerHTML = ''; return; }
            try {
                const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/pty`);
                if (!res.ok) return;
                const list = await res.json();
                box.innerHTML = list.map(p => {
                    const attached = this.ptys[p.id] ? ' (attached)' : '';
                    const state = p.alive ? 'alive' : `exited(${p.exit_code ?? '?'})`;
                    return `<span style="margin-right:10px;font-size:12px;color:#8b949e;">${escHtml(p.shell)} ${p.cols}x${p.rows} [${state}]${attached}
                        ${p.alive && !this.ptys[p.id] ? `<a href="#" onclick="window.Remote.attachPty('${p.id}','${escHtml(p.shell)}');return false;" style="color:#58a6ff;">attach</a>` : ''}
                    </span>`;
                }).join('') || '<span style="color:#6e7681;font-size:12px;">No PTY sessions on this host</span>';
            } catch (e) { /* keep list stale on transient errors */ }
        },

        // Terminal geometry: measure one monospace cell in the container.
        termSize() {
            const probe = document.getElementById('remote-term-screen');
            if (!probe) return { cols: 120, rows: 30 };
            const span = document.createElement('span');
            span.style.cssText = 'visibility:hidden;position:absolute;white-space:pre;font:inherit;';
            span.textContent = 'X'.repeat(10);
            probe.appendChild(span);
            const cw = span.getBoundingClientRect().width / 10 || 8;
            const ch = span.getBoundingClientRect().height || 17;
            span.remove();
            const cols = Math.max(16, Math.floor(probe.clientWidth / cw) - 1);
            const rows = Math.max(8, Math.floor(probe.clientHeight / ch));
            return { cols, rows };
        },

        onTermResize() {
            const entry = this.ptys[this.activePty];
            if (!entry || !this.sessionId) return;
            const { cols, rows } = this.termSize();
            if (cols === entry.term.cols && rows === entry.term.rows) return;
            entry.term.resize(cols, rows);
            this.scheduleRender(this.activePty);
            if (entry.alive) {
                window.API.apiFetch(`/api/sessions/${this.sessionId}/pty/${this.activePty}/resize`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ cols, rows }),
                }).catch(() => {});
            }
        },

        // Map a keydown event to terminal bytes (xterm conventions).
        termKeyBytes(e) {
            if (e.ctrlKey && e.key.length === 1) {
                const code = e.key.toUpperCase().charCodeAt(0);
                if (code >= 64 && code <= 95) return String.fromCharCode(code - 64);
                return null;
            }
            switch (e.key) {
                case 'Enter': return '\r';
                case 'Backspace': return '\x7f';
                case 'Tab': return '\t';
                case 'Escape': return '\x1b';
                case 'ArrowUp': return '\x1b[A';
                case 'ArrowDown': return '\x1b[B';
                case 'ArrowRight': return '\x1b[C';
                case 'ArrowLeft': return '\x1b[D';
                case 'Home': return '\x1b[H';
                case 'End': return '\x1b[F';
                case 'Delete': return '\x1b[3~';
                case 'Insert': return '\x1b[2~';
                case 'PageUp': return '\x1b[5~';
                case 'PageDown': return '\x1b[6~';
                default:
                    if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) return e.key;
                    return null;
            }
        },

        onTermKey(e) {
            const entry = this.ptys[this.activePty];
            if (!entry || !entry.alive || !this.sessionId) return;
            const bytes = this.termKeyBytes(e);
            if (bytes === null) return;
            e.preventDefault();
            const data = new TextEncoder().encode(bytes);
            window.API.apiFetch(`/api/sessions/${this.sessionId}/pty/${this.activePty}/write`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ data_b64: b64FromBytes(data) }),
            }).catch(() => {});
        },

        // ── Screen stream ──────────────────────────────────────────────

        async startScreen() {
            if (!this.sessionId) return window.Modal.alert('Select a session first', 'warning');
            const fps = parseInt(document.getElementById('remote-fps').value, 10) || 5;
            const quality = parseInt(document.getElementById('remote-quality').value, 10) || 60;
            const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/screen/start`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ fps, quality }),
            });
            const data = await res.json();
            if (!res.ok) return window.Modal.alert(data.error || 'stream start failed', 'error');
            this.attachScreen(data.stream_id);
        },

        attachScreen(streamId) {
            this.stopScreenLocal();
            const abort = new AbortController();
            const canvas = document.getElementById('remote-screen-canvas');
            const ctx = canvas.getContext('2d');
            this.screen = { streamId, abort, width: 0, height: 0 };
            this.renderStreamList();

            (async () => {
                try {
                    const res = await window.API.apiFetch(
                        `/api/sessions/${this.sessionId}/screen?stream=1&id=${streamId}`,
                        { signal: abort.signal });
                    if (!res.ok) return;
                    await readNdjson(res, ev => {
                        if (ev.type === 'frame') {
                            const img = new Image();
                            img.onload = () => {
                                if (canvas.width !== ev.w || canvas.height !== ev.h) {
                                    canvas.width = ev.w; canvas.height = ev.h;
                                }
                                ctx.drawImage(img, 0, 0);
                                this.screen.width = ev.w; this.screen.height = ev.h;
                            };
                            img.src = 'data:image/jpeg;base64,' + ev.jpeg;
                        } else if (ev.type === 'delta') {
                            (ev.tiles || []).forEach(t => {
                                const img = new Image();
                                img.onload = () => ctx.drawImage(img, t.x, t.y);
                                img.src = 'data:image/jpeg;base64,' + t.jpeg;
                            });
                        } else if (ev.type === 'end') {
                            this.stopScreenLocal();
                        }
                    });
                } catch (e) {
                    if (e && e.message === 'unauthorized') return;
                }
                this.stopScreenLocal();
            })();
        },

        async stopScreen() {
            if (!this.sessionId) return;
            const sid = this.screen.streamId;
            this.stopScreenLocal();
            await window.API.apiFetch(`/api/sessions/${this.sessionId}/screen/stop`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(sid ? { stream_id: sid } : {}),
            }).catch(() => {});
            this.refreshStreamList();
        },

        stopScreenLocal() {
            if (this.screen.abort) this.screen.abort.abort();
            this.screen = { streamId: null, abort: null, width: 0, height: 0 };
            this.renderStreamList();
        },

        async refreshStreamList() {
            const box = document.getElementById('remote-stream-list');
            if (!box || !this.sessionId) { if (box) box.innerHTML = ''; return; }
            try {
                const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/screen`);
                if (!res.ok) return;
                const list = await res.json();
                box.innerHTML = list.map(s =>
                    `<span style="margin-right:10px;font-size:12px;color:#8b949e;">${s.fps}fps q${s.quality} [${s.active ? 'active' : 'ended'}] seq=${s.last_seq}</span>`
                ).join('') || '<span style="color:#6e7681;font-size:12px;">No streams on this host</span>';
            } catch (e) { /* keep stale */ }
        },

        renderStreamList() {
            const btn = document.getElementById('remote-screen-stop-btn');
            if (btn) btn.style.display = this.screen.streamId ? '' : 'none';
        },

        // ── Screen input forwarding ────────────────────────────────────

        canvasNorm(e, canvas) {
            const rect = canvas.getBoundingClientRect();
            return {
                x: (e.clientX - rect.left) / rect.width,
                y: (e.clientY - rect.top) / rect.height,
            };
        },

        sendMouse(ev) {
            if (!this.sessionId || !this.screen.streamId) return;
            window.API.apiFetch(`/api/sessions/${this.sessionId}/input/mouse`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(ev),
            }).catch(() => {});
        },

        sendKey(ev) {
            if (!this.sessionId || !this.screen.streamId) return;
            window.API.apiFetch(`/api/sessions/${this.sessionId}/input/key`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(ev),
            }).catch(() => {});
        },

        // Press a special-key combination: modifiers down in order, final
        // key tapped, modifiers up in reverse. Arguments are Windows VKs.
        sendCombo(vks) {
            if (!Array.isArray(vks) || !vks.length) return;
            for (const vk of vks.slice(0, -1)) this.sendKey({ t: 'key', vk, down: true });
            const last = vks[vks.length - 1];
            this.sendKey({ t: 'key', vk: last, down: true });
            this.sendKey({ t: 'key', vk: last, down: false });
            for (const vk of vks.slice(0, -1).reverse()) this.sendKey({ t: 'key', vk, down: false });
        },

        // ── Session clipboard ──────────────────────────────────────────

        clipNote(msg, isErr) {
            const el = document.getElementById('remote-clip-status');
            if (el) { el.textContent = msg; el.style.color = isErr ? '#ff7b72' : '#8b949e'; }
        },

        async clipPush() {
            if (!this.sessionId) return this.clipNote('Select a session first', true);
            const text = document.getElementById('remote-clip-text').value;
            const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/clipboard`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text }),
            });
            this.clipNote(res.ok ? 'Clipboard pushed to the remote session' : 'Clipboard push failed', !res.ok);
        },

        async clipPull() {
            if (!this.sessionId) return this.clipNote('Select a session first', true);
            const res = await window.API.apiFetch(`/api/sessions/${this.sessionId}/clipboard`);
            if (!res.ok) return this.clipNote('Clipboard pull failed', true);
            const body = await res.json();
            document.getElementById('remote-clip-text').value = body.text || '';
            this.clipNote('Clipboard pulled from the remote session');
        },

        // Fullscreen the screen viewer. CSS scales the canvas; the remote
        // resolution is never touched.
        toggleScreenFullscreen() {
            const wrap = document.getElementById('remote-screen-wrap');
            if (!wrap) return;
            if (document.fullscreenElement) document.exitFullscreen();
            else wrap.requestFullscreen().catch(() => {});
        },

        bindScreenInput() {
            const canvas = document.getElementById('remote-screen-canvas');
            if (!canvas) return;
            let lastMove = 0;
            canvas.addEventListener('mousemove', e => {
                const now = Date.now();
                if (now - lastMove < 50) return;   // ~20 move events/s
                lastMove = now;
                const p = this.canvasNorm(e, canvas);
                this.sendMouse({ t: 'move', x: p.x, y: p.y });
            });
            canvas.addEventListener('contextmenu', e => e.preventDefault());
            canvas.addEventListener('mousedown', e => {
                e.preventDefault();
                canvas.focus();
                const p = this.canvasNorm(e, canvas);
                const button = e.button === 2 ? 'right' : (e.button === 1 ? 'middle' : 'left');
                this.sendMouse({ t: 'button', button, down: true, x: p.x, y: p.y });
            });
            canvas.addEventListener('mouseup', e => {
                const p = this.canvasNorm(e, canvas);
                const button = e.button === 2 ? 'right' : (e.button === 1 ? 'middle' : 'left');
                this.sendMouse({ t: 'button', button, down: false, x: p.x, y: p.y });
            });
            canvas.addEventListener('wheel', e => {
                e.preventDefault();
                const p = this.canvasNorm(e, canvas);
                this.sendMouse({ t: 'wheel', delta: e.deltaY > 0 ? -120 : 120, x: p.x, y: p.y });
            }, { passive: false });
            // keyCode approximates a Windows VK for common keys; printable
            // keys go down as Unicode text instead (layout-independent).
            // Track which keyCodes went down as VK events so keyup can
            // release exactly those (a printable key sent as text needs no
            // release; one sent with Ctrl/Alt held does). stopPropagation
            // keeps keystrokes away from the global dashboard shortcuts.
            const vkDown = new Set();
            canvas.addEventListener('keydown', e => {
                e.preventDefault();
                e.stopPropagation();
                if (e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) {
                    this.sendKey({ t: 'text', text: e.key });
                } else if (e.keyCode) {
                    vkDown.add(e.keyCode);
                    this.sendKey({ t: 'key', vk: e.keyCode, down: true });
                }
            });
            canvas.addEventListener('keyup', e => {
                e.preventDefault();
                e.stopPropagation();
                if (e.keyCode && vkDown.has(e.keyCode)) {
                    vkDown.delete(e.keyCode);
                    this.sendKey({ t: 'key', vk: e.keyCode, down: false });
                }
            });
        },

        // ── Tab switching (shell / screen) ─────────────────────────────

        showTab(which) {
            const shell = document.getElementById('remote-pane-shell');
            const screen = document.getElementById('remote-pane-screen');
            const tabShell = document.getElementById('remote-tab-shell');
            const tabScreen = document.getElementById('remote-tab-screen');
            const on = 'btn btn-sm btn-primary';
            const off = 'btn btn-sm btn-ghost';
            if (which === 'shell') {
                shell.style.display = 'flex'; screen.style.display = 'none';
                tabScreen.className = off; tabShell.className = on;
            } else {
                shell.style.display = 'none'; screen.style.display = 'flex';
                tabShell.className = off; tabScreen.className = on;
            }
        },
    };

    document.addEventListener('DOMContentLoaded', () => {
        const sel = document.getElementById('remote-session-select');
        if (sel) sel.addEventListener('change', () => window.Remote.onSessionChange());
        const term = document.getElementById('remote-term-wrap');
        if (term) {
            term.addEventListener('keydown', e => window.Remote.onTermKey(e));
            if (window.ResizeObserver) {
                let t = null;
                new ResizeObserver(() => {
                    clearTimeout(t);
                    t = setTimeout(() => window.Remote.onTermResize(), 250);
                }).observe(term);
            }
        }
        window.Remote.bindScreenInput();
    });
})();
