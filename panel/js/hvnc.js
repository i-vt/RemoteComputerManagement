// panel/js/hvnc.js
//
// BLUF: HVNC page controller. Canvas viewer fed by the MJPEG stream,
// keyboard/mouse capture POSTed as input events, clipboard push/pull, and
// an app-seed list editor persisted in localStorage.
//
// Stream: the browser cannot set X-API-KEY on an <img> MJPEG source, so
// the stream is read with fetch() and the multipart body is split on the
// boundary by hand. Each JPEG part becomes a Blob drawn onto the canvas.
//
// Input: mouse positions are normalized to 0..65535 over the canvas rect
// (the agent maps them back into the current view rect). Mouse moves are
// coalesced to one in-flight event every 40 ms - every event is one
// signed C2 command, so unthrottled mousemove would flood the channel.

window.HvncManager = {
    seedKey: 'rcm_hvnc_seeds',
    abort: null,          // AbortController for the MJPEG fetch
    streaming: false,
    lastMoveAt: 0,
    pendingMove: null,    // coalesced mousemove {nx, ny}

    // ── lifecycle ──────────────────────────────────────────────────────

    init() {
        this.populateSessions();
        this.loadSeeds();
        this.refreshStatus();
        // Auto-refresh the session dropdown: agents reconnect under a new
        // session id and dead sessions must disappear without a page reload.
        if (this._sessTimer) clearInterval(this._sessTimer);
        this._sessTimer = setInterval(() => this.populateSessions(), 5000);
    },

    async populateSessions() {
        const sel = document.getElementById('hvnc-session');
        if (!sel) return;
        const current = sel.value;
        const hosts = window.API.freshHosts ? window.API.freshHosts() : window.API.hosts;
        sel.innerHTML = '';
        for (const h of hosts) {
            const opt = document.createElement('option');
            opt.value = h.id;
            opt.textContent = `#${h.id} ${h.hostname || ''} (${h.os || '?'})` +
                (h.last_seen_secs != null ? ` ${h.last_seen_secs}s` : '');
            sel.appendChild(opt);
        }
        // Keep the operator's selection when it is still alive; otherwise
        // fall back to the freshest session instead of a dead entry.
        if (current && hosts.some(h => String(h.id) === String(current))) {
            sel.value = current;
        } else if (hosts.length) {
            sel.value = String(hosts[0].id);
        }
    },

    sessionId() {
        const v = document.getElementById('hvnc-session')?.value;
        return v ? parseInt(v, 10) : null;
    },

    // Entry point from a session context (terminal header button):
    // navigate to this page, preselect the session, refresh the status.
    async openForSession(id) {
        if (id == null) return;
        window.Router.navigate('hvnc'); // triggers init() via the router
        await this.populateSessions();
        const sel = document.getElementById('hvnc-session');
        if (sel) sel.value = String(id);
        this.refreshStatus();
    },

    // ── start/stop ─────────────────────────────────────────────────────

    startBody() {
        const browsers = [];
        for (const name of ['chrome', 'edge', 'firefox', 'brave', 'opera', 'vivaldi']) {
            if (document.getElementById('hvnc-seed-' + name)?.checked) browsers.push(name);
        }
        const rectRaw = document.getElementById('hvnc-rect').value.trim();
        let rect = null;
        if (rectRaw) {
            const parts = rectRaw.split(/[ ,x]+/).map(Number);
            if (parts.length === 4 && parts.every(n => Number.isFinite(n))) rect = parts;
        }
        return {
            desktop_name: document.getElementById('hvnc-desktop-name').value.trim() || null,
            fps: parseInt(document.getElementById('hvnc-fps').value, 10) || 8,
            quality: parseInt(document.getElementById('hvnc-quality').value, 10) || 60,
            rect,
            seed_explorer: document.getElementById('hvnc-seed-explorer').checked,
            browsers,
            apps: this.seeds,
            clipboard_sync: document.getElementById('hvnc-opt-clipboard').checked,
            auto_show: document.getElementById('hvnc-opt-autoshow').checked,
            install_hooks: document.getElementById('hvnc-opt-hooks').checked,
        };
    },

    async start() {
        const id = this.sessionId();
        if (!id) return this.note('Select a session first', true);
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(this.startBody()),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) {
            // Older agents reject a duplicate start even though a stream is
            // already running - attach to the live stream instead of dying.
            const msg = body.error || '';
            if (/already running/i.test(msg)) {
                this.note('HVNC already running - attaching to live stream');
                this.startStream();
                this.refreshStatus();
                return;
            }
            return this.note(msg || `start failed (${res.status})`, true);
        }
        this.note(typeof body.status === 'string' && body.message ? body.message : 'HVNC start queued');
        // Frames take a moment; give the agent time before subscribing.
        setTimeout(() => this.startStream(), 1500);
        setTimeout(() => this.refreshStatus(), 1500);
    },

    async stop() {
        const id = this.sessionId();
        if (!id) return this.note('Select a session first', true);
        this.stopStream();
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/stop`, { method: 'POST' });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) return this.note(body.error || `stop failed (${res.status})`, true);
        this.note('HVNC stop queued');
        setTimeout(() => this.refreshStatus(), 800);
    },

    async refreshStatus() {
        const id = this.sessionId();
        if (!id) return;
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/status`);
        if (!res.ok) return;
        const s = await res.json();
        const el = document.getElementById('hvnc-status-line');
        if (!el) return;
        el.textContent =
            `status=${s.status}` +
            (s.desktop ? ` desktop=${s.desktop}` : '') +
            (s.frames_seen ? ` frames=${s.frames_seen}` : '') +
            (s.last_frame ? ` rect=${s.last_frame.rect.join(',')}` : '') +
            (s.last_error ? ` error=${s.last_error}` : '');
        document.getElementById('hvnc-status-pill').textContent = s.status;
        if (s.status === 'running' && !this.streaming) this.startStream();
    },

    note(msg, isErr = false) {
        const el = document.getElementById('hvnc-status-line');
        if (el) {
            el.textContent = msg;
            el.style.color = isErr ? 'var(--danger, #f66)' : '';
        }
    },

    // ── MJPEG stream -> canvas ─────────────────────────────────────────

    async startStream() {
        const id = this.sessionId();
        if (!id || this.streaming) return;
        this.streaming = true;
        this.abort = new AbortController();
        try {
            const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/stream?subscribe=1`, {
                signal: this.abort.signal,
            });
            if (!res.ok || !res.body) {
                this.streaming = false;
                return;
            }
            await this.consumeMultipart(res.body.getReader());
        } catch (_e) {
            // AbortError on stop; network errors end the stream silently -
            // the next status refresh restarts it when the session lives.
        }
        this.streaming = false;
    },

    stopStream() {
        if (this.abort) this.abort.abort();
        this.abort = null;
        this.streaming = false;
    },

    async consumeMultipart(reader) {
        // Buffer scan: find "--hvncframe", read headers to \r\n\r\n, take
        // Content-Length bytes, draw, repeat. Parts never nest.
        let buf = new Uint8Array(0);
        const boundary = new TextEncoder().encode('--hvncframe');
        const dec = new TextDecoder();
        const findSub = (hay, needle, from) => {
            outer: for (let i = from; i + needle.length <= hay.length; i++) {
                for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
                return i;
            }
            return -1;
        };
        while (true) {
            const { done, value } = await reader.read();
            if (done) return;
            const merged = new Uint8Array(buf.length + (value ? value.length : 0));
            merged.set(buf, 0);
            if (value) merged.set(value, buf.length);
            buf = merged;

            // Drain complete parts out of the buffer.
            while (true) {
                const start = findSub(buf, boundary, 0);
                if (start < 0) break;
                const headEnd = findSub(buf, new TextEncoder().encode('\r\n\r\n'), start);
                if (headEnd < 0) break;
                const head = dec.decode(buf.slice(start, headEnd));
                const m = /Content-Length:\s*(\d+)/i.exec(head);
                if (!m) { buf = buf.slice(headEnd + 4); continue; }
                const len = parseInt(m[1], 10);
                const bodyStart = headEnd + 4;
                if (buf.length < bodyStart + len) break; // wait for more
                const jpeg = buf.slice(bodyStart, bodyStart + len);
                await this.drawFrame(jpeg);
                buf = buf.slice(bodyStart + len + 2); // trailing \r\n
            }
            // Cap the pending buffer so a broken boundary cannot grow it.
            if (buf.length > 4 * 1024 * 1024) buf = buf.slice(buf.length - 65536);
        }
    },

    async drawFrame(jpegBytes) {
        const canvas = document.getElementById('hvnc-canvas');
        if (!canvas) return;
        const blob = new Blob([jpegBytes], { type: 'image/jpeg' });
        try {
            const bmp = await createImageBitmap(blob);
            if (canvas.width !== bmp.width || canvas.height !== bmp.height) {
                canvas.width = bmp.width;
                canvas.height = bmp.height;
            }
            canvas.getContext('2d').drawImage(bmp, 0, 0);
            bmp.close();
        } catch (_e) { /* partial part; skip */ }
    },

    // ── input capture ──────────────────────────────────────────────────

    normCoords(e) {
        const canvas = document.getElementById('hvnc-canvas');
        const r = canvas.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) return null;
        const fx = Math.min(Math.max((e.clientX - r.left) / r.width, 0), 1);
        const fy = Math.min(Math.max((e.clientY - r.top) / r.height, 0), 1);
        return { nx: Math.round(fx * 65535), ny: Math.round(fy * 65535) };
    },

    async sendInput(eventArray) {
        const id = this.sessionId();
        if (!id) return;
        await window.API.apiFetch(`/api/sessions/${id}/hvnc/input`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(eventArray),
        }).catch(() => {});
    },

    onMouseMove(e) {
        const c = this.normCoords(e);
        if (!c) return;
        this.pendingMove = c;
        const now = performance.now();
        if (now - this.lastMoveAt < 40) return; // coalesced, sent by timer
        this.lastMoveAt = now;
        const mv = this.pendingMove;
        this.pendingMove = null;
        this.sendInput([1, mv.nx, mv.ny]);
    },

    // Called by a 40 ms timer: flush a coalesced pending move.
    flushMove() {
        if (this.pendingMove) {
            const mv = this.pendingMove;
            this.pendingMove = null;
            this.lastMoveAt = performance.now();
            this.sendInput([1, mv.nx, mv.ny]);
        }
    },

    onMouseButton(e, down) {
        const c = this.normCoords(e);
        if (!c) return;
        const button = e.button === 2 ? 1 : e.button === 1 ? 2 : 0;
        this.sendInput([2, button, down, c.nx, c.ny]);
    },

    onWheel(e) {
        const c = this.normCoords(e);
        if (!c) return;
        // DOM wheel down (+) matches SendInput WHEEL_DATA convention when
        // scaled to the 120-unit notch.
        const delta = Math.sign(e.deltaY) * 120;
        this.sendInput([3, delta, c.nx, c.ny]);
    },

    onKey(e, down) {
        // Printable characters go as Unicode text (layout independent);
        // control keys - and printable keys held with Ctrl/Alt/Win - go as
        // virtual-key codes (browser keyCode matches Windows VK for the
        // common control keys).
        if (down && e.key && e.key.length === 1 && !e.ctrlKey && !e.altKey && !e.metaKey) {
            this.sendInput([5, e.key]);
        } else if (e.keyCode) {
            this.sendInput([4, e.keyCode & 0xffff, down]);
        }
    },

    // Press a special-key combination on the hidden desktop: modifiers
    // down in order, final key tapped, modifiers up in reverse.
    sendCombo(vks) {
        if (!Array.isArray(vks) || !vks.length) return;
        for (const vk of vks.slice(0, -1)) this.sendInput([4, vk, true]);
        const last = vks[vks.length - 1];
        this.sendInput([4, last, true]);
        this.sendInput([4, last, false]);
        for (const vk of vks.slice(0, -1).reverse()) this.sendInput([4, vk, false]);
    },

    // Fullscreen the HVNC viewer. CSS scales the canvas; the hidden
    // desktop resolution is never touched.
    toggleFullscreen() {
        const wrap = document.getElementById('hvnc-view-card');
        if (!wrap) return;
        if (document.fullscreenElement) document.exitFullscreen();
        else wrap.requestFullscreen().catch(() => {});
    },

    bindCanvas() {
        const canvas = document.getElementById('hvnc-canvas');
        if (!canvas || canvas.dataset.hvncBound) return;
        canvas.dataset.hvncBound = '1';
        canvas.addEventListener('mousemove', e => this.onMouseMove(e));
        canvas.addEventListener('mousedown', e => { e.preventDefault(); canvas.focus(); this.onMouseButton(e, true); });
        canvas.addEventListener('mouseup', e => this.onMouseButton(e, false));
        canvas.addEventListener('wheel', e => { e.preventDefault(); this.onWheel(e); }, { passive: false });
        canvas.addEventListener('contextmenu', e => e.preventDefault());
        canvas.addEventListener('keydown', e => { e.preventDefault(); e.stopPropagation(); this.onKey(e, true); });
        canvas.addEventListener('keyup', e => { e.preventDefault(); e.stopPropagation(); this.onKey(e, false); });
        setInterval(() => this.flushMove(), 40);
    },

    // ── clipboard ──────────────────────────────────────────────────────

    async clipPush() {
        const id = this.sessionId();
        if (!id) return this.note('Select a session first', true);
        const text = document.getElementById('hvnc-clip-text').value;
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/clipboard`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text }),
        });
        this.note(res.ok ? 'Clipboard pushed to hidden desktop' : 'Clipboard push failed', !res.ok);
    },

    async clipPull() {
        const id = this.sessionId();
        if (!id) return this.note('Select a session first', true);
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/clipboard`);
        if (!res.ok) return this.note('Clipboard pull failed', true);
        const body = await res.json();
        document.getElementById('hvnc-clip-text').value = body.text || '';
        this.note(`Clipboard pulled (seq ${body.seq})`);
    },

    // ── view rect ──────────────────────────────────────────────────────

    async applyRect() {
        const id = this.sessionId();
        if (!id) return this.note('Select a session first', true);
        const raw = document.getElementById('hvnc-rect').value.trim();
        const parts = raw.split(/[ ,x]+/).map(Number);
        if (parts.length !== 4 || !parts.every(n => Number.isFinite(n))) {
            return this.note('rect format: x,y,w,h', true);
        }
        const res = await window.API.apiFetch(`/api/sessions/${id}/hvnc/rect`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ x: parts[0], y: parts[1], w: parts[2], h: parts[3] }),
        });
        this.note(res.ok ? 'View rect queued' : 'View rect failed', !res.ok);
    },

    // ── app-seed list editor ───────────────────────────────────────────

    seeds: [],

    loadSeeds() {
        try {
            this.seeds = JSON.parse(localStorage.getItem(this.seedKey) || '[]');
        } catch (_e) {
            this.seeds = [];
        }
        this.renderSeeds();
    },

    saveSeeds() {
        localStorage.setItem(this.seedKey, JSON.stringify(this.seeds));
    },

    addSeed() {
        const name = document.getElementById('hvnc-seed-name').value.trim();
        const exe = document.getElementById('hvnc-seed-exe').value.trim();
        const args = document.getElementById('hvnc-seed-args').value.trim();
        if (!exe) return this.note('seed needs an exe path', true);
        this.seeds.push({ name: name || exe.split('\\').pop(), exe, args });
        this.saveSeeds();
        this.renderSeeds();
        document.getElementById('hvnc-seed-name').value = '';
        document.getElementById('hvnc-seed-exe').value = '';
        document.getElementById('hvnc-seed-args').value = '';
    },

    removeSeed(i) {
        this.seeds.splice(i, 1);
        this.saveSeeds();
        this.renderSeeds();
    },

    renderSeeds() {
        const box = document.getElementById('hvnc-seed-list');
        if (!box) return;
        box.innerHTML = '';
        if (!this.seeds.length) {
            const row = document.createElement('div');
            row.className = 'hvnc-seed-empty';
            row.textContent = 'No extra apps. Explorer and the checked browsers are seeded by default.';
            box.appendChild(row);
            return;
        }
        this.seeds.forEach((s, i) => {
            const row = document.createElement('div');
            row.className = 'hvnc-seed-row';
            const label = document.createElement('span');
            label.className = 'form-mono';
            label.textContent = `${s.name}: ${s.exe} ${s.args}`;
            const btn = document.createElement('button');
            btn.className = 'btn btn-ghost btn-sm';
            btn.innerHTML = '<i class="fas fa-trash"></i>';
            btn.onclick = () => this.removeSeed(i);
            row.appendChild(label);
            row.appendChild(btn);
            box.appendChild(row);
        });
    },
};

// Bind the canvas capture handlers once the DOM exists.
document.addEventListener('DOMContentLoaded', () => window.HvncManager.bindCanvas());
