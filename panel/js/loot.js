// panel/js/loot.js - Loot browser
// Browses the server's downloads/ folder (files pulled from agents during ops).

window.LootBrowser = {
    currentPath: '',
    _thumbUrls: [],       // A8: object URLs to revoke on next render
    _escapeBound: false,  // A8: Escape-closes-preview binding guard

    // ── A5: session loot dedup view ──────────────
    // When enabled, the loot list is replaced by the hash-deduplicated view
    // of ONE session's package (GET /api/sessions/:id/loot?dedup=1). Toggle
    // off returns to the normal downloads/ browser. The session id defaults
    // to the active terminal session when one is open.
    dedupOn: false,

    init() {
        this._ensureDedupControls();
        // keyboard accessibility - Escape closes the preview/peek modal.
        if (!this._escapeBound) {
            this._escapeBound = true;
            document.addEventListener('keydown', (ev) => {
                if (ev.key === 'Escape') this.closePreview();
            });
        }
        this.load('');
    },

    _ensureDedupControls() {
        if (document.getElementById('loot-dedup-bar')) return;
        const refreshBtn = document.querySelector('#page-loot .btn');
        if (!refreshBtn || !refreshBtn.parentElement) return;

        const bar = document.createElement('div');
        bar.id = 'loot-dedup-bar';
        bar.className = 'flex items-center gap-2 px-1';

        const label = document.createElement('span');
        label.className = 'text-xs text-gray-400';
        label.textContent = 'Dedup view (session id):';
        bar.appendChild(label);

        const input = document.createElement('input');
        input.id = 'loot-dedup-session';
        input.type = 'number';
        input.min = '1';
        input.placeholder = 'e.g. 3';
        input.className = 'w-20 px-2 py-1 text-xs bg-gray-800 border border-gray-700 rounded text-gray-200';
        if (window.Terminal && window.Terminal.activeSessionId) {
            input.value = window.Terminal.activeSessionId;
        }
        bar.appendChild(input);

        const toggle = document.createElement('button');
        toggle.id = 'loot-dedup-toggle';
        toggle.className = 'btn btn-ghost btn-sm';
        toggle.innerHTML = '<i class="fas fa-compress-alt"></i> Dedup: off';
        toggle.addEventListener('click', () => this.toggleDedup());
        bar.appendChild(toggle);

        // Insert between the header row and the breadcrumb.
        const headerRow = refreshBtn.parentElement;
        headerRow.parentElement.insertBefore(bar, headerRow.nextSibling);
    },

    toggleDedup() {
        this.dedupOn = !this.dedupOn;
        const toggle = document.getElementById('loot-dedup-toggle');
        if (toggle) {
            toggle.innerHTML = this.dedupOn
                ? '<i class="fas fa-compress-arrows-alt"></i> Dedup: on'
                : '<i class="fas fa-compress"></i> Dedup: off';
        }
        if (this.dedupOn) {
            const input = document.getElementById('loot-dedup-session');
            const sid = input ? parseInt(input.value, 10) : NaN;
            if (!Number.isInteger(sid) || sid <= 0) {
                window.Notify?.toast('Enter a session id for the dedup view', 'error');
                this.dedupOn = false;
                if (toggle) toggle.innerHTML = '<i class="fas fa-compress"></i> Dedup: off';
                return;
            }
            this.loadSessionDedup(sid);
        } else {
            this.load(this.currentPath);
        }
    },

    async loadSessionDedup(sessionId) {
        const ctr = document.getElementById('loot-container');
        ctr.innerHTML = '<div class="p-10 text-center text-gray-500">' +
            '<i class="fas fa-circle-notch fa-spin text-2xl"></i></div>';
        try {
            const r = await window.API.apiFetch(`/api/sessions/${sessionId}/loot?dedup=1`);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            const data = await r.json();
            this.renderDedup(data);
        } catch (e) {
            if (e.message === 'unauthorized') return;
            ctr.textContent = '';
            const p = document.createElement('p');
            p.className = 'text-red-400 p-6';
            p.textContent = `Dedup view failed: ${e.message}`;
            ctr.appendChild(p);
        }
    },

    renderDedup(data) {
        const ctr = document.getElementById('loot-container');
        ctr.textContent = '';

        const summary = document.createElement('div');
        summary.className = 'px-4 py-2 text-xs text-gray-400 border-b border-gray-700';
        summary.textContent = `Session ${data.session_id} loot (${data.root}): ` +
            `${data.unique_files} unique of ${data.total_files} files - ` +
            `${data.duplicates_removed} duplicate(s) hidden`;
        ctr.appendChild(summary);

        (data.entries || []).forEach(e => {
            const row = document.createElement('div');
            row.className = 'flex items-center gap-3 px-4 py-2.5 border-b border-gray-700/40 last:border-0 group';

            const icon = document.createElement('div');
            icon.className = 'w-8 text-center text-lg';
            icon.innerHTML = this._icon({ is_dir: false, name: e.path }); // static markup
            row.appendChild(icon);

            const mid = document.createElement('div');
            mid.className = 'flex-1 min-w-0';
            const nm = document.createElement('div');
            nm.className = 'text-sm text-gray-200 truncate font-mono';
            nm.textContent = e.path; // textContent: agent-controlled path
            mid.appendChild(nm);
            const sub = document.createElement('div');
            sub.className = 'text-xs text-gray-500 font-mono';
            sub.textContent = (e.sha256 ? `sha256 ${String(e.sha256).slice(0, 12)}…` : 'unhashed');
            mid.appendChild(sub);
            row.appendChild(mid);

            if (e.dup_count > 0) {
                const badge = document.createElement('span');
                badge.className = 'text-xs px-2 py-0.5 bg-yellow-900/60 text-yellow-300 rounded';
                badge.textContent = `x${e.dup_count + 1}`;
                badge.title = (e.dup_paths || []).join('\n'); // title attr: no HTML parsing
                row.appendChild(badge);
            }

            const sz = document.createElement('div');
            sz.className = 'text-xs text-gray-500 font-mono w-20 text-right';
            sz.textContent = this._size(e.size);
            row.appendChild(sz);

            ctr.appendChild(row);
        });

        if (!(data.entries || []).length) {
            const p = document.createElement('p');
            p.className = 'text-gray-500 p-10 text-center italic';
            p.textContent = 'No loot in this session package yet.';
            ctr.appendChild(p);
        }
    },
    // ── end A5 dedup view ────────────────────────────────────────────────

    async load(subpath) {
        this.currentPath = subpath;
        this.renderBreadcrumb(subpath);

        const ctr = document.getElementById('loot-container');
        ctr.innerHTML = '<div class="p-10 text-center text-gray-500">' +
            '<i class="fas fa-circle-notch fa-spin text-2xl"></i></div>';

        const query = subpath ? `?path=${encodeURIComponent(subpath)}` : '';
        try {
            const r = await window.API.apiFetch(`/api/loot${query}`);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            const { entries } = await r.json();
            this.render(entries || []);
        } catch (e) {
            if (e.message === 'unauthorized') return;
            ctr.textContent = '';
            const p = document.createElement('p');
            p.className = 'text-red-400 p-6';
            p.textContent = `Error: ${e.message}`;
            ctr.appendChild(p);
        }
    },

    // Rows are built with DOM APIs (never innerHTML interpolation):
    // agent-controlled file names/paths must not reach inline handler
    // strings or HTML, or a crafted filename becomes stored XSS in the
    // operator panel (window.Auth.key theft).
    render(entries) {
        const ctr = document.getElementById('loot-container');
        if (!entries.length) {
            ctr.innerHTML = '<p class="text-gray-500 p-10 text-center italic">No loot yet.</p>';
            return;
        }

        ctr.textContent = '';
        // release the previous render's thumbnail object URLs.
        this._revokeThumbs();
        entries.forEach(e => {
            const row = document.createElement('div');
            row.className = 'flex items-center gap-3 px-4 py-2.5 hover:bg-gray-700/60 ' +
                            'border-b border-gray-700/40 last:border-0 cursor-pointer group';
            row.addEventListener('click', () => {
                if (e.is_dir) this.load(e.path); else this.preview(e.path, e.name);
            });

            const icon = document.createElement('div');
            icon.className = 'w-8 text-center text-lg loot-icon';
            icon.innerHTML = this._icon(e); // static markup, no user data
            row.appendChild(icon);
            // thumbnail preview for image loot (object URL, key stays
            // in the fetch header). Capped by size so huge images do not
            // stall the list.
            if (!e.is_dir && this._isImage(e.name) && e.size <= 50 * 1024 * 1024) {
                this._loadThumb(icon, e.path);
            }

            const mid = document.createElement('div');
            mid.className = 'flex-1 min-w-0';
            const nm = document.createElement('div');
            nm.className = 'text-sm text-gray-200 truncate';
            nm.textContent = e.name;
            const dt = document.createElement('div');
            dt.className = 'text-xs text-gray-500';
            dt.textContent = e.modified ? new Date(e.modified * 1000).toLocaleString() : '';
            mid.appendChild(nm);
            mid.appendChild(dt);
            row.appendChild(mid);

            const sz = document.createElement('div');
            sz.className = 'text-xs text-gray-500 font-mono w-20 text-right';
            sz.textContent = e.is_dir ? '' : this._size(e.size);
            row.appendChild(sz);

            const btns = document.createElement('div');
            btns.className = 'flex gap-2 opacity-0 group-hover:opacity-100 transition-opacity';
            const mkBtn = (cls, title, iconHtml, fn) => {
                const b = document.createElement('button');
                b.className = cls;
                b.title = title;
                b.innerHTML = iconHtml; // static markup, no user data
                b.addEventListener('click', (ev) => { ev.stopPropagation(); fn(b); });
                return b;
            };
            if (!e.is_dir) {
                // hash + peek actions for every file row.
                btns.appendChild(mkBtn(
                    'text-cyan-400 hover:text-white text-xs px-2 py-1 bg-gray-800 rounded',
                    'Compute SHA-256 (server-side)', '<i class="fas fa-hashtag"></i>',
                    (btn) => this.showHash(e.path, btn)));
                btns.appendChild(mkBtn(
                    'text-yellow-400 hover:text-white text-xs px-2 py-1 bg-gray-800 rounded',
                    'Peek at the first bytes (hex view)', '<i class="fas fa-eye"></i>',
                    () => this.peek(e.path, e.name)));
                btns.appendChild(mkBtn(
                    'text-green-400 hover:text-white text-xs px-2 py-1 bg-gray-800 rounded',
                    'Download file', '<i class="fas fa-download"></i>',
                    () => this.download(e.path, e.name)));
            } else {
                btns.appendChild(mkBtn(
                    'text-blue-400 hover:text-white text-xs px-2 py-1 bg-gray-800 rounded',
                    'Download folder as .zip', '<i class="fas fa-file-archive"></i> zip',
                    () => this.downloadFolder(e.path, e.name)));
            }
            btns.appendChild(mkBtn(
                'text-red-400 hover:text-white text-xs px-2 py-1 bg-gray-800 rounded',
                'Delete', '<i class="fas fa-trash"></i>',
                () => this.confirmDelete(e.path, e.name)));
            row.appendChild(btns);

            ctr.appendChild(row);
        });
    },

    renderBreadcrumb(path) {
        const bc = document.getElementById('loot-breadcrumb');
        if (!bc) return;
        // DOM-built breadcrumb: path segments are agent-controlled
        // directory names, so they go through textContent/addEventListener.
        bc.textContent = '';
        const root = document.createElement('button');
        root.className = 'text-green-400 hover:text-white text-xs font-mono';
        root.textContent = 'downloads/';
        root.addEventListener('click', () => this.load(''));
        bc.appendChild(root);
        const parts = path ? path.split('/') : [];
        let cumulative = '';
        parts.forEach(p => {
            cumulative += (cumulative ? '/' : '') + p;
            const cp = cumulative;
            const sep = document.createElement('span');
            sep.className = 'text-gray-600 mx-1';
            sep.textContent = '/';
            const btn = document.createElement('button');
            btn.className = 'text-gray-300 hover:text-white text-xs font-mono';
            btn.textContent = p;
            btn.addEventListener('click', () => this.load(cp));
            bc.appendChild(sep);
            bc.appendChild(btn);
        });
    },

    // Preview in modal
    async preview(path, name) {
        // Authenticated fetch + object URL: keeps the API key out of URLs
        // (browser history, proxy logs). <img> alone cannot send headers.
        const src   = `/api/downloads/${path}`;
        const ext   = name.split('.').pop().toLowerCase();
        const modal = document.getElementById('loot-preview-modal');
        const title = document.getElementById('loot-preview-title');
        const body  = document.getElementById('loot-preview-body');
        if (!modal) return;
        title.textContent = name;
        modal.classList.remove('hidden');

        const showError = (msg) => {
            body.textContent = '';
            const p = document.createElement('p');
            p.className = 'text-red-400 p-4';
            p.textContent = msg;
            body.appendChild(p);
        };

        if (['png','jpg','jpeg','gif','bmp','webp'].includes(ext)) {
            body.innerHTML = '<div class="text-gray-400 p-4">Loading…</div>';
            try {
                const r = await window.API.apiFetch(src);
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                const blob = await r.blob();
                const img = document.createElement('img');
                img.src = URL.createObjectURL(blob);
                img.className = 'max-w-full max-h-full object-contain mx-auto';
                img.style.maxHeight = '70vh';
                body.textContent = '';
                body.appendChild(img);
            } catch (e) {
                if (e.message !== 'unauthorized') showError(e.message);
            }
        } else if (['txt','log','json','xml','md','sh','bat','ps1','ini','cfg','csv'].includes(ext)) {
            body.innerHTML = '<div class="text-gray-400 p-4">Loading…</div>';
            try {
                const r = await window.API.apiFetch(src);
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                const text = await r.text();
                const pre = document.createElement('pre');
                pre.className = 'text-xs text-green-300 font-mono whitespace-pre-wrap ' +
                                'p-4 overflow-auto';
                pre.style.maxHeight = '65vh';
                pre.textContent = text;
                body.textContent = '';
                body.appendChild(pre);
            } catch (e) {
                if (e.message !== 'unauthorized') showError(e.message);
            }
        } else {
            body.textContent = '';
            const p = document.createElement('p');
            p.className = 'text-gray-400 p-6 text-center';
            p.append(`No preview available for .${ext} files.`, document.createElement('br'));
            const btn = document.createElement('button');
            btn.className = 'mt-3 px-4 py-2 bg-green-700 hover:bg-green-600 text-white rounded text-sm';
            btn.innerHTML = '<i class="fas fa-download mr-1"></i> Download';
            btn.addEventListener('click', () => this.download(path, name));
            p.appendChild(btn);
            body.appendChild(p);
        }
    },

    download(path, name) {
        const link = document.createElement('a');
        link.download = name;
        window.API.apiFetch(`/api/downloads/${path}`)
            .then(r => {
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                return r.blob();
            })
            .then(blob => {
                const burl = URL.createObjectURL(blob);
                link.href  = burl;
                link.click();
                setTimeout(() => URL.revokeObjectURL(burl), 1000);
            })
            .catch(e => {
                if (e.message !== 'unauthorized') window.Notify?.toast(`Download failed: ${e.message}`, 'error');
            });
    },

    // Download an entire folder as a single zip file.
    // The server zips it on-the-fly via GET /api/loot/zip?path=...
    // fetch keeps the API key out of the URL (browser history, proxy logs).
    // Where the File System Access API is available the zip streams
    // straight to disk (constant memory); elsewhere we fall back to
    // buffering the whole blob before the save dialog.
    async downloadFolder(path, name) {
        try {
            const r = await window.API.apiFetch(`/api/loot/zip?path=${encodeURIComponent(path)}`);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            if (window.showSaveFilePicker && r.body) {
                let handle;
                try {
                    handle = await window.showSaveFilePicker({ suggestedName: `${name}.zip` });
                } catch (e) {
                    if (e && e.name === 'AbortError') return; // user cancelled the save dialog
                    throw e;
                }
                const writable = await handle.createWritable();
                await r.body.pipeTo(writable); // pipeTo closes the file on completion
                return;
            }
            const blob = await r.blob();
            const burl = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href     = burl;
            link.download = `${name}.zip`;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            setTimeout(() => URL.revokeObjectURL(burl), 1000);
        } catch (e) {
            if (e.message !== 'unauthorized') window.Notify?.toast(`Zip download failed: ${e.message}`, 'error');
        }
    },

    async confirmDelete(path, name) {
        if (!await window.Modal.confirm(`Delete "${name}" from loot? This cannot be undone.`, 'error')) return;
        this.deletePath(path);
    },

    async deletePath(path) {
        const url = window.Auth.url.replace(/\/$/, '');
        try {
            const res = await fetch(`${url}/api/loot?path=${encodeURIComponent(path)}`, {
                method: 'DELETE',
                headers: { 'X-API-KEY': window.Auth.key }
            });
            if (res.status === 401) return window.Auth.logout();
            if (!res.ok) {
                window.Notify?.toast(`Delete failed (HTTP ${res.status})`, 'error');
                return;
            }
        } catch (e) {
            window.Notify?.toast('Delete failed: server unreachable', 'error');
            return;
        }
        this.load(this.currentPath);
    },

    // ── A8: thumbnails, hash column, hex peek ───────────────────────────

    _isImage(name) {
        const ext = name.split('.').pop().toLowerCase();
        return ['png','jpg','jpeg','gif','bmp','webp'].includes(ext);
    },

    _revokeThumbs() {
        this._thumbUrls.forEach(u => URL.revokeObjectURL(u));
        this._thumbUrls = [];
    },

    // Swap the row's type icon for a real thumbnail (authenticated fetch ->
    // object URL; the API key never reaches a URL).
    async _loadThumb(iconEl, path) {
        try {
            const r = await window.API.apiFetch(`/api/downloads/${path}`);
            if (!r.ok) return;
            const blob = await r.blob();
            const url = URL.createObjectURL(blob);
            this._thumbUrls.push(url);
            const img = document.createElement('img');
            img.src = url;
            img.alt = '';
            img.className = 'loot-thumb';
            iconEl.textContent = '';
            iconEl.appendChild(img);
        } catch (_) { /* icon stays as fallback */ }
    },

    // Fetch the server-side sha256 and pin it under the file name.
    async showHash(path, btn) {
        const orig = btn.innerHTML;
        btn.disabled = true;   // double-submit guard while hashing
        btn.innerHTML = '<i class="fas fa-circle-notch fa-spin"></i>';
        try {
            const r = await window.API.apiFetch(`/api/loot/hash?path=${encodeURIComponent(path)}`);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            const { sha256 } = await r.json();
            const row = btn.closest('.group');
            const metaLine = row?.querySelectorAll('.text-xs.text-gray-500')[0];
            if (metaLine) {
                const h = document.createElement('div');
                h.className = 'text-xs text-gray-600 font-mono truncate';
                h.title = `SHA-256: ${sha256}`;
                h.textContent = `sha256 ${sha256}`;
                metaLine.parentElement.appendChild(h);
            }
            btn.remove();  // hash is shown; the button is spent
        } catch (e) {
            if (e.message !== 'unauthorized') window.Notify?.toast(`Hash failed: ${e.message}`, 'error');
            btn.disabled = false;
            btn.innerHTML = orig;
        }
    },

    // Hex/ASCII dump of the first bytes in the preview modal. Everything is
    // DOM-built (textContent), so binary loot cannot inject markup.
    async peek(path, name) {
        const modal = document.getElementById('loot-preview-modal');
        const title = document.getElementById('loot-preview-title');
        const body  = document.getElementById('loot-preview-body');
        if (!modal) return;
        title.textContent = `${name} - peek`;
        body.innerHTML = '<div class="text-gray-400 p-4">Loading…</div>';
        modal.classList.remove('hidden');
        try {
            const r = await window.API.apiFetch(`/api/downloads/${path}`);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            const blob = await r.blob();
            const buf = new Uint8Array(await blob.slice(0, 4096).arrayBuffer());
            body.textContent = '';

            const meta = document.createElement('div');
            meta.className = 'text-xs text-gray-500 px-4 pt-3';
            meta.textContent = `first ${buf.length} byte(s) of ${blob.size}`;
            body.appendChild(meta);

            const pre = document.createElement('pre');
            pre.className = 'text-xs text-green-300 font-mono p-4 overflow-auto';
            pre.style.maxHeight = '65vh';
            pre.textContent = this._hexDump(buf);
            body.appendChild(pre);
        } catch (e) {
            if (e.message === 'unauthorized') return;
            body.textContent = '';
            const p = document.createElement('p');
            p.className = 'text-red-400 p-4';
            p.textContent = e.message;
            body.appendChild(p);
        }
    },

    _hexDump(buf) {
        const lines = [];
        for (let off = 0; off < buf.length; off += 16) {
            const slice = buf.subarray(off, Math.min(off + 16, buf.length));
            const hex = Array.from(slice).map(b => b.toString(16).padStart(2, '0')).join(' ');
            const ascii = Array.from(slice)
                .map(b => (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.')
                .join('');
            lines.push(
                off.toString(16).padStart(8, '0') + '  ' +
                hex.padEnd(47, ' ') + '  ' + ascii
            );
        }
        return lines.join('\n') || '(empty file)';
    },

    closePreview() {
        document.getElementById('loot-preview-modal')?.classList.add('hidden');
    },

    _icon(e) {
        if (e.is_dir) return '<i class="fas fa-folder text-yellow-400"></i>';
        const ext = e.name.split('.').pop().toLowerCase();
        if (['png','jpg','jpeg','gif','bmp','webp'].includes(ext))
            return '<i class="fas fa-image text-purple-400"></i>';
        if (['zip','gz','tar','7z','rar'].includes(ext))
            return '<i class="fas fa-file-archive text-orange-400"></i>';
        if (['txt','log','json','md','xml','csv'].includes(ext))
            return '<i class="fas fa-file-alt text-blue-400"></i>';
        if (['exe','dll','so','elf','bin'].includes(ext))
            return '<i class="fas fa-cog text-red-400"></i>';
        return '<i class="fas fa-file text-gray-400"></i>';
    },

    _size(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024, s = ['B','KB','MB','GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return (bytes / Math.pow(k, i)).toFixed(1) + ' ' + s[i];
    }
};