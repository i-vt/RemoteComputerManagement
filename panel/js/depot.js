// panel/js/depot.js
//
// BLUF: Depot browser page. Lists the encrypted dependency packs in the
// server depot (GET /api/deps), uploads new packs (POST /api/deps,
// multipart field "file" plus text manifest fields), and tombstones a
// version (DELETE /api/deps/:id/:version). Route contract:
// src/api/routes/deps.rs.
//
// The upload is sent as FormData so the browser sets the multipart
// boundary itself; apiFetch only adds X-API-KEY. Mutations need an
// operator role with can_execute() - the server answers 403 and the
// error body is surfaced verbatim.

window.DepotManager = {
    _esc(s) {
        return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;')
            .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    },

    init() {
        this.refresh();
    },

    _note(msg, isErr = false) {
        const el = document.getElementById('depot-up-status');
        if (el) {
            el.textContent = msg;
            el.style.color = isErr ? 'var(--danger, #f66)' : '';
        }
    },

    // ── list ───────────────────────────────────────────────────────────

    async refresh() {
        const tbody = document.getElementById('depot-tbody');
        const summary = document.getElementById('depot-summary');
        if (!tbody) return;
        try {
            const res = await window.API.apiFetch('/api/deps');
            if (res.status === 503) {
                tbody.innerHTML = '<tr class="empty-row"><td colspan="8">Depot is disabled on this server (no RCM_DEPOT_DIR configured).</td></tr>';
                if (summary) summary.innerHTML = '<span>Depot disabled.</span>';
                return;
            }
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const body = await res.json();
            const deps = Array.isArray(body.deps) ? body.deps : [];
            this._renderSummary(body, summary);
            this._renderRows(deps, tbody);
        } catch (e) {
            if (e.message === 'unauthorized') return;
            tbody.innerHTML = `<tr class="empty-row"><td colspan="8">Depot index failed: ${this._esc(e.message)}</td></tr>`;
        }
    },

    _renderSummary(body, el) {
        if (!el) return;
        const st = body.stats || {};
        const total = st.total ?? (Array.isArray(body.deps) ? body.deps.length : 0);
        const item = (k, v) =>
            `<span><span style="color:var(--text-muted);">${k}:</span> <span class="form-mono">${this._esc(v)}</span></span>`;
        el.innerHTML = [
            item('packs', total),
            item('deprecated', st.deprecated ?? 0),
            item('blob bytes', st.total_blob_bytes ?? 0),
            item('dep ABI', body.dep_abi ?? '?'),
            item('cipher', body.cipher ?? '?'),
            item('signing pubkey', String(body.signing_pubkey || '').slice(0, 16) + '…'),
        ].join('');
    },

    _renderRows(deps, tbody) {
        if (!deps.length) {
            tbody.innerHTML = '<tr class="empty-row"><td colspan="8">Depot is empty - upload a pack above or let the server autobootstrap the defaults.</td></tr>';
            return;
        }
        tbody.innerHTML = deps.map(d => {
            const gone = d.deprecated === true;
            const style = gone ? ' style="opacity:.45;"' : '';
            const delBtn = gone
                ? '<span class="text-xs" style="color:var(--text-muted);">deprecated</span>'
                : `<button class="btn btn-ghost btn-sm" title="Deprecate ${this._esc(d.id)}@${this._esc(d.version)} (tombstone; blob stays for audit)"
                           aria-label="Deprecate ${this._esc(d.id)} ${this._esc(d.version)}"
                           onclick="window.DepotManager.deprecate('${this._esc(d.id)}','${this._esc(d.version)}')">
                     <i class="fas fa-trash"></i>
                   </button>`;
            return `<tr${style}>
                <td class="form-mono">${this._esc(d.id)}</td>
                <td class="form-mono">${this._esc(d.version)}</td>
                <td>${this._esc(d.kind)}</td>
                <td class="text-xs">${this._esc((d.platforms || []).join(', '))}</td>
                <td class="text-xs">${this._esc((d.capabilities || []).join(', ') || '-')}</td>
                <td class="form-mono text-xs" style="text-align:right;">${this._esc(d.size)}</td>
                <td class="text-xs" title="${this._esc(d.added_at)} by ${this._esc(d.added_by)}">${this._esc(String(d.added_at || '').slice(0, 10))}</td>
                <td style="text-align:right;">${delBtn}</td>
            </tr>`;
        }).join('');
    },

    // ── upload ─────────────────────────────────────────────────────────

    async upload() {
        const file = document.getElementById('depot-up-file')?.files?.[0];
        const id = document.getElementById('depot-up-id')?.value.trim();
        const version = document.getElementById('depot-up-version')?.value.trim();
        const kind = document.getElementById('depot-up-kind')?.value.trim();
        if (!file) return this._note('Pick a pack file first.', true);
        if (!id || !version || !kind) return this._note('id, version and kind are required.', true);

        // Multipart shape per src/api/routes/deps.rs: field "file" plus
        // text fields id/version/kind/platforms/capabilities.
        const fd = new FormData();
        fd.append('id', id);
        fd.append('version', version);
        fd.append('kind', kind);
        fd.append('platforms', document.getElementById('depot-up-platforms')?.value.trim() || '');
        const caps = document.getElementById('depot-up-caps')?.value.trim();
        if (caps) fd.append('capabilities', caps);
        fd.append('file', file, file.name);

        this._note('Uploading…');
        try {
            const res = await window.API.apiFetch('/api/deps', { method: 'POST', body: fd });
            const body = await res.json().catch(() => ({}));
            if (!res.ok) return this._note(body.error || `upload failed (${res.status})`, true);
            this._note(`Stored ${body.id}@${body.version} (${body.size} bytes)`);
            window.Notify?.toast(`Dep ${body.id}@${body.version} uploaded`, 'success');
            document.getElementById('depot-up-file').value = '';
            this.refresh();
        } catch (e) {
            if (e.message !== 'unauthorized') this._note(`upload failed: ${e.message}`, true);
        }
    },

    // ── deprecate ──────────────────────────────────────────────────────

    async deprecate(id, version) {
        if (!await window.Modal.confirm(
            `Deprecate "${id}@${version}"?\nThe blob stays on disk for audit but the depot stops serving it.`,
            'error')) return;
        try {
            const res = await window.API.apiFetch(`/api/deps/${encodeURIComponent(id)}/${encodeURIComponent(version)}`, {
                method: 'DELETE',
            });
            const body = await res.json().catch(() => ({}));
            if (!res.ok) {
                window.Notify?.toast(`Deprecate failed: ${body.error || `HTTP ${res.status}`}`, 'error');
                return;
            }
            window.Notify?.toast(`Deprecated ${id}@${version}`, 'success');
            this.refresh();
        } catch (e) {
            if (e.message !== 'unauthorized') {
                window.Notify?.toast(`Deprecate failed: ${e.message}`, 'error');
            }
        }
    },
};
