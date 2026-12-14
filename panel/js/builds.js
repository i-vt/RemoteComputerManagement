// panel/js/builds.js - Builds registry page.
//
// Front end for the persistent build registry (data/builds/builds.jsonl):
// GET /api/builds -> [BuildRecord] newest-first
// GET /api/builds/<id>/download -> artifact bytes (auth header)
// DELETE /api/builds/<id> -> tombstones the JSONL record
//
// BuildRecord: { build_id, ts_utc, platform, transport, host, port,
// profile, skeleton, full, deps[], exe_path, exe_url, exe_sha256,
// size_bytes, built_by }. The Builder page's job list is in-memory and
// lost on restart; this page is the durable inventory.

(function () {
    'use strict';

    function fmtTime(ts) {
        if (!ts) return '-';
        const d = new Date(ts);
        if (isNaN(d.getTime())) return ts;
        return d.toLocaleString();
    }

    function fmtSize(n) {
        if (n === null || n === undefined) return '-';
        const units = ['B', 'KB', 'MB', 'GB'];
        let v = n, i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        return (i === 0 ? v : v.toFixed(1)) + ' ' + units[i];
    }

    window.Builds = {
        _loaded: false,

        init() {
            this.refresh();
        },

        async refresh() {
            const tbody = document.getElementById('builds-tbody');
            if (!tbody) return;
            let records;
            try {
                const res = await window.API.apiFetch('/api/builds');
                if (!res.ok) {
                    const data = await res.json().catch(() => ({}));
                    throw new Error(data.error || ('HTTP ' + res.status));
                }
                records = await res.json();
            } catch (e) {
                if (e && e.message === 'unauthorized') return;
                tbody.innerHTML = `<tr class="empty-row"><td colspan="7">Failed to load builds: ${escHtml(e.message)}</td></tr>`;
                return;
            }
            this._loaded = true;
            this.render(records);
        },

        render(records) {
            const tbody = document.getElementById('builds-tbody');
            if (!tbody) return;
            if (!records || records.length === 0) {
                tbody.innerHTML = '<tr class="empty-row"><td colspan="7">No builds recorded yet</td></tr>';
                return;
            }
            tbody.innerHTML = records.map(r => {
                const id      = String(r.build_id || '');
                const shortId = escHtml(id.slice(0, 8));
                const sha     = r.exe_sha256 ? escHtml(String(r.exe_sha256).slice(0, 12)) : '-';
                const hasExe  = !!(r.exe_url && r.exe_path);
                const dlBtn = hasExe
                    ? `<button class="btn btn-ghost btn-sm" title="Download artifact (authenticated)"
                            onclick="window.Builds.download('${escHtml(id)}', this)">
                         <i class="fas fa-download" style="color:#3fb950;"></i></button>`
                    : '';
                const copyBtn = r.exe_url
                    ? `<button class="btn btn-ghost btn-sm" title="Copy download URL"
                            onclick="window.Builds.copyUrl('${escHtml(id)}')">
                         <i class="fas fa-copy" style="color:#58a6ff;"></i></button>`
                    : '';
                return `<tr>
                    <td style="white-space:nowrap;" title="${escHtml(r.ts_utc || '')}">${escHtml(fmtTime(r.ts_utc))}</td>
                    <td class="form-mono" title="${escHtml(id)}">${shortId}</td>
                    <td class="hide-mobile">${escHtml(r.platform || '-')}</td>
                    <td class="hide-mobile">${escHtml(r.profile || '-')}${r.full ? ' <span style="color:#d29922;">full</span>' : ''}</td>
                    <td class="hide-mobile">${fmtSize(r.size_bytes)}</td>
                    <td class="hide-mobile form-mono" title="${escHtml(r.exe_sha256 || '')}">${sha}</td>
                    <td style="white-space:nowrap;">${copyBtn}${dlBtn}
                        <button class="btn btn-ghost btn-sm" title="Delete record (tombstone)"
                                onclick="window.Builds.remove('${escHtml(id)}')">
                          <i class="fas fa-trash" style="color:#ff7b72;"></i></button>
                    </td>
                </tr>`;
            }).join('');
        },

        async copyUrl(id) {
            const url = window.location.origin + '/api/builds/' + encodeURIComponent(id) + '/download';
            try {
                await navigator.clipboard.writeText(url);
                if (window.Notify) window.Notify.toast('Download URL copied', 'success');
            } catch (e) {
                // Clipboard API needs a secure context / focus - fall back
                // to a prompt the operator can copy from manually.
                window.Modal.prompt('Copy the download URL:', { type: 'info', placeholder: url })
                    .then(() => {});
                const input = document.getElementById('app-modal-input');
                if (input) { input.value = url; input.select(); }
            }
        },

        // fetch+blob so the X-API-KEY header rides along (direct navigation
        // cannot send it - same pattern as the Builder page download).
        async download(id, btn) {
            try {
                const res = await window.API.apiFetch('/api/builds/' + encodeURIComponent(id) + '/download');
                if (!res.ok) {
                    const data = await res.json().catch(() => ({}));
                    throw new Error(data.error || ('HTTP ' + res.status));
                }
                const cd = res.headers.get('Content-Disposition') || '';
                const m = cd.match(/filename="([^"]+)"/);
                const filename = m ? m[1] : ('build-' + id.slice(0, 8));
                const blob = await res.blob();
                const a = document.createElement('a');
                a.href = URL.createObjectURL(blob);
                a.download = filename;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                setTimeout(() => URL.revokeObjectURL(a.href), 2000);
            } catch (e) {
                if (e && e.message === 'unauthorized') return;
                if (window.Notify) window.Notify.toast('Download failed: ' + e.message, 'error');
                else window.Modal.alert('Download failed: ' + e.message, 'error');
            }
        },

        async remove(id) {
            const ok = await window.Modal.confirm(
                `Delete build record ${id.slice(0, 8)}? The record is tombstoned in builds.jsonl; the artifact file itself is not removed.`,
                'warning');
            if (!ok) return;
            try {
                const res = await window.API.apiFetch('/api/builds/' + encodeURIComponent(id), { method: 'DELETE' });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
                if (window.Notify) window.Notify.toast('Build record deleted', 'success');
                this.refresh();
            } catch (e) {
                if (e && e.message === 'unauthorized') return;
                if (window.Notify) window.Notify.toast('Delete failed: ' + e.message, 'error');
                else window.Modal.alert('Delete failed: ' + e.message, 'error');
            }
        },
    };
})();
