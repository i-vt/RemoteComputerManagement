window.API = {
    hosts: [],
    interval: null,

    // Shared fetch wrapper: injects the API key and logs the operator out
    // on 401 so an expired key does not leave every view silently stale.
    // Throws Error('unauthorized') after triggering logout, or Error('forbidden')
    // for 401s against a still-valid key (role-restricted endpoint).
    async apiFetch(path, opts = {}) {
        // Pre-login there is no key: fail fast instead of hitting the
        // server. Managers that init before auth used to 401, trigger
        // Auth.logout() and spin an infinite reload loop on the login page.
        if (!window.Auth || !window.Auth.key) throw new Error('unauthorized');
        const cleanUrl = window.Auth.url.replace(/\/$/, "");
        const res = await fetch(`${cleanUrl}${path}`, {
            ...opts,
            headers: { 'X-API-KEY': window.Auth.key, ...(opts.headers || {}) },
        });
        if (res.status === 401) {
            // Confirm the session really is dead before tearing it down:
            // some endpoints 401 for role reasons and a live key must not
            // cause a logout/reload loop.
            let live = false;
            try {
                const me = await fetch(`${cleanUrl}/api/auth/me`, {
                    headers: { 'X-API-KEY': window.Auth.key },
                });
                live = me.ok;
            } catch (_) { /* network error: keep the session */ }
            if (live) throw new Error('forbidden');
            window.Auth.logout();
            throw new Error('unauthorized');
        }
        return res;
    },

    async startPolling() {
        this.refreshHosts();
        this.interval = setInterval(() => this.refreshHosts(), 2000); // Faster polling for responsiveness
    },

    // Sessions younger than maxAge secs. Heartbeats keep live agents at a
    // few seconds; a session older than the threshold is dead or wedged
    // (TCP keepalive reaps truly dead links in ~2 min on the server).
    freshHosts(maxAge = 120) {
        return (this.hosts || []).filter(h =>
            h.is_active !== false && (h.last_seen_secs == null || h.last_seen_secs <= maxAge));
    },

    async refreshHosts() {
        try {
            if(!window.Auth || !window.Auth.key) return;

            const cleanUrl = window.Auth.url.replace(/\/$/, "");
            const res = await fetch(`${cleanUrl}/api/hosts`, {
                headers: { 'X-API-KEY': window.Auth.key }
            });
            
            if(res.status === 401) return window.Auth.logout();
            if(!res.ok) throw new Error("Connection failed");

            this.hosts = await res.json();
            
            // Check for new sessions and notify
            if(window.Notify) window.Notify.checkNewSessions(this.hosts);

            if(window.UI) {
                window.UI.updateStats(this.hosts);
                window.UI.updateHostTable(this.hosts);
            }
            // Single status renderer (app.js) handles desktop pill, mobile
            // dot and user badge without clobbering the styled markup.
            window.updateConnectionStatus?.(true, window.Auth.username);
            // Keep the file browser session dropdown in sync with every poll.
            window.FileManager?.updateSessionList?.(this.hosts);
        } catch(e) {
            console.error(e);
            window.updateConnectionStatus?.(false);
        }
    }
};