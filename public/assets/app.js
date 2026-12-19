(() => {
    'use strict';
    const $ = (id) => document.getElementById(id);
    const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
    }[c]));
    const duration = (seconds) => {
        seconds = Math.max(0, Number(seconds) || 0);
        const d = Math.floor(seconds / 86400), h = Math.floor(seconds % 86400 / 3600);
        const m = Math.floor(seconds % 3600 / 60);
        return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
    };
    const date = (value) => {
        if (!value) return '—';
        const parsed = new Date(value);
        return Number.isNaN(parsed.getTime()) ? '—' : parsed.toLocaleString();
    };
    function render(data) {
        $('blocked-count').textContent = data.summary.blocked_ips;
        $('anomaly-count').textContent = data.summary.traffic_anomalies;
        $('event-count').textContent = data.summary.security_events;
        $('blocked-chip').textContent = `${data.summary.blocked_ips} ACTIVE`;
        $('updated-at').textContent = date(data.updated_at);
        const status = $('engine-status');
        status.className = `status-pill ${data.status.engine}`;
        status.innerHTML = `<i></i><span>Engine ${escapeHtml(data.status.engine)}</span>`;
        const blocked = $('blocked-body');
        blocked.innerHTML = data.blocked.length ? data.blocked.map((item) => `
            <tr><td class="ip">${escapeHtml(item.ip)}</td>
            <td><span class="reason-tag">${escapeHtml(item.reason)}</span></td>
            <td>${escapeHtml(date(item.expires_at))}</td>
            <td class="remaining">${escapeHtml(duration(item.remaining_seconds))}</td></tr>`).join('') :
            '<tr><td colspan="4" class="empty">No active IP blocks.</td></tr>';
        $('anomaly-list').innerHTML = data.anomalies.length ? data.anomalies.map((item) => `
            <div class="anomaly-item"><div class="anomaly-icon">⌁</div><div class="anomaly-copy">
            <strong>${escapeHtml(item.ip)}</strong><span>${escapeHtml(item.reason)}</span>
            <small>${escapeHtml(item.action)} · ${escapeHtml(date(item.detected_at))}</small></div>
            <span class="monitor-tag ${escapeHtml(item.action)}">${escapeHtml(String(item.action || 'monitor').toUpperCase())}</span></div>`).join('') :
            '<div class="empty">No traffic anomalies detected.</div>';
        $('event-list').innerHTML = data.events.length ? data.events.map((item) => {
            const action = String(item.action || 'recorded');
            const event = String(item.event || 'security_event').replaceAll('_', ' ');
            const category = action === 'blocked' ? 'blocked' : 'monitor';
            return `<div class="event-item"><div class="event-marker ${category}"></div>
            <div class="event-copy"><div><strong>${escapeHtml(event)}</strong><span class="event-action ${category}">${escapeHtml(action)}</span></div>
            <p>${escapeHtml(item.ip || 'Unknown IP')} · ${escapeHtml(Array.isArray(item.reason) ? item.reason.join(', ') : item.reason || 'No reason supplied')}</p>
            <small>${escapeHtml(date(item.time))}</small></div></div>`;
        }).join('') : '<div class="empty">No security events recorded.</div>';
    }
    async function refresh() {
        try {
            const response = await fetch('?api=dashboard', {cache: 'no-store', credentials: 'same-origin'});
            if (response.status === 401) { location.reload(); return; }
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            render(await response.json());
        } catch (error) {
            const status = $('engine-status');
            status.className = 'status-pill inactive';
            status.innerHTML = '<i></i><span>Dashboard data unavailable</span>';
        }
    }
    refresh();
    window.setInterval(refresh, 10000);
})();
