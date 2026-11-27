const Catalog = (() => {
    const dateFormat = new Intl.DateTimeFormat('en', {
        dateStyle: 'medium',
        timeZone: 'UTC'
    });

    function monthWindow(now = new Date()) {
        const year = now.getUTCFullYear();
        const month = now.getUTCMonth();
        const lastDayOfPreviousMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
        const start = new Date(Date.UTC(year, month - 1, Math.min(now.getUTCDate(), lastDayOfPreviousMonth)));
        return { start: start.toISOString().slice(0, 10), end: now.toISOString().slice(0, 10) };
    }

    function recentChanges(catalog, { start, end } = monthWindow()) {
        const byStatus = { added: [], updated: [] };
        const seen = { added: new Set(), updated: new Set() };
        for (const change of catalog.changes) {
            if (change.date < start || change.date > end || seen[change.status].has(change.id)) continue;
            seen[change.status].add(change.id);
            byStatus[change.status].push(change);
        }
        return byStatus;
    }

    function formatDate(day) {
        return dateFormat.format(new Date(day));
    }

    function formatRange({ start, end }) {
        return dateFormat.formatRange(new Date(start), new Date(end));
    }

    return { monthWindow, recentChanges, formatDate, formatRange };
})();
