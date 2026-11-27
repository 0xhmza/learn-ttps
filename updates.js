(() => {
    const catalog = window.MITRE_CATALOG;
    if (!catalog || !window.MITRE_TECHNIQUES || !window.MITRE_MITIGATIONS) {
        document.getElementById('updates-error').hidden = false;
        return;
    }

    const entries = new Map([...window.MITRE_TECHNIQUES, ...window.MITRE_MITIGATIONS].map(entry => [entry.id, entry]));
    const range = Catalog.monthWindow();
    const changes = Catalog.recentChanges(catalog, range);
    const template = document.getElementById('entry-template');
    const buttons = [...document.querySelectorAll('[data-status]')];
    const category = document.getElementById('entry-kind');
    const search = document.getElementById('entry-query');
    const list = document.getElementById('entry-list');
    const emptyState = document.getElementById('empty-state');
    const showUpdated = document.getElementById('show-updated');
    const showMore = document.getElementById('show-more');
    const batchSize = 24;
    let selectedStatus = 'added';
    let shown = 0;
    let matches = [];

    document.getElementById('date-window').textContent = Catalog.formatRange(range);
    document.getElementById('release-version').textContent = `Enterprise v${catalog.version}`;
    const releaseDate = document.getElementById('release-date');
    releaseDate.dateTime = catalog.date;
    releaseDate.textContent = Catalog.formatDate(catalog.date);
    document.getElementById('release-info').hidden = false;
    document.getElementById('updates-panel').hidden = false;
    document.getElementById('added-count').textContent = changes.added.length;
    document.getElementById('updated-count').textContent = changes.updated.length;

    function appendBatch() {
        const rows = document.createDocumentFragment();
        for (const change of matches.slice(shown, shown + batchSize)) {
            const entry = entries.get(change.id);
            const row = template.content.cloneNode(true);
            const kind = row.querySelector('.entry-kind');
            const isTechnique = entry.id.startsWith('T');
            kind.textContent = isTechnique ? 'Technique' : 'Mitigation';
            kind.classList.add(isTechnique ? 'entry-technique' : 'entry-mitigation');
            row.querySelector('.entry-id').textContent = entry.id;
            const link = row.querySelector('.entry-link');
            link.href = entry.url;
            link.textContent = entry.name;
            const tactics = row.querySelector('.entry-tactics');
            tactics.textContent = entry.tactics?.join(' · ') || '';
            tactics.hidden = !tactics.textContent;
            const time = row.querySelector('time');
            time.dateTime = change.date;
            time.textContent = Catalog.formatDate(change.date);
            row.querySelector('.entry-version').textContent = `v${change.version}`;
            rows.append(row);
        }
        shown += rows.childElementCount;
        list.append(rows);
        showMore.hidden = shown >= matches.length;
        const summary = matches.length === 1 ? '1 result' : `${matches.length} results`;
        document.getElementById('results-summary').textContent = shown < matches.length ? `${summary} · ${shown} shown` : summary;
    }

    function render() {
        const query = search.value.trim().toLowerCase();
        const kind = category.value;
        matches = changes[selectedStatus].filter(change => {
            const entry = entries.get(change.id);
            return entry && (kind === 'all' || entry.id.startsWith(kind)) &&
                `${entry.id} ${entry.name}`.toLowerCase().includes(query);
        });

        buttons.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.status === selectedStatus)));
        document.getElementById('result-heading').textContent = selectedStatus === 'added' ? 'New entries' : 'Updated entries';
        emptyState.hidden = matches.length > 0;
        const noChanges = changes[selectedStatus].length === 0;
        document.getElementById('empty-message').textContent = noChanges
            ? `MITRE published no ${selectedStatus === 'added' ? 'new' : 'revised'} Enterprise techniques or mitigations in this window.`
            : 'No entries match these filters.';
        showUpdated.hidden = selectedStatus !== 'added' || !noChanges || changes.updated.length === 0;

        shown = 0;
        list.replaceChildren();
        appendBatch();
    }

    buttons.forEach(button => button.addEventListener('click', () => {
        selectedStatus = button.dataset.status;
        render();
    }));
    showUpdated.addEventListener('click', () => {
        search.value = '';
        category.value = 'all';
        buttons[1].focus({ preventScroll: true });
        buttons[1].click();
    });
    category.addEventListener('change', render);
    search.addEventListener('input', render);
    showMore.addEventListener('click', () => {
        const firstNewIndex = shown;
        appendBatch();
        list.children[firstNewIndex]?.querySelector('a').focus();
    });
    render();
})();
