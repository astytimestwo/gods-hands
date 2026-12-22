namespace GH {
  const FILTERS: [Filter, string][] = [['all', 'All'], ['locked', 'Locked'], ['ready', 'Ready'], ['secrets', 'Secrets'], ['files', 'Files']];
  const DUE_NOTE = 'Release time reached. Waiting for verified release material.';
  const LOCKED_NOTE = 'Stays locked until the time above';
  export class VaultApplication {
    private items: Item[] = []; private preferences: Preferences = { ...defaults }; private settingsData: Settings | null = null;
    private selected: string | null = null; private inspectorOpen = false; private query = ''; private fault: Problem | null = null;
    private root = document.querySelector<HTMLElement>('#app')!;
    private search = input('Search'); private emptyDial: Dial | null = null; private main = el('main', 'vault-main'); private tableRegion = el('div', 'table-region');
    private inspector = el('aside', 'inspector'); private counter = el('span', 'item-count'); private footerStatus = el('span', 'footer-status', 'Local vault');
    private networkButton = button('Quicknet · not checked', () => this.settings(), 'network-button');
    private networkDot = el('span', 'status-dot'); private localDot = el('span', 'status-dot dot-local');
    private newButton = button('New lock', () => this.create(), 'primary', 'plus');
    private filterGroup = el('div', 'filter-group');
    private refreshButton = iconButton('Refresh vault', 'refresh', () => { void this.refresh(); });
    private menu: HTMLElement | null = null; private menuCleanup: (() => void) | null = null; private tick = 0; private loading = true;
    constructor() {
      this.root.replaceChildren(); this.root.className = 'app-shell';
      const header = el('header', 'app-header'); const brand = el('div', 'brand');
      brand.append(brandMark(), el('h1', '', 'God’s Hands'), el('span', 'brand-tag', 'Time-lock vault'));
      const searchWrap = el('div', 'search-wrap'); this.search.type = 'search'; this.search.setAttribute('aria-label', 'Search vault by name');
      searchWrap.append(icon('search'), this.search, keys('/'));
      const palette = iconButton('Command palette (Ctrl or Command K)', 'command', () => this.palette());
      const settings = iconButton('Settings (Ctrl or Command comma)', 'settings', () => this.settings());
      header.append(brand, searchWrap, palette, settings, this.newButton);
      const toolbar = el('div', 'vault-toolbar'); const title = el('div', 'vault-title'); title.append(el('h2', '', 'Vault'), this.counter);
      this.filterGroup.setAttribute('role', 'group'); this.filterGroup.setAttribute('aria-label', 'Filter items');
      for (const [value, label] of FILTERS) {
        const chip = button(label, () => { this.preferences.filter = value; this.renderList(); this.savePreferences(); }, 'filter-chip'); chip.dataset.filter = value; this.filterGroup.append(chip);
      }
      const tools = el('div', 'toolbar-tools'); tools.append(this.filterGroup, this.refreshButton); toolbar.append(title, tools);
      this.tableRegion.setAttribute('role', 'region'); this.tableRegion.setAttribute('aria-label', 'Vault contents'); this.main.append(toolbar, this.tableRegion);
      const workspace = el('div', 'workspace'); this.inspector.hidden = true; this.inspector.setAttribute('aria-label', 'Item details'); workspace.append(this.main, this.inspector);
      const footer = el('footer', 'app-footer'); const local = el('div', 'local-status'); local.append(this.localDot, this.footerStatus);
      const alpha = button('Alpha · audit pending', () => this.settings(), 'alpha-label'); alpha.prepend(el('span', 'status-dot dot-alpha')); this.networkButton.prepend(this.networkDot);
      footer.append(local, this.networkButton, alpha);
      this.root.append(header, workspace, footer);
      this.search.addEventListener('input', () => { this.query = this.search.value; this.renderList(); });
      this.search.addEventListener('keydown', event => { if (event.key === 'ArrowDown') { event.preventDefault(); this.focusRow(0); } });
      document.addEventListener('keydown', event => this.keyboard(event));
      window.addEventListener('gh-busy', () => {
        const busy = operationCount > 0; this.newButton.disabled = busy; this.refreshButton.disabled = busy;
        this.footerStatus.textContent = busy ? 'Working locally…' : 'Local vault'; this.localDot.className = `status-dot ${busy ? 'dot-busy' : 'dot-local'}`;
        for (const action of Array.from(this.inspector.querySelectorAll<HTMLButtonElement>('[data-operation]'))) action.disabled = busy;
      });
      window.addEventListener('gh-file-selected', event => {
        if (currentModal) return;
        const detail = (event as CustomEvent<{ file?: SelectedFile; error?: string }>).detail;
        if (detail.file) this.create('file', detail.file);
        else if (detail.error) toast(detail.error);
      });
      window.addEventListener('gh-operation-running', () => toast('An operation is still running. Wait for it to finish before closing.'));
      // Dropping paths or clicking links must never navigate the privileged renderer.
      document.addEventListener('dragover', event => event.preventDefault());
      document.addEventListener('drop', event => event.preventDefault());
      document.addEventListener('click', event => { if ((event.target as Element).closest('a')) event.preventDefault(); });
      this.tick = window.setInterval(() => this.updateTimeLabels(), 15000);
      window.addEventListener('pagehide', () => { window.clearInterval(this.tick); this.menuCleanup?.(); });
      this.renderList();
    }
    async start(): Promise<void> {
      try { this.settingsData = await call<Settings>('settings'); this.preferences = { ...this.settingsData.preferences }; applyPreferences(this.preferences); this.renderNetwork(); }
      catch (error) { this.fault = failure(error); this.loading = false; this.renderList(); return; }
      await this.refresh();
    }
    async refresh(): Promise<void> {
      this.refreshButton.disabled = true;
      try {
        const result = await call<VaultSnapshot>('list_items'); this.items = result.items; this.fault = null;
        if (this.settingsData) { this.settingsData.network = result.network; this.renderNetwork(); }
        if (this.selected && !this.items.some(item => item.id === this.selected)) { this.selected = null; this.inspectorOpen = false; }
      } catch (error) { this.fault = failure(error); this.items = []; this.inspectorOpen = false; }
      finally { this.loading = false; this.refreshButton.disabled = false; this.renderList(); this.renderInspector(); }
    }
    private create(kind: 'secret' | 'file' = 'secret', dropped?: SelectedFile): void {
      openNewLock(this.items.map(item => item.name), sealed => { void this.refresh().then(() => { if (sealed !== undefined) this.showNew(sealed); }); }, kind, dropped);
    }
    // A new lock must be visible even if the list was searched or filtered.
    private showNew(name: string): void {
      if (this.fault || this.view().some(item => item.name === name)) return;
      this.search.value = ''; this.query = '';
      if (!this.view().some(item => item.name === name)) { this.preferences.filter = 'all'; this.savePreferences(); }
      this.renderList();
    }
    private current(): Item | undefined { return this.items.find(item => item.id === this.selected); }
    private view(): Item[] { return visibleItems(this.items, this.query, this.preferences); }
    private savePreferences(): void {
      if (this.settingsData) this.settingsData.preferences = { ...this.preferences };
      applyPreferences(this.preferences);
      void call<Preferences>('set_preferences', { preferences: { ...this.preferences } }).catch(() => toast('The view changed, but preferences could not be saved.'));
    }
    private renderList(): void {
      const previousId = (document.activeElement as HTMLElement | null)?.closest<HTMLElement>('tr[data-item-id]')?.dataset.itemId;
      this.tableRegion.replaceChildren(); this.emptyDial = null; const shown = this.view();
      const ready = this.items.filter(canReveal).length; this.counter.textContent = `${this.items.length} ${this.items.length === 1 ? 'item' : 'items'}${ready ? ` · ${ready} ready` : ''}`;
      for (const chip of Array.from(this.filterGroup.querySelectorAll<HTMLElement>('[data-filter]'))) chip.setAttribute('aria-pressed', String(chip.dataset.filter === this.preferences.filter));
      if (this.fault) { this.tableRegion.append(problemPanel(this.fault, () => { void this.start(); })); return; }
      if (this.loading) { const status = el('div', 'empty-state', 'Opening your local vault…'); status.setAttribute('role', 'status'); this.tableRegion.append(status); return; }
      if (!shown.length) {
        const empty = el('section', this.items.length ? 'empty-state no-match' : 'empty-state');
        if (this.items.length) empty.append(el('h3', '', 'No matching locks'), el('p', '', 'Try another name or change the filter'), button('Clear search and filters', () => { this.search.value = ''; this.query = ''; this.preferences.filter = 'all'; this.renderList(); this.savePreferences(); }));
        else {
          // The moment: a watch dial showing the time now, the thing every lock is measured from.
          this.emptyDial = dial(144); this.emptyDial.element.classList.add('empty-dial'); this.emptyDial.set(Date.now() / 1000);
          const actions = el('div', 'empty-actions'); actions.append(button('Create your first lock', () => this.create(), 'primary', 'plus'), keys('Mod', 'N'));
          const steps = el('ol', 'empty-steps'); steps.setAttribute('aria-label', 'How a lock works');
          for (const [index, title, text] of [['1', 'Choose', 'A secret you type, or a file on this device'], ['2', 'Seal', 'Encrypted here to a future drand round, with nothing uploaded'], ['3', 'Reveal', 'Opens only after that round’s signature is published and verified']]) {
            const step = el('li'); step.append(el('span', 'step-index', index), el('span', 'step-title', title), el('span', 'step-text', text)); steps.append(step);
          }
          empty.append(this.emptyDial.element, el('h3', '', 'Seal a secret until a time you choose'), el('p', '', 'It stays on this device and opens only after drand publishes the signature for that moment'), actions, steps);
        }
        this.tableRegion.append(empty); return;
      }
      const table = el('table', 'vault-table'); table.setAttribute('role', 'grid'); const caption = el('caption', 'sr-only', 'Time-locked items. Use up and down arrows to select a row; Enter opens details or reveals a ready item.'); table.append(caption);
      const head = el('thead'); const header = el('tr');
      for (const [key, label] of [['name', 'Name'], ['type', 'Type'], ['state', 'State'], ['time', 'Available after']] as const) {
        const cell = el('th', `column-${key}`); cell.scope = 'col';
        if (key === this.preferences.sort) cell.setAttribute('aria-sort', this.preferences.descending ? 'descending' : 'ascending');
        const sort = button(label, () => { if (this.preferences.sort === key) this.preferences.descending = !this.preferences.descending; else { this.preferences.sort = key; this.preferences.descending = false; } this.renderList(); this.savePreferences(); }, 'sort-button', key === this.preferences.sort ? 'down' : undefined);
        sort.setAttribute('aria-label', `Sort by ${label.toLowerCase()}`); sort.classList.toggle('descending', key === this.preferences.sort && this.preferences.descending); cell.append(sort); header.append(cell);
      }
      head.append(header); const body = el('tbody');
      const focusId = shown.some(item => item.id === this.selected) ? this.selected : shown[0].id;
      for (const item of shown) {
        const row = el('tr', item.id === this.selected ? 'selected' : ''); row.dataset.itemId = item.id;
        row.tabIndex = item.id === focusId ? 0 : -1;
        row.setAttribute('aria-selected', String(item.id === this.selected)); row.setAttribute('aria-label', `${item.name}, ${item.type}, ${STATE_LABELS[displayedState(item)]}, ${dateTime(item.unlock_at, true)}`);
        const name = el('td', 'name-cell'); const identity = el('div', 'row-identity'); const mark = el('span', `type-icon ${item.type}`); mark.append(icon(item.type === 'secret' ? 'note' : 'file'));
        const names = el('div', 'row-names'); names.append(el('span', 'item-name', item.name)); if (item.filename && item.type === 'file') names.append(el('span', 'row-subtitle', item.filename)); identity.append(mark, names); name.append(identity);
        const type = el('td', 'type-cell', item.type === 'secret' ? 'Secret' : 'File'); const state = el('td', 'state-cell'); state.append(badge(displayedState(item)));
        const when = el('td', 'time-cell'); when.append(el('span', '', dateTime(item.unlock_at)), el('span', 'row-subtitle remaining', remainingTime(item.unlock_at))); row.append(name, type, state, when);
        row.addEventListener('click', () => this.select(item.id, true)); row.addEventListener('dblclick', () => this.primary(item));
        row.addEventListener('keydown', event => this.rowKeyboard(event, row));
        row.addEventListener('contextmenu', event => { event.preventDefault(); this.select(item.id, this.inspectorOpen); this.context(item, event.clientX, event.clientY); }); body.append(row);
      }
      table.append(head, body); this.tableRegion.append(table);
      if (previousId) this.row(previousId)?.focus({ preventScroll: true });
    }
    private row(id: string): HTMLElement | null { return Array.from(this.tableRegion.querySelectorAll<HTMLElement>('tr[data-item-id]')).find(row => row.dataset.itemId === id) ?? null; }
    private select(id: string, open: boolean): void {
      this.selected = id; this.inspectorOpen = open;
      for (const row of Array.from(this.tableRegion.querySelectorAll<HTMLElement>('tr[data-item-id]'))) {
        const selected = row.dataset.itemId === id; row.classList.toggle('selected', selected); row.setAttribute('aria-selected', String(selected)); row.tabIndex = selected ? 0 : -1;
      }
      this.renderInspector();
    }
    private focusRow(index: number): void {
      const rows = this.view(); const item = rows[Math.max(0, Math.min(index, rows.length - 1))]; if (!item) return;
      this.select(item.id, this.inspectorOpen); const row = this.row(item.id); row?.focus(); row?.scrollIntoView({ block: 'nearest' });
    }
    private rowKeyboard(event: KeyboardEvent, row: HTMLElement): void {
      const index = this.view().findIndex(item => item.id === row.dataset.itemId);
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); this.focusRow(index + (event.key === 'ArrowDown' ? 1 : -1)); }
      else if (event.key === 'Home' || event.key === 'End') { event.preventDefault(); this.focusRow(event.key === 'Home' ? 0 : this.view().length - 1); }
      else if (event.key === 'Enter') { event.preventDefault(); const item = this.view()[index]; if (item) this.primary(item); }
      else if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) { event.preventDefault(); const rect = row.getBoundingClientRect(); const item = this.view()[index]; if (item) this.context(item, rect.left + 100, rect.top + 20); }
    }
    private primary(item: Item): void {
      if (operationCount) { toast('Wait for the current operation to finish.'); return; }
      this.select(item.id, true); if (canReveal(item)) void revealItem(item, () => { void this.refresh(); });
    }
    private renderInspector(): void {
      const item = this.current(); this.inspector.hidden = !this.inspectorOpen || !item; this.root.classList.toggle('has-inspector', !this.inspector.hidden);
      if (!item || !this.inspectorOpen) return; this.inspector.replaceChildren();
      const top = el('header', 'inspector-header'); top.append(el('span', 'section-label', 'Item details'), iconButton('Close item details', 'close', () => this.closeInspector()));
      const identity = el('div', 'inspector-identity'); const mark = el('span', 'inspector-type'); mark.append(icon(item.type === 'secret' ? 'note' : 'file'));
      identity.append(mark, el('h2', '', item.name), badge(displayedState(item)));
      // The release block: the dial's hands show the release time, set large beside it.
      const release = el('section', 'release'); release.setAttribute('aria-label', 'Release time');
      const face = dial(56, `Release time ${timeOnly(item.unlock_at)}`, false); face.set(item.unlock_at);
      const when = el('div', 'release-when'); when.append(el('p', 'release-label', 'Available after'), el('p', 'release-date', dateOnly(item.unlock_at)), el('p', 'release-time', timeOnly(item.unlock_at)));
      const meta = el('div', 'release-meta'); meta.append(el('span', 'release-remaining', remainingTime(item.unlock_at)), el('span', 'release-round', item.target_round ? `Round ${item.target_round}` : 'Local timer'));
      release.append(face.element, when, meta);
      const metadata = el('dl', 'metadata'); metadata.append(detailPair('Type', item.type === 'secret' ? 'Secret' : 'File'));
      if (item.type === 'file') metadata.append(detailPair('Filename', item.filename ?? 'Not recorded'), detailPair('Size', sizeText(item.size)));
      const action = el('div', 'inspector-action');
      if (canReveal(item)) {
        const reveal = button(item.type === 'file' ? 'Recover file' : 'Reveal secret', () => { void revealItem(item, () => { void this.refresh(); }); }, 'primary', item.type === 'file' ? 'file' : 'eye'); reveal.dataset.operation = 'true'; reveal.disabled = operationCount > 0;
        action.append(el('p', 'availability-note', item.mode === 'simple' ? 'Legacy soft lock: availability uses its local timer.' : 'Release material verified. Plaintext is verified again on recovery.'), reveal);
      } else if (['CORRUPTED', 'UNSUPPORTED', 'INTEGRITY_ERROR'].includes(item.state)) {
        action.append(el('p', 'inspector-warning', item.state === 'UNSUPPORTED' ? 'This historical format cannot be recovered by this version. Keep the original data and follow the documented recovery guidance.' : 'The encrypted payload is missing or could not be verified. Preserve your vault and use a known-good backup.'));
        if (item.state !== 'UNSUPPORTED') {
          const retry = button(item.type === 'file' ? 'Retry recovery' : 'Retry reveal', () => { void revealItem(item, () => { void this.refresh(); }); }, 'secondary', 'refresh'); retry.dataset.operation = 'true'; retry.disabled = operationCount > 0; action.append(retry);
          action.append(el('p', 'field-hint', 'Retry after resolving the problem. Python repeats every verification check.'));
        }
      } else {
        const due = item.unlock_at <= Date.now() / 1000;
        action.append(el('p', 'availability-note', due ? DUE_NOTE : LOCKED_NOTE));
        const check = button(due ? 'Check again' : 'Check availability', () => { void this.check(item); }, 'secondary', 'refresh'); check.dataset.operation = 'true'; check.disabled = operationCount > 0; action.append(check);
      }
      const details = technical(); const diagnostics = el('dl'); diagnostics.append(detailPair('Network', item.mode === 'simple' ? 'Legacy local timer' : 'drand Quicknet'), detailPair('Target round', item.target_round ? String(item.target_round) : 'Not applicable', true), detailPair('Verification', item.verification.replaceAll('_', ' ')), detailPair('Public signature cached', item.cached_release ? 'Yes · checked again on use' : 'No'), detailPair('Schema', item.schema, true), detailPair('Bundle', item.bundle_version ?? 'Legacy soft record', true));
      if (item.anchor_round) diagnostics.append(detailPair('Sealing anchor round', String(item.anchor_round), true));
      diagnostics.append(detailPair('Record revision', item.id.slice(0, 16), true)); details.content.append(diagnostics);
      if (item.legacy_type !== 'text' && item.legacy_type !== 'large_file') details.content.append(el('p', 'muted', 'This older embedded entry is revealed as its stored text representation. It is not silently converted into a streaming file.'));
      const secondary = el('footer', 'inspector-secondary'); const remove = button('Delete item…', () => { void confirmDelete(item, () => { void this.refresh(); }); }, 'danger-quiet', 'trash'); remove.dataset.operation = 'true'; remove.disabled = operationCount > 0; secondary.append(remove);
      const scroll = el('div', 'inspector-content'); scroll.append(identity, release, metadata, action, details.element, secondary); this.inspector.append(top, scroll);
    }
    private closeInspector(): void { this.inspectorOpen = false; this.renderInspector(); if (this.selected) this.row(this.selected)?.focus(); }
    private async check(item: Item): Promise<void> {
      try {
        const updated = await call<Item>('check_release', { item_id: item.id }); this.items = this.items.map(value => value.id === updated.id ? updated : value);
        await this.refresh(); toast(canReveal(updated) ? 'Verified release material is available.' : ['CORRUPTED', 'INTEGRITY_ERROR'].includes(updated.state) ? 'Release checked. The earlier recovery failure still needs attention.' : 'Release material is not available yet. Your encrypted data remains in place.');
      } catch (error) {
        const value = failure(error);
        await this.refresh();
        // The selection may have moved on while the check ran; never blame another item.
        if (this.selected === item.id && this.inspectorOpen) this.inspector.querySelector('.inspector-action')?.append(problemPanel(value));
        else toast(`${item.name}: ${value.title}.`);
      }
    }
    private updateTimeLabels(): void {
      if (document.hidden) return;
      this.emptyDial?.set(Date.now() / 1000);
      const rows = new Map(Array.from(this.tableRegion.querySelectorAll<HTMLElement>('tr[data-item-id]')).map(row => [row.dataset.itemId, row]));
      for (const item of this.view()) {
        const row = rows.get(item.id); if (!row) continue;
        const state = displayedState(item); const stateNode = row.querySelector('.state-cell');
        row.setAttribute('aria-label', `${item.name}, ${item.type}, ${STATE_LABELS[state]}, ${dateTime(item.unlock_at, true)}`);
        if (stateNode && !stateNode.querySelector(`.state-${state.toLowerCase()}`)) stateNode.replaceChildren(badge(state));
        const remaining = row.querySelector('.remaining'); if (remaining) remaining.textContent = remainingTime(item.unlock_at);
      }
      // Do not rebuild the inspector while a user has focus in it or an expanded disclosure.
      const item = this.current(); if (item) {
        const state = displayedState(item); const currentBadge = this.inspector.querySelector('.inspector-identity .status-badge');
        if (currentBadge && !currentBadge.classList.contains(`state-${state.toLowerCase()}`)) currentBadge.replaceWith(badge(state));
        const note = this.inspector.querySelector('.availability-note');
        // A Ready item has its own note and its Reveal button; leave both alone.
        if (note && !canReveal(item)) {
          const due = item.unlock_at <= Date.now() / 1000;
          note.textContent = due ? DUE_NOTE : LOCKED_NOTE;
          const label = this.inspector.querySelector('.inspector-action button span');
          if (label) label.textContent = due ? 'Check again' : 'Check availability';
        }
        const remaining = this.inspector.querySelector('.release-remaining'); if (remaining) remaining.textContent = remainingTime(item.unlock_at);
      }
    }
    private renderNetwork(): void {
      const state = this.settingsData?.network.state ?? 'not_checked';
      this.networkButton.querySelector('span:not(.status-dot)')!.textContent = state === 'reachable' ? 'Quicknet reachable' : state === 'unavailable' ? 'Network unavailable' : 'Quicknet · not checked';
      this.networkDot.className = `status-dot dot-${state === 'reachable' || state === 'unavailable' ? state : 'unknown'}`;
    }
    private settings(): void {
      if (!this.settingsData) { void this.start(); return; }
      openSettings(this.settingsData, (preferences, network) => {
        this.preferences = { ...preferences }; this.settingsData!.preferences = preferences;
        if ((network.checked_at ?? -Infinity) >= (this.settingsData!.network.checked_at ?? -Infinity)) this.settingsData!.network = network;
        this.renderNetwork(); this.renderList();
      });
    }
    private context(item: Item, x: number, y: number): void {
      const options: { label: string; action: () => void; danger?: boolean }[] = [{ label: 'Open details', action: () => this.select(item.id, true) }];
      if (canReveal(item) || ['CORRUPTED', 'INTEGRITY_ERROR'].includes(item.state)) options.push({ label: canReveal(item) ? (item.type === 'file' ? 'Recover file' : 'Reveal secret') : (item.type === 'file' ? 'Retry recovery' : 'Retry reveal'), action: () => { void revealItem(item, () => { void this.refresh(); }); } });
      else if (item.state !== 'UNSUPPORTED') options.push({ label: item.unlock_at <= Date.now() / 1000 ? 'Check again' : 'Check availability', action: () => { void this.check(item); } });
      options.push({ label: 'Delete item…', action: () => { void confirmDelete(item, () => { void this.refresh(); }); }, danger: true });
      this.openMenu(options, x, y, this.row(item.id));
    }
    private openMenu(options: { label: string; action: () => void; danger?: boolean }[], x: number, y: number, returnFocus: HTMLElement | null): void {
      this.menuCleanup?.(); const menu = el('div', 'dropdown-menu'); this.menu = menu; menu.setAttribute('role', 'menu'); menu.setAttribute('aria-label', 'Vault actions');
      const close = () => { menu.remove(); document.removeEventListener('pointerdown', outside); this.menu = null; this.menuCleanup = null; returnFocus?.focus(); };
      const outside = (event: Event) => { if (!menu.contains(event.target as Node)) close(); };
      for (const option of options) {
        const action = button(option.label, () => { close(); option.action(); }, option.danger ? 'menu-item danger-quiet' : 'menu-item');
        action.setAttribute('role', 'menuitem'); menu.append(action);
      }
      document.body.append(menu); menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - menu.offsetWidth - 8))}px`; menu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - menu.offsetHeight - 8))}px`;
      menu.addEventListener('keydown', event => {
        const buttons = Array.from(menu.querySelectorAll<HTMLButtonElement>('button')); const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
        if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) { event.preventDefault(); buttons[event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : (index + (event.key === 'ArrowDown' ? 1 : buttons.length - 1)) % buttons.length].focus(); }
        if (event.key === 'Escape' || event.key === 'Tab') { event.preventDefault(); event.stopPropagation(); close(); }
      });
      document.addEventListener('pointerdown', outside); this.menuCleanup = close; menu.querySelector<HTMLButtonElement>('button')?.focus();
    }
    private palette(): void {
      const modal = new Modal('Command palette'); const search = input('Find an action'); search.setAttribute('aria-label', 'Find a command'); const list = el('div', 'command-list'); list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', 'Commands'); let index = 0;
      const commands: { label: string; shortcut: string[]; action: () => void }[] = [
        { label: 'Create new lock', shortcut: ['Mod', 'N'], action: () => this.create() },
        { label: 'Lock a secret', shortcut: [], action: () => this.create('secret') },
        { label: 'Lock a file', shortcut: [], action: () => this.create('file') },
        { label: 'Search vault', shortcut: ['/'], action: () => this.search.focus() },
        { label: 'Show ready items', shortcut: [], action: () => { this.preferences.filter = 'ready'; this.renderList(); this.savePreferences(); } },
        { label: 'Show all items', shortcut: [], action: () => { this.preferences.filter = 'all'; this.renderList(); this.savePreferences(); } },
        { label: 'Refresh vault', shortcut: [], action: () => { void this.refresh(); } },
        { label: 'Open settings', shortcut: ['Mod', ','], action: () => this.settings() },
        { label: 'Toggle compact mode', shortcut: [], action: () => { this.preferences.density = this.preferences.density === 'compact' ? 'comfortable' : 'compact'; this.savePreferences(); } },
      ];
      let filtered = commands;
      const draw = () => {
        filtered = commands.filter(command => command.label.toLowerCase().includes(search.value.toLowerCase())); index = Math.min(index, Math.max(0, filtered.length - 1)); list.replaceChildren();
        filtered.forEach((command, position) => { const option = button(command.label, () => { modal.close(); command.action(); }, 'command-option'); option.id = `command-${position}`; option.setAttribute('role', 'option'); option.setAttribute('aria-selected', String(position === index)); option.tabIndex = -1; if (command.shortcut.length) option.append(keys(...command.shortcut)); list.append(option); });
        if (!filtered.length) list.append(el('p', 'muted', 'No matching commands')); search.setAttribute('aria-activedescendant', filtered.length ? `command-${index}` : '');
      };
      search.setAttribute('role', 'combobox'); search.setAttribute('aria-expanded', 'true'); search.setAttribute('aria-autocomplete', 'list'); list.id = 'command-options'; search.setAttribute('aria-controls', list.id);
      search.addEventListener('input', () => { index = 0; draw(); }); search.addEventListener('keydown', event => { if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); index = (index + (event.key === 'ArrowDown' ? 1 : filtered.length - 1)) % Math.max(1, filtered.length); draw(); } else if (event.key === 'Enter' && filtered[index]) { event.preventDefault(); modal.close(); filtered[index].action(); } });
      const hints = el('div', 'palette-hints');
      for (const [combo, label] of [[['↑', '↓'], 'Navigate'], [['Enter'], 'Run'], [['Esc'], 'Close']] as const) { const hint = el('span'); hint.append(keys(...combo), el('span', '', label)); hints.append(hint); }
      modal.body.append(search, list); modal.footer.append(hints); draw(); window.setTimeout(() => search.focus(), 0);
    }
    private keyboard(event: KeyboardEvent): void {
      if (currentModal || this.menu) return;
      const editing = ['INPUT', 'TEXTAREA', 'SELECT'].includes((event.target as HTMLElement).tagName);
      const modifier = event.ctrlKey || event.metaKey;
      if (modifier && event.key.toLowerCase() === 'n') { event.preventDefault(); if (!operationCount) this.create(); }
      else if (modifier && event.key.toLowerCase() === 'k') { event.preventDefault(); this.palette(); }
      else if (modifier && event.key === ',') { event.preventDefault(); this.settings(); }
      else if (event.key === '/' && !editing) { event.preventDefault(); this.search.focus(); }
      else if (event.key === 'Escape') { if (this.search === event.target && this.query) { this.search.value = ''; this.query = ''; this.renderList(); } else this.closeInspector(); }
    }
  }
  const application = new VaultApplication();
  if ((window as HostWindow).pywebview?.api) void application.start();
  else {
    let started = false;
    window.addEventListener('pywebviewready', () => { if (!started) { started = true; void application.start(); } });
    window.setTimeout(() => { if (!started) { started = true; void application.start(); } }, 8000);
  }
}
