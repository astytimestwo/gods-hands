namespace GH {
  export function el<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', text?: string): HTMLElementTagNameMap[K] {
    const node = document.createElement(tag); node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  const iconPaths: Record<string, string[]> = {
    vault: ['M5 3h14v18H5z', 'M8 7h8M8 17h8', 'M12 10v4M10 12h4'],
    plus: ['M12 5v14M5 12h14'], search: ['M21 21l-5-5', 'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0'],
    close: ['M6 6l12 12M18 6 6 18'], arrow: ['M5 12h14m-5-5 5 5-5 5'],
    note: ['M6 3h8l4 4v14H6z', 'M14 3v5h4M9 12h6M9 16h4'],
    file: ['M6 3h8l4 4v14H6z', 'M14 3v5h4'], clock: ['M12 8v5l3 2', 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0'],
    settings: ['M4 6h16M4 12h16M4 18h16', 'M8 3v6M16 9v6M10 15v6'],
    chevron: ['M9 5l7 7-7 7'], down: ['M7 10l5 5 5-5'], check: ['M5 12l4 4L19 6'],
    eye: ['M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12', 'M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0'],
    copy: ['M8 8h12v12H8z', 'M4 16V4h12'], trash: ['M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7M14 10v7'],
    more: ['M5 12h.01M12 12h.01M19 12h.01'], network: ['M3 8a15 15 0 0 1 18 0M6 12a10 10 0 0 1 12 0M9 16a5 5 0 0 1 6 0M12 20h.01'],
    refresh: ['M20 7V3l-3 3a8 8 0 1 0 3 10M20 7h-5'], lock: ['M6 10h12v11H6z', 'M8 10V6a4 4 0 0 1 8 0v4'],
    upload: ['M12 16V3M7 8l5-5 5 5M4 16v5h16v-5'], command: ['M9 7V5a2 2 0 1 0-2 2h10a2 2 0 1 0-2-2v14a2 2 0 1 0 2-2H7a2 2 0 1 0 2 2V7'],
  };
  export function icon(name: string, size = 18): SVGSVGElement {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    for (const [key, value] of Object.entries({ viewBox: '0 0 24 24', width: String(size), height: String(size), fill: 'none', stroke: 'currentColor', 'stroke-width': '1.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(key, value);
    for (const value of iconPaths[name] ?? iconPaths.note) { const path = document.createElementNS(svg.namespaceURI, 'path'); path.setAttribute('d', value); svg.append(path); }
    return svg;
  }
  export function button(label: string, onClick: () => void, variant = 'secondary', symbol?: string): HTMLButtonElement {
    const node = el('button', `button ${variant}`); node.type = 'button';
    if (symbol) node.append(icon(symbol, 16)); node.append(el('span', '', label));
    node.addEventListener('click', onClick); return node;
  }
  export function iconButton(label: string, symbol: string, onClick: () => void): HTMLButtonElement {
    const node = button('', onClick, 'icon-button', symbol); node.setAttribute('aria-label', label); node.title = label; return node;
  }
  export function field(label: string, input: HTMLElement, hint?: string): HTMLElement {
    const wrap = el('div', 'field'); input.id ||= `field-${++controlId}`;
    const caption = el('label', 'field-label', label); caption.htmlFor = input.id; wrap.append(caption, input);
    if (hint) { const note = el('p', 'field-hint', hint); note.id = `${input.id}-hint`; input.setAttribute('aria-describedby', note.id); wrap.append(note); }
    return wrap;
  }
  let controlId = 0;
  export function input(placeholder = '', type = 'text'): HTMLInputElement {
    const node = el('input', 'input'); node.type = type; node.placeholder = placeholder; node.autocomplete = 'off'; node.spellcheck = false; return node;
  }
  export function select(options: [string, string][], selected: string): HTMLSelectElement {
    const node = el('select', 'input select');
    for (const [value, label] of options) { const option = el('option', '', label); option.value = value; node.append(option); }
    node.value = selected; return node;
  }
  export function badge(state: ItemState): HTMLElement {
    const node = el('span', `status-badge state-${state.toLowerCase()}`);
    node.append(el('span', 'state-dot'), el('span', 'state-label', STATE_LABELS[state]));
    return node;
  }
  export function detailPair(label: string, value: string, mono = false): HTMLElement {
    const row = el('div', 'detail-pair'); row.append(el('dt', '', label), el('dd', mono ? 'mono' : '', value)); return row;
  }
  export function technical(label = 'Technical details'): { element: HTMLDetailsElement; content: HTMLElement } {
    const element = el('details', 'technical'); const summary = el('summary', '', label); summary.prepend(icon('chevron', 14));
    const content = el('div', 'technical-content'); element.append(summary, content); return { element, content };
  }
  export let currentModal: Modal | null = null;
  export class Modal {
    readonly root = el('div', 'modal-backdrop'); readonly panel = el('section', 'modal');
    readonly body = el('div', 'modal-body'); readonly footer = el('footer', 'modal-footer');
    private previous = document.activeElement as HTMLElement | null;
    private previousItemId = document.querySelector<HTMLElement>('tr.selected')?.dataset.itemId;
    private cleanup: (() => void)[] = []; private allowClose = true;
    constructor(title: string, description?: string, wide = false) {
      currentModal?.close(); currentModal = this;
      const app = document.querySelector<HTMLElement>('#app'); if (app) app.inert = true;
      this.panel.classList.toggle('wide', wide); this.panel.setAttribute('role', 'dialog'); this.panel.setAttribute('aria-modal', 'true');
      const titleNode = el('h2', '', title); titleNode.id = `dialog-${++controlId}`; this.panel.setAttribute('aria-labelledby', titleNode.id);
      const header = el('header', 'modal-header'); const headings = el('div'); headings.append(titleNode);
      if (description) headings.append(el('p', 'modal-eyebrow', description));
      header.append(headings, iconButton('Close dialog', 'close', () => this.close()));
      this.panel.append(header, this.body, this.footer); this.root.append(this.panel); document.body.append(this.root);
      // Listen on the document: a control disabled while busy drops focus to <body>,
      // and the dialog must still close on Escape and keep Tab inside it.
      document.addEventListener('keydown', this.onKeydown); this.onClose(() => document.removeEventListener('keydown', this.onKeydown));
      this.root.addEventListener('pointerdown', event => { if (event.target === this.root) this.close(); });
      window.setTimeout(() => this.focusable()[1]?.focus(), 0);
    }
    private readonly onKeydown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); this.close(); }
      if (event.key === 'Tab') {
        const nodes = this.focusable(); const first = nodes[0]; const last = nodes[nodes.length - 1];
        if (!first) { event.preventDefault(); return; }
        const inside = this.panel.contains(document.activeElement);
        if (event.shiftKey && (!inside || document.activeElement === first)) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && (!inside || document.activeElement === last)) { event.preventDefault(); first.focus(); }
      }
    };
    private focusable(): HTMLElement[] { return Array.from(this.panel.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), summary, [tabindex="0"]')).filter(node => node.offsetParent !== null); }
    onClose(callback: () => void): void { this.cleanup.push(callback); }
    busy(value: boolean): void { this.allowClose = !value; this.panel.setAttribute('aria-busy', String(value)); }
    close(): void {
      if (!this.allowClose) return;
      this.cleanup.forEach(callback => callback()); this.cleanup = []; this.root.remove();
      if (currentModal === this) { currentModal = null; const app = document.querySelector<HTMLElement>('#app'); if (app) app.inert = false; }
      if (this.previous?.isConnected) this.previous.focus();
      else {
        const row = Array.from(document.querySelectorAll<HTMLElement>('tr[data-item-id]')).find(value => value.dataset.itemId === this.previousItemId);
        (row ?? document.querySelector<HTMLElement>('#app button:not(:disabled)'))?.focus();
      }
    }
  }
  export function problemPanel(value: Problem, retry?: () => void): HTMLElement {
    const panel = el('section', 'problem-panel'); panel.setAttribute('role', 'alert');
    panel.append(el('h3', '', value.title), el('p', '', value.message), el('p', 'muted', value.safety), el('p', 'muted', value.action));
    const details = technical('Show diagnostics'); details.content.append(el('p', 'mono', value.diagnostic)); panel.append(details.element);
    if (retry) panel.append(button('Try again', retry, 'secondary', 'refresh')); return panel;
  }
  let toastTimer = 0;
  export function toast(message: string): void {
    let region = document.querySelector<HTMLElement>('#toast');
    if (!region) { region = el('div', 'toast'); region.id = 'toast'; region.setAttribute('role', 'status'); document.body.append(region); }
    region.textContent = message; region.hidden = false; window.clearTimeout(toastTimer); toastTimer = window.setTimeout(() => { if (region) region.hidden = true; }, 6500);
  }
  export function applyPreferences(preferences: Preferences): void {
    document.documentElement.dataset.theme = preferences.theme;
    document.documentElement.dataset.density = preferences.density;
  }
}
