/* Generated from ui/src; run npm run build in ui. */
(function(GH) {
    GH.STATE_LABELS = {
        LOCKED: 'Locked',
        AVAILABLE_SOON: 'Available soon',
        TIME_REACHED: 'Time reached',
        WAITING_FOR_RELEASE: 'Waiting for release',
        READY: 'Ready',
        REVEALING: 'Revealing',
        REVEALED: 'Revealed',
        NETWORK_ERROR: 'Network unavailable',
        INTEGRITY_ERROR: 'Cannot verify',
        CORRUPTED: 'Damaged or missing',
        UNSUPPORTED: 'Unsupported'
    };
    GH.defaults = {
        theme: 'dark',
        density: 'comfortable',
        sort: 'time',
        descending: false,
        filter: 'all',
        hide_after: 30
    };
    function displayedState(item, now = Date.now() / 1000) {
        if ([
            'LOCKED',
            'AVAILABLE_SOON'
        ].includes(item.state)) {
            const remaining = item.unlock_at - now;
            return remaining <= 0 ? 'TIME_REACHED' : remaining <= 300 ? 'AVAILABLE_SOON' : 'LOCKED';
        }
        return item.state;
    }
    GH.displayedState = displayedState;
    function canReveal(item) {
        return [
            'READY',
            'REVEALED'
        ].includes(item.state);
    }
    GH.canReveal = canReveal;
    function durationMilliseconds(value) {
        const match = value.match(/^\s*(\d+(?:\.\d+)?)\s*([mhdw])\s*$/i);
        if (!match) return null;
        const units = {
            m: 60000,
            h: 3600000,
            d: 86400000,
            w: 604800000
        };
        const amount = Number(match[1]) * (units[match[2].toLowerCase()] ?? 0);
        return amount >= 1000 && Number.isFinite(new Date(Date.now() + amount).getTime()) ? amount : null;
    }
    GH.durationMilliseconds = durationMilliseconds;
    function dateTime(timestamp, exact = false, now = Date.now() / 1000) {
        const year = exact || new Date(timestamp * 1000).getFullYear() !== new Date(now * 1000).getFullYear();
        return new Intl.DateTimeFormat(undefined, {
            month: 'short',
            day: 'numeric',
            year: year ? 'numeric' : undefined,
            hour: 'numeric',
            minute: '2-digit',
            timeZoneName: exact ? 'short' : undefined
        }).format(new Date(timestamp * 1000));
    }
    GH.dateTime = dateTime;
    function dateOnly(timestamp) {
        return new Intl.DateTimeFormat(undefined, {
            month: 'short',
            day: 'numeric',
            year: 'numeric'
        }).format(new Date(timestamp * 1000));
    }
    GH.dateOnly = dateOnly;
    function timeOnly(timestamp) {
        return new Intl.DateTimeFormat(undefined, {
            hour: 'numeric',
            minute: '2-digit',
            timeZoneName: 'short'
        }).format(new Date(timestamp * 1000));
    }
    GH.timeOnly = timeOnly;
    function remainingTime(timestamp, now = Date.now() / 1000) {
        const seconds = Math.max(0, timestamp - now);
        if (seconds <= 0) return 'Release time reached';
        if (seconds < 60) return 'Less than a minute';
        if (seconds < 3600) return `${Math.ceil(seconds / 60)} min remaining`;
        if (seconds < 86400) {
            const minutes = Math.ceil(seconds / 60);
            return `${Math.floor(minutes / 60)}h ${minutes % 60}m remaining`;
        }
        const days = Math.ceil(seconds / 86400);
        return `${days} ${days === 1 ? 'day' : 'days'} remaining`;
    }
    GH.remainingTime = remainingTime;
    GH.MAX_NAME = 128;
    function fitName(filename) {
        const characters = Array.from(filename);
        if (characters.length <= GH.MAX_NAME) return filename;
        const extension = Array.from(filename.match(/\.[^.\s]{1,15}$/)?.[0] ?? '');
        return [
            ...characters.slice(0, GH.MAX_NAME - 1 - extension.length),
            '…',
            ...extension
        ].join('');
    }
    GH.fitName = fitName;
    function visibleText(text) {
        return text.replace(/[\u200B\u2060\u2066-\u2069\u202A-\u202E\uFEFF]/g, '\uFFFD');
    }
    GH.visibleText = visibleText;
    function sizeText(bytes) {
        if (bytes === null) return 'Size not recorded';
        if (bytes < 1024) return `${bytes} B`;
        const power = Math.min(4, Math.floor(Math.log(bytes) / Math.log(1024)));
        return `${(bytes / 1024 ** power).toFixed(power === 1 ? 0 : 1)} ${[
            'B',
            'KB',
            'MB',
            'GB',
            'TB'
        ][power]}`;
    }
    GH.sizeText = sizeText;
    function visibleItems(items, query, preferences) {
        const search = query.trim().toLocaleLowerCase();
        return items.filter((item)=>{
            const state = displayedState(item);
            if (search && !item.name.toLocaleLowerCase().includes(search)) return false;
            if (preferences.filter === 'secrets') return item.type === 'secret';
            if (preferences.filter === 'files') return item.type === 'file';
            if (preferences.filter === 'ready') return canReveal(item);
            if (preferences.filter === 'locked') return [
                'LOCKED',
                'AVAILABLE_SOON',
                'TIME_REACHED',
                'WAITING_FOR_RELEASE'
            ].includes(state);
            return true;
        }).sort((a, b)=>{
            const values = preferences.sort === 'time' ? a.unlock_at - b.unlock_at : preferences.sort === 'name' ? a.name.localeCompare(b.name) : preferences.sort === 'type' ? a.type.localeCompare(b.type) : GH.STATE_LABELS[displayedState(a)].localeCompare(GH.STATE_LABELS[displayedState(b)]);
            return (values || a.name.localeCompare(b.name)) * (preferences.descending ? -1 : 1);
        });
    }
    GH.visibleItems = visibleItems;
    class ServiceFailure extends Error {
        problem;
        constructor(problem){
            super(problem.code), this.problem = problem;
        }
    }
    GH.ServiceFailure = ServiceFailure;
    function localProblem(code, title, message) {
        return {
            code,
            title,
            message,
            safety: 'No additional action was taken.',
            action: 'Try again.',
            diagnostic: code
        };
    }
    GH.localProblem = localProblem;
    let queue = Promise.resolve();
    GH.operationCount = 0;
    function nativeAPI() {
        const api = window.pywebview?.api;
        if (!api) throw new ServiceFailure(localProblem('BRIDGE_UNAVAILABLE', 'Open the desktop application', 'This interface needs its local Python service. It cannot operate a vault in a browser.'));
        return api;
    }
    function call(operation, payload = {}) {
        const counted = operation !== 'set_preferences';
        const execute = async ()=>{
            if (counted) {
                GH.operationCount++;
                window.dispatchEvent(new CustomEvent('gh-busy', {
                    detail: GH.operationCount
                }));
            }
            try {
                const api = nativeAPI();
                const start = await api.submit(operation, payload);
                if ('secret' in payload) payload.secret = '';
                if (!start.ok || !start.job_id) throw new ServiceFailure(start.error ?? localProblem('BRIDGE_ERROR', 'Could not start', 'The local service rejected the request.'));
                for(;;){
                    await new Promise((resolve)=>setTimeout(resolve, 180));
                    const result = await api.poll(start.job_id);
                    if (!result.ok) throw new ServiceFailure(result.error ?? localProblem('BRIDGE_ERROR', 'Could not finish', 'Refresh before retrying.'));
                    if (!result.pending) return result.data;
                }
            } catch (error) {
                if (error instanceof ServiceFailure) throw error;
                throw new ServiceFailure(localProblem('BRIDGE_ERROR', 'The desktop connection was interrupted', 'The write state is uncertain. Reopen the application and refresh before retrying.'));
            } finally{
                if ('secret' in payload) payload.secret = '';
                if (counted) {
                    GH.operationCount--;
                    window.dispatchEvent(new CustomEvent('gh-busy', {
                        detail: GH.operationCount
                    }));
                }
            }
        };
        const result = queue.then(execute, execute);
        queue = result.then(()=>undefined, ()=>undefined);
        return result;
    }
    GH.call = call;
    function forgetSecret(token) {
        const api = window.pywebview?.api;
        if (api) void api.forget_secret(token).catch(()=>undefined);
    }
    GH.forgetSecret = forgetSecret;
    function failure(error) {
        return error instanceof ServiceFailure ? error.problem : localProblem('UI_ERROR', 'Something needs attention', 'Refresh before retrying. Sensitive diagnostics were withheld.');
    }
    GH.failure = failure;
    function el(tag, className = '', text) {
        const node = document.createElement(tag);
        node.className = className;
        if (text !== undefined) node.textContent = visibleText(text);
        return node;
    }
    GH.el = el;
    const iconPaths = {
        vault: [
            'M5 3h14v18H5z',
            'M8 7h8M8 17h8',
            'M12 10v4M10 12h4'
        ],
        plus: [
            'M12 5v14M5 12h14'
        ],
        search: [
            'M21 21l-5-5',
            'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0'
        ],
        close: [
            'M6 6l12 12M18 6 6 18'
        ],
        arrow: [
            'M5 12h14m-5-5 5 5-5 5'
        ],
        note: [
            'M6 3h8l4 4v14H6z',
            'M14 3v5h4M9 12h6M9 16h4'
        ],
        file: [
            'M6 3h8l4 4v14H6z',
            'M14 3v5h4'
        ],
        clock: [
            'M12 8v5l3 2',
            'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0'
        ],
        settings: [
            'M4 6h16M4 12h16M4 18h16',
            'M8 3v6M16 9v6M10 15v6'
        ],
        chevron: [
            'M9 5l7 7-7 7'
        ],
        down: [
            'M7 10l5 5 5-5'
        ],
        check: [
            'M5 12l4 4L19 6'
        ],
        eye: [
            'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12',
            'M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0'
        ],
        copy: [
            'M8 8h12v12H8z',
            'M4 16V4h12'
        ],
        trash: [
            'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7M14 10v7'
        ],
        more: [
            'M5 12h.01M12 12h.01M19 12h.01'
        ],
        network: [
            'M3 8a15 15 0 0 1 18 0M6 12a10 10 0 0 1 12 0M9 16a5 5 0 0 1 6 0M12 20h.01'
        ],
        refresh: [
            'M20 7V3l-3 3a8 8 0 1 0 3 10M20 7h-5'
        ],
        lock: [
            'M6 10h12v11H6z',
            'M8 10V6a4 4 0 0 1 8 0v4'
        ],
        upload: [
            'M12 16V3M7 8l5-5 5 5M4 16v5h16v-5'
        ],
        command: [
            'M9 7V5a2 2 0 1 0-2 2h10a2 2 0 1 0-2-2v14a2 2 0 1 0 2-2H7a2 2 0 1 0 2 2V7'
        ]
    };
    function svg(tag, attributes = {}) {
        const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
        for (const [key, value] of Object.entries(attributes))node.setAttribute(key, String(value));
        return node;
    }
    function icon(name, size = 16) {
        const node = svg('svg', {
            viewBox: '0 0 24 24',
            width: size,
            height: size,
            fill: 'none',
            stroke: 'currentColor',
            'stroke-width': 1.5,
            'stroke-linecap': 'round',
            'stroke-linejoin': 'round',
            'aria-hidden': 'true'
        });
        for (const value of iconPaths[name] ?? iconPaths.note)node.append(svg('path', {
            d: value
        }));
        return node;
    }
    GH.icon = icon;
    function brandMark() {
        const node = svg('svg', {
            viewBox: '0 0 24 24',
            width: 20,
            height: 20,
            class: 'brand-mark',
            fill: 'none',
            stroke: 'currentColor',
            'stroke-width': 1.5,
            'stroke-linecap': 'round',
            'aria-hidden': 'true'
        });
        node.append(svg('circle', {
            cx: 12,
            cy: 12,
            r: 9.25
        }), svg('path', {
            d: 'M12 12 8.4 9.5M12 12l5.4-3.1'
        }));
        return node;
    }
    GH.brandMark = brandMark;
    function dial(size, label = '', ticks = true) {
        const node = svg('svg', {
            viewBox: '0 0 100 100',
            width: size,
            height: size,
            class: 'dial'
        });
        if (label) {
            node.setAttribute('role', 'img');
            node.setAttribute('aria-label', label);
        } else node.setAttribute('aria-hidden', 'true');
        node.append(svg('circle', {
            cx: 50,
            cy: 50,
            r: 48,
            class: 'dial-face'
        }));
        for(let index = 0; index < 60; index++){
            const hour = index % 5 === 0;
            if (!hour && !ticks) continue;
            const angle = index * Math.PI / 30;
            const inner = index % 15 === 0 ? 33 : hour ? 36.5 : 41.5;
            node.append(svg('line', {
                x1: 50 + Math.sin(angle) * inner,
                y1: 50 - Math.cos(angle) * inner,
                x2: 50 + Math.sin(angle) * 44,
                y2: 50 - Math.cos(angle) * 44,
                class: hour ? 'dial-index' : 'dial-tick'
            }));
        }
        const hand = (length, width)=>{
            const group = svg('g', {
                class: 'dial-hand'
            });
            const base = 50 - length * .22;
            group.append(svg('path', {
                d: `M50 56L${50 - width} ${base}L50 ${50 - length}Z`,
                class: 'facet-light'
            }), svg('path', {
                d: `M50 56L${50 + width} ${base}L50 ${50 - length}Z`,
                class: 'facet-dark'
            }));
            node.append(group);
            return group;
        };
        const hourHand = hand(26, 3.6);
        const minuteHand = hand(38, 2.8);
        node.append(svg('circle', {
            cx: 50,
            cy: 50,
            r: 3.4,
            class: 'dial-cap'
        }), svg('circle', {
            cx: 50,
            cy: 50,
            r: 1.2,
            class: 'dial-pin'
        }));
        return {
            element: node,
            set (timestamp) {
                const date = new Date(timestamp * 1000);
                const minutes = date.getMinutes() + date.getSeconds() / 60;
                hourHand.setAttribute('transform', `rotate(${(date.getHours() % 12 + minutes / 60) * 30} 50 50)`);
                minuteHand.setAttribute('transform', `rotate(${minutes * 6} 50 50)`);
            }
        };
    }
    GH.dial = dial;
    const mac = /Mac|iPhone|iPad/.test(navigator.platform);
    function keys(...parts) {
        const node = el('span', 'keys');
        for (const part of parts)node.append(el('kbd', '', part === 'Mod' ? mac ? '⌘' : 'Ctrl' : part));
        return node;
    }
    GH.keys = keys;
    function button(label, onClick, variant = 'secondary', symbol) {
        const node = el('button', `button ${variant}`);
        node.type = 'button';
        if (symbol) node.append(icon(symbol, 16));
        node.append(el('span', '', label));
        node.addEventListener('click', onClick);
        return node;
    }
    GH.button = button;
    function iconButton(label, symbol, onClick) {
        const node = button('', onClick, 'icon-button', symbol);
        node.setAttribute('aria-label', label);
        node.title = label;
        return node;
    }
    GH.iconButton = iconButton;
    function field(label, input, hint) {
        const wrap = el('div', 'field');
        input.id ||= `field-${++controlId}`;
        const caption = el('label', 'field-label', label);
        caption.htmlFor = input.id;
        wrap.append(caption, input);
        if (hint) {
            const note = el('p', 'field-hint', hint);
            note.id = `${input.id}-hint`;
            input.setAttribute('aria-describedby', note.id);
            wrap.append(note);
        }
        return wrap;
    }
    GH.field = field;
    let controlId = 0;
    function input(placeholder = '', type = 'text') {
        const node = el('input', 'input');
        node.type = type;
        node.placeholder = placeholder;
        node.autocomplete = 'off';
        node.spellcheck = false;
        return node;
    }
    GH.input = input;
    function select(options, selected) {
        const node = el('select', 'input select');
        for (const [value, label] of options){
            const option = el('option', '', label);
            option.value = value;
            node.append(option);
        }
        node.value = selected;
        return node;
    }
    GH.select = select;
    function badge(state) {
        const node = el('span', `status-badge state-${state.toLowerCase()}`);
        node.append(el('span', 'state-dot'), el('span', 'state-label', GH.STATE_LABELS[state]));
        return node;
    }
    GH.badge = badge;
    function detailPair(label, value, mono = false) {
        const row = el('div', 'detail-pair');
        row.append(el('dt', '', label), el('dd', mono ? 'mono' : '', value));
        return row;
    }
    GH.detailPair = detailPair;
    function technical(label = 'Technical details') {
        const element = el('details', 'technical');
        const summary = el('summary', '', label);
        summary.prepend(icon('chevron'));
        const content = el('div', 'technical-content');
        element.append(summary, content);
        return {
            element,
            content
        };
    }
    GH.technical = technical;
    GH.currentModal = null;
    class Modal {
        root = el('div', 'modal-backdrop');
        panel = el('section', 'modal');
        body = el('div', 'modal-body');
        footer = el('footer', 'modal-footer');
        previous = document.activeElement;
        previousItemId = document.querySelector('tr.selected')?.dataset.itemId;
        cleanup = [];
        allowClose = true;
        hasInput = ()=>false;
        warned = false;
        constructor(title, description, wide = false){
            GH.currentModal?.close();
            GH.currentModal = this;
            const app = document.querySelector('#app');
            if (app) app.inert = true;
            this.panel.classList.toggle('wide', wide);
            this.panel.setAttribute('role', 'dialog');
            this.panel.setAttribute('aria-modal', 'true');
            const titleNode = el('h2', '', title);
            titleNode.id = `dialog-${++controlId}`;
            this.panel.setAttribute('aria-labelledby', titleNode.id);
            const header = el('header', 'modal-header');
            const headings = el('div');
            headings.append(titleNode);
            if (description) headings.append(el('p', 'modal-eyebrow', description));
            header.append(headings, iconButton('Close dialog', 'close', ()=>this.close()));
            this.panel.append(header, this.body, this.footer);
            this.root.append(this.panel);
            document.body.append(this.root);
            document.addEventListener('keydown', this.onKeydown);
            this.onClose(()=>document.removeEventListener('keydown', this.onKeydown));
            this.root.addEventListener('pointerdown', (event)=>{
                if (event.target === this.root) this.dismiss();
            });
            window.setTimeout(()=>this.focusable()[1]?.focus(), 0);
        }
        onKeydown = (event)=>{
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                this.dismiss();
            }
            if (event.key === 'Tab') {
                const nodes = this.focusable();
                const first = nodes[0];
                const last = nodes[nodes.length - 1];
                if (!first) {
                    event.preventDefault();
                    return;
                }
                const inside = this.panel.contains(document.activeElement);
                if (event.shiftKey && (!inside || document.activeElement === first)) {
                    event.preventDefault();
                    last.focus();
                } else if (!event.shiftKey && (!inside || document.activeElement === last)) {
                    event.preventDefault();
                    first.focus();
                }
            }
        };
        focusable() {
            return Array.from(this.panel.querySelectorAll('button:not(:disabled), input:not(:disabled), textarea:not(:disabled), select:not(:disabled), summary, [tabindex="0"]')).filter((node)=>node.offsetParent !== null);
        }
        onClose(callback) {
            this.cleanup.push(callback);
        }
        guard(hasInput) {
            this.hasInput = hasInput;
        }
        dismiss() {
            if (this.allowClose && !this.warned && this.hasInput()) {
                this.warned = true;
                toast('Do that again to discard what you entered.');
                return;
            }
            this.close();
        }
        busy(value) {
            this.allowClose = !value;
            this.panel.setAttribute('aria-busy', String(value));
        }
        close() {
            if (!this.allowClose) return;
            this.cleanup.forEach((callback)=>callback());
            this.cleanup = [];
            this.root.remove();
            if (GH.currentModal === this) {
                GH.currentModal = null;
                const app = document.querySelector('#app');
                if (app) app.inert = false;
            }
            if (this.previous?.isConnected) this.previous.focus();
            else {
                const row = Array.from(document.querySelectorAll('tr[data-item-id]')).find((value)=>value.dataset.itemId === this.previousItemId);
                (row ?? document.querySelector('#app button:not(:disabled)'))?.focus();
            }
        }
    }
    GH.Modal = Modal;
    function problemPanel(value, retry) {
        const panel = el('section', 'problem-panel');
        panel.setAttribute('role', 'alert');
        panel.append(el('h3', '', value.title), el('p', '', value.message), el('p', 'muted', value.safety), el('p', 'muted', value.action));
        const details = technical('Show diagnostics');
        details.content.append(el('p', 'mono', value.diagnostic));
        panel.append(details.element);
        if (retry) panel.append(button('Try again', retry, 'secondary', 'refresh'));
        return panel;
    }
    GH.problemPanel = problemPanel;
    let toastTimer = 0;
    function toast(message) {
        let region = document.querySelector('#toast');
        if (!region) {
            region = el('div', 'toast');
            region.id = 'toast';
            region.setAttribute('role', 'status');
            document.body.append(region);
        }
        region.textContent = visibleText(message);
        region.hidden = false;
        window.clearTimeout(toastTimer);
        toastTimer = window.setTimeout(()=>{
            if (region) region.hidden = true;
        }, 6500);
    }
    GH.toast = toast;
    function applyPreferences(preferences) {
        document.documentElement.dataset.theme = preferences.theme;
        document.documentElement.dataset.density = preferences.density;
    }
    GH.applyPreferences = applyPreferences;
    const PRESET_DURATIONS = {
        '10m': '10 minutes',
        '1h': '1 hour',
        '3d': '3 days',
        '1w': '1 week'
    };
    class TimePicker {
        element = el('section', 'time-picker');
        mode = 'duration';
        duration = input('10m, 2h, 3d or 2w');
        exact = input('', 'datetime-local');
        explanation = el('p', 'time-resolved');
        presets = el('div', 'time-presets');
        exactWrap;
        durationWrap;
        choice = '1 hour';
        constructor(){
            this.presets.setAttribute('role', 'group');
            this.presets.setAttribute('aria-label', 'Available after');
            this.duration.value = '1h';
            this.exact.step = '60';
            this.exact.min = this.localValue(new Date(Date.now() + 60000));
            this.durationWrap = field('Duration', this.duration, 'm minutes · h hours · d days · w weeks');
            this.exactWrap = field('Exact date and time', this.exact, `Your timezone: ${Intl.DateTimeFormat().resolvedOptions().timeZone}`);
            this.exactWrap.hidden = true;
            const options = [
                [
                    '10 minutes',
                    ()=>this.chooseDuration('10m')
                ],
                [
                    '1 hour',
                    ()=>this.chooseDuration('1h')
                ],
                [
                    'Tonight',
                    ()=>this.chooseDate(0, 20, 'Tonight')
                ],
                [
                    'Tomorrow',
                    ()=>this.chooseDate(1, 9, 'Tomorrow')
                ],
                [
                    '3 days',
                    ()=>this.chooseDuration('3d')
                ],
                [
                    '1 week',
                    ()=>this.chooseDuration('1w')
                ],
                [
                    'Exact time…',
                    ()=>{
                        this.mode = 'exact';
                        this.choice = 'Exact time…';
                        this.exact.value ||= this.localValue(new Date(Date.now() + 86400000));
                        this.update();
                        this.exact.focus();
                    }
                ]
            ];
            for (const [label, action] of options)this.presets.append(button(label, action, 'preset'));
            this.element.append(el('h3', 'group-label', 'Available after'), this.presets, this.durationWrap, this.exactWrap, this.explanation);
            this.duration.addEventListener('input', ()=>{
                this.choice = PRESET_DURATIONS[this.duration.value] ?? '';
                this.update();
            });
            this.exact.addEventListener('input', ()=>{
                this.choice = 'Exact time…';
                this.update();
            });
            this.update();
        }
        localValue(date) {
            const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
            return shifted.toISOString().slice(0, 16);
        }
        chooseDuration(value) {
            this.mode = 'duration';
            this.choice = PRESET_DURATIONS[value];
            this.duration.value = value;
            this.update();
        }
        chooseDate(days, hour, label) {
            const date = new Date();
            date.setDate(date.getDate() + days);
            date.setHours(hour, 0, 0, 0);
            if (date.getTime() <= Date.now()) date.setDate(date.getDate() + 1);
            this.mode = 'exact';
            this.choice = label;
            this.exact.value = this.localValue(date);
            this.update();
        }
        update() {
            this.exactWrap.hidden = this.mode !== 'exact';
            this.durationWrap.hidden = this.mode !== 'duration';
            for (const child of Array.from(this.presets.children))child.setAttribute('aria-pressed', String(child.textContent === this.choice));
            const request = this.request(false);
            if (!request) {
                this.explanation.textContent = 'Choose a future time to see the resolved date';
                return;
            }
            let at;
            if (request.kind === 'exact') at = new Date(request.value).getTime();
            else at = Date.now() + durationMilliseconds(request.value);
            this.explanation.textContent = `Requested ${dateTime(at / 1000, true)}`;
        }
        request(throwOnError = true) {
            let valid = true;
            let value = this.duration.value;
            if (this.mode === 'exact') {
                const date = new Date(this.exact.value);
                valid = Number.isFinite(date.getTime()) && date.getTime() > Date.now() && this.localValue(date) === this.exact.value;
                if (valid) value = date.toISOString();
            } else valid = durationMilliseconds(value) !== null;
            if (!valid) {
                if (throwOnError) throw new ServiceFailure(localProblem('INVALID_TIME', 'Choose a valid future time', 'Use 10m, 2h, 3d or an exact local date. A daylight-saving time that does not exist cannot be used.'));
                return null;
            }
            return {
                kind: this.mode,
                value
            };
        }
    }
    GH.TimePicker = TimePicker;
    function openNewLock(taken, onChanged, initial = 'secret', dropped) {
        const modal = new Modal('New lock');
        let kind = initial;
        let selectedFile = dropped ?? null;
        let preview = null;
        let previewExpires = 0;
        const form = el('div', 'creation-form');
        const review = el('div', 'lock-review');
        review.hidden = true;
        const typeButtons = el('div', 'type-choices');
        typeButtons.setAttribute('role', 'group');
        typeButtons.setAttribute('aria-label', 'Content type');
        const name = input('Give it a name');
        name.maxLength = GH.MAX_NAME;
        const secret = el('textarea', 'input secret-text');
        secret.rows = 3;
        secret.autocomplete = 'off';
        secret.spellcheck = false;
        secret.setAttribute('autocapitalize', 'off');
        secret.setAttribute('data-private', 'true');
        secret.setAttribute('aria-label', 'Secret, hidden by default');
        const secretWrap = el('div', 'secret-input masked');
        let shown = false;
        const toggle = button('Show', ()=>{
            shown = !shown;
            secretWrap.classList.toggle('masked', !shown);
            toggle.querySelector('span').textContent = shown ? 'Hide' : 'Show';
            toggle.setAttribute('aria-pressed', String(shown));
            secret.focus();
        }, 'text-button', 'eye');
        toggle.setAttribute('aria-label', 'Show or hide secret');
        toggle.setAttribute('aria-pressed', 'false');
        secretWrap.append(secret, toggle);
        const secretField = field('Secret', secretWrap, 'Stays on this device. Cleared when you submit or close.');
        secret.id = 'new-lock-secret';
        secretField.querySelector('label').htmlFor = secret.id;
        const picker = new TimePicker();
        const fileField = el('div', 'file-field');
        const errors = el('div', 'inline-errors');
        const progress = el('div', 'operation-message');
        progress.setAttribute('role', 'status');
        const switchKind = (value)=>{
            if (kind !== value) secret.value = '';
            kind = value;
            secretField.hidden = kind !== 'secret';
            fileField.hidden = kind !== 'file';
            for (const child of Array.from(typeButtons.children))child.setAttribute('aria-pressed', String(child.getAttribute('data-type') === kind));
        };
        for (const value of [
            'secret',
            'file'
        ]){
            const title = value === 'secret' ? 'Secret' : 'File';
            const choice = button(title, ()=>switchKind(value), 'type-choice', value === 'secret' ? 'note' : 'file');
            choice.dataset.type = value;
            choice.setAttribute('aria-label', title);
            choice.append(el('span', 'choice-hint', value === 'secret' ? 'Text you type here' : 'A file on this device'));
            typeButtons.append(choice);
        }
        const drawFile = ()=>{
            fileField.replaceChildren();
            const zone = el('div', 'drop-zone');
            zone.setAttribute('role', 'group');
            zone.setAttribute('aria-label', 'Drop a local file here');
            const tile = el('span', 'type-icon');
            tile.append(icon(selectedFile ? 'file' : 'upload'));
            zone.append(tile);
            const description = el('div', 'drop-description');
            description.append(el('strong', '', selectedFile?.filename ?? 'Drop a file here'), el('span', 'muted', selectedFile ? sizeText(selectedFile.size) : 'or choose one from your computer'));
            const choose = button(selectedFile ? 'Change' : 'Choose file', ()=>{
                choose.disabled = true;
                void call('pick_file').then((value)=>{
                    if (value && modal.root.isConnected) {
                        selectedFile = value;
                        if (!name.value) name.value = fitName(value.filename);
                        drawFile();
                    }
                }).catch((error)=>errors.replaceChildren(problemPanel(failure(error)))).finally(()=>{
                    choose.disabled = false;
                });
            });
            zone.append(description, choose);
            fileField.append(zone, el('p', 'source-note', 'The source file remains untouched. Locking does not delete the original.'));
        };
        const onDrop = (event)=>{
            const detail = event.detail;
            if (detail.file && !review.hidden) {
                toast('Go back to change the selected file.');
                return;
            }
            if (detail.file) {
                selectedFile = detail.file;
                switchKind('file');
                if (!name.value) name.value = fitName(detail.file.filename);
                drawFile();
            } else if (detail.error) toast(detail.error);
        };
        window.addEventListener('gh-file-selected', onDrop);
        modal.onClose(()=>{
            secret.value = '';
            window.removeEventListener('gh-file-selected', onDrop);
        });
        const setBusy = (busy, message = '')=>{
            modal.busy(busy);
            progress.textContent = message;
            progress.classList.toggle('working', busy);
            for (const control of Array.from(modal.panel.querySelectorAll('button,input,textarea,select')))control.disabled = busy;
        };
        const drawFormFooter = ()=>{
            modal.footer.replaceChildren(button('Cancel', ()=>modal.close(), 'quiet'), button('Review lock', ()=>{
                void reviewLock();
            }, 'primary', 'arrow'));
        };
        const back = ()=>{
            review.hidden = true;
            form.hidden = false;
            drawFormFooter();
            name.focus();
        };
        const reviewLock = async ()=>{
            errors.replaceChildren();
            try {
                if (!name.value.trim()) {
                    name.focus();
                    throw new ServiceFailure(localProblem('NAME_REQUIRED', 'Give this lock a name', 'Use a short name you will recognize later.'));
                }
                if (taken.includes(name.value.trim())) {
                    name.focus();
                    throw new ServiceFailure(localProblem('NAME_TAKEN', 'That name is already used', 'Each item in the vault needs its own name.'));
                }
                if (kind === 'secret' && !secret.value) {
                    secret.focus();
                    throw new ServiceFailure(localProblem('EMPTY_SECRET', 'Enter a secret', 'The secret cannot be empty.'));
                }
                if (kind === 'file' && !selectedFile) throw new ServiceFailure(localProblem('FILE_REQUIRED', 'Choose a file', 'Use the native picker or drop a local file here.'));
                const request = picker.request();
                if (!request) return;
                setBusy(true, 'Resolving your chosen time…');
                preview = await call('preview_time', request);
                previewExpires = Date.now() + preview.expires_in * 1000;
                form.hidden = true;
                review.hidden = false;
                review.replaceChildren();
                const identity = el('div', 'review-identity');
                const tile = el('span', 'type-icon');
                tile.append(icon(kind === 'secret' ? 'note' : 'file'));
                const names = el('div', 'review-names');
                names.append(el('h3', '', name.value.trim()), el('span', 'muted', kind === 'secret' ? 'Secret' : 'File'));
                identity.append(tile, names);
                const time = el('div', 'review-time');
                const face = dial(56, `Available after ${timeOnly(preview.estimated_after)}`, false);
                face.set(preview.estimated_after);
                const when = el('div', 'release-when');
                when.append(el('p', 'release-label', 'Available after · estimate'), el('p', 'release-date', dateOnly(preview.estimated_after)), el('p', 'release-time', timeOnly(preview.estimated_after)));
                time.append(face.element, when);
                review.append(identity, time, el('p', 'muted', 'The exact available-after time is confirmed after sealing. Quicknet adds a safety margin to your chosen time.'));
                if (selectedFile && kind === 'file') review.append(el('p', 'source-note', `${selectedFile.filename} · ${sizeText(selectedFile.size)}. The original stays untouched.`));
                const details = technical();
                details.content.append(detailPair('Requested time', dateTime(preview.requested_at, true)), detailPair('Estimated Quicknet round', String(preview.estimated_round), true), el('p', 'muted', 'Python verifies and selects the final round. This preview has not contacted the network.'));
                review.append(details.element);
                modal.footer.replaceChildren(button('Back', back, 'quiet'), button(`Lock ${kind}`, ()=>{
                    void seal();
                }, 'primary', 'lock'));
                modal.footer.querySelector('button.primary')?.focus();
            } catch (error) {
                errors.replaceChildren(problemPanel(failure(error)));
            } finally{
                setBusy(false);
            }
        };
        const seal = async ()=>{
            if (!preview) return;
            if (Date.now() >= previewExpires) {
                back();
                errors.replaceChildren(problemPanel(localProblem('EXPIRED', 'Refresh the time summary', 'Review the lock again before sealing.')));
                return;
            }
            errors.replaceChildren();
            setBusy(true, 'Sealing locally · encryption and verified network checks may take a moment.');
            try {
                let result;
                if (kind === 'secret') {
                    const request = {
                        name: name.value,
                        secret: secret.value,
                        time_token: preview.token
                    };
                    secret.value = '';
                    result = await call('create_secret_lock', request);
                } else result = await call('create_file_lock', {
                    name: name.value,
                    file_token: selectedFile.token,
                    time_token: preview.token
                });
                setBusy(false);
                modal.close();
                toast(`Sealed. Available after ${dateTime(result.unlock_timestamp, true)}.`);
                onChanged(result.name);
            } catch (error) {
                setBusy(false);
                back();
                selectedFile = null;
                drawFile();
                errors.replaceChildren(problemPanel(failure(error)));
                if (kind === 'secret') errors.append(el('p', 'muted', 'The entered secret was cleared after submission. Refresh the vault before retrying.'));
                onChanged();
            }
        };
        form.addEventListener('keydown', (event)=>{
            if (event.key === 'Enter' && !event.isComposing && event.target instanceof HTMLInputElement) {
                event.preventDefault();
                void reviewLock();
            }
        });
        modal.guard(()=>Boolean(name.value.trim() || secret.value || selectedFile));
        form.append(typeButtons, field('Name', name), secretField, fileField, picker.element);
        modal.body.append(errors, form, review, progress);
        drawFile();
        switchKind(initial);
        drawFormFooter();
        if (dropped && !name.value) name.value = fitName(dropped.filename);
        window.setTimeout(()=>name.focus(), 0);
    }
    GH.openNewLock = openNewLock;
    async function revealItem(item, onChanged) {
        if (item.type === 'file') {
            const modal = new Modal('File recovery', item.name);
            modal.busy(true);
            const progress = el('p', 'operation-message', 'Choose a destination in the save dialog. Then verification, decryption and saving run locally.');
            progress.setAttribute('role', 'status');
            modal.body.append(progress, el('p', 'muted', 'Existing files will not be overwritten. The encrypted vault copy remains.'));
            const close = button('Close', ()=>modal.close());
            close.disabled = true;
            modal.footer.append(close);
            try {
                const result = await call('recover_file', {
                    item_id: item.id
                });
                modal.busy(false);
                modal.close();
                if (!result.cancelled) {
                    toast(`Recovered ${result.filename}. The encrypted vault copy remains.`);
                    onChanged();
                }
            } catch (error) {
                modal.busy(false);
                close.disabled = false;
                progress.remove();
                modal.body.append(problemPanel(failure(error)));
                close.focus();
                onChanged();
            }
            return;
        }
        const modal = new Modal(item.name, 'Secret');
        let handle = null;
        let revoked = false;
        let expiry = 0;
        const content = el('div', 'reveal-content');
        const text = el('textarea', 'input revealed-text');
        text.readOnly = true;
        text.rows = 4;
        text.setAttribute('aria-label', 'Revealed secret');
        text.setAttribute('data-private', 'true');
        text.hidden = true;
        const masked = el('div', 'reveal-mask', '••••••••••••');
        masked.setAttribute('role', 'img');
        masked.setAttribute('aria-label', 'Secret hidden');
        const hint = el('p', 'muted', 'Verifying and revealing locally…');
        hint.setAttribute('role', 'status');
        const errors = el('div');
        const actions = el('div', 'reveal-actions');
        const show = button('Show', ()=>{
            void toggleShow();
        }, 'secondary', 'eye');
        const copy = button('Copy', ()=>{
            void copyValue();
        }, 'secondary', 'copy');
        show.disabled = true;
        copy.disabled = true;
        actions.append(show, copy);
        content.append(masked, text, actions, hint, errors);
        modal.body.append(content);
        modal.footer.append(el('p', 'privacy-note', 'Clipboard history may retain copies. No automatic clipboard clearing.'), button('Done', ()=>modal.close(), 'primary'));
        const clear = ()=>{
            revoked = true;
            text.value = '';
            text.hidden = true;
            window.clearTimeout(expiry);
            if (handle) forgetSecret(handle.token);
            handle = null;
        };
        const onBlur = ()=>{
            clear();
            modal.close();
            toast('Secret hidden when the window lost focus.');
        };
        window.addEventListener('blur', onBlur);
        modal.onClose(()=>{
            clear();
            window.removeEventListener('blur', onBlur);
        });
        const read = async ()=>{
            if (!handle || revoked) return null;
            const value = await call('read_secret', {
                token: handle.token
            });
            if (revoked || !modal.root.isConnected) {
                value.secret = '';
                return null;
            }
            return value;
        };
        const toggleShow = async ()=>{
            if (!text.hidden) {
                text.value = '';
                text.hidden = true;
                masked.hidden = false;
                show.querySelector('span').textContent = 'Show';
                show.setAttribute('aria-pressed', 'false');
                return;
            }
            show.disabled = true;
            try {
                const value = await read();
                if (value) {
                    text.value = value.secret;
                    value.secret = '';
                    text.hidden = false;
                    masked.hidden = true;
                    show.querySelector('span').textContent = 'Hide';
                    show.setAttribute('aria-pressed', 'true');
                }
            } catch (error) {
                errors.replaceChildren(problemPanel(failure(error)));
            } finally{
                show.disabled = false;
                if (document.activeElement === document.body && modal.root.isConnected) show.focus();
            }
        };
        const copyValue = async ()=>{
            copy.disabled = true;
            let value = null;
            try {
                value = await read();
                if (!value) return;
                if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value.secret);
                else {
                    const temporary = el('textarea', 'clipboard-helper');
                    temporary.value = value.secret;
                    document.body.append(temporary);
                    temporary.select();
                    try {
                        if (!document.execCommand('copy')) throw new Error('clipboard unavailable');
                    } finally{
                        temporary.value = '';
                        temporary.remove();
                        copy.focus();
                    }
                }
                toast('Copied. Clipboard managers and sync may retain this value.');
            } catch  {
                errors.replaceChildren(problemPanel(localProblem('CLIPBOARD_UNAVAILABLE', 'Clipboard is unavailable', 'Show the secret and copy it manually in this desktop environment.')));
            } finally{
                if (value) value.secret = '';
                copy.disabled = false;
            }
        };
        try {
            const result = await call('reveal_secret', {
                item_id: item.id
            });
            if (revoked || !modal.root.isConnected) {
                forgetSecret(result.token);
                return;
            }
            handle = result;
            hint.textContent = `Hidden by default. This view expires in ${result.expires_in} seconds or when you leave this window.`;
            show.disabled = false;
            copy.disabled = false;
            show.setAttribute('aria-pressed', 'false');
            show.focus();
            expiry = window.setTimeout(()=>{
                clear();
                modal.close();
                toast('The secret view expired. Reveal it again when needed.');
            }, result.expires_in * 1000);
            onChanged();
        } catch (error) {
            hint.textContent = '';
            errors.replaceChildren(problemPanel(failure(error)));
            onChanged();
        }
    }
    GH.revealItem = revealItem;
    async function confirmDelete(item, onChanged) {
        try {
            const request = await call('prepare_delete', {
                item_id: item.id
            });
            const modal = new Modal(`Delete “${request.name}”?`, 'Permanent action');
            modal.body.append(el('p', '', 'This removes the local encrypted item. It cannot be recovered through God’s Hands afterward.'), el('p', 'muted', 'Original source files are not deleted.'));
            const errors = el('div');
            modal.body.append(errors);
            const remove = button('Delete', ()=>{
                remove.disabled = true;
                cancel.disabled = true;
                modal.busy(true);
                void call('delete_item', {
                    token: request.token,
                    confirmed: true
                }).then(()=>{
                    modal.busy(false);
                    modal.close();
                    toast('Encrypted item removed.');
                    onChanged();
                }).catch((error)=>{
                    modal.busy(false);
                    remove.disabled = true;
                    cancel.disabled = false;
                    errors.replaceChildren(problemPanel(failure(error)));
                    onChanged();
                });
            }, 'danger');
            const cancel = button('Cancel', ()=>modal.close(), 'secondary');
            modal.footer.append(cancel, remove);
            window.setTimeout(()=>cancel.focus(), 0);
        } catch (error) {
            const modal = new Modal('Could not prepare deletion');
            modal.body.append(problemPanel(failure(error)));
        }
    }
    GH.confirmDelete = confirmDelete;
    function openSettings(settings, onSaved) {
        const modal = new Modal('Settings');
        const preferences = {
            ...settings.preferences
        };
        let network = {
            ...settings.network
        };
        let saved = settings.preferences;
        modal.onClose(()=>onSaved(saved, network));
        const appearance = el('section', 'settings-section appearance');
        appearance.append(el('h3', 'settings-heading', 'Appearance'));
        const theme = select([
            [
                'system',
                'System'
            ],
            [
                'dark',
                'Dark'
            ],
            [
                'light',
                'Light'
            ]
        ], preferences.theme);
        const density = select([
            [
                'comfortable',
                'Comfortable'
            ],
            [
                'compact',
                'Compact'
            ]
        ], preferences.density);
        const timeout = select([
            [
                '15',
                '15 seconds'
            ],
            [
                '30',
                '30 seconds'
            ],
            [
                '60',
                '1 minute'
            ]
        ], String(preferences.hide_after));
        appearance.append(field('Theme', theme), field('List density', density), field('Expire secret views after', timeout, 'Also cleared when dismissed or when the window loses focus'));
        const networkSection = el('section', 'settings-section');
        networkSection.append(el('h3', 'settings-heading', 'Network & verification'));
        const networkResult = el('div');
        const check = button('Check Quicknet', ()=>{
            check.disabled = true;
            networkResult.textContent = 'Contacting and verifying relay responses…';
            void call('network_status').then((value)=>{
                network = value;
                drawNetwork();
                if (!modal.root.isConnected) onSaved(saved, network);
            }).catch((error)=>networkResult.replaceChildren(problemPanel(failure(error)))).finally(()=>{
                check.disabled = false;
                if (document.activeElement === document.body && modal.root.isConnected) check.focus();
            });
        }, 'secondary', 'refresh');
        const drawNetwork = ()=>{
            networkResult.replaceChildren(el('p', 'network-result', network.state === 'reachable' ? 'Quicknet reachable · verified' : network.state === 'unavailable' ? 'Network unavailable' : 'Not checked this session'));
            if (network.checked_at) networkResult.append(el('p', 'muted', `Last checked ${dateTime(network.checked_at, true)}`));
            if (network.verification) networkResult.append(el('p', 'muted', network.verification));
            if (network.round) networkResult.append(detailPair('Latest corroborated round', String(network.round), true));
        };
        drawNetwork();
        const diagnostics = technical('Network details');
        diagnostics.content.append(el('p', 'muted', 'Only public Quicknet round requests leave Python. The interface never uploads vault contents.'));
        for (const relay of settings.relays)diagnostics.content.append(el('p', 'mono wrap', relay));
        diagnostics.content.append(detailPair('Pinned chain', settings.chain_hash, true));
        networkSection.append(networkResult, check, diagnostics.element);
        const privacy = el('section', 'settings-section');
        privacy.append(el('h3', 'settings-heading', 'Storage & privacy'), el('p', 'vault-location mono wrap', settings.vault_path), el('p', 'muted', 'Use a local filesystem, not a cloud-synced folder or network share. Back up the complete vault directory with no writers running.'), el('p', 'muted', settings.clipboard), el('p', 'muted', settings.memory));
        const about = el('section', 'settings-section');
        about.append(el('h3', 'settings-heading', 'About'), el('p', '', `God’s Hands ${settings.version} · ${settings.schema}`), el('p', 'alpha-note', settings.release_stage), el('p', 'muted', 'Keep separate backups of irreplaceable data. Device metadata checks are not hardware-backed protection.'));
        const errors = el('div');
        modal.body.append(appearance, networkSection, privacy, about, errors);
        const save = button('Save settings', ()=>{
            preferences.theme = theme.value;
            preferences.density = density.value;
            preferences.hide_after = Number(timeout.value);
            save.disabled = true;
            modal.busy(true);
            void call('set_preferences', {
                preferences
            }).then((value)=>{
                saved = value;
                applyPreferences(value);
                modal.busy(false);
                modal.close();
                toast('Settings saved on this device.');
            }).catch((error)=>errors.replaceChildren(problemPanel(failure(error)))).finally(()=>{
                save.disabled = false;
                modal.busy(false);
            });
        }, 'primary');
        modal.footer.append(button('Close', ()=>modal.close(), 'quiet'), save);
    }
    GH.openSettings = openSettings;
    const FILTERS = [
        [
            'all',
            'All'
        ],
        [
            'locked',
            'Locked'
        ],
        [
            'ready',
            'Ready'
        ],
        [
            'secrets',
            'Secrets'
        ],
        [
            'files',
            'Files'
        ]
    ];
    const DUE_NOTE = 'Release time reached. Waiting for verified release material.';
    const LOCKED_NOTE = 'Stays locked until the time above';
    class VaultApplication {
        items = [];
        preferences = {
            ...GH.defaults
        };
        settingsData = null;
        selected = null;
        inspectorOpen = false;
        query = '';
        fault = null;
        root = document.querySelector('#app');
        search = input('Search');
        emptyDial = null;
        main = el('main', 'vault-main');
        tableRegion = el('div', 'table-region');
        inspector = el('aside', 'inspector');
        counter = el('span', 'item-count');
        footerStatus = el('span', 'footer-status', 'Local vault');
        networkButton = button('Quicknet · not checked', ()=>this.settings(), 'network-button');
        networkDot = el('span', 'status-dot');
        localDot = el('span', 'status-dot dot-local');
        newButton = button('New lock', ()=>this.create(), 'primary', 'plus');
        filterGroup = el('div', 'filter-group');
        refreshButton = iconButton('Refresh vault', 'refresh', ()=>{
            void this.refresh();
        });
        menu = null;
        menuCleanup = null;
        tick = 0;
        loading = true;
        constructor(){
            this.root.replaceChildren();
            this.root.className = 'app-shell';
            const header = el('header', 'app-header');
            const brand = el('div', 'brand');
            brand.append(brandMark(), el('h1', '', 'God’s Hands'), el('span', 'brand-tag', 'Time-lock vault'));
            const searchWrap = el('div', 'search-wrap');
            this.search.type = 'search';
            this.search.setAttribute('aria-label', 'Search vault by name');
            searchWrap.append(icon('search'), this.search, keys('/'));
            const palette = iconButton('Command palette (Ctrl or Command K)', 'command', ()=>this.palette());
            const settings = iconButton('Settings (Ctrl or Command comma)', 'settings', ()=>this.settings());
            header.append(brand, searchWrap, palette, settings, this.newButton);
            const toolbar = el('div', 'vault-toolbar');
            const title = el('div', 'vault-title');
            title.append(el('h2', '', 'Vault'), this.counter);
            this.filterGroup.setAttribute('role', 'group');
            this.filterGroup.setAttribute('aria-label', 'Filter items');
            for (const [value, label] of FILTERS){
                const chip = button(label, ()=>{
                    this.preferences.filter = value;
                    this.renderList();
                    this.savePreferences();
                }, 'filter-chip');
                chip.dataset.filter = value;
                this.filterGroup.append(chip);
            }
            const tools = el('div', 'toolbar-tools');
            tools.append(this.filterGroup, this.refreshButton);
            toolbar.append(title, tools);
            this.tableRegion.setAttribute('role', 'region');
            this.tableRegion.setAttribute('aria-label', 'Vault contents');
            this.main.append(toolbar, this.tableRegion);
            const workspace = el('div', 'workspace');
            this.inspector.hidden = true;
            this.inspector.setAttribute('aria-label', 'Item details');
            workspace.append(this.main, this.inspector);
            const footer = el('footer', 'app-footer');
            const local = el('div', 'local-status');
            local.append(this.localDot, this.footerStatus);
            const alpha = button('Alpha · audit pending', ()=>this.settings(), 'alpha-label');
            alpha.prepend(el('span', 'status-dot dot-alpha'));
            this.networkButton.prepend(this.networkDot);
            footer.append(local, this.networkButton, alpha);
            this.root.append(header, workspace, footer);
            this.search.addEventListener('input', ()=>{
                this.query = this.search.value;
                this.renderList();
            });
            this.search.addEventListener('keydown', (event)=>{
                if (event.key === 'ArrowDown') {
                    event.preventDefault();
                    this.focusRow(0);
                }
            });
            document.addEventListener('keydown', (event)=>this.keyboard(event));
            window.addEventListener('gh-busy', ()=>{
                const busy = GH.operationCount > 0;
                this.newButton.disabled = busy;
                this.refreshButton.disabled = busy;
                this.footerStatus.textContent = busy ? 'Working locally…' : 'Local vault';
                this.localDot.className = `status-dot ${busy ? 'dot-busy' : 'dot-local'}`;
                for (const action of Array.from(this.inspector.querySelectorAll('[data-operation]')))action.disabled = busy;
            });
            window.addEventListener('gh-file-selected', (event)=>{
                if (GH.currentModal) return;
                const detail = event.detail;
                if (detail.file) this.create('file', detail.file);
                else if (detail.error) toast(detail.error);
            });
            window.addEventListener('gh-operation-running', ()=>toast('An operation is still running. Wait for it to finish before closing.'));
            document.addEventListener('dragover', (event)=>event.preventDefault());
            document.addEventListener('drop', (event)=>event.preventDefault());
            document.addEventListener('click', (event)=>{
                if (event.target.closest('a')) event.preventDefault();
            });
            this.tick = window.setInterval(()=>this.updateTimeLabels(), 15000);
            window.addEventListener('pagehide', ()=>{
                window.clearInterval(this.tick);
                this.menuCleanup?.();
            });
            this.renderList();
        }
        async start() {
            try {
                this.settingsData = await call('settings');
                this.preferences = {
                    ...this.settingsData.preferences
                };
                applyPreferences(this.preferences);
                this.renderNetwork();
            } catch (error) {
                this.fault = failure(error);
                this.loading = false;
                this.renderList();
                return;
            }
            await this.refresh();
        }
        async refresh() {
            this.refreshButton.disabled = true;
            try {
                const result = await call('list_items');
                this.items = result.items;
                this.fault = null;
                if (this.settingsData) {
                    this.settingsData.network = result.network;
                    this.renderNetwork();
                }
                if (this.selected && !this.items.some((item)=>item.id === this.selected)) {
                    this.selected = null;
                    this.inspectorOpen = false;
                }
            } catch (error) {
                this.fault = failure(error);
                this.items = [];
                this.inspectorOpen = false;
            } finally{
                this.loading = false;
                this.refreshButton.disabled = false;
                this.renderList();
                this.renderInspector();
            }
        }
        create(kind = 'secret', dropped) {
            openNewLock(this.items.map((item)=>item.name), (sealed)=>{
                void this.refresh().then(()=>{
                    if (sealed !== undefined) this.showNew(sealed);
                });
            }, kind, dropped);
        }
        showNew(name) {
            if (this.fault || this.view().some((item)=>item.name === name)) return;
            this.search.value = '';
            this.query = '';
            if (!this.view().some((item)=>item.name === name)) {
                this.preferences.filter = 'all';
                this.savePreferences();
            }
            this.renderList();
        }
        current() {
            return this.items.find((item)=>item.id === this.selected);
        }
        view() {
            return visibleItems(this.items, this.query, this.preferences);
        }
        savePreferences() {
            if (this.settingsData) this.settingsData.preferences = {
                ...this.preferences
            };
            applyPreferences(this.preferences);
            void call('set_preferences', {
                preferences: {
                    ...this.preferences
                }
            }).catch(()=>toast('The view changed, but preferences could not be saved.'));
        }
        renderList() {
            const previousId = document.activeElement?.closest('tr[data-item-id]')?.dataset.itemId;
            this.tableRegion.replaceChildren();
            this.emptyDial = null;
            const shown = this.view();
            const ready = this.items.filter(canReveal).length;
            this.counter.textContent = `${this.items.length} ${this.items.length === 1 ? 'item' : 'items'}${ready ? ` · ${ready} ready` : ''}`;
            for (const chip of Array.from(this.filterGroup.querySelectorAll('[data-filter]')))chip.setAttribute('aria-pressed', String(chip.dataset.filter === this.preferences.filter));
            if (this.fault) {
                this.tableRegion.append(problemPanel(this.fault, ()=>{
                    void this.start();
                }));
                return;
            }
            if (this.loading) {
                const status = el('div', 'empty-state', 'Opening your local vault…');
                status.setAttribute('role', 'status');
                this.tableRegion.append(status);
                return;
            }
            if (!shown.length) {
                const empty = el('section', this.items.length ? 'empty-state no-match' : 'empty-state');
                if (this.items.length) empty.append(el('h3', '', 'No matching locks'), el('p', '', 'Try another name or change the filter'), button('Clear search and filters', ()=>{
                    this.search.value = '';
                    this.query = '';
                    this.preferences.filter = 'all';
                    this.renderList();
                    this.savePreferences();
                }));
                else {
                    this.emptyDial = dial(144);
                    this.emptyDial.element.classList.add('empty-dial');
                    this.emptyDial.set(Date.now() / 1000);
                    const actions = el('div', 'empty-actions');
                    actions.append(button('Create your first lock', ()=>this.create(), 'primary', 'plus'), keys('Mod', 'N'));
                    const steps = el('ol', 'empty-steps');
                    steps.setAttribute('aria-label', 'How a lock works');
                    for (const [index, title, text] of [
                        [
                            '1',
                            'Choose',
                            'A secret you type, or a file on this device'
                        ],
                        [
                            '2',
                            'Seal',
                            'Encrypted here to a future drand round, with nothing uploaded'
                        ],
                        [
                            '3',
                            'Reveal',
                            'Opens only after that round’s signature is published and verified'
                        ]
                    ]){
                        const step = el('li');
                        step.append(el('span', 'step-index', index), el('span', 'step-title', title), el('span', 'step-text', text));
                        steps.append(step);
                    }
                    empty.append(this.emptyDial.element, el('h3', '', 'Seal a secret until a time you choose'), el('p', '', 'It stays on this device and opens only after drand publishes the signature for that moment'), actions, steps);
                }
                this.tableRegion.append(empty);
                return;
            }
            const table = el('table', 'vault-table');
            table.setAttribute('role', 'grid');
            const caption = el('caption', 'sr-only', 'Time-locked items. Use up and down arrows to select a row; Enter opens details or reveals a ready item.');
            table.append(caption);
            const head = el('thead');
            const header = el('tr');
            for (const [key, label] of [
                [
                    'name',
                    'Name'
                ],
                [
                    'type',
                    'Type'
                ],
                [
                    'state',
                    'State'
                ],
                [
                    'time',
                    'Available after'
                ]
            ]){
                const cell = el('th', `column-${key}`);
                cell.scope = 'col';
                if (key === this.preferences.sort) cell.setAttribute('aria-sort', this.preferences.descending ? 'descending' : 'ascending');
                const sort = button(label, ()=>{
                    if (this.preferences.sort === key) this.preferences.descending = !this.preferences.descending;
                    else {
                        this.preferences.sort = key;
                        this.preferences.descending = false;
                    }
                    this.renderList();
                    this.savePreferences();
                }, 'sort-button', key === this.preferences.sort ? 'down' : undefined);
                sort.setAttribute('aria-label', `Sort by ${label.toLowerCase()}`);
                sort.classList.toggle('descending', key === this.preferences.sort && this.preferences.descending);
                cell.append(sort);
                header.append(cell);
            }
            head.append(header);
            const body = el('tbody');
            const focusId = shown.some((item)=>item.id === this.selected) ? this.selected : shown[0].id;
            for (const item of shown){
                const row = el('tr', item.id === this.selected ? 'selected' : '');
                row.dataset.itemId = item.id;
                row.tabIndex = item.id === focusId ? 0 : -1;
                row.setAttribute('aria-selected', String(item.id === this.selected));
                row.setAttribute('aria-label', `${item.name}, ${item.type}, ${GH.STATE_LABELS[displayedState(item)]}, ${dateTime(item.unlock_at, true)}`);
                const name = el('td', 'name-cell');
                const identity = el('div', 'row-identity');
                const mark = el('span', `type-icon ${item.type}`);
                mark.append(icon(item.type === 'secret' ? 'note' : 'file'));
                const names = el('div', 'row-names');
                names.append(el('span', 'item-name', item.name));
                if (item.filename && item.type === 'file') names.append(el('span', 'row-subtitle', item.filename));
                identity.append(mark, names);
                name.append(identity);
                const type = el('td', 'type-cell', item.type === 'secret' ? 'Secret' : 'File');
                const state = el('td', 'state-cell');
                state.append(badge(displayedState(item)));
                const when = el('td', 'time-cell');
                when.append(el('span', '', dateTime(item.unlock_at)), el('span', 'row-subtitle remaining', remainingTime(item.unlock_at)));
                row.append(name, type, state, when);
                row.addEventListener('click', ()=>this.select(item.id, true));
                row.addEventListener('dblclick', ()=>this.primary(item));
                row.addEventListener('keydown', (event)=>this.rowKeyboard(event, row));
                row.addEventListener('contextmenu', (event)=>{
                    event.preventDefault();
                    this.select(item.id, this.inspectorOpen);
                    this.context(item, event.clientX, event.clientY);
                });
                body.append(row);
            }
            table.append(head, body);
            this.tableRegion.append(table);
            if (previousId) this.row(previousId)?.focus({
                preventScroll: true
            });
        }
        row(id) {
            return Array.from(this.tableRegion.querySelectorAll('tr[data-item-id]')).find((row)=>row.dataset.itemId === id) ?? null;
        }
        select(id, open) {
            this.selected = id;
            this.inspectorOpen = open;
            for (const row of Array.from(this.tableRegion.querySelectorAll('tr[data-item-id]'))){
                const selected = row.dataset.itemId === id;
                row.classList.toggle('selected', selected);
                row.setAttribute('aria-selected', String(selected));
                row.tabIndex = selected ? 0 : -1;
            }
            this.renderInspector();
        }
        focusRow(index) {
            const rows = this.view();
            const item = rows[Math.max(0, Math.min(index, rows.length - 1))];
            if (!item) return;
            this.select(item.id, this.inspectorOpen);
            const row = this.row(item.id);
            row?.focus();
            row?.scrollIntoView({
                block: 'nearest'
            });
        }
        rowKeyboard(event, row) {
            const index = this.view().findIndex((item)=>item.id === row.dataset.itemId);
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                event.preventDefault();
                this.focusRow(index + (event.key === 'ArrowDown' ? 1 : -1));
            } else if (event.key === 'Home' || event.key === 'End') {
                event.preventDefault();
                this.focusRow(event.key === 'Home' ? 0 : this.view().length - 1);
            } else if (event.key === 'Enter') {
                event.preventDefault();
                const item = this.view()[index];
                if (item) this.primary(item);
            } else if (event.key === 'ContextMenu' || event.shiftKey && event.key === 'F10') {
                event.preventDefault();
                const rect = row.getBoundingClientRect();
                const item = this.view()[index];
                if (item) this.context(item, rect.left + 100, rect.top + 20);
            }
        }
        primary(item) {
            if (GH.operationCount) {
                toast('Wait for the current operation to finish.');
                return;
            }
            this.select(item.id, true);
            if (canReveal(item)) void revealItem(item, ()=>{
                void this.refresh();
            });
        }
        renderInspector() {
            const item = this.current();
            this.inspector.hidden = !this.inspectorOpen || !item;
            this.root.classList.toggle('has-inspector', !this.inspector.hidden);
            if (!item || !this.inspectorOpen) return;
            this.inspector.replaceChildren();
            const top = el('header', 'inspector-header');
            top.append(el('span', 'section-label', 'Item details'), iconButton('Close item details', 'close', ()=>this.closeInspector()));
            const identity = el('div', 'inspector-identity');
            const mark = el('span', 'inspector-type');
            mark.append(icon(item.type === 'secret' ? 'note' : 'file'));
            identity.append(mark, el('h2', '', item.name), badge(displayedState(item)));
            const release = el('section', 'release');
            release.setAttribute('aria-label', 'Release time');
            const face = dial(56, `Release time ${timeOnly(item.unlock_at)}`, false);
            face.set(item.unlock_at);
            const when = el('div', 'release-when');
            when.append(el('p', 'release-label', 'Available after'), el('p', 'release-date', dateOnly(item.unlock_at)), el('p', 'release-time', timeOnly(item.unlock_at)));
            const meta = el('div', 'release-meta');
            meta.append(el('span', 'release-remaining', remainingTime(item.unlock_at)), el('span', 'release-round', item.target_round ? `Round ${item.target_round}` : 'Local timer'));
            release.append(face.element, when, meta);
            const metadata = el('dl', 'metadata');
            metadata.append(detailPair('Type', item.type === 'secret' ? 'Secret' : 'File'));
            if (item.type === 'file') metadata.append(detailPair('Filename', item.filename ?? 'Not recorded'), detailPair('Size', sizeText(item.size)));
            const action = el('div', 'inspector-action');
            if (canReveal(item)) {
                const reveal = button(item.type === 'file' ? 'Recover file' : 'Reveal secret', ()=>{
                    void revealItem(item, ()=>{
                        void this.refresh();
                    });
                }, 'primary', item.type === 'file' ? 'file' : 'eye');
                reveal.dataset.operation = 'true';
                reveal.disabled = GH.operationCount > 0;
                action.append(el('p', 'availability-note', item.mode === 'simple' ? 'Legacy soft lock: availability uses its local timer.' : 'Release material verified. Plaintext is verified again on recovery.'), reveal);
            } else if ([
                'CORRUPTED',
                'UNSUPPORTED',
                'INTEGRITY_ERROR'
            ].includes(item.state)) {
                action.append(el('p', 'inspector-warning', item.state === 'UNSUPPORTED' ? 'This historical format cannot be recovered by this version. Keep the original data and follow the documented recovery guidance.' : 'The encrypted payload is missing or could not be verified. Preserve your vault and use a known-good backup.'));
                if (item.state !== 'UNSUPPORTED') {
                    const retry = button(item.type === 'file' ? 'Retry recovery' : 'Retry reveal', ()=>{
                        void revealItem(item, ()=>{
                            void this.refresh();
                        });
                    }, 'secondary', 'refresh');
                    retry.dataset.operation = 'true';
                    retry.disabled = GH.operationCount > 0;
                    action.append(retry);
                    action.append(el('p', 'field-hint', 'Retry after resolving the problem. Python repeats every verification check.'));
                }
            } else {
                const due = item.unlock_at <= Date.now() / 1000;
                action.append(el('p', 'availability-note', due ? DUE_NOTE : LOCKED_NOTE));
                const check = button(due ? 'Check again' : 'Check availability', ()=>{
                    void this.check(item);
                }, 'secondary', 'refresh');
                check.dataset.operation = 'true';
                check.disabled = GH.operationCount > 0;
                action.append(check);
            }
            const details = technical();
            const diagnostics = el('dl');
            diagnostics.append(detailPair('Network', item.mode === 'simple' ? 'Legacy local timer' : 'drand Quicknet'), detailPair('Target round', item.target_round ? String(item.target_round) : 'Not applicable', true), detailPair('Verification', item.verification.replaceAll('_', ' ')), detailPair('Public signature cached', item.cached_release ? 'Yes · checked again on use' : 'No'), detailPair('Schema', item.schema, true), detailPair('Bundle', item.bundle_version ?? 'Legacy soft record', true));
            if (item.anchor_round) diagnostics.append(detailPair('Sealing anchor round', String(item.anchor_round), true));
            diagnostics.append(detailPair('Record revision', item.id.slice(0, 16), true));
            details.content.append(diagnostics);
            if (item.legacy_type !== 'text' && item.legacy_type !== 'large_file') details.content.append(el('p', 'muted', 'This older embedded entry is revealed as its stored text representation. It is not silently converted into a streaming file.'));
            const secondary = el('footer', 'inspector-secondary');
            const remove = button('Delete item…', ()=>{
                void confirmDelete(item, ()=>{
                    void this.refresh();
                });
            }, 'danger-quiet', 'trash');
            remove.dataset.operation = 'true';
            remove.disabled = GH.operationCount > 0;
            secondary.append(remove);
            const scroll = el('div', 'inspector-content');
            scroll.append(identity, release, metadata, action, details.element, secondary);
            this.inspector.append(top, scroll);
        }
        closeInspector() {
            this.inspectorOpen = false;
            this.renderInspector();
            if (this.selected) this.row(this.selected)?.focus();
        }
        async check(item) {
            try {
                const updated = await call('check_release', {
                    item_id: item.id
                });
                this.items = this.items.map((value)=>value.id === updated.id ? updated : value);
                await this.refresh();
                toast(canReveal(updated) ? 'Verified release material is available.' : [
                    'CORRUPTED',
                    'INTEGRITY_ERROR'
                ].includes(updated.state) ? 'Release checked. The earlier recovery failure still needs attention.' : 'Release material is not available yet. Your encrypted data remains in place.');
            } catch (error) {
                const value = failure(error);
                await this.refresh();
                if (this.selected === item.id && this.inspectorOpen) this.inspector.querySelector('.inspector-action')?.append(problemPanel(value));
                else toast(`${item.name}: ${value.title}.`);
            }
        }
        updateTimeLabels() {
            if (document.hidden) return;
            this.emptyDial?.set(Date.now() / 1000);
            const rows = new Map(Array.from(this.tableRegion.querySelectorAll('tr[data-item-id]')).map((row)=>[
                    row.dataset.itemId,
                    row
                ]));
            for (const item of this.view()){
                const row = rows.get(item.id);
                if (!row) continue;
                const state = displayedState(item);
                const stateNode = row.querySelector('.state-cell');
                row.setAttribute('aria-label', `${item.name}, ${item.type}, ${GH.STATE_LABELS[state]}, ${dateTime(item.unlock_at, true)}`);
                if (stateNode && !stateNode.querySelector(`.state-${state.toLowerCase()}`)) stateNode.replaceChildren(badge(state));
                const remaining = row.querySelector('.remaining');
                if (remaining) remaining.textContent = remainingTime(item.unlock_at);
            }
            const item = this.current();
            if (item) {
                const state = displayedState(item);
                const currentBadge = this.inspector.querySelector('.inspector-identity .status-badge');
                if (currentBadge && !currentBadge.classList.contains(`state-${state.toLowerCase()}`)) currentBadge.replaceWith(badge(state));
                const note = this.inspector.querySelector('.availability-note');
                if (note && !canReveal(item)) {
                    const due = item.unlock_at <= Date.now() / 1000;
                    note.textContent = due ? DUE_NOTE : LOCKED_NOTE;
                    const label = this.inspector.querySelector('.inspector-action button span');
                    if (label) label.textContent = due ? 'Check again' : 'Check availability';
                }
                const remaining = this.inspector.querySelector('.release-remaining');
                if (remaining) remaining.textContent = remainingTime(item.unlock_at);
            }
        }
        renderNetwork() {
            const state = this.settingsData?.network.state ?? 'not_checked';
            this.networkButton.querySelector('span:not(.status-dot)').textContent = state === 'reachable' ? 'Quicknet reachable' : state === 'unavailable' ? 'Network unavailable' : 'Quicknet · not checked';
            this.networkDot.className = `status-dot dot-${state === 'reachable' || state === 'unavailable' ? state : 'unknown'}`;
        }
        settings() {
            if (!this.settingsData) {
                void this.start();
                return;
            }
            openSettings(this.settingsData, (preferences, network)=>{
                this.preferences = {
                    ...preferences
                };
                this.settingsData.preferences = preferences;
                if ((network.checked_at ?? -Infinity) >= (this.settingsData.network.checked_at ?? -Infinity)) this.settingsData.network = network;
                this.renderNetwork();
                this.renderList();
            });
        }
        context(item, x, y) {
            const options = [
                {
                    label: 'Open details',
                    action: ()=>this.select(item.id, true)
                }
            ];
            if (canReveal(item) || [
                'CORRUPTED',
                'INTEGRITY_ERROR'
            ].includes(item.state)) options.push({
                label: canReveal(item) ? item.type === 'file' ? 'Recover file' : 'Reveal secret' : item.type === 'file' ? 'Retry recovery' : 'Retry reveal',
                action: ()=>{
                    void revealItem(item, ()=>{
                        void this.refresh();
                    });
                }
            });
            else if (item.state !== 'UNSUPPORTED') options.push({
                label: item.unlock_at <= Date.now() / 1000 ? 'Check again' : 'Check availability',
                action: ()=>{
                    void this.check(item);
                }
            });
            options.push({
                label: 'Delete item…',
                action: ()=>{
                    void confirmDelete(item, ()=>{
                        void this.refresh();
                    });
                },
                danger: true
            });
            this.openMenu(options, x, y, this.row(item.id));
        }
        openMenu(options, x, y, returnFocus) {
            this.menuCleanup?.();
            const menu = el('div', 'dropdown-menu');
            this.menu = menu;
            menu.setAttribute('role', 'menu');
            menu.setAttribute('aria-label', 'Vault actions');
            const close = ()=>{
                menu.remove();
                document.removeEventListener('pointerdown', outside);
                this.menu = null;
                this.menuCleanup = null;
                returnFocus?.focus();
            };
            const outside = (event)=>{
                if (!menu.contains(event.target)) close();
            };
            for (const option of options){
                const action = button(option.label, ()=>{
                    close();
                    option.action();
                }, option.danger ? 'menu-item danger-quiet' : 'menu-item');
                action.setAttribute('role', 'menuitem');
                menu.append(action);
            }
            document.body.append(menu);
            menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - menu.offsetWidth - 8))}px`;
            menu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - menu.offsetHeight - 8))}px`;
            menu.addEventListener('keydown', (event)=>{
                const buttons = Array.from(menu.querySelectorAll('button'));
                const index = buttons.indexOf(document.activeElement);
                if ([
                    'ArrowDown',
                    'ArrowUp',
                    'Home',
                    'End'
                ].includes(event.key)) {
                    event.preventDefault();
                    buttons[event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : (index + (event.key === 'ArrowDown' ? 1 : buttons.length - 1)) % buttons.length].focus();
                }
                if (event.key === 'Escape' || event.key === 'Tab') {
                    event.preventDefault();
                    event.stopPropagation();
                    close();
                }
            });
            document.addEventListener('pointerdown', outside);
            this.menuCleanup = close;
            menu.querySelector('button')?.focus();
        }
        palette() {
            const modal = new Modal('Command palette');
            const search = input('Find an action');
            search.setAttribute('aria-label', 'Find a command');
            const list = el('div', 'command-list');
            list.setAttribute('role', 'listbox');
            list.setAttribute('aria-label', 'Commands');
            let index = 0;
            const commands = [
                {
                    label: 'Create new lock',
                    shortcut: [
                        'Mod',
                        'N'
                    ],
                    action: ()=>this.create()
                },
                {
                    label: 'Lock a secret',
                    shortcut: [],
                    action: ()=>this.create('secret')
                },
                {
                    label: 'Lock a file',
                    shortcut: [],
                    action: ()=>this.create('file')
                },
                {
                    label: 'Search vault',
                    shortcut: [
                        '/'
                    ],
                    action: ()=>this.search.focus()
                },
                {
                    label: 'Show ready items',
                    shortcut: [],
                    action: ()=>{
                        this.preferences.filter = 'ready';
                        this.renderList();
                        this.savePreferences();
                    }
                },
                {
                    label: 'Show all items',
                    shortcut: [],
                    action: ()=>{
                        this.preferences.filter = 'all';
                        this.renderList();
                        this.savePreferences();
                    }
                },
                {
                    label: 'Refresh vault',
                    shortcut: [],
                    action: ()=>{
                        void this.refresh();
                    }
                },
                {
                    label: 'Open settings',
                    shortcut: [
                        'Mod',
                        ','
                    ],
                    action: ()=>this.settings()
                },
                {
                    label: 'Toggle compact mode',
                    shortcut: [],
                    action: ()=>{
                        this.preferences.density = this.preferences.density === 'compact' ? 'comfortable' : 'compact';
                        this.savePreferences();
                    }
                }
            ];
            let filtered = commands;
            const draw = ()=>{
                filtered = commands.filter((command)=>command.label.toLowerCase().includes(search.value.toLowerCase()));
                index = Math.min(index, Math.max(0, filtered.length - 1));
                list.replaceChildren();
                filtered.forEach((command, position)=>{
                    const option = button(command.label, ()=>{
                        modal.close();
                        command.action();
                    }, 'command-option');
                    option.id = `command-${position}`;
                    option.setAttribute('role', 'option');
                    option.setAttribute('aria-selected', String(position === index));
                    option.tabIndex = -1;
                    if (command.shortcut.length) option.append(keys(...command.shortcut));
                    list.append(option);
                });
                if (!filtered.length) list.append(el('p', 'muted', 'No matching commands'));
                search.setAttribute('aria-activedescendant', filtered.length ? `command-${index}` : '');
            };
            search.setAttribute('role', 'combobox');
            search.setAttribute('aria-expanded', 'true');
            search.setAttribute('aria-autocomplete', 'list');
            list.id = 'command-options';
            search.setAttribute('aria-controls', list.id);
            search.addEventListener('input', ()=>{
                index = 0;
                draw();
            });
            search.addEventListener('keydown', (event)=>{
                if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                    event.preventDefault();
                    index = (index + (event.key === 'ArrowDown' ? 1 : filtered.length - 1)) % Math.max(1, filtered.length);
                    draw();
                } else if (event.key === 'Enter' && filtered[index]) {
                    event.preventDefault();
                    modal.close();
                    filtered[index].action();
                }
            });
            const hints = el('div', 'palette-hints');
            for (const [combo, label] of [
                [
                    [
                        '↑',
                        '↓'
                    ],
                    'Navigate'
                ],
                [
                    [
                        'Enter'
                    ],
                    'Run'
                ],
                [
                    [
                        'Esc'
                    ],
                    'Close'
                ]
            ]){
                const hint = el('span');
                hint.append(keys(...combo), el('span', '', label));
                hints.append(hint);
            }
            modal.body.append(search, list);
            modal.footer.append(hints);
            draw();
            window.setTimeout(()=>search.focus(), 0);
        }
        keyboard(event) {
            if (GH.currentModal || this.menu) return;
            const editing = [
                'INPUT',
                'TEXTAREA',
                'SELECT'
            ].includes(event.target.tagName);
            const modifier = event.ctrlKey || event.metaKey;
            if (modifier && event.key.toLowerCase() === 'n') {
                event.preventDefault();
                if (!GH.operationCount) this.create();
            } else if (modifier && event.key.toLowerCase() === 'k') {
                event.preventDefault();
                this.palette();
            } else if (modifier && event.key === ',') {
                event.preventDefault();
                this.settings();
            } else if (event.key === '/' && !editing) {
                event.preventDefault();
                this.search.focus();
            } else if (event.key === 'Escape') {
                if (this.search === event.target && this.query) {
                    this.search.value = '';
                    this.query = '';
                    this.renderList();
                } else this.closeInspector();
            }
        }
    }
    GH.VaultApplication = VaultApplication;
    const application = new VaultApplication();
    if (window.pywebview?.api) void application.start();
    else {
        let started = false;
        window.addEventListener('pywebviewready', ()=>{
            if (!started) {
                started = true;
                void application.start();
            }
        });
        window.setTimeout(()=>{
            if (!started) {
                started = true;
                void application.start();
            }
        }, 8000);
    }
})(GH || (GH = {}));
var GH;


//# sourceURL=gods-hands-ui.ts