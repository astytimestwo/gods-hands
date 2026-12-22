namespace GH {
  // onChanged receives the new item's name once it is sealed, or nothing after a failure.
  export function openNewLock(taken: string[], onChanged: (sealed?: string) => void, initial: 'secret' | 'file' = 'secret', dropped?: SelectedFile): void {
    const modal = new Modal('New lock');
    let kind = initial; let selectedFile = dropped ?? null; let preview: TimePreview | null = null; let previewExpires = 0;
    const form = el('div', 'creation-form'); const review = el('div', 'lock-review'); review.hidden = true;
    const typeButtons = el('div', 'type-choices'); typeButtons.setAttribute('role', 'group'); typeButtons.setAttribute('aria-label', 'Content type');
    const name = input('Give it a name'); name.maxLength = MAX_NAME;
    const secret = el('textarea', 'input secret-text'); secret.rows = 3; secret.autocomplete = 'off'; secret.spellcheck = false;
    secret.setAttribute('autocapitalize', 'off'); secret.setAttribute('data-private', 'true'); secret.setAttribute('aria-label', 'Secret, hidden by default');
    const secretWrap = el('div', 'secret-input masked'); let shown = false;
    const toggle = button('Show', () => { shown = !shown; secretWrap.classList.toggle('masked', !shown); toggle.querySelector('span')!.textContent = shown ? 'Hide' : 'Show'; toggle.setAttribute('aria-pressed', String(shown)); secret.focus(); }, 'text-button', 'eye');
    toggle.setAttribute('aria-label', 'Show or hide secret'); toggle.setAttribute('aria-pressed', 'false');
    secretWrap.append(secret, toggle); const secretField = field('Secret', secretWrap, 'Stays on this device. Cleared when you submit or close.');
    secret.id = 'new-lock-secret'; secretField.querySelector('label')!.htmlFor = secret.id;
    const picker = new TimePicker(); const fileField = el('div', 'file-field');
    const errors = el('div', 'inline-errors'); const progress = el('div', 'operation-message'); progress.setAttribute('role', 'status');
    const switchKind = (value: 'secret' | 'file') => {
      if (kind !== value) secret.value = '';
      kind = value; secretField.hidden = kind !== 'secret'; fileField.hidden = kind !== 'file';
      for (const child of Array.from(typeButtons.children)) child.setAttribute('aria-pressed', String(child.getAttribute('data-type') === kind));
    };
    for (const value of ['secret', 'file'] as const) {
      const title = value === 'secret' ? 'Secret' : 'File';
      const choice = button(title, () => switchKind(value), 'type-choice', value === 'secret' ? 'note' : 'file'); choice.dataset.type = value; choice.setAttribute('aria-label', title);
      choice.append(el('span', 'choice-hint', value === 'secret' ? 'Text you type here' : 'A file on this device')); typeButtons.append(choice);
    }
    const drawFile = () => {
      fileField.replaceChildren();
      const zone = el('div', 'drop-zone'); zone.setAttribute('role', 'group'); zone.setAttribute('aria-label', 'Drop a local file here');
      const tile = el('span', 'type-icon'); tile.append(icon(selectedFile ? 'file' : 'upload')); zone.append(tile);
      const description = el('div', 'drop-description');
      description.append(el('strong', '', selectedFile?.filename ?? 'Drop a file here'), el('span', 'muted', selectedFile ? sizeText(selectedFile.size) : 'or choose one from your computer'));
      const choose = button(selectedFile ? 'Change' : 'Choose file', () => {
        choose.disabled = true;
        void call<SelectedFile | null>('pick_file').then(value => { if (value && modal.root.isConnected) { selectedFile = value; if (!name.value) name.value = fitName(value.filename); drawFile(); } }).catch(error => errors.replaceChildren(problemPanel(failure(error)))).finally(() => { choose.disabled = false; });
      });
      zone.append(description, choose); fileField.append(zone, el('p', 'source-note', 'The source file remains untouched. Locking does not delete the original.'));
    };
    const onDrop = (event: Event) => {
      const detail = (event as CustomEvent<{ file?: SelectedFile; error?: string }>).detail;
      if (detail.file && !review.hidden) { toast('Go back to change the selected file.'); return; }
      if (detail.file) { selectedFile = detail.file; switchKind('file'); if (!name.value) name.value = fitName(detail.file.filename); drawFile(); }
      else if (detail.error) toast(detail.error);
    };
    window.addEventListener('gh-file-selected', onDrop); modal.onClose(() => { secret.value = ''; window.removeEventListener('gh-file-selected', onDrop); });
    const setBusy = (busy: boolean, message = '') => {
      modal.busy(busy); progress.textContent = message; progress.classList.toggle('working', busy);
      for (const control of Array.from(modal.panel.querySelectorAll<HTMLButtonElement | HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>('button,input,textarea,select'))) control.disabled = busy;
    };
    const drawFormFooter = () => {
      modal.footer.replaceChildren(button('Cancel', () => modal.close(), 'quiet'), button('Review lock', () => { void reviewLock(); }, 'primary', 'arrow'));
    };
    const back = () => { review.hidden = true; form.hidden = false; drawFormFooter(); name.focus(); };
    const reviewLock = async () => {
      errors.replaceChildren();
      try {
        if (!name.value.trim()) { name.focus(); throw new ServiceFailure(localProblem('NAME_REQUIRED', 'Give this lock a name', 'Use a short name you will recognize later.')); }
        if (taken.includes(name.value.trim())) { name.focus(); throw new ServiceFailure(localProblem('NAME_TAKEN', 'That name is already used', 'Each item in the vault needs its own name.')); }
        if (kind === 'secret' && !secret.value) { secret.focus(); throw new ServiceFailure(localProblem('EMPTY_SECRET', 'Enter a secret', 'The secret cannot be empty.')); }
        if (kind === 'file' && !selectedFile) throw new ServiceFailure(localProblem('FILE_REQUIRED', 'Choose a file', 'Use the native picker or drop a local file here.'));
        const request = picker.request(); if (!request) return;
        setBusy(true, 'Resolving your chosen time…');
        preview = await call<TimePreview>('preview_time', request); previewExpires = Date.now() + preview.expires_in * 1000;
        form.hidden = true; review.hidden = false; review.replaceChildren();
        const identity = el('div', 'review-identity'); const tile = el('span', 'type-icon'); tile.append(icon(kind === 'secret' ? 'note' : 'file'));
        const names = el('div', 'review-names'); names.append(el('h3', '', name.value.trim()), el('span', 'muted', kind === 'secret' ? 'Secret' : 'File')); identity.append(tile, names);
        // The time being set gets the dial, its hands at the estimated release.
        const time = el('div', 'review-time'); const face = dial(56, `Available after ${timeOnly(preview.estimated_after)}`, false); face.set(preview.estimated_after);
        const when = el('div', 'release-when'); when.append(el('p', 'release-label', 'Available after · estimate'), el('p', 'release-date', dateOnly(preview.estimated_after)), el('p', 'release-time', timeOnly(preview.estimated_after)));
        time.append(face.element, when);
        review.append(identity, time, el('p', 'muted', 'The exact available-after time is confirmed after sealing. Quicknet adds a safety margin to your chosen time.'));
        if (selectedFile && kind === 'file') review.append(el('p', 'source-note', `${selectedFile.filename} · ${sizeText(selectedFile.size)}. The original stays untouched.`));
        const details = technical(); details.content.append(detailPair('Requested time', dateTime(preview.requested_at, true)), detailPair('Estimated Quicknet round', String(preview.estimated_round), true), el('p', 'muted', 'Python verifies and selects the final round. This preview has not contacted the network.'));
        review.append(details.element);
        modal.footer.replaceChildren(button('Back', back, 'quiet'), button(`Lock ${kind}`, () => { void seal(); }, 'primary', 'lock'));
        modal.footer.querySelector<HTMLButtonElement>('button.primary')?.focus();
      } catch (error) { errors.replaceChildren(problemPanel(failure(error))); }
      finally { setBusy(false); }
    };
    const seal = async () => {
      if (!preview) return;
      if (Date.now() >= previewExpires) { back(); errors.replaceChildren(problemPanel(localProblem('EXPIRED', 'Refresh the time summary', 'Review the lock again before sealing.'))); return; }
      errors.replaceChildren(); setBusy(true, 'Sealing locally · encryption and verified network checks may take a moment.');
      try {
        let result: { name: string; unlock_timestamp: number };
        if (kind === 'secret') {
          const request = { name: name.value, secret: secret.value, time_token: preview.token }; secret.value = '';
          result = await call('create_secret_lock', request);
        } else result = await call('create_file_lock', { name: name.value, file_token: selectedFile!.token, time_token: preview.token });
        setBusy(false); modal.close(); toast(`Sealed. Available after ${dateTime(result.unlock_timestamp, true)}.`); onChanged(result.name);
      } catch (error) {
        setBusy(false); back(); selectedFile = null; drawFile(); errors.replaceChildren(problemPanel(failure(error)));
        if (kind === 'secret') errors.append(el('p', 'muted', 'The entered secret was cleared after submission. Refresh the vault before retrying.'));
        onChanged();
      }
    };
    form.addEventListener('keydown', event => { if (event.key === 'Enter' && !event.isComposing && event.target instanceof HTMLInputElement) { event.preventDefault(); void reviewLock(); } });
    modal.guard(() => Boolean(name.value.trim() || secret.value || selectedFile));
    form.append(typeButtons, field('Name', name), secretField, fileField, picker.element);
    modal.body.append(errors, form, review, progress); drawFile(); switchKind(initial); drawFormFooter();
    if (dropped && !name.value) name.value = fitName(dropped.filename);
    window.setTimeout(() => name.focus(), 0);
  }
}
