namespace GH {
  export async function revealItem(item: Item, onChanged: () => void): Promise<void> {
    if (item.type === 'file') {
      const modal = new Modal('File recovery', item.name); modal.busy(true);
      const progress = el('p', 'operation-message', 'Choose a destination in the save dialog. Then verification, decryption and saving run locally.'); progress.setAttribute('role', 'status');
      modal.body.append(progress, el('p', 'muted', 'Existing files will not be overwritten. The encrypted vault copy remains.'));
      const close = button('Close', () => modal.close()); close.disabled = true; modal.footer.append(close);
      try {
        const result = await call<{ cancelled: boolean; filename?: string }>('recover_file', { item_id: item.id });
        modal.busy(false); modal.close();
        if (!result.cancelled) { toast(`Recovered ${result.filename}. The encrypted vault copy remains.`); onChanged(); }
      } catch (error) { modal.busy(false); close.disabled = false; progress.remove(); modal.body.append(problemPanel(failure(error))); close.focus(); onChanged(); }
      return;
    }
    const modal = new Modal(item.name, 'Secret'); let handle: RevealHandle | null = null; let revoked = false; let expiry = 0;
    const content = el('div', 'reveal-content'); const text = el('textarea', 'input revealed-text'); text.readOnly = true; text.rows = 4; text.setAttribute('aria-label', 'Revealed secret'); text.setAttribute('data-private', 'true'); text.hidden = true;
    const masked = el('div', 'reveal-mask', '••••••••••••'); masked.setAttribute('role', 'img'); masked.setAttribute('aria-label', 'Secret hidden');
    const hint = el('p', 'muted', 'Verifying and revealing locally…'); hint.setAttribute('role', 'status'); const errors = el('div');
    const actions = el('div', 'reveal-actions'); const show = button('Show', () => { void toggleShow(); }, 'secondary', 'eye'); const copy = button('Copy', () => { void copyValue(); }, 'secondary', 'copy');
    show.disabled = true; copy.disabled = true; actions.append(show, copy); content.append(masked, text, actions, hint, errors); modal.body.append(content);
    modal.footer.append(el('p', 'privacy-note', 'Clipboard history may retain copies. No automatic clipboard clearing.'), button('Done', () => modal.close(), 'primary'));
    const clear = () => { revoked = true; text.value = ''; text.hidden = true; window.clearTimeout(expiry); if (handle) forgetSecret(handle.token); handle = null; };
    const onBlur = () => { clear(); modal.close(); toast('Secret hidden when the window lost focus.'); };
    window.addEventListener('blur', onBlur); modal.onClose(() => { clear(); window.removeEventListener('blur', onBlur); });
    const read = async (): Promise<{ secret: string } | null> => {
      if (!handle || revoked) return null;
      const value = await call<{ secret: string }>('read_secret', { token: handle.token });
      if (revoked || !modal.root.isConnected) { value.secret = ''; return null; }
      return value;
    };
    const toggleShow = async () => {
      if (!text.hidden) { text.value = ''; text.hidden = true; masked.hidden = false; show.querySelector('span')!.textContent = 'Show'; show.setAttribute('aria-pressed', 'false'); return; }
      show.disabled = true;
      try { const value = await read(); if (value) { text.value = value.secret; value.secret = ''; text.hidden = false; masked.hidden = true; show.querySelector('span')!.textContent = 'Hide'; show.setAttribute('aria-pressed', 'true'); } }
      catch (error) { errors.replaceChildren(problemPanel(failure(error))); }
      finally { show.disabled = false; if (document.activeElement === document.body && modal.root.isConnected) show.focus(); }
    };
    const copyValue = async () => {
      copy.disabled = true;
      let value: { secret: string } | null = null;
      try {
        value = await read(); if (!value) return;
        if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value.secret);
        else {
          const temporary = el('textarea', 'clipboard-helper'); temporary.value = value.secret; document.body.append(temporary); temporary.select();
          try { if (!document.execCommand('copy')) throw new Error('clipboard unavailable'); }
          finally { temporary.value = ''; temporary.remove(); copy.focus(); }
        }
        toast('Copied. Clipboard managers and sync may retain this value.');
      } catch { errors.replaceChildren(problemPanel(localProblem('CLIPBOARD_UNAVAILABLE', 'Clipboard is unavailable', 'Show the secret and copy it manually in this desktop environment.'))); }
      finally { if (value) value.secret = ''; copy.disabled = false; }
    };
    try {
      const result = await call<RevealHandle>('reveal_secret', { item_id: item.id });
      if (revoked || !modal.root.isConnected) { forgetSecret(result.token); return; }
      handle = result; hint.textContent = `Hidden by default. This view expires in ${result.expires_in} seconds or when you leave this window.`;
      show.disabled = false; copy.disabled = false; show.setAttribute('aria-pressed', 'false'); show.focus();
      expiry = window.setTimeout(() => { clear(); modal.close(); toast('The secret view expired. Reveal it again when needed.'); }, result.expires_in * 1000); onChanged();
    } catch (error) { hint.textContent = ''; errors.replaceChildren(problemPanel(failure(error))); onChanged(); }
  }
  export async function confirmDelete(item: Item, onChanged: () => void): Promise<void> {
    try {
      const request = await call<{ token: string; name: string }>('prepare_delete', { item_id: item.id });
      const modal = new Modal(`Delete “${request.name}”?`, 'Permanent action');
      modal.body.append(el('p', '', 'This removes the local encrypted item. It cannot be recovered through God’s Hands afterward.'), el('p', 'muted', 'Original source files are not deleted.'));
      const errors = el('div'); modal.body.append(errors);
      const remove = button('Delete', () => {
        remove.disabled = true; cancel.disabled = true; modal.busy(true);
        void call('delete_item', { token: request.token, confirmed: true }).then(() => {
          modal.busy(false); modal.close(); toast('Encrypted item removed.'); onChanged();
        }).catch(error => { modal.busy(false); remove.disabled = true; cancel.disabled = false; errors.replaceChildren(problemPanel(failure(error))); onChanged(); });
      }, 'danger');
      const cancel = button('Cancel', () => modal.close(), 'secondary'); modal.footer.append(cancel, remove); window.setTimeout(() => cancel.focus(), 0);
    } catch (error) { const modal = new Modal('Could not prepare deletion'); modal.body.append(problemPanel(failure(error))); }
  }
}
