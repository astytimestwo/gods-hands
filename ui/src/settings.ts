namespace GH {
  export function openSettings(settings: Settings, onSaved: (preferences: Preferences, network: Network) => void): void {
    const modal = new Modal('Settings', 'A local utility, with a small footprint.');
    const preferences = { ...settings.preferences }; let network = { ...settings.network }; let saved = settings.preferences;
    // Network diagnostics remain current even when Settings is dismissed with Esc/X.
    modal.onClose(() => onSaved(saved, network));
    const appearance = el('section', 'settings-section appearance'); appearance.append(el('h3', 'section-label', 'Appearance'));
    const theme = select([['system', 'System'], ['dark', 'Dark'], ['light', 'Light']], preferences.theme);
    const density = select([['comfortable', 'Comfortable'], ['compact', 'Compact']], preferences.density);
    const timeout = select([['15', '15 seconds'], ['30', '30 seconds'], ['60', '1 minute']], String(preferences.hide_after));
    appearance.append(field('Theme', theme), field('List density', density), field('Expire secret views after', timeout, 'Also cleared when dismissed or when the window loses focus.'));
    const networkSection = el('section', 'settings-section'); networkSection.append(el('h3', 'section-label', 'Network & verification'));
    const networkResult = el('div'); const check = button('Check Quicknet', () => {
      check.disabled = true; networkResult.textContent = 'Contacting and verifying relay responses…';
      void call<Network>('network_status').then(value => { network = value; drawNetwork(); if (!modal.root.isConnected) onSaved(saved, network); }).catch(error => networkResult.replaceChildren(problemPanel(failure(error)))).finally(() => { check.disabled = false; if (document.activeElement === document.body && modal.root.isConnected) check.focus(); });
    }, 'secondary', 'refresh');
    const drawNetwork = () => {
      networkResult.replaceChildren(el('p', 'network-result', network.state === 'reachable' ? 'Quicknet reachable · verified' : network.state === 'unavailable' ? 'Network unavailable' : 'Not checked this session'));
      if (network.checked_at) networkResult.append(el('p', 'muted', `Last checked ${dateTime(network.checked_at, true)}`));
      if (network.verification) networkResult.append(el('p', 'muted', network.verification));
      if (network.round) networkResult.append(detailPair('Latest corroborated round', String(network.round), true));
    };
    drawNetwork(); const diagnostics = technical('Network details');
    diagnostics.content.append(el('p', 'muted', 'Only public Quicknet round requests leave Python. The interface never uploads vault contents.'));
    for (const relay of settings.relays) diagnostics.content.append(el('p', 'mono wrap', relay));
    diagnostics.content.append(detailPair('Pinned chain', settings.chain_hash, true));
    networkSection.append(networkResult, check, diagnostics.element);
    const privacy = el('section', 'settings-section'); privacy.append(el('h3', 'section-label', 'Storage & privacy'), el('p', 'vault-location mono wrap', settings.vault_path), el('p', 'muted', 'Use a local filesystem, not a cloud-synced folder or network share. Back up the complete vault directory with no writers running.'), el('p', 'muted', settings.clipboard), el('p', 'muted', settings.memory));
    const about = el('section', 'settings-section'); about.append(el('h3', 'section-label', 'About'), el('p', '', `God’s Hands ${settings.version} · ${settings.schema}`), el('p', 'alpha-note', settings.release_stage), el('p', 'muted', 'Keep separate backups of irreplaceable data. Device metadata checks are not hardware-backed protection.'));
    const errors = el('div'); modal.body.append(appearance, networkSection, privacy, about, errors);
    const save = button('Save settings', () => {
      preferences.theme = theme.value as Preferences['theme']; preferences.density = density.value as Preferences['density']; preferences.hide_after = Number(timeout.value) as Preferences['hide_after'];
      save.disabled = true; modal.busy(true);
      void call<Preferences>('set_preferences', { preferences }).then(value => { saved = value; applyPreferences(value); modal.busy(false); modal.close(); toast('Settings saved on this device.'); }).catch(error => errors.replaceChildren(problemPanel(failure(error)))).finally(() => { save.disabled = false; modal.busy(false); });
    }, 'primary');
    modal.footer.append(button('Close', () => modal.close(), 'quiet'), save);
  }
}
