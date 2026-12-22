namespace GH {
  export type ItemState = 'LOCKED' | 'AVAILABLE_SOON' | 'TIME_REACHED' | 'WAITING_FOR_RELEASE' | 'READY' | 'REVEALING' | 'REVEALED' | 'NETWORK_ERROR' | 'INTEGRITY_ERROR' | 'CORRUPTED' | 'UNSUPPORTED';
  export type Filter = 'all' | 'locked' | 'ready' | 'secrets' | 'files';
  export interface Item {
    id: string; name: string; type: 'secret' | 'file'; legacy_type: string;
    state: ItemState; unlock_at: number; target_round: number | null;
    filename: string | null; size: number | null; mode: string; schema: string;
    bundle_version: string | null; anchor_round: number | null;
    cached_release: boolean; verification: string;
  }
  export interface Preferences {
    theme: 'system' | 'dark' | 'light'; density: 'comfortable' | 'compact';
    sort: 'time' | 'name' | 'type' | 'state'; descending: boolean; filter: Filter; hide_after: 15 | 30 | 60;
  }
  export interface Network { state: 'not_checked' | 'reachable' | 'unavailable'; checked_at: number | null; round: number | null; verification?: string; }
  export interface VaultSnapshot { items: Item[]; now: number; network: Network; }
  export interface Settings {
    version: string; release_stage: string; preferences: Preferences; vault_path: string;
    schema: string; network: Network; relays: string[]; chain_hash: string; clipboard: string; memory: string;
  }
  export interface Problem { code: string; title: string; message: string; safety: string; action: string; diagnostic: string; }
  export interface TimePreview { token: string; requested_at: number; estimated_after: number; estimated_round: number; expires_in: number; is_estimate: boolean; }
  export interface SelectedFile { token: string; filename: string; size: number; }
  export interface RevealHandle { token: string; expires_in: number; item_id: string; }
  export interface APIResult<T = unknown> { ok: boolean; data?: T; error?: Problem; job_id?: string; pending?: boolean; }
  export interface NativeAPI {
    submit(operation: string, payload: Record<string, unknown>): Promise<APIResult>;
    poll(job: string): Promise<APIResult>;
    forget_secret(token: string): Promise<APIResult>;
  }
  export interface HostWindow extends Window { pywebview?: { api: NativeAPI }; }
  export const STATE_LABELS: Record<ItemState, string> = {
    LOCKED: 'Locked', AVAILABLE_SOON: 'Available soon', TIME_REACHED: 'Time reached',
    WAITING_FOR_RELEASE: 'Waiting for release', READY: 'Ready', REVEALING: 'Revealing',
    REVEALED: 'Revealed', NETWORK_ERROR: 'Network unavailable', INTEGRITY_ERROR: 'Cannot verify',
    CORRUPTED: 'Damaged or missing', UNSUPPORTED: 'Unsupported',
  };
  export const defaults: Preferences = { theme: 'dark', density: 'comfortable', sort: 'time', descending: false, filter: 'all', hide_after: 30 };
  export function displayedState(item: Item, now = Date.now() / 1000): ItemState {
    // This presentation-only transition can NEVER manufacture a Ready state.
    if (['LOCKED', 'AVAILABLE_SOON'].includes(item.state)) {
      const remaining = item.unlock_at - now;
      return remaining <= 0 ? 'TIME_REACHED' : remaining <= 300 ? 'AVAILABLE_SOON' : 'LOCKED';
    }
    return item.state;
  }
  export function canReveal(item: Item): boolean { return ['READY', 'REVEALED'].includes(item.state); }
  export function durationMilliseconds(value: string): number | null {
    const match = value.match(/^\s*(\d+(?:\.\d+)?)\s*([mhdw])\s*$/i);
    if (!match) return null;
    const units: Record<string, number> = { m: 60000, h: 3600000, d: 86400000, w: 604800000 };
    const amount = Number(match[1]) * (units[match[2].toLowerCase()] ?? 0);
    // Calendar preview only; Python still enforces the permitted duration and final round.
    return amount >= 1000 && Number.isFinite(new Date(Date.now() + amount).getTime()) ? amount : null;
  }
  export function dateTime(timestamp: number, exact = false, now = Date.now() / 1000): string {
    // Leave the year out only when it is the current one: "Sep 20" must never mean 2029.
    const year = exact || new Date(timestamp * 1000).getFullYear() !== new Date(now * 1000).getFullYear();
    return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: year ? 'numeric' : undefined,
      hour: 'numeric', minute: '2-digit', timeZoneName: exact ? 'short' : undefined }).format(new Date(timestamp * 1000));
  }
  export function dateOnly(timestamp: number): string {
    return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(timestamp * 1000));
  }
  export function timeOnly(timestamp: number): string {
    return new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }).format(new Date(timestamp * 1000));
  }
  export function remainingTime(timestamp: number, now = Date.now() / 1000): string {
    const seconds = Math.max(0, timestamp - now);
    if (seconds <= 0) return 'Release time reached';
    if (seconds < 60) return 'Less than a minute';
    if (seconds < 3600) return `${Math.ceil(seconds / 60)} min remaining`;
    if (seconds < 86400) { const minutes = Math.ceil(seconds / 60); return `${Math.floor(minutes / 60)}h ${minutes % 60}m remaining`; }
    const days = Math.ceil(seconds / 86400); return `${days} ${days === 1 ? 'day' : 'days'} remaining`;
  }
  export const MAX_NAME = 128;
  // A filename is offered as the lock's name, so shorten it to fit and keep its extension.
  export function fitName(filename: string): string {
    const characters = Array.from(filename); if (characters.length <= MAX_NAME) return filename;
    const extension = Array.from(filename.match(/\.[^.\s]{1,15}$/)?.[0] ?? '');
    return [...characters.slice(0, MAX_NAME - 1 - extension.length), '…', ...extension].join('');
  }
  // Controls that reorder or hide text could make a name read as another one. Show them instead.
  export function visibleText(text: string): string {
    return text.replace(/[\u200B\u2060\u2066-\u2069\u202A-\u202E\uFEFF]/g, '\uFFFD');
  }
  export function sizeText(bytes: number | null): string {
    if (bytes === null) return 'Size not recorded';
    if (bytes < 1024) return `${bytes} B`;
    const power = Math.min(4, Math.floor(Math.log(bytes) / Math.log(1024)));
    return `${(bytes / 1024 ** power).toFixed(power === 1 ? 0 : 1)} ${['B', 'KB', 'MB', 'GB', 'TB'][power]}`;
  }
  export function visibleItems(items: Item[], query: string, preferences: Preferences): Item[] {
    const search = query.trim().toLocaleLowerCase();
    return items.filter(item => {
      const state = displayedState(item);
      if (search && !item.name.toLocaleLowerCase().includes(search)) return false;
      if (preferences.filter === 'secrets') return item.type === 'secret';
      if (preferences.filter === 'files') return item.type === 'file';
      if (preferences.filter === 'ready') return canReveal(item);
      if (preferences.filter === 'locked') return ['LOCKED', 'AVAILABLE_SOON', 'TIME_REACHED', 'WAITING_FOR_RELEASE'].includes(state);
      return true;
    }).sort((a, b) => {
      const values = preferences.sort === 'time' ? a.unlock_at - b.unlock_at
        : preferences.sort === 'name' ? a.name.localeCompare(b.name)
        : preferences.sort === 'type' ? a.type.localeCompare(b.type)
        : STATE_LABELS[displayedState(a)].localeCompare(STATE_LABELS[displayedState(b)]);
      return (values || a.name.localeCompare(b.name)) * (preferences.descending ? -1 : 1);
    });
  }
}
