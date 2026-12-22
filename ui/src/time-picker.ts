namespace GH {
  const PRESET_DURATIONS: Record<string, string> = { '10m': '10 minutes', '1h': '1 hour', '3d': '3 days', '1w': '1 week' };
  export class TimePicker {
    readonly element = el('section', 'time-picker'); private mode: 'duration' | 'exact' = 'duration';
    private duration = input('10m, 2h, 3d or 2w'); private exact = input('', 'datetime-local');
    private explanation = el('p', 'time-resolved'); private presets = el('div', 'time-presets');
    private exactWrap: HTMLElement; private durationWrap: HTMLElement; private choice = '1 hour';
    constructor() {
      this.presets.setAttribute('role', 'group'); this.presets.setAttribute('aria-label', 'Available after');
      this.duration.value = '1h'; this.exact.step = '60'; this.exact.min = this.localValue(new Date(Date.now() + 60000));
      this.durationWrap = field('Duration', this.duration, 'm minutes · h hours · d days · w weeks');
      this.exactWrap = field('Exact date and time', this.exact, `Your timezone: ${Intl.DateTimeFormat().resolvedOptions().timeZone}`); this.exactWrap.hidden = true;
      const options: [string, () => void][] = [
        ['10 minutes', () => this.chooseDuration('10m')], ['1 hour', () => this.chooseDuration('1h')],
        ['Tonight', () => this.chooseDate(0, 20, 'Tonight')], ['Tomorrow', () => this.chooseDate(1, 9, 'Tomorrow')],
        ['3 days', () => this.chooseDuration('3d')], ['1 week', () => this.chooseDuration('1w')],
        ['Exact time…', () => { this.mode = 'exact'; this.choice = 'Exact time…'; this.exact.value ||= this.localValue(new Date(Date.now() + 86400000)); this.update(); this.exact.focus(); }],
      ];
      for (const [label, action] of options) this.presets.append(button(label, action, 'preset'));
      this.element.append(el('h3', 'group-label', 'Available after'), this.presets, this.durationWrap, this.exactWrap, this.explanation);
      this.duration.addEventListener('input', () => { this.choice = PRESET_DURATIONS[this.duration.value] ?? ''; this.update(); });
      this.exact.addEventListener('input', () => { this.choice = 'Exact time…'; this.update(); }); this.update();
    }
    private localValue(date: Date): string { const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60000); return shifted.toISOString().slice(0, 16); }
    private chooseDuration(value: string): void { this.mode = 'duration'; this.choice = PRESET_DURATIONS[value]; this.duration.value = value; this.update(); }
    private chooseDate(days: number, hour: number, label: string): void { const date = new Date(); date.setDate(date.getDate() + days); date.setHours(hour, 0, 0, 0); if (date.getTime() <= Date.now()) date.setDate(date.getDate() + 1); this.mode = 'exact'; this.choice = label; this.exact.value = this.localValue(date); this.update(); }
    private update(): void {
      this.exactWrap.hidden = this.mode !== 'exact'; this.durationWrap.hidden = this.mode !== 'duration';
      for (const child of Array.from(this.presets.children)) child.setAttribute('aria-pressed', String(child.textContent === this.choice));
      const request = this.request(false);
      if (!request) { this.explanation.textContent = 'Choose a future time to see the resolved date'; return; }
      let at: number;
      if (request.kind === 'exact') at = new Date(request.value).getTime();
      else at = Date.now() + durationMilliseconds(request.value)!;
      this.explanation.textContent = `Requested ${dateTime(at / 1000, true)}`;
    }
    request(throwOnError = true): { kind: string; value: string } | null {
      let valid = true; let value = this.duration.value;
      if (this.mode === 'exact') {
        const date = new Date(this.exact.value); valid = Number.isFinite(date.getTime()) && date.getTime() > Date.now() && this.localValue(date) === this.exact.value;
        if (valid) value = date.toISOString();
      } else valid = durationMilliseconds(value) !== null;
      if (!valid) { if (throwOnError) throw new ServiceFailure(localProblem('INVALID_TIME', 'Choose a valid future time', 'Use 10m, 2h, 3d or an exact local date. A daylight-saving time that does not exist cannot be used.')); return null; }
      return { kind: this.mode, value };
    }
  }
}
