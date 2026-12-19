import {
  DEFAULT_SHAPING,
  TRAFFIC_PRIORITIES,
  UPLOAD_RATE_UNITS,
  uploadRateBits,
  uploadRateValue,
  type ShapingDefaults,
  type UploadRateUnit,
  type TrafficPriority,
} from './upload-shaping';
import type { Preferences } from './protocol';

export function setupShapingDefaults(panel: Element, prefs: Preferences) {
  const defaults = prefs.shapingDefaults || DEFAULT_SHAPING;
  const box = document.createElement('fieldset');
  box.id = 'shapingDefaults';
  box.className = 'shaping-defaults';
  const legend = document.createElement('legend');
  legend.textContent = 'Limit and priority defaults';
  box.append(legend);
  const priorityLabel = document.createElement('label');
  priorityLabel.textContent = 'Priority';
  const priority = document.createElement('select');
  priority.id = 'defaultPriority';
  priority.setAttribute('aria-label', 'Default priority');
  for (const p of TRAFFIC_PRIORITIES) priority.add(new Option(p[0].toUpperCase() + p.slice(1), p));
  priority.value = defaults.priority;
  priorityLabel.append(priority);
  box.append(priorityLabel);
  const message = document.createElement('span');
  message.id = 'shapingDefaultsStatus';
  message.setAttribute('role', 'status');
  const unitLabel = document.createElement('label');
  unitLabel.textContent = 'Default UL/DL unit';
  const shared = document.createElement('select');
  shared.id = 'defaultLimitUnit';
  for (const unit of UPLOAD_RATE_UNITS) shared.add(new Option(unit, unit));
  shared.add(new Option('Separate', 'separate'));
  shared.value = defaults.uploadUnit === defaults.downloadUnit ? defaults.uploadUnit : 'separate';
  unitLabel.append(shared);
  box.append(unitLabel);

  function rate(direction: 'upload' | 'download', label: string) {
    const row = document.createElement('div');
    row.className = 'default-limit';
    const name = document.createElement('label');
    name.textContent = label;
    const input = document.createElement('input');
    input.id = direction === 'upload' ? 'defaultUploadLimit' : 'defaultDownloadLimit';
    input.type = 'text';
    input.inputMode = 'decimal';
    input.setAttribute('aria-label', `Default ${label}`);
    name.htmlFor = input.id;
    const units = document.createElement('select');
    units.setAttribute('aria-label', `Default ${label} units`);
    for (const unit of UPLOAD_RATE_UNITS) units.add(new Option(unit, unit));
    const suffix = document.createElement('span');
    suffix.id = input.id + 'Unit';
    input.setAttribute('aria-describedby', suffix.id);
    let unit = direction === 'upload' ? defaults.uploadUnit : defaults.downloadUnit;
    function read() {
      try {
        return { bits: uploadRateBits(input.value, unit), unit };
      } catch (error) {
        input.focus();
        throw error;
      }
    }
    function show(bits: number, next: UploadRateUnit) {
      input.value = uploadRateValue(bits, next);
      unit = next;
      units.value = unit;
      suffix.textContent = unit;
      units.hidden = shared.value !== 'separate';
      suffix.hidden = !units.hidden;
    }
    show(direction === 'upload' ? defaults.uploadBits : defaults.downloadBits, unit);
    units.onchange = () => {
      try {
        show(read().bits, units.value as UploadRateUnit);
      } catch (e) {
        units.value = unit;
        message.textContent = String(e instanceof Error ? e.message : e);
      }
    };
    row.append(name, input, units, suffix);
    box.append(row);
    return { read, show };
  }
  const upload = rate('upload', 'UL limit'),
    download = rate('download', 'DL limit');
  let previous = shared.value;
  shared.onchange = () => {
    try {
      // Validate both drafts before converting either. Switching units never changes a cap.
      const u = upload.read(),
        d = download.read();
      const unit = shared.value === 'separate' ? undefined : (shared.value as UploadRateUnit);
      upload.show(u.bits, unit ?? u.unit);
      download.show(d.bits, unit ?? d.unit);
      previous = shared.value;
    } catch (e) {
      shared.value = previous;
      message.textContent = String(e instanceof Error ? e.message : e);
    }
  };
  box.oninput = () => {
    message.textContent = '';
  };
  const help = document.createElement('p');
  help.textContent =
    'Units apply when you open a limit. Rates and priority are starting values for new rules. Saved limits stay unchanged.';
  const save = document.createElement('button');
  save.id = 'saveShapingDefaults';
  save.textContent = 'Save defaults';
  save.onclick = async () => {
    try {
      const u = upload.read(),
        d = download.read();
      const shapingDefaults: ShapingDefaults = {
        priority: priority.value as TrafficPriority,
        uploadBits: u.bits,
        uploadUnit: u.unit,
        downloadBits: d.bits,
        downloadUnit: d.unit,
      };
      box.disabled = true;
      await window.flowgate.preferences({ shapingDefaults });
      message.textContent = 'Defaults saved.';
    } catch (e) {
      message.textContent = String(e instanceof Error ? e.message : e);
    } finally {
      box.disabled = false;
    }
  };
  box.append(help, save, message);
  panel.append(box);
}
