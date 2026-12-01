import { ipcRenderer } from 'electron';

// This window has no daemon bridge. Closing it, including with Escape, retains the UI.
window.addEventListener('DOMContentLoaded', () => {
  const keep = document.getElementById('keepRunning')!;
  keep.addEventListener('click', () => ipcRenderer.send('quit:choose', 'keep'));
  const quit = document.getElementById('confirmQuit')!;
  quit.addEventListener('click', () => ipcRenderer.send('quit:choose', 'quit'));
  window.addEventListener('keydown', event => {
    if (event.key === 'Tab') {
      event.preventDefault();
      (document.activeElement === keep ? quit : keep).focus();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      ipcRenderer.send('quit:choose', 'keep');
    }
  });
  keep.focus();
});
