(function () {
  try {
    var saved = localStorage.getItem('stigmerig.theme');
    if (saved === 'obsidian' || saved === 'daylight') {
      document.documentElement.dataset.theme = saved;
      return;
    }
    var prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
    document.documentElement.dataset.theme = prefersLight ? 'daylight' : 'obsidian';
  } catch (_) {
    document.documentElement.dataset.theme = 'obsidian';
  }
})();
