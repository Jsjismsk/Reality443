'use strict';
(() => {
  const one = (selector, root = document) => root.querySelector(selector);
  const many = selector => Array.from(document.querySelectorAll(selector));
  const toggle = one('#nav-toggle');
  function switchNav(open) {
    toggle.setAttribute('aria-expanded', String(open));
    one('.mast').classList.toggle('expanded', open);
  }
  toggle.onclick = () => switchNav(toggle.getAttribute('aria-expanded') !== 'true');
  one('#navigation').onclick = () => switchNav(false);

  const slides = many('[data-slide]');
  if (slides.length) {
    let current = 0;
    const hero = one('.feature');
    const move = next => {
      current = (next + slides.length) % slides.length;
      for (const [i, slide] of slides.entries()) {
        slide.hidden = i !== current;
        one('[data-dot="' + i + '"]').setAttribute('aria-current', i === current ? 'true' : 'false');
      }
      one('#position').textContent = String(current + 1).padStart(2, '0');
      one('#announcement').textContent = one('h2', slides[current]).textContent;
    };
    one('#prev').onclick = () => move(current - 1);
    one('#next').onclick = () => move(current + 1);
    for (const dot of many('[data-dot]')) dot.onclick = () => move(Number(dot.dataset.dot));
    hero.onkeydown = event => {
      if (event.key === 'ArrowLeft') move(current - 1);
      if (event.key === 'ArrowRight') move(current + 1);
    };
    let start;
    hero.addEventListener('touchstart', event => { start = event.touches[0]; }, {passive: true});
    hero.addEventListener('touchend', event => {
      if (!start || !event.changedTouches.length) return;
      const touch = event.changedTouches[0], dx = touch.clientX - start.clientX;
      if (Math.abs(dx) > 65 && Math.abs(dx) > 1.8 * Math.abs(touch.clientY - start.clientY))
        move(current + (dx < 0 ? 1 : -1));
      start = null;
    }, {passive: true});
  }

  const filters = many('[data-filter]');
  const cards = many('[data-terrain]');
  for (const button of filters) {
    button.onclick = () => {
      for (const option of filters) option.setAttribute('aria-pressed', String(option === button));
      let visible = 0;
      for (const card of cards) {
        card.hidden = button.dataset.filter !== 'All' && button.dataset.filter !== card.dataset.terrain;
        if (!card.hidden) visible++;
      }
      one('#visible').textContent = visible + ' field guides';
    };
  }

  const dialog = one('#library');
  const query = one('#query');
  const results = many('#results a');
  const clear = one('#clear');
  const total = one('#total');
  const saveButtons = many('[data-save]');
  const ids = new Set(results.map(link => link.dataset.key));
  const key = 'landscape-reading-list-1';
  let saved = new Set(), mode = 'find';
  function restore() {
    try {
      const values = JSON.parse(localStorage.getItem(key) || '[]');
      if (Array.isArray(values)) saved = new Set(values.filter(v => ids.has(v)));
    } catch {}
  }
  function sync() {
    for (const b of saveButtons) {
      const on = saved.has(b.dataset.save);
      b.setAttribute('aria-pressed', String(on));
      b.setAttribute('aria-label', (on ? 'Remove from saved · ' : 'Save · ') + b.dataset.title);
      if (one('span', b)) one('span', b).textContent = on ? 'Saved' : 'Save';
    }
    total.textContent = String(saved.size);
    total.hidden = !saved.size;
  }
  function write() {
    try {
      if (saved.size) localStorage.setItem(key, JSON.stringify([...saved]));
      else localStorage.removeItem(key);
    } catch {}
    sync();
  }
  function showMatches() {
    const tokens = query.value.toLowerCase().trim().split(/\s+/);
    let count = 0;
    for (const result of results) {
      result.hidden = mode === 'saved' ? !saved.has(result.dataset.key)
        : !tokens.every(token => result.dataset.text.includes(token));
      if (!result.hidden) count++;
    }
    one('#matches').textContent = count + (count === 1 ? ' entry' : ' entries');
    one('#nothing').hidden = count !== 0;
    one('#nothing').textContent = mode === 'find'
      ? 'No matches. Try a place, a state or a word like “glacier”.'
      : 'Tap the bookmark on a guide or field note to save it on this device.';
    clear.hidden = mode !== 'saved' || !saved.size;
    one('#results').scrollTop = 0;
  }
  for (const b of saveButtons) {
    b.onclick = () => {
      const id = b.dataset.save;
      if (saved.has(id)) saved.delete(id); else saved.add(id);
      write();
    };
  }
  function open(next) {
    switchNav(false);
    mode = next;
    query.value = '';
    one('#dialog-title').textContent = mode === 'find' ? 'Search the collection' : 'Saved reading';
    one('#query-box').hidden = mode === 'saved';
    showMatches();
    dialog.showModal();
    if (mode === 'find') query.focus();
  }
  for (const b of many('[data-open]')) b.onclick = () => open(b.dataset.open);
  query.oninput = showMatches;
  clear.onclick = () => { saved.clear(); write(); showMatches(); };
  one('#close').onclick = () => dialog.close();
  dialog.onclick = event => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX >= rect.right ||
        event.clientY < rect.top || event.clientY >= rect.bottom) dialog.close();
  };
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') switchNav(false);
    if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey && !dialog.open) {
      event.preventDefault();
      open('find');
    }
    if (event.key === 'Enter' && event.target === query) {
      const match = results.find(link => !link.hidden);
      if (match) match.click();
    }
  });
  window.addEventListener('storage', () => { restore(); sync(); if (dialog.open) showMatches(); });
  window.addEventListener('pageshow', () => { restore(); sync(); });
  const copy = one('#copy');
  if (copy) {
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(location.href.split('#')[0]);
        one('span', copy).textContent = 'Copied';
      } catch {
        window.prompt('Copy the page address', location.href.split('#')[0]);
      }
      setTimeout(() => { one('span', copy).textContent = 'Copy link'; }, 2200);
    };
    one('#print').onclick = () => window.print();
  }
  restore();
  sync();
  document.documentElement.classList.add('enhanced');
})();
