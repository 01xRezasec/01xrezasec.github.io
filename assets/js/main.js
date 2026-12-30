(() => {
  const toggle = document.querySelector('.menu-toggle');
  const nav = document.querySelector('.nav-links');

  if (toggle && nav) {
    toggle.addEventListener('click', () => {
      const isOpen = nav.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(isOpen));
      toggle.setAttribute('aria-label', isOpen ? 'Close navigation' : 'Open navigation');
    });

    nav.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        nav.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
        toggle.setAttribute('aria-label', 'Open navigation');
      });
    });
  }

  const year = document.querySelector('[data-year]');
  if (year) year.textContent = new Date().getFullYear();

  const typing = document.querySelector('[data-typing]');
  if (typing) {
    const phrase = typing.dataset.typing || '';
    let index = 0;
    const typeNext = () => {
      typing.textContent = phrase.slice(0, index++);
      if (index <= phrase.length) window.setTimeout(typeNext, 42);
    };
    window.setTimeout(typeNext, 500);
  }
})();