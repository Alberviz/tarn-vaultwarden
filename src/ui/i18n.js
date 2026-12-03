export function t(key, substitutions) {
  const text = chrome.i18n.getMessage(key, substitutions);
  return text || key;
}

export function localize(root = document) {
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of root.querySelectorAll('[data-i18n-placeholder]')) el.setAttribute('placeholder', t(el.dataset.i18nPlaceholder));
  for (const el of root.querySelectorAll('[data-i18n-title]')) {
    el.setAttribute('title', t(el.dataset.i18nTitle));
    el.setAttribute('aria-label', t(el.dataset.i18nTitle));
  }
  document.documentElement.lang = chrome.i18n.getUILanguage();
}
