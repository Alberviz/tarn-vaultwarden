import { PSL_RULES } from './public-suffix-list.js';

export const UriMatch = Object.freeze({
  Domain: 0,
  Host: 1,
  StartsWith: 2,
  Exact: 3,
  RegularExpression: 4,
  Never: 5,
});

let rules = null;

function loadRules() {
  if (rules) return rules;
  rules = { exact: new Set(), wildcard: new Set(), exception: new Set() };
  for (const rule of PSL_RULES.split(' ')) {
    if (rule.startsWith('!')) rules.exception.add(rule.slice(1));
    else if (rule.startsWith('*.')) rules.wildcard.add(rule.slice(2));
    else rules.exact.add(rule);
  }
  return rules;
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export function isIpAddress(hostname) {
  return IPV4.test(hostname) || hostname.startsWith('[') || hostname.includes(':');
}

export function publicSuffix(hostname) {
  const { exact, wildcard, exception } = loadRules();
  const labels = hostname.split('.');
  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join('.');
    if (exception.has(candidate)) return labels.slice(i + 1).join('.');
    if (exact.has(candidate)) return candidate;
    const parent = labels.slice(i + 1).join('.');
    if (i + 1 < labels.length && wildcard.has(parent)) return candidate;
  }
  return labels[labels.length - 1];
}

export function registrableDomain(hostname) {
  const host = String(hostname || '')
    .toLowerCase()
    .replace(/\.$/, '');
  if (!host) return null;
  if (isIpAddress(host) || !host.includes('.')) return host;
  const suffix = publicSuffix(host);
  if (suffix === host) return null;
  const rest = host.slice(0, host.length - suffix.length - 1);
  return `${rest.slice(rest.lastIndexOf('.') + 1)}.${suffix}`;
}

export function parseUri(value) {
  const text = String(value ?? '').trim();
  if (!text) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(text) && !/^[^:/]+:\d+(\/|$)/.test(text) ? text : `http://${text}`;
  try {
    return new URL(withScheme);
  } catch {
    return null;
  }
}

function isWebUrl(url) {
  return url && (url.protocol === 'http:' || url.protocol === 'https:');
}

export function uriMatches(itemUri, pageUrl, { match = null, defaultMatch = UriMatch.Domain } = {}) {
  const strategy = match ?? defaultMatch;
  if (strategy === UriMatch.Never) return false;
  const page = typeof pageUrl === 'string' ? parseUri(pageUrl) : pageUrl;
  if (!isWebUrl(page)) return false;
  const raw = String(itemUri ?? '').trim();
  if (!raw) return false;
  switch (strategy) {
    case UriMatch.Exact:
      return raw === page.href || raw === page.href.replace(/\/$/, '');
    case UriMatch.StartsWith:
      return page.href.startsWith(raw);
    case UriMatch.RegularExpression:
      try {
        return new RegExp(raw, 'i').test(page.href);
      } catch {
        return false;
      }
    case UriMatch.Host: {
      const item = parseUri(raw);
      return isWebUrl(item) && item.host === page.host;
    }
    case UriMatch.Domain:
    default: {
      const item = parseUri(raw);
      if (!isWebUrl(item)) return false;
      if (item.hostname === page.hostname) return true;
      const itemDomain = registrableDomain(item.hostname);
      return itemDomain !== null && itemDomain === registrableDomain(page.hostname);
    }
  }
}

export function isInsecureFill(itemUri, pageUrl) {
  const item = parseUri(itemUri);
  const page = typeof pageUrl === 'string' ? parseUri(pageUrl) : pageUrl;
  return Boolean(item && page && item.protocol === 'https:' && page.protocol === 'http:');
}

export function displayHost(value) {
  const url = parseUri(value);
  return isWebUrl(url) ? url.host : null;
}
