import { argon2id } from './argon2.js';

self.onmessage = (event) => {
  try {
    self.postMessage({ hash: argon2id(event.data) });
  } catch (error) {
    self.postMessage({ error: String(error?.message ?? error) });
  }
};
