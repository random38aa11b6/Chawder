/* Talks to the Python API. Errors arrive as {"error": "<translatable key>"}. */
(function () {
'use strict';
class ApiError extends Error {
  constructor(status, key) { super(key); this.status = status; this.key = key; }
}
async function parse(res) {
  if (res.ok) return res.status === 204 ? null : res.json();
  let key = res.status === 413 ? 'err_too_large' : res.status >= 500 ? 'err_provider' : 'err_bad_request';
  try { const body = await res.json(); if (body && body.error) key = body.error; } catch (e) { /* not JSON */ }
  throw new ApiError(res.status, key);
}
async function request(method, path, body, isForm) {
  let res;
  try {
    res = await fetch(path, {
      method, credentials: 'same-origin',
      headers: body && !isForm ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? (isForm ? body : JSON.stringify(body)) : undefined
    });
  } catch (e) { throw new ApiError(0, 'err_network'); }
  return res;
}
const ChawderApi = {
  ApiError,
  get: async path => parse(await request('GET', path)),
  post: async (path, body) => parse(await request('POST', path, body || {})),
  patch: async (path, body) => parse(await request('PATCH', path, body || {})),
  del: async path => parse(await request('DELETE', path)),
  upload: async (path, form) => parse(await request('POST', path, form, true)),
  async download(path, form) {
    const res = await request('POST', path, form, true);
    if (!res.ok) await parse(res);
    return res.blob();
  }
};
window.ChawderApi = ChawderApi;
})();
