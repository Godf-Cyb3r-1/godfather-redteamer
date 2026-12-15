// Termux/Android: Playwright refuses process.platform === "android" at import
// time. Chromium here is a normal Linux-style binary, so present the host as
// linux without patching node_modules.
if (process.platform === 'android') {
  Object.defineProperty(process, 'platform', { value: 'linux' });
}
