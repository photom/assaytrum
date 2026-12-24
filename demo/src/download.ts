// Hands a file to the browser.

/** Starts a download of `bytes` as `name`. */
export function download(bytes: Uint8Array, name: string, type: string): void {
  const url = URL.createObjectURL(new Blob([Uint8Array.from(bytes)], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  // The browser has started to read the address by then.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
