import { render } from 'preact';
import { App } from './app.tsx';
import './style.css';
import init from './wasm/assaytrum_wasm.js';

const root = document.getElementById('app');
if (root !== null) {
  await init();
  // The result went away with the page that made it.
  if (location.hash === '#result') {
    history.replaceState(null, '', location.pathname);
  }
  root.replaceChildren();
  render(<App />, root);
}
