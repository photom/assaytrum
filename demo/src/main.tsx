import { render } from 'preact';
import { App } from './app.tsx';
import './style.css';
import init from './wasm/assaytrum_wasm.js';

const root = document.getElementById('app');
if (root !== null) {
  await init();
  if (location.hash !== '') {
    history.replaceState(null, '', location.pathname);
  }
  root.replaceChildren();
  render(<App />, root);
}
