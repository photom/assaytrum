// The top line of each screen.

import { Logo } from './icons.tsx';

export function Header({ later }: { later: (part: string) => void }) {
  return (
    <header class="top">
      <div class="brand"><Logo /><span>assaytrum</span></div>
      <nav aria-label="Tools">
        <a href="#check" aria-current="page">Check</a>
        <button type="button" onClick={() => later('Signing')}>Sign</button>
      </nav>
      <a class="source-link" href="https://github.com/photom/assaytrum">Source on GitHub</a>
    </header>
  );
}
