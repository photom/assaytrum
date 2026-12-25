// The top line of each screen.

import { Logo } from './icons.tsx';

export type Screen = 'check' | 'sign' | 'result';

/** `screen` is the one that the page shows. A result belongs to the check. */
export function Header({ screen }: { screen: Screen }) {
  return (
    <header class="top">
      <div class="brand"><Logo /><span>assaytrum</span></div>
      <nav aria-label="Tools">
        <a href="#check" aria-current={screen === 'sign' ? undefined : 'page'}>Check</a>
        <a href="#sign" aria-current={screen === 'sign' ? 'page' : undefined}>Sign</a>
      </nav>
      <div class="project-links">
        <a href="https://photom.github.io/assaytrum/api/assaytrum/">API reference</a>
        <a href="https://github.com/photom/assaytrum">Source on GitHub</a>
      </div>
    </header>
  );
}
