// The drawings of the page. Text next to each one says the same, so a screen reader skips them.

export function Logo() {
  return (
    <svg width="26" height="26" viewBox="0 0 26 26" aria-hidden="true">
      <rect x="1" y="1" width="24" height="24" rx="3" fill="#121B1D" />
      <path d="M6 19 L20 7" stroke="#E2C268" stroke-width="3.5" stroke-linecap="round" />
    </svg>
  );
}

export function Cross({ size }: { size: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" aria-hidden="true">
      <path d="M2 2 L10 10 M10 2 L2 10" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" />
    </svg>
  );
}

export function Tick() {
  return (
    <svg width="13" height="12" viewBox="0 0 13 12" aria-hidden="true">
      <path d="M1.5 6.5 L5 10 L11.5 2" fill="none" stroke="currentColor" stroke-width="2.4" />
    </svg>
  );
}

export function Question({ size }: { size: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" aria-hidden="true">
      <path
        d="M3.4 4.1 C3.4 0.9 8.7 0.9 8.7 4 C8.7 6 6.1 5.9 6.1 7.9" fill="none"
        stroke="currentColor" stroke-width="1.9" stroke-linecap="round"
      />
      <circle cx="6.1" cy="10.6" r="1.2" fill="currentColor" />
    </svg>
  );
}

export function Chevron() {
  return (
    <svg class="chevron" width="16" height="24" viewBox="0 0 16 24" aria-hidden="true">
      <path d="M5 7 L11 12 L5 17" fill="none" stroke="currentColor" stroke-width="2" />
    </svg>
  );
}
