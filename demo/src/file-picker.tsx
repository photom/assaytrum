// A button that lets the user choose a file.

import { useRef } from 'preact/hooks';

interface Props {
  label: string;
  look: string;
  /** The files that the browser offers, as the attribute `accept` writes them. */
  accept: string;
  open: (file: File) => void;
}

export function FilePicker({ label, look, accept, open }: Props) {
  const picker = useRef<HTMLInputElement>(null);
  return (
    <>
      <button type="button" class={look} onClick={() => picker.current?.click()}>{label}</button>
      <input
        ref={picker} type="file" accept={accept} hidden
        onChange={(event) => {
          const [file] = event.currentTarget.files ?? [];
          // The browser tells the page about the same file again only when the value is gone.
          event.currentTarget.value = '';
          if (file !== undefined) {
            open(file);
          }
        }}
      />
    </>
  );
}
