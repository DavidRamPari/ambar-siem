/** Something that is shown this time only, a password or a key, with what to do with it. */
import { KeyRound } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { Button } from './Button';
import { CodeBlock } from './CodeBlock';
import { CopyTextButton } from './CopyButton';

export function ShownOnce({
  title,
  explain,
  value,
  label,
  copy,
  done,
  onDone,
}: {
  title: string;
  /** What it is for, and that it is not shown again. */
  explain: string;
  value: string;
  /** The name of the value, for assistive technology. */
  label: string;
  copy: string;
  done: string;
  onDone: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  // What was in its place is gone: the focus comes to it.
  useEffect(() => box.current?.focus(), []);
  return (
    <div
      ref={box}
      tabIndex={-1}
      role="status"
      className="flex flex-col gap-3 rounded-control border border-accent-edge bg-selected px-3.5 py-3"
    >
      <p className="flex items-center gap-2 font-semibold text-fg">
        <KeyRound aria-hidden="true" strokeWidth={1.75} className="size-5 text-accent-text" />
        {title}
      </p>
      <p className="text-fg">{explain}</p>
      <CodeBlock text={value} label={label} className="bg-code!" />
      <div className="flex gap-2">
        <CopyTextButton size="sm" variant="primary" value={value} label={copy} />
        <Button size="sm" variant="quiet" onClick={onDone}>
          {done}
        </Button>
      </div>
    </div>
  );
}
