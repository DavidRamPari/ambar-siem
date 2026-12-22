import { clsx } from 'clsx';

/**
 * Raw, attacker-controlled text (log lines, YAML): monospace, wrapped between words and only
 * inside one that does not fit in a line, rendered as text.
 */
export function CodeBlock({
  text,
  className,
  label,
}: {
  text: string;
  className?: string;
  label?: string;
}) {
  return (
    <pre
      aria-label={label}
      tabIndex={0}
      className={clsx(
        'relative max-h-[32rem] overflow-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded-control border border-line bg-raised p-3 font-mono text-small text-fg',
        className,
      )}
    >
      {text}
    </pre>
  );
}
