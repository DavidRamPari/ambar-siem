import { splitCodeWords } from './code-words';

/** A playbook's text with its field names, files and paths in the monospaced typeface. */
export function PlaybookText({ text }: { text: string }) {
  return splitCodeWords(text).map((piece, index) =>
    piece.code ? (
      <code key={index} className="font-mono text-[0.93em] [overflow-wrap:anywhere]">
        {piece.text}
      </code>
    ) : (
      piece.text
    ),
  );
}
