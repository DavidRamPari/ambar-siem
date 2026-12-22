import { Fragment } from 'react';

/**
 * Text that may break after its slashes and low lines, which browsers do not do by
 * themselves: "Token Impersonation/Theft" ran over the next column of the matrix, and a
 * rule's path was cut in the middle of its extension. The text itself does not change.
 */
export function Breakable({ text }: { text: string }) {
  return text.split(/(?<=[/_])/).map((part, index) => (
    <Fragment key={index}>
      {index > 0 ? <wbr /> : null}
      {part}
    </Fragment>
  ));
}
