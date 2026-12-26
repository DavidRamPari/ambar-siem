/**
 * A QR code for the camera of a phone, drawn as one path. It is black on white in both themes,
 * with its margin, because a camera needs it so.
 */
import encodeQR from 'qr';
import { useMemo } from 'react';

/** Dark modules as horizontal runs: `M x y h length v 1 h -length z`. */
function qrPath(rows: readonly (readonly boolean[])[]): string {
  let path = '';
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      if (!row[x]) continue;
      let end = x;
      while (row[end]) end += 1;
      path += `M${x} ${y}h${end - x}v1h${x - end}z`;
      x = end;
    }
  });
  return path;
}

export function QrPicture({ text, label }: { text: string; label: string }) {
  // Four modules of margin and medium correction, as the standard recommends for a screen.
  const rows = useMemo(() => encodeQR(text, 'raw', { ecc: 'medium', border: 4 }), [text]);
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${rows.length} ${rows.length}`}
      shapeRendering="crispEdges"
      className="size-56 shrink-0 rounded-control"
    >
      <rect width="100%" height="100%" fill="#fff" />
      <path d={qrPath(rows)} fill="#000" />
    </svg>
  );
}
