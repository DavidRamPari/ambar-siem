/** What axe-core finds in the page as it is now: WCAG 2.x A and AA (see a11y.test.tsx). */
import axe from 'axe-core';

const RULES = {
  runOnly: {
    type: 'tag' as const,
    values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
  },
  rules: { 'color-contrast': { enabled: false } },
};

export async function violations(): Promise<string[]> {
  const result = await axe.run(document.body, RULES);
  return result.violations.map(
    (violation) =>
      `${violation.id}: ${violation.help} (${violation.nodes
        .slice(0, 3)
        .map((node) => node.target.join(' '))
        .join(' | ')})`,
  );
}
