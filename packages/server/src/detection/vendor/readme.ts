/** The parts of `rules/sigma/README.md` that say which rules there are (S31). */
import { EMERGING_THREATS, VENDORED_FOLDERS } from './folders.js';
import type { Plan } from './update.js';

const number = new Intl.NumberFormat('en-US');

const marks = (name: string) =>
  [`<!-- rules:update writes ${name} -->`, `<!-- end of ${name} -->`] as const;

/** The text with what is between the two marks of `name` replaced. */
function replacePart(text: string, name: string, lines: readonly string[]): string {
  const [begin, end] = marks(name);
  const from = text.indexOf(begin);
  const to = text.indexOf(end);
  if (from === -1 || to < from) throw new Error(`rules/sigma/README.md has no part "${name}"`);
  return `${text.slice(0, from + begin.length)}\n\n${lines.join('\n')}\n\n${text.slice(to)}`;
}

export function writeReadme(text: string, { checkout, rules, sampled }: Plan): string {
  const below = (paths: readonly string[], folder: string) =>
    paths.filter((path) => path.startsWith(`${folder}/`)).length;
  const paths = rules.map((rule) => rule.path);
  const rows = VENDORED_FOLDERS.map(
    ({ path, events }) =>
      `| \`${path}/\` | \`rules/${path}/\` | ${number.format(below(paths, path))} | ${events} |`,
  );
  const threats = number.format(below(paths, EMERGING_THREATS));
  const version = [
    `- Source commit: ${checkout.commit} (${checkout.date})`,
    '- Rule links: `https://github.com/SigmaHQ/sigma/blob/<commit>/rules/<path below rules/sigma>`, and `rules-emerging-threats/` in place of `rules/emerging-threats/`',
  ];
  const folders = [
    '| Folder here | Upstream folder | Rules | Events |',
    '| --- | --- | ---: | --- |',
    ...rows,
    `| \`${EMERGING_THREATS}/\` | \`rules-emerging-threats/\` | ${threats} | one threat each, by the year it was seen: those for a log that Ámbar reads |`,
    `| **Total** | | **${number.format(rules.length)}** | |`,
  ];
  const samples = [
    `Rules with samples: ${number.format(sampled.length)}, of which ${number.format(below(sampled, 'windows/process_creation'))} are in \`windows/process_creation/\` and ${number.format(below(sampled, EMERGING_THREATS))} in \`${EMERGING_THREATS}/\`.`,
  ];
  return replacePart(
    replacePart(replacePart(text, 'the version', version), 'the folders', folders),
    'the samples',
    samples,
  );
}
