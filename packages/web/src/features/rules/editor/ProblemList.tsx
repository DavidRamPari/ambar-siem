/** What has to be fixed in the text of a rule, or looked at, with the way to do it when it is one. */
import type { RuleProblem } from '@centinela/shared';
import { CircleAlert, TriangleAlert } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

/** What a rule cannot be without, each with what goes there. */
const PARTS = ['title', 'id', 'level', 'logsource', 'detection', 'selection', 'condition'] as const;

function useProblemText() {
  const { t } = useTranslation();
  return ({ code, detail }: RuleProblem): string => {
    const part = code === 'missing' ? PARTS.find((one) => one === detail) : undefined;
    return part === undefined
      ? t(`ruleEditor.problems.${code}`, { detail: detail ?? '' })
      : t(`ruleEditor.missing.${part}`);
  };
}

/** A rule without an id, or with that of another, only needs one that nobody has. */
const needsId = ({ code, detail }: RuleProblem): boolean =>
  code === 'id' || code === 'id-taken' || (code === 'missing' && detail === 'id');

export function ProblemList({
  problems,
  onGo,
  onChange,
  onNewId,
}: {
  problems: readonly RuleProblem[];
  onGo: (line: number) => void;
  /** Changes what is written in a line by what was probably meant. */
  onChange: (line: number, words: string, others: string) => void;
  onNewId: (problem: RuleProblem) => void;
}) {
  const { t } = useTranslation();
  const textOf = useProblemText();
  if (problems.length === 0) return null;
  return (
    <ul aria-label={t('ruleEditor.problemsLabel')} className="flex flex-col gap-2.5">
      {problems.map((problem) => {
        const { line, severity, detail, suggestion } = problem;
        const Icon = severity === 'error' ? CircleAlert : TriangleAlert;
        return (
          <li
            key={`${severity}:${problem.code}:${line ?? ''}:${detail ?? ''}`}
            data-code={problem.code}
            className="flex items-start gap-2"
          >
            <Icon
              aria-hidden="true"
              className={`mt-0.5 size-4 shrink-0 ${severity === 'error' ? 'text-danger' : 'text-warn'}`}
            />
            <div className="min-w-0 [overflow-wrap:anywhere]">
              <p className="text-fg">
                <span className="sr-only">{t(`ruleEditor.${severity}`)}: </span>
                {textOf(problem)}
              </p>
              <p className="flex flex-wrap gap-x-4 text-small">
                {line === null ? null : (
                  <Act onClick={() => onGo(line)}>{t('ruleEditor.goToLine', { line })}</Act>
                )}
                {line !== null && detail !== null && suggestion !== null ? (
                  <Act onClick={() => onChange(line, detail, suggestion)}>
                    {t('ruleEditor.changeTo', { value: suggestion })}
                  </Act>
                ) : null}
                {needsId(problem) ? (
                  <Act onClick={() => onNewId(problem)}>{t('ruleEditor.newId')}</Act>
                ) : null}
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function Act({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="py-0.5 text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
    >
      {children}
    </button>
  );
}
