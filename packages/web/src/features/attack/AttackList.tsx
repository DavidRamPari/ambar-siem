import { clsx } from 'clsx';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useFormat } from '../../lib/format';
import { HEAT_CLASSES, heatLevel } from './heat';
import {
  activeKey,
  countText,
  isActive,
  valueOf,
  type Mode,
  type Tactic,
  type Technique,
} from './matrix';

/**
 * The matrix on a phone (DFinalTelAttack): a 14-column grid does not fit 390 px, so each
 * tactic is a heading with its techniques as rows under it. Same data, same links, and the
 * count in the matrix's heat colours, always written out.
 */
export function AttackList({
  tactics,
  mode,
  max,
  showAll,
  href,
}: {
  tactics: readonly Tactic[];
  mode: Mode;
  max: number;
  showAll: boolean;
  href: (technique: Technique) => string;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <div className="flex flex-col gap-6" data-testid="attack-list">
      {tactics.map((tactic) => {
        const active = tactic.techniques.filter((tech) => valueOf(mode, tech) > 0).length;
        const techniques = showAll
          ? tactic.techniques
          : tactic.techniques.filter((tech) => isActive(mode, tech));
        return (
          <section key={tactic.id} aria-labelledby={`tactic-${tactic.id}`}>
            <div className="mb-2 flex items-baseline justify-between gap-3">
              <h2 id={`tactic-${tactic.id}`} className="text-lead font-bold text-fg">
                {tactic.name}
              </h2>
              <p className="text-right text-caption text-muted">
                {t(activeKey(mode), {
                  value: format.number(active),
                  total: format.number(tactic.techniques.length),
                })}
              </p>
            </div>
            {techniques.length === 0 ? (
              <p className="text-small text-muted">{t('attack.none')}</p>
            ) : (
              <ul className="overflow-hidden rounded-panel border border-line bg-raised px-3.5">
                {techniques.map((technique) => {
                  const level = heatLevel(valueOf(mode, technique), max);
                  return (
                    <li key={technique.id} className="border-t border-line first:border-t-0">
                      <Link
                        to={href(technique)}
                        data-technique={technique.id}
                        className="-mx-3.5 grid min-h-14 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-3.5 py-2.5 hover:bg-hover active:bg-pressed"
                      >
                        <span className="flex min-w-0 flex-col">
                          <span className="font-bold text-fg">{technique.name}</span>{' '}
                          <span className="font-mono text-small text-muted">{technique.id}</span>
                        </span>{' '}
                        <span
                          className={clsx(
                            'rounded-badge px-[7px] font-mono text-caption leading-5 whitespace-nowrap',
                            level === 0 ? 'text-muted' : HEAT_CLASSES[mode][level],
                          )}
                        >
                          {countText(t, format, mode, technique)}
                        </span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        );
      })}
    </div>
  );
}
