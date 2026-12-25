/** The three roles, each with what it can do in one line (S32). */
import { ROLES, type Role } from '@centinela/shared';
import { clsx } from 'clsx';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

export function RolePicker({
  legend,
  value,
  onChange,
  disabled = false,
}: {
  legend: string;
  value: Role;
  onChange: (role: Role) => void;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const name = useId();
  return (
    <fieldset className="flex flex-col gap-2" disabled={disabled}>
      <legend className="mb-2 text-small font-semibold text-fg">{legend}</legend>
      {ROLES.map((role) => {
        const chosen = role === value;
        return (
          <label
            key={role}
            className={clsx(
              'flex items-start gap-3 rounded-control border px-3.5 py-2.5 transition-colors duration-100',
              chosen ? 'border-accent-edge bg-selected' : 'border-line-strong',
              disabled
                ? 'cursor-not-allowed'
                : 'cursor-pointer has-focus-visible:border-focus hover:bg-hover',
            )}
          >
            <input
              type="radio"
              name={name}
              value={role}
              checked={chosen}
              onChange={() => onChange(role)}
              aria-labelledby={`${name}-${role}`}
              aria-describedby={`${name}-${role}-does`}
              className="mt-[3px] size-4 shrink-0 accent-(--color-accent)"
            />
            <span className="min-w-0">
              <span id={`${name}-${role}`} className="block font-bold text-fg">
                {t(`auth.roles.${role}.name`)}
              </span>
              <span id={`${name}-${role}-does`} className="block text-small text-muted">
                {t(`auth.roles.${role}.does`)}
              </span>
            </span>
          </label>
        );
      })}
    </fieldset>
  );
}
