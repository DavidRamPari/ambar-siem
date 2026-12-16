/**
 * A password field that can show what was typed, and says when Caps Lock is on.
 *
 * - The button says what it does ("Show", "Hide"; "Show password" to a screen reader) and a
 *   polite live region says what changed, so the state is clear without colour or an icon.
 * - The password is hidden again the moment its form is sent, so browsers and password
 *   managers still see a password field and offer to save it, and the plain text never goes
 *   into the browser's form history (the GOV.UK Design System's password input does the same).
 * - Spell checking, autocorrect and capitalisation stay off: with the password shown as text,
 *   an enhanced spell checker would otherwise send it to a remote service.
 */
import { clsx } from 'clsx';
import { Eye, EyeOff, TriangleAlert } from 'lucide-react';
import {
  useEffect,
  useId,
  useRef,
  useState,
  type InputHTMLAttributes,
  type KeyboardEvent,
} from 'react';
import { useTranslation } from 'react-i18next';
import { controlClass, labelClass } from './Fields';

interface PasswordFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> {
  label: string;
  hint?: string;
}

export function PasswordField({
  label,
  hint,
  className,
  id,
  onKeyDown,
  onKeyUp,
  onBlur,
  ...props
}: PasswordFieldProps) {
  const { t } = useTranslation();
  const generated = useId();
  const inputId = id ?? generated;
  const hintId = hint ? `${inputId}-hint` : undefined;
  const capsId = `${inputId}-caps`;
  const input = useRef<HTMLInputElement>(null);
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [announcement, setAnnouncement] = useState('');

  useEffect(() => {
    const form = input.current?.form;
    if (!form) return undefined;
    // A native listener on the form runs before React's own submit handler, so the field
    // is a password field again before anything reads the form.
    const hide = () => {
      if (input.current) input.current.type = 'password';
      setVisible(false);
    };
    form.addEventListener('submit', hide);
    return () => form.removeEventListener('submit', hide);
  }, []);

  function readCapsLock(event: KeyboardEvent<HTMLInputElement>) {
    // Autofill can fire key events without the method, so check that it exists.
    if (typeof event.getModifierState === 'function') {
      setCapsLock(event.getModifierState('CapsLock'));
    }
  }

  function toggle() {
    const next = !visible;
    setVisible(next);
    setAnnouncement(next ? t('auth.password.shown') : t('auth.password.hidden'));
  }

  const describedBy = [hintId, capsLock ? capsId : undefined].filter(Boolean).join(' ');

  return (
    <div className={clsx('flex min-w-0 flex-col gap-1.5', className)}>
      <label htmlFor={inputId} className={labelClass}>
        {label}
      </label>
      <div className="relative">
        <input
          ref={input}
          id={inputId}
          type={visible ? 'text' : 'password'}
          aria-describedby={describedBy || undefined}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          className={clsx(controlClass, 'h-10 pr-28')}
          onKeyDown={(event) => {
            readCapsLock(event);
            onKeyDown?.(event);
          }}
          onKeyUp={(event) => {
            readCapsLock(event);
            onKeyUp?.(event);
          }}
          onBlur={(event) => {
            setCapsLock(false);
            onBlur?.(event);
          }}
          {...props}
        />
        <button
          type="button"
          aria-controls={inputId}
          // The name repeats the visible word and says what it acts on (WCAG 2.5.3).
          aria-label={visible ? t('auth.password.hideLabel') : t('auth.password.showLabel')}
          onClick={toggle}
          className="absolute inset-y-1 right-1 inline-flex items-center gap-1.5 rounded-control px-2.5 text-small font-semibold text-fg hover:bg-hover active:bg-pressed"
        >
          {visible ? (
            <EyeOff aria-hidden="true" className="size-4 shrink-0" />
          ) : (
            <Eye aria-hidden="true" className="size-4 shrink-0" />
          )}
          {visible ? t('auth.password.hide') : t('auth.password.show')}
        </button>
      </div>
      {hint ? (
        <p id={hintId} className="text-small text-muted">
          {hint}
        </p>
      ) : null}
      {capsLock ? (
        <p id={capsId} className="flex items-center gap-1.5 text-small font-semibold text-warn">
          <TriangleAlert aria-hidden="true" className="size-4 shrink-0" />
          {t('auth.password.capsLock')}
        </p>
      ) : null}
      <span className="sr-only" aria-live="polite">
        {announcement}
      </span>
    </div>
  );
}
