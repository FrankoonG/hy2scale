import { forwardRef, useState, type InputHTMLAttributes } from 'react';
import clsx from 'clsx';
import { useUiLabels } from './UiLabels';
import { IconEye, IconEyeOff, IconWandSparkles } from '../icons';

function generatePassword(len = 24): string {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => chars[b % chars.length]).join('');
}

export interface PasswordInputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> {
  showToggle?: boolean;
  error?: boolean;
  /** When provided, shows a random-generate button. Callback receives the generated password. */
  onGenerate?: (password: string) => void;
}

export const PasswordInput = forwardRef<HTMLInputElement, PasswordInputProps>(
  ({ showToggle = true, error, className, onGenerate, ...props }, ref) => {
    const L = useUiLabels();
    const [visible, setVisible] = useState(false);
    const hasGenerate = !!onGenerate;

    const handleGenerate = () => {
      const pw = generatePassword();
      setVisible(true);
      onGenerate?.(pw);
    };

    const Eye = visible ? IconEyeOff : IconEye;
    const eyeLabel = visible ? L.hidePassword : L.showPassword;
    return (
      <div className={clsx('hy-pw-wrap', hasGenerate && 'hy-pw-wrap--gen')}>
        <input
          ref={ref}
          type={visible ? 'text' : 'password'}
          className={clsx('hy-input', error && 'error', className)}
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          {...props}
        />
        {hasGenerate && (
          <button type="button" className="hy-pw-btn hy-pw-gen" onClick={handleGenerate} tabIndex={-1}
            title={L.generate} aria-label={L.generate}>
            <IconWandSparkles size={16} />
          </button>
        )}
        {showToggle && (
          <button type="button" className={clsx('hy-pw-btn hy-pw-eye', visible && 'visible')}
            onClick={() => setVisible(!visible)} tabIndex={-1} title={eyeLabel} aria-label={eyeLabel} aria-pressed={visible}>
            <Eye size={16} />
          </button>
        )}
      </div>
    );
  }
);
PasswordInput.displayName = 'PasswordInput';
