import { useState, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { FormGroup, SegmentedControl, Select } from '@hy2scale/ui';
import { groupOptions, useRuleGroups } from './groups';
import { ExitPathList, type ExitPathValue } from '@/components/ExitPathList';

/**
 * Exit via: an exit group (paths; empty = direct) or a rule group. `policy`
 * non-empty means that rule group is chosen.
 */
export default function ExitChoice({ policy, onPolicy, exit, onExit, label }: {
  policy: string; onPolicy: (id: string) => void;
  exit: ExitPathValue; onExit: (v: ExitPathValue) => void;
  label?: string;
}) {
  const { t } = useTranslation();
  const options = groupOptions(useRuleGroups(), policy);
  const [mode, setMode] = useState<'exit' | 'policy'>(policy ? 'policy' : 'exit');
  useEffect(() => { setMode(policy ? 'policy' : 'exit'); }, [policy]);

  const pick = (m: 'exit' | 'policy') => {
    setMode(m);
    if (m === 'exit') onPolicy('');
    else if (!policy && options[0]) onPolicy(options[0].value);
  };

  return (
    <FormGroup label={label ?? t('users.exitVia')}>
      <div className="exit-choice" data-testid="exit-choice">
        <SegmentedControl<'exit' | 'policy'>
          items={[
            { key: 'exit', label: t('policy.exitGroup'), testId: 'exit-choice-exit' },
            { key: 'policy', label: t('policy.group.kind'), testId: 'exit-choice-policy', disabled: options.length === 0 },
          ]}
          value={mode}
          onChange={pick}
        />
        {mode === 'policy' ? (
          <div data-testid="exit-choice-select">
            <Select value={policy} onChange={(e) => onPolicy(e.target.value)} options={options} />
          </div>
        ) : (
          <ExitPathList label="" value={exit} onChange={onExit} />
        )}
      </div>
    </FormGroup>
  );
}
