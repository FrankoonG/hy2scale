import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Button, Card, Select, useToast } from '@hy2scale/ui';
import * as api from '@/api';
import {
  createPolicySet, deletePolicySet, getPolicy, getPolicyCapabilities, updatePolicySet, updatePolicySettings,
  type Action, type PolicyRule,
} from '@/api/policy';
import type { IfaceEntry, IfaceFamilyKey } from '@/api/types';
import type { IfaceInfo } from '@/api';
import { ExitPathList } from '@/components/ExitPathList';
import { SOURCE_KINDS } from '@/components/policy/shared';
import '@/styles/outbounds.css';
import { useTranslation } from 'react-i18next';

const QUICK_RULE_PREFIX = 'quick_outbound_';
const USER_SOURCE_KINDS = SOURCE_KINDS.filter((kind) => kind !== 'local' && kind !== 'forward');

type QuickRoute =
  | { type: 'inherit' }
  | { type: 'default' }
  | { type: 'deny'; reject: boolean }
  | { type: 'iface'; iface: string }
  | Extract<Action, { type: 'exit' }>;

const emptyRoutes = (): Record<string, QuickRoute> =>
  Object.fromEntries(USER_SOURCE_KINDS.map((kind): [string, QuickRoute] => [kind, { type: 'inherit' }]));

const ruleID = (kind: string) => `${QUICK_RULE_PREFIX}${kind}`;

function readRoute(rule: PolicyRule | undefined): QuickRoute {
  if (!rule || !rule.enabled) return { type: 'inherit' };
  const action = rule.then;
  if (action.type === 'default') return action;
  if (action.type === 'deny') return { type: 'deny', reject: action.reject ?? false };
  if (action.type === 'iface') return action;
  if (action.type === 'exit') return action;
  return { type: 'inherit' };
}

function makeRule(kind: string, route: QuickRoute): PolicyRule | undefined {
  if (route.type === 'inherit') return undefined;
  const then: Action = route.type === 'exit'
    ? {
        ...route,
        paths: route.paths.filter((path) => path.trim()),
      }
    : route;
  if (then.type === 'exit' && then.paths.length === 0) return undefined;
  return {
    id: ruleID(kind),
    name: `Quick outbound: ${kind}`,
    enabled: true,
    when: { type: 'match', field: 'src_kind', values: [kind] },
    then,
  };
}

function isQuickRule(rule: PolicyRule): boolean {
  return USER_SOURCE_KINDS.some((kind) => rule.id === ruleID(kind));
}

export default function OutboundsPage() {
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { data: interfacesData, isError: interfacesError } = useQuery({
    queryKey: ['ifaces'],
    queryFn: api.listInterfaces,
    refetchInterval: 10000,
  });
  const { data: systemInterfaces = [], isError: bindInterfacesError } = useQuery({
    queryKey: ['systemInterfaces'],
    queryFn: api.getInterfaces,
    staleTime: 15000,
  });
  const { data: cfg, isError: policyError } = useQuery({ queryKey: ['policy'], queryFn: getPolicy });
  const { data: capabilities, isError: capabilitiesError } = useQuery({
    queryKey: ['policyCaps'],
    queryFn: getPolicyCapabilities,
    retry: false,
  });
  const activeSet = cfg?.policies.find((policy) => policy.id === cfg.direct);
  const [routes, setRoutes] = useState<Record<string, QuickRoute>>(emptyRoutes);
  const [egressBusy, setEgressBusy] = useState(false);
  const [rulesBusy, setRulesBusy] = useState(false);
  const [egressError, setEgressError] = useState('');
  const [rulesError, setRulesError] = useState('');

  useEffect(() => {
    if (!activeSet) {
      setRoutes(emptyRoutes());
      return;
    }
    setRoutes(Object.fromEntries(USER_SOURCE_KINDS.map((kind): [string, QuickRoute] => [
      kind,
      readRoute(activeSet.rules.find((rule) => rule.id === ruleID(kind))),
    ])));
  }, [activeSet]);

  const egress = interfacesData?.egress || { ipv4: '', ipv6: '' };
  const nicOptions = useMemo(() => (family: IfaceFamilyKey) => {
    const options = (interfacesData?.interfaces || []).filter((iface: IfaceEntry) => {
      const usable = iface.egress_usable?.[family];
      return usable?.ok || usable?.reason === 'no_address';
    });
    return options.map((iface) => ({
      value: iface.name,
      label: `${iface.name}${iface.type ? ` · ${iface.type}` : ''}`,
    }));
  }, [interfacesData]);
  const bindOptions = useMemo(() => systemInterfaces.map((iface: IfaceInfo) => ({
    value: iface.name,
    label: `${iface.name}${iface.kind === 'child' ? ' · Hy2Scale' : ''}${iface.up ? '' : ` · ${t('outbounds.interfaceDown')}`}`,
  })), [systemInterfaces, t]);

  const saveEgress = async (family: IfaceFamilyKey, name: string) => {
    setEgressBusy(true);
    setEgressError('');
    try {
      await api.setEgress({ ...egress, [family]: name });
      await qc.invalidateQueries({ queryKey: ['ifaces'] });
      toast.success(t('outbounds.egressSaved'));
    } catch (error) {
      const message = String((error as Error)?.message || error);
      setEgressError(message);
      toast.error(message);
    } finally {
      setEgressBusy(false);
    }
  };

  const saveRoutes = async () => {
    if (!cfg) return;
    setRulesBusy(true);
    setRulesError('');
    try {
      const missingExit = USER_SOURCE_KINDS.find((kind) => {
        const route = routes[kind];
        return route?.type === 'exit' && !route.paths.some((path) => path.trim());
      });
      if (missingExit) {
        setRulesError(t('outbounds.exitRequired', { protocol: t(`policy.kind.${missingExit}`) }));
        return;
      }
      const quickRules = USER_SOURCE_KINDS
        .map((kind) => makeRule(kind, routes[kind] || { type: 'inherit' }))
        .filter((rule): rule is PolicyRule => !!rule);
      const current = cfg.policies.find((policy) => policy.id === cfg.direct);
      if (current) {
        const rules = [...current.rules.filter((rule) => !isQuickRule(rule)), ...quickRules];
        await updatePolicySet({ ...current, rules });
      } else if (quickRules.length > 0) {
        const created = await createPolicySet({
          name: 'Outbound routing',
          rules: quickRules,
          default: { type: 'default' },
        });
        try {
          await updatePolicySettings({ direct: created.id });
        } catch (error) {
          try {
            await deletePolicySet(created.id);
          } catch (cleanupError) {
            throw new Error(`${String((error as Error)?.message || error)}; cleanup also failed: ${String((cleanupError as Error)?.message || cleanupError)}`);
          }
          throw error;
        }
      }
      await qc.invalidateQueries({ queryKey: ['policy'] });
      toast.success(t('outbounds.rulesSaved'));
    } catch (error) {
      const message = String((error as Error)?.message || error);
      setRulesError(message);
      toast.error(message);
    } finally {
      setRulesBusy(false);
    }
  };

  const changeRoute = (kind: string, route: QuickRoute) =>
    setRoutes((current) => ({ ...current, [kind]: route }));

  return (
    <div className="hy-page outbounds-page" data-testid="outbounds-page">
      <Card title={t('outbounds.directTitle')}>
        <p className="outbounds-help">{t('outbounds.directHelp')}</p>
        {interfacesError && <div className="outbounds-error">{t('outbounds.interfacesFailed')}</div>}
        {policyError && <div className="outbounds-error">{t('outbounds.policyFailed')}</div>}
        <div className="outbounds-egress-grid">
          {(['ipv4', 'ipv6'] as const).map((family) => (
            <label className="outbounds-field" key={family}>
              <span>{family === 'ipv4' ? 'IPv4' : 'IPv6'}</span>
              <Select
                value={egress[family]}
                disabled={egressBusy || !interfacesData}
                onChange={(event) => void saveEgress(family, event.target.value)}
                options={nicOptions(family)}
              />
            </label>
          ))}
        </div>
        {egressError && <div className="outbounds-error">{egressError}</div>}
        <p className="outbounds-help">{t('outbounds.egressNote')}</p>
      </Card>

      <Card
        title={t('outbounds.quickTitle')}
        actions={<Button onClick={() => navigate('/rules')}>{t('outbounds.advancedRules')}</Button>}
      >
        <p className="outbounds-help">{t('outbounds.quickHelp')}</p>
        {policyError && <div className="outbounds-error">{t('outbounds.policyFailed')}</div>}
        {bindInterfacesError && <div className="outbounds-error">{t('outbounds.interfacesFailed')}</div>}
        {capabilitiesError && <div className="outbounds-error">{t('outbounds.capabilitiesFailed')}</div>}
        <div className="outbounds-rule-list">
          {USER_SOURCE_KINDS.map((kind) => {
            const route = routes[kind] || { type: 'inherit' as const };
            return (
              <div className="outbounds-rule" key={kind}>
                <strong>{t(`policy.kind.${kind}`)}</strong>
                <div className="outbounds-rule-action">
                  <Select
                    value={route.type}
                    onChange={(event) => {
                      const type = event.target.value;
                      if (type === 'default') changeRoute(kind, { type: 'default' });
                      else if (type === 'deny') changeRoute(kind, { type: 'deny', reject: true });
                      else if (type === 'iface') changeRoute(kind, { type: 'iface', iface: bindOptions[0]?.value || '' });
                      else if (type === 'exit') changeRoute(kind, { type: 'exit', paths: [''], mode: '' });
                      else changeRoute(kind, { type: 'inherit' });
                    }}
                    options={[
                      { value: 'inherit', label: t('outbounds.inherit') },
                      { value: 'default', label: t('outbounds.direct') },
                      {
                        value: 'iface',
                        label: t('outbounds.interface'),
                        disabled: capabilities?.iface_terminal.available !== true || bindOptions.length === 0,
                      },
                      { value: 'exit', label: t('outbounds.exit') },
                      { value: 'deny', label: t('outbounds.block') },
                    ]}
                  />
                  {route.type === 'iface' && (
                    <Select
                      value={route.iface}
                      disabled={capabilities?.iface_terminal.available !== true || bindOptions.length === 0}
                      onChange={(event) => changeRoute(kind, { ...route, iface: event.target.value })}
                      options={bindOptions}
                    />
                  )}
                  {route.type === 'exit' && (
                    <ExitPathList
                      label=""
                      value={{
                        paths: route.paths.length ? route.paths : [''],
                        mode: route.mode || '',
                        quality: route.quality,
                        iface: route.exit_iface,
                        expand: route.expand,
                      }}
                      onChange={(value) => changeRoute(kind, {
                        type: 'exit',
                        paths: value.paths,
                        mode: value.mode,
                        quality: value.mode === 'quality' ? value.quality : undefined,
                        exit_iface: value.iface || undefined,
                        expand: value.mode && value.paths.some((path) => path.trim() && !path.includes('/')) ? value.expand : undefined,
                      })}
                    />
                  )}
                </div>
              </div>
            );
          })}
        </div>
        {capabilities && !capabilities.iface_terminal.available && (
          <p className="outbounds-help">{t('outbounds.interfaceUnavailable', { reason: capabilities.iface_terminal.reason || '' })}</p>
        )}
        {rulesError && <div className="outbounds-error">{rulesError}</div>}
        <div className="outbounds-save">
          <Button variant="primary" disabled={rulesBusy || !cfg} onClick={() => void saveRoutes()}>
            {rulesBusy ? t('app.loading') : t('outbounds.saveRules')}
          </Button>
        </div>
        <p className="outbounds-warning">{t('outbounds.precedence')}</p>
      </Card>
    </div>
  );
}
