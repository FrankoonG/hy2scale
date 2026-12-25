import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Button, Input, Select, Toggle, FormGroup, FormGrid, FormStack, Hint, SectionDivider, useToast } from '@hy2scale/ui';
import { exitPathToApi, apiToExitPath, type ExitPathValue } from '@/components/ExitPathList';
import ExitChoice from '@/components/policy/ExitChoice';
import * as api from '@/api';
import { useServerFormInit } from '@/hooks/useFormInit';
import VPNStatus from './VPNStatus';

const ENC_OPTIONS = [
  { id: 'aes256gcm', label: 'AES-256-GCM-16' },
  { id: 'aes128gcm', label: 'AES-128-GCM-16' },
  { id: 'chacha20poly1305', label: 'ChaCha20-Poly1305' },
  { id: 'aes256', label: 'AES-256-CBC' },
  { id: 'aes192', label: 'AES-192-CBC' },
  { id: 'aes128', label: 'AES-128-CBC' },
];

const HASH_OPTIONS = [
  { id: 'sha256', label: 'SHA2-256' },
  { id: 'sha384', label: 'SHA2-384' },
  { id: 'sha512', label: 'SHA2-512' },
  { id: 'sha1', label: 'SHA1 (Legacy)' },
];

const DH_OPTIONS = [
  { id: 'curve25519', label: 'Curve25519 (31)' },
  { id: 'ecp256', label: 'ECP-256 (19)' },
  { id: 'ecp384', label: 'ECP-384 (20)' },
  { id: 'ecp521', label: 'ECP-521 (21)' },
  { id: 'modp2048', label: 'MODP-2048 (14)' },
  { id: 'modp3072', label: 'MODP-3072 (15)' },
  { id: 'modp4096', label: 'MODP-4096 (16)' },
  { id: 'modp1024', label: 'MODP-1024 (2, Legacy)' },
];

function AlgChecks({
  options,
  selected,
  onToggle,
}: {
  options: { id: string; label: string }[];
  selected: string[];
  onToggle: (id: string) => void;
}) {
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
      {options.map((opt) => {
        const active = selected.includes(opt.id);
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onToggle(opt.id)}
            style={{
              padding: '4px 10px',
              fontSize: 12,
              borderRadius: 6,
              border: active ? '1px solid var(--accent, #22c55e)' : '1px solid var(--border, #333)',
              background: active ? 'rgba(34, 197, 94, 0.14)' : 'transparent',
              color: 'inherit',
              cursor: 'pointer',
            }}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export default function IKEv2Tab() {
  const { t } = useTranslation();
  const toast = useToast();
  const queryClient = useQueryClient();

  const ikev2Q = useQuery({ queryKey: ['ikev2'], queryFn: api.getIKEv2, refetchInterval: 5000 });
  const ikev2 = ikev2Q.data;
  const { data: certs = [] } = useQuery({ queryKey: ['certs'], queryFn: api.getCerts });

  const [enabled, setEnabled] = useState(false);
  const [mode, setMode] = useState<'mschapv2' | 'psk'>('mschapv2');
  const [pool, setPool] = useState('');
  const [pool6, setPool6] = useState('');
  const [disableIPv6, setDisableIPv6] = useState(false);
  const [certId, setCertId] = useState('');
  const [psk, setPsk] = useState('');
  const [pskUserMode, setPskUserMode] = useState(false);
  const [localId, setLocalId] = useState('');
  const [remoteId, setRemoteId] = useState('');
  const [mtu, setMtu] = useState('1400');
  const [exitPath, setExitPath] = useState<ExitPathValue>({ paths: [''], mode: '' });
  const [exitPolicy, setExitPolicy] = useState('');
  const [compatDevices, setCompatDevices] = useState<('android' | 'windows' | 'ios')[]>(['android', 'windows', 'ios']);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [ikeEnc, setIkeEnc] = useState<string[]>([]);
  const [ikePrf, setIkePrf] = useState<string[]>([]);
  const [ikeInteg, setIkeInteg] = useState<string[]>([]);
  const [ikeDh, setIkeDh] = useState<string[]>([]);
  const [espEnc, setEspEnc] = useState<string[]>([]);
  const [espInteg, setEspInteg] = useState<string[]>([]);
  const [allowLegacy, setAllowLegacy] = useState(true);
  const [esn, setEsn] = useState(false);
  const [mobike, setMobike] = useState(true);
  const [fragmentation, setFragmentation] = useState(true);
  const [dpdInterval, setDpdInterval] = useState('30');
  const [ikeLifetime, setIkeLifetime] = useState('28800');
  const [childLifetime, setChildLifetime] = useState('3600');
  const [loading, setLoading] = useState(false);

  // Seed once from the first fetch; refetches must not revert unsaved edits.
  const resync = useServerFormInit(ikev2Q, (d) => {
    const ikev2 = d;
    if (ikev2) {
      setEnabled(ikev2.enabled);
      setMode(ikev2.mode || 'mschapv2');
      setPool(ikev2.pool || '');
      setPool6(ikev2.pool6 || '');
      setDisableIPv6(!!ikev2.disable_ipv6);
      setCertId(ikev2.cert_id || '');
      setPsk(ikev2.psk || '');
      setPskUserMode(!!ikev2.psk_user_mode);
      setLocalId(ikev2.local_id || '');
      setRemoteId(ikev2.remote_id || '');
      setMtu(String(ikev2.mtu || 1400));
      setExitPath(apiToExitPath(ikev2.default_exit, ikev2.default_exit_paths, ikev2.default_exit_mode, ikev2.default_exit_quality, ikev2.default_exit_iface, ikev2.default_exit_expand));
      setExitPolicy(ikev2.default_exit_policy || '');
      setCompatDevices((ikev2.compat_devices || ['android', 'windows', 'ios'])
        .filter((device): device is 'android' | 'windows' | 'ios' => ['android', 'windows', 'ios'].includes(device)));
      setIkeEnc(ikev2.ike_enc || []);
      setIkePrf(ikev2.ike_prf || []);
      setIkeInteg(ikev2.ike_integ || []);
      setIkeDh(ikev2.ike_dh || []);
      setEspEnc(ikev2.esp_enc || []);
      setEspInteg(ikev2.esp_integ || []);
      setAllowLegacy(ikev2.allow_legacy !== false);
      setEsn(!!ikev2.esn);
      setMobike(ikev2.mobike !== false);
      setFragmentation(ikev2.fragmentation !== false);
      setDpdInterval(String(ikev2.dpd_interval_s || 30));
      setIkeLifetime(String(ikev2.ike_lifetime_s || 28800));
      setChildLifetime(String(ikev2.child_lifetime_s || 3600));
    }
  });

  const toggleItem = (list: string[], setter: (v: string[]) => void, id: string) => {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  };

  const toggleCompatDevice = (device: 'android' | 'windows' | 'ios') => {
    if (compatDevices.includes(device) && compatDevices.length === 1) {
      toast.error('Select at least one compatibility profile.');
      return;
    }
    setCompatDevices(compatDevices.includes(device)
      ? compatDevices.filter((item) => item !== device)
      : [...compatDevices, device]);
  };

  const handleSave = async () => {
    if (!pool) { toast.error(t('ikev2.poolRequired')); return; }
    if (mode === 'mschapv2' && !certId) { toast.error(t('ikev2.certRequired')); return; }
    if (mode === 'psk' && !psk) { toast.error(t('ikev2.pskRequired')); return; }

    setLoading(true);
    try {
      const exitData = mode === 'psk' ? exitPathToApi(exitPath) : {};
      await api.updateIKEv2({
        enabled, mode, pool, pool6: pool6.trim(), disable_ipv6: disableIPv6,
        cert_id: certId, psk, local_id: localId, remote_id: remoteId.trim(), psk_user_mode: pskUserMode,
        mtu: parseInt(mtu) || 1400,
        compat_preset: compatDevices.length ? 'all' : 'custom',
        compat_devices: compatDevices,
        ike_enc: ikeEnc,
        ike_prf: ikePrf,
        ike_integ: ikeInteg,
        ike_dh: ikeDh,
        esp_enc: espEnc,
        esp_integ: espInteg,
        allow_legacy: allowLegacy,
        esn,
        mobike,
        fragmentation,
        dpd_interval_s: parseInt(dpdInterval) || 30,
        ike_lifetime_s: parseInt(ikeLifetime) || 28800,
        child_lifetime_s: parseInt(childLifetime) || 3600,
        default_exit: (exitData as any).exit_via || '',
        default_exit_paths: (exitData as any).exit_paths,
        default_exit_mode: (exitData as any).exit_mode,
        default_exit_quality: (exitData as any).exit_quality,
        default_exit_iface: (exitData as any).exit_iface,
        default_exit_expand: (exitData as any).exit_expand,
        default_exit_policy: mode === 'psk' ? exitPolicy : undefined,
      } as any);
      toast.success(t('ikev2.saved'));
      resync();
      queryClient.invalidateQueries({ queryKey: ['ikev2'] });
    } catch (e: any) {
      toast.error(String(e.message || e));
    } finally {
      setLoading(false);
    }
  };

  const certOptions = [
    { value: '', label: t('ikev2.selectCACert') },
    ...certs.filter((c) => !!c.key_file).map((c) => ({ value: c.id, label: c.name || c.id })),
  ];

  return (
    <Card fill={1} title={<>{t('ikev2.title')} <VPNStatus running={ikev2?.running} connected={ikev2?.connected} /></>}>
      <FormStack maxWidth={560}>
        <FormGrid>
          <FormGroup label={t('ikev2.mode')}>
            <Select
              value={mode}
              onChange={(e) => setMode(e.target.value as any)}
              options={[
                { value: 'mschapv2', label: t('ikev2.modeMschapv2') },
                { value: 'psk', label: t('ikev2.modePsk') },
              ]}
            />
          </FormGroup>
          <FormGroup label={t('app.enabled')}>
            <Toggle checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          </FormGroup>
        </FormGrid>

        <FormGrid>
          <FormGroup label={t('ikev2.localId')}>
            <Input value={localId} onChange={(e) => setLocalId(e.target.value)} placeholder={t('ikev2.localIdHint')} />
          </FormGroup>
          <FormGroup label="Remote ID (optional)" hint="Empty or %any accepts all clients">
            <Input value={remoteId} onChange={(e) => setRemoteId(e.target.value)} placeholder="%any" />
          </FormGroup>
        </FormGrid>

        <FormGrid>
          <FormGroup label={t('ikev2.pool')} required>
            <Input value={pool} onChange={(e) => setPool(e.target.value)} placeholder="192.168.26.1/24" />
          </FormGroup>
          <FormGroup label={t('ikev2.mtu')}>
            <Input type="number" value={mtu} onChange={(e) => setMtu(e.target.value)} placeholder="1400" />
          </FormGroup>
        </FormGrid>

        <FormGrid>
          <FormGroup label="Disable IPv6 in IKEv2" hint="Do not allocate or push IPv6 addresses or IPv6 routes to IKEv2 clients">
            <Toggle checked={disableIPv6} onChange={(e) => setDisableIPv6(e.target.checked)} data-testid="ikev2-disable-ipv6" />
          </FormGroup>
          {!disableIPv6 && (
            <FormGroup label={t('ikev2.pool6')}>
              <Input value={pool6} onChange={(e) => setPool6(e.target.value)} placeholder="fd00:10:10::1/64" />
            </FormGroup>
          )}
        </FormGrid>

        {mode === 'mschapv2' ? (
          <>
            <FormGroup label={t('ikev2.cert')} required>
              <Select value={certId} onChange={(e) => setCertId(e.target.value)} options={certOptions} />
            </FormGroup>
            <Hint>{t('ikev2.certDesc')}</Hint>
          </>
        ) : (
          <>
            <FormGroup label={t('ikev2.psk')} required>
              <Input value={psk} onChange={(e) => setPsk(e.target.value)} />
            </FormGroup>
            <FormGroup label={t('ikev2.pskUserMode')}>
              <Toggle checked={pskUserMode} onChange={(e) => setPskUserMode(e.target.checked)} data-testid="psk-user-mode" />
            </FormGroup>
            {pskUserMode ? (
              <Hint>{t('ikev2.pskUserModeDesc')}</Hint>
            ) : (
              <>
                <ExitChoice policy={exitPolicy} onPolicy={setExitPolicy} exit={exitPath} onExit={setExitPath} label={t('ikev2.defaultExit')} />
                <Hint>{t('ikev2.pskDesc')}</Hint>
              </>
            )}
          </>
        )}

        <SectionDivider>Encryption &amp; Device Compatibility</SectionDivider>
        <FormGrid>
          <FormGroup label="Compatibility profiles" hint="The selected device suites are combined. Use Advanced Crypto below to further restrict algorithms.">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
              {(['android', 'windows', 'ios'] as const).map((device) => (
                <label key={device} style={{ display: 'inline-flex', alignItems: 'center', gap: 7, textTransform: 'capitalize' }}>
                  <input type="checkbox" checked={compatDevices.includes(device)} onChange={() => toggleCompatDevice(device)} />
                  {device === 'ios' ? 'iOS' : device}
                </label>
              ))}
            </div>
          </FormGroup>
          <FormGroup label="Allow Legacy (SHA1 / MODP-1024)" hint="Enable for older Windows/Android clients">
            <Toggle checked={allowLegacy} onChange={(e) => setAllowLegacy(e.target.checked)} />
          </FormGroup>
        </FormGrid>

        <FormGrid>
          <FormGroup label="MOBIKE (RFC 4555)" hint="Seamless Wi-Fi / mobile roaming">
            <Toggle checked={mobike} onChange={(e) => setMobike(e.target.checked)} />
          </FormGroup>
          <FormGroup label="IKE Fragmentation (RFC 7383)" hint="Improves handshake over restrictive MTUs">
            <Toggle checked={fragmentation} onChange={(e) => setFragmentation(e.target.checked)} />
          </FormGroup>
        </FormGrid>

        <div>
          <Button variant="default" onClick={() => setShowAdvanced((s) => !s)}>
            {showAdvanced ? 'Hide Advanced Crypto & Lifetimes' : 'Show Advanced Crypto & Lifetimes'}
          </Button>
        </div>

        {showAdvanced && (
          <FormStack gap={14}>
            <FormGroup label="IKE Encryption" hint="Empty = preset default">
              <AlgChecks options={ENC_OPTIONS} selected={ikeEnc} onToggle={(id) => toggleItem(ikeEnc, setIkeEnc, id)} />
            </FormGroup>
            <FormGroup label="IKE PRF" hint="Empty = preset default">
              <AlgChecks options={HASH_OPTIONS} selected={ikePrf} onToggle={(id) => toggleItem(ikePrf, setIkePrf, id)} />
            </FormGroup>
            <FormGroup label="IKE Integrity (CBC suites)" hint="Empty = preset default">
              <AlgChecks options={HASH_OPTIONS} selected={ikeInteg} onToggle={(id) => toggleItem(ikeInteg, setIkeInteg, id)} />
            </FormGroup>
            <FormGroup label="IKE DH Groups" hint="Empty = preset default">
              <AlgChecks options={DH_OPTIONS} selected={ikeDh} onToggle={(id) => toggleItem(ikeDh, setIkeDh, id)} />
            </FormGroup>
            <FormGroup label="ESP Encryption" hint="Empty = preset default">
              <AlgChecks options={ENC_OPTIONS} selected={espEnc} onToggle={(id) => toggleItem(espEnc, setEspEnc, id)} />
            </FormGroup>
            <FormGroup label="ESP Integrity (CBC suites)" hint="Empty = preset default">
              <AlgChecks options={HASH_OPTIONS} selected={espInteg} onToggle={(id) => toggleItem(espInteg, setEspInteg, id)} />
            </FormGroup>
            <FormGrid>
              <FormGroup label="ESN (Extended Seq Numbers)">
                <Toggle checked={esn} onChange={(e) => setEsn(e.target.checked)} />
              </FormGroup>
              <FormGroup label="DPD Interval">
                <Input type="number" suffix="s" value={dpdInterval} onChange={(e) => setDpdInterval(e.target.value)} />
              </FormGroup>
            </FormGrid>
            <FormGrid>
              <FormGroup label="IKE SA Lifetime">
                <Input type="number" suffix="s" value={ikeLifetime} onChange={(e) => setIkeLifetime(e.target.value)} />
              </FormGroup>
              <FormGroup label="Child SA Lifetime">
                <Input type="number" suffix="s" value={childLifetime} onChange={(e) => setChildLifetime(e.target.value)} />
              </FormGroup>
            </FormGrid>
          </FormStack>
        )}

        <Button variant="primary" className="align-start" onClick={handleSave} loading={loading}>{t('app.save')}</Button>
      </FormStack>
    </Card>
  );
}
