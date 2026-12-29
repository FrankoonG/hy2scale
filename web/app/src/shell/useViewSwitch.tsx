import { useTranslation } from 'react-i18next';
import { IconList, IconNetwork, useConfirm } from '@hy2scale/ui';
import type { BarAction } from '@/store/barActions';
import { usePageView, type TopoPage } from '@/store/pageView';

/** The page action that switches between the list and the topology view. */
export function useViewSwitch(page: TopoPage): BarAction {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [view, setView] = usePageView(page);
  const topo = view === 'topo';
  return {
    key: 'view', pin: true, testId: 'view-switch', icon: topo ? <IconList /> : <IconNetwork />, label: t(topo ? 'app.viewList' : 'app.viewTopo'),
    onClick: async () => {
      // the rules graph is experimental: confirmed on every switch to it
      if (page === 'rules' && !topo && !await confirm({
        title: t('rules.graph.experimentalTitle'), message: t('rules.graph.experimentalMsg'), confirmText: t('rules.graph.experimentalGo'),
      })) return;
      setView(topo ? 'list' : 'topo');
    },
  };
}
