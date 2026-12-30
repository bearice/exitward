// Openers for every detail drawer. Review / host drawers own their route
// param (review=<id>, host=<net>/<id>) so the open drawer is bookmarkable.
import { useMemo } from 'react';
import type { BackAction } from '../components/Drawer';
import type { AgentFilter, AuditEntry, Baseline, Exemption, Flow, Gateway, Host, PolicyRule, Suppression } from '../types/api';
import { ReviewDrawer } from '../pages/drawers/ReviewDrawer';
import { HostDrawer } from '../pages/drawers/HostDrawer';
import { AgentFilterDetail, AuditDetail, BaselineDetail, ExemptionDetail, FlowDetail, GatewayDetail, PolicyDetail, SuppressionDetail } from '../pages/drawers/RecordDetails';
import { useConsole } from './useConsole';

export function useDrawers() {
  const { openDrawer, setParams } = useConsole();
  return useMemo(() => {
    const showReview = (id: string) => {
      setParams({ review: id });
      openDrawer(<ReviewDrawer id={id} />);
    };
    const showHost = (netId: string, hostId: string, known?: Host) => {
      setParams({ host: netId + '/' + hostId });
      openDrawer(<HostDrawer netId={netId} hostId={hostId} known={known} />);
    };
    const backToHost = (netId: string, hostId: string): BackAction => ({ label: 'Back to host', fn: () => showHost(netId, hostId) });
    return {
      showReview,
      showHost,
      backToHost,
      showFlow: (f: Flow, back?: BackAction) => openDrawer(<FlowDetail f={f} back={back} />, { clearParams: back ? ['host'] : [] }),
      showBaseline: (b: Baseline, back?: BackAction) => openDrawer(<BaselineDetail b={b} back={back} />, { clearParams: back ? ['host'] : [] }),
      showPolicy: (r: PolicyRule) => openDrawer(<PolicyDetail r={r} />, { clearParams: [] }),
      showSuppression: (r: Suppression) => openDrawer(<SuppressionDetail r={r} />, { clearParams: [] }),
      showExemption: (r: Exemption) => openDrawer(<ExemptionDetail r={r} />, { clearParams: [] }),
      showGateway: (a: Gateway) => openDrawer(<GatewayDetail a={a} />, { clearParams: [] }),
      showAgentFilter: (r: AgentFilter) => openDrawer(<AgentFilterDetail r={r} />, { clearParams: [] }),
      showAudit: (e: AuditEntry) => openDrawer(<AuditDetail e={e} />, { clearParams: [] }),
    };
  }, [openDrawer, setParams]);
}
