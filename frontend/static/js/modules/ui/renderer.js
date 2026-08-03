import { renderDashboard } from './pages/dashboard.js';
import { renderPcap } from './pages/pcap.js';
import { renderArxml } from './pages/arxml.js';
import { renderExpertAudit } from './pages/expert_audit.js';
import { renderLogAnomaly } from './pages/log_anomaly.js';
import { renderTestGen } from './pages/test_gen.js';
import { renderRegression } from './pages/regression.js';
import { renderCoverage } from './pages/coverage.js';

export const UiRenderer = {
    renderDashboard,
    renderPcap,
    renderArxml,
    renderExpertAudit,
    renderLogAnomaly,
    renderTestGen,
    renderRegression,
    renderCoverage
};
