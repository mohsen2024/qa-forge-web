import { UiRenderer } from './modules/ui/renderer.js';
import { PcapManager } from './modules/managers/pcap.js';
import { SettingsManager } from './modules/managers/settings.js';
import { ArxmlManager } from './modules/managers/arxml.js';
import { LogAnomalyManager } from './modules/managers/log_anomaly.js';
import { TestGenManager } from './modules/managers/test_gen.js';
import { RegressionManager } from './modules/managers/regression.js';
import { CoverageManager } from './modules/managers/coverage.js';
import { ExpertAuditManager } from './modules/managers/expert_audit.js';

/**
 * QA Forge Main Application Entry Point
 */
window.app = {
    ...PcapManager,
    ...SettingsManager,
    ...ArxmlManager,
    ...LogAnomalyManager,
    ...TestGenManager,
    ...RegressionManager,
    ...CoverageManager,
    ...ExpertAuditManager,

    async init() {
        console.log('QA Forge Expert Suite Initializing...');
        try {
            this.navigate('dashboard');
            await this.checkStatus();
        } catch (e) {
            console.error('Initialization failed', e);
            const content = document.getElementById('app-content');
            if (content) {
                content.innerHTML = `
                    <div style="padding: 100px; text-align: center; color: var(--error);">
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="margin-bottom: 24px;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                        <h2>Backend Connectivity Lost</h2>
                        <p>The diagnostic engine is unreachable at <strong>https://127.0.0.1:8000</strong></p>
                        <button class="btn btn-primary" onclick="window.location.reload()" style="margin-top: 16px;">Try Reconnect</button>
                        <p style="margin-top: 24px; font-size: 0.8rem; opacity: 0.5;">Ensure 'start_qa_forge.bat' is running and you have accepted the security certificate.</p>
                    </div>`;
            }
        }
    },

    navigate(page) {
        document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
        const navItem = Array.from(document.querySelectorAll('.nav-item'))
            .find(el => el.getAttribute('onclick')?.includes(`'${page}'`));
        if (navItem) navItem.classList.add('active');

        const content = document.getElementById('app-content');
        if (!content) return;

        try {
            if (page === 'dashboard') {
                content.innerHTML = UiRenderer.renderDashboard({ llm_provider: 'Loading...' });
                fetch('/api/health/extended')
                    .then(r => r.json())
                    .then(data => {
                        // Only update if still on dashboard
                        const navItem = document.querySelector('.nav-item.active');
                        if (navItem && navItem.getAttribute('onclick')?.includes('dashboard')) {
                            content.innerHTML = UiRenderer.renderDashboard(data);
                        }
                    })
                    .catch(e => console.error("Health fetch failed:", e));
            } else if (page === 'pcap') {
            content.innerHTML = UiRenderer.renderPcap();
            this.initPcapEvents();
        } else if (page === 'arxml') {
            content.innerHTML = UiRenderer.renderArxml();
            this.initArxmlEvents();
        } else if (page === 'expert-audit') {
            content.innerHTML = UiRenderer.renderExpertAudit();
            this.initExpertAuditEvents();
        } else if (page === 'log-anomaly') {
            content.innerHTML = UiRenderer.renderLogAnomaly();
        } else if (page === 'test-gen') {
            content.innerHTML = UiRenderer.renderTestGen();
        } else if (page === 'regression') {
            content.innerHTML = UiRenderer.renderRegression();
        } else if (page === 'coverage') {
            content.innerHTML = UiRenderer.renderCoverage();
            this.fetchSignalCoverage();
        } else {
            content.innerHTML = `<div style="padding:48px; text-align:center; opacity:0.5;"><h3>${page.toUpperCase()} Module</h3><p>Development in progress...</p></div>`;
        }
        } catch (err) {
            console.error("UI Render Error:", err);
            content.innerHTML = `<div style="padding: 48px; text-align: center; color: var(--error);">
                <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-bottom: 16px;"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
                <h3>Render Error</h3>
                <p>Failed to load the ${page} view. Check the console for details.</p>
                <p style="font-size: 0.8rem; font-family: monospace; opacity: 0.8; margin-top: 16px; background: rgba(0,0,0,0.2); padding: 8px;">${err.message}</p>
            </div>`;
        }
    },

    handleLogFileUpload(e) {
        if (e.target.files.length > 0) {
            this.currentLogFile = e.target.files[0];
            document.getElementById('log-file-name').innerText = `Ready: ${this.currentLogFile.name}`;
            document.getElementById('btn-log-analyze').disabled = false;
        }
    },

    copyToClipboard(elementId) {
        const text = document.getElementById(elementId).innerText;
        navigator.clipboard.writeText(text).then(() => {
            const btn = event.target;
            const orig = btn.innerText;
            btn.innerText = 'Copied!';
            setTimeout(() => btn.innerText = orig, 2000);
        });
    },

    initArxmlEvents() {
        const fileInput = document.getElementById('arxml-file-input');
        if (fileInput) {
            fileInput.onchange = (e) => {
                if (e.target.files.length > 0) {
                    this.currentArxmlFile = e.target.files[0];
                    document.getElementById('arxml-file-name').innerText = `Ready: ${this.currentArxmlFile.name}`;
                    document.getElementById('btn-arxml-analyze').disabled = false;
                }
            };
        }
    },

    initPcapEvents() {
        const fileInput = document.getElementById('pcap-file-input');
        if (fileInput) {
            fileInput.onchange = (e) => {
                if (e.target.files.length > 0) {
                    this.currentPcapFile = e.target.files[0];
                    document.getElementById('pcap-file-name').innerText = `Ready: ${this.currentPcapFile.name}`;
                    document.getElementById('btn-pcap-analyze').disabled = false;
                }
            };
        }
        const browseBtn = document.getElementById('btn-browse-pcap');
        if (browseBtn) browseBtn.onclick = () => fileInput?.click();

        const arxmlInput = document.getElementById('pcap-arxml-input');
        if (arxmlInput) {
            arxmlInput.onchange = (e) => {
                if (e.target.files.length > 0) {
                    this.currentArxmlFile = e.target.files[0];
                    document.getElementById('pcap-arxml-name').innerText = this.currentArxmlFile.name;
                }
            };
        }
        const attachBtn = document.getElementById('btn-attach-arxml');
        if (attachBtn) attachBtn.onclick = () => arxmlInput?.click();
    },

    switchPcapTab(tab) {
        ['packets', 'convs', 'expert', 'rca'].forEach(t => {
            const btn = document.getElementById('pcap-tab-' + t);
            if (btn) btn.classList.remove('active');
        });
        const activeBtn = document.getElementById('pcap-tab-' + tab);
        if (activeBtn) activeBtn.classList.add('active');

        document.getElementById('pcap-packets-view').style.display = (tab === 'packets') ? 'flex' : 'none';
        document.getElementById('pcap-convs-view').style.display = (tab === 'convs') ? 'block' : 'none';
        document.getElementById('pcap-expert-view').style.display = (tab === 'expert') ? 'block' : 'none';
        document.getElementById('pcap-rca-view').style.display = (tab === 'rca') ? 'block' : 'none';
    },

    switchPcapSubTab(tab) {
        ['hex', 'fields'].forEach(t => {
            const btn = document.getElementById('btn-pcap-sub-' + t);
            if (btn) btn.classList.remove('active');
        });
        const activeBtn = document.getElementById('btn-pcap-sub-' + tab);
        if (activeBtn) activeBtn.classList.add('active');
        document.getElementById('pcap-inspector-hex').style.display = (tab === 'hex') ? 'block' : 'none';
        document.getElementById('pcap-inspector-fields').style.display = (tab === 'fields') ? 'block' : 'none';
    },

    toggleSidebar() {
        const sidebar = document.querySelector('.sidebar');
        if (sidebar) {
            sidebar.classList.toggle('collapsed');
        }
    }
};

// Initialize — handle both sync and async DOM states
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => window.app.init());
} else {
    window.app.init();
}
