import { ApiClient } from '../api/client.js';

/**
 * QA Forge ARXML Manager
 */
export const ArxmlManager = {
    currentArxmlFile: null,

    async analyzeArxml() {
        const btn = document.getElementById('btn-arxml-analyze');
        if (!this.currentArxmlFile || !btn) return;
        const orig = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px;height:14px;border-width:2px;"></span> Parsing...';
        btn.disabled = true;
        const formData = new FormData();
        formData.append('file', this.currentArxmlFile);
        try {
            const data = await ApiClient.post('/api/arxml/analyze', formData, true);
            if (data.error) { alert('Error: ' + data.error); return; }
            this.renderArxmlResults(data);
        } catch (e) {
            alert('ARXML analysis failed: ' + e.message);
        } finally {
            btn.innerHTML = orig;
            btn.disabled = false;
        }
    },

    renderArxmlResults(data) {
        const resultsEl = document.getElementById('arxml-results');
        if (resultsEl) resultsEl.style.display = 'block';
        const framesEl = document.getElementById('arxml-stat-frames');
        const signalsEl = document.getElementById('arxml-stat-signals');
        if (framesEl) framesEl.innerText = data.frames?.length || 0;
        if (signalsEl) signalsEl.innerText = data.signals?.length || 0;
        const frameList = document.getElementById('arxml-frame-list');
        if (frameList && data.frames) {
            frameList.innerHTML = '';
            data.frames.forEach(frame => {
                const item = document.createElement('div');
                item.style.cssText = 'padding:10px 12px; border-bottom:1px solid var(--border); cursor:pointer; transition:background 0.15s;';
                item.innerHTML = `<div style="font-weight:600; font-size:0.85rem;">${frame.name || 'Unknown Frame'}</div><div style="font-size:0.75rem; opacity:0.5; font-family:var(--font-mono);">ID: ${frame.can_id || 'N/A'} | ${frame.signals?.length || 0} signals</div>`;
                item.addEventListener('mouseenter', () => item.style.background = 'rgba(255,255,255,0.03)');
                item.addEventListener('mouseleave', () => item.style.background = '');
                item.addEventListener('click', () => this.showArxmlDetail(frame));
                frameList.appendChild(item);
            });
        }
    },

    showArxmlDetail(frame) {
        const pane = document.getElementById('arxml-detail-pane');
        if (!pane) return;
        pane.innerHTML = `
            <div style="padding:24px;">
                <h3 style="margin-bottom:4px;">${frame.name}</h3>
                <div style="font-family:var(--font-mono); font-size:0.8rem; color:var(--accent); margin-bottom:24px;">CAN ID: ${frame.can_id || 'N/A'} | PDU: ${frame.pdu || 'N/A'}</div>
                <h4 style="font-size:0.8rem; text-transform:uppercase; opacity:0.5; margin-bottom:12px;">Signal Map</h4>
                ${(frame.signals || []).map(s => `
                    <div style="display:flex; justify-content:space-between; padding:8px 0; border-bottom:1px solid var(--border);">
                        <span style="font-weight:600;">${s.name}</span>
                        <span style="font-family:var(--font-mono); font-size:0.8rem; opacity:0.6;">${s.start_bit ?? '?'}bit | ${s.length ?? '?'}len | ${s.unit || ''}</span>
                    </div>`).join('')}
            </div>`;
    }
};
