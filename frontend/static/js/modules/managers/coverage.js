import { ApiClient } from '../api/client.js';

/**
 * QA Forge Coverage Manager
 */
export const CoverageManager = {
    currentCoverageFile: null,

    handleCoverageFileUpload(e) {
        if (e.target.files.length > 0) {
            this.currentCoverageFile = e.target.files[0];
            document.getElementById('coverage-file-name').innerText = `Ready: ${this.currentCoverageFile.name}`;
            document.getElementById('btn-coverage-analyze').disabled = false;
        }
    },

    async analyzeCoverage() {
        const btn = document.getElementById('btn-coverage-analyze');
        if (!this.currentCoverageFile || !btn) return;
        
        const origHtml = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px; height:14px; border-width:2px;"></span> Analyzing...';
        btn.disabled = true;
        
        const formData = new FormData();
        formData.append("file", this.currentCoverageFile);
        
        try {
            const data = await ApiClient.post('/api/coverage/analyze', formData, true);
            if (data.error) {
                alert("Error: " + data.error);
            } else {
                this.renderCoverageResults(data);
            }
        } catch (e) {
            console.error('Coverage analysis failed', e);
            alert("Failed to analyze coverage.");
        } finally {
            btn.innerHTML = origHtml;
            btn.disabled = false;
        }
    },

    async fetchSignalCoverage() {
        try {
            const data = await ApiClient.get('/api/coverage/summary');
            if (!data.error) {
                this.renderSignalCoverage(data);
            }
        } catch (e) {
            console.error('Failed to fetch signal coverage', e);
        }
    },

    renderSignalCoverage(data) {
        const resultsEl = document.getElementById('coverage-results');
        if (!resultsEl) return;
        resultsEl.style.display = 'block';
        
        const sum = data.summary || {};
        document.getElementById('cov-stat-rate').innerText = (sum.coverage_pct || 0).toFixed(1) + '%';
        document.getElementById('cov-stat-lines').innerText = sum.observed_signals || 0;
        document.getElementById('cov-stat-uncovered').innerText = sum.cold_spots_count || 0;
        document.getElementById('cov-stat-lines').previousElementSibling.innerText = 'Observed Signals';
        document.getElementById('cov-stat-uncovered').previousElementSibling.innerText = 'Cold Spots';

        // Render Heatmap
        const gapsList = document.getElementById('coverage-gaps-list');
        gapsList.innerHTML = `
            <div class="card" style="margin-bottom: 24px;">
                <h4 style="margin: 0 0 16px 0;">Signal Coverage Heatmap</h4>
                <div id="signal-heatmap-grid" style="display: grid; grid-template-columns: repeat(auto-fill, minmax(120px, 1fr)); gap: 8px;"></div>
            </div>
            <h4>Architecture Cold Spots (Top 50 Uncovered)</h4>
            <div id="cold-spots-list" style="display: flex; flex-direction: column; gap: 8px; margin-top: 16px;"></div>
        `;

        const heatmapGrid = document.getElementById('signal-heatmap-grid');
        const heatmap = data.heatmap || {};
        Object.entries(heatmap).forEach(([pdu, pct]) => {
            const div = document.createElement('div');
            div.style.padding = '8px';
            div.style.borderRadius = '4px';
            div.style.fontSize = '0.75rem';
            div.style.textAlign = 'center';
            div.style.border = '1px solid var(--border)';
            const alpha = (pct / 100) * 0.3 + 0.05;
            div.style.background = pct > 80 ? `rgba(16,185,129,${alpha})` : pct > 20 ? `rgba(245,158,11,${alpha})` : `rgba(239,68,68,${alpha})`;
            div.style.borderColor = pct > 80 ? '#10B981' : pct > 20 ? '#F59E0B' : '#EF4444';
            div.innerHTML = `
                <div style="font-weight:bold; overflow:hidden; text-overflow:ellipsis;">${pdu}</div>
                <div style="font-family:var(--font-mono);">${pct.toFixed(0)}%</div>
            `;
            heatmapGrid.appendChild(div);
        });

        const coldSpotsList = document.getElementById('cold-spots-list');
        const coldSpots = data.cold_spots || [];
        coldSpots.forEach(s => {
            const item = document.createElement('div');
            item.className = 'finding-card';
            item.style.padding = '8px 12px';
            item.style.display = 'flex';
            item.style.justifyContent = 'space-between';
            item.innerHTML = `
                <span style="font-size:0.85rem;">${s.name}</span>
                <span class="badge badge-info" style="font-size:0.65rem;">${s.pdu}</span>
            `;
            coldSpotsList.appendChild(item);
        });
    },

    renderCoverageResults(data) {
        const resultsEl = document.getElementById('coverage-results');
        if (!resultsEl) return;
        resultsEl.style.display = 'block';
        
        const sum = data.summary;
        document.getElementById('cov-stat-rate').innerText = (sum["line-rate"] * 100).toFixed(1) + '%';
        document.getElementById('cov-stat-lines').innerText = sum["lines-valid"];
        document.getElementById('cov-stat-uncovered').innerText = sum["lines-valid"] - sum["lines-covered"];
        
        const gapsList = document.getElementById('coverage-gaps-list');
        if (gapsList && data.gaps) {
            gapsList.innerHTML = '';
            data.gaps.forEach(gap => {
                const card = document.createElement('div');
                card.className = 'finding-card';
                card.style.borderLeft = `4px solid ${gap.coverage_percentage < 50 ? 'var(--error)' : 'var(--warning)'}`;
                card.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:flex-start;">
                        <div>
                            <div style="font-weight:600; color:var(--text-primary); margin-bottom:4px;">${gap.filename}</div>
                            <div style="font-size:0.8rem; opacity:0.6;">Missing lines: <span style="font-family:var(--font-mono);">${gap.missing_lines}</span></div>
                        </div>
                        <div style="font-family:var(--font-mono); font-weight:bold; color:${gap.coverage_percentage < 50 ? 'var(--error)' : 'var(--warning)'}; font-size:1.1rem;">
                            ${gap.coverage_percentage.toFixed(1)}%
                        </div>
                    </div>
                `;
                gapsList.appendChild(card);
            });
        }
    }
};
