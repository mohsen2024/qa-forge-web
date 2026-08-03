import { ApiClient } from '../api/client.js';

/**
 * QA Forge Regression Manager
 */
export const RegressionManager = {
    currentRegressionFile: null,

    handleRegressionFileUpload(e) {
        if (e.target.files.length > 0) {
            this.currentRegressionFile = e.target.files[0];
            document.getElementById('regression-file-name').innerText = `Ready: ${this.currentRegressionFile.name}`;
            document.getElementById('btn-regression-analyze').disabled = false;
        }
    },

    async analyzeRegression() {
        const btn = document.getElementById('btn-regression-analyze');
        if (!this.currentRegressionFile || !btn) return;
        
        const origHtml = btn.innerHTML;
        btn.innerHTML = '<span class="loading-spinner" style="width:14px; height:14px; border-width:2px;"></span> Analyzing...';
        btn.disabled = true;
        
        const formData = new FormData();
        formData.append("file", this.currentRegressionFile);
        
        try {
            const data = await ApiClient.post('/api/regression/analyze', formData, true);
            if (data.error) {
                alert("Error: " + data.error);
            } else {
                this.renderRegressionResults(data);
            }
        } catch (e) {
            console.error('Regression analysis failed', e);
            alert("Failed to analyze regression suite.");
        } finally {
            btn.innerHTML = origHtml;
            btn.disabled = false;
        }
    },

    renderRegressionResults(data) {
        const resultsEl = document.getElementById('regression-results');
        if (!resultsEl) return;
        resultsEl.style.display = 'block';
        
        document.getElementById('regression-stat-suites').innerText = data.total_suites || 0;
        document.getElementById('regression-stat-tests').innerText = data.total_tests || 0;
        
        const listEl = document.getElementById('regression-suite-list');
        if (listEl && data.suites) {
            listEl.innerHTML = '';
            data.suites.forEach(suite => {
                const row = document.createElement('div');
                row.className = 'card';
                row.style.marginBottom = '12px';
                row.innerHTML = `
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span style="font-weight:bold; color:var(--text-primary);">${suite.name}</span>
                        <span style="font-family:var(--font-mono); font-size:0.8rem; background:rgba(34,211,238,0.1); color:var(--accent); padding:2px 8px; border-radius:4px;">${suite.tests.length} tests</span>
                    </div>
                `;
                
                if (suite.tests.length > 0) {
                    const testContainer = document.createElement('div');
                    testContainer.style.marginTop = '12px';
                    testContainer.style.paddingLeft = '12px';
                    testContainer.style.borderLeft = '2px solid var(--border)';
                    
                    suite.tests.forEach(t => {
                        const testRow = document.createElement('div');
                        testRow.style.fontSize = '0.85rem';
                        testRow.style.marginBottom = '4px';
                        testRow.style.color = 'var(--text-muted)';
                        testRow.innerText = '✓ ' + t;
                        testContainer.appendChild(testRow);
                    });
                    row.appendChild(testContainer);
                }
                
                listEl.appendChild(row);
            });
        }
    }
};
