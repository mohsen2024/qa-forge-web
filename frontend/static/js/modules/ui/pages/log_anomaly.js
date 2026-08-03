export function renderLogAnomaly() {
        return `
            <div style="margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end;">
                <div>
                    <h1>Log Anomaly Engine</h1>
                    <p>Entropy-based risk scoring for testing traces and ECU logs.</p>
                </div>
                <div style="display: flex; gap: 8px;">
                    <button class="btn btn-secondary btn-xs" onclick="app.exportLogReport('pdf')" style="border-color: var(--primary); color: var(--primary);">Export PDF</button>
                    <button class="btn btn-secondary btn-xs" onclick="app.exportLogReport('html')" style="border-color: var(--accent); color: var(--accent);">Export HTML</button>
                </div>
            </div>
            <div class="card" style="margin-bottom: 24px;">
                <div id="log-upload-zone" class="upload-zone" onclick="document.getElementById('log-file-input').click()">
                    <svg class="upload-icon" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                    <h3 style="margin-bottom: 8px; color: var(--text-primary);">Upload System Logs (.log, .txt)</h3>
                    <p style="font-size: 0.9rem;" id="log-file-name">Click or drag log files here</p>
                    <input type="file" id="log-file-input" style="display: none;" onchange="app.handleLogFileUpload(event)">
                </div>
                <div style="margin-top: 16px; text-align: right;">
                    <button class="btn btn-primary" id="btn-log-analyze" onclick="app.analyzeLogs()" disabled>Run Anomaly Scan</button>
                </div>
            </div>
            <div id="log-results" style="display: none;">
                <div class="grid" style="margin-bottom: 24px; grid-template-columns: repeat(3, 1fr);">
                    <div class="card" style="padding: 16px; text-align: center; border-bottom: 2px solid var(--accent);">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Lines Parsed</div>
                        <div id="log-stat-lines" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0</div>
                    </div>
                    <div class="card" style="padding: 16px; text-align: center; border-bottom: 2px solid var(--error);">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">High-Risk Lines</div>
                        <div id="log-stat-anomalies" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0</div>
                    </div>
                    <div class="card" style="padding: 16px; text-align: center; border-bottom: 2px solid var(--primary);">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Avg Entropy</div>
                        <div id="log-stat-avg-score" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0.00</div>
                    </div>
                </div>
                <div class="card" style="margin-bottom: 24px; border: 1px solid rgba(34,211,238,0.2); background: rgba(34,211,238,0.02);">
                    <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 12px;">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>
                        <h4 style="margin: 0; color: var(--text-primary);">AI Audit Expert: Root Cause Hypothesis</h4>
                    </div>
                    <div id="log-ai-insight" class="insight-box" style="margin:0;"></div>
                </div>
                <div id="log-anomaly-list" style="margin-top: 16px; display: flex; flex-direction: column; gap: 8px;"></div>
                <h3 style="margin-top: 32px;">Correlated System Incidents</h3>
                <div id="log-incident-list" style="margin-top: 16px; display: flex; flex-direction: column; gap: 16px;"></div>
            </div>
        `;
    }
