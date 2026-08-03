export function renderCoverage() {
        return `
            <div style="margin-bottom: 24px;"><h1>Test Coverage Visualizer</h1><p>Coverage analysis and parsed missing gaps.</p></div>
            <div class="card" style="margin-bottom: 24px; padding: 24px;">
                <div style="border: 2px dashed var(--border); border-radius: 8px; padding: 24px; text-align: center; cursor: pointer;" onclick="document.getElementById('coverage-file-input').click()">
                    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" stroke-width="2" style="margin-bottom: 12px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                    <h3 style="margin-bottom: 8px;">Upload Coverage XML</h3>
                    <div id="coverage-file-name" style="font-size: 0.9rem; color: var(--text-muted);">Choose coverage.xml</div>
                    <input type="file" id="coverage-file-input" style="display: none;" accept=".xml" onchange="app.handleCoverageFileUpload(event)">
                </div>
                <div style="text-align: right; margin-top: 16px;">
                    <button class="btn btn-primary" id="btn-coverage-analyze" onclick="app.analyzeCoverage()" disabled>Generate Coverage Map</button>
                </div>
            </div>
            <div id="coverage-results" style="display: none;">
                <div class="grid" style="grid-template-columns: repeat(3, 1fr); margin-bottom: 24px;">
                    <div class="card" style="text-align: center; border-bottom: 2px solid var(--accent); padding: 16px;">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Coverage Rate</div>
                        <div id="cov-stat-rate" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px; color: var(--accent);">0%</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 2px solid var(--primary); padding: 16px;">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Valid Lines</div>
                        <div id="cov-stat-lines" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 2px solid var(--error); padding: 16px;">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Uncovered Lines</div>
                        <div id="cov-stat-uncovered" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px; color: var(--error);">0</div>
                    </div>
                </div>
                <h3>Coverage Gaps</h3>
                <div id="coverage-gaps-list" style="display: flex; flex-direction: column; gap: 8px;"></div>
            </div>
        `;
    }
