export function renderArxml() {
        return `
            <div style="margin-bottom: 24px;"><h1>ARXML &amp; FIBEX Explorer</h1><p>Deep traversal of AUTOSAR system descriptions and network configurations.</p></div>
            <div class="grid" style="grid-template-columns: 320px 1fr; gap: 24px;">
                <div style="display: flex; flex-direction: column; gap: 24px;">
                    <div class="card" style="padding: 16px;">
                        <div id="arxml-upload-zone" style="border: 2px dashed var(--border); border-radius: 8px; padding: 24px; text-align: center; cursor: pointer;" onclick="document.getElementById('arxml-file-input').click()">
                            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" stroke-width="2" style="margin-bottom: 8px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                            <div id="arxml-file-name" style="font-size: 0.8rem; color: var(--text-muted);">Choose ARXML File</div>
                            <input type="file" id="arxml-file-input" style="display: none;" accept=".arxml,.xml">
                        </div>
                        <button class="btn btn-primary" id="btn-arxml-analyze" style="width: 100%; margin-top: 16px;" onclick="app.analyzeArxml()" disabled>Analyze Database</button>
                    </div>
                    <div id="arxml-results" style="display: none;">
                        <div class="card" style="padding: 16px; margin-bottom: 16px;">
                            <div style="display: flex; justify-content: space-between; margin-bottom: 8px;">
                                <span style="font-size: 0.75rem; color: var(--text-muted);">TOTAL FRAMES</span>
                                <span id="arxml-stat-frames" style="font-weight: bold; color: var(--accent);">0</span>
                            </div>
                            <div style="display: flex; justify-content: space-between;">
                                <span style="font-size: 0.75rem; color: var(--text-muted);">SIGNALS MAP</span>
                                <span id="arxml-stat-signals" style="font-weight: bold; color: var(--accent);">0</span>
                            </div>
                        </div>
                        <div id="arxml-frame-list" style="height: 480px; overflow-y: auto; display: flex; flex-direction: column;"></div>
                    </div>
                </div>
                <div id="arxml-detail-pane" class="card" style="min-height: 600px; display: flex; flex-direction: column; background: rgba(0,0,0,0.2);">
                    <div style="margin: auto; text-align: center; color: var(--text-muted); opacity: 0.5;">
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1"><path d="M14 2H6a2 2 0 0 0-2 2v16h16V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>
                        <p style="margin-top: 16px;">Select a Frame or PDU to explore signal mapping</p>
                    </div>
                </div>
            </div>
        `;
    }
