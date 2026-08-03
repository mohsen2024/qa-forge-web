/**
 * QA Forge UI Renderer
 * Contains all HTML template rendering functions for the suite.
 */
export const UiRenderer = {
    renderDashboard() {
        const lastAis = parseInt(localStorage.getItem('qa_forge_last_ais') ?? '100', 10);
        const aisColor = lastAis > 80 ? '#10B981' : lastAis > 50 ? '#F59E0B' : '#EF4444';
        const r = 22, circ = 2 * Math.PI * r;
        const offset = circ - (lastAis / 100) * circ;
        return `
            <div style="margin-bottom:32px; display:flex; justify-content:space-between; align-items:flex-start; animation: modal-in 0.6s ease-out;">
                <div>
                    <h1 style="margin-bottom:4px; font-size:2.2rem; background: linear-gradient(135deg, #ffffff 0%, var(--text-secondary) 100%); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">QA Forge Dashboard</h1>
                    <p style="margin:0; font-size:1.05rem; color:var(--text-secondary);">Automotive Network Intelligence &amp; ISO 26262 QA Suite</p>
                </div>
                <div class="ais-ring-wrap" style="flex-direction:column; align-items:center; gap:4px;">
                    <svg class="ais-ring-svg" width="60" height="60" viewBox="0 0 60 60">
                        <circle class="ais-ring-track" cx="30" cy="30" r="${r}"/>
                        <circle class="ais-ring-fill" cx="30" cy="30" r="${r}"
                            style="stroke:${aisColor}; stroke-dasharray:${circ}; stroke-dashoffset:${offset};"/>
                    </svg>
                    <span id="ais-ring-label" style="font-size:1.2rem;font-weight:800;color:${aisColor};margin-top:-46px;display:block;text-align:center;position:relative;z-index:1;">${lastAis}</span>
                    <span style="font-size:0.65rem;color:var(--text-muted);letter-spacing:1px;margin-top:32px;">AIS SCORE</span>
                </div>
            </div>

            <div class="card card-glass" style="margin-bottom:32px; border-left:4px solid var(--accent); position: relative;">
                <div style="position: absolute; top: -50px; left: -50px; width: 150px; height: 150px; background: var(--accent); filter: blur(80px); opacity: 0.15; border-radius: 50%;"></div>
                <div class="card-header">
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    <h3 style="color:var(--accent);">System Integrity — Last Audit</h3>
                </div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:20px; padding:8px 0;">
                    <div style="border-right:1px solid var(--border); padding-right:16px;">
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">Network Health</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Deep-scans Ethernet for <strong>DoIP/UDS sequences</strong> and <strong>SOME/IP-SD lifecycle</strong> violations.</p>
                    </div>
                    <div style="border-right:1px solid var(--border); padding-right:16px;">
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">Security Protocols</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Active audits for <strong>MACsec / IPsec / SecOC</strong> integrity, IKEv2 key negotiation, and PTP jitter.</p>
                    </div>
                    <div>
                        <span style="font-size:0.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:1px;">ISO 26262 Compliance</span>
                        <p style="margin:8px 0 0; font-size:0.85rem; line-height:1.5;">Findings tagged with <strong>ASIL impact</strong> for functional safety traceability and audit trails.</p>
                    </div>
                </div>
            </div>

            <div class="grid">
                <div class="card card-clickable" onclick="app.navigate('pcap')" style="cursor:pointer; border-bottom:3px solid var(--proto-doip);">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-doip)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                        <h3>PCAP Expert Analyzer</h3>
                    </div>
                    <p style="font-size:0.88rem;">L2–L7 deep-packet inspection for CAN, SOME/IP, DoIP, MACsec, and PTP. AI-driven Root Cause Analysis with streaming output.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-info">DoIP</span><span class="badge badge-info">SOME/IP</span><span class="badge badge-warning">CAN</span><span class="badge badge-critical">IPsec</span>
                    </div>
                </div>

                <div class="card card-clickable" onclick="app.navigate('log-anomaly')" style="cursor:pointer; border-bottom:3px solid var(--error);">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--error)" stroke-width="2"><path d="M2 12h4l2-9 5 18 3-9h6"/></svg>
                        <h3>Log Anomaly Engine</h3>
                    </div>
                    <p style="font-size:0.88rem;">Entropy-based risk scoring across ECU traces. AI expert synthesizes root-cause hypotheses from the highest-risk log lines.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-critical">Entropy</span><span class="badge badge-warning">AI Insight</span>
                    </div>
                </div>

                <div class="card card-clickable" onclick="app.navigate('arxml')" style="cursor:pointer; border-bottom:3px solid #F472B6;">
                    <div class="card-header">
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#F472B6" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
                        <h3>ARXML &amp; FIBEX Explorer</h3>
                    </div>
                    <p style="font-size:0.88rem;">Parse AUTOSAR system descriptions, cross-reference CAN IDs and SOME/IP service IDs with live network traffic.</p>
                    <div style="display:flex; gap:6px; flex-wrap:wrap; margin-top:8px;">
                        <span class="badge badge-success">AUTOSAR</span><span class="badge badge-info">Signal Map</span>
                    </div>
                </div>
            </div>
        `;
    },

    renderPcap() {
        return `
            <div style="margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end;">
                <div>
                    <h1>Automotive PCAP Analyzer (Expert)</h1>
                    <p>Deep packet inspection for SOME/IP, DoIP, and Security protocols.</p>
                </div>
                <div style="display: flex; flex-direction: column; align-items: flex-end; gap: 8px;">
                    <div style="display: flex; gap: 8px; margin-bottom: 4px;">
                        <button class="btn btn-secondary btn-xs" onclick="app.exportPcapReport('pdf')" style="border-color: var(--primary); color: var(--primary);">Export PDF</button>
                        <button class="btn btn-secondary btn-xs" onclick="app.exportPcapReport('html')" style="border-color: var(--accent); color: var(--accent);">Export HTML</button>
                    </div>
                    <div class="button-group" style="width: 550px;">
                        <button class="toggle-btn active" id="pcap-tab-packets" onclick="app.switchPcapTab('packets')">Live Map</button>
                        <button class="toggle-btn" id="pcap-tab-convs" onclick="app.switchPcapTab('convs')">Conversations</button>
                        <button class="toggle-btn" id="pcap-tab-expert" onclick="app.switchPcapTab('expert')">
                            Expert Findings <span id="pcap-badge-expert" class="badge-count" style="display: none;">0</span>
                        </button>
                        <button class="toggle-btn" id="pcap-tab-rca" onclick="app.switchPcapTab('rca')">
                            AI Root Cause 🧠
                        </button>
                    </div>
                </div>
            </div>
            
            <div class="card" style="margin-bottom: 24px;">
                <div id="pcap-upload-zone" class="upload-zone">
                    <svg class="upload-icon" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                    <h3 style="margin-bottom: 8px; color: var(--text-primary);">Drag &amp; Drop .pcap or .pcapng</h3>
                    <p style="font-size: 0.9rem;">or <button class="btn btn-secondary" id="btn-browse-pcap" style="height:24px; padding:0 8px; font-size:0.8rem;">Browse</button> local captures</p>
                    <input type="file" id="pcap-file-input" style="display: none;" accept=".pcap,.pcapng">
                </div>
                <div style="display: flex; justify-content: space-between; align-items: flex-end; margin-top: 24px;">
                    <div>
                        <div id="pcap-file-name" style="font-size: 0.9rem; color: var(--accent); margin-bottom: 8px;">No PCAP selected</div>
                        <div style="display: flex; align-items: center; gap: 8px;">
                            <button class="btn btn-secondary" id="btn-attach-arxml" style="height: 28px; padding: 0 12px; font-size: 0.8rem; border-color: var(--primary); color: var(--primary);">
                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16h16V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg> Attach ARXML (Optional)
                            </button>
                            <span id="pcap-arxml-name" style="font-size: 0.8rem; color: var(--text-muted);">No Database Attached</span>
                            <input type="file" id="pcap-arxml-input" style="display: none;" accept=".arxml,.xml">
                        </div>
                    </div>
                    <button class="btn btn-primary" id="btn-pcap-analyze" onclick="app.analyzePcap()" disabled>Analyze Integrity</button>
                </div>
            </div>
            
            <div id="pcap-results" style="display: none;">
                <div id="pcap-packets-view" style="display: flex; flex-direction: column; gap: 24px;">
                    <div id="pcap-live-map" style="width: 100%; height: 350px; background: var(--bg-card); border-radius: 8px; border: 1px solid var(--border); display: none;"></div>
                    <div style="display: flex; gap: 24px;">
                        <div style="flex: 1; overflow-x: auto; min-width: 0; max-height: 500px; background: var(--bg-card); border-radius: 8px; border: 1px solid var(--border);">
                        <table style="width: 100%; border-collapse: collapse; font-size: 0.85rem;" id="pcap-packets-table">
                            <thead style="background: rgba(255,255,255,0.02); position: sticky; top: 0; z-index: 10;">
                                <tr style="border-bottom: 1px solid var(--border);">
                                    <th style="padding: 10px 12px; text-align: left;">No.</th>
                                    <th style="padding: 10px 12px; text-align: left;">Time</th>
                                    <th style="padding: 10px 12px; text-align: left;">Source</th>
                                    <th style="padding: 10px 12px; text-align: left;">Destination</th>
                                    <th style="padding: 10px 12px; text-align: left;">Protocol</th>
                                    <th style="padding: 10px 12px; text-align: left;">Length</th>
                                    <th style="padding: 10px 12px; text-align: left;">Info</th>
                                </tr>
                            </thead>
                            <tbody id="pcap-packets-tbody" style="font-family: var(--font-mono);"></tbody>
                        </table>
                    </div>
                    <div id="pcap-inspector" style="width: 480px; background: var(--bg-card); border-radius: 8px; border: 1px solid var(--border); display: none; flex-direction: column; height: 600px; box-shadow: 0 4px 12px rgba(0,0,0,0.2);">
                        <div style="padding: 12px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; background: rgba(34, 211, 238, 0.05);">
                            <div style="display: flex; align-items: center; gap: 8px;">
                                <h4 style="color: var(--accent); margin: 0; font-size: 0.9rem;">Packet Inspector</h4>
                                <span id="pcap-inspector-range" style="font-size: 0.7rem; color: var(--error); font-weight: 600; font-family: var(--font-mono);"></span>
                            </div>
                            <div class="button-group" style="width: auto; gap: 4px;">
                                <button class="toggle-btn active btn-xs" id="btn-pcap-sub-hex" onclick="app.switchPcapSubTab('hex')">Hex</button>
                                <button class="toggle-btn btn-xs" id="btn-pcap-sub-fields" onclick="app.switchPcapSubTab('fields')">Fields</button>
                            </div>
                        </div>
                        <div id="pcap-inspector-hex" style="flex: 1; padding: 12px; font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; overflow-y: auto; line-height: 1.4; color: var(--text-muted); background: #0a0a0a;"></div>
                        <div id="pcap-inspector-fields" style="flex: 1; padding: 12px; font-size: 0.8rem; overflow-y: auto; display: none;"></div>
                    </div>
                    </div>
                </div>

                <div id="pcap-convs-view" style="display: none;">
                    <div class="card" style="padding: 0; overflow: hidden;">
                        <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem;">
                            <thead style="background: rgba(255,255,255,0.02);">
                                <tr>
                                    <th style="padding: 12px; text-align: left; border-bottom: 1px solid var(--border);">Endpoint A</th>
                                    <th style="padding: 12px; text-align: left; border-bottom: 1px solid var(--border);">Endpoint B</th>
                                    <th style="padding: 12px; text-align: left; border-bottom: 1px solid var(--border);">Packets</th>
                                    <th style="padding: 12px; text-align: left; border-bottom: 1px solid var(--border);">Bytes</th>
                                </tr>
                            </thead>
                            <tbody id="pcap-convs-tbody"></tbody>
                        </table>
                    </div>
                </div>

                <div id="pcap-expert-view" style="display: none;">
                    <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:20px; padding-bottom:16px; border-bottom:1px solid var(--border);">
                        <div>
                            <h3 style="margin:0; color:var(--text-primary);">Expert Protocol Findings</h3>
                            <p style="margin:4px 0 0; font-size:0.8rem; color:var(--text-muted);">Deep audit results based on ISO 26262 safety rules.</p>
                        </div>
                        <div class="ais-ring-wrap" style="background: rgba(16,185,129,0.05); padding: 8px 16px; border-radius: 12px; border: 1px solid rgba(16,185,129,0.1); display: flex; align-items: center;">
                            <div style="position:relative; width:48px; height:48px; display:flex; justify-content:center; align-items:center;">
                                <svg class="ais-ring-svg" id="ais-ring-svg" width="48" height="48" viewBox="0 0 52 52" style="position:absolute; top:-2px; left:-2px;">
                                    <circle class="ais-ring-track" cx="26" cy="26" r="22"/>
                                    <circle class="ais-ring-fill" id="ais-ring-fill" cx="26" cy="26" r="22"
                                        style="stroke:#10B981; stroke-dasharray:138.2; stroke-dashoffset:0;"/>
                                </svg>
                                <div style="position:absolute; top:50%; left:50%; transform:translate(-50%,-50%); text-align:center; z-index:1; line-height:1;">
                                    <span id="ais-ring-label" style="font-size:0.9rem; font-weight:800; color:#10B981;">100</span>
                                </div>
                            </div>
                            <div style="margin-left:12px; line-height: 1.2;">
                                <div style="font-size:0.65rem; color:var(--text-muted); font-weight: 600; letter-spacing: 0.5px;">AUTOMOTIVE</div>
                                <div style="font-size:0.65rem; color:var(--text-muted); font-weight: 600; letter-spacing: 0.5px;">INTEGRITY SCORE</div>
                            </div>
                            <div style="margin-left:24px; display:flex; gap:16px; border-left:1px solid rgba(255,255,255,0.1); padding-left:24px;" id="pcap-asil-legend">
                                <div style="text-align:center;"><div style="font-size:1rem;font-weight:bold;color:#EF4444;" id="asil-d-count">0</div><div style="font-size:0.6rem;color:var(--text-muted);">ASIL-D</div></div>
                                <div style="text-align:center;"><div style="font-size:1rem;font-weight:bold;color:#F59E0B;" id="asil-b-count">0</div><div style="font-size:0.6rem;color:var(--text-muted);">ASIL-B</div></div>
                                <div style="text-align:center;"><div style="font-size:1rem;font-weight:bold;color:#FBBF24;" id="asil-a-count">0</div><div style="font-size:0.6rem;color:var(--text-muted);">ASIL-A</div></div>
                                <div style="text-align:center;"><div style="font-size:1rem;font-weight:bold;color:#6B7280;" id="asil-qm-count">0</div><div style="font-size:0.6rem;color:var(--text-muted);">QM</div></div>
                            </div>
                        </div>
                    </div>
                    <div id="pcap-expert-list" style="display: flex; flex-direction: column; gap: 12px;"></div>
                </div>

                <div id="pcap-rca-view" style="display: none;">
                    <div class="card" style="padding: 32px; min-height: 400px; display: flex; flex-direction: column; border: 1px solid rgba(22,189,202,0.2); background: rgba(14,182,194,0.02);">
                        <div id="pcap-rca-empty" style="text-align: center; margin: auto;">
                            <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.5" style="margin-bottom: 16px; opacity: 0.6;"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>
                            <h3>Ready for Deep Root Cause Analysis</h3>
                            <p style="font-size:0.88rem; max-width:400px; margin:8px auto 0;">The AI Senior Automotive Protocol Engineer will synthesize all detected anomalies into a structured architectural failure report.</p>
                            <button class="btn btn-primary" id="btn-run-rca" onclick="app.runAiRcaReport()" style="margin-top: 20px;">Generate AI Expert Root Cause</button>
                        </div>
                        <div id="pcap-rca-loading" style="display: none; text-align: center; margin: auto;">
                            <div class="loading-spinner" style="width:36px;height:36px;border-width:3px;"></div>
                            <h3 style="margin-top:16px;">Senior Audit in Progress...</h3>
                            <p style="font-size:0.85rem; opacity:0.6;">Streaming response from specialized LLM</p>
                        </div>
                        <div id="pcap-rca-content" style="display: none;"></div>
                    </div>
                </div>
            </div>
        `;
    },

    renderLogAnomaly() {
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
    },

    renderTestGen() {
        return `
            <div style="margin-bottom: 24px;"><h1>AI Test Case Generator</h1><p>Generate professional Python/C++ test suites from specs or simple prompts.</p></div>
            <div class="grid" style="grid-template-columns: 1fr 340px;">
                <div class="card">
                    <div class="form-group" style="margin-bottom: 20px;">
                        <label>Functionality to Test</label>
                        <textarea id="testgen-content" class="input dark-input" style="height: 200px; resize: none; font-family: var(--font-mono); font-size: 0.85rem;" placeholder="Describe the feature or paste a log/spec here..."></textarea>
                    </div>
                    <div style="display: flex; gap: 16px; margin-bottom: 20px;">
                        <div class="form-group" style="flex: 1;">
                            <label>Framework</label>
                            <select id="testgen-framework" class="input dark-input" style="height: 40px; background: #000;">
                                <option value="pytest">PyTest (Python)</option>
                                <option value="googletest">GoogleTest (C++)</option>
                                <option value="robot">Robot Framework</option>
                            </select>
                        </div>
                        <div class="form-group" style="flex: 1;">
                            <label>Max Cases</label>
                            <input type="number" id="testgen-max" class="input dark-input" value="5" min="1" max="20" style="height: 40px;">
                        </div>
                    </div>
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <div style="display: flex; align-items: center; gap: 8px;">
                            <button class="btn btn-secondary btn-xs" onclick="document.getElementById('testgen-file').click()">Attach Spec</button>
                            <span id="testgen-filename" style="font-size: 0.8rem; color: var(--text-muted);">No file attached</span>
                            <input type="file" id="testgen-file" style="display: none;" onchange="app.handleTestGenFileUpload(event)">
                        </div>
                        <button class="btn btn-primary" id="btn-testgen-run" onclick="app.generateTests()">Generate Suite</button>
                    </div>
                </div>
                <div class="card">
                    <h4 style="margin: 0 0 16px 0;">Active Jobs</h4>
                    <div id="testgen-jobs-list" style="font-size: 0.85rem;"><div style="text-align: center; opacity: 0.4; padding: 20px;">No pending generations</div></div>
                </div>
            </div>
            <div id="testgen-results" style="display: none; margin-top: 32px;">
                <h3>Generated Test Suite</h3>
                <div id="testgen-summary" class="card" style="font-size: 0.95rem; margin-bottom: 24px; border-left: 4px solid var(--primary);"></div>
                <div id="testgen-cases" style="display: grid; gap: 16px;"></div>
            </div>
        `;
    },

    renderArxml() {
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
    },

    renderRegression() {
        return `
            <div style="margin-bottom: 24px;"><h1>Regression Suite Builder</h1><p>Automated test discovery and regression suite management.</p></div>
            <div class="card" style="margin-bottom: 24px; padding: 24px;">
                <div style="border: 2px dashed var(--border); border-radius: 8px; padding: 24px; text-align: center; cursor: pointer;" onclick="document.getElementById('regression-file-input').click()">
                    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="var(--text-muted)" stroke-width="2" style="margin-bottom: 12px;"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="17 8 12 3 7 8"></polyline><line x1="12" y1="3" x2="12" y2="15"></line></svg>
                    <h3 style="margin-bottom: 8px;">Upload Python Test File (.py)</h3>
                    <div id="regression-file-name" style="font-size: 0.9rem; color: var(--text-muted);">Choose a file</div>
                    <input type="file" id="regression-file-input" style="display: none;" accept=".py" onchange="app.handleRegressionFileUpload(event)">
                </div>
                <div style="text-align: right; margin-top: 16px;">
                    <button class="btn btn-primary" id="btn-regression-analyze" onclick="app.analyzeRegression()" disabled>Analyze Suite</button>
                </div>
            </div>
            <div id="regression-results" style="display: none;">
                <div class="grid" style="grid-template-columns: repeat(2, 1fr); margin-bottom: 24px;">
                    <div class="card" style="text-align: center; border-bottom: 2px solid var(--accent); padding: 16px;">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Total Suites</div>
                        <div id="regression-stat-suites" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 2px solid var(--primary); padding: 16px;">
                        <div style="font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase;">Total Tests</div>
                        <div id="regression-stat-tests" style="font-size: 1.5rem; font-weight: bold; margin-top: 4px;">0</div>
                    </div>
                </div>
                <h3>Discovered Test Suites</h3>
                <div id="regression-suite-list" style="display: flex; flex-direction: column;"></div>
            </div>
        `;
    },

    renderCoverage() {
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
    },
    
    renderExpertAudit() {
        return `
            <div style="margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end;">
                <div>
                    <h1>Expert Diagnostic Audit</h1>
                    <p>Automated end-to-end orchestration: ARXML &plus; DBC &plus; PCAP &plus; Log &plus; AI Expert.</p>
                </div>
                <div style="display: flex; align-items: center; gap: 8px;">
                    <div class="button-group" style="width: auto; margin-right: 16px;">
                        <button class="btn btn-secondary btn-xs" onclick="app.exportAuditReport('pdf')" style="border-color: var(--primary); color: var(--primary);">Export PDF</button>
                        <button class="btn btn-secondary btn-xs" onclick="app.exportAuditReport('html')" style="border-color: var(--accent); color: var(--accent);">Export HTML</button>
                    </div>
                    <div id="audit-status-badge" class="badge badge-info" style="padding: 4px 12px; font-size: 0.8rem; border-radius: 20px;">READY</div>
                </div>
            </div>

            <div class="card" style="margin-bottom: 32px; border: 1px solid var(--accent); background: linear-gradient(135deg, rgba(34,211,238,0.05) 0%, transparent 100%);">
                <!-- EA-M01 FIX: 4-column grid; ARXML drop zone is now column 2 -->
                <div style="display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 20px; padding: 24px;">
                    <div class="audit-dropzone" id="audit-pcap-drop" onclick="document.getElementById('audit-pcap-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">1. Network Capture *</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
                        <div id="audit-pcap-name" style="font-size: 0.85rem; font-weight: 600; color: var(--accent); margin-top: 4px;">Attach .pcap/.pcapng</div>
                        <input type="file" id="audit-pcap-file" style="display:none" onchange="app.handleExpertPcapUpload(event)">
                    </div>
                    <div class="audit-dropzone" id="audit-arxml-drop" onclick="document.getElementById('audit-arxml-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">2. Diagnostic Database (Optional)</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-someip)" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
                        <div id="audit-arxml-name" style="font-size: 0.85rem; color: var(--text-muted); margin-top: 4px;">Attach .arxml or .dbc</div>
                        <input type="file" id="audit-arxml-file" style="display:none" accept=".arxml,.xml,.dbc" onchange="app.handleExpertArxmlUpload(event)">
                    </div>
                    <div class="audit-dropzone" id="audit-log-drop" onclick="document.getElementById('audit-log-file').click()">
                        <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase; margin-bottom: 8px;">3. ECU Logs (Optional)</div>
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="var(--proto-can)" stroke-width="2"><path d="M2 12h4l2-9 5 18 3-9h6"/></svg>
                        <div id="audit-log-name" style="font-size: 0.85rem; color: var(--text-muted); margin-top: 4px;">Attach .log/.txt</div>
                        <input type="file" id="audit-log-file" style="display:none" onchange="app.handleExpertLogUpload(event)">
                    </div>
                    <div style="border-left: 1px solid var(--border); padding-left: 20px; display: flex; flex-direction: column; justify-content: center;">
                        <label style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">4. Audit Requirements</label>
                        <textarea id="audit-reqs" class="input dark-input" style="height: 68px; margin-top: 8px; font-size: 0.8rem; resize: none;" placeholder="e.g. ISO 26262 ASIL-D Security Audit"></textarea>
                    </div>
                </div>
                <div style="padding: 16px 24px; background: rgba(255,255,255,0.02); border-top: 1px solid var(--border); text-align: right;">
                    <button class="btn btn-primary" id="btn-start-audit" onclick="app.runExpertAudit()" style="padding: 10px 32px;">Start Integrated Audit</button>
                </div>
            </div>

            <div id="audit-progress" style="display: none; margin-bottom: 32px;">
                <div style="display: flex; justify-content: space-between; margin-bottom: 8px;">
                    <span id="audit-step-label" style="font-size: 0.9rem; color: var(--accent);">Orchestrating Pipeline...</span>
                    <span id="audit-step-pct" style="font-size: 0.9rem; font-family: var(--font-mono);">0%</span>
                </div>
                <div style="height: 4px; background: var(--border); border-radius: 2px; overflow: hidden;">
                    <div id="audit-progress-bar" style="height: 100%; width: 0%; background: var(--accent); transition: width 0.4s ease;"></div>
                </div>
            </div>

            <div id="audit-results" style="display: none;">
                <div class="grid" style="margin-bottom: 32px; grid-template-columns: repeat(4, 1fr);">
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--accent); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">AIS Score</div>
                        <div id="audit-score" style="font-size: 1.5rem; font-weight: 800; color: var(--accent);">--</div>
                        <div id="audit-asil-badge" style="font-size: 0.6rem; color: var(--text-muted); font-weight: bold; margin-top: 4px;">ISO 26262 COMPLIANCE</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--error); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Critical Faults</div>
                        <div id="audit-faults" style="font-size: 1.5rem; font-weight: 800; color: var(--error);">--</div>
                        <div style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">ASIL-D POTENTIAL</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid var(--primary); padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Log Incidents</div>
                        <div id="audit-incidents" style="font-size: 1.5rem; font-weight: 800; color: var(--primary);">--</div>
                        <div style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">RISK ESCALATIONS</div>
                    </div>
                    <div class="card" style="text-align: center; border-bottom: 3px solid #10B981; padding: 16px;">
                        <div style="font-size: 0.7rem; color: var(--text-muted);">Database Context</div>
                        <div id="audit-db-frames" style="font-size: 1.5rem; font-weight: 800; color: #10B981;">--</div>
                        <div id="audit-db-status" style="font-size: 0.6rem; color: var(--text-muted); margin-top: 4px;">SIGNALS DECODED</div>
                    </div>
                </div>

                <div class="card" style="border: 1px solid rgba(167, 139, 250, 0.2); background: rgba(167, 139, 250, 0.02); margin-bottom: 32px;">
                    <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 16px;">
                        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#A78BFA" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
                        <h3 style="color: #A78BFA;">AI Executive Summary</h3>
                    </div>
                    <div id="audit-ai-summary" style="font-size: 0.95rem; line-height: 1.6; color: var(--text-primary);"></div>
                </div>

                <div class="grid" style="grid-template-columns: 1fr 1fr;">
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                            <h3 style="margin:0;">Compliance Findings</h3>
                            <span id="audit-findings-count" style="font-size:0.75rem; color:var(--text-muted);"></span>
                        </div>
                        <div id="audit-findings-list" style="display: flex; flex-direction: column; gap: 12px;"></div>
                        <button id="audit-findings-expand" style="display:none; margin-top:12px; width:100%;" class="btn btn-secondary" onclick="app.expandAuditFindings()">Show all findings</button>
                    </div>
                    <div class="card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                            <h3 style="margin:0;">System Timeline</h3>
                            <span id="audit-timeline-count" style="font-size:0.75rem; color:var(--text-muted);"></span>
                        </div>
                        <div id="audit-timeline" style="display: flex; flex-direction: column; gap: 8px;"></div>
                        <button id="audit-timeline-expand" style="display:none; margin-top:12px; width:100%;" class="btn btn-secondary" onclick="app.expandAuditTimeline()">Show all events</button>
                    </div>
                </div>
            </div>
        `;
    }
};
