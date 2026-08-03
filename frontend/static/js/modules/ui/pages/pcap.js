export function renderPcap() {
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
    }
