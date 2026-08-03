export function renderTestGen() {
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
    }
