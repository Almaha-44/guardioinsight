/**
 * Guardio Insight — Content Script
 * Runs on every page: shows phishing warning banner + monitors forms
 */
(function () {
    'use strict';

    // Prevent double injection
    if (window.__guardioInsightLoaded) return;
    window.__guardioInsightLoaded = true;

    // ── Phishing Warning Banner ──
    function showWarningBanner(data) {
        // Remove existing banner if any
        const existing = document.getElementById('guardio-warning-banner');
        if (existing) existing.remove();

        const confidence = data.confidence !== undefined ? `${data.confidence}%` : '';
        const explanationText = data.explanation || '';

        const banner = document.createElement('div');
        banner.id = 'guardio-warning-banner';
        banner.innerHTML = `
            <div style="
                position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;
                background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
                color: #fff; padding: 14px 20px;
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                font-size: 14px; line-height: 1.5;
                display: flex; align-items: center; justify-content: space-between;
                box-shadow: 0 4px 20px rgba(0,0,0,0.3);
                animation: guardioSlideDown 0.3s ease-out;
            ">
                <div style="display: flex; align-items: center; gap: 12px; flex: 1;">
                    <span style="font-size: 24px;">🚨</span>
                    <div>
                        <strong style="font-size: 15px;">
                            Guardio Insight — Phishing Warning!
                        </strong>
                        <div style="opacity: 0.9; margin-top: 2px;">
                            This website has been identified as potentially dangerous
                            ${confidence ? `(${confidence} confidence)` : ''}.
                            ${explanationText ? `<br>${explanationText}` : ''}
                        </div>
                    </div>
                </div>
                <div style="display: flex; gap: 8px; flex-shrink: 0;">
                    <button id="guardio-go-back" style="
                        background: #fff; color: #dc2626; border: none;
                        padding: 8px 16px; border-radius: 6px; cursor: pointer;
                        font-weight: 600; font-size: 13px;
                    ">← Go Back</button>
                    <button id="guardio-dismiss" style="
                        background: rgba(255,255,255,0.15); color: #fff; border: 1px solid rgba(255,255,255,0.3);
                        padding: 8px 16px; border-radius: 6px; cursor: pointer;
                        font-size: 13px;
                    ">Dismiss</button>
                </div>
            </div>
        `;

        // Add animation keyframes
        const style = document.createElement('style');
        style.textContent = `
            @keyframes guardioSlideDown {
                from { transform: translateY(-100%); opacity: 0; }
                to { transform: translateY(0); opacity: 1; }
            }
        `;
        document.head.appendChild(style);
        document.body.prepend(banner);

        // Push page content down
        document.body.style.marginTop = '70px';

        // Button handlers
        document.getElementById('guardio-go-back')?.addEventListener('click', () => {
            history.back();
        });

        document.getElementById('guardio-dismiss')?.addEventListener('click', () => {
            banner.remove();
            document.body.style.marginTop = '';
        });
    }

    // ── Form Submission Monitoring ──
    function monitorForms() {
        document.addEventListener('submit', (e) => {
            const form = e.target;
            if (!(form instanceof HTMLFormElement)) return;

            // Check if form has password/credit card fields
            const sensitiveFields = form.querySelectorAll(
                'input[type="password"], input[name*="card"], input[name*="credit"], ' +
                'input[name*="cvv"], input[name*="ssn"], input[autocomplete*="cc-"]'
            );

            if (sensitiveFields.length > 0) {
                // Ask background to check current URL
                chrome.runtime.sendMessage({
                    type: 'CHECK_URL',
                    url: window.location.href
                }, (response) => {
                    if (response?.success && response.data?.prediction === 'Phishing') {
                        e.preventDefault();
                        const proceed = confirm(
                            '🚨 Guardio Insight Warning!\n\n' +
                            'This page has been identified as a phishing site.\n' +
                            'You are about to submit sensitive information (password/credit card).\n\n' +
                            'Do you want to proceed anyway?'
                        );
                        if (proceed) {
                            form.submit();
                        }
                    }
                });
            }
        }, true);
    }

    // ── Listen for warnings from background ──
    chrome.runtime.onMessage.addListener((message) => {
        if (message.type === 'PHISHING_WARNING') {
            showWarningBanner(message.data);
        }
    });

    // ── Initialize ──
    monitorForms();
})();
