document.addEventListener('DOMContentLoaded', async () => {
    // ── Load settings ──
    const { settings = {} } = await chrome.storage.local.get('settings');
    const API_BASE = settings.apiBase || 'http://127.0.0.1:5000';

    // Show current API base in settings
    const apiInput = document.getElementById('apiBaseInput');
    if (apiInput) apiInput.value = API_BASE;

    // Auto-check toggle
    const autoCheckToggle = document.getElementById('autoCheckToggle');
    if (autoCheckToggle) autoCheckToggle.checked = settings.autoCheck !== false;

    // Get current tab URL
    let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    let rawUrl = tab.url.trim();

    function truncateToThreeSlashes(url) {
        let parts = url.split('/');
        return parts.slice(0, 3).join('/');
    }

    let cleanedUrl = truncateToThreeSlashes(rawUrl);
    document.getElementById('currentUrl').textContent = cleanedUrl;
    let lastCheckedUrl = cleanedUrl;

    async function checkUrl(url) {
        const resultDiv = document.getElementById('result');
        resultDiv.textContent = '⏳ Checking...';
        resultDiv.className = '';

        try {
            const res = await fetch(`${API_BASE}/api/url/analyze`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: url })
            });

            const data = await res.json();
            resultDiv.textContent = "";

            if (data && data.prediction) {
                const confidence = data.confidence !== undefined ? `${data.confidence}%` : "N/A";

                let prefix = "";
                if (data.source === "user" || data.source === "blacklist") {
                    prefix = "📌 Known:";
                } else if (data.prediction === "Safe") {
                    prefix = "✅ This site is:";
                } else if (data.prediction === "Phishing") {
                    prefix = "🚨 Warning! This site may be:";
                } else {
                    prefix = "ℹ️ Result:";
                }

                resultDiv.textContent = `${prefix} ${data.prediction} (${confidence})`;
                resultDiv.className = data.prediction === "Phishing" ? "result-phishing" : "result-safe";

                // Show explanation if available
                if (data.explanation) {
                    const explanationDiv = document.getElementById('explanation');
                    if (explanationDiv) {
                        explanationDiv.textContent = data.explanation;
                        explanationDiv.style.display = 'block';
                    }
                }

                // Remove existing proceed button
                const proceedButtonId = "proceedBtn";
                let existingProceed = document.getElementById(proceedButtonId);
                if (existingProceed) existingProceed.remove();

                // Add Proceed Anyway if phishing
                if (data.prediction === "Phishing") {
                    const proceedBtn = document.createElement("button");
                    proceedBtn.id = proceedButtonId;
                    proceedBtn.textContent = "⚠️ Proceed Anyway";
                    proceedBtn.style.marginTop = "12px";
                    proceedBtn.onclick = () => {
                        chrome.tabs.update({ url: url });
                    };
                    resultDiv.appendChild(proceedBtn);
                }

                lastCheckedUrl = url;
            } else {
                resultDiv.textContent = "⚠️ Unexpected server response.";
            }
        } catch (error) {
            resultDiv.textContent = "🚫 Error connecting to detection server.";
            console.error(error);
        }
    }

    // Check button click
    document.getElementById('checkBtn').addEventListener('click', () => {
        const toggle = document.getElementById('toggleCustomURL');
        const customUrlInput = document.getElementById('customUrlInput');

        if (toggle && toggle.checked) {
            const customUrl = customUrlInput.value.trim();
            try {
                new URL(customUrl);
                const truncatedCustomUrl = truncateToThreeSlashes(customUrl);
                checkUrl(truncatedCustomUrl);
            } catch (error) {
                document.getElementById('result').textContent = "❌ Invalid URL. Please enter a valid URL.";
            }
        } else {
            checkUrl(cleanedUrl);
        }
    });

    // Toggle custom URL input
    const toggleCustomURL = document.getElementById('toggleCustomURL');
    if (toggleCustomURL) {
        toggleCustomURL.addEventListener('change', (e) => {
            const customSection = document.getElementById('customUrlSection');
            if (customSection) {
                customSection.style.display = e.target.checked ? "flex" : "none";
            }
        });
    }

    // ── Settings Panel ──
    const settingsBtn = document.getElementById('settingsBtn');
    const settingsPanel = document.getElementById('settingsPanel');

    if (settingsBtn && settingsPanel) {
        settingsBtn.addEventListener('click', () => {
            settingsPanel.style.display = settingsPanel.style.display === 'none' ? 'block' : 'none';
        });
    }

    // Save settings
    const saveSettingsBtn = document.getElementById('saveSettingsBtn');
    if (saveSettingsBtn) {
        saveSettingsBtn.addEventListener('click', async () => {
            const newApiBase = document.getElementById('apiBaseInput').value.trim();
            const newAutoCheck = document.getElementById('autoCheckToggle').checked;

            if (newApiBase) {
                try {
                    new URL(newApiBase);
                } catch {
                    alert('Invalid API URL!');
                    return;
                }
            }

            await chrome.storage.local.set({
                settings: {
                    ...settings,
                    apiBase: newApiBase || API_BASE,
                    autoCheck: newAutoCheck
                }
            });

            const status = document.getElementById('settingsStatus');
            if (status) {
                status.textContent = '✅ Settings saved!';
                setTimeout(() => { status.textContent = ''; }, 2000);
            }
        });
    }

    // Report toggle
    const reportToggleBtn = document.getElementById('reportToggleBtn');
    if (reportToggleBtn) {
        reportToggleBtn.addEventListener('click', () => {
            const followUp = document.getElementById('feedbackFollowUp');
            if (followUp) {
                followUp.style.display = followUp.style.display === 'none' ? 'block' : 'none';
            }
        });
    }

    // Report buttons
    const reportSafe = document.getElementById('reportSafe');
    const reportPhishing = document.getElementById('reportPhishing');

    if (reportSafe) {
        reportSafe.addEventListener('click', () => sendFeedback("safe"));
    }
    if (reportPhishing) {
        reportPhishing.addEventListener('click', () => sendFeedback("phishing"));
    }

    function sendFeedback(label) {
        fetch(`${API_BASE}/api/url/report`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: lastCheckedUrl, label })
        })
            .then(res => res.json())
            .then(data => {
                const reportStatus = document.getElementById('reportStatus');
                if (reportStatus) {
                    reportStatus.textContent = `📬 ${data.message}`;
                }
            })
            .catch(err => {
                const reportStatus = document.getElementById('reportStatus');
                if (reportStatus) {
                    reportStatus.textContent = "❌ Could not send feedback.";
                }
                console.error(err);
            });
    }
});
