/**
 * Guardio Insight — Background Service Worker
 * Handles: settings init, navigation monitoring, badge updates
 */

// Default settings
const DEFAULT_SETTINGS = {
    apiBase: 'http://127.0.0.1:5000',
    autoCheck: true,
    showWarnings: true,
    language: 'en'
};

// Initialize settings on install
chrome.runtime.onInstalled.addListener(async () => {
    console.log("Guardio Insight — Extension installed.");

    // Set defaults if not already stored
    const stored = await chrome.storage.local.get('settings');
    if (!stored.settings) {
        await chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
    }

    // Clear any stale cache
    await chrome.storage.local.remove('urlCache');
    await chrome.storage.local.set({ urlCache: {} });
});

// Listen for tab URL changes — auto-check if enabled
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    if (changeInfo.status !== 'complete' || !tab.url) return;

    // Skip chrome://, about:, extension pages
    if (tab.url.startsWith('chrome') || tab.url.startsWith('about:') || tab.url.startsWith('chrome-extension:')) return;

    const { settings } = await chrome.storage.local.get('settings');
    if (!settings?.autoCheck) return;

    try {
        const result = await checkUrl(tab.url, settings.apiBase);
        updateBadge(tabId, result);

        // Notify content script if phishing
        if (result.prediction === 'Phishing' && settings.showWarnings) {
            chrome.tabs.sendMessage(tabId, {
                type: 'PHISHING_WARNING',
                data: result
            }).catch(() => { }); // Ignore if content script not ready
        }
    } catch (err) {
        console.error('Auto-check error:', err);
    }
});

/**
 * Check URL against the API
 */
async function checkUrl(url, apiBase) {
    // Truncate URL to domain
    const domain = new URL(url).origin;

    // Check cache first (5 min TTL)
    const { urlCache = {} } = await chrome.storage.local.get('urlCache');
    const cached = urlCache[domain];
    if (cached && Date.now() - cached.timestamp < 5 * 60 * 1000) {
        return cached.data;
    }

    const res = await fetch(`${apiBase}/api/url/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: domain })
    });

    const data = await res.json();

    // Cache the result
    urlCache[domain] = { data, timestamp: Date.now() };

    // Limit cache size to 100 entries
    const keys = Object.keys(urlCache);
    if (keys.length > 100) {
        const oldest = keys.sort((a, b) => urlCache[a].timestamp - urlCache[b].timestamp);
        oldest.slice(0, keys.length - 100).forEach(k => delete urlCache[k]);
    }
    await chrome.storage.local.set({ urlCache });

    return data;
}

/**
 * Update extension badge based on result
 */
function updateBadge(tabId, result) {
    if (!result?.prediction) return;

    const colors = {
        'Safe': '#22c55e',
        'Suspicious': '#f59e0b',
        'Phishing': '#ef4444'
    };

    const icons = {
        'Safe': '✓',
        'Suspicious': '⚠',
        'Phishing': '✗'
    };

    chrome.action.setBadgeText({ tabId, text: icons[result.prediction] || '' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: colors[result.prediction] || '#6b7280' });
}

// Listen for messages from popup/content
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'CHECK_URL') {
        chrome.storage.local.get('settings').then(({ settings }) => {
            checkUrl(message.url, settings?.apiBase || DEFAULT_SETTINGS.apiBase)
                .then(result => sendResponse({ success: true, data: result }))
                .catch(err => sendResponse({ success: false, error: err.message }));
        });
        return true; // Keep message channel open for async response
    }
});
