function escapeHtml(value) {
    const div = document.createElement('div');
    div.textContent = value == null ? '' : String(value);
    return div.innerHTML;
}

async function checkURL() {
    const urlInput = document.getElementById('urlInput');
    const checkBtn = document.getElementById('checkBtn');
    const btnText = document.getElementById('btnText');
    const btnLoader = document.getElementById('btnLoader');
    const resultDiv = document.getElementById('result');
    const featuresSection = document.getElementById('featuresSection');
    const redirectsSection = document.getElementById('redirectsSection');
    const linksSection = document.getElementById('linksSection');

    const url = urlInput.value.trim();

    if (!url) {
        showError('Please paste a URL to analyze.');
        return;
    }

    checkBtn.disabled = true;
    btnText.style.display = 'none';
    btnLoader.style.display = 'inline-block';
    resultDiv.style.display = 'none';
    featuresSection.style.display = 'none';
    redirectsSection.style.display = 'none';
    linksSection.style.display = 'none';

    try {
        const response = await fetch('/predict', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();

        if (response.ok) {
            displayResult(data);
        } else {
            showError(data.error || 'Analysis failed');
        }
    } catch (error) {
        showError('Could not reach the CyberSentry server.');
        console.error('Error:', error);
    } finally {
        checkBtn.disabled = false;
        btnText.style.display = 'inline';
        btnLoader.style.display = 'none';
    }
}

function displayResult(data) {
    const resultDiv = document.getElementById('result');
    const doNotOpen = data.do_not_open || data.verdict === 'do_not_open' || data.verdict === 'caution';
    const tone = data.verdict === 'do_not_open' ? 'danger' : (doNotOpen ? 'caution' : 'safe');

    const warnings = (data.warning_signs || [])
        .map((item) => `<li>${escapeHtml(item)}</li>`)
        .join('');

    resultDiv.className = `result ${tone}`;
    resultDiv.innerHTML = `
        <p class="verdict-kicker">${escapeHtml((data.verdict || '').replaceAll('_', ' ').toUpperCase())}</p>
        <h2>${escapeHtml(data.prediction || 'Analysis complete')}</h2>
        ${doNotOpen ? '<p class="do-not-open">Do not open this link.</p>' : ''}
        <p>${escapeHtml(data.action || '')}</p>
        <p><strong>Submitted:</strong> ${escapeHtml(data.url)}</p>
        <p><strong>Final URL after redirects:</strong> ${escapeHtml(data.final_url || data.url)}</p>
        ${data.page_title ? `<p><strong>Page title:</strong> ${escapeHtml(data.page_title)}</p>` : ''}
        <p><strong>Risk score:</strong> ${escapeHtml(data.risk_score)} / 100 · <strong>Level:</strong> ${escapeHtml(data.risk_level)}</p>
        ${warnings ? `<ul class="warning-list">${warnings}</ul>` : ''}
    `;
    resultDiv.style.display = 'block';

    renderRedirects(data.redirects);
    renderPageLinks(data.page_links);
    renderFeatures(data.features);
}

function renderRedirects(redirects) {
    const section = document.getElementById('redirectsSection');
    const list = document.getElementById('redirectsList');
    if (!redirects) {
        section.style.display = 'none';
        return;
    }

    const hops = (redirects.chain || []).map((step) => `
        <div class="chain-step">
            <span class="hop">Hop ${escapeHtml(step.hop)}</span>
            <span class="status">${escapeHtml(step.status || '—')}</span>
            <span class="type">${escapeHtml((step.type || '').replaceAll('_', ' '))}</span>
            <code>${escapeHtml(step.url)}</code>
            ${step.location ? `<div class="to">→ ${escapeHtml(step.location)}</div>` : ''}
        </div>
    `).join('');

    list.innerHTML = `
        <p><strong>Hops:</strong> ${escapeHtml(redirects.hops)}
        · <strong>Start domain:</strong> ${escapeHtml(redirects.start_domain)}
        · <strong>Final domain:</strong> ${escapeHtml(redirects.final_domain)}
        ${redirects.domain_changed ? ' · <span class="flag">Domain changed</span>' : ''}</p>
        ${redirects.error ? `<p class="fetch-error">${escapeHtml(redirects.error)}</p>` : ''}
        ${hops || '<p>No redirect hops recorded.</p>'}
    `;
    section.style.display = 'block';
}

function renderPageLinks(pageLinks) {
    const section = document.getElementById('linksSection');
    const list = document.getElementById('linksList');
    const hint = document.getElementById('linksHint');
    if (!pageLinks) {
        section.style.display = 'none';
        return;
    }

    hint.textContent = `${pageLinks.count || 0} links inspected · ${pageLinks.external_count || 0} leave this site · ${pageLinks.redirect_like_count || 0} look like redirects${pageLinks.has_login_form ? ' · login form present' : ''}`;

    const items = (pageLinks.items || []).map((item) => {
        const cls = item.do_not_open ? 'link-card unsafe' : (item.is_external ? 'link-card external' : 'link-card');
        const hops = (item.redirects || []).map((step) =>
            `<li>${escapeHtml(step.status || '—')} ${escapeHtml(step.url)}</li>`
        ).join('');
        return `
            <div class="${cls}">
                <p class="link-url"><code>${escapeHtml(item.url)}</code></p>
                ${item.text ? `<p class="link-text">${escapeHtml(item.text)}</p>` : ''}
                <p class="meta">
                    ${item.is_external ? 'External' : 'Same site'}
                    · ${escapeHtml((item.sources || []).join(', '))}
                    ${item.domain_changed ? ' · redirect changes domain' : ''}
                    ${item.do_not_open ? ' · do not open' : ''}
                </p>
                ${item.final_url && item.final_url !== item.url
                    ? `<p class="to">Ends at: <code>${escapeHtml(item.final_url)}</code></p>`
                    : ''}
                ${hops ? `<ol class="mini-chain">${hops}</ol>` : ''}
            </div>
        `;
    }).join('');

    list.innerHTML = items || '<p>No http(s) links were found in the page HTML (the site may block bots, use heavy JavaScript, or have timed out).</p>';
    section.style.display = 'block';
}

function renderFeatures(features) {
    const featuresSection = document.getElementById('featuresSection');
    const featuresList = document.getElementById('featuresList');
    featuresList.innerHTML = '';
    if (!features) {
        featuresSection.style.display = 'none';
        return;
    }
    for (const [key, value] of Object.entries(features)) {
        const featureItem = document.createElement('div');
        featureItem.className = 'feature-item';
        featureItem.innerHTML = `<strong>${escapeHtml(formatFeatureName(key))}:</strong> ${escapeHtml(value)}`;
        featuresList.appendChild(featureItem);
    }
    featuresSection.style.display = 'block';
}

function formatFeatureName(name) {
    return name.split('_').map((word) =>
        word.charAt(0).toUpperCase() + word.slice(1)
    ).join(' ');
}

function showError(message) {
    const resultDiv = document.getElementById('result');
    resultDiv.className = 'result danger';
    resultDiv.innerHTML = `<h2>Error</h2><p>${escapeHtml(message)}</p>`;
    resultDiv.style.display = 'block';
}

document.getElementById('urlInput').addEventListener('keypress', function (e) {
    if (e.key === 'Enter') {
        checkURL();
    }
});
