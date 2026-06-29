// ============================================================
//  WAF Handler — loaded by every form page on the protected site.
//
//  The protected site runs on :5001.
//  The WAF gateway runs on :5000.
//
//  IMPORTANT: forms MUST post to the GATEWAY (:5000), not to
//  the protected app directly.  We use the absolute gateway
//  URL so that requests always go through the WAF inspection
//  layer, regardless of which port the user loaded this page from.
//
//  Response handling:
//    200 success  → green message
//    403 blocked  → red WAF block message (gateway blocked it)
//    502/504      → gateway offline
// ============================================================

// The gateway origin.  Must match where CyberSafe is running.
const WAF_GATEWAY = 'http://localhost:5000';

/**
 * Submit a form to the WAF gateway.
 *
 * @param {string} endpoint   path only, e.g. '/submit/login'
 * @param {Object} fieldMap   { 'formFieldName': 'inputElementId', ... }
 * @param {string} resultId   id of the element to write the response into
 * @returns {Object|null}     parsed JSON response (for callers that need it)
 */
async function submitToGateway(endpoint, fieldMap, resultId) {
  const resultEl = document.getElementById(resultId);
  resultEl.className = 'result';
  resultEl.innerHTML = '';

  // Build form data from the field map
  const fd = new FormData();
  for (const [fieldName, elementId] of Object.entries(fieldMap)) {
    const el = document.getElementById(elementId);
    fd.append(fieldName, el ? el.value : '');
  }

  let res, data;
  try {
    // POST to the GATEWAY, not to localhost:5001
    res  = await fetch(WAF_GATEWAY + endpoint, { method: 'POST', body: fd });
    data = await res.json();
  } catch (err) {
    resultEl.className = 'result err';
    resultEl.innerHTML =
      '⚠ Cannot reach CyberSafe Gateway. Make sure it is running on port 5000.';
    return null;
  }

  // ── 403: WAF blocked the request ──────────────────────────
  if (res.status === 403 || data.status === 'blocked') {
    resultEl.className = 'result blocked';
    resultEl.innerHTML = `
      <div class="waf-block-msg">
        <div class="waf-block-title">🚫 Request Blocked by CyberSafe</div>
        <div class="waf-block-reason">
          <strong>Reason:</strong> ${esc(data.attack_type || 'Unknown attack')} detected
          in field <strong>"${esc(data.field || '?')}"</strong>.
        </div>
        <div class="waf-block-detail">
          <span class="sev-label">Severity:</span>
          <span class="sev-${(data.severity || '').toLowerCase()}">${esc(data.severity || '')}</span>
          &nbsp;&mdash;&nbsp;
          Your request was rejected because it matched a known attack signature.
          The protected application did not receive this request.
        </div>
      </div>`;
    return data;
  }

  // ── 5xx: gateway or backend error ─────────────────────────
  if (res.status >= 500) {
    resultEl.className = 'result err';
    resultEl.innerHTML = `⚠ ${esc(data.message || 'Server error. Please try again.')}`;
    return data;
  }

  // ── 200: success ───────────────────────────────────────────
  resultEl.className = 'result ok';
  resultEl.innerHTML = `✅ ${esc(data.message || 'Request processed successfully.')}`;
  return data;
}

function esc(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
