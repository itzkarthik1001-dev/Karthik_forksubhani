/**
 * Alert Detail page (real backend API only, zero mock data, no Quarantine).
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var loadingView = document.getElementById('view-loading');
  var notfoundView = document.getElementById('view-notfound');
  var mainView = document.getElementById('view-main');
  var notfoundMsg = document.getElementById('notfound-msg');

  function showView(name) {
    if (loadingView) loadingView.classList.toggle('hidden', name !== 'loading');
    if (notfoundView) notfoundView.classList.toggle('hidden', name !== 'notfound');
    if (mainView) mainView.classList.toggle('hidden', name !== 'default');
  }

  var alertId = new URLSearchParams(window.location.search).get('id');
  if (!alertId) {
    if (notfoundMsg) notfoundMsg.textContent = 'Missing ?id= parameter.';
    showView('notfound');
    return;
  }

  function renderAlert(a) {
    document.title = 'NIDS - Alert #' + a.id;
    document.getElementById('ad-id').textContent = 'Alert #' + a.id;
    document.getElementById('ad-title').textContent = 'Alert #' + a.id + ' · ' + a.attack_type;
    document.getElementById('ad-created').textContent = 'Created ' + (a.created_at || '—').replace('T', ' ').slice(0, 19);

    var pHolder = document.getElementById('ad-priority-badge');
    pHolder.textContent = '';
    var pCls = a.priority === 'High' ? 'nids-badge nids-badge-high' : (a.priority === 'Medium' ? 'nids-badge nids-badge-medium' : 'nids-badge nids-badge-low');
    pHolder.appendChild(el('span', { className: pCls, text: a.priority }));

    var sHolder = document.getElementById('ad-status-badge');
    sHolder.textContent = '';
    var sCls = a.status === 'Confirmed' ? 'nids-badge nids-badge-high' : (a.status === 'False Positive' ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-info');
    sHolder.appendChild(el('span', { className: sCls, text: a.status }));

    document.getElementById('ad-score').textContent = Number(a.priority_score || 0).toFixed(4);
    document.getElementById('ad-weight-formula').textContent = 'weight ' + a.severity_weight + ' × confidence ' + Number(a.confidence || 0).toFixed(4);
    document.getElementById('ad-confidence').textContent = (Number(a.confidence || 0) * 100).toFixed(1) + '%';
    document.getElementById('ad-flow-endpoints').textContent = (a.source_ip || '—') + ':' + (a.src_port || 0) + ' → ' + (a.dest_ip || '—') + ':' + (a.dst_port || 0);
    document.getElementById('ad-flow-meta').textContent = 'Protocol: ' + (a.protocol || 'TCP') + ' · Flow start: ' + (a.flow_start || '—');

    var featsEl = document.getElementById('ad-top-features');
    featsEl.textContent = '';
    var feats = Array.isArray(a.top_features) ? a.top_features : [];
    if (!feats.length) {
      featsEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No feature explanation attached to this alert.' }));
    } else {
      feats.forEach(function (f) {
        featsEl.appendChild(el('div', { className: 'flex items-center justify-between p-2 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] nids-mono' }, [
          el('span', { text: (f.feature || 'feature') + ' = ' + (f.value != null ? f.value : '—') }),
          el('span', { className: 'font-semibold', text: String(f.contribution != null ? f.contribution : '') }),
        ]));
      });
    }

    var noteEl = document.getElementById('analyst-note');
    if (noteEl && a.analyst_note) noteEl.value = a.analyst_note;
  }

  showView('loading');
  window.NidsApi.getAlert(alertId).then(function (res) {
    if (!res || !res.ok || !res.data) {
      if (notfoundMsg) notfoundMsg.textContent = (res && res.error) || 'Alert not found.';
      showView('notfound');
      return;
    }
    renderAlert(res.data);
    showView('default');
  });

  function sendReview(action) {
    var note = (document.getElementById('analyst-note').value || '').trim();
    window.NidsApi.reviewAlert(alertId, action, note).then(function (res) {
      if (!res || !res.ok) {
        window.NidsUI.showToast((res && res.error) || 'Review failed.', 'error');
        return;
      }
      renderAlert(res.data);
      window.NidsUI.showToast('Alert updated: ' + res.data.status, 'success');
    });
  }

  document.getElementById('btn-confirm').addEventListener('click', function () { sendReview('Confirm'); });
  document.getElementById('btn-false-positive').addEventListener('click', function () { sendReview('FalsePositive'); });
});
