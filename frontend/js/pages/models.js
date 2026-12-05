/**
 * Models & Evaluation page interactions.
 * Separates Loading, Loaded, Empty, and Error states; never overwrites valid loaded data on error.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var populatedView = document.getElementById('populated-view');
  var loadingView = document.getElementById('models-loading-view');
  var emptyView = document.getElementById('empty-state-view');
  var errorBanner = document.getElementById('models-error-banner');
  var errorText = document.getElementById('models-error-text');

  var tbody = document.getElementById('models-table-body');
  var activeBadge = document.getElementById('models-active-badge');
  var detailName = document.getElementById('detail-model-name');
  var detailFamily = document.getElementById('detail-model-family');
  var detailStatus = document.getElementById('detail-model-status');
  var detailDesc = document.getElementById('detail-model-desc');
  var detailDataset = document.getElementById('detail-model-dataset');
  var detailTrained = document.getElementById('detail-model-trained');
  var datasetsWrap = document.getElementById('models-datasets-wrap');
  var artifactsWrap = document.getElementById('models-artifacts-wrap');

  var state = {
    models: [],
    datasets: [],
    trainedArtifacts: [],
    activeModelId: 'rule-based',
    selectedModelId: null,
  };

  function setViewState(view) {
    if (loadingView) loadingView.classList.toggle('hidden', view !== 'loading');
    if (populatedView) {
      populatedView.classList.toggle('hidden', view !== 'loaded');
      populatedView.classList.toggle('flex', view === 'loaded');
    }
    if (emptyView) {
      emptyView.classList.toggle('hidden', view !== 'empty');
      emptyView.classList.toggle('flex', view === 'empty');
    }
  }

  function showError(msg) {
    if (!errorBanner || !errorText) return;
    if (msg) {
      errorText.textContent = msg;
      errorBanner.classList.remove('hidden');
      errorBanner.classList.add('flex');
    } else {
      errorBanner.classList.add('hidden');
      errorBanner.classList.remove('flex');
    }
  }

  function selectModel(modelId) {
    var found = state.models.find(function (m) { return m.id === modelId; }) || state.models[0];
    if (!found) return;
    state.selectedModelId = found.id;

    if (detailName) detailName.textContent = found.name || found.id;
    if (detailFamily) detailFamily.textContent = found.family || '—';
    if (detailStatus) {
      detailStatus.textContent = found.status || 'Planned (Not Trained)';
      detailStatus.className = found.trained ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium';
    }
    if (detailDesc) detailDesc.textContent = found.description || '';
    if (detailDataset) detailDataset.textContent = found.dataset || 'NSL-KDD';
    if (detailTrained) detailTrained.textContent = found.trained ? 'Available' : 'Not trained yet';

    renderTable();
  }

  function renderTable() {
    if (!tbody) return;
    tbody.textContent = '';
    state.models.forEach(function (m) {
      var isSelected = m.id === state.selectedModelId;
      var tr = el('tr', {
        className: 'h-10 cursor-pointer transition-colors ' + (isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'),
        onClick: function () { selectModel(m.id); },
      }, [
        el('td', { className: 'px-4 py-2 font-medium text-[#101828]', text: m.name }),
        el('td', { className: 'px-4 py-2 text-[#475467]', text: m.family || '—' }),
        el('td', { className: 'px-4 py-2' }, [
          el('span', {
            className: m.trained ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-medium',
            text: m.status || 'Planned (Not Trained)',
          }),
        ]),
        el('td', { className: 'px-4 py-2 font-mono text-[12px] text-[#475467]', text: m.dataset || 'NSL-KDD' }),
        el('td', { className: 'px-4 py-2 text-right font-mono', text: m.accuracy != null ? (Number(m.accuracy) * 100).toFixed(2) + '%' : '—' }),
        el('td', { className: 'px-4 py-2 text-right' }, [
          el('button', {
            type: 'button',
            className: 'text-[12px] font-medium text-[#1D4ED8] hover:underline',
            text: isSelected ? 'Selected' : 'Inspect',
            onClick: function (ev) {
              ev.stopPropagation();
              selectModel(m.id);
            },
          }),
        ]),
      ]);
      tbody.appendChild(tr);
    });
  }

  function renderDatasetsAndArtifacts() {
    if (datasetsWrap) {
      datasetsWrap.textContent = '';
      if (!state.datasets.length) {
        datasetsWrap.appendChild(el('p', { className: 'text-[#64748B]', text: 'No dataset metadata available.' }));
      } else {
        state.datasets.forEach(function (ds) {
          datasetsWrap.appendChild(el('div', { className: 'p-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC]' }, [
            el('div', { className: 'flex items-center justify-between gap-2' }, [
              el('span', { className: 'font-semibold text-[#101828]', text: ds.name }),
              el('span', { className: 'nids-badge nids-badge-info', text: ds.status || 'Planned Benchmark' }),
            ]),
            el('p', { className: 'text-[12px] text-[#475467] mt-1 font-mono', text: (ds.features || 41) + ' features · Classes: ' + (ds.classes || []).join(', ') }),
          ]));
        });
      }
    }

    if (artifactsWrap) {
      artifactsWrap.textContent = '';
      if (!state.trainedArtifacts.length) {
        artifactsWrap.appendChild(el('p', { className: 'text-[#64748B]', text: 'Trained artifacts in backend/models/: None (0 files).' }));
      } else {
        artifactsWrap.appendChild(el('p', { className: 'font-medium text-[#101828] mb-1', text: 'Trained artifacts found:' }));
        state.trainedArtifacts.forEach(function (a) {
          artifactsWrap.appendChild(el('div', { className: 'font-mono text-[12px] text-[#334155]', text: a.name + ' (' + a.sizeBytes + ' bytes)' }));
        });
      }
    }
  }

  function loadModels() {
    showError(null);
    if (!state.models.length) {
      setViewState('loading');
    }
    window.NidsApi.getModels().then(function (res) {
      if (!res || !res.ok || !res.data || !Array.isArray(res.data.models)) {
        showError((res && res.error) || 'Failed to retrieve model information from backend.');
        if (!state.models.length) setViewState('empty');
        return;
      }
      state.models = res.data.models;
      state.datasets = Array.isArray(res.data.datasets) ? res.data.datasets : [];
      state.trainedArtifacts = Array.isArray(res.data.trainedArtifacts) ? res.data.trainedArtifacts : [];
      state.activeModelId = res.data.activeModelId || 'rule-based';

      if (activeBadge) activeBadge.textContent = 'Active engine: ' + state.activeModelId;

      if (!state.models.length) {
        setViewState('empty');
        return;
      }

      setViewState('loaded');
      renderDatasetsAndArtifacts();
      selectModel(state.selectedModelId || state.models[0].id);
    }).catch(function () {
      showError('Network error while retrieving model information.');
      if (!state.models.length) setViewState('empty');
    });
  }

  var btnRetry = document.getElementById('btn-retry-models');
  var btnRetryBanner = document.getElementById('btn-retry-models-banner');
  if (btnRetry) btnRetry.addEventListener('click', loadModels);
  if (btnRetryBanner) btnRetryBanner.addEventListener('click', loadModels);

  loadModels();
});
