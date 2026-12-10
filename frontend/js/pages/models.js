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
  var mobileCards = document.getElementById('models-mobile-cards');
  var activeBadge = document.getElementById('models-active-badge');
  var headerCount = document.getElementById('models-header-count');
  var statusBanner = document.getElementById('models-status-banner');
  var btnUseRuleBased = document.getElementById('btn-use-rule-based');
  var detailDialog = document.getElementById('models-detail-dialog');
  var detailClose = document.getElementById('models-detail-close');
  var detailName = document.getElementById('detail-model-name');
  var detailFamily = document.getElementById('detail-model-family');
  var detailStatus = document.getElementById('detail-model-status');
  var detailDesc = document.getElementById('detail-model-desc');
  var detailDataset = document.getElementById('detail-model-dataset');
  var detailTrained = document.getElementById('detail-model-trained');
  var detailF1 = document.getElementById('detail-model-f1');
  var detailAcc = document.getElementById('detail-model-acc');
  var datasetsWrap = document.getElementById('models-datasets-wrap');
  var artifactsWrap = document.getElementById('models-artifacts-wrap');

  var isAdmin = Boolean(window.NidsAuth && window.NidsAuth.isAdmin && window.NidsAuth.isAdmin());

  function pct(val) {
    return val != null ? (Number(val) * 100).toFixed(2) + '%' : '—';
  }

  var state = {
    models: [],
    datasets: [],
    trainedArtifacts: [],
    liveCandidate: null,
    activeModelId: 'rule-based',
    configuredModelId: 'rule-based',
    passiveComparisonEnabled: false,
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

  function selectModel(modelId, openDetails) {
    var found = state.models.find(function (m) { return m.id === modelId; }) || state.models[0];
    if (!found) return;
    state.selectedModelId = found.id;

    if (detailName) detailName.textContent = found.name || found.id;
    if (detailFamily) detailFamily.textContent = found.family || '—';
    if (detailStatus) {
      detailStatus.textContent = 'Primary: ' + primaryStatusLabel(found) +
        (found.id === 'rule-engine' ? '' : ' · Comparison: ' + passiveStatusLabel(found));
      detailStatus.className = primaryStatusTone(found);
    }
    if (detailDesc) {
      detailDesc.textContent = (found.description || '') +
        (found.id === 'rule-engine' ? '' : ' Live-candidate metrics describe the separate passive bundle, not the primary artifact.');
    }
    if (detailDataset) {
      var selectedCandidate = found.liveCandidate || {};
      var sourceNames = Array.isArray(selectedCandidate.features) ? selectedCandidate.features : [];
      var featureCountSource = selectedCandidate.feature_count_source || '';
      detailDataset.textContent = candidateInputSummary(found) +
        (sourceNames.length ? ' (' + sourceNames.join(', ') + ')' : '') +
        (featureCountSource ? ' · count from ' + featureCountSource : '');
    }
    if (detailTrained) {
      if (found.id === 'rule-engine') {
        detailTrained.textContent = 'Configured deterministic rules';
      } else {
        var candidate = found.liveCandidate || {};
        var primaryText = found.primaryArtifactAvailable
          ? 'Primary artifact files: present (existing 41-feature bundle)'
          : 'Primary artifact files: absent';
        var comparisonText = 'Passive candidate: ' + passiveStatusLabel(found);
        var reason = candidate.passive_reason || found.primaryRuntimeReason || '';
        detailTrained.textContent = primaryText + ' · ' + comparisonText + (reason ? ' · ' + reason : '');
      }
    }
    if (detailF1) detailF1.textContent = pct(found.f1) + ' / ' + pct(found.precision);
    if (detailAcc) detailAcc.textContent = pct(found.accuracy) + ' / ' + pct(found.recall);

    renderTable();
    renderMobileCards();
    if (openDetails && detailDialog && !detailDialog.open) {
      detailDialog.showModal();
    }
  }

  function activateModel(modelId) {
    showError(null);
    window.NidsApi.setActiveModel(modelId).then(function (res) {
      if (!res || !res.ok) {
        showError((res && res.error) || 'Failed to switch active model.');
        return;
      }
      if (!res.data || res.data.activeModelId !== modelId) {
        showError('The backend did not confirm the requested primary engine.');
        loadModels();
        return;
      }
      var selected = state.models.find(function (model) { return model.id === modelId; });
      if (window.NidsUI && window.NidsUI.showToast) {
        window.NidsUI.showToast(
          'Primary engine set to ' + (selected ? selected.name : modelId) +
          (modelId === 'rule-engine' ? '.' : ' (existing 41-feature artifact).'),
          'success'
        );
      }
      loadModels();
    }).catch(function () {
      showError('Network error while switching active model.');
    });
  }

  function primaryStatusLabel(model) {
    if (model.id === 'rule-engine') {
      if (model.active) {
        return model.primaryStatus === 'Fallback active' ? 'Fallback active' : 'Primary active';
      }
      return 'Rules ready · not primary';
    }
    if (model.active) {
      return 'Primary active';
    }
    if (model.configuredPrimary && !model.primaryRuntimeLoaded) return 'Selected · not loaded';
    return model.primaryArtifactAvailable || model.trained
      ? 'Ready · not primary'
      : 'No 41-feature artifact';
  }

  function primaryStatusTone(model) {
    if (model.configuredPrimary && !model.primaryRuntimeLoaded) return 'nids-badge nids-badge-high';
    if (model.active) return 'nids-badge nids-badge-low';
    return model.primaryArtifactAvailable || model.trained
      ? 'nids-badge nids-badge-info'
      : 'nids-badge nids-badge-medium';
  }

  function passiveStatusLabel(model) {
    if (model.id === 'rule-engine') return model.passiveStatus === 'available' ? 'Rules included' : 'Unavailable';
    var status = model.liveCandidate && model.liveCandidate.passive_status;
    if (status === 'available') return 'Available';
    if (status === 'failed') return 'Failed to load';
    return 'Unavailable';
  }

  function passiveStatusTone(model) {
    if (model.id === 'rule-engine') return 'nids-badge nids-badge-low';
    var status = model.liveCandidate && model.liveCandidate.passive_status;
    return status === 'available'
      ? 'nids-badge nids-badge-low'
      : (status === 'failed' ? 'nids-badge nids-badge-high' : 'nids-badge nids-badge-medium');
  }

  function candidateInputSummary(model) {
    if (model.id === 'rule-engine') return 'Configured rules';
    var candidate = model.liveCandidate || {};
    var names = Array.isArray(candidate.features) ? candidate.features : [];
    var inputCount = candidate.input_feature_count;
    if (inputCount == null) {
      return candidate.feature_metadata_reason
        ? 'Feature metadata unavailable'
        : 'NSL-KDD live_candidate';
    }
    return inputCount + ' encoded inputs · ' + names.length + ' source fields';
  }

  function statusCell(label, tone, reason, title) {
    var children = [el('span', { className: tone, text: label, title: title || label })];
    if (reason) {
      children.push(el('details', { className: 'nids-model-status-details' }, [
        el('summary', { text: 'Details' }),
        el('p', { text: reason }),
      ]));
    }
    return el('div', { className: 'nids-model-status-cell' }, children);
  }

  function createActionButtons(model, className) {
    var actions = el('div', { className: className || 'nids-model-actions' });
    actions.appendChild(el('button', {
      type: 'button',
      className: 'nids-model-action',
      text: model.id === 'rule-engine' ? 'Inspect rules' : 'Inspect',
      'aria-label': (model.id === 'rule-engine' ? 'Inspect rules for ' : 'Inspect ') + model.name,
      onClick: function (ev) {
        ev.stopPropagation();
        selectModel(model.id, true);
      },
    }));
    if (isAdmin && model.id !== 'rule-engine' &&
        model.primaryArtifactAvailable && !model.active) {
      actions.appendChild(el('button', {
        type: 'button',
        className: 'nids-model-action nids-model-action--primary',
        text: 'Make primary',
        title: 'Select this model’s existing 41-feature artifact. Passive live_candidate comparison is unchanged.',
        'aria-label': 'Make ' + model.name + ' primary using its existing 41-feature artifact',
        onClick: function (ev) {
          ev.stopPropagation();
          activateModel(model.id);
        },
      }));
    }
    return actions;
  }

  function renderTable() {
    if (!tbody) return;
    tbody.textContent = '';
    state.models.forEach(function (m) {
      var isSelected = m.id === state.selectedModelId;
      var candidate = m.liveCandidate || {};
      var candidateReason = candidate.passive_reason || candidate.feature_metadata_reason || '';
      var primaryReason = m.active ? (m.primaryRuntimeReason || '') : '';
      var featureNames = Array.isArray(candidate.features) ? candidate.features.join(', ') : '';
      var inputSummary = candidateInputSummary(m);
      var inputTitle = featureNames
        ? inputSummary + ' from: ' + featureNames
        : inputSummary;

      var tr = el('tr', {
        className: 'cursor-pointer transition-colors ' + (isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'),
        onClick: function () { selectModel(m.id, false); },
      }, [
        el('td', { text: m.name }),
        el('td', { className: 'text-[#475467]', text: m.family || '—' }),
        el('td', {}, [statusCell(primaryStatusLabel(m), primaryStatusTone(m), primaryReason, m.primaryStatus)]),
        el('td', {}, [statusCell(
          passiveStatusLabel(m),
          passiveStatusTone(m),
          m.id === 'rule-engine' ? (m.passiveReason || '') : candidateReason
        )]),
        el('td', { title: inputTitle }, [
          el('div', { text: inputSummary }),
          m.id === 'rule-engine' ? null : el('small', {
            className: 'text-[#64748B]',
            text: candidate.features && candidate.features.length
              ? candidate.features.join(', ')
              : (candidate.feature_metadata_reason || 'Feature metadata unavailable'),
          }),
        ].filter(Boolean)),
        el('td', {
          className: 'font-mono',
          text: m.id === 'rule-engine' ? 'N/A — not trained' : pct(m.accuracy),
          title: m.id === 'rule-engine'
            ? 'Deterministic rules are not trained.'
            : 'From this model’s own live_candidate KDDTest+ report.',
        }),
        el('td', {}, [createActionButtons(m)]),
      ]);
      tbody.appendChild(tr);
    });
  }

  function renderMobileCards() {
    if (!mobileCards) return;
    mobileCards.textContent = '';
    state.models.forEach(function (model) {
      var candidate = model.liveCandidate || {};
      var reason = model.id === 'rule-engine'
        ? (model.passiveReason || '')
        : (candidate.passive_reason || candidate.feature_metadata_reason || model.primaryRuntimeReason || '');
      var featureNames = Array.isArray(candidate.features) ? candidate.features.join(', ') : '';
      var card = el('article', {
        className: 'nids-model-card',
        onClick: function () { selectModel(model.id, false); },
      }, [
        el('div', { className: 'flex flex-wrap items-start justify-between gap-2 mb-3' }, [
          el('h3', { className: 'font-semibold text-[#101828]', text: model.name }),
          el('span', { className: 'text-[12px] text-[#64748B]', text: model.family || '—' }),
        ]),
        el('div', { className: 'nids-model-card-grid' }, [
          mobileField('Primary engine', primaryStatusLabel(model)),
          mobileField('Passive comparison', passiveStatusLabel(model)),
          mobileField('Candidate inputs', candidateInputSummary(model)),
          mobileField('Target bundle', model.id === 'rule-engine' ? 'Configured rules' : 'NSL-KDD live_candidate'),
          mobileField('Test accuracy', model.id === 'rule-engine' ? 'N/A — not trained' : pct(model.accuracy)),
          mobileField('Source feature names', model.id === 'rule-engine' ? '—' : (featureNames || 'Unavailable')),
        ]),
        reason ? el('p', { className: 'text-[12px] text-[#B42318] mt-3', text: reason }) : null,
        createActionButtons(model, 'nids-model-card-actions'),
      ].filter(Boolean));
      mobileCards.appendChild(card);
    });
  }

  function mobileField(label, value) {
    return el('div', { className: 'nids-model-card-field' }, [
      el('span', { className: 'nids-model-card-label', text: label }),
      el('span', { className: 'nids-model-card-value', text: value }),
    ]);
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
      state.liveCandidate = res.data.liveCandidate || null;
      var primaryEngine = res.data.primaryEngine || {};
      state.activeModelId = primaryEngine.id || res.data.activeModelId || 'rule-engine';
      state.configuredModelId = res.data.configuredModelId || primaryEngine.configuredId || state.activeModelId;
      state.passiveComparisonEnabled = Boolean(res.data.passiveComparisonEnabled);

      var configuredModel = state.models.find(function (model) {
        return model.id === state.configuredModelId;
      });
      var configuredMlModel = state.configuredModelId !== 'rule-based' &&
        state.configuredModelId !== 'rule-engine';
      var primaryUnavailable = configuredMlModel &&
        (primaryEngine.runtimeLoaded === false ||
          (configuredModel && configuredModel.primaryRuntimeLoaded === false) ||
          state.activeModelId === 'rule-engine');
      var primaryModel = state.models.find(function (model) { return model.id === state.activeModelId; });
      var primaryName = primaryModel ? primaryModel.name : state.activeModelId;
      var trainedCount = state.models.filter(function (m) { return Boolean(m.primaryArtifactAvailable); }).length;
      var candidateCount = state.models.filter(function (m) {
        return m.id !== 'rule-engine' && m.liveCandidate && m.liveCandidate.passive_status === 'available';
      }).length;
      if (activeBadge) {
        activeBadge.textContent = primaryUnavailable
          ? 'No ML primary artifact loaded · Rule-based fallback'
          : 'Primary engine: ' + primaryName + (state.activeModelId === 'rule-engine' ? '' : ' (41-feature)');
      }
      if (headerCount) {
        headerCount.textContent = state.models.length + ' Detection Engines';
      }
      if (statusBanner) {
        statusBanner.textContent = (primaryUnavailable
          ? 'No ML primary artifact loaded; Rule-based Engine is the active fallback. Saved preference: ' + state.configuredModelId + '. '
          : 'Primary engine: ' + primaryName + '. ') +
          trainedCount + ' existing 41-feature ML primary artifact(s) are present. ' +
          (state.passiveComparisonEnabled
            ? 'Live Monitoring compares the rule engine and ' + candidateCount + ' of 4 successfully loaded live_candidate models. '
            : 'Passive comparison is disabled by the backend configuration. ') +
          'Candidate artifacts use backend/ml/live_candidate/; NSL-KDD metrics are experimental, not guaranteed live performance.';
      }
      if (btnUseRuleBased) {
        btnUseRuleBased.textContent = 'Make rules primary';
        btnUseRuleBased.classList.toggle('hidden', !isAdmin || state.configuredModelId === 'rule-based');
      }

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
  if (btnUseRuleBased) btnUseRuleBased.addEventListener('click', function () { activateModel('rule-based'); });
  if (detailClose && detailDialog) {
    detailClose.addEventListener('click', function () { detailDialog.close(); });
  }

  loadModels();
});
