/**
 * Analyse File page interactions.
 * Validates NSL-KDD CSV uploads, calls NidsApi.analyseFile, and renders sample classification results.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var sections = {
    upload: document.getElementById('section-upload'),
    progress: document.getElementById('section-progress'),
    results: document.getElementById('section-results'),
    errors: document.getElementById('section-errors'),
  };

  var selectedFile = null;
  var progressInterval = null;

  function showSection(active) {
    Object.keys(sections).forEach(function (key) {
      if (sections[key]) {
        sections[key].classList.toggle('hidden', key !== active);
      }
    });
  }

  function showValidationError(title, detail) {
    showSection('errors');
    if (!sections.errors) return;
    sections.errors.textContent = '';
    var box = window.NidsUI.el('div', {
      className: 'bg-[#FEF3F2] border border-[#FECDCA] border-l-4 border-l-[#B42318] rounded-[6px] p-4 flex items-start justify-between',
    }, [
      window.NidsUI.el('div', {}, [
        window.NidsUI.el('p', { className: 'text-[14px] font-semibold text-[#B42318]' }, title),
        window.NidsUI.el('p', { className: 'text-[14px] text-[#1F2937] mt-1' }, detail),
      ]),
      window.NidsUI.el('button', {
        type: 'button',
        id: 'btn-retry-upload',
        className: 'nids-btn-secondary',
        onClick: function () { showSection('upload'); },
      }, 'Try another file'),
    ]);
    sections.errors.appendChild(box);
  }

  function handleFileSelect(input) {
    if (!input.files || !input.files[0]) return;
    selectedFile = input.files[0];
    var btn = document.getElementById('analyse-btn');
    if (btn) {
      btn.classList.remove('opacity-50');
      var label = btn.querySelector('[data-analyse-label]');
      if (label) {
        label.textContent = 'Analyse "' + selectedFile.name.slice(0, 20) + '"';
      }
    }
  }

  function runProgressAndResults() {
    showSection('progress');
    var width = 20;
    var bar = document.getElementById('progress-bar-fill');
    var label = document.getElementById('progress-percent');
    var task = (document.getElementById('task-select') || {}).value || '5-class';
    var model = (document.getElementById('model-select') || {}).value || 'ensemble';
    var shapBox = document.querySelector('#section-upload input[type="checkbox"]');
    var withShap = shapBox ? !!shapBox.checked : true;

    window.clearInterval(progressInterval);
    progressInterval = window.setInterval(function () {
      if (width >= 100) {
        window.clearInterval(progressInterval);
        window.NidsApi.analyseFile(selectedFile, task, model, withShap).then(function (res) {
          if (res && res.ok) {
            showSection('results');
            if (window.NidsUI) window.NidsUI.showToast('Analysis complete (Sample data).', 'success');
          } else {
            showValidationError('Analysis failed', (res && res.error) || 'Could not analyse file.');
          }
        });
      } else {
        width = Math.min(100, width + 20);
        if (bar) bar.style.width = width + '%';
        if (label) label.textContent = width + '%';
      }
    }, 80);
  }

  function validateAndAnalyse() {
    if (!selectedFile) {
      showValidationError('No file selected', 'Please choose a .csv file in NSL-KDD format before running analysis.');
      return;
    }
    if (!selectedFile.name.toLowerCase().endsWith('.csv')) {
      showValidationError('Invalid file format', 'Only .csv files are accepted.');
      return;
    }
    if (selectedFile.size > 20 * 1024 * 1024) {
      showValidationError('File too large', 'Maximum allowed file size is 20 MB.');
      return;
    }

    var reader = new FileReader();
    reader.onload = function (ev) {
      var text = String(ev.target.result || '');
      var lines = text.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
      if (lines.length === 0) {
        showValidationError('Empty CSV file', 'The uploaded file contains no rows.');
        return;
      }
      var cols = lines[0].split(',').length;
      if (cols < 41) {
        showValidationError(
          'Invalid NSL-KDD schema',
          'Expected at least 41 NSL-KDD feature columns, but found ' + cols + ' columns.'
        );
        return;
      }
      runProgressAndResults();
    };
    reader.onerror = function () {
      showValidationError('Read error', 'Could not read the selected file in browser.');
    };
    reader.readAsText(selectedFile);
  }

  function downloadSampleCsv(e) {
    e.preventDefault();
    var csv = window.NidsMock && window.NidsMock.sampleCsv ? window.NidsMock.sampleCsv() : '';
    if (!csv) return;
    var blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'nsl_kdd_sample.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  var fileInput = document.getElementById('file-input');
  var analyseBtn = document.getElementById('analyse-btn');
  var cancelBtn = document.getElementById('btn-cancel-upload');
  var sampleLink = document.querySelector('a[href="#download-sample"]');

  if (fileInput) fileInput.addEventListener('change', function () { handleFileSelect(fileInput); });
  if (analyseBtn) analyseBtn.addEventListener('click', validateAndAnalyse);
  if (cancelBtn) {
    cancelBtn.addEventListener('click', function () {
      window.clearInterval(progressInterval);
      showSection('upload');
    });
  }
  if (sampleLink) sampleLink.addEventListener('click', downloadSampleCsv);

  document.querySelectorAll('[data-view-alert]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      window.location.href = 'alert-detail.html';
    });
  });

  showSection('upload');
});
