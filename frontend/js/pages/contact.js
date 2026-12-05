(function () {
  'use strict';

  var form = document.getElementById('contact-form');
  if (!form) return;

  var nameInput = document.getElementById('contact-name');
  var emailInput = document.getElementById('contact-email');
  var subjectInput = document.getElementById('contact-subject');
  var messageInput = document.getElementById('contact-message');
  var submitBtn = document.getElementById('contact-submit-btn');
  var feedback = document.getElementById('contact-feedback');

  function showFeedback(msg, isSuccess) {
    if (!feedback) return;
    feedback.textContent = msg;
    feedback.className = 'form-feedback visible ' + (isSuccess ? 'success' : 'error');
  }

  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    var name = nameInput ? nameInput.value.trim() : '';
    var email = emailInput ? emailInput.value.trim() : '';
    var subject = subjectInput ? subjectInput.value.trim() : '';
    var message = messageInput ? messageInput.value.trim() : '';

    if (!name || !email || !subject || !message) {
      showFeedback('Please fill in all fields before submitting.', false);
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      showFeedback('Please enter a valid email address.', false);
      return;
    }
    if (message.length < 10) {
      showFeedback('Message must be at least 10 characters.', false);
      return;
    }

    var baseUrl = (window.NidsConfig && window.NidsConfig.API_BASE_URL) || 'http://127.0.0.1:5000/api/v1';
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Sending...';
    }

    try {
      var resp = await fetch(baseUrl + '/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name, email: email, subject: subject, message: message }),
      });
      var payload = await resp.json().catch(function () { return {}; });
      if (!resp.ok) {
        showFeedback(payload.error || ('Submission failed (HTTP ' + resp.status + ').'), false);
      } else {
        showFeedback((payload.message || 'Your enquiry has been recorded.') + (payload.id ? ' Reference: ' + payload.id : ''), true);
        form.reset();
      }
    } catch (err) {
      showFeedback('Unable to reach the backend server. Please ensure the Flask API is running.', false);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Send message';
      }
    }
  });
})();
