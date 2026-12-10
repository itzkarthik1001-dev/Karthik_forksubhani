/**
 * NIDS Shared Public Shell (js/public-shell.js)
 * Hydrates consistent navigation, mobile drawer, footer, scroll-reveal animations,
 * and a lightweight cybersecurity network-grid ambient canvas across public pages.
 */
(function () {
  'use strict';

  var NAV_ITEMS = [
    { id: 'home', href: '../index.html', label: 'Home' },
    { id: 'about', href: '../about.html', label: 'About us' },
    { id: 'contact', href: '../contact.html', label: 'Contact us' },
    { id: 'how-it-works', href: '../how-it-works.html', label: 'How it works' },
    { id: 'walkthrough', href: '../walkthrough.html', label: 'Project walkthrough' }
  ];

  function renderNavAndFooter() {
    var activeId = (document.body && document.body.dataset.pubPage) || '';
    var isLoggedIn = !!(window.NidsAuth && window.NidsAuth.isLoggedIn());
    var signInHref = isLoggedIn ? 'overview.html' : '../index.html#signin';
    var signInLabel = isLoggedIn ? 'Go to Dashboard' : 'Sign In';

    var navRoot = document.getElementById('pub-nav-root');
    if (navRoot) {
      var linksHtml = NAV_ITEMS.map(function (item) {
        var isCur = item.id === activeId;
        return '<li><a href="' + item.href + '"' + (isCur ? ' aria-current="page"' : '') + '>' + item.label + '</a></li>';
      }).join('');

      var mobileLinksHtml = NAV_ITEMS.map(function (item) {
        var isCur = item.id === activeId;
        return '<a href="' + item.href + '"' + (isCur ? ' aria-current="page"' : '') + '>' + item.label + '</a>';
      }).join('');

      navRoot.innerHTML =
        '<header class="pub-nav">' +
          '<div class="pub-nav-inner">' +
            '<a href="../index.html" class="pub-brand">' +
              '<span class="pub-brand-emblem" aria-hidden="true">' +
                '<span class="pub-brand-dot"></span>' +
                '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3">' +
                  '<polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2"/>' +
                  '<circle cx="12" cy="12" r="3"/>' +
                '</svg>' +
              '</span>' +
              '<span>NIDS <span style="font-weight: 500; color: var(--pub-ink-muted);">Platform</span></span>' +
            '</a>' +
            '<nav aria-label="Primary site navigation">' +
              '<ul class="pub-nav-links">' + linksHtml + '</ul>' +
            '</nav>' +
            '<div class="pub-nav-actions">' +
              '<a href="' + signInHref + '" class="pub-btn pub-btn-primary">' + signInLabel + '</a>' +
              '<button type="button" class="pub-mobile-btn" id="pub-mobile-toggle" aria-expanded="false" aria-controls="pub-mobile-drawer" aria-label="Toggle navigation menu">' +
                '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">' +
                  '<line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/>' +
                '</svg>' +
              '</button>' +
            '</div>' +
          '</div>' +
        '</header>' +
        '<nav class="pub-mobile-drawer" id="pub-mobile-drawer" aria-label="Mobile navigation">' +
          mobileLinksHtml +
          '<a href="' + signInHref + '" style="color: var(--pub-accent);">' + signInLabel + '</a>' +
        '</nav>';

      var toggle = document.getElementById('pub-mobile-toggle');
      var drawer = document.getElementById('pub-mobile-drawer');
      if (toggle && drawer) {
        toggle.addEventListener('click', function () {
          var open = drawer.classList.toggle('open');
          toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
      }
    }

    var footerRoot = document.getElementById('pub-footer-root');
    if (footerRoot) {
      footerRoot.innerHTML =
        '<footer class="pub-footer">' +
          '<div class="pub-container">' +
            '<div class="grid grid-cols-2 md:grid-cols-4 gap-8 pb-8 border-b border-[#e2e8f0]">' +
              '<div>' +
                '<h3 class="text-[12px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mb-3">Platform</h3>' +
                '<ul class="space-y-2 text-[13.5px] text-[#334155]">' +
                  '<li><a href="../index.html" class="hover:text-[#1d4ed8] transition-colors">Spatial Observatory</a></li>' +
                  '<li><a href="capabilities.html" class="hover:text-[#1d4ed8] transition-colors">Capabilities</a></li>' +
                  '<li><a href="architecture.html" class="hover:text-[#1d4ed8] transition-colors">Architecture</a></li>' +
                  '<li><a href="ml-models.html" class="hover:text-[#1d4ed8] transition-colors">Detection Models</a></li>' +
                '</ul>' +
              '</div>' +
              '<div>' +
                '<h3 class="text-[12px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mb-3">Access</h3>' +
                '<ul class="space-y-2 text-[13.5px] text-[#334155]">' +
                  '<li><a href="login.html" class="hover:text-[#1d4ed8] transition-colors">Operator Sign In</a></li>' +
                  '<li><a href="register.html" class="hover:text-[#1d4ed8] transition-colors">Get Started / Register</a></li>' +
                  '<li><a href="forgot-password.html" class="hover:text-[#1d4ed8] transition-colors">Password Recovery</a></li>' +
                  '<li><a href="overview.html" class="hover:text-[#1d4ed8] transition-colors">SOC Console</a></li>' +
                '</ul>' +
              '</div>' +
              '<div>' +
                '<h3 class="text-[12px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mb-3">Governance</h3>' +
                '<ul class="space-y-2 text-[13.5px] text-[#334155]">' +
                  '<li><a href="compliance.html" class="hover:text-[#1d4ed8] transition-colors">Privacy &amp; Responsible Use</a></li>' +
                  '<li><a href="request-demo.html" class="hover:text-[#1d4ed8] transition-colors">Project Walkthrough</a></li>' +
                '</ul>' +
              '</div>' +
              '<div>' +
                '<h3 class="text-[12px] font-semibold uppercase tracking-[0.06em] text-[#64748b] mb-3">Prototype Status</h3>' +
                '<p class="text-[13px] text-[#475467] leading-relaxed">' +
                  'Academic NSL-KDD intrusion detection prototype running in browser mock mode (<code>USE_MOCK: true</code>) pending Flask/ML backend integration.' +
                '</p>' +
              '</div>' +
            '</div>' +
            '<div class="pt-5 flex flex-col sm:flex-row items-center justify-between gap-2 text-[12.5px] text-[#64748b]">' +
              '<span>Network Intrusion Detection &amp; Traffic Analysis (NIDS)</span>' +
              '<span class="font-mono">Offline Mock Mode · NSL-KDD Benchmark</span>' +
            '</div>' +
          '</div>' +
        '</footer>';
    }
  }

  function initScrollReveal() {
    var items = Array.prototype.slice.call(document.querySelectorAll('.nids-reveal'));
    if (!items.length) return;

    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce || !('IntersectionObserver' in window)) {
      items.forEach(function (el) { el.classList.add('is-visible'); });
      return;
    }

    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: '0px 0px -24px 0px' });

    items.forEach(function (el) { obs.observe(el); });
  }

  function initAmbientCanvas() {
    var canvas = document.getElementById('public-ambient-canvas');
    if (!canvas) return;
    var ctx = canvas.getContext('2d');
    if (!ctx) return;

    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var nodes = [];
    var count = 24;

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      nodes = [];
      for (var i = 0; i < count; i++) {
        nodes.push({
          x: Math.random() * canvas.width,
          y: Math.random() * canvas.height,
          vx: (Math.random() - 0.5) * 0.28,
          vy: (Math.random() - 0.5) * 0.28,
          r: (i % 5 === 0) ? 3.2 : 2.1
        });
      }
    }

    resize();
    window.addEventListener('resize', resize);

    var visible = !document.hidden;
    document.addEventListener('visibilitychange', function () {
      visible = !document.hidden;
    });

    function drawFrame() {
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Subtle architectural grid
      ctx.strokeStyle = 'rgba(203, 213, 225, 0.28)';
      ctx.lineWidth = 1;
      var step = 64;
      for (var gx = 0; gx < canvas.width; gx += step) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, canvas.height);
        ctx.stroke();
      }
      for (var gy = 0; gy < canvas.height; gy += step) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(canvas.width, gy);
        ctx.stroke();
      }

      // Network links
      for (var i = 0; i < nodes.length; i++) {
        var a = nodes[i];
        if (!reduce) {
          a.x += a.vx;
          a.y += a.vy;
          if (a.x < 0 || a.x > canvas.width) a.vx *= -1;
          if (a.y < 0 || a.y > canvas.height) a.vy *= -1;
        }
        for (var j = i + 1; j < nodes.length; j++) {
          var b = nodes[j];
          var dx = a.x - b.x;
          var dy = a.y - b.y;
          var dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 175) {
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = 'rgba(29, 78, 216, ' + ((1 - dist / 175) * 0.14).toFixed(3) + ')';
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }

      // Nodes
      for (var k = 0; k < nodes.length; k++) {
        var n = nodes[k];
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = (k % 5 === 0) ? 'rgba(56, 189, 248, 0.55)' : 'rgba(15, 37, 64, 0.28)';
        ctx.fill();
      }
    }

    drawFrame();
    if (!reduce) {
      var loop = function () {
        if (visible) drawFrame();
        window.requestAnimationFrame(loop);
      };
      window.requestAnimationFrame(loop);
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    renderNavAndFooter();
    initScrollReveal();
    initAmbientCanvas();
  });
})();
