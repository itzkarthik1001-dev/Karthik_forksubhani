(function () {
  'use strict';

  var stage = document.getElementById('spatial-stage');
  if (!stage) return;

  var reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var renderer, scene, camera;
  var modulesInstanced, packetsInstanced, scanRing, dustPoints;
  var bladeMeshes = [];
  var routes = [];
  var packetData = [];
  var resizePending = false;
  var animId = null;
  var startTime = performance.now();

  var MODULE_POSITIONS = [
    [-7.4, 0, 12.0],
    [-3.2, 0, 7.0],
    [0.0, 0, 0.0],
    [-6.2, 0, -5.0],
    [6.6, 0, -4.0],
    [2.8, 0, -9.5],
    [8.2, 0, 4.5],
    [-8.5, 0, 2.5],
  ];

  var ROUTE_PAIRS = [
    [0, 1], [1, 2], [2, 3], [2, 4], [2, 5], [3, 5], [4, 6], [7, 2], [6, 1],
  ];

  function getViewportSize() {
    var w = Math.max(320, window.innerWidth || document.documentElement.clientWidth || 1280);
    var h = Math.max(320, window.innerHeight || document.documentElement.clientHeight || 720);
    return { w: w, h: h };
  }

  function applySize() {
    if (!renderer || !camera) return;
    var sz = getViewportSize();
    var dpr = Math.min(window.devicePixelRatio || 1, sz.w < 768 ? 1.5 : 2);
    renderer.setPixelRatio(dpr);
    renderer.setSize(sz.w, sz.h, false);
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    camera.aspect = sz.w / sz.h;
    camera.updateProjectionMatrix();
  }

  function scheduleResize() {
    if (resizePending) return;
    resizePending = true;
    requestAnimationFrame(function () {
      resizePending = false;
      applySize();
      requestAnimationFrame(applySize);
    });
  }

  function initThree() {
    if (typeof window.THREE === 'undefined') return false;
    var THREE = window.THREE;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
    } catch (e) {
      return false;
    }

    renderer.setClearColor(0xf9f9ff, 1);
    renderer.domElement.style.opacity = '1';
    renderer.domElement.style.display = 'block';
    stage.appendChild(renderer.domElement);

    scene = new THREE.Scene();
    scene.fog = new THREE.Fog(0xf9f9ff, 26, 64);

    var sz = getViewportSize();
    camera = new THREE.PerspectiveCamera(42, sz.w / sz.h, 0.1, 120);
    camera.position.set(16, 12.5, 22);
    camera.lookAt(0, 1.5, 0);

    var hemi = new THREE.HemisphereLight(0xffffff, 0xcbd5e1, 0.95);
    scene.add(hemi);
    var dir = new THREE.DirectionalLight(0xffffff, 0.65);
    dir.position.set(14, 24, 16);
    scene.add(dir);

    // Floor grid
    var grid = new THREE.GridHelper(64, 32, 0xcbd5e1, 0xe2e8f0);
    grid.position.y = 0;
    scene.add(grid);

    // Range rings
    [8, 15, 22].forEach(function (radius) {
      var pts = [];
      for (var i = 0; i <= 72; i++) {
        var a = (i / 72) * Math.PI * 2;
        pts.push(new THREE.Vector3(Math.cos(a) * radius, 0.02, Math.sin(a) * radius));
      }
      var geo = new THREE.BufferGeometry().setFromPoints(pts);
      var mat = new THREE.LineBasicMaterial({ color: 0xcbd5e1 });
      scene.add(new THREE.Line(geo, mat));
    });

    // Thin cyan scan ring (solid opaque material)
    var scanPts = [];
    for (var s = 0; s <= 96; s++) {
      var sa = (s / 96) * Math.PI * 2;
      scanPts.push(new THREE.Vector3(Math.cos(sa), 0.04, Math.sin(sa)));
    }
    var scanGeo = new THREE.BufferGeometry().setFromPoints(scanPts);
    var scanMat = new THREE.LineBasicMaterial({ color: 0x38bdf8 });
    scanRing = new THREE.Line(scanGeo, scanMat);
    scene.add(scanRing);

    // Skyline of ~30 navy monoliths with pulsing blade lights
    var monolithGeo = new THREE.BoxGeometry(1, 1, 1);
    var monolithMat = new THREE.MeshStandardMaterial({ color: 0x0f2540, roughness: 0.75, metalness: 0.1 });
    var bladeGeo = new THREE.BoxGeometry(0.14, 0.7, 0.14);

    for (var m = 0; m < 30; m++) {
      var angle = (m / 30) * Math.PI * 2 + (m % 3) * 0.12;
      var dist = 16.5 + (m % 5) * 2.4;
      var h = 2.4 + ((m * 17) % 10) * 0.45;
      var w = 1.0 + (m % 3) * 0.35;
      var mesh = new THREE.Mesh(monolithGeo, monolithMat);
      mesh.scale.set(w, h, w);
      mesh.position.set(Math.cos(angle) * dist, h * 0.5, Math.sin(angle) * dist);
      scene.add(mesh);

      var bMat = new THREE.MeshBasicMaterial({ color: 0x1d4ed8 });
      var blade = new THREE.Mesh(bladeGeo, bMat);
      blade.position.set(mesh.position.x, h + 0.25, mesh.position.z);
      blade.userData = { phase: m * 0.35 };
      scene.add(blade);
      bladeMeshes.push(blade);
    }

    // 8 small server modules using one InstancedMesh
    var modGeo = new THREE.BoxGeometry(1.1, 1.5, 1.1);
    var modMat = new THREE.MeshStandardMaterial({ color: 0x1e3a5f, roughness: 0.5, metalness: 0.2 });
    modulesInstanced = new THREE.InstancedMesh(modGeo, modMat, MODULE_POSITIONS.length);
    var dummy = new THREE.Object3D();
    MODULE_POSITIONS.forEach(function (pos, idx) {
      dummy.position.set(pos[0], 0.75, pos[2]);
      dummy.scale.set(1, idx === 2 ? 1.5 : 1, 1);
      dummy.updateMatrix();
      modulesInstanced.setMatrixAt(idx, dummy.matrix);
    });
    modulesInstanced.instanceMatrix.needsUpdate = true;
    scene.add(modulesInstanced);

    // Precompute fibre routes with getSpacedPoints()
    var routeMat = new THREE.LineBasicMaterial({ color: 0x1d4ed8 });
    ROUTE_PAIRS.forEach(function (pair) {
      var p1 = MODULE_POSITIONS[pair[0]];
      var p2 = MODULE_POSITIONS[pair[1]];
      var midX = (p1[0] + p2[0]) * 0.5;
      var midZ = (p1[2] + p2[2]) * 0.5;
      var curve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(p1[0], 0.35, p1[2]),
        new THREE.Vector3(midX, 1.05, midZ),
        new THREE.Vector3(p2[0], 0.35, p2[2]),
      ]);
      var pts = curve.getSpacedPoints(48);
      var rGeo = new THREE.BufferGeometry().setFromPoints(pts);
      scene.add(new THREE.Line(rGeo, routeMat));
      routes.push(pts);
    });

    // Packet capsules using one InstancedMesh
    var packetsPerRoute = 2;
    var totalPackets = routes.length * packetsPerRoute;
    var pktGeo = new THREE.BoxGeometry(0.24, 0.16, 0.42);
    var pktMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8 });
    packetsInstanced = new THREE.InstancedMesh(pktGeo, pktMat, totalPackets);
    for (var r = 0; r < routes.length; r++) {
      for (var k = 0; k < packetsPerRoute; k++) {
        packetData.push({
          routeIdx: r,
          t: (k / packetsPerRoute) + (r * 0.09) % 1,
          speed: 0.14 + (r % 3) * 0.03,
        });
      }
    }
    scene.add(packetsInstanced);

    // Dust particles (solid opaque points)
    var dustCount = 120;
    var dustPos = new Float32Array(dustCount * 3);
    for (var d = 0; d < dustCount; d++) {
      dustPos[d * 3] = ((d * 73) % 44) - 22;
      dustPos[d * 3 + 1] = 0.5 + ((d * 29) % 10);
      dustPos[d * 3 + 2] = ((d * 53) % 44) - 22;
    }
    var dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
    var dustMat = new THREE.PointsMaterial({ color: 0x64748b, size: 0.1 });
    dustPoints = new THREE.Points(dustGeo, dustMat);
    scene.add(dustPoints);

    applySize();
    return true;
  }

  var pktDummy = null;

  function renderFrame(now) {
    animId = requestAnimationFrame(renderFrame);
    if (document.hidden || !renderer || !scene || !camera) return;

    var elapsed = Math.max(0, (now - startTime) * 0.001);
    var THREE = window.THREE;
    if (!pktDummy) pktDummy = new THREE.Object3D();

    if (!reducedMotion) {
      // Slow camera drift only
      camera.position.x = 16 + Math.sin(elapsed * 0.11) * 2.2;
      camera.position.z = 22 + Math.cos(elapsed * 0.09) * 2.0;
      camera.position.y = 12.5 + Math.sin(elapsed * 0.07) * 0.6;
      camera.lookAt(0, 1.5, 0);

      // Scan ring every 6 seconds
      if (scanRing) {
        var cycle = (elapsed % 6.0) / 6.0;
        var scale = 1.0 + cycle * 22.0;
        scanRing.scale.set(scale, 1, scale);
      }

      // Tower blade lights pulse softly one after another
      for (var b = 0; b < bladeMeshes.length; b++) {
        var pulse = 0.5 + 0.5 * Math.sin(elapsed * 2.1 - bladeMeshes[b].userData.phase);
        bladeMeshes[b].material.color.setRGB(
          0.11 + pulse * 0.11,
          0.31 + pulse * 0.43,
          0.85 + pulse * 0.12
        );
      }

      // Move packets along precomputed points
      for (var i = 0; i < packetData.length; i++) {
        var pd = packetData[i];
        var pts = routes[pd.routeIdx];
        var t = (pd.t + elapsed * pd.speed) % 1;
        var idx = Math.max(0, Math.min(pts.length - 2, Math.floor(t * (pts.length - 1))));
        var cur = pts[idx];
        var nxt = pts[idx + 1];
        if (!cur || !nxt) continue;
        pktDummy.position.copy(cur);
        pktDummy.lookAt(nxt);
        pktDummy.updateMatrix();
        packetsInstanced.setMatrixAt(i, pktDummy.matrix);
      }
      packetsInstanced.instanceMatrix.needsUpdate = true;
    }

    renderer.render(scene, camera);
  }

  window.addEventListener('resize', scheduleResize, { passive: true });
  document.addEventListener('fullscreenchange', scheduleResize);
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', scheduleResize, { passive: true });
  }
  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(scheduleResize).observe(stage);
  }

  if (initThree()) {
    // Render one initial frame immediately even under reduced-motion
    renderFrame(performance.now());
  }
})();

(function () {
  'use strict';
  var menuBtn = document.getElementById('mobile-menu-btn');
  var drawer = document.getElementById('mobile-drawer');
  if (menuBtn && drawer) {
    menuBtn.addEventListener('click', function () {
      var isOpen = drawer.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', String(isOpen));
    });
    drawer.querySelectorAll('a').forEach(function (a) {
      a.addEventListener('click', function () {
        drawer.classList.remove('open');
        menuBtn.setAttribute('aria-expanded', 'false');
      });
    });
  }
})();
