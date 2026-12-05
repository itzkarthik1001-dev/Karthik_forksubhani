/**
 * NIDS Unified High-Resolution 3D Spatial Cybersecurity World (js/spatial-backdrop.js)
 * Shares the exact architectural server racks, precision Core-NIDS spire, GLSL fiber routes,
 * 140 photon packet capsules, and 3D SHAP tensor columns used on index.html so all 5 public
 * pages feel like chapters inside ONE continuous 3D cybersecurity world.
 */
(function () {
  'use strict';

  var stageEl = document.getElementById('public-spatial-stage');
  if (!stageEl) return;

  var pageMode = (document.body && document.body.dataset.pubPage) || 'capabilities';
  var prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  var state = {
    scrollT: 0,
    mouseX: 0,
    mouseY: 0,
    focusNodeKey: 'core',
    activeMlIdx: 2,
    threatMode: false,
    pulseBoost: 0
  };

  window.NidsSpatialBackdrop = {
    setFocusNode: function (key) {
      if (key) state.focusNodeKey = key;
      state.pulseBoost = 1.0;
    },
    setMlStage: function (idx) {
      if (typeof idx === 'number') state.activeMlIdx = Math.max(0, Math.min(3, idx));
      state.pulseBoost = 1.0;
    },
    setThreatMode: function (active) {
      state.threatMode = !!active;
      state.pulseBoost = 1.0;
    },
    triggerPulse: function () {
      state.pulseBoost = 1.0;
    }
  };

  function updateScroll() {
    var docH = document.documentElement.scrollHeight - window.innerHeight;
    state.scrollT = docH > 0 ? Math.max(0, Math.min(1, window.scrollY / docH)) : 0;
  }
  window.addEventListener('scroll', updateScroll, { passive: true });
  updateScroll();

  window.addEventListener('pointermove', function (e) {
    state.mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
    state.mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
  }, { passive: true });

  var isTabVisible = !document.hidden;
  document.addEventListener('visibilitychange', function () {
    isTabVisible = !document.hidden;
  });

  function boot() {
    if (typeof THREE !== 'undefined') {
      try {
        var c = document.createElement('canvas');
        if (c.getContext('webgl') || c.getContext('experimental-webgl')) {
          initThreeCyberWorld();
          return;
        }
      } catch (err) {
        // Fallback to isometric 2D Canvas
      }
    }
    init2DIsoFallback();
  }

  function initThreeCyberWorld() {
    var scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0xf9f9ff, 0.0155);

    var camera = new THREE.PerspectiveCamera(42, window.innerWidth / window.innerHeight, 0.1, 180);
    var renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    stageEl.appendChild(renderer.domElement);

    // Studio Lighting
    scene.add(new THREE.HemisphereLight(0xffffff, 0xcbd5e1, 1.05));
    var keyLight = new THREE.DirectionalLight(0xffffff, 0.8);
    keyLight.position.set(16, 26, 18);
    keyLight.castShadow = true;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.bias = -0.0005;
    scene.add(keyLight);

    var rimLight = new THREE.DirectionalLight(0x38bdf8, 0.45);
    rimLight.position.set(-18, 10, -20);
    scene.add(rimLight);

    // Ground & Grid
    var floor = new THREE.Mesh(
      new THREE.PlaneGeometry(140, 140),
      new THREE.MeshStandardMaterial({ color: 0xf4f7fc, roughness: 0.92, metalness: 0.04 })
    );
    floor.rotation.x = -Math.PI / 2;
    floor.position.y = -0.02;
    floor.receiveShadow = true;
    scene.add(floor);

    var gridMajor = new THREE.GridHelper(90, 45, 0xcbd5e1, 0xe2e8f0);
    gridMajor.position.y = 0.005;
    gridMajor.material.transparent = true;
    gridMajor.material.opacity = 0.62;
    scene.add(gridMajor);

    [4.2, 8.6, 13.5, 19.0].forEach(function (radius, idx) {
      var ring = new THREE.Mesh(
        new THREE.RingGeometry(radius - 0.035, radius + 0.035, 96),
        new THREE.MeshBasicMaterial({
          color: pageMode === 'compliance' ? (idx % 2 === 0 ? 0x059669 : 0x38bdf8) : (idx % 2 === 0 ? 0x94a3b8 : 0x38bdf8),
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.34
        })
      );
      ring.rotation.x = -Math.PI / 2;
      ring.position.set(1.6, 0.015, 0.0);
      scene.add(ring);
    });

    // Outer Skyline Server Monoliths
    var skylineMat = new THREE.MeshStandardMaterial({ color: 0xe6ecf5, roughness: 0.55, metalness: 0.1 });
    var skyPositions = [];
    for (var s = 0; s < 52; s++) {
      var ang = (s / 52) * Math.PI * 2;
      var dist = 20 + (s % 4) * 4.2;
      skyPositions.push({
        x: 1.6 + Math.cos(ang) * dist,
        z: Math.sin(ang) * dist - 2.0,
        h: 1.8 + ((s * 37) % 10) * 0.46,
        w: 0.95 + (s % 3) * 0.35
      });
    }
    var skyMesh = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), skylineMat, skyPositions.length);
    var dummy = new THREE.Object3D();
    skyPositions.forEach(function (p, i) {
      dummy.position.set(p.x, p.h * 0.5, p.z);
      dummy.scale.set(p.w, p.h, p.w);
      dummy.updateMatrix();
      skyMesh.setMatrixAt(i, dummy.matrix);
    });
    skyMesh.receiveShadow = true;
    scene.add(skyMesh);

    // Server Nodes (Same spatial coordinates as index.html)
    var NODES = {
      wan:   { pos: [-7.4, 0, 12.0], h: 3.1 },
      tap:   { pos: [-3.2, 0, 7.0],  h: 2.2 },
      core:  { pos: [1.6, 0, 0.0],   h: 4.4 },
      app:   { pos: [-6.8, 0, 2.2],  h: 2.7 },
      auth:  { pos: [7.2, 0, 4.6],   h: 2.9 },
      hpc:   { pos: [7.6, 0, -5.8],  h: 3.4 },
      vault: { pos: [-5.2, 0, -7.2], h: 2.6 },
      soc:   { pos: [2.2, 0, -9.8],  h: 2.4 }
    };

    var navyMat = new THREE.MeshStandardMaterial({ color: 0x0f2540, roughness: 0.36, metalness: 0.22 });
    var rackShellMat = new THREE.MeshStandardMaterial({ color: 0x1e3a5f, roughness: 0.35, metalness: 0.24 });
    var slateSteelMat = new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.38, metalness: 0.25 });
    var plinthMat = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.65, metalness: 0.06 });

    var nodeObjects = {};
    Object.keys(NODES).forEach(function (k) {
      var info = NODES[k];
      var isCore = k === 'core';
      var g = new THREE.Group();
      g.position.set(info.pos[0], 0, info.pos[2]);

      var plinth = new THREE.Mesh(
        new THREE.CylinderGeometry(isCore ? 2.15 : 1.18, isCore ? 2.38 : 1.34, 0.22, 36),
        plinthMat
      );
      plinth.position.y = 0.11;
      plinth.receiveShadow = true;
      g.add(plinth);

      var baseCol = pageMode === 'compliance' ? 0x059669 : (isCore ? 0x38bdf8 : 0x1d4ed8);
      var baseRingMat = new THREE.MeshBasicMaterial({ color: baseCol, transparent: true, opacity: 0.78 });
      var baseRing = new THREE.Mesh(
        new THREE.RingGeometry(isCore ? 2.24 : 1.22, isCore ? 2.34 : 1.30, 48),
        baseRingMat
      );
      baseRing.rotation.x = -Math.PI / 2;
      baseRing.position.y = 0.225;
      g.add(baseRing);

      if (isCore) {
        var lower = new THREE.Mesh(new THREE.CylinderGeometry(1.12, 1.32, 0.95, 32), navyMat);
        lower.position.y = 0.70;
        lower.castShadow = true;
        g.add(lower);

        for (var p = 0; p < 4; p++) {
          var pa = (p / 4) * Math.PI * 2 + Math.PI / 4;
          var pillar = new THREE.Mesh(new THREE.BoxGeometry(0.11, 2.75, 0.11), rackShellMat);
          pillar.position.set(Math.cos(pa) * 1.02, 2.48, Math.sin(pa) * 1.02);
          g.add(pillar);
        }

        var cap = new THREE.Mesh(new THREE.CylinderGeometry(1.16, 1.02, 0.30, 32), navyMat);
        cap.position.y = 3.96;
        cap.castShadow = true;
        g.add(cap);

        var crystalColor = pageMode === 'compliance' ? 0x059669 : 0x1d4ed8;
        var crystalMat = new THREE.MeshStandardMaterial({
          color: crystalColor,
          emissive: crystalColor,
          emissiveIntensity: 0.38,
          roughness: 0.22,
          metalness: 0.28
        });
        var crystal = new THREE.Mesh(new THREE.IcosahedronGeometry(0.64, 1), crystalMat);
        crystal.position.y = 2.52;
        crystal.add(new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.74, 1),
          new THREE.MeshBasicMaterial({ color: 0x38bdf8, wireframe: true, transparent: true, opacity: 0.45 })
        ));
        g.add(crystal);

        var g1 = new THREE.Mesh(new THREE.TorusGeometry(1.62, 0.032, 14, 72), new THREE.MeshBasicMaterial({ color: 0x0f2540, transparent: true, opacity: 0.72 }));
        g1.position.y = 2.52; g1.rotation.x = Math.PI / 3;
        var g2 = new THREE.Mesh(new THREE.TorusGeometry(1.94, 0.025, 14, 72), new THREE.MeshBasicMaterial({ color: crystalColor, transparent: true, opacity: 0.65 }));
        g2.position.y = 2.52; g2.rotation.y = Math.PI / 4;
        var g3 = new THREE.Mesh(new THREE.TorusGeometry(2.26, 0.018, 14, 84), new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.58 }));
        g3.position.y = 2.52; g3.rotation.x = -Math.PI / 2.4;
        g.add(g1, g2, g3);

        nodeObjects[k] = { group: g, crystal: crystal, gimbals: [g1, g2, g3], crystalMat: crystalMat };
      } else {
        var chassis = new THREE.Mesh(new THREE.BoxGeometry(1.12, info.h, 1.12), navyMat);
        chassis.position.y = 0.22 + info.h * 0.5;
        chassis.castShadow = true;
        g.add(chassis);

        var edgeMat = new THREE.LineBasicMaterial({ color: pageMode === 'compliance' ? 0x059669 : 0x38bdf8, transparent: true, opacity: 0.55 });
        var edgeCage = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(1.20, info.h + 0.04, 1.20)), edgeMat);
        edgeCage.position.y = 0.22 + info.h * 0.5;
        g.add(edgeCage);

        var blades = Math.max(4, Math.floor(info.h / 0.48));
        var accentMat = new THREE.MeshBasicMaterial({ color: pageMode === 'compliance' ? 0x34d399 : 0x38bdf8, transparent: true, opacity: 0.9 });
        for (var b = 0; b < blades; b++) {
          var strip = new THREE.Mesh(new THREE.BoxGeometry(1.16, 0.05, 1.16), accentMat);
          strip.position.y = 0.44 + b * ((info.h - 0.42) / blades);
          g.add(strip);
        }

        var crown = new THREE.Mesh(new THREE.BoxGeometry(0.68, 0.16, 0.68), slateSteelMat);
        crown.position.y = 0.22 + info.h + 0.08;
        g.add(crown);

        nodeObjects[k] = { group: g, edgeMat: edgeMat, accentMat: accentMat, beaconMat: baseRingMat };
      }
      scene.add(g);
    });

    // Fiber-Optic Conduits + Photon Packet Capsules
    var sharedUniforms = { uTime: { value: 0 }, uBoost: { value: 1.0 }, uThreatMix: { value: 0.0 } };
    var ROUTES = [
      { from: 'wan',  to: 'tap',   arcY: 1.65, radius: 0.052 },
      { from: 'wan',  to: 'app',   arcY: 1.15, radius: 0.048 },
      { from: 'wan',  to: 'hpc',   arcY: 2.35, radius: 0.048 },
      { from: 'wan',  to: 'auth',  arcY: 1.85, radius: 0.048 },
      { from: 'tap',  to: 'core',  arcY: 1.95, radius: 0.058 },
      { from: 'core', to: 'hpc',   arcY: 1.50, radius: 0.046 },
      { from: 'core', to: 'auth',  arcY: 1.50, radius: 0.046 },
      { from: 'hpc',  to: 'vault', arcY: 1.15, radius: 0.046 },
      { from: 'core', to: 'soc',   arcY: 1.65, radius: 0.050 }
    ];

    var conduits = ROUTES.map(function (rt, idx) {
      var pA = new THREE.Vector3(NODES[rt.from].pos[0], 0.9, NODES[rt.from].pos[2]);
      var pB = new THREE.Vector3(NODES[rt.to].pos[0], 0.9, NODES[rt.to].pos[2]);
      var mid = new THREE.Vector3().addVectors(pA, pB).multiplyScalar(0.5);
      mid.y = rt.arcY;
      var curve = new THREE.CatmullRomCurve3([pA, mid, pB]);

      scene.add(new THREE.Mesh(
        new THREE.TubeGeometry(curve, 44, rt.radius * 1.85, 8, false),
        new THREE.MeshBasicMaterial({ color: 0xcbd5e1, transparent: true, opacity: 0.34 })
      ));

      var railMat = new THREE.ShaderMaterial({
        transparent: true,
        uniforms: {
          uTime: sharedUniforms.uTime,
          uBoost: sharedUniforms.uBoost,
          uThreatMix: sharedUniforms.uThreatMix,
          uIsThreat: { value: idx === 1 ? 1.0 : 0.0 },
          uBaseColor: { value: new THREE.Color(0x94a3b8) },
          uHealthyColor: { value: new THREE.Color(pageMode === 'compliance' ? 0x059669 : 0x1d4ed8) },
          uCyanColor: { value: new THREE.Color(0x38bdf8) },
          uThreatColor: { value: new THREE.Color(0xdc2626) }
        },
        vertexShader: 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }',
        fragmentShader: [
          'uniform float uTime; uniform float uBoost; uniform float uThreatMix; uniform float uIsThreat;',
          'uniform vec3 uBaseColor; uniform vec3 uHealthyColor; uniform vec3 uCyanColor; uniform vec3 uThreatColor;',
          'varying vec2 vUv;',
          'void main(){',
          '  float flow = fract(vUv.x * 4.0 - uTime * 0.6 * uBoost);',
          '  float pulse = smoothstep(0.68, 0.94, flow) * (1.0 - smoothstep(0.94, 1.0, flow));',
          '  vec3 baseCol = mix(uHealthyColor, uCyanColor, 0.45);',
          '  vec3 activeCol = mix(baseCol, uThreatColor, uIsThreat * uThreatMix);',
          '  vec3 col = mix(mix(uBaseColor, activeCol, 0.36), activeCol, pulse);',
          '  gl_FragColor = vec4(col, 0.40 + 0.58 * pulse);',
          '}'
        ].join('\n')
      });
      scene.add(new THREE.Mesh(new THREE.TubeGeometry(curve, 44, rt.radius, 8, false), railMat));
      return { curve: curve, nodes: [rt.from, rt.to] };
    });

    // Traveling Photon Capsules
    var PKTS = 10;
    var pktMesh = new THREE.InstancedMesh(new THREE.BoxGeometry(0.11, 0.11, 0.30), new THREE.MeshBasicMaterial({ color: 0xffffff }), conduits.length * PKTS);
    pktMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    var pktList = [];
    for (var r = 0; r < conduits.length; r++) {
      for (var p = 0; p < PKTS; p++) {
        pktList.push({ routeIdx: r, offset: p / PKTS, speed: 0.16 + (p % 3) * 0.03 });
      }
    }
    scene.add(pktMesh);

    var cBlue = new THREE.Color(0x1d4ed8);
    var cCyan = new THREE.Color(0x38bdf8);
    var cSafe = new THREE.Color(0x059669);
    var cAlert = new THREE.Color(0xdc2626);
    var tempPkt = new THREE.Object3D();
    var pPos = new THREE.Vector3();
    var pNext = new THREE.Vector3();

    // 4 ML Pipeline Glass Slates + 5 3D SHAP Columns (especially prominent on Models page!)
    var mlGroup = new THREE.Group();
    mlGroup.position.set(1.6, 0.0, -11.5);
    scene.add(mlGroup);

    var mlSlates = [];
    for (var m = 0; m < 4; m++) {
      var sGeo = new THREE.BoxGeometry(4.4, 2.7, 0.07);
      var sMat = new THREE.MeshStandardMaterial({ color: 0xffffff, transparent: true, opacity: 0.80, roughness: 0.22 });
      var slate = new THREE.Mesh(sGeo, sMat);
      slate.position.set((m - 1.5) * 0.65, 2.1 + (1.5 - m) * 0.18, 2.5 - m * 1.75);
      var edgesMat = new THREE.LineBasicMaterial({ color: 0x1d4ed8 });
      slate.add(new THREE.LineSegments(new THREE.EdgesGeometry(sGeo), edgesMat));
      mlGroup.add(slate);
      mlSlates.push({ sMat: sMat, edgesMat: edgesMat });
    }

    var shapBars = [];
    for (var sb = 0; sb < 5; sb++) {
      var bar = new THREE.Mesh(
        new THREE.BoxGeometry(0.46, 1.0, 0.46),
        new THREE.MeshStandardMaterial({ color: sb < 3 ? 0xdc2626 : 0x1d4ed8, transparent: true, opacity: 0.85, roughness: 0.3 })
      );
      bar.position.set((sb - 2) * 0.92, 1.2, -5.2);
      bar.scale.y = 2.4 - sb * 0.3;
      mlGroup.add(bar);
      shapBars.push(bar);
    }

    // Page-Specific Camera Framing inside the SAME 3D Cyber World
    var PRESETS = {
      capabilities: {
        startPos: new THREE.Vector3(-8.4, 5.2, 17.5),
        endPos:   new THREE.Vector3(5.6, 4.8, 10.5),
        startLook: new THREE.Vector3(-0.6, 1.6, 3.0),
        endLook:   new THREE.Vector3(1.6, 2.0, 0.0)
      },
      architecture: {
        startPos: new THREE.Vector3(0.5, 9.8, 17.5),
        endPos:   new THREE.Vector3(6.4, 5.2, 6.2),
        startLook: new THREE.Vector3(0.5, 1.3, 0.5),
        endLook:   new THREE.Vector3(1.6, 1.6, -3.0)
      },
      compliance: {
        startPos: new THREE.Vector3(-4.2, 5.0, 11.2),
        endPos:   new THREE.Vector3(4.2, 5.4, 11.2),
        startLook: new THREE.Vector3(1.6, 2.1, 0.0),
        endLook:   new THREE.Vector3(0.0, 1.6, 2.0)
      },
      models: {
        startPos: new THREE.Vector3(5.8, 3.8, -3.8),
        endPos:   new THREE.Vector3(-3.2, 4.2, -5.2),
        startLook: new THREE.Vector3(1.6, 2.0, -11.5),
        endLook:   new THREE.Vector3(1.6, 2.0, -13.0)
      },
      default: {
        startPos: new THREE.Vector3(-7.6, 6.2, 22.0),
        endPos:   new THREE.Vector3(2.4, 4.8, 11.5),
        startLook: new THREE.Vector3(1.2, 1.5, 1.0),
        endLook:   new THREE.Vector3(1.6, 1.8, 0.0)
      }
    };

    var preset = PRESETS[pageMode] || PRESETS.default;
    camera.position.copy(preset.startPos);
    var curLook = preset.startLook.clone();
    camera.lookAt(curLook);

    window.addEventListener('resize', function () {
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    });

    var prev = performance.now();
    function animate(now) {
      window.requestAnimationFrame(animate);
      if (!isTabVisible) { prev = now; return; }

      var dt = Math.min((now - prev) / 1000, 0.05);
      prev = now;

      if (!prefersReducedMotion) {
        sharedUniforms.uTime.value += dt;
        state.pulseBoost = Math.max(0, state.pulseBoost - dt * 1.3);
      }
      sharedUniforms.uBoost.value = 1.0 + state.pulseBoost * 1.4;
      sharedUniforms.uThreatMix.value += ((state.threatMode ? 1.0 : 0.0) - sharedUniforms.uThreatMix.value) * 0.08;

      var t = state.scrollT;
      var tgtPos = new THREE.Vector3().lerpVectors(preset.startPos, preset.endPos, t);
      var tgtLook = new THREE.Vector3().lerpVectors(preset.startLook, preset.endLook, t);

      if (!prefersReducedMotion) {
        tgtPos.x += state.mouseX * 0.45 + Math.sin(now * 0.00035) * 0.2;
        tgtPos.y += -state.mouseY * 0.25 + Math.cos(now * 0.0004) * 0.12;
      }

      camera.position.lerp(tgtPos, prefersReducedMotion ? 0.25 : 0.06);
      curLook.lerp(tgtLook, prefersReducedMotion ? 0.25 : 0.06);
      camera.lookAt(curLook);

      var core = nodeObjects.core;
      if (core && !prefersReducedMotion) {
        core.crystal.rotation.y += dt * 0.5;
        core.gimbals[0].rotation.z += dt * 0.24;
        core.gimbals[1].rotation.x += dt * 0.20;
        core.gimbals[2].rotation.y -= dt * 0.28;
      }

      for (var i = 0; i < pktList.length; i++) {
        var pd = pktList[i];
        var rt = conduits[pd.routeIdx];
        var isTh = state.threatMode && pd.routeIdx === 1;
        var u = ((prefersReducedMotion ? 0 : sharedUniforms.uTime.value * pd.speed * (isTh ? 1.8 : 1.0) * sharedUniforms.uBoost.value) + pd.offset) % 1;
        var u2 = Math.min(0.999, u + 0.02);
        rt.curve.getPointAt(u, pPos);
        rt.curve.getPointAt(u2, pNext);
        tempPkt.position.copy(pPos);
        tempPkt.lookAt(pNext);
        tempPkt.scale.set(1, 1, isTh ? 1.45 : 1.0);
        tempPkt.updateMatrix();
        pktMesh.setMatrixAt(i, tempPkt.matrix);
        pktMesh.setColorAt(i, isTh ? cAlert : (pageMode === 'compliance' ? cSafe : (pd.routeIdx % 2 === 0 ? cCyan : cBlue)));
      }
      pktMesh.instanceMatrix.needsUpdate = true;
      if (pktMesh.instanceColor) pktMesh.instanceColor.needsUpdate = true;

      Object.keys(nodeObjects).forEach(function (k) {
        var obj = nodeObjects[k];
        var active = k === state.focusNodeKey;
        var s = active ? 1.1 : 1.0;
        obj.group.scale.lerp(new THREE.Vector3(s, s, s), 0.12);
      });

      mlSlates.forEach(function (item, idx) {
        var sel = idx === state.activeMlIdx;
        item.edgesMat.color.setHex(sel ? 0x38bdf8 : 0x1d4ed8);
        item.sMat.opacity = sel ? 0.94 : 0.68;
      });

      shapBars.forEach(function (b, idx) {
        if (!prefersReducedMotion) {
          var targetH = 1.1 + Math.abs(Math.sin(state.activeMlIdx * 1.1 + idx * 0.7)) * 2.2;
          b.scale.y += (targetH - b.scale.y) * 0.08;
          b.position.y = b.scale.y * 0.5;
        }
      });

      renderer.render(scene, camera);
    }

    var rafId = window.requestAnimationFrame(animate);
    window.addEventListener('pagehide', function () {
      window.cancelAnimationFrame(rafId);
      renderer.dispose();
    }, { once: true });
  }

  function init2DIsoFallback() {
    var canvas = document.createElement('canvas');
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    stageEl.appendChild(canvas);

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener('resize', resize);

    var phase = 0;
    function draw() {
      window.requestAnimationFrame(draw);
      if (!isTabVisible) return;
      if (!prefersReducedMotion) phase += 0.01;
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      var cx = canvas.width * 0.72;
      var cy = canvas.height * 0.50;
      ctx.strokeStyle = 'rgba(203, 213, 225, 0.42)';
      for (var r = 60; r <= 220; r += 52) {
        ctx.beginPath();
        ctx.ellipse(cx + state.mouseX * 10, cy + state.mouseY * 6, r, r * 0.55, 0, 0, Math.PI * 2);
        ctx.stroke();
      }
      for (var i = 0; i < 6; i++) {
        var a = (i / 6) * Math.PI * 2 + phase * 0.25;
        var px = cx + Math.cos(a) * 165;
        var py = cy + Math.sin(a) * 95;
        ctx.fillStyle = '#0f2540';
        ctx.fillRect(px - 8, py - 24, 16, 28);
        ctx.strokeStyle = '#38bdf8';
        ctx.strokeRect(px - 8, py - 24, 16, 28);
      }
    }
    window.requestAnimationFrame(draw);
  }

  boot();
})();
