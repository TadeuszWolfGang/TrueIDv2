var currentUser = null;
      var activeTab = 'mappings';
      var notificationEditingId = null;
      var evtSource = null;
      var sseConnected = false;
      var matrixRainTimer = null;
      var matrixRainPref = localStorage.getItem('trueid_matrix_rain');
      var matrixRainEnabled = matrixRainPref === null || matrixRainPref === 'on' || matrixRainPref === 'true';
      var tabLoaded = {
        mappings: false, search: false, conflicts: false, alerts: false, analytics: false, map: false, status: false,
        subnets: false, switches: false, fingerprints: false, dns: false,
        firewall: false, siem: false, ldap: false, notifications: false, sycope: false, audit: false
      };
      var tabRefreshTimers = { mappings: null, conflicts: null, alerts: null, analytics: null, map: null, status: null, audit: null };

      var mappingsCurrentPage = 1;
      var mappingsPerPage = 50;
      var searchCurrentPage = 1;
      var searchPerPage = 50;
      var conflictsCurrentPage = 1;
      var alertHistoryCurrentPage = 1;
      var editingRuleId = null;
      var auditCurrentPage = 1;
      var firewallEditingId = null;
      var firewallTargets = [];
      var firewallHistoryOpen = {};
      var siemEditingId = null;
      var siemTargets = [];
      var subnets = [];
      var subnetCurrentPage = 1;
      var subnetPageSize = 50;
      var subnetMappingOpen = {};
      var subnetCounts = {};
      var switches = [];
      var switchesCurrentPage = 1;
      var switchesPageSize = 50;
      var switchPortOpen = {};
      var switchEditingId = null;
      var fingerprints = [];
      var fpCurrentPage = 1;
      var fpPageSize = 50;
      var fpObsCurrentPage = 1;
      var dnsCurrentPage = 1;
      window.TrueID = window.TrueID || {};
      window.TrueID.currentUser = currentUser;
      window.TrueID.activeTab = activeTab;
      window.TrueID.csrfToken = null;
      window.TrueID.sseConnected = sseConnected;
      window.TrueID.evtSource = evtSource;
      window.TrueID.pollingTimers = tabRefreshTimers;

      function themeColor(name) {
        return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      }

      function updateMatrixToggleUi() {
        var btn = document.getElementById('matrix-toggle');
        if (!btn) return;
        btn.textContent = matrixRainEnabled ? '◈' : '◇';
        btn.classList.toggle('generated-matrix-enabled', matrixRainEnabled);
        btn.classList.toggle('generated-matrix-disabled', !matrixRainEnabled);
      }

      function stopMatrixRain() {
        if (matrixRainTimer) {
          clearInterval(matrixRainTimer);
          matrixRainTimer = null;
        }
        var canvas = document.getElementById('matrix-bg');
        if (canvas) canvas.hidden = true;
      }

      function startMatrixRain() {
        var canvas = document.getElementById('matrix-bg');
        if (!canvas) return;
        canvas.hidden = false;
        var ctx = canvas.getContext('2d');
        if (!ctx) return;
        function resize() {
          canvas.width = window.innerWidth;
          canvas.height = window.innerHeight;
        }
        resize();
        window.addEventListener('resize', resize);
        var fontSize = 14;
        var columns = Math.max(1, Math.floor(canvas.width / fontSize));
        var drops = new Array(columns).fill(1);
        var chars = 'アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン0123456789ABCDEF';
        function draw() {
          ctx.fillStyle = themeColor('--matrix-rain-fade');
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.fillStyle = themeColor('--green-bright');
          ctx.font = fontSize + 'px monospace';
          for (var i = 0; i < drops.length; i++) {
            var char = chars[Math.floor(Math.random() * chars.length)];
            ctx.fillText(char, i * fontSize, drops[i] * fontSize);
            if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
              drops[i] = 0;
            }
            drops[i]++;
          }
        }
        matrixRainTimer = setInterval(draw, 50);
      }

      function toggleMatrixRain() {
        matrixRainEnabled = !matrixRainEnabled;
        localStorage.setItem('trueid_matrix_rain', matrixRainEnabled ? 'on' : 'off');
        if (matrixRainEnabled) {
          startMatrixRain();
        } else {
          stopMatrixRain();
        }
        updateMatrixToggleUi();
      }

      (function initMatrixRain() {
        var pref = localStorage.getItem('trueid_matrix_rain');
        matrixRainEnabled = pref === null || pref === 'on' || pref === 'true';
        updateMatrixToggleUi();
        if (matrixRainEnabled) {
          startMatrixRain();
        } else {
          stopMatrixRain();
        }
      })();


      function getRealtimePollInterval(tabName) {
        if ((tabName === 'mappings' || tabName === 'conflicts' || tabName === 'alerts') && sseConnected) {
          return 120000;
        }
        return 30000;
      }

      function refreshRealtimeTabPolling() {
        if (activeTab === 'mappings' || activeTab === 'conflicts' || activeTab === 'alerts') {
          switchTab(activeTab);
        }
      }

      function updateConnectionStatus(connected) {
        var el = document.getElementById('connection-status');
        if (!el) return;
        if (connected) {
          el.innerHTML = '<span class="dot online"></span> Live';
        } else {
          el.innerHTML = '<span class="dot offline"></span> Polling';
        }
      }

      function showLiveIndicator(type, message) {
        var host = document.getElementById('live-indicator');
        if (!host) return;
        var toast = document.createElement('div');
        var stateClass = 'generated-toast-ok';
        if (type === 'alert') stateClass = 'generated-toast-error';
        if (type === 'conflict') stateClass = 'generated-toast-warn';
        if (type === 'firewall') stateClass = 'generated-toast-info';
        toast.className = 'live-toast generated-live-toast ' + stateClass;
        toast.textContent = '⚡ ' + message;
        host.appendChild(toast);
        setTimeout(function () { toast.remove(); }, 5000);
      }

      var mappingNoticeTimer = null;
      var mappingNoticeCount = 0;
      function handleMappingUpdate(data) {
        mappingNoticeCount++;
        if (mappingNoticeTimer === null) {
          mappingNoticeTimer = setTimeout(function () {
            showLiveIndicator('mapping', mappingNoticeCount === 1
              ? (data.ip || '-') + ' -> ' + (data.user || '-')
              : mappingNoticeCount + ' mapping updates');
            mappingNoticeCount = 0;
            mappingNoticeTimer = null;
          }, 120);
        }
        if (activeTab === 'mappings') loadMappings(mappingsCurrentPage);
      }

      function handleConflictEvent(data) {
        showLiveIndicator('conflict', (data.severity || 'warning') + ': ' + (data.ip || 'unknown'));
        if (activeTab === 'conflicts') {
          loadConflictsStats();
          loadConflicts(conflictsCurrentPage);
        }
      }

      function handleAlertEvent(data) {
        showLiveIndicator('alert', (data.severity || 'warning') + ': ' + (data.rule_name || 'rule'));
        if (activeTab === 'alerts') {
          loadAlertStats();
          loadAlertHistory(alertHistoryCurrentPage);
        }
      }

      function handleFirewallEvent(data) {
        var label = data.target_name || 'firewall';
        var status = data.success ? 'ok' : 'error';
        showLiveIndicator('firewall', label + ' push ' + status);
      }

      function connectSSE() {
        if (evtSource) evtSource.close();
        evtSource = new EventSource('/api/v2/events/stream');

        evtSource.addEventListener('open', function () {
          sseConnected = true;
          updateConnectionStatus(true);
          refreshRealtimeTabPolling();
        });
        evtSource.addEventListener('mapping', function (e) {
          handleMappingUpdate(JSON.parse(e.data || '{}'));
        });
        evtSource.addEventListener('conflict', function (e) {
          handleConflictEvent(JSON.parse(e.data || '{}'));
        });
        evtSource.addEventListener('alert', function (e) {
          handleAlertEvent(JSON.parse(e.data || '{}'));
        });
        evtSource.addEventListener('firewall', function (e) {
          handleFirewallEvent(JSON.parse(e.data || '{}'));
        });
        evtSource.addEventListener('error', function () {
          if (evtSource) evtSource.close();
          evtSource = null;
          sseConnected = false;
          updateConnectionStatus(false);
          refreshRealtimeTabPolling();
          setTimeout(connectSSE, 5000);
        });
      }

      async function initAuth() {
        try {
          var resp = await fetch('/api/auth/me', { credentials: 'include' });
          if (resp.status === 401 || !resp.ok) {
            window.location = '/login.html';
            return;
          }
          var meData = await resp.json();
          currentUser = meData.user;
          currentUser.force_password_change = meData.force_password_change;
          currentUser.active_sessions_count = meData.active_sessions_count;

          document.getElementById('user-info').textContent =
            'Logged in as ' + currentUser.username + ' (' + currentUser.role + ')';
          document.getElementById('user-bar').hidden = false;
          updateConnectionStatus(false);
          applyRoleVisibility(currentUser.role);
          switchTab('mappings');
          connectSSE();
        } catch (e) {
          console.error('Dashboard initialization failed; returning to the login page.');
          window.location = '/login.html';
        }
      }

      function applyRoleVisibility(role) {
        var isAdmin = role === 'Admin';
        var isOperatorOrAdmin = role === 'Operator' || role === 'Admin';
        document.getElementById('tab-btn-status').hidden = !isAdmin;
        document.getElementById('tab-btn-firewall').hidden = !isOperatorOrAdmin;
        document.getElementById('tab-btn-siem').hidden = !isOperatorOrAdmin;
        document.getElementById('tab-btn-ldap').hidden = !isOperatorOrAdmin;
        document.getElementById('tab-btn-notifications').hidden = !isAdmin;
        document.getElementById('tab-btn-sycope').hidden = !isAdmin;
        document.getElementById('tab-btn-audit').hidden = !isAdmin;
        document.querySelectorAll('.role-operator').forEach(function (el) {
          el.hidden = !isOperatorOrAdmin;
        });
        document.querySelectorAll('.role-admin').forEach(function (el) {
          el.hidden = !isAdmin;
        });
        document.getElementById('alerts-rules-section').hidden = !isAdmin;
      }

      async function doLogout() {
        if (evtSource) {
          evtSource.close();
          evtSource = null;
        }
        sseConnected = false;
        updateConnectionStatus(false);
        try {
          await fetch('/api/auth/logout', {
            method: 'POST',
            headers: mutHeaders(),
            credentials: 'include'
          });
        } catch (e) {}
        window.location = '/login.html';
      }


      var refreshing = false;
      async function refreshToken() {
        if (refreshing || document.visibilityState === 'hidden') return;
        refreshing = true;
        try {
          var resp = await fetch('/api/auth/refresh', {
            method: 'POST',
            headers: { 'X-CSRF-Token': getCsrfToken() },
            credentials: 'include'
          });
          if (!resp.ok) window.location = '/login.html';
        } finally {
          refreshing = false;
        }
      }
      setInterval(refreshToken, 10 * 60 * 1000);

      function clearTabTimers() {
        ['mappings', 'conflicts', 'alerts', 'analytics', 'map', 'status', 'audit'].forEach(function (k) {
          if (tabRefreshTimers[k]) {
            clearInterval(tabRefreshTimers[k]);
            tabRefreshTimers[k] = null;
          }
        });
      }

      function toggleGroup(name) {
        var el = document.querySelector('[data-group="' + name + '"]');
        if (el) el.classList.toggle('expanded');
      }
      window.toggleGroup = toggleGroup;
      document.addEventListener('click', function (e) {
        var header = e.target.closest('.tab-group-header[data-toggle]');
        if (header) {
          e.preventDefault();
          e.stopPropagation();
          toggleGroup(header.getAttribute('data-toggle'));
        }
      });

      function expandGroupForTab(tabName) {
        var map = {
          mappings: 'core', search: 'core', conflicts: 'core', alerts: 'core',
          analytics: 'analytics', map: 'analytics',
          subnets: 'network', switches: 'network', fingerprints: 'network', dns: 'network',
          firewall: 'integrations', siem: 'integrations', ldap: 'integrations', notifications: 'integrations', sycope: 'integrations',
          audit: 'admin', status: 'admin'
        };
        var group = map[tabName];
        if (group) {
          document.querySelectorAll('#tabs .tab-group').forEach(function (node) {
            if (node.getAttribute('data-group') !== group) {
              node.classList.remove('expanded');
            }
          });
          var el = document.querySelector('[data-group="' + group + '"]');
          if (el) el.classList.add('expanded');
        }
      }
      window.expandGroupForTab = expandGroupForTab;

      function switchTab(name) {
        activeTab = name;
        ['mappings', 'search', 'conflicts', 'alerts', 'analytics', 'map', 'subnets', 'switches', 'fingerprints', 'dns', 'status', 'firewall', 'siem', 'ldap', 'notifications', 'sycope', 'audit'].forEach(function (n) {
          var panel = document.getElementById('tab-' + n);
          if (panel) panel.hidden = n !== name;
        });
        document.querySelectorAll('#tabs .tab').forEach(function (btn) {
          btn.classList.remove('active');
        });
        var activeBtn = document.getElementById('tab-btn-' + name);
        if (activeBtn) activeBtn.classList.add('active');
        expandGroupForTab(name);

        if (name === 'mappings') {
          if (!tabLoaded.mappings) {
            tabLoaded.mappings = true;
            loadMappings(1);
          }
          clearTabTimers();
          tabRefreshTimers.mappings = setInterval(function () {
            if (activeTab === 'mappings') loadMappings(mappingsCurrentPage);
          }, getRealtimePollInterval('mappings'));
        } else if (name === 'search') {
          if (!tabLoaded.search) tabLoaded.search = true;
          clearTabTimers();
        } else if (name === 'conflicts') {
          if (!tabLoaded.conflicts) {
            tabLoaded.conflicts = true;
            loadConflictsStats();
            loadConflicts(1);
          }
          clearTabTimers();
          tabRefreshTimers.conflicts = setInterval(function () {
            if (activeTab === 'conflicts') {
              loadConflictsStats();
              loadConflicts(conflictsCurrentPage);
            }
          }, getRealtimePollInterval('conflicts'));
        } else if (name === 'alerts') {
          if (!tabLoaded.alerts) {
            tabLoaded.alerts = true;
            loadAlertStats();
            loadAlertHistory(1);
            if (currentUser && currentUser.role === 'Admin') loadAlertRules();
          }
          clearTabTimers();
          tabRefreshTimers.alerts = setInterval(function () {
            if (activeTab === 'alerts') {
              loadAlertStats();
              loadAlertHistory(alertHistoryCurrentPage);
              if (currentUser && currentUser.role === 'Admin') loadAlertRules();
            }
          }, getRealtimePollInterval('alerts'));
        } else if (name === 'analytics') {
          if (!tabLoaded.analytics) {
            tabLoaded.analytics = true;
            loadAnalyticsTab();
          } else {
            loadAnalyticsTab();
          }
          clearTabTimers();
          tabRefreshTimers.analytics = setInterval(function () {
            if (activeTab === 'analytics') loadAnalyticsTab();
          }, 60000);
        } else if (name === 'map') {
          if (!tabLoaded.map) {
            tabLoaded.map = true;
            loadMapTab();
          } else {
            loadMapTab();
          }
          clearTabTimers();
          tabRefreshTimers.map = setInterval(function () {
            if (activeTab === 'map') loadMapTab();
          }, 60000);
        } else if (name === 'subnets') {
          if (!tabLoaded.subnets) tabLoaded.subnets = true;
          clearTabTimers();
          loadSubnetsTab();
        } else if (name === 'switches') {
          if (!tabLoaded.switches) tabLoaded.switches = true;
          clearTabTimers();
          loadSwitchesTab();
        } else if (name === 'fingerprints') {
          if (!tabLoaded.fingerprints) tabLoaded.fingerprints = true;
          clearTabTimers();
          loadFingerprintsTab();
        } else if (name === 'dns') {
          if (!tabLoaded.dns) tabLoaded.dns = true;
          clearTabTimers();
          loadDnsTab();
        } else if (name === 'status') {
          if (!tabLoaded.status) {
            tabLoaded.status = true;
            loadSystemStatus();
          } else {
            loadSystemStatus();
          }
          clearTabTimers();
          tabRefreshTimers.status = setInterval(function () {
            if (activeTab === 'status') loadSystemStatus();
          }, 15000);
        } else if (name === 'firewall') {
          if (!tabLoaded.firewall) tabLoaded.firewall = true;
          clearTabTimers();
          loadFirewallTab();
        } else if (name === 'siem') {
          if (!tabLoaded.siem) tabLoaded.siem = true;
          clearTabTimers();
          loadSiemTab();
        } else if (name === 'ldap') {
          if (!tabLoaded.ldap) tabLoaded.ldap = true;
          clearTabTimers();
          loadLdapTab();
        } else if (name === 'notifications') {
          if (!tabLoaded.notifications) tabLoaded.notifications = true;
          clearTabTimers();
          loadNotificationsTab();
        } else if (name === 'sycope') {
          clearTabTimers();
          loadSycopeConfig();
        } else if (name === 'audit') {
          clearTabTimers();
          loadAuditStats();
          loadAuditLogs(auditCurrentPage);
          tabRefreshTimers.audit = setInterval(function () {
            if (activeTab === 'audit') loadAuditLogs(auditCurrentPage);
          }, 30000);
        } else {
          clearTabTimers();
        }
      }


      window.TrueID.initAuth = initAuth;
      window.TrueID.switchTab = switchTab;
      window.TrueID.connectSSE = connectSSE;
      window.TrueID.doLogout = doLogout;
      window.TrueID.toggleMatrixRain = toggleMatrixRain;
      window.TrueID.toggleGroup = toggleGroup;
      window.TrueID.expandGroupForTab = expandGroupForTab;
      window.TrueID.getState = function () {
        return {
          currentUser: currentUser,
          activeTab: activeTab,
          sseConnected: sseConnected,
          evtSource: evtSource,
          pollingTimers: tabRefreshTimers,
        };
      };

      document.querySelectorAll('#tabs .tab-group').forEach(function (node) {
        node.classList.remove('expanded');
      });
      expandGroupForTab(activeTab || 'mappings');
      // Wait until all parser-blocking scripts have defined the dashboard tab handlers.
      document.addEventListener('DOMContentLoaded', initAuth, { once: true });
