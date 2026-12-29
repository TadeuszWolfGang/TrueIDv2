function mappingFilters() {
        var params = new URLSearchParams();
        [['q','mappings-search'],['active','mappings-active'],['source','mappings-source']].forEach(function (pair) {
          var value = document.getElementById(pair[1]).value;
          if (value !== '') params.set(pair[0],value);
        });
        return params;
      }

      function searchFilters() {
        var params = new URLSearchParams();
        ['q','ip','user','source'].forEach(function (key) {
          var value = document.getElementById('search-' + key).value;
          if (key !== 'q') value = value.trim();
          if (value) params.set(key,value);
        });
        return params;
      }

      function renderMappingsStats(section) {
        var stats = section.stats;
        var el = document.getElementById('mappings-stats');
        if (!stats) {
          el.textContent = 'No stats available.';
          return;
        }
        var counts = stats.source_counts || {};
        var sources = Object.keys(counts).map(function (k) {
          return k + ': ' + counts[k];
        }).join(', ');
        el.innerHTML =
          '<span>Total: <strong>' + Number(section.total) + '</strong></span>' +
          '<span>Active: <strong>' + Number(stats.active) + '</strong></span>' +
          '<span>Inactive: <strong>' + (section.total - stats.active) + '</strong></span>' +
          '<span>Sources: <strong>' + escapeHtml(sources || 'n/a') + '</strong></span>';
      }

      function loadMappingsStats() {
        return loadMappings(mappingsCurrentPage);
      }

      function renderMappingsTable(items) {
        var body = document.getElementById('mappings-body');
        if (!items || items.length === 0) {
          body.innerHTML = '<tr><td colspan="10" class="muted">No mappings found.</td></tr>';
          applySortHeaders('mappings-table', 'mappings', null, loadMappings);
          return;
        }
        body.innerHTML = items.map(function (item) {
          var active = item.is_active !== false;
          var cls = active ? '' : 'offline';
          var dotCls = active ? 'online' : 'offline';
          var ip = item.ip || '-';
          var mac = item.mac || '-';
          var vendor = item.vendor ? '<span class="vendor">' + escapeHtml(item.vendor) + '</span>' : '';
          var users = mappingUsers(item);
          var user = users.length ? users.join(', ') : '-';
          var userPrimary = users[0] || '-';
          var groups = formatGroups(item.groups);
          var location = item.country_code
            ? ((countryCodeToFlag(item.country_code) ? countryCodeToFlag(item.country_code) + ' ' : '') +
              (item.city || item.country_code))
            : (item.city === 'Private' ? 'Private' : '-');
          var tags = renderTagsBadges(item.tags);
          var multiBadge = item.multi_user ? '<span class="multi-badge">🖥 multi</span>' : '';
          var source = item.source || '-';
          var confidence = item.confidence_score != null ? item.confidence_score : '-';
          return '<tr class="' + cls + '">' +
            '<td><span class="dot ' + dotCls + '"></span></td>' +
            '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(ip) + '">' + escapeHtml(ip) + '</a></td>' +
            '<td>' + escapeHtml(mac) + vendor + '</td>' +
            '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(userPrimary) + '">' + escapeHtml(user) + '</a>' + multiBadge + '</td>' +
            '<td>' + groups + '</td>' +
            '<td>' + escapeHtml(location) + '</td>' +
            '<td>' + tags + '</td>' +
            '<td>' + escapeHtml(timeAgo(item.last_seen)) + '</td>' +
            '<td>' + escapeHtml(source) + '</td>' +
            '<td>' + escapeHtml(confidence) + '</td>' +
            '</tr>';
        }).join('');
        applyGeneratedTagColors(body);
        applySortHeaders('mappings-table', 'mappings', null, loadMappings);
      }

      function renderMappingsPaging(page, perPage, total) {
        var totalPages = Math.ceil(total / perPage) || 1;
        var el = document.getElementById('mappings-paging');
        var html = 'Page ' + page + ' of ' + totalPages + ' (' + total + ' mappings) &nbsp;';
        if (page > 1) html += '<button class="btn btn-sm" data-mappings-action="page" data-page="' + (page - 1) + '">← Prev</button> ';
        if (page < totalPages) html += '<button class="btn btn-sm" data-mappings-action="page" data-page="' + (page + 1) + '">Next →</button>';
        el.innerHTML = html;
      }

      var mappingRequest = null;

      function loadMappings(page) {
        mappingsCurrentPage = page || 1;
        var status = document.getElementById('mappings-status');
        var params = mappingFilters();
        params.set('scope','mappings');
        params.set('page',String(mappingsCurrentPage));
        params.set('limit',String(mappingsPerPage));
        if (!window.sortState || !window.sortState.mappings || !window.sortState.mappings.column) {
          params.set('sort', 'last_seen');
          params.set('order', 'desc');
        }
        var sortParams = getSortParams('mappings');
        if (sortParams) {
          var sortQuery = new URLSearchParams(sortParams.slice(1));
          sortQuery.forEach(function (value, key) { params.set(key, value); });
        }

        var url = '/api/v2/search?' + params.toString();
        if (mappingRequest && mappingRequest.url === url) {
          mappingRequest.pending = true;
          return mappingRequest.done;
        }
        if (mappingRequest) mappingRequest.controller.abort();
        var request = { url: url, controller: new AbortController(), pending: false };
        mappingRequest = request;
        request.done = refreshMappings(request, status);
        return request.done;
      }

      async function refreshMappings(request, status) {
        try {
          do {
            request.pending = false;
            var res = await fetch(request.url, { credentials: 'include', signal: request.controller.signal });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            var data = await res.json();
            if (request !== mappingRequest) return;
            var section = data.mappings || { data: [], total: 0 };
            renderMappingsTable(section.data || []);
            renderMappingsPaging(data.page || mappingsCurrentPage, data.limit || mappingsPerPage, section.total || 0);
            renderMappingsStats(section);
            status.textContent = 'Last update: ' + new Date().toLocaleTimeString();
          } while (request.pending && request === mappingRequest);
        } catch (err) {
          if (request !== mappingRequest) return;
          document.getElementById('mappings-body').innerHTML =
            '<tr><td colspan="10" class="generated-error">Failed: ' + escapeHtml(err.message) + '</td></tr>';
          document.getElementById('mappings-stats').textContent = 'No stats available.';
          document.getElementById('mappings-paging').textContent = '';
          status.textContent = 'Last update failed';
          if (request.pending) {
            mappingRequest = null;
            return loadMappings(mappingsCurrentPage);
          }
        } finally {
          if (mappingRequest === request) mappingRequest = null;
        }
      }

      function exportUrl(kind, format) {
        var params = kind === 'mappings' ? mappingFilters() : searchFilters();
        params.set('format',format);
        return '/api/v2/export/' + kind + '?' + params.toString();
      }

      function exportMappings(format) {
        window.location = exportUrl('mappings',format);
      }

      function exportEvents(format) {
        window.location = exportUrl('events',format);
      }

      function renderSearchPaging(page, perPage, total) {
        var totalPages = Math.ceil(total / perPage) || 1;
        var el = document.getElementById('search-paging');
        var html = 'Page ' + page + ' of ' + totalPages + ' (' + total + ' results) &nbsp;';
        if (page > 1) html += '<button class="btn btn-sm" data-mappings-action="search-page" data-page="' + (page - 1) + '">← Prev</button> ';
        if (page < totalPages) html += '<button class="btn btn-sm" data-mappings-action="search-page" data-page="' + (page + 1) + '">Next →</button>';
        el.innerHTML = html;
      }

      async function doSearch(page) {
        searchCurrentPage = page || 1;
        var params = searchFilters();
        params.set('page',String(searchCurrentPage));
        params.set('limit',String(searchPerPage));
        var mac = document.getElementById('search-mac').value.trim();
        var scope = document.getElementById('search-scope').value;
        if (mac) params.set('mac', mac);
        if (scope) params.set('scope', scope);
        if (!window.sortState || !window.sortState.search || !window.sortState.search.column) {
          params.set('sort', 'timestamp');
          params.set('order', 'desc');
        }
        var sortParams = getSortParams('search');
        if (sortParams) {
          var sortQuery = new URLSearchParams(sortParams.slice(1));
          sortQuery.forEach(function (value, key) { params.set(key, value); });
        }

        var mappingsSection = document.getElementById('search-mappings-section');
        var eventsSection = document.getElementById('search-events-section');
        var mappingsBody = document.getElementById('search-mappings-body');
        var eventsBody = document.getElementById('search-events-body');

        try {
          var res = await fetch('/api/v2/search?' + params.toString(), { credentials: 'include' });
          if (!res.ok) throw new Error('HTTP ' + res.status);
          var data = await res.json();
          var mappings = data.mappings;
          var events = data.events;
          var mappingsTotal = mappings ? (mappings.total || 0) : 0;
          var eventsTotal = events ? (events.total || 0) : 0;
          var maxTotal = Math.max(mappingsTotal, eventsTotal);

          if (mappings) {
            mappingsSection.hidden = false;
            document.getElementById('search-mappings-count').textContent = '(' + mappingsTotal + ')';
            var list = mappings.data || [];
            mappingsBody.innerHTML = list.length ? list.map(function (item) {
              var ipVal = item.ip || '-';
              var users = mappingUsers(item);
              var userVal = users.length ? users.join(', ') : '-';
              var userPrimary = users[0] || '-';
              var groups = formatGroups(item.groups);
              var multiBadge = item.multi_user ? '<span class="multi-badge">🖥 multi</span>' : '';
              return '<tr>' +
                '<td><span class="dot ' + (item.is_active === false ? 'offline' : 'online') + '"></span></td>' +
                '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(ipVal) + '">' + escapeHtml(ipVal) + '</a></td>' +
                '<td>' + escapeHtml(item.mac || '-') + '</td>' +
                '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(userPrimary) + '">' + escapeHtml(userVal) + '</a>' + multiBadge + '</td>' +
                '<td>' + groups + '</td>' +
                '<td>' + escapeHtml(timeAgo(item.last_seen)) + '</td>' +
                '<td>' + escapeHtml(item.source || '-') + '</td>' +
                '<td>' + escapeHtml(item.confidence_score != null ? item.confidence_score : '-') + '</td>' +
                '</tr>';
            }).join('') : '<tr><td colspan="8" class="muted">No mappings found.</td></tr>';
            applySortHeaders('search-mappings-table', 'search', null, doSearch);
          } else {
            mappingsSection.hidden = true;
          }

          if (events) {
            eventsSection.hidden = false;
            document.getElementById('search-events-count').textContent = '(' + eventsTotal + ')';
            var elist = events.data || [];
            eventsBody.innerHTML = elist.length ? elist.map(function (e) {
              return '<tr>' +
                '<td>' + escapeHtml(e.id || '-') + '</td>' +
                '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(e.ip || '') + '">' + escapeHtml(e.ip || '-') + '</a></td>' +
                '<td><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(e.user || '') + '">' + escapeHtml(e.user || '-') + '</a></td>' +
                '<td>' + escapeHtml(e.source || '-') + '</td>' +
                '<td>' + escapeHtml(new Date(e.timestamp).toLocaleString()) + '</td>' +
                '</tr>';
            }).join('') : '<tr><td colspan="5" class="muted">No events found.</td></tr>';
            applySortHeaders('search-events-table', 'search', null, doSearch);
          } else {
            eventsSection.hidden = true;
          }

          renderSearchPaging(data.page || searchCurrentPage, data.limit || searchPerPage, maxTotal);
          document.getElementById('search-meta').textContent =
            'Found ' + mappingsTotal + ' mappings + ' + eventsTotal + ' events in ' + (data.query_time_ms || 0) + 'ms';
        } catch (err) {
          mappingsSection.hidden = false;
          eventsSection.hidden = true;
          mappingsBody.innerHTML = '<tr><td colspan="8" class="generated-error">Search failed: ' + escapeHtml(err.message) + '</td></tr>';
          document.getElementById('search-meta').textContent = '';
          document.getElementById('search-paging').innerHTML = '';
        }
      }

      async function openTimeline(type, value) {
        var panel = document.getElementById('timeline-panel');
        var title = document.getElementById('timeline-title');
        var content = document.getElementById('timeline-content');
        panel.hidden = false;
        panel.classList.remove('timeline-enter');
        void panel.offsetWidth;
        panel.classList.add('timeline-enter');
        title.textContent = 'Timeline :: ' + type + ' :: ' + value;
        content.innerHTML = '<span class="muted">Loading...</span>';
        try {
          var res = await fetch('/api/v2/timeline/' + encodeURIComponent(type) + '/' + encodeURIComponent(value), {
            credentials: 'include'
          });
          if (!res.ok) throw new Error('HTTP ' + res.status);
          var data = await res.json();
          if (type === 'ip') {
            var mapping = data.current_mapping;
            var html = '';
            html += '<div class="panel generated-panel-compact">';
            html += '<div class="generated-mb-8"><strong>Conflicts:</strong> <span class="' + badgeClass((data.conflicts_count || 0) > 0 ? 'warning' : 'info') + '">' + (data.conflicts_count || 0) + '</span></div>';
            if (mapping) {
              html += '<div><strong>User:</strong> <a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(mapping.user || '') + '">' + escapeHtml(mapping.user || '-') + '</a></div>';
              html += '<div><strong>MAC:</strong> ' + escapeHtml(mapping.mac || '-') + '</div>';
              html += '<div><strong>Source:</strong> ' + escapeHtml(mapping.source || '-') + '</div>';
              html += '<div><strong>Last Seen:</strong> ' + escapeHtml(new Date(mapping.last_seen).toLocaleString()) + '</div>';
              try {
                var tagsResp = await fetch('/api/v2/tags/ip/' + encodeURIComponent(value), { credentials: 'include' });
                if (tagsResp.ok) {
                  var tagsBody = await tagsResp.json();
                  var tags = tagsBody.data || [];
                  html += '<div><strong>Tags:</strong> ' + (tags.length ? renderTagsBadges(tags) : '<span class="muted">-</span>') + '</div>';
                }
              } catch (eTags) {}
            } else {
              html += '<div class="muted">No current mapping.</div>';
            }
            html += '</div>';

            html += '<h3 class="section-title">User changes</h3>';
            if (data.user_changes && data.user_changes.length) {
              html += '<ul class="generated-detail-list">' +
                data.user_changes.map(function (c) {
                  return '<li><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(c.from_user) + '">' + escapeHtml(c.from_user) +
                    '</a> → <a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(c.to_user) + '">' + escapeHtml(c.to_user) +
                    '</a> <span class="muted">(' + escapeHtml(new Date(c.changed_at).toLocaleString()) + ', ' + escapeHtml(c.source || '-') + ')</span></li>';
                }).join('') + '</ul>';
            } else {
              html += '<div class="muted">No user transitions.</div>';
            }

            html += '<h3 class="section-title">Recent events</h3>';
            if (data.events && data.events.data && data.events.data.length) {
              html += '<ul class="generated-detail-list">' +
                data.events.data.map(function (e) {
                  return '<li><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="user" data-timeline-value="' + escapeHtml(e.user) + '">' + escapeHtml(e.user) +
                    '</a> <span class="muted">(' + escapeHtml(e.source || '-') + ', ' + escapeHtml(new Date(e.timestamp).toLocaleString()) + ')</span></li>';
                }).join('') + '</ul>';
            } else {
              html += '<div class="muted">No events.</div>';
            }
            content.innerHTML = html;
          } else if (type === 'user') {
            var html2 = '<h3 class="section-title">Active mappings</h3>';
            if (data.active_mappings && data.active_mappings.length) {
              html2 += '<ul class="generated-detail-list">' +
                data.active_mappings.map(function (m) {
                  return '<li><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(m.ip) + '">' + escapeHtml(m.ip) + '</a> ' +
                    '<span class="muted">(' + escapeHtml(m.source || '-') + ', ' + escapeHtml(timeAgo(m.last_seen)) + ')</span></li>';
                }).join('') + '</ul>';
            } else {
              html2 += '<div class="muted">No active mappings.</div>';
            }
            html2 += '<h3 class="section-title">IP addresses used</h3>';
            if (data.ip_addresses_used && data.ip_addresses_used.length) {
              html2 += '<div class="generated-flex-wrap">' +
                data.ip_addresses_used.map(function (ip) {
                  return '<a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(ip) + '">' + escapeHtml(ip) + '</a>';
                }).join(' ') + '</div>';
            } else {
              html2 += '<div class="muted">No IP history.</div>';
            }
            html2 += '<h3 class="section-title">Recent events</h3>';
            if (data.events && data.events.data && data.events.data.length) {
              html2 += '<ul class="generated-detail-list">' +
                data.events.data.map(function (e) {
                  return '<li><a href="#" class="ip-link" data-mappings-action="timeline" data-timeline-type="ip" data-timeline-value="' + escapeHtml(e.ip) + '">' + escapeHtml(e.ip) +
                    '</a> <span class="muted">(' + escapeHtml(e.source || '-') + ', ' + escapeHtml(new Date(e.timestamp).toLocaleString()) + ')</span></li>';
                }).join('') + '</ul>';
            } else {
              html2 += '<div class="muted">No events.</div>';
            }
            content.innerHTML = html2;
          } else {
            content.innerHTML = '<pre class="generated-pre-wrap">' + escapeHtml(JSON.stringify(data, null, 2)) + '</pre>';
          }
          applyGeneratedTagColors(content);
        } catch (err) {
          content.innerHTML = '<span class="generated-error">Failed to load timeline: ' + escapeHtml(err.message) + '</span>';
        }
      }

      function closeTimeline() {
        document.getElementById('timeline-panel').hidden = true;
      }

      document.addEventListener('click', function (event) {
        var target = event.target.closest('[data-mappings-action]');
        if (!target) return;
        var action = target.getAttribute('data-mappings-action');
        if (action === 'timeline') {
          event.preventDefault();
          var timelineType = target.getAttribute('data-timeline-type') || '';
          var timelineValue = target.getAttribute('data-timeline-value') || '';
          if ((timelineType === 'ip' || timelineType === 'user') && timelineValue && timelineValue.length <= 1024) {
            openTimeline(timelineType, timelineValue);
          }
        } else if (action === 'page') {
          var mappingsPage = Number(target.getAttribute('data-page'));
          if (Number.isSafeInteger(mappingsPage) && mappingsPage > 0) loadMappings(mappingsPage);
        } else if (action === 'search-page') {
          var searchPage = Number(target.getAttribute('data-page'));
          if (Number.isSafeInteger(searchPage) && searchPage > 0) doSearch(searchPage);
        }
      });

(function () {
  window.TrueID = window.TrueID || {};
  if (typeof window.closeTimeline === 'function') window.TrueID.closeTimeline = window.closeTimeline;
  if (typeof window.doSearch === 'function') window.TrueID.doSearch = window.doSearch;
  if (typeof window.exportEvents === 'function') window.TrueID.exportEvents = window.exportEvents;
  if (typeof window.exportMappings === 'function') window.TrueID.exportMappings = window.exportMappings;
  if (typeof window.loadMappings === 'function') window.TrueID.loadMappings = window.loadMappings;
  if (typeof window.loadMappingsStats === 'function') window.TrueID.loadMappingsStats = window.loadMappingsStats;
  if (typeof window.openTimeline === 'function') window.TrueID.openTimeline = window.openTimeline;
  if (typeof window.renderMappingsPaging === 'function') window.TrueID.renderMappingsPaging = window.renderMappingsPaging;
  if (typeof window.renderMappingsTable === 'function') window.TrueID.renderMappingsTable = window.renderMappingsTable;
  if (typeof window.renderSearchPaging === 'function') window.TrueID.renderSearchPaging = window.renderSearchPaging;
})();
