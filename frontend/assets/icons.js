/**
 * Local Offline SVG Icon Renderer for AEGIS-NIDS.
 * Replaces external Google Fonts Material Symbols requests with crisp inline SVG icons
 * so the SOC dashboard operates 100% offline in air-gapped networks.
 */
(function () {
  var P = {
    account_tree: '<rect x="3" y="4" width="6" height="5" rx="1"/><rect x="15" y="4" width="6" height="5" rx="1"/><rect x="15" y="15" width="6" height="5" rx="1"/><path d="M9 6.5h6M12 6.5V17.5h3"/>',
    arrow_forward: '<path d="M5 12h14M13 5l7 7-7 7"/>',
    bar_chart: '<path d="M5 20V10M12 20V4M19 20v-7"/>',
    block: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    blur_on: '<circle cx="8" cy="8" r="1.5"/><circle cx="16" cy="8" r="1.5"/><circle cx="8" cy="16" r="1.5"/><circle cx="16" cy="16" r="1.5"/><circle cx="12" cy="12" r="2"/>',
    bolt: '<path d="M13 2L4 14h7l-1 8 10-12h-7z"/>',
    bug_report: '<path d="M8 9h8v6a4 4 0 0 1-8 0V9z"/><path d="M9 9V7a3 3 0 0 1 6 0v2M4 11h4M16 11h4M5 16l3-1M19 16l-3-1M5 7l3 2M19 7l-3 2"/>',
    call_merge: '<path d="M12 4v8l5 5M12 12l-5 5M8 8l4-4 4 4"/>',
    check_circle: '<circle cx="12" cy="12" r="9"/><path d="M8.5 12.5l2.5 2.5 4.8-5.2"/>',
    cleaning_services: '<path d="M12 3v6M8 9h8l2 11H6l2-11zM7 15h10"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',
    code: '<path d="M8 7l-5 5 5 5M16 7l5 5-5 5M13 5l-2 14"/>',
    content_copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    crisis_alert: '<circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16.5v.5"/>',
    dangerous: '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><path d="M9 9l6 6M15 9l-6 6"/>',
    data_object: '<path d="M8 5c-2 0-2 2-2 4s-2 3-2 3 2 1 2 3 0 4 2 4M16 5c2 0 2 2 2 4s2 3 2 3-2 1-2 3 0 4-2 4"/>',
    description: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    desktop_windows: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    download: '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    equalizer: '<path d="M6 20v-8M12 20V4M18 20v-12"/>',
    expand_less: '<path d="M6 15l6-6 6 6"/>',
    flood: '<path d="M3 16c2-1.5 4-1.5 6 0s4 1.5 6 0 4-1.5 6 0M3 20c2-1.5 4-1.5 6 0s4 1.5 6 0 4-1.5 6 0M6 11l6-6 6 6"/>',
    folder_open: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    forest: '<path d="M12 3l-5 8h3l-4 7h12l-4-7h3zM12 18v3"/>',
    gpp_good: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
    help_outline: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 0 1 5 0c0 1.8-2.5 2-2.5 4M12 17.5v.5"/>',
    history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
    history_edu: '<path d="M6 4h11a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><path d="M8 9h7M8 13h5M8 17h4"/>',
    how_to_vote: '<path d="M5 13h14l1 7H4zM9 13l4-8 4 2-3 6"/>',
    hub: '<circle cx="12" cy="12" r="3"/><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M9.7 10L6.6 7.4M14.3 10l3.1-2.6M9.7 14l-3.1 2.6M14.3 14l3.1 2.6"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.5"/>',
    insights: '<path d="M3 17l6-6 4 4 7-8M16 7h4v4"/>',
    key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h9M17 12v3M20 12v2"/>',
    lan: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    model_training: '<path d="M12 3a9 9 0 1 0 9 9"/><path d="M12 7v5l3 3M17 3l4 4-4 4"/>',
    monitoring: '<path d="M3 17l5-5 4 3 6-7 3 3M3 20h18"/>',
    notifications: '<path d="M18 16v-5a6 6 0 1 0-12 0v5l-2 2h16zM10 20a2 2 0 0 0 4 0"/>',
    open_in_new: '<path d="M14 4h6v6M10 14L20 4M18 13v6a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h6"/>',
    pie_chart: '<circle cx="12" cy="12" r="9"/><path d="M12 3v9h9"/>',
    play_arrow: '<polygon points="7 5 19 12 7 19 7 5"/>',
    policy: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/><circle cx="12" cy="11" r="2.5"/>',
    progress_activity: '<path d="M12 3a9 9 0 1 1-6.36 2.64"/>',
    psychology: '<path d="M9 19v-2a6 6 0 1 1 8-5.6V15l-2 1v3H9z"/><circle cx="12" cy="10" r="1.8"/>',
    public: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18"/>',
    radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>',
    refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6L20 8M20 3v5h-5"/>',
    rocket_launch: '<path d="M14 4c3 0 6 1 6 6-3 0-6 3-8 5l-3-3c2-2 5-5 5-8zM9 12l-4 1-1 4 4-1 1-4zM6 18l-2 2"/>',
    rule: '<path d="M4 7h9M4 12h9M4 17h9M16 7l2 2 3-3M16 15l4 4M20 15l-4 4"/>',
    rule_folder: '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M9 13l2 2 4-4"/>',
    schedule: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    schema: '<rect x="3" y="4" width="6" height="4" rx="1"/><rect x="15" y="10" width="6" height="4" rx="1"/><rect x="3" y="16" width="6" height="4" rx="1"/><path d="M6 8v8M9 12h6"/>',
    science: '<path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3"/>',
    security: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/>',
    security_update_warning: '<rect x="6" y="3" width="12" height="18" rx="2"/><path d="M12 8v5M12 16v.5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1L7 17M17 7l2.1-2.1"/>',
    settings_ethernet: '<path d="M7 7l-4 5 4 5M17 7l4 5-4 5M9 12h6"/>',
    shield: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/>',
    shield_with_heart: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/><path d="M12 14.5l-2.2-2.2a1.6 1.6 0 0 1 2.2-2.2 1.6 1.6 0 0 1 2.2 2.2z"/>',
    show_chart: '<path d="M3 17l6-6 4 4 8-9"/>',
    speed: '<path d="M4 16a8 8 0 1 1 16 0M12 14l4-4"/>',
    star: '<polygon points="12 3 14.9 8.9 21.4 9.8 16.7 14.4 17.8 20.8 12 17.8 6.2 20.8 7.3 14.4 2.6 9.8 9.1 8.9 12 3"/>',
    sync: '<path d="M4 12a8 8 0 0 1 13.7-5.6L20 8M20 4v4h-4M20 12a8 8 0 0 1-13.7 5.6L4 16M4 20v-4h4"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
    travel_explore: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4M4 11h14M11 4a10 10 0 0 1 0 14"/>',
    trending_up: '<path d="M3 17l6-6 4 4 7-7M15 8h5v5"/>',
    tune: '<path d="M4 7h16M4 12h16M4 17h16"/><circle cx="9" cy="7" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="11" cy="17" r="2"/>',
    upload_file: '<path d="M6 3h8l4 4v14H6z"/><path d="M12 16v-6M9 13l3-3 3 3"/>',
    verified: '<circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-4.8"/>',
    verified_user: '<path d="M12 3l7 3v5c0 5-3 8.5-7 10-4-1.5-7-5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
    view_list: '<path d="M4 6h3M10 6h10M4 12h3M10 12h10M4 18h3M10 18h10"/>',
    view_quilt: '<rect x="3" y="4" width="7" height="16" rx="1"/><rect x="13" y="4" width="8" height="7" rx="1"/><rect x="13" y="13" width="8" height="7" rx="1"/>',
    warning: '<path d="M12 3L2.5 20h19zM12 9v5M12 17v.5"/>',
    wifi: '<path d="M3 9a13 13 0 0 1 18 0M6.5 12.5a8 8 0 0 1 11 0M10 16a3 3 0 0 1 4 0M12 19.5v.5"/>',
    window: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M12 9v11"/>',
    workspaces: '<circle cx="12" cy="6.5" r="3"/><circle cx="6.5" cy="16.5" r="3"/><circle cx="17.5" cy="16.5" r="3"/>',
    _default: '<circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/>'
  };

  function renderIconEl(el) {
    if (!el || !el.classList || !el.classList.contains('material-symbols-outlined')) return;
    if (el.dataset.aegisIconRendered === '1' && el.querySelector('svg')) return;
    var name = (el.dataset.aegisIconName || el.textContent || '').trim().toLowerCase();
    if (!name || el.querySelector('svg')) return;
    el.dataset.aegisIconName = name;
    el.dataset.aegisIconRendered = '1';
    var inner = P[name] || P._default;
    el.setAttribute('aria-hidden', 'true');
    el.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">' +
      inner +
      '</svg>';
  }

  function scanTree(root) {
    if (!root) return;
    if (root.nodeType === 1 && root.classList && root.classList.contains('material-symbols-outlined')) {
      renderIconEl(root);
    }
    if (root.querySelectorAll) {
      var list = root.querySelectorAll('.material-symbols-outlined');
      for (var i = 0; i < list.length; i++) renderIconEl(list[i]);
    }
  }

  function boot() {
    scanTree(document.body || document.documentElement);
    var obs = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i++) {
        var m = mutations[i];
        if (m.type === 'childList') {
          for (var j = 0; j < m.addedNodes.length; j++) scanTree(m.addedNodes[j]);
        } else if (m.type === 'characterData' && m.target && m.target.parentElement) {
          var parent = m.target.parentElement;
          if (parent.classList && parent.classList.contains('material-symbols-outlined')) {
            delete parent.dataset.aegisIconRendered;
            delete parent.dataset.aegisIconName;
            renderIconEl(parent);
          }
        }
      }
    });
    obs.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
