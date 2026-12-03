<link rel="stylesheet" href="/assets/extensions/prmsecguard/admin.style.css?v=1.4.2">

<div class="prmsec-wrap">
  <div class="row">
    <div class="col-xs-12">
      <div class="box box-danger">
        <div class="box-header with-border">
          <h3 class="box-title">Uyarılar</h3>
          <div class="box-tools pull-right">
            <span class="prmsec-muted" id="prmsec-updated">—</span>
          </div>
        </div>
        <div class="box-body">
          <div class="prmsec-kpi-row">
            <div class="prmsec-kpi is-open"><p class="prmsec-kpi__label">Açık uyarı</p><p class="prmsec-kpi__value" id="prmsec-open">0</p></div>
            <div class="prmsec-kpi is-ok"><p class="prmsec-kpi__label">Durum</p><p class="prmsec-kpi__value" id="prmsec-enabled">—</p></div>
            <div class="prmsec-kpi is-scan"><p class="prmsec-kpi__label">Son tarama</p><p class="prmsec-kpi__value" id="prmsec-scan-meta">—</p></div>
            <div class="prmsec-kpi is-rules"><p class="prmsec-kpi__label">Kurallar</p><p class="prmsec-kpi__value" id="prmsec-rules-on">—</p></div>
          </div>

          <div class="prmsec-toolbar">
            <button type="button" class="btn btn-primary btn-sm" id="prmsec-scan">Son 60 dk tara</button>
            <button type="button" class="btn btn-default btn-sm" id="prmsec-refresh">Yenile</button>
            <button type="button" class="btn btn-warning btn-sm" id="prmsec-ack-all">Tümünü onayla</button>
            <a class="btn btn-default btn-sm" id="prmsec-csv" href="/extensions/prmsecguard/alerts.csv?open=1">CSV</a>
            <label><input type="checkbox" id="prmsec-open-only" checked> Sadece açık</label>
            <select id="prmsec-filter-sev" class="form-control input-sm" style="width:120px;display:inline-block">
              <option value="">Seviye</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
            </select>
            <select id="prmsec-filter-rule" class="form-control input-sm" style="width:160px;display:inline-block">
              <option value="">Kural</option>
              <option value="admin_audit">admin_audit</option>
            </select>
            <select id="prmsec-filter-kind" class="form-control input-sm" style="width:120px;display:inline-block">
              <option value="">Tür</option>
              <option value="hosting">Hosting</option>
              <option value="game">Game</option>
            </select>
            <input type="search" id="prmsec-filter-q" class="form-control input-sm" placeholder="Ara…" style="width:140px;display:inline-block">
          </div>

          <div class="prmsec-split">
            <div class="table-responsive">
              <table class="table table-striped table-hover prmsec-table" id="prmsec-table">
                <thead>
                  <tr>
                    <th style="width:150px">Zaman</th>
                    <th style="width:80px">Seviye</th>
                    <th style="width:130px">Kural</th>
                    <th style="width:70px">Tür</th>
                    <th>Özet</th>
                    <th style="width:150px">Aktör / IP</th>
                    <th style="width:140px"></th>
                  </tr>
                </thead>
                <tbody></tbody>
              </table>
              <p class="prmsec-muted" id="prmsec-empty" style="display:none">Uyarı yok.</p>
            </div>
            <div class="prmsec-context" id="prmsec-context">
              <h4>Aktivite özeti</h4>
              <p class="prmsec-muted" id="prmsec-context-empty">Bir uyarıdan “Detay” seç.</p>
              <ul id="prmsec-context-list"></ul>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <div class="row">
    <div class="col-xs-12">
      <div class="box box-info">
        <div class="box-header with-border">
          <h3 class="box-title">Admin audit</h3>
          <div class="box-tools pull-right">
            <button type="button" class="btn btn-default btn-xs" id="audit-refresh">Yenile</button>
          </div>
        </div>
        <div class="box-body">
          <p class="prmsec-muted" style="margin-top:0">Sunucu, node, egg, nest ve kullanıcı değişiklikleri.</p>
          <label style="margin-bottom:10px"><input type="checkbox" id="cfg-admin-audit"> Admin audit aktif</label>
          <div class="table-responsive">
            <table class="table table-striped table-condensed prmsec-table" id="audit-table">
              <thead>
                <tr>
                  <th style="width:150px">Zaman</th>
                  <th style="width:80px">İşlem</th>
                  <th style="width:110px">Tür</th>
                  <th>Kayıt</th>
                  <th style="width:160px">Aktör / IP</th>
                </tr>
              </thead>
              <tbody></tbody>
            </table>
          </div>
          <p class="prmsec-muted" id="audit-empty" style="display:none">Kayıt yok.</p>
        </div>
      </div>
    </div>
  </div>

  <div class="row">
    <div class="col-xs-12">
      <div class="box box-warning">
        <div class="box-header with-border">
          <h3 class="box-title">Host Firewall</h3>
          <div class="box-tools pull-right">
            <span class="prmsec-muted" id="fw-apply-meta">—</span>
          </div>
        </div>
        <div class="box-body">
          <p class="prmsec-muted" style="margin-top:0">
            Node servisleri için allow / deny / IP whitelist. Panel whitelist, prmadvanched ile anında uygulanır.
            Host paket filtreleri (<code>nftables</code> / <code>firewalld</code>) script olarak dışa aktarılır — Docker panel içinden host netfilter’a yazılmaz.
          </p>
          <div class="prmsec-toolbar">
            <label><input type="checkbox" id="fw-enabled"> Firewall aktif</label>
            <label><input type="checkbox" id="fw-sync-panel" checked> Panel app senkron</label>
            <select id="fw-backend" class="form-control input-sm" style="width:140px;display:inline-block">
              <option value="nftables">nftables</option>
              <option value="firewalld">firewalld</option>
            </select>
            <button type="button" class="btn btn-success btn-sm" id="fw-save">Kaydet</button>
            <button type="button" class="btn btn-primary btn-sm" id="fw-apply">Uygula / Export</button>
            <button type="button" class="btn btn-warning btn-sm" id="fw-cf-only" title="HTTP/HTTPS sadece Cloudflare IP">CF-only origin</button>
            <a class="btn btn-default btn-sm" id="fw-download" href="/extensions/prmsecguard/firewall/script?format=nftables">Script indir</a>
            <span class="prmsec-muted">IP’n: <code id="fw-client-ip">—</code></span>
          </div>
          <div class="prmsec-msg" id="fw-msg"></div>
          <div class="table-responsive">
            <table class="table table-striped table-hover prmsec-table" id="fw-table">
              <thead>
                <tr>
                  <th style="width:40px"></th>
                  <th>Servis</th>
                  <th style="width:110px">Port</th>
                  <th style="width:120px">Politika</th>
                  <th>Kaynaklar</th>
                  <th style="width:90px"></th>
                </tr>
              </thead>
              <tbody></tbody>
            </table>
          </div>
          <div class="prmsec-fw-preview">
            <div class="prmsec-rule__head"><h4>Son export / audit</h4></div>
            <pre class="prmsec-fw-pre" id="fw-script-preview">—</pre>
            <ul class="prmsec-fw-audit" id="fw-audit"></ul>
          </div>
        </div>
      </div>
    </div>
  </div>

  <div id="fw-modal" class="prmsec-modal" aria-hidden="true">
    <div class="prmsec-modal__backdrop" data-fw-close></div>
    <div class="prmsec-modal__card" role="dialog">
      <div class="prmsec-modal__head">
        <h3 id="fw-modal-title">Servis</h3>
        <button type="button" class="btn btn-xs btn-default" data-fw-close>×</button>
      </div>
      <div class="prmsec-modal__body">
        <input type="hidden" id="fw-edit-id">
        <label class="prmsec-rule__toggle"><input type="checkbox" id="fw-edit-en"> Servis aktif</label>
        <div class="prmsec-fields" style="margin-top:12px">
          <div class="prmsec-field"><label>Portlar</label><input class="form-control" type="text" id="fw-edit-ports" placeholder="8080"></div>
          <div class="prmsec-field"><label>Protokol</label>
            <select class="form-control" id="fw-edit-proto">
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
            </select>
          </div>
          <div class="prmsec-field" style="grid-column:1/-1"><label>Politika</label>
            <div class="prmsec-fw-policies">
              <label><input type="radio" name="fw-policy" value="allow"> Allow — herkese açık</label>
              <label><input type="radio" name="fw-policy" value="deny"> Deny — tümünü engelle</label>
              <label><input type="radio" name="fw-policy" value="whitelist"> Whitelist — sadece kaynak IP</label>
            </div>
          </div>
          <div class="prmsec-field" style="grid-column:1/-1"><label>Kaynak IP / CIDR (satır veya virgül)</label>
            <textarea class="form-control" id="fw-edit-sources" rows="4" placeholder="203.0.113.10&#10;10.0.0.0/8"></textarea>
          </div>
          <div class="prmsec-field" style="grid-column:1/-1"><label>Not</label><input class="form-control" type="text" id="fw-edit-note"></div>
        </div>
      </div>
      <div class="prmsec-modal__foot">
        <button type="button" class="btn btn-default" data-fw-close>İptal</button>
        <button type="button" class="btn btn-primary" id="fw-edit-add-me">IP’mi ekle</button>
        <button type="button" class="btn btn-success" id="fw-edit-save">Tamam</button>
      </div>
    </div>
  </div>

  <div class="row">
    <div class="col-xs-12">
      <div class="box box-primary">
        <div class="box-header with-border"><h3 class="box-title">Ayarlar</h3></div>
        <div class="box-body" id="prmsec-settings">
          <div class="prmsec-master">
            <label><input type="checkbox" id="cfg-enabled"> SecGuard aktif</label>
          </div>

          <div class="prmsec-rules" id="prmsec-rule-cards"></div>

          <div class="prmsec-rule" style="margin-top:12px">
            <div class="prmsec-rule__head"><h4>Bildirimler</h4></div>
            <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-notify-en"> Aktif</label>
            <div class="prmsec-fields" style="margin-top:10px">
              <div class="prmsec-field"><label>Min severity</label>
                <select class="form-control" id="cfg-notify-min">
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                </select>
              </div>
              <div class="prmsec-field"><label>Webhook URL</label><input class="form-control" type="text" id="cfg-notify-hook"></div>
              <div class="prmsec-field"><label>Discord webhook</label><input class="form-control" type="text" id="cfg-notify-discord"></div>
              <div class="prmsec-field"><label>Telegram bot token</label><input class="form-control" type="text" id="cfg-notify-tg-token"></div>
              <div class="prmsec-field"><label>Telegram chat id</label><input class="form-control" type="text" id="cfg-notify-tg-chat"></div>
              <div class="prmsec-field"><label>&nbsp;</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-notify-autoban"> Auth fail → auto-ban (prmadvanched)</label>
              </div>
            </div>
          </div>

          <div class="prmsec-rule" style="margin-top:12px">
            <div class="prmsec-rule__head"><h4>Hosting / web siteleri</h4>
              <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-hosting-en"> Aktif</label>
            </div>
            <p class="prmsec-muted" style="margin:0 0 10px">
              Hosting siteleri için izleme kurallarını ayarlayın.
            </p>
            <div class="prmsec-fields">
              <div class="prmsec-field"><label>Dosya burst</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-hosting-files"> mass_write/delete/download</label>
              </div>
              <div class="prmsec-field"><label>SFTP IP</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-hosting-sftp"> Yeni/gece SFTP</label>
              </div>
              <div class="prmsec-field"><label>Power dışı</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-hosting-skip-power"> Mesai dışı power’ı atla</label>
              </div>
              <div class="prmsec-field"><label>Eşik ölçeği</label>
                <input class="form-control" type="number" step="0.05" min="0.3" max="1.5" id="cfg-hosting-scale" title="&lt;1 daha hassas">
              </div>
              <div class="prmsec-field"><label>Nest id (virgül)</label><input class="form-control" type="text" id="cfg-hosting-nests" placeholder="auto"></div>
              <div class="prmsec-field"><label>Egg id (virgül)</label><input class="form-control" type="text" id="cfg-hosting-eggs" placeholder="auto"></div>
            </div>
          </div>

          <div class="prmsec-rule" style="margin-top:12px">
            <div class="prmsec-rule__head"><h4>Allowlist / Mute / Cron</h4></div>
            <div class="prmsec-fields">
              <div class="prmsec-field" style="grid-column:1/-1"><label>Allow IP (virgül)</label><input class="form-control" type="text" id="cfg-al-ips"></div>
              <div class="prmsec-field"><label>Allow actor id</label><input class="form-control" type="text" id="cfg-al-actors"></div>
              <div class="prmsec-field"><label>Allow server id</label><input class="form-control" type="text" id="cfg-al-servers"></div>
              <div class="prmsec-field" style="grid-column:1/-1"><label>Mute rules (virgül)</label><input class="form-control" type="text" id="cfg-mute"></div>
              <div class="prmsec-field"><label>Retention (gün)</label><input class="form-control" type="number" id="cfg-retention" min="1" max="365"></div>
              <div class="prmsec-field"><label>Cron interval (dk)</label><input class="form-control" type="number" id="cfg-cron-int" min="1" max="1440"></div>
              <div class="prmsec-field" style="grid-column:1/-1"><label>Cron URL</label>
                <input class="form-control" type="text" id="cfg-cron-url" readonly>
                <button type="button" class="btn btn-xs btn-default" id="cfg-cron-rotate" style="margin-top:6px">Token üret / yenile</button>
              </div>
              <div class="prmsec-field"><label>Baseline</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-baseline-en"> Dinamik eşik</label>
              </div>
              <div class="prmsec-field"><label>Sunucu bazlı</label>
                <label class="prmsec-rule__toggle"><input type="checkbox" id="cfg-baseline-server"> Per-server</label>
              </div>
              <div class="prmsec-field"><label>Baseline çarpan</label><input class="form-control" type="number" step="0.1" id="cfg-baseline-mult" min="1" max="20"></div>
            </div>
          </div>

          <div class="prmsec-actions">
            <button type="button" class="btn btn-success" id="prmsec-save">Kaydet</button>
            <div class="prmsec-msg" id="prmsec-save-msg"></div>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
(function () {
  function csrf() {
    const m = document.querySelector('meta[name="csrf-token"], meta[name="_token"]');
    if (m && m.content) return m.content;
    const input = document.querySelector('input[name="_token"]');
    return input ? input.value : '';
  }
  const base = '/extensions/prmsecguard';
  const tbody = document.querySelector('#prmsec-table tbody');
  const empty = document.getElementById('prmsec-empty');
  let cfgCache = {};
  let banAvailable = false;
  let fwCache = { services: {} };
  let fwClientIp = '';

  const FW_POLICY_LABEL = { allow: 'Allow', deny: 'Deny', whitelist: 'Whitelist' };

  const RULES = [
    { key: 'mass_delete', title: 'Toplu silme', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'mass_write', title: 'Toplu yazma', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'mass_download', title: 'Toplu indirme', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'backup_burst', title: 'Backup burst', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'sftp_new_ip', title: 'Yeni SFTP IP', fields: [['lookback_days','Lookback (gün)']] },
    { key: 'sftp_night_new_ip', title: 'Gece SFTP bump', fields: [['start_hour','Başlangıç'],['end_hour','Bitiş'],['timezone','Timezone']] },
    { key: 'api_key_burst', title: 'API key burst', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'api_key_new_burst', title: 'Yeni API key burst', fields: [['age_sec','Key yaşı (sn)'],['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'off_hours_power', title: 'Mesai dışı power', fields: [['start_hour','Başlangıç'],['end_hour','Bitiş'],['timezone','Timezone']] },
    { key: 'auth_fail_burst', title: 'Auth fail burst', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'subuser_rapid', title: 'Subuser rapid', fields: [['window_sec','Pencere (sn)'],['action_threshold','Aksiyon eşik']] },
    { key: 'lateral_access', title: 'Lateral erişim', fields: [['server_threshold','Sunucu eşik'],['window_sec','Pencere (sn)']] },
    { key: 'console_burst', title: 'Console burst (HTTP)', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
    { key: 'console_ws', title: 'Console WS sampling', fields: [['threshold','Eşik'],['window_sec','Pencere (sn)']] },
  ];

  const ruleLabel = Object.fromEntries(RULES.map(r => [r.key, r.title]));
  ruleLabel.sftp_new_ip = 'Yeni SFTP IP';

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }
  function fmtTs(ts) {
    try { return new Date(ts * 1000).toLocaleString(); } catch (e) { return String(ts); }
  }
  async function api(path, opts) {
    const token = csrf();
    const headers = {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-TOKEN': token,
      'X-XSRF-TOKEN': token,
      'X-Requested-With': 'XMLHttpRequest',
    };
    const init = Object.assign({ credentials: 'same-origin', headers }, opts || {});
    if (init.body && typeof init.body === 'string' && token) {
      try {
        const parsed = JSON.parse(init.body);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && !parsed._token) {
          parsed._token = token;
          init.body = JSON.stringify(parsed);
        }
      } catch (e) {}
    }
    const res = await fetch(base + path, init);
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch (e) {}
    if (!res.ok) throw new Error((json && (json.message || json.error)) || ('HTTP ' + res.status));
    return json;
  }

  function buildRuleCards() {
    const host = document.getElementById('prmsec-rule-cards');
    host.innerHTML = RULES.map(r => {
      const fields = r.fields.map(([k, lab]) =>
        `<div class="prmsec-field"><label>${esc(lab)}</label><input class="form-control" data-rule="${r.key}" data-field="${k}" type="text"></div>`
      ).join('');
      return `<div class="prmsec-rule" data-rule-card="${r.key}">
        <div class="prmsec-rule__head"><h4>${esc(r.title)}</h4>
          <label class="prmsec-rule__toggle"><input type="checkbox" data-rule-en="${r.key}"> Aktif</label>
        </div>
        <div class="prmsec-fields">${fields}</div>
      </div>`;
    }).join('');

    const sel = document.getElementById('prmsec-filter-rule');
    sel.innerHTML = '<option value="">Kural</option>' + RULES.map(r =>
      `<option value="${r.key}">${esc(r.title)}</option>`).join('');
  }

  function fillConfig(cfg) {
    cfgCache = cfg;
    banAvailable = !!cfg._ban;
    document.getElementById('cfg-enabled').checked = !!cfg.enabled;
    const aa = document.getElementById('cfg-admin-audit');
    if (aa) aa.checked = !!(cfg.admin_audit && cfg.admin_audit.enabled !== false);
    RULES.forEach(r => {
      const block = cfg[r.key] || {};
      const en = document.querySelector(`[data-rule-en="${r.key}"]`);
      if (en) en.checked = !!block.enabled;
      r.fields.forEach(([k]) => {
        const input = document.querySelector(`[data-rule="${r.key}"][data-field="${k}"]`);
        if (input) input.value = block[k] ?? '';
      });
    });
    const n = cfg.notify || {};
    document.getElementById('cfg-notify-en').checked = !!n.enabled;
    document.getElementById('cfg-notify-min').value = n.min_severity || 'high';
    document.getElementById('cfg-notify-hook').value = n.webhook_url || '';
    document.getElementById('cfg-notify-discord').value = n.discord_webhook || '';
    document.getElementById('cfg-notify-tg-token').value = n.telegram_bot_token || '';
    document.getElementById('cfg-notify-tg-chat').value = n.telegram_chat_id || '';
    document.getElementById('cfg-notify-autoban').checked = !!n.auto_ban_auth_fail;
    const al = cfg.allowlist || {};
    document.getElementById('cfg-al-ips').value = (al.ips || []).join(', ');
    document.getElementById('cfg-al-actors').value = (al.actor_ids || []).join(', ');
    document.getElementById('cfg-al-servers').value = (al.server_ids || []).join(', ');
    document.getElementById('cfg-mute').value = (cfg.mute_rules || []).join(', ');
    document.getElementById('cfg-retention').value = cfg.retention_days ?? 30;
    document.getElementById('cfg-cron-int').value = cfg.cron_interval_min ?? 5;
    document.getElementById('cfg-baseline-en').checked = !!(cfg.baseline && cfg.baseline.enabled);
    document.getElementById('cfg-baseline-server').checked = !!(cfg.baseline && cfg.baseline.per_server !== false);
    document.getElementById('cfg-baseline-mult').value = (cfg.baseline && cfg.baseline.multiplier) || 3;
    const token = cfg.cron_token || '';
    document.getElementById('cfg-cron-url').value = token
      ? (location.origin + '/extensions/prmsecguard/cron?token=' + token)
      : '(token yok — üret)';
    const h = cfg.hosting || {};
    document.getElementById('cfg-hosting-en').checked = h.enabled !== false;
    document.getElementById('cfg-hosting-files').checked = h.cover_file_burst !== false;
    document.getElementById('cfg-hosting-sftp').checked = h.cover_sftp_ip !== false;
    document.getElementById('cfg-hosting-skip-power').checked = h.skip_off_hours_power !== false;
    document.getElementById('cfg-hosting-scale').value = h.file_threshold_scale ?? 0.75;
    document.getElementById('cfg-hosting-nests').value = (h.nest_ids || []).join(', ');
    document.getElementById('cfg-hosting-eggs').value = (h.egg_ids || []).join(', ');

    const on = RULES.filter(r => cfg[r.key]?.enabled).length;
    document.getElementById('prmsec-rules-on').textContent = on + ' / ' + RULES.length;
    document.getElementById('prmsec-enabled').textContent = cfg.enabled ? 'Aktif' : 'Kapalı';
  }

  function readConfig() {
    const out = {
      enabled: document.getElementById('cfg-enabled').checked,
      admin_audit: {
        enabled: !!(document.getElementById('cfg-admin-audit') && document.getElementById('cfg-admin-audit').checked),
      },
      retention_days: Number(document.getElementById('cfg-retention').value || 30),
      cron_interval_min: Number(document.getElementById('cfg-cron-int').value || 5),
      cron_token: cfgCache.cron_token || '',
      allowlist: {
        ips: document.getElementById('cfg-al-ips').value,
        actor_ids: document.getElementById('cfg-al-actors').value,
        server_ids: document.getElementById('cfg-al-servers').value,
      },
      mute_rules: document.getElementById('cfg-mute').value,
      notify: {
        enabled: document.getElementById('cfg-notify-en').checked,
        min_severity: document.getElementById('cfg-notify-min').value,
        webhook_url: document.getElementById('cfg-notify-hook').value.trim(),
        discord_webhook: document.getElementById('cfg-notify-discord').value.trim(),
        telegram_bot_token: document.getElementById('cfg-notify-tg-token').value.trim(),
        telegram_chat_id: document.getElementById('cfg-notify-tg-chat').value.trim(),
        auto_ban_auth_fail: document.getElementById('cfg-notify-autoban').checked,
      },
      baseline: {
        enabled: document.getElementById('cfg-baseline-en').checked,
        per_server: document.getElementById('cfg-baseline-server').checked,
        lookback_days: 7,
        multiplier: Number(document.getElementById('cfg-baseline-mult').value || 3),
      },
      hosting: {
        enabled: document.getElementById('cfg-hosting-en').checked,
        cover_file_burst: document.getElementById('cfg-hosting-files').checked,
        cover_sftp_ip: document.getElementById('cfg-hosting-sftp').checked,
        skip_off_hours_power: document.getElementById('cfg-hosting-skip-power').checked,
        file_threshold_scale: Number(document.getElementById('cfg-hosting-scale').value || 0.75),
        nest_ids: document.getElementById('cfg-hosting-nests').value
          .split(/[\s,;]+/).map(x => parseInt(x, 10)).filter(n => n > 0),
        egg_ids: document.getElementById('cfg-hosting-eggs').value
          .split(/[\s,;]+/).map(x => parseInt(x, 10)).filter(n => n > 0),
      },
    };
    RULES.forEach(r => {
      const block = { enabled: !!document.querySelector(`[data-rule-en="${r.key}"]`)?.checked };
      r.fields.forEach(([k]) => {
        const input = document.querySelector(`[data-rule="${r.key}"][data-field="${k}"]`);
        const raw = input ? input.value : '';
        block[k] = (k === 'timezone') ? raw : Number(raw);
      });
      out[r.key] = block;
    });
    return out;
  }

  function renderAlerts(alerts) {
    tbody.innerHTML = '';
    if (!alerts.length) { empty.style.display = 'block'; return; }
    empty.style.display = 'none';
    alerts.forEach(a => {
      const tr = document.createElement('tr');
      const sev = a.severity || 'medium';
      const who = [a.actor_name || (a.actor_id ? ('#' + a.actor_id) : null), a.ip].filter(Boolean).join(' · ');
      const server = a.server_name ? `<div class="prmsec-muted">${esc(a.server_name)}</div>` : '';
      const banBtn = (banAvailable && a.ip && (a.rule === 'auth_fail_burst' || a.meta?.can_ban))
        ? `<button type="button" class="btn btn-xs btn-danger" data-ban="${esc(a.ip)}" data-alert="${esc(a.id)}">Ban</button>` : '';
      const kind = (a.meta && a.meta.kind) || '';
      const kindBadge = kind
        ? `<span class="prmsec-fw-badge ${kind === 'hosting' ? 'is-white' : 'is-allow'}">${esc(kind)}</span>`
        : '—';
      tr.innerHTML = `
        <td>${esc(fmtTs(a.ts))}</td>
        <td><span class="prmsec-sev ${esc(sev)}">${esc(sev)}</span></td>
        <td>${esc(ruleLabel[a.rule] || a.rule)}</td>
        <td>${kindBadge}</td>
        <td><span class="prmsec-title">${esc(a.title || '')}</span><div class="prmsec-muted">${esc(a.detail || '')}</div>${server}</td>
        <td>${esc(who || '—')}</td>
        <td class="prmsec-row-actions">
          <button type="button" class="btn btn-xs btn-default" data-ctx="${esc(a.id)}">Detay</button>
          ${a.acked ? '<span class="prmsec-muted">OK</span>' : `<button type="button" class="btn btn-xs btn-default" data-ack="${esc(a.id)}">Onayla</button>`}
          ${banBtn}
        </td>`;
      tbody.appendChild(tr);
    });
  }

  async function loadContext(id) {
    const box = document.getElementById('prmsec-context-list');
    const hint = document.getElementById('prmsec-context-empty');
    hint.style.display = 'none';
    box.innerHTML = '<li class="prmsec-muted">Yükleniyor…</li>';
    try {
      const data = await api('/alerts/' + encodeURIComponent(id) + '/context');
      box.innerHTML = '';
      const alert = data.alert || null;
      if (alert) {
        const head = document.createElement('li');
        head.innerHTML =
          `<strong>${esc(alert.title || alert.rule || 'Uyarı')}</strong>` +
          `<div class="prmsec-muted">${esc(alert.detail || '')}</div>` +
          `<div class="prmsec-muted">${esc(fmtTs(alert.ts))} · ${esc(alert.ip || '')} · ${esc(alert.rule || '')}</div>`;
        box.appendChild(head);
      }
      (data.activity || []).forEach(row => {
        const li = document.createElement('li');
        li.innerHTML = `<strong>${esc(row.event)}</strong> <span class="prmsec-muted">${esc(fmtTs(row.ts))} · ${esc(row.ip || '')}</span>`;
        box.appendChild(li);
      });
      if (!box.children.length) {
        hint.style.display = 'block';
        hint.textContent = 'Yakın aktivite bulunamadı.';
      }
    } catch (e) {
      hint.style.display = 'block';
      hint.textContent = e.message || String(e);
      box.innerHTML = '';
    }
  }

  function queryString() {
    const openOnly = document.getElementById('prmsec-open-only').checked;
    const sev = document.getElementById('prmsec-filter-sev').value;
    const rule = document.getElementById('prmsec-filter-rule').value;
    const kind = document.getElementById('prmsec-filter-kind').value;
    const q = document.getElementById('prmsec-filter-q').value.trim();
    const p = new URLSearchParams({ limit: '100', open: openOnly ? '1' : '0' });
    if (sev) p.set('severity', sev);
    if (rule) p.set('rule', rule);
    if (kind) p.set('kind', kind);
    if (q) p.set('q', q);
    return p.toString();
  }

  function renderAdminAudit(rows) {
    const tb = document.querySelector('#audit-table tbody');
    const empty = document.getElementById('audit-empty');
    if (!tb) return;
    tb.innerHTML = '';
    (rows || []).forEach(row => {
      const tr = document.createElement('tr');
      const when = row.ts ? new Date(row.ts * 1000).toLocaleString() : '—';
      tr.innerHTML =
        '<td>' + esc(when) + '</td>' +
        '<td>' + esc(row.action || '') + '</td>' +
        '<td>' + esc(row.entity || '') + '</td>' +
        '<td>' + esc(row.label || '') + '</td>' +
        '<td>' + esc((row.actor || '—') + (row.ip ? ' · ' + row.ip : '')) + '</td>';
      tb.appendChild(tr);
    });
    if (empty) empty.style.display = (rows || []).length ? 'none' : 'block';
  }

  async function loadAdminAudit() {
    const r = await api('/admin-audit?limit=50');
    renderAdminAudit(r.rows || []);
  }

  async function refresh() {
    const [status, alerts] = await Promise.all([
      api('/status'),
      api('/alerts?' + queryString()),
    ]);
    status.config._ban = !!status.ban_available;
    fillConfig(status.config || {});
    banAvailable = !!status.ban_available;
    document.getElementById('prmsec-open').textContent = String(status.open_count || 0);
    renderAlerts(alerts.alerts || []);
    document.getElementById('prmsec-updated').textContent = 'Güncellendi ' + new Date().toLocaleTimeString();
    const csv = document.getElementById('prmsec-csv');
    csv.href = '/extensions/prmsecguard/alerts.csv?' + queryString();
  }

  buildRuleCards();

  document.getElementById('prmsec-refresh').onclick = () => refresh().catch(console.error);
  const auditBtn = document.getElementById('audit-refresh');
  if (auditBtn) auditBtn.onclick = () => loadAdminAudit().catch(console.error);
  ['prmsec-open-only','prmsec-filter-sev','prmsec-filter-rule','prmsec-filter-kind'].forEach(id => {
    document.getElementById(id).onchange = () => refresh().catch(console.error);
  });
  document.getElementById('prmsec-filter-q').onkeydown = (e) => {
    if (e.key === 'Enter') refresh().catch(console.error);
  };

  document.getElementById('prmsec-scan').onclick = async () => {
    const btn = document.getElementById('prmsec-scan');
    btn.disabled = true;
    try {
      const r = await api('/scan', { method: 'POST', body: JSON.stringify({ minutes: 60 }) });
      document.getElementById('prmsec-scan-meta').textContent = (r.scanned || 0) + ' / +' + (r.created || 0);
      await refresh();
    } catch (e) { alert(e.message || e); }
    finally { btn.disabled = false; }
  };

  document.getElementById('prmsec-ack-all').onclick = async () => {
    if (!confirm('Tüm açık uyarılar onaylansın mı?')) return;
    try {
      await api('/ack', { method: 'POST', body: JSON.stringify({ all: true }) });
      await refresh();
    } catch (e) {
      alert(e.message || String(e));
    }
  };

  tbody.addEventListener('click', async (ev) => {
    const ack = ev.target.closest('[data-ack]');
    const ctx = ev.target.closest('[data-ctx]');
    const ban = ev.target.closest('[data-ban]');
    if (ctx) loadContext(ctx.getAttribute('data-ctx')).catch(() => {});
    if (ack) {
      ack.disabled = true;
      try {
        await api('/ack', { method: 'POST', body: JSON.stringify({ id: ack.getAttribute('data-ack') }) });
        await refresh();
      } catch (e) {
        alert(e.message || String(e));
        ack.disabled = false;
      }
    }
    if (ban) {
      if (!confirm('IP banlansın mı? ' + ban.getAttribute('data-ban'))) return;
      try {
        await api('/ban', { method: 'POST', body: JSON.stringify({
          ip: ban.getAttribute('data-ban'),
          alert_id: ban.getAttribute('data-alert'),
          note: 'SecGuard UI',
        })});
        await refresh();
      } catch (e) {
        alert(e.message || String(e));
      }
    }
  });

  document.getElementById('cfg-cron-rotate').onclick = async () => {
    const body = readConfig();
    body.cron_token_rotate = true;
    const r = await api('/config', { method: 'POST', body: JSON.stringify(body) });
    fillConfig(r.config || {});
  };

  document.getElementById('prmsec-save').onclick = async () => {
    const msg = document.getElementById('prmsec-save-msg');
    msg.className = 'prmsec-msg';
    try {
      const r = await api('/config', { method: 'POST', body: JSON.stringify(readConfig()) });
      fillConfig(r.config || {});
      msg.textContent = 'Kaydedildi.';
      msg.className = 'prmsec-msg is-ok';
      await refresh();
    } catch (e) {
      msg.textContent = e.message || String(e);
      msg.className = 'prmsec-msg is-fail';
    }
  };

  function fwPolicyBadge(p) {
    const cls = p === 'deny' ? 'is-deny' : (p === 'whitelist' ? 'is-white' : 'is-allow');
    return `<span class="prmsec-fw-badge ${cls}">${esc(FW_POLICY_LABEL[p] || p)}</span>`;
  }

  function renderFirewall(fw) {
    fwCache = fw || { services: {} };
    document.getElementById('fw-enabled').checked = !!fwCache.enabled;
    document.getElementById('fw-sync-panel').checked = fwCache.sync_panel_app !== false;
    document.getElementById('fw-backend').value = fwCache.backend === 'firewalld' ? 'firewalld' : 'nftables';
    const meta = [];
    if (fwCache.last_applied_at) meta.push(fmtTs(fwCache.last_applied_at));
    if (fwCache.last_apply_status) meta.push(fwCache.last_apply_status);
    document.getElementById('fw-apply-meta').textContent = meta.join(' · ') || 'Henüz uygulanmadı';
    document.getElementById('fw-download').href =
      '/extensions/prmsecguard/firewall/script?format=' + encodeURIComponent(document.getElementById('fw-backend').value);

    const tb = document.querySelector('#fw-table tbody');
    tb.innerHTML = '';
    Object.keys(fwCache.services || {}).forEach(id => {
      const s = fwCache.services[id];
      const tr = document.createElement('tr');
      if (!s.enabled) tr.classList.add('prmsec-fw-off');
      const ports = (s.ports || []).join(', ');
      const src = (s.sources || []).length
        ? (s.sources.slice(0, 3).join(', ') + (s.sources.length > 3 ? ' +' + (s.sources.length - 3) : ''))
        : (s.policy === 'whitelist' ? '— (boş = herkesi drop)' : '—');
      tr.innerHTML = `
        <td><input type="checkbox" data-fw-en="${esc(id)}" ${s.enabled ? 'checked' : ''}></td>
        <td><strong>${esc(s.label || id)}</strong><div class="prmsec-muted">${esc(s.note || id)}</div></td>
        <td>${esc(ports)} / ${esc(s.proto || 'tcp')}</td>
        <td>${fwPolicyBadge(s.policy || 'allow')}</td>
        <td class="prmsec-muted">${esc(src)}</td>
        <td><button type="button" class="btn btn-xs btn-default" data-fw-edit="${esc(id)}">Düzenle</button></td>`;
      tb.appendChild(tr);
    });

    const audit = document.getElementById('fw-audit');
    audit.innerHTML = '';
    (fwCache.audit || []).slice(0, 8).forEach(a => {
      const li = document.createElement('li');
      li.innerHTML = `<span class="prmsec-muted">${esc(fmtTs(a.ts))}</span> <strong>${esc(a.action)}</strong> ${esc(a.detail || '')} <span class="prmsec-muted">· ${esc(a.actor || '')}</span>`;
      audit.appendChild(li);
    });
  }

  function openFwModal(id) {
    const s = fwCache.services[id];
    if (!s) return;
    document.getElementById('fw-edit-id').value = id;
    document.getElementById('fw-modal-title').textContent = (s.label || id) + ' — firewall';
    document.getElementById('fw-edit-en').checked = !!s.enabled;
    document.getElementById('fw-edit-ports').value = (s.ports || []).join(', ');
    document.getElementById('fw-edit-proto').value = s.proto === 'udp' ? 'udp' : 'tcp';
    document.getElementById('fw-edit-sources').value = (s.sources || []).join('\n');
    document.getElementById('fw-edit-note').value = s.note || '';
    const pol = s.policy || 'allow';
    document.querySelectorAll('input[name="fw-policy"]').forEach(r => { r.checked = r.value === pol; });
    document.getElementById('fw-modal').classList.add('is-open');
    document.getElementById('fw-modal').setAttribute('aria-hidden', 'false');
  }

  function closeFwModal() {
    document.getElementById('fw-modal').classList.remove('is-open');
    document.getElementById('fw-modal').setAttribute('aria-hidden', 'true');
  }

  function readFirewallPayload() {
    return {
      enabled: document.getElementById('fw-enabled').checked,
      sync_panel_app: document.getElementById('fw-sync-panel').checked,
      backend: document.getElementById('fw-backend').value,
      services: fwCache.services || {},
    };
  }

  async function loadFirewall() {
    const data = await api('/firewall');
    fwClientIp = data.client_ip || '';
    document.getElementById('fw-client-ip').textContent = fwClientIp || '—';
    renderFirewall(data.firewall || {});
  }

  document.querySelector('#fw-table').addEventListener('click', (ev) => {
    const edit = ev.target.closest('[data-fw-edit]');
    if (edit) openFwModal(edit.getAttribute('data-fw-edit'));
  });
  document.querySelector('#fw-table').addEventListener('change', (ev) => {
    const en = ev.target.closest('[data-fw-en]');
    if (!en) return;
    const id = en.getAttribute('data-fw-en');
    if (fwCache.services[id]) fwCache.services[id].enabled = !!en.checked;
  });
  document.querySelectorAll('[data-fw-close]').forEach(el => {
    el.addEventListener('click', closeFwModal);
  });
  document.getElementById('fw-edit-add-me').onclick = () => {
    if (!fwClientIp) return;
    const ta = document.getElementById('fw-edit-sources');
    const cur = ta.value.trim();
    if (cur.split(/[\s,;]+/).includes(fwClientIp)) return;
    ta.value = cur ? (cur + '\n' + fwClientIp) : fwClientIp;
  };
  document.getElementById('fw-edit-save').onclick = () => {
    const id = document.getElementById('fw-edit-id').value;
    if (!fwCache.services[id]) return;
    const policy = (document.querySelector('input[name="fw-policy"]:checked') || {}).value || 'allow';
    if ((policy === 'deny' || policy === 'whitelist') && id === 'panel') {
      if (!confirm('Panel erişimini kısıtlıyorsun. Mevcut IP’n whitelist’e eklenecek. Devam?')) return;
    }
    const ports = document.getElementById('fw-edit-ports').value
      .split(/[\s,;]+/).map(x => parseInt(x, 10)).filter(n => n >= 1 && n <= 65535);
    const sources = document.getElementById('fw-edit-sources').value
      .split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
    fwCache.services[id] = Object.assign({}, fwCache.services[id], {
      enabled: document.getElementById('fw-edit-en').checked,
      ports,
      proto: document.getElementById('fw-edit-proto').value,
      policy,
      sources,
      note: document.getElementById('fw-edit-note').value.trim(),
    });
    closeFwModal();
    renderFirewall(fwCache);
  };
  document.getElementById('fw-backend').onchange = () => {
    document.getElementById('fw-download').href =
      '/extensions/prmsecguard/firewall/script?format=' + encodeURIComponent(document.getElementById('fw-backend').value);
  };
  document.getElementById('fw-save').onclick = async () => {
    const msg = document.getElementById('fw-msg');
    msg.className = 'prmsec-msg';
    try {
      const r = await api('/firewall', { method: 'POST', body: JSON.stringify(readFirewallPayload()) });
      renderFirewall(r.firewall || {});
      msg.textContent = r.panel_deny_warning
        ? 'Kaydedildi. Uyarı: Panel deny — host script drop eder; app seviyesinde admin oturum muaf.'
        : 'Firewall kaydedildi.';
      msg.className = 'prmsec-msg is-ok';
    } catch (e) {
      msg.textContent = e.message || String(e);
      msg.className = 'prmsec-msg is-fail';
    }
  };
  document.getElementById('fw-apply').onclick = async () => {
    const msg = document.getElementById('fw-msg');
    msg.className = 'prmsec-msg';
    try {
      await api('/firewall', { method: 'POST', body: JSON.stringify(readFirewallPayload()) });
      const r = await api('/firewall/apply', { method: 'POST', body: JSON.stringify({}) });
      if (r.config) renderFirewall(r.config);
      document.getElementById('fw-script-preview').textContent = r.script_nft || r.detail || '—';
      msg.textContent = r.detail || 'Uygulandı.';
      msg.className = 'prmsec-msg is-ok';
    } catch (e) {
      msg.textContent = e.message || String(e);
      msg.className = 'prmsec-msg is-fail';
    }
  };
  document.getElementById('fw-cf-only').onclick = async () => {
    if (!confirm('HTTP/HTTPS sadece Cloudflare IP kabul edecek (whitelist). Devam?')) return;
    const msg = document.getElementById('fw-msg');
    msg.className = 'prmsec-msg';
    try {
      const r = await api('/firewall/cf-only', {
        method: 'POST',
        body: JSON.stringify({ include_me: false, apply: false }),
      });
      renderFirewall(r.firewall || {});
      msg.textContent = 'CF-only ayarlandı (' + (r.cloudflare_cidrs || 0) + ' CIDR). Kaydet → Uygula ile host script üret.';
      msg.className = 'prmsec-msg is-ok';
    } catch (e) {
      msg.textContent = e.message || String(e);
      msg.className = 'prmsec-msg is-fail';
    }
  };

  Promise.all([refresh(), loadFirewall(), loadAdminAudit()]).catch(e => {
    empty.style.display = 'block';
    empty.textContent = 'Yüklenemedi: ' + (e.message || e);
  });
})();
</script>
