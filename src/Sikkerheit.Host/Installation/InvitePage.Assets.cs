namespace Sikkerheit.Host.Installation;

public static partial class InvitePage
{
    /// <summary>Vardahei Atlas tokens (light): canvas, surface, ink, blå accent, status colours with a full border.</summary>
    public const string Css = """
        :root{color-scheme:light;--canvas:#f1f3f4;--surface:#fff;--sunken:#f9fafb;--ink-strong:#242729;--ink:#3f3f42;--muted:#6b6e70;
        --border:#e4e6e9;--border-strong:#87898c;--accent:#236e91;--accent-hover:#185977;--info-bg:#eff8fe;--info-fg:#10455e;
        --info-border:#8dc7e7;--ok-bg:#edf9f1;--ok-fg:#176540;--ok-border:#84d2a5;--bad-fg:#9e2320}
        *{box-sizing:border-box}
        html{-webkit-text-size-adjust:100%}
        body{margin:0;background:var(--canvas);color:var(--ink);font:14px/20px system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
        [hidden]{display:none!important}
        html:not(.en) [data-l="en"],html.en [data-l="nn"]{display:none}
        h1{margin:0;font-size:32px;line-height:40px;font-weight:600;color:var(--ink-strong);text-wrap:balance}
        h2{margin:0;font-size:18px;line-height:26px;font-weight:600;color:var(--ink-strong)}
        p{margin:0;text-wrap:pretty}
        a{color:var(--accent)}
        :focus-visible{outline:2px solid var(--accent);outline-offset:2px}
        .bar{background:var(--surface);border-bottom:1px solid var(--border)}
        .wrap{max-width:1040px;margin:0 auto;padding-left:16px;padding-right:16px}
        .bar-row{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding-top:8px;padding-bottom:8px}
        .brand{display:flex;align-items:center;min-height:44px}
        .brand img{display:block;width:140px;height:auto}
        .lang{display:flex;gap:4px;padding:3px;border:1px solid var(--border-strong);border-radius:6px;background:var(--surface)}
        .lang button{min-height:36px;padding:0 14px;border:0;border-radius:4px;background:transparent;color:var(--ink);font:inherit;font-size:13px;font-weight:500;cursor:pointer}
        .lang button[aria-pressed="true"]{background:var(--accent);color:#fff;font-weight:600}
        .stack{display:flex;flex-direction:column;gap:24px;padding-top:32px;padding-bottom:48px}
        .stack-sm{display:flex;flex-direction:column;gap:12px}
        .card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:24px;display:flex;flex-direction:column;gap:12px}
        .card.narrow{max-width:640px}
        .card.info{background:var(--info-bg);border-color:var(--info-border)}
        .card.info h2{color:var(--info-fg)}
        .hero{border-radius:14px;box-shadow:0 1px 2px 0 rgba(21,23,26,.06);padding:clamp(20px,4vw,40px);flex-direction:row;flex-wrap:wrap;gap:32px}
        .hero-text{flex:999 1 420px;min-width:0;display:flex;flex-direction:column;gap:16px}
        .eyebrow{font-size:12px;line-height:16px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
        .lead{font-size:16px;line-height:24px;max-width:62ch}
        .download{display:flex;flex-direction:column;align-items:flex-start;gap:8px;padding-top:8px}
        .button{display:inline-flex;align-items:center;gap:10px;min-height:44px;padding:0 16px;border:1px solid var(--border-strong);border-radius:6px;
          background:var(--surface);color:var(--ink-strong);font:inherit;font-weight:600;text-decoration:none;cursor:pointer}
        .button:hover{background:var(--canvas)}
        .button.primary{min-height:48px;padding:0 24px;border:0;background:var(--accent);color:#fff;font-size:16px;line-height:24px}
        .button.primary:hover{background:var(--accent-hover)}
        .hint{font-size:13px;line-height:18px;color:var(--muted)}
        .other-os{padding:12px 16px;border:1px solid var(--info-border);border-radius:6px;background:var(--info-bg);color:var(--info-fg)}
        .status{flex:1 1 300px;min-width:0;border:1px solid var(--border);border-radius:10px;background:var(--sunken);padding:24px;display:flex;flex-direction:column;gap:12px;justify-content:center}
        .status.done{background:var(--ok-bg);border-color:var(--ok-border)}
        .status.done .eyebrow{color:var(--ok-fg)}
        .status div{display:flex;flex-direction:column;gap:6px}
        .status strong{font-size:18px;line-height:26px;font-weight:600;color:var(--ink-strong)}
        .steps{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}
        .step{padding:20px}
        .step strong{font-size:15px;line-height:22px;color:var(--ink-strong)}
        .num{width:32px;height:32px;border-radius:999px;background:var(--info-bg);color:var(--info-fg);border:1px solid var(--info-border);
          display:flex;align-items:center;justify-content:center;font-weight:600}
        .row-wrap{display:flex;flex-wrap:wrap;gap:16px;align-items:stretch}
        .grow{flex:1 1 320px;min-width:0}
        .ticks{margin:0;padding:0 0 0 20px;display:flex;flex-direction:column;gap:8px}
        .buttons{display:flex;flex-wrap:wrap;gap:12px}
        .ask{display:flex;flex-direction:column;gap:12px}
        .sent{padding:12px 16px;border:1px solid var(--ok-border);border-radius:6px;background:var(--ok-bg);color:var(--ok-fg);font-weight:500}
        .error{color:var(--bad-fg)}
        .foot{font-size:12px;line-height:16px;color:var(--muted)}
        @media (max-width:480px){h1{font-size:26px;line-height:34px}}
        @media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
        """;

    /// <summary>
    /// Language switch (remembered in this browser), a notice on phones and Macs, the help request, and a status poll
    /// every 10 s for up to two hours (several employees behind one office address stay under the anonymous limit of 60 a minute) that turns the page to «Ferdig» when the computer has reached Atera.
    /// </summary>
    public const string Script = """
        (function () {
          'use strict';
          var root = document.documentElement, body = document.body;
          function setLang(lang) {
            root.classList.toggle('en', lang === 'en');
            root.lang = lang === 'en' ? 'en' : 'nn';
            document.querySelectorAll('[data-lang]').forEach(function (b) {
              b.setAttribute('aria-pressed', String(b.getAttribute('data-lang') === lang));
            });
            try { localStorage.setItem('invite-lang', lang); } catch (e) { /* private mode */ }
          }
          var saved = null;
          try { saved = localStorage.getItem('invite-lang'); } catch (e) { /* private mode */ }
          setLang(saved === 'en' ? 'en' : 'nn');
          document.querySelectorAll('[data-lang]').forEach(function (b) {
            b.addEventListener('click', function () { setLang(b.getAttribute('data-lang')); });
          });
          var base = body.getAttribute('data-base');
          if (!base) return;
          var ua = navigator.userAgent || '';
          var windows = /Windows NT/.test(ua) && !/Windows Phone/.test(ua);
          var other = document.getElementById('other-os');
          if (other && !windows) {
            other.hidden = false;
            var download = document.getElementById('download');
            if (download && /Android|iPhone|iPad|Mobile/.test(ua)) download.hidden = true;
          }
          var current = body.getAttribute('data-state');
          var retry = document.getElementById('status-retry');
          function show(state) {
            if (current === 'installed' || current === 'expired') return;
            current = state;
            if (retry) retry.hidden = state !== 'offline' && state !== 'paused';
            if (state === 'expired' && link) link.hidden = true;
            document.querySelectorAll('#status [data-s]').forEach(function (el) {
              el.hidden = el.getAttribute('data-s') !== state;
            });
            if (state === 'installed') {
              document.getElementById('status').classList.add('done');
              ['download', 'steps', 'help', 'other-os'].forEach(function (id) {
                var el = document.getElementById(id); if (el) el.hidden = true;
              });
            }
          }
          var link = document.getElementById('download-link');
          if (link) link.addEventListener('click', async function (event) {
            event.preventDefault();
            if (current === 'requesting' || current === 'installed' || current === 'expired') return;
            show('requesting');
            var controller = new AbortController();
            var timeout = setTimeout(function () { controller.abort(); }, 120000);
            try {
              var result = await fetch(link.href, { credentials: 'omit', cache: 'no-store', signal: controller.signal });
              if (result.status === 404 || result.status === 410) { show('expired'); return; }
              if (!result.ok || !/^application\/x-msi(?:;|$)/i.test(result.headers.get('content-type') || '')) {
                show('failed'); return;
              }
              var file = await result.blob();
              if (!file.size) { show('failed'); return; }
              if (current !== 'requesting') return;
              var anchor = document.createElement('a');
              anchor.href = URL.createObjectURL(file);
              anchor.download = link.download;
              document.body.appendChild(anchor);
              anchor.click();
              anchor.remove();
              setTimeout(function () { URL.revokeObjectURL(anchor.href); }, 60000);
              show('downloaded');
            } catch (_) { show('failed'); }
            finally { clearTimeout(timeout); }
          });
          document.querySelectorAll('[data-help]').forEach(function (b) {
            b.addEventListener('click', function () {
              var error = document.getElementById('help-error');
              error.hidden = true;
              fetch(base + '/hjelp', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ reason: b.getAttribute('data-help') }), credentials: 'omit' })
                .then(function (r) {
                  if (!r.ok) throw new Error(String(r.status));
                  document.getElementById('help-ask').hidden = true;
                  document.getElementById('help-sent').hidden = false;
                })
                .catch(function () { error.hidden = false; });
            });
          });
          if (body.getAttribute('data-state') === 'installed') return;
          var started = Date.now(), timer, polling = false;
          function schedule(delay) {
            clearTimeout(timer);
            if (current !== 'expired' && current !== 'installed') timer = setTimeout(poll, delay);
          }
          async function poll() {
            if (polling || current === 'expired' || current === 'installed') return;
            if (current === 'requesting') { schedule(10000); return; }
            if (Date.now() - started >= 2 * 60 * 60 * 1000) { show('paused'); return; }
            polling = true;
            if (retry) retry.disabled = true;
            var controller = new AbortController();
            var timeout = setTimeout(function () { controller.abort(); }, 15000);
            try {
              var response = await fetch(base + '/status', { credentials: 'omit', cache: 'no-store', signal: controller.signal });
              if (response.status === 404 || response.status === 410) { show('expired'); return; }
              if (!response.ok) throw new Error('status');
              var result = await response.json();
              if (result.state === 'installed') { show('installed'); return; }
              if (current === 'offline' || current === 'paused' || current === 'waiting')
                show(result.state === 'downloaded' ? 'downloaded' : 'waiting');
              schedule(10000);
            } catch {
              if (current !== 'requesting' && current !== 'failed') show('offline');
              schedule(15000);
            } finally {
              clearTimeout(timeout);
              polling = false;
              if (retry) retry.disabled = false;
            }
          }
          if (retry) retry.addEventListener('click', function () {
            clearTimeout(timer); started = Date.now(); poll();
          });
          schedule(10000);
        })();
        """;
}
