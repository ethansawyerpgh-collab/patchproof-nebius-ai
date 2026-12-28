// 90-Second Guided Judge Demo Presenter (`demo-tour.js`) — PatchProof ($50k Nebius AI Builder)
(function initDemoTour() {
  const STEPS = [
    {
      title: 'Step 1/4 · SQLi + Auth Bypass (CWE-89)',
      cue: 'Point out: 2 pre-patch findings (Risk 66 -> 0), 3 NVIDIA Nemotron stages, 6/6 PASS, 95% cheaper than legacy proprietary APIs.',
      run: () => {
        document.querySelector('[data-id="inc-sqli-auth"]')?.click();
        window.scrollTo({ top: 0, behavior: 'smooth' });
      },
    },
    {
      title: 'Step 2/4 · Cloud Metadata SSRF (CWE-918)',
      cue: 'Point out: Blocks 169.254.169.254 & DNS-rebinding private IPs, sets redirect: "manual", 6/6 invariants APPROVED.',
      run: () => {
        document.querySelector('[data-id="inc-ssrf-webhook"]')?.click();
      },
    },
    {
      title: 'Step 3/4 · AI Tool Shell Injection (CWE-78)',
      cue: 'Point out: Replaces LLM-injected shell exec() with execFile({ shell: false }) + strict GitHub URL allowlist.',
      run: () => {
        document.querySelector('[data-id="inc-agent-cmdi"]')?.click();
      },
    },
    {
      title: 'Step 4/4 · Nebius Token Factory Wire Spec & Live BYOK',
      cue: 'Point out: Official https://api.tokenfactory.nebius.com/v1/chat/completions + NVIDIA Nemotron 3 Super/Nano + optional Tavily CVE grounding.',
      run: () => {
        const det = document.querySelector('.wire-details');
        if (det) det.open = true;
        det?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      },
    },
  ];

  function mount() {
    const wrap = document.createElement('div');
    wrap.id = 'demo-tour-widget';
    wrap.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:9999;font-family:inherit;max-width:340px;';

    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.textContent = '▶ 90s Demo Tour';
    toggle.style.cssText = 'background:#161e2b;color:#d9f99d;border:1px solid #76b900;border-radius:999px;padding:7px 14px;font-size:12px;font-weight:700;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.45);';

    const card = document.createElement('div');
    card.hidden = true;
    card.style.cssText = 'margin-bottom:8px;background:#0d131c;border:1px solid #38bdf8;border-radius:10px;padding:12px 14px;color:#e6edf3;box-shadow:0 14px 36px rgba(0,0,0,.6);font-size:12.5px;';

    let idx = 0;
    const render = () => {
      const s = STEPS[idx];
      card.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;"><strong style="color:#76b900">${s.title}</strong><button type="button" id="dt-close" style="background:none;border:0;color:#94a3b8;cursor:pointer;font-size:15px;">&times;</button></div><p style="margin:0 0 10px;color:#cbd5e1;line-height:1.45;">${s.cue}</p><div style="display:flex;gap:6px;justify-content:flex-end;"><button type="button" id="dt-prev" style="background:#161e2b;color:#e2e8f0;border:1px solid #243044;border-radius:6px;padding:5px 10px;cursor:pointer;font-size:11.5px;">Back</button><button type="button" id="dt-next" style="background:#76b900;color:#081004;border:0;border-radius:6px;padding:5px 12px;font-weight:700;cursor:pointer;font-size:11.5px;">${idx === STEPS.length - 1 ? 'Restart' : 'Next Step →'}</button></div>`;
      card.querySelector('#dt-close').onclick = () => { card.hidden = true; };
      card.querySelector('#dt-prev').onclick = () => { idx = (idx - 1 + STEPS.length) % STEPS.length; render(); STEPS[idx].run(); };
      card.querySelector('#dt-next').onclick = () => { idx = (idx + 1) % STEPS.length; render(); STEPS[idx].run(); };
    };

    toggle.onclick = () => {
      card.hidden = !card.hidden;
      if (!card.hidden) { render(); STEPS[idx].run(); }
    };

    wrap.append(card, toggle);
    document.body.append(wrap);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
  else mount();
})();
