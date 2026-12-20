<script>
  import { onMount } from 'svelte';
  import { api } from '../../lib/api.js';

  export let user;

  const CLASS_INFO = {
    'ok': { label: 'OK', hint: 'Authorized host, DKIM passed' },
    'dkim-broken': { label: 'DKIM broken', hint: 'Authorized host, DKIM failed; SPF carried DMARC' },
    'failing': { label: 'Failing', hint: 'Authorized host, DMARC failed: your own mail is being refused' },
    'spoofed': { label: 'Spoofed', hint: 'Another host, DMARC failed' },
    'other-pass': { label: 'Other pass', hint: 'Another host, DMARC passed: forwarded mail, or a sender missing from the authorized sources' },
  };
  const CLASSES = Object.keys(CLASS_INFO);

  let days = 30;
  let summary = null;
  let reports = [];
  let loading = true;
  let error = '';
  let disabled = false;

  let openId = null;
  let detail = null;
  let detailError = '';

  async function load() {
    error = '';
    try {
      [summary, reports] = await Promise.all([
        api('GET', `/admin/dmarc?days=${days}`),
        api('GET', '/admin/dmarc/reports?limit=100').then(r => r.reports),
      ]);
    } catch (e) {
      if (/not enabled/.test(e.message)) disabled = true;
      else error = e.message || 'Failed to load DMARC reports.';
    }
  }

  onMount(async () => {
    await load();
    loading = false;
  });

  async function toggle(report) {
    detailError = '';
    if (openId === report.id) {
      openId = null;
      return;
    }
    openId = report.id;
    detail = null;
    try {
      detail = (await api('GET', `/admin/dmarc/reports/${report.id}`)).report;
    } catch (e) {
      detailError = e.message || 'Failed to load report.';
    }
  }

  const fmtDate = t => new Date(t * 1000).toISOString().slice(0, 10);
  const pct = (n, d) => d ? `${Math.round((100 * n) / d)}%` : '–';
  const policyText = p => p
    ? [`p=${p.p || '?'}`, p.sp && `sp=${p.sp}`, p.pct && p.pct !== '100' && `pct=${p.pct}`].filter(Boolean).join('; ')
    : 'unknown';
  const samePolicy = (a, b) => policyText(a) === policyText(b);
  const dispositions = d => Object.entries(d).map(([k, v]) => `${k} ${v}`).join(', ');
</script>

<h1>DMARC reports</h1>

{#if loading}
  <div class="card"><p>Loading...</p></div>
{:else if disabled}
  <div class="card">
    <p>DMARC reporting is not enabled. Set <code>services.couchmail.dmarc.enable</code> and point
      your domains' <code>rua=mailto:</code> at the report address.</p>
  </div>
{:else}
  {#if error}
    <p class="error">{error}</p>
  {/if}

  <div class="toolbar">
    <label for="dmarc-days">Period</label>
    <select id="dmarc-days" bind:value={days} on:change={load}>
      <option value={7}>Last 7 days</option>
      <option value={30}>Last 30 days</option>
      <option value={90}>Last 90 days</option>
      <option value={365}>Last year</option>
    </select>
  </div>

  {#if summary && summary.authorizedSources.length === 0}
    <p class="warn">No authorized sources are configured, so none of your own mail can be told apart from
      spoofing. Set <code>services.couchmail.dmarc.authorizedSources</code>.</p>
  {/if}

  {#if summary && summary.domains.length === 0}
    <div class="card"><p>No reports in this period.</p></div>
  {/if}

  {#each summary ? summary.domains : [] as d}
    <div class="card">
      <h2>{d.domain}</h2>
      <p class="meta">
        {#if d.policy}
          Published policy: <code>{policyText(d.policy)}</code>
          {#if d.reportedPolicy && !samePolicy(d.policy, d.reportedPolicy)}
            (reports so far saw <code>{policyText(d.reportedPolicy)}</code>)
          {/if}
        {:else}
          Policy in latest report: <code>{policyText(d.reportedPolicy)}</code>
        {/if} ·
        {d.messages} messages reported ·
        Own mail passing with DKIM:
        <strong class:bad={d.readiness !== null && d.readiness < 1}>
          {d.readiness === null ? '–' : `${Math.round(d.readiness * 1000) / 10}%`}
        </strong>
      </p>
      <div class="totals">
        {#each CLASSES as c}
          <span class="chip {c}" title={CLASS_INFO[c].hint}>{CLASS_INFO[c].label}: {d.totals[c]}</span>
        {/each}
      </div>
      <div class="scroll"><table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Class</th>
            <th class="num">Messages</th>
            <th class="num">DKIM pass</th>
            <th class="num">SPF pass</th>
            <th>Disposition</th>
            <th class="num">Reporters</th>
          </tr>
        </thead>
        <tbody>
          {#each d.sources as s}
            <tr>
              <td>
                <code>{s.ip}</code>
                {#if s.ptr}<div class="ptr">{s.ptr}</div>{/if}
              </td>
              <td><span class="chip {s.class}" title={CLASS_INFO[s.class].hint}>{CLASS_INFO[s.class].label}</span></td>
              <td class="num">{s.messages}</td>
              <td class="num">{pct(s.dkimPass, s.messages)}</td>
              <td class="num">{pct(s.spfPass, s.messages)}</td>
              <td>{dispositions(s.dispositions)}</td>
              <td class="num">{s.reporters}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    </div>
  {/each}

  <div class="card">
    <h2>Recent reports</h2>
    {#if reports.length === 0}
      <p>No reports received yet.</p>
    {:else}
      <div class="scroll"><table>
        <thead>
          <tr>
            <th>Reporter</th>
            <th>Domain</th>
            <th>Period</th>
            <th class="num">Sources</th>
            <th class="num">Messages</th>
          </tr>
        </thead>
        <tbody>
          {#each reports as r}
            <tr class="clickable" on:click={() => toggle(r)}>
              <td>{r.org_name}</td>
              <td>{r.domain}</td>
              <td>{fmtDate(r.date_begin)} – {fmtDate(r.date_end)}</td>
              <td class="num">{r.sources}</td>
              <td class="num">{r.messages}</td>
            </tr>
            {#if openId === r.id}
              <tr class="detail">
                <td colspan="5">
                  {#if detailError}
                    <p class="error">{detailError}</p>
                  {:else if !detail}
                    <p>Loading...</p>
                  {:else}
                    <p class="meta">Report <code>{detail.report_id}</code>
                      {#if detail.org_email}from {detail.org_email}{/if} ·
                      policy <code>{policyText(detail.policy)}</code></p>
                    <div class="scroll"><table>
                      <thead>
                        <tr><th>Source</th><th>Class</th><th class="num">Count</th><th>Disposition</th>
                          <th>DKIM</th><th>SPF</th><th>Header from</th></tr>
                      </thead>
                      <tbody>
                        {#each detail.records as rec}
                          <tr>
                            <td><code>{rec.source_ip}</code>{#if rec.ptr}<div class="ptr">{rec.ptr}</div>{/if}</td>
                            <td><span class="chip {rec.class}">{CLASS_INFO[rec.class].label}</span></td>
                            <td class="num">{rec.count}</td>
                            <td>{rec.disposition}</td>
                            <td>
                              {rec.dkim}
                              {#each rec.auth.dkim as a}<div class="ptr">{a.domain} s={a.selector}: {a.result}</div>{/each}
                            </td>
                            <td>
                              {rec.spf}
                              {#each rec.auth.spf as a}<div class="ptr">{a.domain}: {a.result}</div>{/each}
                            </td>
                            <td>{rec.header_from}</td>
                          </tr>
                        {/each}
                      </tbody>
                    </table></div>
                  {/if}
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table></div>
    {/if}
  </div>
{/if}

<style>
  /* Long IPv6 sources can still outgrow the card; scroll rather than overflow it */
  .scroll {
    overflow-x: auto;
    margin-top: 0.75rem;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th, td {
    text-align: left;
    padding: 0.35rem 0.4rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th {
    font-weight: 600;
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .toolbar {
    display: flex;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 1rem;
  }
  .meta {
    color: var(--muted);
  }
  .meta strong {
    color: var(--fg);
  }
  .meta strong.bad {
    color: #dc2626;
  }
  .warn {
    color: #b45309;
    margin-bottom: 1rem;
  }
  td code {
    font-size: 0.85rem;
  }
  .ptr {
    color: var(--muted);
    font-size: 0.8rem;
  }
  .totals {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem;
    margin-top: 0.5rem;
  }
  .chip {
    display: inline-block;
    padding: 0.1rem 0.5rem;
    border-radius: 999px;
    font-size: 0.85rem;
    white-space: nowrap;
    border: 1px solid var(--border);
  }
  .chip.ok { background: #dcfce7; color: #166534; border-color: #86efac; }
  .chip.dkim-broken { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
  .chip.failing { background: #fee2e2; color: #991b1b; border-color: #fca5a5; }
  .chip.spoofed { background: var(--surface); color: var(--fg); }
  .chip.other-pass { background: #dbeafe; color: #1e40af; border-color: #93c5fd; }
  .clickable {
    cursor: pointer;
  }
  .clickable:hover {
    background: var(--surface);
  }
  .detail > td {
    background: var(--surface);
  }
</style>
