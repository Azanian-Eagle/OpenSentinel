use actix_web::http::header;
use actix_web::{web, HttpRequest, HttpResponse, Responder};
use std::sync::atomic::Ordering;

use crate::security::verify_admin_auth;
use crate::{read_recent_threat_intel_records, AppState};

pub async fn dashboard(req: HttpRequest, state: web::Data<AppState>) -> impl Responder {
    if state.admin_token.is_none() {
        return HttpResponse::Forbidden().body("Dashboard is disabled. Configure ADMIN_TOKEN.");
    }

    if !verify_admin_auth(&req, state.admin_token.as_deref()) {
        return HttpResponse::Unauthorized()
            .append_header((header::WWW_AUTHENTICATE, "Basic realm=\"Admin Dashboard\""))
            .body("Unauthorised");
    }

    let total_requests = state.metrics.requests_total.load(Ordering::Relaxed);
    let verify_requests = state.metrics.verify_requests_total.load(Ordering::Relaxed);
    let verify_success = state.metrics.verify_success_total.load(Ordering::Relaxed);
    let verify_failed = state.metrics.verify_failed_total.load(Ordering::Relaxed);
    let step_up_count = state.metrics.risk_step_up_total.load(Ordering::Relaxed);
    let rate_limited = state.metrics.rate_limited_total.load(Ordering::Relaxed);
    let shadow_evals = state.metrics.shadow_evaluations_total.load(Ordering::Relaxed);
    let shadow_agreements = state.metrics.shadow_agreements_total.load(Ordering::Relaxed);
    let shadow_agreement_pct = if shadow_evals > 0 {
        format!("{:.1}%", (shadow_agreements as f64 / shadow_evals as f64) * 100.0)
    } else {
        "N/A".to_string()
    };

    let uptime_secs = state.start_time.elapsed().as_secs();
    let active_kid = state.key_ring.primary_kid().to_string();
    let store_backend = state.store.backend_name();
    let (p50_ms, p95_ms, p99_ms) = state.metrics.verify_latency.quantiles_ms();

    let state_for_io = state.clone();
    let records = web::block(move || read_recent_threat_intel_records(&state_for_io, 100))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

    let mut score_buckets = [0u64; 10];
    for record in &records {
        let bucket = (record.score.clamp(0.0, 0.999) * 10.0).floor() as usize;
        score_buckets[bucket.min(9)] += 1;
    }

    let records_json = serde_json::to_string(&records)
        .unwrap_or_else(|_| "[]".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    let chart_data = serde_json::to_string(&score_buckets).unwrap_or_else(|_| "[]".to_string());

    // Self-contained sovereign HTML with zero external CDN dependencies.
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en-ZA">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OpenSentinel Admin Dashboard</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #07090d; color: #f3f4f6; margin: 0; padding: 24px; }}
        h1 {{ color: #00f3ff; text-align: center; margin-bottom: 8px; }}
        .meta {{ text-align: center; color: #9ca3af; font-size: 0.9rem; margin-bottom: 24px; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .card {{ background: #11151d; padding: 18px; border-radius: 8px; border: 1px solid #263042; text-align: center; }}
        .card h3 {{ margin: 0 0 8px 0; color: #9ca3af; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
        .card .value {{ font-size: 1.75rem; font-weight: 700; color: #00f3ff; }}
        .panel {{ background: #11151d; padding: 20px; border-radius: 8px; border: 1px solid #263042; margin-bottom: 24px; }}
        .bars {{ display: grid; grid-template-columns: repeat(10, 1fr); gap: 8px; align-items: end; height: 150px; padding-top: 12px; }}
        .bar-col {{ display: flex; flex-direction: column; align-items: center; height: 100%; justify-content: flex-end; }}
        .bar-fill {{ width: 100%; background: linear-gradient(180deg, #00f3ff, #bd00ff); border-radius: 4px 4px 0 0; min-height: 2px; }}
        .bar-label {{ font-size: 0.7rem; color: #9ca3af; margin-top: 6px; }}
        .bar-count {{ font-size: 0.72rem; color: #e5e7eb; margin-bottom: 4px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px 14px; text-align: left; border-bottom: 1px solid #1f2937; font-size: 0.9rem; }}
        th {{ background: #161c26; color: #00f3ff; }}
        .bot-score {{ color: #ff5f56; font-weight: 600; }}
        .human-score {{ color: #27c93f; font-weight: 600; }}
    </style>
</head>
<body>
    <h1>OpenSentinel Telemetry Dashboard</h1>
    <div class="meta">Signing Key ID: <code>{active_kid}</code> &middot; State Store: <code>{store_backend}</code> &middot; Latency p50/p95/p99: <code>{p50_ms:.1}ms / {p95_ms:.1}ms / {p99_ms:.1}ms</code> &middot; Shadow Agreement: <code>{shadow_agreement_pct}</code></div>

    <div class="grid">
        <div class="card"><h3>Uptime</h3><div class="value">{uptime}s</div></div>
        <div class="card"><h3>Total Requests</h3><div class="value">{total_requests}</div></div>
        <div class="card"><h3>Verifications</h3><div class="value">{verify_requests}</div></div>
        <div class="card"><h3>Humans (Passed)</h3><div class="value" style="color:#27c93f;">{verify_success}</div></div>
        <div class="card"><h3>Step-Up / Fallback</h3><div class="value" style="color:#ffbd2e;">{step_up_count}</div></div>
        <div class="card"><h3>Bots (Blocked)</h3><div class="value" style="color:#ff5f56;">{verify_failed}</div></div>
        <div class="card"><h3>Rate Limited</h3><div class="value" style="color:#f59e0b;">{rate_limited}</div></div>
    </div>

    <div class="panel">
        <h2 style="margin-top:0;color:#00f3ff;font-size:1.1rem;">Federated Threat Score Distribution (0.0 = Bot, 1.0 = Human)</h2>
        <div id="scoreBars" class="bars"></div>
    </div>

    <div class="panel">
        <h2 style="margin-top:0;color:#00f3ff;font-size:1.1rem;">Recent Threat Intelligence (Last 100)</h2>
        <div style="overflow-x:auto;">
            <table>
                <thead>
                    <tr><th>Time (UTC)</th><th>Source Node</th><th>Cluster Signature</th><th>Score</th></tr>
                </thead>
                <tbody id="intelTable"></tbody>
            </table>
        </div>
    </div>

    <script>
        const chartData = {chart_data};
        const records = {records_json};
        const labels = ['0.0-0.1','0.1-0.2','0.2-0.3','0.3-0.4','0.4-0.5','0.5-0.6','0.6-0.7','0.7-0.8','0.8-0.9','0.9-1.0'];
        const maxVal = Math.max(1, ...chartData);
        const barsEl = document.getElementById('scoreBars');
        chartData.forEach((count, i) => {{
            const col = document.createElement('div');
            col.className = 'bar-col';
            const cnt = document.createElement('div');
            cnt.className = 'bar-count';
            cnt.textContent = String(count);
            const fill = document.createElement('div');
            fill.className = 'bar-fill';
            fill.style.height = Math.max(2, Math.round((count / maxVal) * 105)) + 'px';
            const lbl = document.createElement('div');
            lbl.className = 'bar-label';
            lbl.textContent = labels[i];
            col.appendChild(cnt);
            col.appendChild(fill);
            col.appendChild(lbl);
            barsEl.appendChild(col);
        }});

        const tbody = document.getElementById('intelTable');
        records.forEach(r => {{
            const tr = document.createElement('tr');
            const tdDate = document.createElement('td');
            const tsMs = r.timestamp > 1e12 ? r.timestamp : r.timestamp * 1000;
            tdDate.textContent = new Date(tsMs).toISOString();
            tr.appendChild(tdDate);

            const tdNode = document.createElement('td');
            tdNode.textContent = r.source_node;
            tr.appendChild(tdNode);

            const tdSig = document.createElement('td');
            tdSig.style.fontFamily = 'monospace';
            tdSig.style.color = '#9ca3af';
            tdSig.textContent = r.anonymized_signature.substring(0, 16) + '...';
            tr.appendChild(tdSig);

            const tdScore = document.createElement('td');
            tdScore.className = r.score < 0.7 ? 'bot-score' : 'human-score';
            tdScore.textContent = r.score.toFixed(2);
            tr.appendChild(tdScore);

            tbody.appendChild(tr);
        }});
    </script>
</body>
</html>"#,
        active_kid = active_kid,
        store_backend = store_backend,
        p50_ms = p50_ms,
        p95_ms = p95_ms,
        p99_ms = p99_ms,
        shadow_agreement_pct = shadow_agreement_pct,
        uptime = uptime_secs,
        total_requests = total_requests,
        verify_requests = verify_requests,
        verify_success = verify_success,
        step_up_count = step_up_count,
        verify_failed = verify_failed,
        rate_limited = rate_limited,
        chart_data = chart_data,
        records_json = records_json,
    );

    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .insert_header(("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"))
        .body(html)
}
