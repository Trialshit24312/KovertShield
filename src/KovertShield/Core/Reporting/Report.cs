using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using KovertShield.Core.Guard;
using KovertShield.Core.Scanning;
using KovertShield.Core.Security;

namespace KovertShield.Core.Reporting;

/// <summary>Everything a report covers, gathered once and written as HTML, JSON or CSV.</summary>
public sealed record ReportData(
    DateTime GeneratedUtc, DateTime FromUtc, DateTime ToUtc, string Computer, string AppVersion, string Engine, string IntelUpdated,
    IReadOnlyList<Incident> Incidents, IReadOnlyList<Detection> Detections, IReadOnlyList<IntelSourceStatus> Sources,
    IReadOnlyList<NetRecord> FlaggedConnections, GuardMetricsDto? GuardMetrics, string ProtectionSummary);

/// <summary>
/// Writes reports. All text comes from files, programs and web sites an attacker may have named, so HTML output is
/// encoded everywhere and CSV cells that a spreadsheet would run as a formula are made inert.
/// </summary>
public static class ReportWriter
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static string Json(ReportData r) => JsonSerializer.Serialize(new
    {
        generated = r.GeneratedUtc,
        period = new { from = r.FromUtc, to = r.ToUtc },
        computer = r.Computer,
        app = r.AppVersion,
        engine = r.Engine,
        intelUpdated = r.IntelUpdated,
        protection = r.ProtectionSummary,
        guardMetrics = r.GuardMetrics,
        incidents = r.Incidents.Select(i => new
        {
            i.Id, i.Title, severity = i.Severity, confidence = i.Confidence, status = i.Status, first = i.First, last = i.Last,
            paths = i.Paths, hashes = i.Hashes, vault = i.VaultIds,
            timeline = i.Timeline.Select(t => new { t.Time, kind = t.Kind, t.Title, t.Detail }),
        }),
        detections = r.Detections,
        intelSources = r.Sources.Select(s => new
        {
            s.Source.Id, s.Source.Name, s.Source.License, s.Source.Url, reliability = s.Source.Reliability, s.Source.Expiry,
            s.Indicators, s.Fresh, s.ExpiringSoon, s.Expired, s.UpdatedUtc,
        }),
        flaggedConnections = r.FlaggedConnections,
    }, JsonOpts);

    /// <summary>One row per detection, for spreadsheets.</summary>
    public static string Csv(ReportData r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("time_utc,source,category,severity,confidence,score,title,path,sha256,action,engine,latency_ms,evidence");
        foreach (var d in r.Detections.OrderBy(d => d.Time))
            sb.AppendLine(string.Join(",", new[]
            {
                d.Time.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss"), d.Source, d.Category, d.Severity.ToString(), d.Confidence.ToString(),
                d.Score.ToString(), d.Title, d.Path ?? "", d.Sha256 ?? "", d.Action, d.Engine, d.LatencyMs?.ToString() ?? "", string.Join(" | ", d.Evidence),
            }.Select(CsvCell)));
        return sb.ToString();
    }

    /// <summary>Quotes a cell and stops spreadsheets from treating it as a formula (=, +, -, @, tab, CR).</summary>
    public static string CsvCell(string? s)
    {
        s ??= "";
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r') s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    private static string SevClass(Severity s) => s switch
    {
        Severity.Critical => "crit", Severity.High => "high", Severity.Medium => "med", _ => "low",
    };

    /// <summary>A self-contained page (no scripts, no external files) that prints cleanly to PDF.</summary>
    public static string Html(ReportData r)
    {
        var sb = new StringBuilder();
        string L(DateTime t) => H(t.ToLocalTime().ToString("MMM d, yyyy h:mm tt"));
        sb.Append("""
            <!DOCTYPE html>
            <html lang="en"><head><meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Kovert Shield security report</title>
            <style>
            :root{--fg:#1b1d26;--muted:#5d6273;--line:#e3e5ec;--card:#f7f8fb;--crit:#c62a3a;--high:#d9701a;--med:#b38a00;--low:#4a7bd0;--ok:#1d8a52}
            *{box-sizing:border-box}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--fg);margin:0;padding:32px;max-width:1040px;margin:auto}
            h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
            h3{font-size:15px;margin:0}.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:14px}
            .stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}.stat b{display:block;font-size:22px}
            table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
            th{color:var(--muted);font-weight:600}.chip{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;font-weight:700;color:#fff}
            .crit{background:var(--crit)}.high{background:var(--high)}.med{background:var(--med)}.low{background:var(--low)}.ok{background:var(--ok)}
            .inc{border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:12px 0;break-inside:avoid}
            .tl{margin:10px 0 0;padding:0;list-style:none;border-left:2px solid var(--line)}.tl li{padding:3px 0 3px 12px;position:relative}
            .tl li:before{content:"";position:absolute;left:-6px;top:10px;width:10px;height:10px;border-radius:50%;background:var(--line)}
            .tl .Detection:before{background:var(--crit)}.tl .Action:before{background:var(--ok)}.tl .Backup:before{background:var(--low)}.tl .Network:before{background:var(--high)}
            code{font:12px Consolas,monospace;word-break:break-all}@media print{body{padding:0}a{color:inherit}}
            </style></head><body>
            """);
        sb.Append($"<h1>Kovert Shield security report</h1><div class=muted>{H(r.Computer)} · {L(r.FromUtc)} – {L(r.ToUtc)} · generated {L(r.GeneratedUtc)}</div>");
        sb.Append($"<div class=muted>Kovert Shield {H(r.AppVersion)} · engine {H(r.Engine)} · intel updated {H(r.IntelUpdated)}</div>");

        var open = r.Incidents.Count(i => i.Status == IncidentStatus.NeedsReview);
        sb.Append("<div class=grid>");
        Stat("Incidents", r.Incidents.Count.ToString());
        Stat("Need review", open.ToString());
        Stat("Contained", r.Incidents.Count(i => i.Status == IncidentStatus.Contained).ToString());
        Stat("Detections", r.Detections.Count.ToString());
        Stat("Critical / high", r.Detections.Count(d => d.Severity >= Severity.High).ToString());
        Stat("Confirmed matches", r.Detections.Count(d => d.Confidence == Confidence.Confirmed).ToString());
        sb.Append("</div>");
        sb.Append($"<p>{H(r.ProtectionSummary)}</p>");
        if (r.GuardMetrics is { } m && m.Files.Samples > 0)
            sb.Append($"<p class=muted>Kovert Guard response: {H(Guard.GuardMetrics.Describe(m))}. Repeats merged: {m.Suppressed:N0}; files skipped in bursts: {m.Dropped:N0}.</p>");

        sb.Append("<h2>Incidents</h2>");
        if (r.Incidents.Count == 0) sb.Append("<p class=muted>Nothing found in this period.</p>");
        foreach (var i in r.Incidents)
        {
            sb.Append($"<div class=inc><span class=\"chip {SevClass(i.Severity)}\">{H(i.Severity.ToString().ToUpperInvariant())}</span> ");
            sb.Append($"<span class=\"chip {(i.Status == IncidentStatus.Contained ? "ok" : "low")}\">{H(i.StatusText)}</span>");
            sb.Append($"<h3 style=\"margin-top:6px\">{H(i.Title)}</h3><div class=muted>{H(i.WhenText)} · {H(i.Confidence.ToString())} confidence · {Fmt.Count(i.Detections.Count, "detection")}</div>");
            foreach (var p in i.Paths) sb.Append($"<div><code>{H(p)}</code></div>");
            foreach (var h in i.Hashes) sb.Append($"<div class=muted>SHA-256 <code>{H(h)}</code></div>");
            var reasons = i.Reasons.ToList();
            if (reasons.Count > 0) sb.Append("<ul>" + string.Concat(reasons.Select(x => $"<li>{H(x)}</li>")) + "</ul>");
            sb.Append("<ul class=tl>");
            foreach (var t in i.Timeline)
                sb.Append($"<li class=\"{t.Kind}\"><b>{H(t.TimeText)}</b> · {H(t.KindText)} — {H(t.Title)}{(t.Detail is null ? "" : $"<div class=muted>{H(t.Detail)}</div>")}</li>");
            sb.Append("</ul></div>");
        }

        if (r.FlaggedConnections.Count > 0)
        {
            sb.Append("<h2>Connections to listed servers</h2><table><tr><th>Program</th><th>Server</th><th>Seen</th><th>Listed as</th></tr>");
            foreach (var n in r.FlaggedConnections)
                sb.Append($"<tr><td><code>{H(n.Program)}</code></td><td>{H(n.RemoteIp)}:{n.RemotePort}</td><td>{L(n.FirstSeenUtc)} – {L(n.LastSeenUtc)}</td><td>{H(n.Flag)}</td></tr>");
            sb.Append("</table>");
        }

        sb.Append("<h2>All detections</h2><table><tr><th>Time</th><th>Severity</th><th>Confidence</th><th>What</th><th>Action</th></tr>");
        foreach (var d in r.Detections.OrderByDescending(d => d.Time))
            sb.Append($"<tr><td>{L(d.Time)}</td><td><span class=\"chip {SevClass(d.Severity)}\">{H(d.Severity.ToString())}</span></td><td>{H(d.Confidence.ToString())}</td>" +
                      $"<td>{H(d.Title)}{(d.Path is null ? "" : $"<div><code>{H(d.Path)}</code></div>")}</td><td>{H(d.Action)}</td></tr>");
        sb.Append("</table>");

        sb.Append("<h2>Intel sources</h2><table><tr><th>Source</th><th>Reliability</th><th>Indicators</th><th>Expiry</th><th>Licence</th></tr>");
        foreach (var s in r.Sources)
            sb.Append($"<tr><td><b>{H(s.Source.Name)}</b><div class=muted>{H(s.Source.Provides)}</div></td><td>{H(s.ReliabilityText)}</td><td>{H(s.FreshnessText)}</td><td>{H(s.Source.Expiry)}</td><td>{H(s.Source.License)}</td></tr>");
        sb.Append("</table>");
        sb.Append("<p class=muted>Confidence: <b>Confirmed</b> = matched a known sample, a curated server list or Microsoft Defender's verdict; <b>High/Medium/Low</b> = how strongly the behaviour and file signals point to malware. " +
                  "Severity says how much harm it could do. This report was written by Kovert Shield on this PC; nothing was sent anywhere.</p>");
        sb.Append("</body></html>");
        return sb.ToString();

        void Stat(string label, string value) => sb.Append($"<div class=stat><b>{H(value)}</b><span class=muted>{H(label)}</span></div>");
    }
}
