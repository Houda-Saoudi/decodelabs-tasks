<#
.SYNOPSIS
    DecodeLabs Project 4 - Generate the Security Audit Website (multi-section dashboard)
.DESCRIPTION
    Reads your most recent SecurityAudit_*.log file (and an earlier one too, if it
    exists, for before/after comparison) and builds a single-file, multi-section
    website: Overview, Findings, Security Advisor, and About. Opens automatically
    in your browser. No server, no install - it's one HTML file with built-in
    navigation between sections.
.NOTES
    No internet connection or API key required to BUILD this dashboard - it just
    reads the log file SecurityAudit.ps1 already saved (which may itself have used
    the AI advisor or the offline one - either way, the insights are already saved
    in the log text by the time this script runs).
#>

# ------------------------------------------------------------
# STEP 1: Find and parse audit logs.
# ------------------------------------------------------------
$logFiles = Get-ChildItem -Path "$env:USERPROFILE\Desktop" -Filter "SecurityAudit_*.log" |
    Sort-Object LastWriteTime -Descending

if ($logFiles.Count -eq 0) {
    Write-Host "No audit log found on your Desktop. Run SecurityAudit.ps1 (or RunAudit.bat) first." -ForegroundColor Red
    exit
}

$afterLog = $logFiles[0]
$beforeLog = if ($logFiles.Count -gt 1) { $logFiles[1] } else { $null }
Write-Host "Building website from: $($afterLog.Name)" -ForegroundColor Green
if ($beforeLog) { Write-Host "Before/after comparison available using: $($beforeLog.Name)" -ForegroundColor Green }

# Parses one log file's raw text into: score, grade, findings list, advisor insights.
function Parse-AuditLog($rawText) {
    $scoreMatch = [regex]::Match($rawText, "Overall Score:\s*(\d+)/100\s*\(Grade\s*(\w)\)")
    $score = if ($scoreMatch.Success) { [int]$scoreMatch.Groups[1].Value } else { 0 }
    $grade = if ($scoreMatch.Success) { $scoreMatch.Groups[2].Value } else { "?" }

    # Split on a blank line between findings. We use a REGEX split here
    # (not a plain string split) because Windows writes line breaks as
    # \r\n (carriage return + line feed), while a plain "`n`n" split
    # only matches \n\n (unix-style) and silently finds ZERO blocks on
    # a real Windows-generated log file. The `\r?` makes the \r optional
    # so this works correctly on both Windows and Unix-style line endings.
    $findingBlocks = [regex]::Split($rawText, "\r?\n\r?\n") | Where-Object { $_ -match "^\[(PASS|FAIL)\]" }
    $findings = @()
    foreach ($block in $findingBlocks) {
        if ($block -match "^\[(PASS|FAIL)\] \[(\w+)\] (.+?) - (.+)") {
            # Capture all 4 header fields into local variables RIGHT AWAY.
            # This matters because the Detail/Fix -match calls below
            # overwrite PowerShell's automatic $matches variable - if we
            # waited and referenced $matches[1..4] after those calls, we'd
            # get the WRONG values (from the Detail/Fix match instead of
            # the header match). .Trim() also strips the stray \r left
            # over from Windows-style \r\n line endings.
            $statusVal = $matches[1].Trim()
            $riskVal = $matches[2].Trim()
            $categoryVal = $matches[3].Trim()
            $checkName = $matches[4].Trim()

            $detail = ""
            $fix = ""
            if ($block -match "Detail: (.+?)(\r?\n  Fix:|$)") { $detail = $matches[1].Trim() }
            if ($block -match "Fix: (.+)") { $fix = $matches[1].Trim() }
            $findings += [PSCustomObject]@{
                Status = $statusVal; Risk = $riskVal
                Category = $categoryVal; Check = $checkName; Detail = $detail; Fix = $fix
            }
        }
    }

    $advisorLines = [regex]::Matches($rawText, "ADVISOR: (.+)") | ForEach-Object { $_.Groups[1].Value }
    $advisorSourceMatch = [regex]::Match($rawText, "SECURITY ADVISOR INSIGHTS \(Source: (.+?)\)")
    $advisorSource = if ($advisorSourceMatch.Success) { $advisorSourceMatch.Groups[1].Value } else { "not available" }

    return [PSCustomObject]@{
        Score = $score; Grade = $grade; Findings = $findings
        AdvisorInsights = $advisorLines; AdvisorSource = $advisorSource
    }
}

$after = Parse-AuditLog (Get-Content $afterLog.FullName -Raw)
$before = if ($beforeLog) { Parse-AuditLog (Get-Content $beforeLog.FullName -Raw) } else { $null }

$fails = $after.Findings | Where-Object { $_.Status -eq "FAIL" }
$riskOrder = @("Critical","High","Medium","Low","Info")
$fails = $fails | Sort-Object { $riskOrder.IndexOf($_.Risk) }

$categories = @("Identity", "Patch Management", "Human Perimeter", "Network/Endpoint")
$categoryStats = foreach ($cat in $categories) {
    $catFindings = $after.Findings | Where-Object { $_.Category -eq $cat }
    $catFails = $catFindings | Where-Object { $_.Status -eq "FAIL" }
    [PSCustomObject]@{ Name = $cat; Total = $catFindings.Count; Fails = $catFails.Count }
}

# ------------------------------------------------------------
# STEP 2: Build each HTML fragment.
# ------------------------------------------------------------
$circumference = 502.4
$filledLength = [math]::Round(($after.Score / 100) * $circumference, 1)
$gradeColor = switch ($after.Grade) {
    "A" { "#3FB950" }; "B" { "#3FB950" }; "C" { "#F5A623" }; "D" { "#F5A623" }; default { "#E5484D" }
}

$domainCardsHtml = ""
foreach ($cat in $categoryStats) {
    $statusColor = if ($cat.Fails -eq 0) { "#3FB950" } elseif ($cat.Fails -le 1) { "#F5A623" } else { "#E5484D" }
    $statusText = if ($cat.Fails -eq 0) { "CLEAR" } else { "$($cat.Fails) ISSUE$(if($cat.Fails -gt 1){'S'})" }
    $pct = if ($cat.Total -gt 0) { [math]::Round((($cat.Total - $cat.Fails) / $cat.Total) * 100) } else { 100 }
    $domainCardsHtml += @"
    <div class="domain-card">
      <div class="domain-name">$($cat.Name)</div>
      <div class="domain-status" style="color: $statusColor;">$statusText</div>
      <div class="domain-bar-track"><div class="domain-bar-fill" style="width: $pct%; background: $statusColor;"></div></div>
    </div>
"@
}

# Before/after comparison panel - only shown if a "before" log actually exists.
$comparisonHtml = ""
if ($before) {
    $delta = $after.Score - $before.Score
    $deltaText = if ($delta -gt 0) { "+$delta" } else { "$delta" }
    $deltaColor = if ($delta -gt 0) { "#3FB950" } elseif ($delta -lt 0) { "#E5484D" } else { "#8B98A9" }
    $comparisonHtml = @"
    <div class="compare-panel">
      <div class="compare-col">
        <div class="compare-label">BEFORE</div>
        <div class="compare-score">$($before.Score)</div>
        <div class="compare-grade">Grade $($before.Grade)</div>
      </div>
      <div class="compare-arrow" style="color: $deltaColor;">&rarr; $deltaText</div>
      <div class="compare-col">
        <div class="compare-label">AFTER</div>
        <div class="compare-score" style="color: $gradeColor;">$($after.Score)</div>
        <div class="compare-grade">Grade $($after.Grade)</div>
      </div>
    </div>
"@
}

$findingsHtml = ""
if ($fails.Count -eq 0) {
    $findingsHtml = '<div class="no-findings">No open findings. This machine is in excellent shape.</div>'
} else {
    foreach ($f in $fails) {
        $riskColor = switch ($f.Risk) {
            "Critical" { "#E5484D" }; "High" { "#F5A623" }; "Medium" { "#E8C547" }; default { "#8B98A9" }
        }
        $fixHtml = if ($f.Fix) { "<div class=`"finding-fix`"><span class=`"fix-label`">FIX:</span> $($f.Fix)</div>" } else { "" }
        $findingsHtml += @"
    <div class="finding-row">
      <span class="risk-pill" style="background: $riskColor;">$($f.Risk.ToUpper())</span>
      <div class="finding-text">
        <div class="finding-title">$($f.Category) &mdash; $($f.Check)</div>
        <div class="finding-detail">$($f.Detail)</div>
        $fixHtml
      </div>
    </div>
"@
    }
}

# Advisor section - shows whichever insights ended up in the log (AI or offline).
$advisorHtml = ""
if ($after.AdvisorInsights.Count -eq 0) {
    $advisorHtml = '<div class="no-findings">No advisor insights were saved in this log.</div>'
} else {
    foreach ($insight in $after.AdvisorInsights) {
        $advisorHtml += "<div class=`"advisor-card`">$insight</div>`n"
    }
}
$isLiveAI = $after.AdvisorSource -match "Gemini"
$sourceBadgeColor = if ($isLiveAI) { "#3DDCC9" } else { "#8B98A9" }
$sourceBadgeText = if ($isLiveAI) { "LIVE AI - GOOGLE GEMINI" } else { "OFFLINE RULE-BASED ENGINE" }

# ------------------------------------------------------------
# STEP 3: Assemble the full single-file website.
# Sections are just <div>s toggled by a few lines of plain JS -
# no frameworks, no build step, no server. One file, works
# anywhere, opens by double-clicking.
# ------------------------------------------------------------
$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Audit - $env:COMPUTERNAME</title>
<style>
  :root {
    --bg: #0B1320; --panel: #111B2E; --grid-line: #1C2740;
    --accent: #3DDCC9; --text-primary: #E8EDF5; --text-muted: #8B98A9;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    background-image: linear-gradient(var(--grid-line) 1px, transparent 1px),
      linear-gradient(90deg, var(--grid-line) 1px, transparent 1px);
    background-size: 32px 32px;
    color: var(--text-primary);
    font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    min-height: 100vh;
    display: flex;
  }
  /* --- Sidebar navigation --- */
  .sidebar {
    width: 220px; flex-shrink: 0; background: var(--panel);
    border-right: 1px solid var(--grid-line); padding: 24px 16px;
    position: sticky; top: 0; height: 100vh;
  }
  .sidebar-brand {
    font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px;
    letter-spacing: 0.1em; color: var(--accent); text-transform: uppercase;
    margin-bottom: 28px; line-height: 1.5;
  }
  .nav-item {
    display: block; padding: 10px 14px; border-radius: 8px; margin-bottom: 4px;
    color: var(--text-muted); font-size: 14px; font-weight: 600; cursor: pointer;
    transition: background 0.15s, color 0.15s;
  }
  .nav-item:hover { background: rgba(61, 220, 201, 0.08); color: var(--text-primary); }
  .nav-item.active { background: rgba(61, 220, 201, 0.12); color: var(--accent); }
  .main { flex: 1; padding: 40px; max-width: 880px; }
  .section { display: none; }
  .section.active { display: block; animation: fadeIn 0.25s ease; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }
  h1 { font-size: 26px; font-weight: 700; margin-bottom: 4px; }
  .subtitle { color: var(--text-muted); font-size: 13px; margin-bottom: 28px; font-family: 'JetBrains Mono', 'Consolas', monospace; }
  .hero { display: flex; align-items: center; gap: 32px; background: var(--panel); border: 1px solid var(--grid-line); border-radius: 16px; padding: 28px; margin-bottom: 24px; }
  .gauge-wrap { position: relative; width: 160px; height: 160px; flex-shrink: 0; }
  .gauge-wrap svg { transform: rotate(-90deg); }
  .gauge-track { fill: none; stroke: var(--grid-line); stroke-width: 14; }
  .gauge-fill { fill: none; stroke: $gradeColor; stroke-width: 14; stroke-linecap: round; stroke-dasharray: $filledLength $circumference; }
  .gauge-label { position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); text-align: center; }
  .gauge-score { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 36px; font-weight: 700; color: $gradeColor; }
  .gauge-grade { font-size: 12px; color: var(--text-muted); letter-spacing: 0.06em; margin-top: 2px; }
  .hero-text h2 { font-size: 17px; margin-bottom: 8px; }
  .hero-text p { color: var(--text-muted); font-size: 13px; line-height: 1.6; }
  .section-label { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px; letter-spacing: 0.1em; color: var(--accent); text-transform: uppercase; margin: 24px 0 12px; }
  .domain-grid { display: flex; flex-wrap: wrap; gap: 14px; }
  .domain-card { background: var(--panel); border: 1px solid var(--grid-line); border-radius: 12px; padding: 16px; flex: 1 1 180px; min-width: 160px; }
  .domain-name { font-size: 12px; color: var(--text-muted); margin-bottom: 8px; min-height: 32px; }
  .domain-status { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 13px; font-weight: 700; margin-bottom: 10px; }
  .domain-bar-track { height: 5px; background: var(--grid-line); border-radius: 3px; overflow: hidden; }
  .domain-bar-fill { height: 100%; border-radius: 3px; }
  .compare-panel { display: flex; align-items: center; justify-content: center; gap: 28px; background: var(--panel); border: 1px solid var(--grid-line); border-radius: 16px; padding: 28px; margin-top: 8px; }
  .compare-col { text-align: center; }
  .compare-label { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px; color: var(--text-muted); letter-spacing: 0.08em; margin-bottom: 4px; }
  .compare-score { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 32px; font-weight: 700; }
  .compare-grade { font-size: 12px; color: var(--text-muted); }
  .compare-arrow { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 18px; font-weight: 700; }
  .findings-panel { background: var(--panel); border: 1px solid var(--grid-line); border-radius: 16px; padding: 8px; }
  .finding-row { display: flex; gap: 14px; align-items: flex-start; padding: 16px; border-bottom: 1px solid var(--grid-line); }
  .finding-row:last-child { border-bottom: none; }
  .risk-pill { font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px; font-weight: 700; color: #0B1320; padding: 4px 10px; border-radius: 6px; white-space: nowrap; margin-top: 2px; }
  .finding-title { font-size: 14px; font-weight: 600; margin-bottom: 4px; margin-left: 2px; }
  .finding-detail { font-size: 13px; color: var(--text-muted); line-height: 1.5; margin-left: 2px; }
  .finding-fix { font-size: 13px; color: var(--text-primary); line-height: 1.5; margin: 8px 2px 0; padding: 8px 10px; background: rgba(61,220,201,0.06); border-left: 2px solid var(--accent); border-radius: 4px; }
  .fix-label { color: var(--accent); font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px; font-weight: 700; }
  .no-findings { padding: 28px; text-align: center; color: #3FB950; font-size: 14px; }
  .source-badge { display: inline-block; font-family: 'JetBrains Mono', 'Consolas', monospace; font-size: 11px; font-weight: 700; letter-spacing: 0.05em; padding: 5px 12px; border-radius: 6px; margin-bottom: 18px; color: #0B1320; background: $sourceBadgeColor; }
  .advisor-card { background: var(--panel); border: 1px solid var(--grid-line); border-left: 3px solid var(--accent); border-radius: 10px; padding: 16px 18px; margin-bottom: 12px; font-size: 14px; line-height: 1.6; }
  .about-box { background: var(--panel); border: 1px solid var(--grid-line); border-radius: 16px; padding: 24px; font-size: 14px; line-height: 1.7; color: var(--text-muted); }
  .about-box strong { color: var(--text-primary); }
  .about-box ul { margin: 10px 0 10px 20px; }
  .footer { margin-top: 28px; text-align: center; font-size: 11px; color: var(--text-muted); font-family: 'JetBrains Mono', 'Consolas', monospace; }
  @media (max-width: 720px) {
    body { flex-direction: column; }
    .sidebar { width: 100%; height: auto; position: relative; display: flex; gap: 8px; overflow-x: auto; }
    .main { padding: 20px; }
    .hero { flex-direction: column; text-align: center; }
  }
</style>
</head>
<body>

  <div class="sidebar">
    <div class="sidebar-brand">DECODELABS<br>PROJECT 4 AUDIT</div>
    <div class="nav-item active" data-target="overview">Overview</div>
    <div class="nav-item" data-target="findings">Findings ($($fails.Count))</div>
    <div class="nav-item" data-target="advisor">Security Advisor</div>
    <div class="nav-item" data-target="about">About This Tool</div>
  </div>

  <div class="main">

    <div class="section active" id="overview">
      <div class="subtitle">$env:COMPUTERNAME &middot; $(Get-Date -Format "MMMM d, yyyy 'at' h:mm tt")</div>
      <h1>Security Overview</h1>
      <div class="hero" style="margin-top:20px;">
        <div class="gauge-wrap">
          <svg width="160" height="160" viewBox="0 0 180 180">
            <circle class="gauge-track" cx="90" cy="90" r="80"></circle>
            <circle class="gauge-fill" cx="90" cy="90" r="80"></circle>
          </svg>
          <div class="gauge-label">
            <div class="gauge-score">$($after.Score)</div>
            <div class="gauge-grade">GRADE $($after.Grade) &middot; /100</div>
          </div>
        </div>
        <div class="hero-text">
          <h2>Overall Security Posture</h2>
          <p>Reflects findings across all 4 checklist domains: Identity, Patch Management, Human Perimeter, and Network/Endpoint Hygiene.</p>
        </div>
      </div>
      <div class="section-label">Checklist Domains</div>
      <div class="domain-grid">$domainCardsHtml</div>
      $(if ($comparisonHtml) { "<div class=`"section-label`">Before / After</div>$comparisonHtml" })
    </div>

    <div class="section" id="findings">
      <h1>Open Findings</h1>
      <div class="subtitle">Risk-ranked, most severe first</div>
      <div class="findings-panel">$findingsHtml</div>
    </div>

    <div class="section" id="advisor">
      <h1>Security Advisor</h1>
      <div class="subtitle">Contextual analysis of finding combinations</div>
      <span class="source-badge">$sourceBadgeText</span>
      $advisorHtml
    </div>

    <div class="section" id="about">
      <h1>About This Tool</h1>
      <div class="subtitle">DecodeLabs Project 4 &mdash; System Vulnerability Checklist</div>
      <div class="about-box">
        <p><strong>What this audits:</strong> 4 domains required by the project brief &mdash; Identity (passwords/MFA), Patch Management (updates/antivirus/Shadow IT), Human Perimeter (Guest account/admin rights/screen lock), and Network/Endpoint Hygiene (firewall/disk encryption/open ports).</p>
        <ul>
          <li>All checks run locally on this machine &mdash; nothing is uploaded anywhere.</li>
          <li>Only the FAIL findings are sent to the AI advisor (if a Gemini API key is configured), to minimize what leaves the machine.</li>
          <li>The score (0-100) subtracts points by severity: Critical -25, High -15, Medium -8, Low -3.</li>
        </ul>
        <p style="margin-top:14px;">Generated locally from log file: <strong>$($afterLog.Name)</strong></p>
      </div>
    </div>

    <div class="footer">Generated locally &middot; no data leaves this machine except optional FAIL findings sent to the AI advisor</div>
  </div>

<script>
  document.querySelectorAll('.nav-item').forEach(function(item) {
    item.addEventListener('click', function() {
      document.querySelectorAll('.nav-item').forEach(function(i) { i.classList.remove('active'); });
      document.querySelectorAll('.section').forEach(function(s) { s.classList.remove('active'); });
      item.classList.add('active');
      document.getElementById(item.getAttribute('data-target')).classList.add('active');
    });
  });
</script>
</body>
</html>
"@

# ------------------------------------------------------------
# STEP 4: Save and open it.
# ------------------------------------------------------------
$outputPath = "$env:USERPROFILE\Desktop\Dashboard.html"
$html | Out-File -FilePath $outputPath -Encoding utf8

Write-Host ""
Write-Host "Website saved to: $outputPath" -ForegroundColor Green
Write-Host "Opening it in your default browser..." -ForegroundColor Gray
Start-Process $outputPath
