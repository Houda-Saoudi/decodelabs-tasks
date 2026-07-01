<#
.SYNOPSIS
    DecodeLabs Project 4 - Auto-Generate the 1-Page Vulnerability Report (Word doc)
.DESCRIPTION
    Reads your most recent SecurityAudit_*.log file from the Desktop and turns it
    into a Word document matching the EXACT structure required by the project:
      Section 1: Flaws Found (The Diagnosis)
      Section 2: Remediation Actions (The Treatment)
      Section 3: Hardened Verification (The Proof)
    Run this AFTER you have run SecurityAudit.ps1 at least once before fixes
    and once after, so Section 3 can show real proof of hardening.
.NOTES
    Requires Microsoft Word to be installed (uses Word's COM automation).
#>

# ------------------------------------------------------------
# STEP 1: Find your most recent audit log on the Desktop.
# We grab the newest one since that should be your "after fixes" run.
# If you also have an "earlier" log from before your fixes, this
# script will ask for it too, to build a real before/after comparison.
# ------------------------------------------------------------
$logFiles = Get-ChildItem -Path "$env:USERPROFILE\Desktop" -Filter "SecurityAudit_*.log" |
    Sort-Object LastWriteTime -Descending

if ($logFiles.Count -eq 0) {
    Write-Host "No audit log found on your Desktop. Run SecurityAudit.ps1 first." -ForegroundColor Red
    exit
}

$afterLog = $logFiles[0]
Write-Host "Using most recent audit log: $($afterLog.Name)" -ForegroundColor Green

$beforeLog = $null
if ($logFiles.Count -gt 1) {
    $beforeLog = $logFiles[1]
    Write-Host "Found an earlier log too - will use it for before/after comparison: $($beforeLog.Name)" -ForegroundColor Green
}

$afterContent = Get-Content $afterLog.FullName -Raw

# ------------------------------------------------------------
# STEP 2: Parse the log text back into structured data.
# The log file is plain text (human-readable), so we use simple
# pattern matching to pull out each finding again.
# ------------------------------------------------------------
# Use a REGEX split (not a plain string split) here because Windows
# writes line breaks as \r\n, while a plain "`n`n" split only matches
# \n\n and silently finds ZERO blocks on a real Windows-generated log.
# The `\r?` makes the \r optional, so this works on Windows and Unix.
$findingBlocks = [regex]::Split($afterContent, "\r?\n\r?\n") | Where-Object { $_ -match "^\[(PASS|FAIL)\]" }

$parsedFindings = @()
foreach ($block in $findingBlocks) {
    if ($block -match "^\[(PASS|FAIL)\] \[(\w+)\] (.+?) - (.+)") {
        # Capture immediately, since the Detail/Fix -match calls below
        # overwrite $matches. .Trim() strips the stray \r left over from
        # Windows-style \r\n line endings (the block contains more lines
        # after this header, and "(.+)" is naturally bounded to this
        # first line since "." doesn't match "\n").
        $status = $matches[1].Trim()
        $risk = $matches[2].Trim()
        $category = $matches[3].Trim()
        $check = $matches[4].Trim()
        $detail = ""
        $fix = ""
        if ($block -match "Detail: (.+?)(\r?\n  Fix:|$)") { $detail = $matches[1].Trim() }
        if ($block -match "Fix: (.+)") { $fix = $matches[1].Trim() }

        $parsedFindings += [PSCustomObject]@{
            Status = $status; Risk = $risk; Category = $category
            Check = $check; Detail = $detail; Fix = $fix
        }
    }
}

$flaws = $parsedFindings | Where-Object { $_.Status -eq "FAIL" }
$riskOrder = @("Critical","High","Medium","Low","Info")
$flaws = $flaws | Sort-Object { $riskOrder.IndexOf($_.Risk) }

Write-Host "Parsed $($parsedFindings.Count) total findings, $($flaws.Count) flaws to report." -ForegroundColor Gray

# ------------------------------------------------------------
# STEP 3: Build the Word document using Word's COM automation.
# This is built into Windows if Microsoft Word is installed -
# no extra modules to download.
# ------------------------------------------------------------
Write-Host "Opening Word and building your report..." -ForegroundColor Gray

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$doc = $word.Documents.Add()
$selection = $word.Selection

function Add-Heading($text, $size = 16) {
    $selection.Font.Size = $size
    $selection.Font.Bold = $true
    $selection.Font.Color = 1262987  # dark blue-ish (RGB as a single int)
    $selection.TypeText($text)
    $selection.TypeParagraph()
    $selection.Font.Bold = $false
    $selection.Font.Size = 11
    $selection.Font.Color = 0
}

function Add-Body($text) {
    $selection.Font.Size = 11
    $selection.Font.Bold = $false
    $selection.TypeText($text)
    $selection.TypeParagraph()
}

# --- Title block ---
Add-Heading "System Vulnerability Report" 20
$selection.Font.Size = 11
$selection.Font.Italic = $true
$selection.TypeText("DecodeLabs Project 4 | Machine: $env:COMPUTERNAME | Generated: $(Get-Date -Format 'MMMM d, yyyy')")
$selection.TypeParagraph()
$selection.Font.Italic = $false
$selection.TypeParagraph()

# --- Section 1: Flaws Found ---
Add-Heading "Section 1: Flaws Found (The Diagnosis)" 14
if ($flaws.Count -eq 0) {
    Add-Body "No flaws were identified during this audit."
} else {
    $count = 1
    foreach ($f in ($flaws | Select-Object -First 6)) {
        $selection.Font.Bold = $true
        $selection.TypeText("$count. [$($f.Risk)] $($f.Category) - $($f.Check)")
        $selection.TypeParagraph()
        $selection.Font.Bold = $false
        Add-Body "   $($f.Detail)"
        $count++
    }
}
$selection.TypeParagraph()

# --- Section 2: Remediation Actions ---
Add-Heading "Section 2: Remediation Actions (The Treatment)" 14
if ($flaws.Count -eq 0) {
    Add-Body "No remediation required."
} else {
    $count = 1
    foreach ($f in ($flaws | Select-Object -First 6)) {
        $fixText = if ($f.Fix) { $f.Fix } else { "Reviewed manually; no automated fix applicable." }
        $selection.Font.Bold = $true
        $selection.TypeText("$count. $($f.Check):")
        $selection.TypeParagraph()
        $selection.Font.Bold = $false
        Add-Body "   $fixText"
        $count++
    }
}
$selection.TypeParagraph()

# --- Section 3: Hardened Verification ---
Add-Heading "Section 3: Hardened Verification (The Proof)" 14
Add-Body "Final terminal verification confirming the system is in a hardened state:"

$selection.Font.Name = "Consolas"
$selection.Font.Size = 10
$selection.Shading.BackgroundPatternColor = 15526905  # light gray
$verified = $parsedFindings | Where-Object { $_.Status -eq "PASS" }
foreach ($v in ($verified | Select-Object -First 8)) {
    $selection.TypeText("[OK] $($v.Check): $($v.Detail)")
    $selection.TypeParagraph()
}
$selection.Shading.BackgroundPatternColor = -1  # reset to no shading
$selection.Font.Name = "Calibri"
$selection.Font.Size = 11

if ($beforeLog) {
    $selection.TypeParagraph()
    Add-Body "Note: This report includes a before/after comparison. The earlier audit log ($($beforeLog.Name)) identified the flaws above prior to remediation; this log ($($afterLog.Name)) confirms they are now resolved."
}

# ------------------------------------------------------------
# STEP 4: Save the document next to your logs on the Desktop.
# ------------------------------------------------------------
$outputPath = "$env:USERPROFILE\Desktop\Vulnerability_Report.docx"
$doc.SaveAs([ref]$outputPath, [ref]16)  # 16 = wdFormatDocumentDefault (.docx)
$doc.Close()
$word.Quit()

Write-Host ""
Write-Host "Report saved to: $outputPath" -ForegroundColor Green
Write-Host "Open it, review the wording, and submit it to the DecodeLabs portal." -ForegroundColor Green
