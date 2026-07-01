<#
.SYNOPSIS
    DecodeLabs Project 4 - System Vulnerability Checklist (Personal Machine Auditor)
.DESCRIPTION
    Audits this Windows machine across 4 domains (Identity, Patch Management,
    Human Perimeter, Network/Endpoint Hygiene), scores findings using a CVSS-style
    scale, and produces a timestamped proof log you can use in your Vulnerability Report.
.NOTES
    Author : You :)
    Run as : Administrator (right-click PowerShell -> "Run as Administrator")
#>

# ============================================================
#  SECTION 0: SETUP
#  Everything below sets up the "notepad" the script uses to
#  remember every problem it finds, so we can print a report
#  and save a log at the very end.
# ============================================================

# This array is the master list of every finding (good or bad).
# Each finding is a small object (like a labeled index card) with:
#   Category   -> which of the 4 checklist domains it belongs to
#   Check      -> what we tested
#   Status     -> PASS or FAIL
#   Risk       -> Critical / High / Medium / Low / Info
#   Detail     -> human-readable explanation
#   Fix        -> what to do if it FAILed
$Global:Findings = @()

# Small helper function: every check in this script calls this
# ONE function to record its result, instead of repeating print
# logic everywhere. This keeps the script consistent and easy to extend.
function Add-Finding {
    param(
        [string]$Category,
        [string]$Check,
        [ValidateSet("PASS","FAIL")][string]$Status,
        [ValidateSet("Critical","High","Medium","Low","Info")][string]$Risk,
        [string]$Detail,
        [string]$Fix = ""
    )
    $Global:Findings += [PSCustomObject]@{
        Category = $Category
        Check    = $Check
        Status   = $Status
        Risk     = $Risk
        Detail   = $Detail
        Fix      = $Fix
        Time     = Get-Date -Format "HH:mm:ss"
    }
}

# Prints a colored line to the terminal based on PASS/FAIL.
# Green = good, Red = bad. This is purely cosmetic but makes
# the audit easy to read at a glance (and demos well).
function Write-Result {
    param($Status, $Text)
    if ($Status -eq "PASS") {
        Write-Host "  [OK]   " -ForegroundColor Green -NoNewline
    } else {
        Write-Host "  [FAIL] " -ForegroundColor Red -NoNewline
    }
    Write-Host $Text
}

function Write-SectionHeader {
    param($Title)
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

# ASCII banner - purely for flair, makes the tool feel "real"
function Show-Banner {
    Write-Host @"

   _____ ______ _____    ___  _    _ ______ _____ _   _ ____ 
  / ____|  ____/ ____|  / _ \| |  | |  ____|  __ \| | | |  _ \
 | (___ | |__ | |      | |_| | |  | | |__  | |  | | | | | |_) |
  \___ \|  __|| |      |  _  | |  | |  __| | |  | | | | |  _ <
  ____) | |___| |____  | | | | |__| | |____| |__| | |_| | |_) |
 |_____/|______\_____| |_| |_|\____/|______|_____/ \___/|____/

        SYSTEM VULNERABILITY CHECKLIST  -  Personal Machine Audit
        DecodeLabs Project 4 | Blue Team Defense Framework
"@ -ForegroundColor Green
}

Show-Banner
Write-Host "Audit started: $(Get-Date)" -ForegroundColor Gray
Write-Host "Run as: $(whoami)" -ForegroundColor Gray

# ============================================================
#  CHECKLIST STEP 1: THE IDENTITY FRONT DOOR
#  (Slides page 7) - Passwords & MFA
#  Windows doesn't expose "is MFA enabled" via a simple command
#  for personal/local accounts, so we check the things we CAN
#  verify programmatically, and tell you what to check by hand
#  for the rest. That's normal in real audits - automation gets
#  you 80% of the way, human judgement finishes the job.
# ============================================================
function Test-Identity {
    Write-SectionHeader "STEP 1 / 4: IDENTITY FRONT DOOR (Passwords & MFA)"

    # --- Check 1.1: Local password policy ---
    # "net accounts" is a built-in Windows command that prints the
    # password policy for local accounts (min length, max age, etc).
    try {
        $netAccounts = net accounts
        $minLenLine = $netAccounts | Select-String "Minimum password length"
        $minLen = ($minLenLine -split "\s+")[-1]

        if ($minLen -match '^\d+$' -and [int]$minLen -ge 14) {
            Add-Finding -Category "Identity" -Check "Minimum Password Length" -Status "PASS" -Risk "Info" `
                -Detail "Minimum password length is $minLen characters (>= 14, meets NIST 800-63B guidance)."
            Write-Result "PASS" "Minimum password length: $minLen characters"
        } else {
            Add-Finding -Category "Identity" -Check "Minimum Password Length" -Status "FAIL" -Risk "High" `
                -Detail "Minimum password length is only $minLen characters. NIST 800-63B recommends a long passphrase (14+ chars) over complex short passwords." `
                -Fix "Run: net accounts /minpwlen:14   (must be run as Administrator)"
            Write-Result "FAIL" "Minimum password length: $minLen characters (recommend 14+)"
        }
    } catch {
        Write-Result "FAIL" "Could not read local password policy (try running as Administrator)."
    }

    # --- Check 1.2: Windows Hello / biometric or PIN sign-in (proxy for modern auth) ---
    # We can't directly query "is FIDO2 enabled" from PowerShell easily,
    # but we CAN check if Windows Hello is set up, which is the
    # phishing-resistant authenticator NIST 800-63B recommends.
    try {
        $helloKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WinBio\AccountInfo"
        $helloConfigured = Test-Path $helloKey
        if ($helloConfigured) {
            Add-Finding -Category "Identity" -Check "Modern Authenticator (Windows Hello)" -Status "PASS" -Risk "Info" `
                -Detail "Windows Hello biometric/PIN infrastructure is present on this device."
            Write-Result "PASS" "Windows Hello infrastructure detected"
        } else {
            Add-Finding -Category "Identity" -Check "Modern Authenticator (Windows Hello)" -Status "FAIL" -Risk "Medium" `
                -Detail "No Windows Hello configuration detected. Device may rely on weaker password-only or SMS-based sign-in." `
                -Fix "Go to Settings > Accounts > Sign-in options and set up Windows Hello (PIN, fingerprint, or face)."
            Write-Result "FAIL" "Windows Hello not detected - consider enabling PIN/biometric sign-in"
        }
    } catch {
        Write-Result "FAIL" "Could not check Windows Hello status."
    }

    # --- Check 1.3: Manual reminder for account-level MFA ---
    # This can't be checked by a local script (it lives on Microsoft/Google's
    # servers, not your PC), so we surface it as a reminder instead of
    # silently skipping it. Real audits flag "needs manual verification" items too.
    Add-Finding -Category "Identity" -Check "Account-Level MFA (Microsoft/Google account)" -Status "FAIL" -Risk "Info" `
        -Detail "Cannot be verified locally - requires manual check on account security settings online." `
        -Fix "Manually verify: go to account.microsoft.com (or your email provider) > Security > ensure MFA uses an Authenticator app or hardware key, NOT SMS."
    Write-Host "  [i]    Manual check required: verify MFA method online uses Authenticator App, not SMS." -ForegroundColor Yellow
}

# ============================================================
#  CHECKLIST STEP 2: SOFTWARE DECAY & PATCH MANAGEMENT
#  (Slides page 8) - Updates, Antivirus, Shadow IT
# ============================================================
function Test-PatchManagement {
    Write-SectionHeader "STEP 2 / 4: SOFTWARE DECAY & PATCH MANAGEMENT"

    # --- Check 2.1: Are there pending Windows Updates? ---
    # We use the built-in COM object Windows itself uses to check
    # for updates - no extra modules to install, works on any
    # modern Windows machine out of the box.
    try {
        Write-Host "  Scanning for pending Windows Updates (this can take ~10-20 sec)..." -ForegroundColor Gray
        $updateSession = New-Object -ComObject Microsoft.Update.Session
        $updateSearcher = $updateSession.CreateUpdateSearcher()
        $searchResult = $updateSearcher.Search("IsInstalled=0 and IsHidden=0")
        $pendingCount = $searchResult.Updates.Count

        if ($pendingCount -eq 0) {
            Add-Finding -Category "Patch Management" -Check "Windows Update Status" -Status "PASS" -Risk "Info" `
                -Detail "No pending updates. System is current."
            Write-Result "PASS" "No pending Windows updates"
        } else {
            # If any pending update is flagged as a Security Update, that's more
            # severe than a routine feature update - we check for that distinction.
            $securityUpdates = 0
            foreach ($u in $searchResult.Updates) {
                if ($u.MsrcSeverity -or ($u.Categories | Where-Object { $_.Name -match "Security" })) {
                    $securityUpdates++
                }
            }
            if ($securityUpdates -gt 0) {
                Add-Finding -Category "Patch Management" -Check "Windows Update Status" -Status "FAIL" -Risk "Critical" `
                    -Detail "$pendingCount pending updates, including $securityUpdates SECURITY update(s). Unpatched known vulnerabilities are actively exploitable (CVSS 9.0-10.0 territory per the CVSS funnel)." `
                    -Fix "Go to Settings > Windows Update > Check for updates, and install all pending security updates immediately."
                Write-Result "FAIL" "$pendingCount pending updates ($securityUpdates are SECURITY updates - critical)"
            } else {
                Add-Finding -Category "Patch Management" -Check "Windows Update Status" -Status "FAIL" -Risk "Medium" `
                    -Detail "$pendingCount pending non-security updates." `
                    -Fix "Go to Settings > Windows Update > Check for updates and install."
                Write-Result "FAIL" "$pendingCount pending updates (non-security)"
            }
        }
    } catch {
        Write-Result "FAIL" "Could not query Windows Update (try running as Administrator)."
        Add-Finding -Category "Patch Management" -Check "Windows Update Status" -Status "FAIL" -Risk "Medium" `
            -Detail "Could not query Windows Update service." -Fix "Re-run this script as Administrator."
    }

    # --- Check 2.2: Is Windows Defender (antivirus) active and up to date? ---
    try {
        $defenderStatus = Get-MpComputerStatus -ErrorAction Stop
        $avEnabled = $defenderStatus.AntivirusEnabled
        $sigAge = (Get-Date) - $defenderStatus.AntivirusSignatureLastUpdated

        if ($avEnabled -and $sigAge.Days -le 3) {
            Add-Finding -Category "Patch Management" -Check "Antivirus Status" -Status "PASS" -Risk "Info" `
                -Detail "Windows Defender is active; virus signatures updated $($sigAge.Days) day(s) ago."
            Write-Result "PASS" "Antivirus active, signatures $($sigAge.Days) day(s) old"
        } elseif (-not $avEnabled) {
            Add-Finding -Category "Patch Management" -Check "Antivirus Status" -Status "FAIL" -Risk "Critical" `
                -Detail "Antivirus (Windows Defender) is DISABLED. The system has no active malware protection." `
                -Fix "Go to Windows Security > Virus & threat protection > turn on Real-time protection. If a 3rd-party AV is installed, verify it is active instead."
            Write-Result "FAIL" "Antivirus is DISABLED - critical exposure"
        } else {
            Add-Finding -Category "Patch Management" -Check "Antivirus Status" -Status "FAIL" -Risk "High" `
                -Detail "Antivirus signatures are $($sigAge.Days) day(s) old - stale definitions miss recent threats." `
                -Fix "Open Windows Security > Virus & threat protection > Check for updates."
            Write-Result "FAIL" "Antivirus signatures are $($sigAge.Days) day(s) old (stale)"
        }
    } catch {
        Write-Result "FAIL" "Could not query Windows Defender status (3rd-party antivirus may be in use)."
        Add-Finding -Category "Patch Management" -Check "Antivirus Status" -Status "FAIL" -Risk "Medium" `
            -Detail "Could not query Defender - verify a 3rd-party antivirus is installed and active." `
            -Fix "Manually confirm your antivirus solution is running and up to date."
    }

    # --- Check 2.3: Shadow IT detection ---
    # "Shadow IT" = unapproved software an employee installed themselves.
    # We can't know what YOUR organization approves, so instead we do
    # something genuinely useful: list recently-installed programs so
    # YOU can eyeball anything you don't recognize. This is the creative
    # bonus - turning an abstract concept into an actual concrete list.
    try {
        $recentApps = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and $_.InstallDate } |
            Sort-Object @{Expression = { $_.InstallDate } } -Descending |
            Select-Object -First 5 DisplayName, InstallDate

        if ($recentApps) {
            Add-Finding -Category "Patch Management" -Check "Shadow IT / Recently Installed Software" -Status "FAIL" -Risk "Low" `
                -Detail "Review these recently installed apps for anything unrecognized: $($recentApps.DisplayName -join ', ')" `
                -Fix "Manually review the list of recently installed software and uninstall anything you don't recognize or didn't approve."
            Write-Host "  [i]    Recently installed software (review for unrecognized apps):" -ForegroundColor Yellow
            foreach ($app in $recentApps) {
                Write-Host "         - $($app.DisplayName)  (installed $($app.InstallDate))" -ForegroundColor Yellow
            }
        } else {
            Write-Result "PASS" "No recent installs detected to review"
        }
    } catch {
        Write-Result "FAIL" "Could not enumerate installed software."
    }
}

# ============================================================
#  CHECKLIST STEP 3: AUDITING THE HUMAN PERIMETER
#  (Slides page 9) - Guest account, privilege creep, screen lock
# ============================================================
function Test-HumanPerimeter {
    Write-SectionHeader "STEP 3 / 4: HUMAN PERIMETER (Accounts & Hygiene)"

    # --- Check 3.1: Is the Guest account disabled? ---
    # Your slides specifically flag this as "Deprecated/High Risk" -
    # an enabled Guest account lets untrusted users poke around
    # without even needing a password.
    try {
        $guest = Get-LocalUser -Name "Guest" -ErrorAction Stop
        if (-not $guest.Enabled) {
            Add-Finding -Category "Human Perimeter" -Check "Guest Account Status" -Status "PASS" -Risk "Info" `
                -Detail "Guest account is disabled."
            Write-Result "PASS" "Guest account is disabled"
        } else {
            Add-Finding -Category "Human Perimeter" -Check "Guest Account Status" -Status "FAIL" -Risk "High" `
                -Detail "Guest account is ENABLED. This allows unauthenticated/untrusted local access, enabling reconnaissance and privilege escalation attempts." `
                -Fix "Run: Disable-LocalUser -Name 'Guest'   (must be run as Administrator)"
            Write-Result "FAIL" "Guest account is ENABLED - high risk"
        }
    } catch {
        Write-Result "PASS" "Guest account not found (already removed/disabled by default)"
        Add-Finding -Category "Human Perimeter" -Check "Guest Account Status" -Status "PASS" -Risk "Info" `
            -Detail "Guest account does not exist on this system."
    }

    # --- Check 3.2: Privilege creep - who's in the local Administrators group? ---
    try {
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
        $adminNames = $admins | Select-Object -ExpandProperty Name
        $adminCount = $adminNames.Count

        if ($adminCount -le 2) {
            Add-Finding -Category "Human Perimeter" -Check "Admin Group Membership (Least Privilege)" -Status "PASS" -Risk "Info" `
                -Detail "$adminCount account(s) in local Administrators group: $($adminNames -join ', ')"
            Write-Result "PASS" "$adminCount account(s) with admin rights: $($adminNames -join ', ')"
        } else {
            Add-Finding -Category "Human Perimeter" -Check "Admin Group Membership (Least Privilege)" -Status "FAIL" -Risk "Medium" `
                -Detail "$adminCount accounts have admin rights: $($adminNames -join ', '). More admins = larger attack surface if any one account is compromised." `
                -Fix "Run: Get-LocalGroupMember -Group 'Administrators' then remove unnecessary accounts with Remove-LocalGroupMember -Group 'Administrators' -Member '<name>'"
            Write-Result "FAIL" "$adminCount accounts with admin rights (review for unneeded privilege)"
        }
    } catch {
        Write-Result "FAIL" "Could not enumerate Administrators group (try running as Administrator)."
    }

    # --- Check 3.3: Screen lock / inactivity timeout ---
    # Checks the registry value that controls screen-saver-triggered
    # locking, which is the standard way Windows enforces an
    # automatic lock after inactivity.
    try {
        $regPath = "HKCU:\Control Panel\Desktop"
        $lockEnabled = (Get-ItemProperty -Path $regPath -Name "ScreenSaverIsSecure" -ErrorAction SilentlyContinue).ScreenSaverIsSecure
        $timeout = (Get-ItemProperty -Path $regPath -Name "ScreenSaveTimeOut" -ErrorAction SilentlyContinue).ScreenSaveTimeOut

        if ($lockEnabled -eq "1" -and $timeout -and [int]$timeout -le 600) {
            Add-Finding -Category "Human Perimeter" -Check "Screen Lock Timeout" -Status "PASS" -Risk "Info" `
                -Detail "Screen locks after $timeout seconds of inactivity and requires a password to resume."
            Write-Result "PASS" "Screen locks after $([math]::Round($timeout/60,1)) minute(s) of inactivity"
        } else {
            Add-Finding -Category "Human Perimeter" -Check "Screen Lock Timeout" -Status "FAIL" -Risk "Medium" `
                -Detail "Screen lock is not enforced or timeout exceeds 10 minutes. An unattended unlocked device is a physical security risk." `
                -Fix "Go to Settings > Personalization > Lock screen > Screen saver settings, set a screen saver, check 'On resume, display logon screen', and set wait time to 5-10 minutes."
            Write-Result "FAIL" "Screen lock not enforced or timeout too long - physical security risk"
        }
    } catch {
        Write-Result "FAIL" "Could not check screen lock settings."
    }
}

# ============================================================
#  CHECKLIST STEP 4: NETWORK AND ENDPOINT HYGIENE
#  (Slides page 10) - Firewall ("The Shield") & Disk Encryption ("The Vault")
# ============================================================
function Test-NetworkEndpoint {
    Write-SectionHeader "STEP 4 / 4: NETWORK & ENDPOINT HYGIENE (Firewall & Encryption)"

    # --- Check 4.1: Is the Windows Firewall active on all profiles? ---
    # Get-NetFirewallProfile is the EXACT command listed in your
    # slides' "Auditor's Toolkit: Execution Matrix" (page 11).
    try {
        $profiles = Get-NetFirewallProfile -ErrorAction Stop
        $disabledProfiles = $profiles | Where-Object { -not $_.Enabled }

        if ($disabledProfiles.Count -eq 0) {
            Add-Finding -Category "Network/Endpoint" -Check "Firewall Status (The Shield)" -Status "PASS" -Risk "Info" `
                -Detail "Windows Firewall is active on all profiles (Domain, Private, Public)."
            Write-Result "PASS" "Firewall is active on all network profiles"
        } else {
            $names = $disabledProfiles.Name -join ", "
            Add-Finding -Category "Network/Endpoint" -Check "Firewall Status (The Shield)" -Status "FAIL" -Risk "Critical" `
                -Detail "Firewall is DISABLED on profile(s): $names. The system will accept unsolicited inbound traffic, a critical exposure on any network." `
                -Fix "Run: Set-NetFirewallProfile -Profile $names -Enabled True   (must be run as Administrator)"
            Write-Result "FAIL" "Firewall DISABLED on: $names - critical exposure"
        }
    } catch {
        Write-Result "FAIL" "Could not query firewall status (try running as Administrator)."
    }

    # --- Check 4.2: Is the local disk encrypted (BitLocker)? ---
    # Get-BitLockerVolume is the EXACT command listed in your slides'
    # Execution Matrix (page 11) for "Check Encryption."
    try {
        $bitlocker = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
        if ($bitlocker.ProtectionStatus -eq "On") {
            Add-Finding -Category "Network/Endpoint" -Check "Disk Encryption (The Vault)" -Status "PASS" -Risk "Info" `
                -Detail "BitLocker is ON for drive C:. Data at rest is protected against physical theft."
            Write-Result "PASS" "BitLocker is ON for C: drive"
        } else {
            Add-Finding -Category "Network/Endpoint" -Check "Disk Encryption (The Vault)" -Status "FAIL" -Risk "Critical" `
                -Detail "BitLocker is OFF for drive C:. If this device is lost or stolen, all data on disk is readable without any credentials." `
                -Fix "Go to Settings > Privacy & Security > Device encryption (or Control Panel > BitLocker Drive Encryption) and turn it on for drive C:."
            Write-Result "FAIL" "BitLocker is OFF - data at rest is UNPROTECTED (critical)"
        }
    } catch {
        Add-Finding -Category "Network/Endpoint" -Check "Disk Encryption (The Vault)" -Status "FAIL" -Risk "Critical" `
            -Detail "Could not query BitLocker - it may not be available on this Windows edition (e.g., Home edition) or the disk is unencrypted." `
            -Fix "Windows Home users: enable 'Device Encryption' via Settings > Privacy & Security > Device encryption instead. Pro/Enterprise users: enable BitLocker via Control Panel."
        Write-Result "FAIL" "Could not verify disk encryption - check manually (Windows Home uses 'Device Encryption' instead of BitLocker)"
    }

    # --- Check 4.3: Open port scan (network exposure check) ---
    # This is a genuinely new capability, not just a config check.
    # We ask Windows for every TCP port currently LISTENING (meaning:
    # ready to accept an incoming connection from the network), then
    # flag known high-risk ports against a small reference list.
    # This is real reconnaissance, the same first step an attacker
    # (or a real auditor) would take against your machine.
    try {
        # Get-NetTCPConnection lists every active network connection.
        # We filter to only "Listen" state - ports actively waiting
        # for someone to connect to them. A port that's NOT listening
        # can't be attacked remotely, so we only care about these.
        $listening = Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Select-Object -Property LocalPort -Unique |
            Sort-Object LocalPort

        # Reference table: ports historically associated with high-risk
        # services if exposed unnecessarily on a personal machine.
        # This isn't exhaustive - it's a curated "auditor's watchlist."
        $riskyPorts = @{
            21   = "FTP (unencrypted file transfer - credentials sent in plaintext)"
            23   = "Telnet (unencrypted remote login - effectively obsolete and dangerous)"
            135  = "Windows RPC (historically targeted by worms like Blaster)"
            139  = "NetBIOS (legacy file sharing - large historical attack surface)"
            445  = "SMB (file sharing - target of WannaCry/EternalBlue-style ransomware)"
            3389 = "RDP - Remote Desktop (top target for brute-force and ransomware entry if exposed)"
            5900 = "VNC (remote desktop - frequently runs with weak/no authentication)"
        }

        $foundRisky = @()
        foreach ($conn in $listening) {
            if ($riskyPorts.ContainsKey([int]$conn.LocalPort)) {
                $foundRisky += [PSCustomObject]@{
                    Port = $conn.LocalPort
                    Service = $riskyPorts[[int]$conn.LocalPort]
                }
            }
        }

        if ($foundRisky.Count -eq 0) {
            Add-Finding -Category "Network/Endpoint" -Check "Open Port Exposure Scan" -Status "PASS" -Risk "Info" `
                -Detail "$($listening.Count) total ports listening; none match the high-risk watchlist (FTP, Telnet, SMB, RDP, VNC, legacy RPC/NetBIOS)."
            Write-Result "PASS" "$($listening.Count) ports listening, none on the high-risk watchlist"
        } else {
            $portList = ($foundRisky | ForEach-Object { "$($_.Port) ($($_.Service))" }) -join "; "
            # RDP (3389) and SMB (445) get Critical since they're the most
            # commonly exploited in real-world ransomware attacks.
            $hasCritical = $foundRisky | Where-Object { $_.Port -in @(3389, 445, 23) }
            $risk = if ($hasCritical) { "Critical" } else { "High" }

            Add-Finding -Category "Network/Endpoint" -Check "Open Port Exposure Scan" -Status "FAIL" -Risk $risk `
                -Detail "Found $($foundRisky.Count) high-risk listening port(s): $portList. An open port is a potential entry point if not behind a firewall or VPN." `
                -Fix "If you don't actively use these services, disable them. For RDP: Settings > System > Remote Desktop > turn off (or restrict to VPN-only). For SMB/file sharing: only enable on trusted private networks, never on Public profile."
            Write-Result "FAIL" "Risky open port(s) detected: $portList"
        }
    } catch {
        Write-Result "FAIL" "Could not run port scan (try running as Administrator)."
    }
}

# ============================================================
#  BONUS FEATURE 1: OVERALL SECURITY SCORE + LETTER GRADE
#  Turns all the individual findings into ONE number (0-100)
#  and a letter grade (A-F), like a credit score for your PC.
#  This is great for a demo: "My machine scored a B+ before
#  fixes and an A after."
# ============================================================
function Get-SecurityScore {
    # Start at 100 and subtract points based on risk severity.
    # Weights roughly mirror the CVSS funnel from slide page 12.
    $score = 100
    $weights = @{ "Critical" = 25; "High" = 15; "Medium" = 8; "Low" = 3; "Info" = 0 }

    foreach ($finding in $Global:Findings) {
        if ($finding.Status -eq "FAIL") {
            $score -= $weights[$finding.Risk]
        }
    }
    if ($score -lt 0) { $score = 0 }

    $grade = switch ($score) {
        { $_ -ge 90 } { "A"; break }
        { $_ -ge 80 } { "B"; break }
        { $_ -ge 70 } { "C"; break }
        { $_ -ge 60 } { "D"; break }
        default       { "F" }
    }
    return [PSCustomObject]@{ Score = $score; Grade = $grade }
}

# ============================================================
#  BONUS FEATURE 2: TERMINAL SUMMARY TABLE
#  Prints a clean, color-coded final summary: counts by risk
#  level, the overall score/grade, and a risk-ranked list of
#  every FAIL - exactly what your "Output: Threat Reporting"
#  slide (page 6) asks for.
# ============================================================
function Show-Summary {
    Write-SectionHeader "AUDIT SUMMARY - RISK-RANKED FINDINGS"

    $fails = $Global:Findings | Where-Object { $_.Status -eq "FAIL" }
    $riskOrder = @("Critical", "High", "Medium", "Low", "Info")
    $sortedFails = $fails | Sort-Object { $riskOrder.IndexOf($_.Risk) }

    if ($sortedFails.Count -eq 0) {
        Write-Host "  No issues found. This machine is in excellent shape!" -ForegroundColor Green
    } else {
        foreach ($f in $sortedFails) {
            $color = switch ($f.Risk) {
                "Critical" { "Red" }
                "High"     { "DarkYellow" }
                "Medium"   { "Yellow" }
                "Low"      { "Gray" }
                default    { "White" }
            }
            Write-Host ("  [{0,-8}] {1} - {2}" -f $f.Risk.ToUpper(), $f.Category, $f.Check) -ForegroundColor $color
        }
    }

    $result = Get-SecurityScore
    Write-Host ""
    Write-Host "  ------------------------------------------------------------" -ForegroundColor Cyan
    $gradeColor = switch ($result.Grade) {
        "A" { "Green" }; "B" { "Green" }; "C" { "Yellow" }; "D" { "DarkYellow" }; default { "Red" }
    }
    Write-Host ("  OVERALL SECURITY SCORE: {0}/100   GRADE: {1}" -f $result.Score, $result.Grade) -ForegroundColor $gradeColor
    Write-Host "  ------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host ""
}

# ============================================================
#  BONUS FEATURE 3: SAVE A TIMESTAMPED PROOF LOG
#  This is your "Section 3: Hardened Verification" evidence -
#  exactly what slide page 14 asks the report to include.
#  Run this BEFORE you fix anything, then again AFTER, and you
#  have a real "before vs after" diff to show in your report.
# ============================================================
function Save-AuditLog {
    param($AdvisorResult = $null)

    $timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
    $logPath = "$env:USERPROFILE\Desktop\SecurityAudit_$timestamp.log"

    $result = Get-SecurityScore
    $lines = @()
    $lines += "DECODELABS PROJECT 4 - SYSTEM VULNERABILITY AUDIT LOG"
    $lines += "Generated: $(Get-Date)"
    $lines += "Machine: $env:COMPUTERNAME | User: $env:USERNAME"
    $lines += "Overall Score: $($result.Score)/100  (Grade $($result.Grade))"
    $lines += ("=" * 60)

    foreach ($f in $Global:Findings) {
        $lines += ""
        $lines += "[$($f.Status)] [$($f.Risk)] $($f.Category) - $($f.Check)"
        $lines += "  Detail: $($f.Detail)"
        if ($f.Fix) { $lines += "  Fix: $($f.Fix)" }
    }

    # Append the Security Advisor's insights to the same log file, so
    # GenerateDashboard.ps1 and GenerateReport.ps1 can both show them
    # later without needing to re-run the advisor or re-call the API.
    if ($AdvisorResult) {
        $lines += ""
        $lines += ("=" * 60)
        $lines += "SECURITY ADVISOR INSIGHTS (Source: $($AdvisorResult.Source))"
        $lines += ("=" * 60)
        foreach ($insight in $AdvisorResult.Insights) {
            $lines += "ADVISOR: $insight"
        }
    }

    $lines | Out-File -FilePath $logPath -Encoding utf8
    Write-Host "  Proof log saved to: $logPath" -ForegroundColor Green
    return $logPath
}

# ============================================================
#  BONUS FEATURE 4: OFFLINE RULE-BASED ADVISOR (fallback engine)
#  This is the offline fallback used by Get-AIAdvisorInsights
#  below when no Gemini API key is set, the API call fails, or
#  the free quota is exceeded. It's a rule-based reasoning
#  engine that looks at COMBINATIONS of findings (not just one
#  at a time) and gives contextual advice, the way a human
#  consultant would connect the dots. It's free, runs offline,
#  and never fails, so the script always has SOMETHING to show.
#
#  Why this still matters for a security report: a checklist
#  tool tells you "X failed." An advisor tells you "X and Y
#  failed TOGETHER, which is worse than either alone, so fix
#  this one first." That prioritization judgment is the actual
#  skill a security analyst is paid for - and it's preserved
#  here even when the live AI call isn't available.
# ============================================================
function Get-AdvisorInsights {
    $insights = @()
    $fails = $Global:Findings | Where-Object { $_.Status -eq "FAIL" }
    $failChecks = $fails.Check

    # Rule 1: No firewall + no antivirus = compounding critical exposure.
    # Either alone is bad; together, there's NOTHING standing between
    # the internet and your files.
    if (($failChecks -contains "Firewall Status (The Shield)") -and ($failChecks -contains "Antivirus Status")) {
        $insights += "PRIORITY 1: Your firewall AND antivirus are both down. Neither network-level nor file-level defense is active right now - this is the single most urgent combination to fix, in either order, today."
    }

    # Rule 2: No disk encryption + weak screen lock = a stolen laptop
    # scenario is catastrophic, not just inconvenient.
    if (($failChecks -contains "Disk Encryption (The Vault)") -and ($failChecks -contains "Screen Lock Timeout")) {
        $insights += "PRIORITY: Your disk isn't encrypted AND your screen doesn't lock reliably. If this device is ever lost or stolen while unlocked, an attacker has immediate, unrestricted access to every file with zero effort. Fix disk encryption first - it protects you even if the screen-lock gap is exploited."
    }

    # Rule 3: Guest account enabled + too many admins = an attacker
    # who gets in through the easy door also lands in a powerful seat.
    if (($failChecks -contains "Guest Account Status") -and ($failChecks -contains "Admin Group Membership (Least Privilege)")) {
        $insights += "Your Guest account is enabled while multiple accounts hold admin rights. An attacker entering through the low-privilege Guest account has more nearby admin accounts to potentially pivot to or impersonate. Disable Guest first to close the easy entry point."
    }

    # Rule 4: Open RDP/SMB port + weak password policy = brute force risk.
    # This connects the network scan finding to the identity finding -
    # something a plain checklist literally cannot do, since it checks
    # categories independently.
    $hasRiskyPort = $fails | Where-Object { $_.Check -eq "Open Port Exposure Scan" -and $_.Detail -match "3389|445" }
    if ($hasRiskyPort -and ($failChecks -contains "Minimum Password Length")) {
        $insights += "Your network exposure scan found RDP or SMB open to connections, AND your password policy allows short passwords. This is the EXACT combination ransomware groups automate scanning for: an open remote-access port plus weak credentials behind it. Strengthen your password policy or close the port - ideally both."
    }

    # Rule 5: Pending security updates + Shadow IT = unknown attack surface.
    if (($failChecks -contains "Windows Update Status") -and ($failChecks -contains "Shadow IT / Recently Installed Software")) {
        $insights += "You have pending security updates AND recently installed unreviewed software. Unpatched systems are most commonly compromised through software you don't realize is outdated - review what you installed recently with the same urgency as the OS patches."
    }

    # Fallback: if nothing combinatorial applies, give an overall posture statement.
    if ($insights.Count -eq 0) {
        $criticalCount = ($fails | Where-Object { $_.Risk -eq "Critical" }).Count
        if ($criticalCount -gt 0) {
            $insights += "No compounding risk patterns detected, but you still have $criticalCount standalone Critical finding(s) above. Fix those before anything else - severity alone, not just combination, determines priority here."
        } else {
            $insights += "No major compounding risk patterns detected. Your remaining findings are independent issues - work through them in the risk order shown in the summary above."
        }
    }

    return $insights
}

# ============================================================
#  BONUS FEATURE 5: LIVE AI SECURITY ADVISOR (Google Gemini)
#  This calls the real Gemini API and asks it to reason about
#  YOUR actual findings, like a security consultant reviewing
#  your audit. It's a genuine LLM call - not a simulation.
#
#  SETUP REQUIRED (one-time):
#  1. Get a free key at https://aistudio.google.com/app/apikey
#  2. Set it as an environment variable so it's NEVER hardcoded
#     in this script (hardcoding API keys in source code is a
#     real security mistake - ironic to make in a security tool!):
#
#       In PowerShell, run this ONCE per session:
#       $env:GEMINI_API_KEY = "paste-your-key-here"
#
#     Or set it permanently (so you don't repeat this every time)
#     via Windows: Settings > System > About > Advanced system
#     settings > Environment Variables > New > Name: GEMINI_API_KEY
#
#  If the key isn't set, the API call fails, or you've hit your
#  free daily limit, this function automatically falls back to
#  the rule-based Get-AdvisorInsights above - the script will
#  NEVER crash because of this feature.
# ============================================================
function Get-AIAdvisorInsights {
    $apiKey = $env:GEMINI_API_KEY

    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        Write-Host "  [i] No GEMINI_API_KEY environment variable set - using offline rule-based advisor instead." -ForegroundColor DarkGray
        return @{ Insights = (Get-AdvisorInsights); Source = "rule-based (no API key set)" }
    }

    # Build a compact text summary of the findings to send to the model.
    # We only send the FAIL findings - no need to spend tokens on PASS items,
    # and this also means no unnecessary personal data leaves your machine.
    $fails = $Global:Findings | Where-Object { $_.Status -eq "FAIL" }
    if ($fails.Count -eq 0) {
        return @{ Insights = @("No open findings - nothing for the advisor to analyze. Great result!"); Source = "n/a" }
    }

    $findingsSummary = ($fails | ForEach-Object {
        "- [$($_.Risk)] $($_.Category) / $($_.Check): $($_.Detail)"
    }) -join "`n"

    $prompt = @"
You are a senior security analyst reviewing a personal machine audit. Below are the FAILED findings from an automated scan (Identity, Patch Management, Human Perimeter, and Network/Endpoint Hygiene checks). 

Findings:
$findingsSummary

Give 3-5 short, prioritized insights (1-2 sentences each) a junior analyst could use directly in a report. Focus especially on:
1. Any findings that make EACH OTHER worse in combination (not just individually severe)
2. What to fix FIRST and why
3. Keep it concise and professional, no preamble or markdown formatting, just plain numbered insights.
"@

    # Gemini's REST API expects this exact JSON shape. We use
    # gemini-2.5-flash since it's covered by the free tier.
    $body = @{
        contents = @(
            @{ parts = @(@{ text = $prompt }) }
        )
    } | ConvertTo-Json -Depth 5

    $url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=$apiKey"

    try {
        Write-Host "  Contacting Gemini API for live AI analysis..." -ForegroundColor Gray
        $response = Invoke-RestMethod -Uri $url -Method Post -ContentType "application/json" -Body $body -TimeoutSec 20

        $aiText = $response.candidates[0].content.parts[0].text
        if ([string]::IsNullOrWhiteSpace($aiText)) {
            throw "Empty response from API"
        }

        # Split the AI's numbered response into separate lines for display,
        # filtering out any blank lines.
        $aiInsights = $aiText -split "`n" | Where-Object { $_.Trim() -ne "" }
        return @{ Insights = $aiInsights; Source = "Google Gemini (live API call)" }

    } catch {
        # Covers: no internet, invalid key, rate limit (HTTP 429), timeout, etc.
        # We never let an API failure crash the audit - we just fall back.
        $errorMsg = $_.Exception.Message
        Write-Host "  [i] AI Advisor unavailable ($errorMsg) - falling back to offline rule-based advisor." -ForegroundColor DarkGray
        return @{ Insights = (Get-AdvisorInsights); Source = "rule-based (API call failed)" }
    }
}

function Show-AdvisorInsights {
    Write-SectionHeader "SECURITY ADVISOR - CONTEXTUAL RISK ANALYSIS"
    $result = Get-AIAdvisorInsights
    Write-Host "  (Source: $($result.Source))" -ForegroundColor DarkGray
    Write-Host ""
    foreach ($insight in $result.Insights) {
        Write-Host "  > $insight" -ForegroundColor Magenta
        Write-Host ""
    }
    return $result
}

# ============================================================
#  MAIN EXECUTION
#  Runs all 4 checklist steps in order, then prints the
#  summary and saves the proof log. This is the only part
#  that actually "runs" when you execute the script.
# ============================================================
Test-Identity
Test-PatchManagement
Test-HumanPerimeter
Test-NetworkEndpoint
Show-Summary
$advisorResult = Show-AdvisorInsights
$logFile = Save-AuditLog -AdvisorResult $advisorResult

Write-Host ""
Write-Host "Audit complete. Findings: $($Global:Findings.Count) total, $(($Global:Findings | Where-Object {$_.Status -eq 'FAIL'}).Count) failed." -ForegroundColor Cyan
Write-Host "Next step: fix the issues above, then re-run this script to confirm they're resolved." -ForegroundColor Cyan
Write-Host "Tip: run '.\GenerateReport.ps1' afterward to auto-build your 1-page Word vulnerability report." -ForegroundColor Cyan
