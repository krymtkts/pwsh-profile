# NOTE: Configure PSReadLine and other features only when running in an interactive terminal.
$IsInteractiveTerminal =
-not [Console]::IsInputRedirected -and
-not [Console]::IsOutputRedirected

if ($IsInteractiveTerminal) {
    function local:Start {
        $global:profileStart = Get-Date
        $totalSeconds = {
            $profileEnd = Get-Date
            $loadTime = $profileEnd - $profileStart
            Remove-Variable profileStart -Scope Global
            $loadTime.TotalSeconds
        }
        return $totalSeconds
    }
    $totalSeconds = local:Start

    function local:Complete {
        $Horns = [char]::ConvertFromUtf32(0x1f918)
        Write-Host "$Horns pwsh $($PSVersionTable.PSVersion.ToString()) is ready $Horns User profile loaded in $(&$totalSeconds) seconds"
    }
}

$ProfileHome = ($PROFILE | Split-Path -Parent)
Get-ChildItem "${ProfileHome}/Scripts" -Recurse -File -Filter *.psm1 | Import-Module -Force

function Update-ProfileScripts {
    param (
        [Parameter()]
        [string]
        $ProfileHome = ($PROFILE | Split-Path -Parent),
        # NOTE: Older profiles call this function after downloading the profile itself.
        [switch]
        $IncludeProfile
    )
    $updaterPath = "${ProfileHome}/ProfileUpdater.psm1"
    $params = @{
        Uri = "https://raw.githubusercontent.com/krymtkts/pwsh-profile/main/ProfileUpdater.psm1?$(Get-Random)"
        Headers = @{
            'Cache-Control' = 'no-cache'
        }
        OutFile = $updaterPath
    }
    Invoke-WebRequest @params -ErrorAction Stop | Out-Null
    Import-Module -Name $updaterPath -Force -Global -ErrorAction Stop
    Update-ProfileFiles -IncludeProfile:$IncludeProfile
}

function Update-Profile {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    try {
        $ProfileHome = ($PROFILE | Split-Path -Parent)
        Update-ProfileScripts -ProfileHome $ProfileHome -IncludeProfile
        . "${ProfileHome}/Microsoft.PowerShell_profile.ps1"
    }
    finally {
        $ErrorActionPreference = $old
    }
}

function Update-Packages {
    @(
        'Update-InstalledModules'
        'Update-AWSModules'
        'Update-PipModules'
        'Update-NodeModules'
        'Update-GoModules'
    ) | ForEach-Object {
        if (Get-Command -Name $_ -ErrorAction SilentlyContinue) {
            &$_
        }
    }
}

# change display language for gpg.
$env:LANG = 'en'
# enable Python UTF-8 Mode.
$env:PYTHONUTF8 = 1
[System.Console]::InputEncoding = [System.Text.Encoding]::UTF8
[System.Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# TLS versions.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

# Set aliases.
Set-Alias ll ls -Option ReadOnly -Force -Scope Global

if (-not (Get-Service ssh-agent -ErrorAction SilentlyContinue)) {
    Write-Error @'
to install ssh-agent service, run below command.

`winget install --id Microsoft.OpenSSH.Preview --scope machine --override ADDLOCAL=Client`

'@
}

# prepare for Chocolatey.
$local:ChocolateyProfile = "$env:ChocolateyInstall\helpers\chocolateyProfile.psm1"
if (Test-Path($local:ChocolateyProfile)) {
    # NOTE: currently, autocomplete for Chocolatey is not work.
    # https://github.com/chocolatey/choco/issues/3364
    Import-Module "$local:ChocolateyProfile"
}

if (Test-Path "$env:ProgramFiles\PowerToys") {
    # NOTE: PowerToys CommandNotFound module requires PSFeedbackProvider and PSCommandNotFoundSuggestion.
    ## Enable-ExperimentalFeature -Name PSFeedbackProvider
    ## Enable-ExperimentalFeature -Name PSCommandNotFoundSuggestion
    #f45873b3-b655-43a6-b217-97c00aa0db58 PowerToys CommandNotFound module
    Import-Module -Name Microsoft.WinGet.CommandNotFound
    #f45873b3-b655-43a6-b217-97c00aa0db58
}

# NOTE: Configure interactive settings only when running in an interactive terminal.
if ($IsInteractiveTerminal) {
    if (Get-Command -Name Start-GpgAgentWarmup -ErrorAction SilentlyContinue) {
        Start-GpgAgentWarmup
    }

    # NOTE: Setup PSReadLine options.
    # NOTE: PSReadLine requires valid console handles and does not support redirected I/O.
    $PSReadLineParams = @{
        PredictionSource = 'HistoryAndPlugin'
        PredictionViewStyle = 'ListView'
        BellStyle = 'Visual'
        WordDelimiters = Get-PSReadLineOption | Select-Object -ExpandProperty WordDelimiters | ForEach-Object {
            (($_ + '_`').GetEnumerator() | Sort-Object | Get-Unique) -join ''
        }
        Colors = @{
            Comment = "`e[39;2;3m"
            Keyword = "`e[34m"
            Number = "`e[35m"
            Operator = "`e[32m"
            Variable = "`e[34m"
            Type = "`e[95m"
        }
    }
    Set-PSReadLineOption @PSReadLineParams

    # NOTE: Set default parameter values.
    if (Get-Command -Name Get-PSDefaultParameterValuesForPocof -ErrorAction SilentlyContinue) {
        (Get-PSDefaultParameterValuesForPocof).GetEnumerator() | ForEach-Object {
            $PSDefaultParameterValues[$_.Key] = $_.Value
        }
    }

    # NOTE: Enable SnippetPredictor custom key handler.
    if (Get-Command -Name Enable-SnippetPredictorKeyHandler -ErrorAction SilentlyContinue) {
        Enable-SnippetPredictorKeyHandler -AcceptChord Enter -ExcludeSnippetsFromHistory
    }

    # NOTE: Set a omp prompt theme.
    if (Get-Command -Name oh-my-posh -ErrorAction SilentlyContinue) {
        oh-my-posh init pwsh --config ~/.oh-my-posh.omp.yaml | Invoke-Expression
    }

    # NOTE: end of Microsoft.PowerShell_profile.ps1
    local:Complete
}
