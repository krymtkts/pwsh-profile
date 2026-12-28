if (-not (Get-Command fnm -ErrorAction SilentlyContinue)) {
    Write-Error "Install fnm with command below. 'choco install fnm -y'"
    return
}

function Install-NodeModules {
    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter()]
        [ValidateSet('default', 'minimal')]
        [string]
        $Mode = 'default'
    )
    npm update -g npm
    $modules = @(
        'textlint'
        'textlint-filter-rule-allowlist'
        'textlint-rule-preset-ja-technical-writing'
        'textlint-rule-ja-space-between-half-and-full-width'
        'textlint-rule-date-weekday-mismatch'
        'textlint-rule-terminology'
        'textlint-rule-write-good'
    )
    $modules = switch ($Mode) {
        'minimal' { @('snyk') + $modules }
        default { @('@google/clasp', 'aws-cdk', 'wrangler') + $modules }
    }
    if ($PSCmdlet.ShouldProcess("Install Node.js modules: $($modules -join ', ')")) {
        npm install -g @modules
    }
}

function Update-NodeModules {
    $firstTime = -not (Get-Command npm -ErrorAction SilentlyContinue)
    if ($firstTime) {
        @(26) | ForEach-Object { fnm install "v$_" }
        fnm default v26
        if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
            fnm use default
        }
        Install-NodeModules
    }
    else {
        npm update -g
    }
    if (-not (Test-Path ~/.textlintrc)) {
        @'
{
  "filters": {},
  "rules": {
    "preset-ja-technical-writing": true,
    "date-weekday-mismatch": true,
    "terminology": true,
    "write-good": true
  }
}
'@ | Set-Content ~/.textlintrc -Encoding utf8
        '' | Set-Content ~/.textlintignore -Encoding utf8
    }
}

# NOTE: Keep fnm's cd hook alive across forced imports of this module.
if (-not (Get-Module -Name PwshProfileFnm)) {
    $init = fnm env --use-on-cd --shell powershell | Out-String
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($init)) {
        Write-Error 'Failed to initialize fnm.'
        return
    }
    $previousPath = $env:FNM_MULTISHELL_PATH
    New-Module -Name PwshProfileFnm -ScriptBlock {
        param($init)
        Invoke-Expression $init
    } -ArgumentList $init | Import-Module -Global
    # NOTE: A child shell can inherit its parent's multishell path.
    if ($env:FNM_MULTISHELL_PATH -and $env:FNM_MULTISHELL_PATH -ne $previousPath) {
        $global:PwshProfileFnmPath = $env:FNM_MULTISHELL_PATH
    }
}

try {
    fnm completions --shell powershell 2>&1 | Out-String | Invoke-Expression
}
catch {
    Write-Warning "fnm completions --shell powershell failed. $($_)"
}

$ownedPath = Get-Variable -Scope Global -Name PwshProfileFnmPath -ValueOnly -ErrorAction SilentlyContinue
$link = if ($ownedPath) {
    Get-Item -LiteralPath $ownedPath -Force -ErrorAction SilentlyContinue
}
$namePattern = '^[0-9]+_[0-9]{13}(?:_[0-9]{10})?$'
if ($link -and $link.LinkType -eq 'Junction' -and $link.Name -match $namePattern -and
    $link.Parent.Name -eq 'fnm_multishells' -and -not $link.Parent.LinkType) {
    $exitId = Get-Variable -Scope Global -Name PwshProfileFnmExitId -ValueOnly -ErrorAction SilentlyContinue
    if ($null -ne $exitId) {
        Unregister-Event -SubscriptionId $exitId -Force -ErrorAction Ignore
    }
    $onExit = {
        $item = Get-Item -LiteralPath $global:PwshProfileFnmPath -Force -ErrorAction SilentlyContinue
        if ($item.LinkType -eq 'Junction') {
            Remove-Item -LiteralPath $item.FullName -Force -ErrorAction SilentlyContinue
        }
    }
    # NOTE: Register-EngineEvent -SupportEvent hides the job, so subscribe directly to capture the ID.
    $global:PwshProfileFnmExitId = $ExecutionContext.Events.SubscribeEvent(
        $null, $null, 'PowerShell.Exiting', $null, $onExit, $true, $false
    ).SubscriptionId

    # NOTE: Other shells can still be using any junction created since boot.
    try {
        $bootTimeUtc = (Get-Uptime -Since -ErrorAction Stop).ToUniversalTime()
        Get-ChildItem -LiteralPath $link.Parent.FullName -Force -ErrorAction Stop | Where-Object {
            $_.Name -match $namePattern -and $_.FullName -ne $link.FullName -and
            $_.CreationTimeUtc -lt $bootTimeUtc -and $_.LinkType -eq 'Junction'
        } | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-Warning "Failed to clean up fnm multishells. $($_)"
    }
}

# NOTE: register npm argument completer.
Register-ArgumentCompleter -Native -CommandName 'npm' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commandAst = "$commandAst".Substring(0, $cursorPosition - $wordToComplete.Length)
    if ($commandAst -match 'npm\s*$') {
        $help = npm --help
        $help = $help[($help.IndexOf('All commands:') + 2)..($help.Count - 1)]
        $help[0..($help.IndexOf('') - 1)] -join '' -split ',' `
        | ForEach-Object { $_.Trim() } `
        | Where-Object { $_ -like "${wordToComplete}*" } `
        | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
    }
    if (-not (Test-Path ./package.json)) {
        return
    }
    if ($commandAst -match 'npm run(-script)?\s*$') {
        Get-Content .\package.json `
        | ConvertFrom-Json `
        | Select-Object -ExpandProperty scripts `
        | Get-Member -MemberType NoteProperty `
        | Where-Object -Property Name -Like "${wordToComplete}*" `
        | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Definition)
        }
    }
}

function Set-CurrentNodeVersionToSystem {
    $defaultNodeJs = Join-Path $env:APPDATA 'fnm' 'node-versions' $(fnm current) 'installation'
    $userPath = [System.Environment]::GetEnvironmentVariable('PATH', [System.EnvironmentVariableTarget]::User)
    if (-not ($userPath -contains $defaultNodeJs)) {
        [System.Environment]::SetEnvironmentVariable('PATH', "$defaultNodeJs;$($userPath)", [System.EnvironmentVariableTarget]::User)
    }
}
