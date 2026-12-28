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
        fnm env --use-on-cd --shell powershell | Out-String | Invoke-Expression
        fnm completions --shell powershell | Out-String | Invoke-Expression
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
    New-Module -Name PwshProfileFnm -ScriptBlock {
        param($init)
        Invoke-Expression $init
    } -ArgumentList $init | Import-Module -Global
}

try {
    fnm completions --shell powershell 2>&1 | Out-String | Invoke-Expression
}
catch {
    Write-Warning "fnm completions --shell powershell failed. $($_)"
}

# NOTE: clean up old fnm installations.
Get-ChildItem "$env:FNM_MULTISHELL_PATH/../" | Where-Object -Property CreationTime -LE (Get-Date).AddDays(-1) | Remove-Item -ErrorAction SilentlyContinue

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
