if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Error 'git is not installed. run `choco install git -y`'
    return
}

if (-not (Get-Command gpg -ErrorAction SilentlyContinue)) {
    Write-Error 'gpg is not installed. run `choco install gnupg gpg4win -y`'
    return
}

if (-not (Test-Path '~/dev')) {
    New-Item -ItemType Directory -Path '~/dev' | Out-Null
    Write-Information 'Created ~/dev directory for ghq root.'
}

function global:Remove-GitGoneBranches {
    [CmdletBinding()]
    param (
        [switch]$Force,
        [switch]$ForceWorktree
    )

    git remote prune origin
    git worktree prune --expire now

    $worktreeByBranch = @{}
    $worktree = $null
    switch -Regex (git worktree list --porcelain) {
        '^worktree (.+)$' { $worktree = $Matches[1] }
        '^branch refs/heads/(.+)$' { $worktreeByBranch[$Matches[1]] = $worktree }
    }

    $deleteFlag = $Force ? '-D' : '--delete'
    $worktreeRemoveFlags = $ForceWorktree ? @('--force') : @()

    git branch --format '%(refname:short)=%(upstream:track)' | Where-Object -FilterScript {
        $_ -like '*`[gone`]*'
    } | ConvertFrom-StringData | Select-Object -ExpandProperty Keys | ForEach-Object {
        if ($worktreeByBranch[$_]) {
            Write-Host "Removing worktree for branch '$_' at '$($worktreeByBranch[$_])'."
            git worktree remove @worktreeRemoveFlags $worktreeByBranch[$_]
            if ($LASTEXITCODE -ne 0) {
                return
            }
        }

        git branch $deleteFlag $_
    }
}

function global:Set-GitGlobalConfig {
    git config --global core.autocrlf input
    git config --global core.excludesfile ~/.gitignore_global
    git config --global core.ignorecase false
    git config --global core.longpaths true
    git config --global core.quotepath false
    git config --global core.pager 'LESSCHARSET=utf-8 less'
    git config --global core.sshcommand "'$(Get-Command ssh | Select-Object -ExpandProperty Source)'"
    git config --global fetch.prune true
    git config --global ghq.root ~/dev
    git config --global init.defaultBranch main
    git config --global push.default simple
    git config --global sequence.editor "'$(Get-Command code-insiders | Select-Object -ExpandProperty Source)' --wait"

    if ((Get-Command gpg -ErrorAction SilentlyContinue)) {
        git config --global commit.gpgsign true
        git config --global gpg.program "'$(Get-Command gpg | Select-Object -ExpandProperty Source | Resolve-Path | Select-Object -ExpandProperty Path)'"
    }

    git config --global --add safe.directory "$('~/dev' | Resolve-Path )*"
}

function global:Set-GPGConfig {
    $pinentryPath = ${env:ProgramFiles}, ${env:ProgramFiles(x86)} | ForEach-Object {
        $path = "${_}\Gpg4win\bin\pinentry.exe"
        if (Test-Path $path) {
            "pinentry-program ${path}"
        }
    } | Where-Object { $_ -ne $null } | Select-Object -First 1
    @"
default-cache-ttl 86400
max-cache-ttl 86400

$pinentryPath
"@ | Set-Content "$env:APPDATA/gnupg/gpg-agent.conf"

    # currently unused.
    @'
# loopback is not work with VS Code.
# VS Code hang up if you commit with signing.
# pinentry-mode loopback
'@ | Set-Content "$env:APPDATA/gnupg/gpg.conf"
}

function New-GitLocalRepository {
    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Path
    )

    $fullPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $Path))

    if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
        Write-Error "Path '$fullPath' is a file."
        return
    }

    if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) {
        New-Item -ItemType Directory -Path $fullPath | Out-Null
        Write-Information "Created directory '$fullPath'."
    }

    if (Test-Path -LiteralPath (Join-Path $fullPath '.git')) {
        Write-Warning "Git repository already exists in '$fullPath'."
        return
    }

    if (-not $PSCmdlet.ShouldProcess($fullPath, 'Initialize Git repository and create initial commit')) {
        return
    }

    git -C $fullPath init
    if ($LASTEXITCODE -ne 0) {
        Write-Error "git init failed in '$fullPath'."
        return
    }

    git -C $fullPath commit --allow-empty --message 'Initial commit.'
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Initial commit failed in '$fullPath'. Check git user.name/user.email and GPG settings."
        return
    }

    Write-Information "Initialized empty Git repository and created initial commit in '$fullPath'."
}

function New-GitHubCompareUrl {
    param (
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]
        $Repository,
        [Parameter(Mandatory, Position = 1)]
        [ValidateNotNullOrEmpty()]
        [string]
        $FromCommit,
        [Parameter(Position = 2)]
        [ValidateNotNullOrEmpty()]
        [string]
        $ToCommit = 'HEAD'
    )
    "https://github.com/${Repository}/compare/${FromCommit}...${ToCommit}"
}

function New-GitHubCoAuthoredBy {
    param (
        [Parameter(Mandatory, Position = 0)]
        [ValidateSet(
            'dependabot',
            'github-actions',
            'github-copilot-cli-agent',
            'github-copilot-code-review',
            'github-copilot-coding-agent',
            'chatgpt-codex',
            'openai-codex')]
        $CoAuthor
    )
    # about co-author. https://docs.github.com/en/pull-requests/committing-changes-to-your-project/creating-and-editing-commits/creating-a-commit-with-multiple-authors
    "Co-authored-by: $(switch ($CoAuthor) {
        'dependabot' { 'dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>' }
        'github-actions' { 'github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>' }
        'github-copilot-cli-agent' { 'Copilot <223556219+Copilot@users.noreply.github.com>' }
        'github-copilot-code-review' { 'Copilot <175728472+Copilot@users.noreply.github.com>' }
        'github-copilot-coding-agent' { 'copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>' }
        'chatgpt-codex' { 'chatgpt-codex-connector[bot] <199175422+chatgpt-codex-connector[bot]@users.noreply.github.com>' }
        'openai-codex' { 'codex <codex@openai.com>' }
        Default { throw "Unsupported co-author: $CoAuthor" }
    })"
}

if (Get-Command -Name gh -ErrorAction SilentlyContinue) {
    function Install-GitHubCliExtension {
        [CmdletBinding()]
        param (
            [Parameter(Mandatory, Position = 0)]
            [ValidateNotNullOrEmpty()]
            [string]
            $Repository
        )
        $extensions = gh extension list
        if ($LASTEXITCODE -ne 0) {
            throw 'Failed to list GitHub CLI extensions.'
        }
        if (($extensions -split '\s+') -contains $Repository) {
            return
        }
        gh extension install $Repository
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install GitHub CLI extension '$Repository'."
        }
    }

    gh completion -s powershell | Out-String | Invoke-Expression
    $extensions = gh extension list
    if ($LASTEXITCODE -eq 0) {
        if (($extensions -split '\s+') -contains 'github/gh-aw') {
            gh aw completion powershell | Out-String | Invoke-Expression
        }
        else {
            Write-Information 'gh-aw is not installed. Run `Install-GitHubCliExtension github/gh-aw` to install it.'
        }
    }
}

if (Get-Command -Name 'gpgconf' -ErrorAction SilentlyContinue) {
    function Import-GitHubPublicKey {
        [CmdletBinding(SupportsShouldProcess)]
        param ()
        # https://github.blog/news-insights/company-news/rotating-credentials-for-github-com-and-new-ghes-patches/
        Invoke-WebRequest 'https://github.com/web-flow.gpg' | ForEach-Object {
            $PublicKey = $_.Content
            if ($PSCmdlet.ShouldProcess("Import GitHub's GPG public key")) {
                $PublicKey | gpg --import
                if (gpg --list-secret-keys | Select-String -Quiet 'sec') {
                    gpg --quick-lsign-key 968479A1AFF927E37D1A566BB5690EEEBB952194
                }
                else {
                    Write-Warning 'No secret key; skip lsign'
                }
            }
            else {
                $PublicKey | gpg --import-options show-only --import
                $PublicKey | gpg --with-fingerprint --show-keys
            }
        }
    }

    function Start-GpgAgentWarmup {
        if ([Environment]::GetCommandLineArgs() -match '^--?NonI(nteractive)?$') {
            return
        }
        $jobName = 'PwshProfileGpgWarmup'
        if (Get-Job -Name $jobName -ErrorAction Ignore | Where-Object { $_.State -notin 'Completed', 'Failed', 'Stopped' }) {
            return
        }
        Start-Job -Name $jobName -ScriptBlock {
            gpgconf --launch gpg-agent | Out-Null
            # NOTE: open pinentry for caching passphrase.
            'warmup' | gpg --clearsign *> $null
        } | Out-Null
    }

    function Restart-GpgAgent {
        [CmdletBinding()]
        param ()
        gpgconf --kill keyboxd
        gpgconf --kill gpg-agent
        gpgconf --launch gpg-agent
        "warmup" | & gpg --clearsign
        Write-Information 'Restarted gpg-agent.'
    }
}
