function Save-ProfileFile {
    param (
        [Parameter(Mandatory)]
        [string]
        $RelativePath
    )
    $baseUrl = 'https://raw.githubusercontent.com/krymtkts/pwsh-profile/main'
    $params = @{
        Uri = "${baseUrl}/${RelativePath}?$(Get-Random)" # NOTE: prevent caching
        Headers = @{
            'Cache-Control' = 'no-cache'
        }
        OutFile = "${PSScriptRoot}/${RelativePath}"
    }
    Invoke-WebRequest @params -ErrorAction Stop | Out-Null
}

function Update-ProfileFiles {
    param (
        [switch]
        $IncludeProfile
    )
    if ($IncludeProfile) {
        Save-ProfileFile -RelativePath 'Microsoft.PowerShell_profile.ps1'
        if (-not (Test-Path "${PSScriptRoot}/Microsoft.VSCode_profile.ps1")) {
            New-Item -ItemType HardLink -Path $PSScriptRoot -Name 'Microsoft.VSCode_profile.ps1' -Value "${PSScriptRoot}/Microsoft.PowerShell_profile.ps1"
        }
    }

    @(
        'AWS'
        'Autocomplete'
        'Dotnet'
        'Functions'
        'Get-Hash'
        'Git'
        'Go'
        'Mod'
        'Nodejs'
        'PSResource'
        'Pocof'
        'Psake'
        'Python'
        'StandardNotes'
        'Strings'
        'Windows'
    ) | ForEach-Object {
        $directory = "${PSScriptRoot}/Scripts/${_}"
        if (-not (Test-Path $directory)) {
            New-Item -ItemType Directory -Path $directory -Force | Out-Null
            Write-Host "Created directory: $directory"
        }
        Save-ProfileFile -RelativePath "Scripts/${_}/${_}.psm1"
    }
}

Export-ModuleMember -Function Update-ProfileFiles
