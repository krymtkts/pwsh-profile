if (-not (Get-Command -Name sn, sncli -ErrorAction SilentlyContinue)) {
    Write-Error @'
sn,sncli are not found. Install sn with following command.
`Install-GoModules`
'@
    return
}

# NOTE: command name will be 'sncli' when built with go install.
Set-Alias sn -Value sncli -Option ReadOnly -Force -Scope Global

Register-ArgumentCompleter -Native -Command sn -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $separators = $commandAst.CommandElements.Where({ $_.Extent.Text -eq '--' -or $_.Value -eq '--' })
    $command = if ($separators.Count -eq 0) {
        $commandAst
    }
    elseif ($separators.Count -eq 1 -and ($wordToComplete -eq '--' -and $cursorPosition -eq $commandAst.Extent.EndOffset)) {
        "$commandAst" -replace '--$'
    }
    else {
        # NOTE: A standalone '--' disables completion in urfave/cli v2, so pressing Tab can run the command.
        return
    }
    Invoke-Expression "$command --generate-bash-completion" | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}

# NOTE: require `sncli session --add` before use this.
function global:Open-SnNotes {
    param (
        [Parameter(Mandatory,
            Position = 0,
            ValueFromPipeline = $true,
            ValueFromPipelineByPropertyName = $true)]
        [ValidateNotNullOrEmpty()]
        [String]
        $Title
    )
    $n = sn --use-session get note --title $Title
    if (-not $n) {
        Write-Error "sn get note --title $Title failed."
        return
    }
    if ($n -and ($n -in 'secret not found in keyring', 'invalid session found in keyring')) {
        Write-Host 'renew standardnotes session.'
        sn session --remove
        sn session --add
        $n = sn --use-session get note --title $Title
    }
    if ($n -and ($n -like 'no matches*')) {
        Write-Host 'no notes found.'
        return
    }
    else {
        try {
            $n | ConvertFrom-Json | Select-Object -ExpandProperty items | ForEach-Object {
                $_.content.text
            } | code -
        }
        catch {
            Write-Error "failed to open notes.`n$n`n${_}"
        }
    }
}