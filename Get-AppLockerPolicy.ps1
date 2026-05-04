<#
.SYNOPSIS
  Capture the effective AppLocker policy and pipe it through applocker.py.

.DESCRIPTION
  Thin wrapper around `Get-AppLockerPolicy -Effective -Xml`. Writes the policy
  to a temporary file (UTF-8) and passes it to `python applocker.py` together
  with any extra arguments you supply.

.EXAMPLE
  .\Get-AppLockerPolicy.ps1 analyze

.EXAMPLE
  .\Get-AppLockerPolicy.ps1 filter --risky --format json

.EXAMPLE
  .\Get-AppLockerPolicy.ps1 parse --pretty
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Args
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here "applocker.py"
if (-not (Test-Path $script)) {
    Write-Error "applocker.py not found next to this wrapper ($script)."
    exit 1
}

$tmp = [IO.Path]::GetTempFileName()
$xmlPath = "$tmp.xml"
Move-Item -Path $tmp -Destination $xmlPath -Force | Out-Null

try {
    $xml = Get-AppLockerPolicy -Effective -Xml
    [IO.File]::WriteAllText($xmlPath, $xml, [Text.UTF8Encoding]::new($false))
    & python $script @Args $xmlPath
    exit $LASTEXITCODE
}
finally {
    Remove-Item $xmlPath -ErrorAction SilentlyContinue
}
