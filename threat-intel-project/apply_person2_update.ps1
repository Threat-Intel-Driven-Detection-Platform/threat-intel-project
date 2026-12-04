$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$networkRoot = Join-Path $projectRoot 'network'
$obsolete = @(
    'build_final_coverage_report.py',
    'http_matcher.py',
    'inspect_host_groups.py',
    'inspect_missing_dns.py',
    'normalize_detection_outputs.py',
    'validate_ioc_coverage.py',
    'validate_ioc_coverage_matcher_aligned.py',
    'test_http_matcher.py',
    'test_direction_validation.py',
    'test_matcher.py',
    'validate_outputs.py',
    'validate_parsers.py'
)
foreach ($name in $obsolete) {
    $file = Join-Path $networkRoot $name
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        Remove-Item -LiteralPath $file -Force
    }
}
$cache = Join-Path $networkRoot '__pycache__'
if (Test-Path -LiteralPath $cache -PathType Container) {
    $resolvedCache = (Resolve-Path -LiteralPath $cache).Path
    if ($resolvedCache.StartsWith($networkRoot, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolvedCache -Recurse -Force
    }
}
Write-Host 'Person 2 update applied; obsolete network scratch scripts removed.'
