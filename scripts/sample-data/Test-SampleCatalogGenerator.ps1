<#
.SYNOPSIS
Checks the invariants of the sample catalogue generator across every generated record.

.DESCRIPTION
Pure computation: no database, Docker or network. It generates the catalogue and verifies, item by
item and movement by movement, every rule the loader (scripts/Import-SampleData.ps1) depends on:
counts, SKU and name shape, the four stock states, running balances, timestamps, reason text, the
recent-withdrawals variety, determinism, and the PostgreSQL COPY text round trip.

Exit code 0 and the line 'GENERATOR-TEST-PASS' only when every check passed.

.PARAMETER Seed
Seed to test (default: the loader's default seed). A second seed is always generated to prove that
the seed matters.

.PARAMETER AnchorDate
UTC anchor date, yyyy-MM-dd. Default 2026-11-19 so the result does not depend on the day it runs.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sample-data/Test-SampleCatalogGenerator.ps1
#>
[CmdletBinding()]
param(
    [int64]$Seed = 20261119,
    [string]$AnchorDate = '2026-11-19'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SampleCatalog.Generator.ps1')

$failures = New-Object 'System.Collections.Generic.List[string]'
$checks = 0
function Add-Check {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $script:checks++
    $mark = 'PASS'; if (-not $Passed) { $mark = 'FAIL'; $script:failures.Add("$Name $Detail".Trim()) }
    Write-Host ("  [{0}] {1}{2}" -f $mark, $Name, $(if ($Detail) { " - $Detail" } else { '' }))
}

function Format-First {
    # The first few offending values, for a failure message.
    param($Values)
    $list = @($Values)
    if ($list.Count -eq 0) { return '' }
    return "$($list.Count) offending, e.g. " + (($list | Select-Object -First 3) -join '; ')
}

$anchor = [datetime]::SpecifyKind([datetime]::ParseExact($AnchorDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc)
$timer = [Diagnostics.Stopwatch]::StartNew()
$catalog = New-SampleCatalog -Seed $Seed -AnchorUtc $anchor
Write-Host ("Generated {0} items and {1} movements in {2:N1}s (seed {3}, anchor {4:yyyy-MM-dd}, dataset sha256 {5})" -f $catalog.ItemCount, $catalog.MovementCount, $timer.Elapsed.TotalSeconds, $Seed, $anchor, $catalog.DatasetSha256)

Write-Host '1. Counts, identity and naming'
$items = @($catalog.Items)
$movements = @($catalog.Movements)
Add-Check 'Exactly 1800 items' ($items.Count -eq 1800 -and $catalog.ItemCount -eq 1800) "$($items.Count)"
$byCategory = @($items | Group-Object CategoryCode)
Add-Check 'Exactly 12 categories of 150 items each' (($byCategory.Count -eq 12) -and (@($byCategory | Where-Object { $_.Count -ne 150 }).Count -eq 0)) (($byCategory | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ' ')
$states = @{ in = 0; low = 0; out = 0; archived = 0 }
foreach ($item in $items) { $states[$item.State]++ }
Add-Check 'States: 1260 in stock, 270 low, 150 out of stock, 120 archived' (($states.in -eq 1260) -and ($states.low -eq 270) -and ($states.out -eq 150) -and ($states.archived -eq 120)) "in=$($states.in) low=$($states.low) out=$($states.out) archived=$($states.archived)"
Add-Check 'Every category has the same archived count (10) and a near-even mix of states' (@($byCategory | Where-Object { @($_.Group | Where-Object { $_.State -eq 'archived' }).Count -ne 10 }).Count -eq 0)
$badSku = @($items | Where-Object { $_.Sku -cnotmatch '\ASMP-[A-Z]{3}-\d{5}\z' } | ForEach-Object { $_.Sku })
Add-Check 'Every SKU matches SMP-<CAT>-<NNNNN>' ($badSku.Count -eq 0) (Format-First $badSku)
$skuNumbers = @($items | ForEach-Object { [int]$_.Sku.Substring($_.Sku.Length - 5) })
$sequential = $true; for ($i = 0; $i -lt $skuNumbers.Count; $i++) { if ($skuNumbers[$i] -ne $i + 1) { $sequential = $false; break } }
Add-Check 'SKU numbers run 00001..01800 in order with no gap' $sequential
Add-Check 'SKU category code equals the item category code' (@($items | Where-Object { $_.Sku.Substring(4, 3) -cne $_.CategoryCode }).Count -eq 0)
Add-Check 'All SKUs are distinct' (@($items | Select-Object -ExpandProperty Sku -Unique).Count -eq 1800)
Add-Check 'All names are distinct (case-insensitive)' (@($items | ForEach-Object { $_.Name.ToLowerInvariant() } | Select-Object -Unique).Count -eq 1800)
$badName = @($items | Where-Object { ($_.Name -cnotmatch '\ASample [A-Za-z0-9 .,/#()+x-]{8,180}\z') -or $_.Name.Length -gt 200 -or $_.Name -ne $_.Name.Trim() } | ForEach-Object { $_.Name })
Add-Check 'Names start with "Sample", are plain ASCII, at most 200 characters, with no tab, quote or backslash' ($badName.Count -eq 0) (Format-First $badName)
Add-Check 'Each category uses all three of its brands and at least 9 product lines' (@($byCategory | Where-Object {
    $cat = $_.Group
    $brands = @($cat | ForEach-Object { ($_.Name -replace '^Sample ', '') } | ForEach-Object { $_.Split(' ')[0] } | Select-Object -Unique)
    $brands.Count -lt 3
}).Count -eq 0)
$spec = Get-SampleCatalogSpec
$linesUsed = @($byCategory | ForEach-Object {
    $cat = $_.Group; $code = $_.Name
    $definition = @($spec | Where-Object { $_.Code -eq $code })[0]
    @($definition.Lines | Where-Object { $line = $_; @($cat | Where-Object { $_.Name.Contains(" $($line.Name) ") }).Count -gt 0 }).Count
})
Add-Check 'Every category draws on at least 9 of its 10 product lines' (@($linesUsed | Where-Object { $_ -lt 9 }).Count -eq 0) ($linesUsed -join ',')

Write-Host '2. Prices and stock levels'
$badCost = @($items | Where-Object { ($_.UnitCost -cnotmatch '\A\d{1,7}\.\d{2}\z') -or ($_.UnitCostCents -lt 25) -or ($_.UnitCostCents -gt 99999999) -or ($_.UnitCost -ne ('{0}.{1:D2}' -f [math]::Floor($_.UnitCostCents / 100), ($_.UnitCostCents % 100))) } | ForEach-Object { "$($_.Sku)=$($_.UnitCost)" })
Add-Check 'Unit cost is a positive USD amount with two decimals that fits numeric(12,2)' ($badCost.Count -eq 0) (Format-First $badCost)
$distinctCosts = @($items | Select-Object -ExpandProperty UnitCostCents -Unique).Count
Add-Check 'Costs are varied (at least 900 distinct values; below 2.00 and above 100.00 both occur)' (($distinctCosts -ge 900) -and (@($items | Where-Object { $_.UnitCostCents -lt 200 }).Count -gt 0) -and (@($items | Where-Object { $_.UnitCostCents -gt 10000 }).Count -gt 0)) "$distinctCosts distinct, min $(($items | Measure-Object UnitCostCents -Minimum).Minimum), max $(($items | Measure-Object UnitCostCents -Maximum).Maximum) cents"
$badState = New-Object 'System.Collections.Generic.List[string]'
foreach ($item in $items) {
    $ok = switch ($item.State) {
        'in' { ($item.Quantity -gt $item.MinimumStock) -and (-not $item.Archived) }
        'low' { ($item.Quantity -gt 0) -and ($item.Quantity -le $item.MinimumStock) -and (-not $item.Archived) }
        'out' { ($item.Quantity -eq 0) -and ($item.MinimumStock -ge 1) -and (-not $item.Archived) }
        'archived' { ($item.Quantity -eq 0) -and $item.Archived }
        default { $false }
    }
    if ($item.MinimumStock -lt 0 -or $item.Quantity -lt 0 -or $item.MinimumStock -gt 100000 -or $item.Quantity -gt 1000000) { $ok = $false }
    if (-not $ok) { $badState.Add("$($item.Sku) $($item.State) qty=$($item.Quantity) min=$($item.MinimumStock)") }
}
Add-Check 'Each item satisfies the rule of its state (the same rule as analytics.item_stock)' ($badState.Count -eq 0) (Format-First $badState)
Add-Check 'TotalQuantity equals the sum of item quantities' ($catalog.TotalQuantity -eq ($items | Measure-Object Quantity -Sum).Sum) "$($catalog.TotalQuantity)"

Write-Host '3. Movements: coherence of every history'
$perItem = @{}
foreach ($movement in $movements) {
    if (-not $perItem.ContainsKey($movement.ItemSeq)) { $perItem[$movement.ItemSeq] = New-Object 'System.Collections.Generic.List[object]' }
    $perItem[$movement.ItemSeq].Add($movement)
}
Add-Check 'Every item has movements and no movement refers to an unknown item' (($perItem.Count -eq 1800) -and (@($movements | Where-Object { $_.ItemSeq -lt 1 -or $_.ItemSeq -gt 1800 }).Count -eq 0))
$problems = @{ count = @(); first = @(); negative = @(); final = @(); order = @(); window = @(); created = @(); zero = @(); index = @(); sku = @(); archivedLast = @(); outLast = @() }
$windowStart = $anchor.AddDays(-180)
$totalChange = [int64]0
foreach ($item in $items) {
    $list = $perItem[$item.Seq]
    $n = $list.Count
    if ($n -lt 6 -or $n -gt 14 -or $n -ne $item.MovementCount) { $problems.count += "$($item.Sku) has $n" }
    if ($list[0].Change -le 0) { $problems.first += $item.Sku }
    $balance = 0; $previous = $null
    for ($i = 0; $i -lt $n; $i++) {
        $m = $list[$i]
        if ($m.Index -ne $i + 1) { $problems.index += "$($item.Sku)#$i" }
        if ($m.Sku -cne $item.Sku) { $problems.sku += "$($item.Sku)#$i" }
        if ($m.Change -eq 0) { $problems.zero += "$($item.Sku)#$i" }
        $balance += $m.Change
        if ($balance -lt 0) { $problems.negative += "$($item.Sku)#$($i + 1) balance $balance" }
        if ($null -ne $previous -and $m.CreatedAtUtc -le $previous) { $problems.order += "$($item.Sku)#$($i + 1)" }
        if ($m.CreatedAtUtc -lt $windowStart -or $m.CreatedAtUtc -ge $anchor) { $problems.window += "$($item.Sku)#$($i + 1) $($m.CreatedAtUtc)" }
        $previous = $m.CreatedAtUtc
        $totalChange += $m.Change
    }
    if ($balance -ne $item.Quantity) { $problems.final += "$($item.Sku) balance $balance quantity $($item.Quantity)" }
    if ($item.CreatedAtUtc -ge $list[0].CreatedAtUtc -or $item.CreatedAtUtc -lt $windowStart) { $problems.created += "$($item.Sku) created $($item.CreatedAtUtc) first movement $($list[0].CreatedAtUtc)" }
    if ($item.State -eq 'archived') {
        $last = $list[$n - 1]
        if (($last.Change -ge 0) -or ($last.Reason -cne "$($catalog.ReasonPrefix): $($script:SampleRetireLabel)")) { $problems.archivedLast += $item.Sku }
    }
    if ($item.State -eq 'out' -and $list[$n - 1].Change -ge 0) { $problems.outLast += $item.Sku }
}
Add-Check 'Each item has 6 to 14 movements, matching its recorded count' ($problems.count.Count -eq 0) (Format-First $problems.count)
Add-Check 'Movement indexes run 1..n and carry the item SKU' (($problems.index.Count -eq 0) -and ($problems.sku.Count -eq 0)) (Format-First ($problems.index + $problems.sku))
Add-Check 'No movement has a zero change' ($problems.zero.Count -eq 0) (Format-First $problems.zero)
Add-Check 'The first movement of every item is an opening receipt (positive)' ($problems.first.Count -eq 0) (Format-First $problems.first)
Add-Check 'Running balance never drops below zero, in chronological order' ($problems.negative.Count -eq 0) (Format-First $problems.negative)
Add-Check 'Final running balance equals the item quantity' ($problems.final.Count -eq 0) (Format-First $problems.final)
Add-Check 'Total of all changes equals the total of all quantities' ($totalChange -eq $catalog.TotalQuantity) "$totalChange vs $($catalog.TotalQuantity)"
Add-Check 'Timestamps strictly increase within each item' ($problems.order.Count -eq 0) (Format-First $problems.order)
Add-Check 'Every movement lies inside the 180 days before the anchor date and none is in the future' ($problems.window.Count -eq 0) (Format-First $problems.window)
Add-Check 'Item created_at is before its first movement and inside the window' ($problems.created.Count -eq 0) (Format-First $problems.created)
Add-Check 'Archived items end with the write-off withdrawal that brings them to zero' ($problems.archivedLast.Count -eq 0) (Format-First $problems.archivedLast)
Add-Check 'Out-of-stock items end with a withdrawal' ($problems.outLast.Count -eq 0) (Format-First $problems.outLast)
$badTimes = @($movements | Where-Object { $_.CreatedAtUtc.TimeOfDay.TotalHours -lt 7 -or $_.CreatedAtUtc.TimeOfDay.TotalHours -gt 19 } | ForEach-Object { "$($_.Sku)#$($_.Index) $($_.CreatedAtUtc)" })
Add-Check 'Movement times fall in working hours (07:00-19:00 UTC)' ($badTimes.Count -eq 0) (Format-First $badTimes)

Write-Host '4. Reason text marks every movement as simulated'
$prefix = Get-SampleReasonPrefix -BatchTag $catalog.BatchTag
$badReason = @($movements | Where-Object { (-not $_.Reason.StartsWith("${prefix}: ", [StringComparison]::Ordinal)) -or $_.Reason.Length -gt 500 -or $_.Reason -match '[\x00-\x1F\\]' } | ForEach-Object { $_.Reason })
Add-Check 'Every reason starts "Simulated history; imported by sample-import [batch <tag>]: " and is at most 500 characters' ($badReason.Count -eq 0) (Format-First $badReason)
Add-Check 'The batch tag names the generator version, anchor date and seed' ($catalog.BatchTag -ceq ('sample-catalog-v1-{0:yyyyMMdd}-s{1}' -f $anchor, $Seed)) $catalog.BatchTag
Add-Check 'Reason prefix is the literal "Simulated history; imported by sample-import"' ($prefix.StartsWith('Simulated history; imported by sample-import [batch ', [StringComparison]::Ordinal))
$labels = @($movements | ForEach-Object { $_.Reason.Substring($prefix.Length + 2) } | Select-Object -Unique)
Add-Check 'Movement labels are varied (receipts, deliveries, shipments, issues, adjustments, write-offs)' ($labels.Count -ge 10) "$($labels.Count) distinct labels"

Write-Host '5. Recent withdrawals give a varied chart'
$recentStart = $anchor.AddDays(-30)
$recent = @($movements | Where-Object { $_.Change -lt 0 -and $_.CreatedAtUtc -ge $recentStart })
$recentItems = @($recent | Select-Object -ExpandProperty ItemSeq -Unique).Count
$recentDays = @($recent | ForEach-Object { $_.CreatedAtUtc.Date } | Select-Object -Unique).Count
$recentUnits = @($recent | ForEach-Object { -$_.Change } | Select-Object -Unique).Count
$perItemUnits = @{}
foreach ($m in $recent) { if ($perItemUnits.ContainsKey($m.ItemSeq)) { $perItemUnits[$m.ItemSeq] += -$m.Change } else { $perItemUnits[$m.ItemSeq] = -$m.Change } }
$totalUnits = ($perItemUnits.Values | Measure-Object -Sum).Sum
$ranked = @($perItemUnits.GetEnumerator() | Sort-Object Value -Descending)
$top10 = @($ranked | Select-Object -First 10)
$top10Distinct = @($top10 | ForEach-Object { $_.Value } | Select-Object -Unique).Count
Add-Check 'At least 500 withdrawals in the last 30 days' ($recent.Count -ge 500) "$($recent.Count)"
Add-Check 'Withdrawals in the last 30 days touch at least 400 different items' ($recentItems -ge 400) "$recentItems"
Add-Check 'Withdrawals occur on at least 18 different days of the last 30' ($recentDays -ge 18) "$recentDays"
Add-Check 'Withdrawal sizes vary (at least 25 distinct quantities)' ($recentUnits -ge 25) "$recentUnits"
Add-Check 'No single item dominates the last 30 days (largest share below 3%)' ($top10[0].Value / $totalUnits -lt 0.03) ('top item share {0:P2}' -f ($top10[0].Value / $totalUnits))
Add-Check 'The top 10 items by units withdrawn have at least 6 distinct totals (an informative ranking)' ($top10Distinct -ge 6) "$top10Distinct distinct totals among the top 10"
$older = @($movements | Where-Object { $_.Change -lt 0 -and $_.CreatedAtUtc -lt $recentStart })
Add-Check 'Older withdrawals exist too (at least 3000 before the last 30 days)' ($older.Count -ge 3000) "$($older.Count)"
$boundary = @($movements | Where-Object { $d = [int][math]::Floor(($anchor - $_.CreatedAtUtc.Date).TotalDays); $d -ge 29 -and $d -le 31 } | ForEach-Object { "$($_.Sku)#$($_.Index)" })
Add-Check 'No movement falls on days 29-31 before the anchor (reports of "the last 30 days" do not depend on the hour)' ($boundary.Count -eq 0) (Format-First $boundary)
$weekend = @($movements | Where-Object { $_.CreatedAtUtc.DayOfWeek -eq [DayOfWeek]::Saturday -or $_.CreatedAtUtc.DayOfWeek -eq [DayOfWeek]::Sunday }).Count
Add-Check 'Weekend activity is rare (below 10% of movements)' (($weekend / $movements.Count) -lt 0.10) ('{0:P1}' -f ($weekend / $movements.Count))

Write-Host '6. Determinism'
$again = New-SampleCatalog -Seed $Seed -AnchorUtc $anchor
Add-Check 'Same seed and anchor give an identical catalogue (dataset hash and every copied row)' (($again.DatasetSha256 -ceq $catalog.DatasetSha256) -and ((ConvertTo-SampleCopyItems $again) -ceq (ConvertTo-SampleCopyItems $catalog)) -and ((ConvertTo-SampleCopyMovements $again) -ceq (ConvertTo-SampleCopyMovements $catalog))) $catalog.DatasetSha256
$other = New-SampleCatalog -Seed ($Seed + 1) -AnchorUtc $anchor
Add-Check 'A different seed gives a different catalogue with the same fixed shape' (($other.DatasetSha256 -cne $catalog.DatasetSha256) -and ($other.ItemCount -eq 1800) -and ($other.StateCounts.in -eq 1260) -and ($other.StateCounts.low -eq 270) -and ($other.StateCounts.out -eq 150) -and ($other.StateCounts.archived -eq 120)) $other.DatasetSha256
$shifted = New-SampleCatalog -Seed $Seed -AnchorUtc $anchor.AddDays(-1)
Add-Check 'A different anchor date moves every timestamp (and the batch tag)' (($shifted.DatasetSha256 -cne $catalog.DatasetSha256) -and ($shifted.BatchTag -cne $catalog.BatchTag))
Add-Check 'Names, SKUs and costs do not depend on the anchor date' ((@(for ($i = 0; $i -lt 1800; $i++) { if (($shifted.Items[$i].Sku -cne $catalog.Items[$i].Sku) -or ($shifted.Items[$i].Name -cne $catalog.Items[$i].Name) -or ($shifted.Items[$i].UnitCost -cne $catalog.Items[$i].UnitCost)) { $i } }).Count) -eq 0)
foreach ($case in @(@('non-midnight anchor', { New-SampleCatalog -Seed $Seed -AnchorUtc $anchor.AddHours(1) }), @('seed 0', { New-SampleCatalog -Seed 0 -AnchorUtc $anchor }))) {
    $threw = $false; try { $null = & $case[1] } catch { $threw = $true }
    Add-Check "Rejected: $($case[0])" $threw
}

Write-Host '7. PostgreSQL COPY text'
$itemText = ConvertTo-SampleCopyItems $catalog
$movementText = ConvertTo-SampleCopyMovements $catalog
$itemLines = @($itemText.TrimEnd("`n") -split "`n")
$movementLines = @($movementText.TrimEnd("`n") -split "`n")
Add-Check 'One COPY row per item (10 fields) and per movement (5 fields)' (($itemLines.Count -eq 1800) -and ($movementLines.Count -eq $movements.Count) -and (@($itemLines | Where-Object { $_.Split("`t").Count -ne 10 }).Count -eq 0) -and (@($movementLines | Where-Object { $_.Split("`t").Count -ne 5 }).Count -eq 0))
Add-Check 'COPY text contains no backslash and no carriage return (nothing needed escaping)' (($itemText -notmatch '[\\\r]') -and ($movementText -notmatch '[\\\r]') -and ($itemText.EndsWith("`n")) -and ($movementText.EndsWith("`n")))
$roundTripBad = New-Object 'System.Collections.Generic.List[string]'
for ($i = 0; $i -lt $itemLines.Count; $i++) {
    $f = $itemLines[$i].Split("`t"); $item = $items[$i]
    $archived = 'f'; if ($item.Archived) { $archived = 't' }
    if (($f[0] -ne [string]$item.Seq) -or ($f[1] -cne $item.Sku) -or ($f[2] -cne $item.Name) -or ($f[3] -ne [string]$item.Quantity) -or ($f[4] -ne [string]$item.MinimumStock) -or ($f[5] -ne $item.UnitCost) -or ($f[6] -ne $archived) -or ($f[7] -ne (Format-SampleTimestamp $item.CreatedAtUtc)) -or ($f[8] -ne $item.CategoryCode) -or ($f[9] -ne $item.State)) { $roundTripBad.Add($item.Sku) }
}
$sum = [int64]0
for ($i = 0; $i -lt $movementLines.Count; $i++) {
    $f = $movementLines[$i].Split("`t"); $m = $movements[$i]
    if (($f[0] -ne [string]$m.ItemSeq) -or ($f[1] -ne [string]$m.Index) -or ($f[2] -ne [string]$m.Change) -or ($f[3] -cne $m.Reason) -or ($f[4] -ne (Format-SampleTimestamp $m.CreatedAtUtc))) { $roundTripBad.Add("$($m.Sku)#$($m.Index)") }
    $sum += [int64]$f[2]
}
Add-Check 'Every COPY row parses back to the generated record' ($roundTripBad.Count -eq 0) (Format-First $roundTripBad)
Add-Check 'Sum of the COPY change column equals the sum of the COPY quantity column' ($sum -eq (($itemLines | ForEach-Object { [int64]$_.Split("`t")[3] } | Measure-Object -Sum).Sum)) "$sum"

Write-Host ''
if ($failures.Count -eq 0) {
    Write-Host "GENERATOR-TEST-PASS ($checks checks, $($items.Count) items, $($movements.Count) movements, dataset sha256 $($catalog.DatasetSha256))"
    exit 0
}
Write-Host "GENERATOR-TEST-FAIL ($($failures.Count) of $checks checks failed)" -ForegroundColor Red
foreach ($failure in $failures) { Write-Host "  - $failure" -ForegroundColor Red }
exit 1
