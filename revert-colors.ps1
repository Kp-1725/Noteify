# Revert CSS colors to original palette
$filePath = "f:\Hackathon\app\src\App.css"
$content = Get-Content $filePath -Raw

# Replace all purple colors with orange
$content = $content -replace '#8b5cf6', '#f1871f'
$content = $content -replace '#7c3aed', '#d76c1b'
$content = $content -replace '#5b3ba3', '#7f4f27'

# Revert modern grays to warm tones
$content = $content -replace '#1f2937', '#3c2415'
$content = $content -replace '#6b7280', '#6f6661'
$content = $content -replace '#9ca3af', '#95806c'
$content = $content -replace '#e0e5ed', '#d8ccbf'
$content = $content -replace '#e5e7eb', '#bda892'
$content = $content -replace '#f0f4f9', '#ebe8e8'
$content = $content -replace '#f9fafb', '#fff'
$content = $content -replace 'rgba\(248, 249, 250,', 'rgba(236, 226, 213,'
$content = $content -replace 'rgba\(79, 39, 131,', 'rgba(70, 46, 30,'
$content = $content -replace 'rgba\(139, 92, 246,', 'rgba(70, 46, 30,'
$content = $content -replace 'linear-gradient\(135deg, #f8f9fb 0%, #f3f5f9 100%\)', '#e6ddd1'
$content = $content -replace 'linear-gradient\(135deg, #f3e8ff 0%, #faf5ff 100%\)', '#f2871e'

# Revert specific styling (careful with order to avoid conflicts)
$content = $content -replace 'border-radius: 16px;', 'border-radius: 10px;'
$content = $content -replace 'box-shadow: 0 12px 24px rgba\(70, 46, 30, 0.1\);', 'box-shadow: 0 8px 16px rgba(70, 46, 30, 0.15);'
$content = $content -replace 'box-shadow: 0 4px 12px rgba\(70, 46, 30, 0.06\);', 'box-shadow: 0 2px 6px rgba(70, 46, 30, 0.08);'
$content = $content -replace 'padding: 1.1rem;', 'padding: 0.85rem;'

Set-Content $filePath $content
Write-Host 'Color palette reverted to orange/beige theme'
