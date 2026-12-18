$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$icoPath = Join-Path $root 'app.ico'
$manifestPath = Join-Path $root 'app.manifest'
$outExe = Join-Path $root 'QuickIPSwitch.exe'

# 1. Generate a crisp modern 64x64 rounded-square IP / network icon
Add-Type -AssemblyName System.Drawing
$size = 64
$bmp = New-Object System.Drawing.Bitmap($size, $size)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
$g.Clear([System.Drawing.Color]::Transparent)

# Rounded square background with sleek cyan-to-blue gradient
$rect = New-Object System.Drawing.Rectangle(4, 4, 56, 56)
$r = 14
$d = $r * 2
$bgPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$bgPath.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
$bgPath.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
$bgPath.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
$bgPath.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
$bgPath.CloseFigure()

$gradBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    (New-Object System.Drawing.Point(4, 4)),
    (New-Object System.Drawing.Point(60, 60)),
    [System.Drawing.Color]::FromArgb(255, 14, 165, 233),
    [System.Drawing.Color]::FromArgb(255, 37, 99, 235)
)
$g.FillPath($gradBrush, $bgPath)

$borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(200, 186, 230, 253), 2.0)
$g.DrawPath($borderPen, $bgPath)

# Bold "IP" letters in center-top
$font = New-Object System.Drawing.Font('Segoe UI', 21, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$sf = New-Object System.Drawing.StringFormat
$sf.Alignment = [System.Drawing.StringAlignment]::Center
$sf.LineAlignment = [System.Drawing.StringAlignment]::Center
$whiteBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
$g.DrawString('IP', $font, $whiteBrush, (New-Object System.Drawing.RectangleF(4, 9, 56, 28)), $sf)

# Bidirectional switch arrows below "IP"
$arrowPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(245, 224, 242, 254), 3.0)
$arrowPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$arrowPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
# Right arrow
$g.DrawLine($arrowPen, 16, 41, 47, 41)
$g.DrawLine($arrowPen, 41, 36, 47, 41)
$g.DrawLine($arrowPen, 41, 46, 47, 41)
# Left arrow
$g.DrawLine($arrowPen, 48, 50, 17, 50)
$g.DrawLine($arrowPen, 23, 45, 17, 50)
$g.DrawLine($arrowPen, 23, 55, 17, 50)

$g.Dispose()
$gradBrush.Dispose()
$borderPen.Dispose()
$bgPath.Dispose()
$font.Dispose()
$sf.Dispose()
$whiteBrush.Dispose()
$arrowPen.Dispose()

# Save as ICO wrapping PNG
$msPng = New-Object System.IO.MemoryStream
$bmp.Save($msPng, [System.Drawing.Imaging.ImageFormat]::Png)
$pngBytes = $msPng.ToArray()
$msPng.Dispose()
$bmp.Dispose()

$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]1)
$bw.Write([Byte]64)
$bw.Write([Byte]64)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]32)
$bw.Write([UInt32]$pngBytes.Length)
$bw.Write([UInt32]22)
$bw.Write($pngBytes)
$bw.Dispose()
$fs.Dispose()

Write-Host "Generated icon: $icoPath"

# 2. Compile with .NET Framework 4.x csc.exe
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { throw "csc.exe not found at $csc" }

$sources = @(
    (Join-Path $root 'Program.cs'),
    (Join-Path $root 'NetSwitchHelper.cs'),
    (Join-Path $root 'ProxyHelper.cs'),
    (Join-Path $root 'NetworkTester.cs')
)

$argsList = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/utf8output',
    '/platform:anycpu',
    "/win32manifest:$manifestPath",
    "/win32icon:$icoPath",
    "/out:$outExe",
    '/reference:System.dll',
    '/reference:System.Core.dll',
    '/reference:System.Drawing.dll',
    '/reference:System.Windows.Forms.dll'
) + $sources

& $csc @argsList
if ($LASTEXITCODE -ne 0) { throw "Compilation failed with exit code $LASTEXITCODE" }

$fi = Get-Item $outExe
Write-Host "Build succeeded: $($fi.FullName) ($($fi.Length) bytes)"
