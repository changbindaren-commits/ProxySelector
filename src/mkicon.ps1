# 生成 app.ico：现代圆角蓝青渐变底 + 精选分流路由图标（虚线直连底线 + 高亮弧线代理箭头）
Add-Type -AssemblyName System.Drawing
$pngs = foreach ($n in 16,20,24,32,48,64,256) {
  $b = New-Object Drawing.Bitmap $n,$n
  $g = [Drawing.Graphics]::FromImage($b)
  $g.SmoothingMode = 'AntiAlias'
  $g.PixelOffsetMode = 'HighQuality'
  $u = $n / 32.0
  $pad = if ($n -ge 32) { 1.0 * $u } else { 0.0 }
  $wRect = $n - 2 * $pad
  $r = 15.0 * $u
  $p = New-Object Drawing.Drawing2D.GraphicsPath
  $p.AddArc($pad, $pad, $r, $r, 180, 90)
  $p.AddArc($pad + $wRect - $r, $pad, $r, $r, 270, 90)
  $p.AddArc($pad + $wRect - $r, $pad + $wRect - $r, $r, $r, 0, 90)
  $p.AddArc($pad, $pad + $wRect - $r, $r, $r, 90, 90)
  $p.CloseFigure()

  # 现代 FlClash 风格蓝青渐变底
  $rect = New-Object Drawing.RectangleF $pad, $pad, $wRect, $wRect
  $bg = New-Object Drawing.Drawing2D.LinearGradientBrush $rect, ([Drawing.Color]::FromArgb(255, 37, 99, 235)), ([Drawing.Color]::FromArgb(255, 6, 182, 212)), 45.0
  $g.FillPath($bg, $p)
  $bg.Dispose()

  # 顶部柔光高光
  if ($n -ge 24) {
    $g.SetClip($p)
    $hl = New-Object Drawing.Drawing2D.LinearGradientBrush (New-Object Drawing.RectangleF 0, 0, $n, ($n * 0.55)), ([Drawing.Color]::FromArgb(65, 255, 255, 255)), ([Drawing.Color]::FromArgb(0, 255, 255, 255)), 90.0
    $g.FillRectangle($hl, 0, 0, $n, $n * 0.55)
    $hl.Dispose()
    $g.ResetClip()
    $rim = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(55, 255, 255, 255)), (1.0 * $u)
    $g.DrawPath($rim, $p)
    $rim.Dispose()
  }

  # 底部半透明直连基线
  if ($n -ge 24) {
    $basePen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(135, 255, 255, 255)), (2.2 * $u)
    $basePen.StartCap = 'Round'; $basePen.EndCap = 'Round'
    $g.DrawLine($basePen, 7.5 * $u, 22.5 * $u, 24.5 * $u, 22.5 * $u)
    $basePen.Dispose()
  }

  # 主视觉：高光代理跃迁弧线 + 箭头 + 起点节点
  $arcPen = New-Object Drawing.Pen ([Drawing.Color]::White), (3.0 * $u)
  $arcPen.StartCap = 'Round'; $arcPen.EndCap = 'Round'; $arcPen.LineJoin = 'Round'
  $pathArc = New-Object Drawing.Drawing2D.GraphicsPath
  $pathArc.AddBezier(7.5 * $u, 21.5 * $u, 9.5 * $u, 8.5 * $u, 19.5 * $u, 8.5 * $u, 23.8 * $u, 14.5 * $u)
  $g.DrawPath($arcPen, $pathArc)

  # 箭头头部
  $g.DrawLines($arcPen, [Drawing.PointF[]]@(
    (New-Object Drawing.PointF (19.0 * $u), (14.4 * $u)),
    (New-Object Drawing.PointF (24.2 * $u), (14.8 * $u)),
    (New-Object Drawing.PointF (23.0 * $u), (9.8 * $u))
  ))

  # 起点高亮圆点
  $dotR = 2.6 * $u
  $g.FillEllipse([Drawing.Brushes]::White, (7.5 * $u - $dotR), (21.5 * $u - $dotR), 2 * $dotR, 2 * $dotR)

  $arcPen.Dispose(); $pathArc.Dispose(); $p.Dispose(); $g.Dispose()
  $m = New-Object IO.MemoryStream
  $b.Save($m, [Drawing.Imaging.ImageFormat]::Png)
  if ($n -eq 256) { $b.Save("$PSScriptRoot\..\icon_preview.png", [Drawing.Imaging.ImageFormat]::Png) }
  $b.Dispose()
  ,@($n, $m.ToArray())
}
$o = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $o
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$pngs.Count)
$off = 6 + 16 * $pngs.Count
foreach ($x in $pngs) {
  $s = [byte]($x[0] % 256)
  $w.Write($s); $w.Write($s); $w.Write([byte]0); $w.Write([byte]0)
  $w.Write([uint16]1); $w.Write([uint16]32)
  $w.Write([uint32]$x[1].Length); $w.Write([uint32]$off)
  $off += $x[1].Length
}
foreach ($x in $pngs) { $w.Write([byte[]]$x[1]) }
[IO.File]::WriteAllBytes("$PSScriptRoot\app.ico", $o.ToArray())
