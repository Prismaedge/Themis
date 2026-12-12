param(
  [Parameter(Mandatory=$true)][string]$FilePath,
  [ValidateSet('word','excel','ppt')][string]$Kind
)
$ErrorActionPreference = 'Stop'
$app = $null
try {
  $parts = @()
  if ($Kind -eq 'word') {
    $app = New-Object -ComObject Word.Application
    $app.AutomationSecurity = 3
    $app.DisplayAlerts = 0
    $document = $app.Documents.Open($FilePath, $false, $true)
    $parts += $document.Content.Text
    $document.Close($false)
  } elseif ($Kind -eq 'excel') {
    $app = New-Object -ComObject Excel.Application
    $app.AutomationSecurity = 3
    $app.DisplayAlerts = $false
    $book = $app.Workbooks.Open($FilePath, 0, $true)
    foreach ($sheet in $book.Worksheets) {
      $parts += $sheet.Name
      $parts += $sheet.UsedRange.Value2
    }
    $book.Close($false)
  } else {
    $app = New-Object -ComObject PowerPoint.Application
    $presentation = $app.Presentations.Open($FilePath, $true, $false, $false)
    foreach ($slide in $presentation.Slides) {
      foreach ($shape in $slide.Shapes) {
        if ($shape.HasTextFrame -and $shape.TextFrame2.HasText) { $parts += $shape.TextFrame2.TextRange.Text }
      }
    }
    $presentation.Close()
  }
  $text = ($parts -join "`n")
  if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 524288) { throw 'inspection text exceeds 512 KiB' }
  [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
} finally {
  if ($null -ne $app) { $app.Quit() }
}
