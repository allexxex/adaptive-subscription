# PowerShell 7. Create the release ZIP from reviewed source paths only.
# No reads from deployment settings, Git credentials, logs or runtime state.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$version = (Get-Content -LiteralPath "$root/package.json" -Raw | ConvertFrom-Json).version
if ($version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?$') { throw 'Unexpected package version' }
$name = "adaptive-subscription-v$version"
$include = @(
  '.github/workflows/ci.yml', '.gitignore', 'LICENSE', 'README.md', 'SOURCE.md',
  'package.json', 'package-lock.json', 'wrangler.jsonc', 'scripts/Package-Source.ps1',
  'src/account.mjs', 'src/assets.mjs', 'src/directory.mjs', 'src/index.mjs',
  'src/feeds.mjs', 'src/formats.mjs', 'src/clash.mjs', 'src/web/feed.js', 'src/web/feed.css',
  'src/protocol.mjs', 'src/security.mjs', 'src/snapshots.mjs', 'src/sync.mjs',
  'src/web/index.html', 'src/web/app.css', 'src/web/app.js', 'src/web/subscription.js',
  'test/accounts.test.mjs', 'test/browser.mjs', 'test/desktop.mjs',
  'test/feed-browser.mjs', 'test/hosted-feed.test.mjs', 'test/fixtures/provider-worker.mjs',
  'test/formats.test.mjs', 'test/recent-auth.test.mjs',
  'test/golden.go', 'test/interop.mjs', 'test/local-origin.mjs', 'test/origin.test.mjs',
  'test/protocol.test.mjs', 'test/subscription.test.mjs', 'test/sync.test.mjs', 'test/fixtures/README.md',
  'test/fixtures/v1.mjs', 'test/fixtures/go-5d615f35.json', 'test/fixtures/go-5d615f35.json.gz',
  'test/fixtures/load-golden.mjs'
)
$src = [ordered]@{}
foreach ($rel in ($include | Sort-Object -CaseSensitive)) {
  $path = $root
  foreach ($part in $rel.Split('/')) {
    $path = Join-Path $path $part
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
      throw "Linked file or directory $rel"
    }
  }
  $src[$rel] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
$dist = Join-Path $root 'dist'
[void][IO.Directory]::CreateDirectory($dist)
if ((Get-Item -LiteralPath $dist -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected output link' }
$file = Join-Path $dist "$name-source.zip"
$sha = "$file.sha256"
if ((Test-Path -LiteralPath $file) -or (Test-Path -LiteralPath $sha)) { throw 'Archive already exists. Use a clean source directory.' }
$zip = [IO.Compression.ZipFile]::Open($file,[IO.Compression.ZipArchiveMode]::Create)
try {
  foreach ($rel in $src.Keys) {
    $entry = $zip.CreateEntry("$name/$rel")
    $entry.LastWriteTime = [DateTimeOffset]::FromUnixTimeSeconds(946684800)
    $source = [IO.File]::OpenRead((Join-Path $root $rel))
    try {
      $target = $entry.Open()
      try { $source.CopyTo($target) } finally { $target.Dispose() }
    } finally { $source.Dispose() }
  }
} finally { $zip.Dispose() }
$zip = [IO.Compression.ZipFile]::OpenRead($file)
try {
  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($item in $zip.Entries) {
    if (!$item.FullName.StartsWith("$name/")) { throw 'Invalid root' }
    $rel = $item.FullName.Substring($name.Length + 1)
    if (!$seen.Add($rel) -or !$src.Contains($rel)) { throw 'Unknown member' }
    $s = $item.Open()
    try {
      if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($s)) -ne $src[$rel]) {
        throw "Archive member integrity failed: $rel"
      }
    } finally { $s.Dispose() }
  }
  if ($seen.Count -ne $src.Count) { throw 'Archive missing files' }
} finally { $zip.Dispose() }
$digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($sha,"$digest  $([IO.Path]::GetFileName($file))`n",[Text.UTF8Encoding]::new($false))
[pscustomobject]@{ Archive = $file; Files = $src.Count; SHA256 = $digest }
