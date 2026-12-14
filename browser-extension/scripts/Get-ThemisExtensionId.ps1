function Get-ThemisExtensionIdFromPublicKey {
    param([Parameter(Mandatory = $true)][string]$PublicKey)
    if ($PublicKey -match 'PRIVATE KEY') { throw 'The browser extension manifest requires a public key, not a private key.' }
    $publicDer = try { [Convert]::FromBase64String($PublicKey) } catch { throw 'The browser extension public key is not valid base64.' }
    if ($publicDer.Length -lt 32) { throw 'The browser extension public key is too short.' }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha256.ComputeHash($publicDer) } finally { $sha256.Dispose() }
    $idCharacters = New-Object System.Collections.Generic.List[char]
    for ($index = 0; $index -lt 16; $index++) {
        $idCharacters.Add([char](97 + ($hash[$index] -shr 4)))
        $idCharacters.Add([char](97 + ($hash[$index] -band 15)))
    }
    return -join $idCharacters
}

function Get-ThemisUnpackedExtensionId {
    param([Parameter(Mandatory = $true)][string]$ManifestPath)
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ([int]$manifest.manifest_version -ne 3) { throw 'The unpacked browser sensor must use Manifest V3.' }
    if (-not [string]$manifest.key) { throw 'The unpacked browser sensor manifest has no public key.' }
    return Get-ThemisExtensionIdFromPublicKey -PublicKey ([string]$manifest.key)
}
