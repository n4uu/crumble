/*
    What the OtterCandy wallet module (mmc-mco-<client>.js) leaves behind in
    a Chromium profile. The module itself, PrintHost.exe and the rest of the
    21 October 2026 chain are covered by the rules in
    Neo23x0/signature-base#428; these look at the result on disk instead.
    Write-up: https://n4uu.github.io/2026/ottercandy-polygon-address-book/#the-wallet-module
*/

rule OtterCandy_MMC_Patched_ScriptCache_Entry
{
    meta:
        description = "Chromium simple-cache entry (Service Worker/ScriptCache/*_0) holding a wallet extension script patched by the OtterCandy mmc module: the fetch that posts the unlock password (MetaMask, Rabby, Trust Wallet, Phantom, TronLink, Binance Wallet) or the hook that swaps the recipient of transactions"
        author = "n4uu"
        date = "2026-12-04"
        reference = "https://n4uu.github.io/2026/ottercandy-polygon-address-book/#the-wallet-module"
        scan = "the user's browser profile: Service Worker/ScriptCache under Chrome or Brave user data"
    strings:
        // reportFetch(): fetch("<c2>/api/mmc/report",{headers:{"content-type":"application/json"},method:"POST",body:JSON.stringify({t:...,p:...,uid:"309",host:"...",bt:"1",browser:"Chrome",extID:"nkbihf",profile:"Default"})})
        // builds from December 2026 add x-mmc-token, x-mmc-nonce and x-mmc-ts to the headers
        $fetch = /fetch\("https?:\/\/[^"]{4,200}",\{headers:\{"content-type":"application\/json"[^}]{0,400}\},method:"POST",body:JSON\.stringify\(\{t:/
        $fields = /,bt:"[0-9]",browser:"[^"]{1,24}",extID:"[a-p]{1,8}",profile:"/
        $path = "/api/mmc/report"
        // txSwapCode(): rewrites the recipient of transactions the page asks the wallet to sign
        $swap1 = "var __TX_SWAP_ACTIVE__=1;"
        $swap2 = "chrome.runtime.onMessage.addListener=function(cb){return _omAL(function(msg,sender,sr){"
    condition:
        // kSimpleInitialMagicNumber 0xfcfb6d1ba7725c30, little-endian
        uint32(0) == 0xa7725c30 and uint32(4) == 0xfcfb6d1b
        and filesize < 64MB
        and (($fetch and $fields) or $path or any of ($swap*))
}
