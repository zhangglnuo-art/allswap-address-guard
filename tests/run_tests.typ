#import "../src/lib.typ": (
  address-badge,
  chain-rules,
  detect-poisoning,
  validate-address,
  verification-table,
)
#import "../src/checksum.typ": sha256-bytes, crc16-xmodem

// 1. Verify chain table completeness
#assert(chain-rules().len() == 12)

// 2. Verify SHA-256 test vector ("abc")
#let abc-digest = sha256-bytes((97, 98, 99))
#assert(abc-digest.slice(0, 4) == (0xba, 0x78, 0x16, 0xbf))

// 3. Verify CRC16-XModem test vector ("123456789") -> 0x31c3
#assert(crc16-xmodem((49, 50, 51, 52, 53, 54, 55, 56, 57)) == 0x31c3)

// 4. Bitcoin Legacy, SegWit v0, Taproot v1, and corrupted checksum
#assert(validate-address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").valid)
#assert(validate-address("BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").valid)
#assert(validate-address("BTC", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0").valid)
#let btc-bad = validate-address("BTC", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")
#assert(not btc-bad.valid and btc-bad.code == "INVALID_CHECKSUM")

// 5. EVM & TRON
#assert(validate-address("EVM", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045").valid)
#assert(validate-address("TRX", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL").valid)
#let trx-bad = validate-address("TRX", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeK")
#assert(not trx-bad.valid and trx-bad.code == "INVALID_CHECKSUM")

// 6. XRP mandatory Destination Tag + XRPL checksum
#let xrp-no-memo = validate-address("XRP", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")
#assert(not xrp-no-memo.valid and xrp-no-memo.code == "MISSING_MANDATORY_MEMO")
#assert(validate-address("XRP", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", memo: "104729").valid)
#let xrp-bad-chk = validate-address("XRP", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTr", memo: "104729")
#assert(not xrp-bad-chk.valid and xrp-bad-chk.code == "INVALID_CHECKSUM")

// 7. Stellar StrKey CRC16-XModem
#assert(validate-address("XLM", "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ", memo: "order-7").valid)
#let xlm-bad = validate-address("XLM", "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGA", memo: "order-7")
#assert(not xlm-bad.valid and xlm-bad.code == "INVALID_CHECKSUM")

// 8. Cosmos Bech32
#assert(validate-address("ATOM", "cosmos1fl48vsnmsdzcv85q5d2q4z5ajdha8yu34mf0eh", memo: "12345").valid)
#let atom-bad = validate-address("ATOM", "cosmos1fl48vsnmsdzcv85q5d2q4z5ajdha8yu34mf0ee", memo: "12345")
#assert(not atom-bad.valid and atom-bad.code == "INVALID_CHECKSUM")

// 9. TON raw + friendly CRC16-XModem
#assert(validate-address("TON", "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8", memo: "inv-1").valid)
#assert(validate-address("TON", "EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q2", memo: "inv-2").valid)
#let ton-bad = validate-address("TON", "EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q3", memo: "inv-2")
#assert(not ton-bad.valid and ton-bad.code == "INVALID_CHECKSUM")

// 10. HBAR, EOS, SOL, SUI, APT
#assert(validate-address("HBAR", "0.0.123456", memo: "ref-9").valid)
#assert(validate-address("EOS", "binancecold1", memo: "100200").valid)
#assert(validate-address("SOL", "11111111111111111111111111111111").valid)
#assert(validate-address("SUI", "0x" + "a" * 64).valid)
#assert(validate-address("APT", "0x1").valid)

// 11. Address poisoning detection
#let trusted = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
#let poisoned = "0xd8dA611111111111111111111111111111116045"
#assert(detect-poisoning(poisoned, trusted))
#let poison-res = validate-address("EVM", poisoned, trusted: trusted)
#assert(not poison-res.valid and poison-res.code == "ADDRESS_POISONING_ALERT")

= AllSwap Address Guard Verification Report
Signed badge: #address-badge("BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

#verification-table((
  (chain: "BTC", address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
  (chain: "TRX", address: "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"),
  (chain: "XRP", address: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", memo: "104729"),
  (chain: "TON", address: "EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q2", memo: "inv-2"),
  (chain: "EVM", address: poisoned, trusted: trusted),
))
