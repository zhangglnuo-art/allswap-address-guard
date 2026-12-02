#import "@preview/allswap-address-guard:0.1.0": (
  address-badge,
  validate-address,
  verification-table,
)

#set page(paper: "a4", margin: 2cm)
#set text(size: 10pt)

= Cross-Chain Treasury Pre-Flight Verification

Primary Settlement Address Status: #address-badge("BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

#verification-table((
  (chain: "BTC", address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
  (chain: "XRP", address: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", memo: "104729"),
  (chain: "ATOM", address: "cosmos1fl48vsnmsdzcv85q5d2q4z5ajdha8yu34mf0eh", memo: "12345"),
  (chain: "XLM", address: "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ", memo: "order-7"),
))
