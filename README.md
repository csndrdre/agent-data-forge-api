# Agent Data Forge — 20-in-1 FinTech, Format, Network & Web3 Micro-API Suite

20 deterministic, SSRF/XXE/ReDoS-hardened micro-tools in a single fast (~35 MB RAM) FastAPI service with **official x402 v2 + Bazaar discovery** ($0.01 USDC/call on Base Mainnet & Solana Mainnet), autonomous Base Mainnet USDC instant API passes ($1 Starter / $10 Pro), $10 PayPal Checkout, and OpenAPI 3.1 (`x-payment-info`) for RapidAPI & vAPI Network.

## All 20 Paid Endpoints ($0.01 USDC/call via x402 v2)
1. `POST /v1/tools/yaml-toml-convert` — Bidirectional converter & linter between JSON, YAML, TOML, `.env`, and INI
2. `POST /v1/tools/xml-to-json` — XXE-safe XML / RSS 2.0 / Atom / SOAP parser to structured JSON & feed items
3. `POST /v1/tools/sql-format-lint` — Deterministic SQL formatter, table/op extractor & Text-to-SQL safety linter
4. `POST /v1/tools/markdown-to-html` — XSS-sanitized GFM Markdown to HTML + anchor TOC & reading time
5. `POST /v1/tools/ics-calendar-parse` — RFC-5545 `.ics` calendar feed parser & `.ics` invite generator
6. `POST /v1/tools/iban-bic-validate` — ISO 13616 IBAN Mod-97 checksum, SEPA flag & ISO 9362 BIC/SWIFT validator
7. `POST /v1/tools/vat-luhn-validate` — EU/UK/CH/NO VAT format validator + ISO 7812 Luhn checksum & masked BIN detector
8. `POST /v1/tools/invoice-calc` — Penny-exact `Decimal` invoice, VAT/tax breakdown & discount calculator
9. `POST /v1/tools/phone-parse` — International E.164 phone parser, calling code resolver & RFC-3966 `tel:` URI
10. `POST /v1/tools/url-canonicalize` — Strip 35+ tracking params (`utm_*`, `fbclid`, `gclid`), IDN decode & phishing audit
11. `POST /v1/tools/dns-lookup` — Live multi-record DNS resolver (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`) via DoH
12. `POST /v1/tools/cidr-subnet-calc` — IPv4/IPv6 CIDR range, usable hosts, IP membership & subnet splitter
13. `POST /v1/tools/robots-sitemap-inspect` — Live `robots.txt` + `sitemap.xml` parser & AI-crawler policy audit (`GPTBot`, `ClaudeBot`, `PerplexityBot`)
14. `POST /v1/tools/semver-audit` — SemVer 2.0 comparator, `^`/`~`/`>=` constraint evaluator & upgrade-risk classifier
15. `POST /v1/tools/user-agent-parse` — Deterministic browser/OS/device & AI-crawler `User-Agent` parser
16. `POST /v1/tools/evm-wallet-balance` — Live native ETH + canonical Native USDC balance on Base / Ethereum / Arbitrum / Optimism
17. `POST /v1/tools/solana-wallet-balance` — Live Solana Mainnet native SOL + canonical SPL USDC balance
18. `POST /v1/tools/abi-calldata-decode` — Decode ERC-20, ERC-721, EIP-3009 & WETH hex calldata with 6/18-decimal previews
19. `POST /v1/tools/regex-test-explain` — ReDoS-hardened regex tester, named-group extractor & replacement preview
20. `POST /v1/tools/rag-chunker` — Heading-aware, token-bounded overlapping document chunker for RAG pipelines

## License
MIT
